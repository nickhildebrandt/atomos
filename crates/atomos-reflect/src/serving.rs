// SPDX-License-Identifier: Apache-2.0

//! The reflector at work: one socket for each network of the table, bound
//! to its card and joined to its protocol's group, an SSDP search socket
//! on each announcing network, one loop over them (decision 0149), each
//! sender's and each network's budget, and what is said to the journal and
//! to systemd.
//!
//! A socket bound to its card (`SO_BINDTODEVICE`) hears what arrived by
//! that card alone, and what it sends leaves by it: the network a packet
//! is heard on is the kernel's word, never guessed from its source. A
//! socket bound to its group's address hears what is sent to the group,
//! and nothing sent to the machine's own address -- the reflector answers
//! nobody directly. Its multicast does not loop back to it, and what it
//! sends has the hop limit its protocol asks for: 255 for multicast DNS
//! (RFC 6762 section 11), 2 for SSDP (UDA 2.0 section 1.1.2).
//!
//! A network whose card is not there when the reflector starts is left
//! out and said so; a card that appears, vanishes or is numbered anew
//! later ends the reflector with [`RESTART`], to be started again by
//! systemd with every card as it then is.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt::Display;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsFd as _;
use std::panic::Location;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_error::said;
use atomos_event_loop::{
    EventLoop, EventSource, Generic, PostAction, Signals, TimeoutAction, Timer,
};
use atomos_interface_name::InterfaceName;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::reflect::{
    REFLECTION_IN_FORCE, REFLECTOR_CARD_ABSENT, REFLECTOR_CARDS_CHANGED, REFLECTOR_COUNTS,
    REFLECTOR_LOOP_FAILED, REFLECTOR_NOT_STARTED,
};
use atomos_journal::notify::{Supervisor, last_words};
use atomos_journal::{Journal, Priority};
use atomos_syscall::fs::{self, OFlags};
use atomos_syscall::net::{self, AddressFamily, RecvFlags, SocketAddrAny, SocketType, sockopt};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::command_line::{self, COMMAND_LINE, TABLE};
use crate::limit::{self, Limiter, Refusal};
use crate::table::{Network, Table};
use crate::{mdns, ssdp};

/// The exit code with which the reflector ends to be started anew: a card
/// appeared, vanished or was numbered anew (`EX_TEMPFAIL`).
pub const RESTART: u8 = 75;

/// How often the reflector forgets what has expired, tells the watchdog,
/// and looks at its cards, on a machine: once a second.
pub const TICK: Duration = Duration::from_secs(1);

/// How many ticks apart the cards are looked at.
pub const CARDS_EVERY: u64 = 10;

/// How many ticks apart what was counted is said, where anything was.
pub const COUNTS_EVERY: u64 = 60;

/// The most datagrams read from one socket at one readiness, so that a
/// flood on one network does not starve the others.
pub const MOST_AT_ONCE: usize = 64;

/// Which of the two protocols an instance reflects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Multicast DNS, `atomos-reflect@mdns.service`.
    Mdns,
    /// SSDP, `atomos-reflect@ssdp.service`.
    Ssdp,
}

impl Protocol {
    /// Its name, as its instance is called.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Mdns => "mdns",
            Self::Ssdp => "ssdp",
        }
    }

    /// Its port.
    #[must_use]
    pub fn port(self) -> u16 {
        match self {
            Self::Mdns => atomos_mdns::browse::PORT,
            Self::Ssdp => ssdp::PORT,
        }
    }

    /// Its group.
    #[must_use]
    pub fn group(self) -> Ipv4Addr {
        match self {
            Self::Mdns => atomos_mdns::browse::GROUP,
            Self::Ssdp => *ssdp::MULTICAST.ip(),
        }
    }

    /// The hop limit of what it sends.
    #[must_use]
    pub fn hop_limit(self) -> u32 {
        match self {
            Self::Mdns => 255,
            Self::Ssdp => 2,
        }
    }

    /// The longest datagram it reads.
    fn longest(self) -> usize {
        match self {
            Self::Mdns => mdns::LONGEST,
            Self::Ssdp => ssdp::LONGEST,
        }
    }
}

/// What an instance serves: its protocol, the port it hears its group on
/// and its tick -- the protocol's own port and [`TICK`] on a machine,
/// others in a test, which must not reach the services of the machine it
/// runs on and does not wait a minute for what is said each minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// The protocol.
    pub protocol: Protocol,
    /// The port of its group.
    pub port: u16,
    /// How often it forgets what expired and tells the watchdog.
    pub tick: Duration,
    /// Whether what it sends to a group is also delivered to the machine's
    /// own sockets joined to it (`IP_MULTICAST_LOOP`): never on a machine,
    /// where nothing of the router listens to a group it reflects into;
    /// on the loopback in a test, where it is the only way a listener
    /// beside the reflector hears it, as the loopback takes no multicast
    /// from its own address in.
    pub looped: bool,
}

impl Settings {
    /// The settings of `protocol` on a machine: its own port, and [`TICK`].
    #[must_use]
    pub fn of(protocol: Protocol) -> Self {
        Self {
            protocol,
            port: protocol.port(),
            tick: TICK,
            looped: false,
        }
    }
}

/// The field of an entry that names the network it is of.
pub const NETWORK: FieldName = FieldName::new("ATOMOS_REFLECT_NETWORK");

/// The field of a [`REFLECTION_IN_FORCE`] entry that names its protocol:
/// [`Protocol::word`].
pub const PROTOCOL: FieldName = FieldName::new("ATOMOS_REFLECT_PROTOCOL");

/// The field of a [`REFLECTION_IN_FORCE`] entry that names the network
/// announcements are heard on.
pub const FROM: FieldName = FieldName::new("ATOMOS_REFLECT_FROM");

/// The field of a [`REFLECTION_IN_FORCE`] entry that names the network
/// they are reflected into.
pub const INTO: FieldName = FieldName::new("ATOMOS_REFLECT_INTO");

/// The field of a [`REFLECTOR_COUNTS`] entry that counts [`Counts::heard`].
pub const HEARD: FieldName = FieldName::new("ATOMOS_REFLECT_HEARD");

/// The field that counts [`Counts::sent`].
pub const SENT: FieldName = FieldName::new("ATOMOS_REFLECT_SENT");

/// The field that counts [`Counts::unsent`].
pub const UNSENT: FieldName = FieldName::new("ATOMOS_REFLECT_UNSENT");

/// The field that counts [`Counts::unread`].
pub const UNREAD: FieldName = FieldName::new("ATOMOS_REFLECT_UNREAD");

/// The field that counts [`Counts::withheld`].
pub const WITHHELD: FieldName = FieldName::new("ATOMOS_REFLECT_WITHHELD");

/// The field that counts [`Counts::over_sender`].
pub const OVER_SENDER: FieldName = FieldName::new("ATOMOS_REFLECT_OVER_SENDER");

/// The field that counts [`Counts::over_network`].
pub const OVER_NETWORK: FieldName = FieldName::new("ATOMOS_REFLECT_OVER_NETWORK");

/// The field that counts [`Counts::repeated`].
pub const REPEATED: FieldName = FieldName::new("ATOMOS_REFLECT_REPEATED");

/// The field that counts [`Counts::amplified`].
pub const AMPLIFIED: FieldName = FieldName::new("ATOMOS_REFLECT_AMPLIFIED");

/// The field that counts [`Counts::over_bytes`].
pub const OVER_BYTES: FieldName = FieldName::new("ATOMOS_REFLECT_OVER_BYTES");

/// The field that counts [`Counts::ignored`].
pub const IGNORED: FieldName = FieldName::new("ATOMOS_REFLECT_IGNORED");

/// `text` on one line, whatever a device or a file put into it: each
/// control character, a line's end among them, a space. The journal takes
/// a native entry's line ends by its length, but where it is written as
/// text -- on a terminal, or on journald's stream where its socket refused
/// it -- a line's end would begin a line of its own, and an escape would
/// reach the terminal of whoever reads it.
pub fn on_one_line(text: impl Display) -> String {
    text.to_string()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

/// An entry the loop's callbacks said, which reaches the journal once they
/// returned: they hold no journal.
#[derive(Debug)]
struct Pending {
    priority: Priority,
    message: &'static atomos_catalogue::Entry,
    text: String,
    fields: Vec<Field>,
    /// The line that said it.
    location: &'static Location<'static>,
}

/// The reflector run as `invocation` asks, the tree's reading of its
/// command line: its signals blocked, its table read, a socket opened on
/// each network, and the loop served until `SIGTERM` -- what it ends with,
/// each failure said in `journal`. An invocation of no protocol or no
/// table, which the tree never gives, ends with the usage status.
pub fn run(
    invocation: &Invocation,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Journal,
) -> u8 {
    let protocol = invocation
        .operand::<Protocol>(command_line::PROTOCOL)
        .ok()
        .and_then(|protocols| protocols.first().copied());
    let path = invocation
        .operand::<PathBuf>(TABLE)
        .ok()
        .and_then(|mut paths| paths.pop());
    let (Some(protocol), Some(path)) = (protocol, path) else {
        return COMMAND_LINE.usage;
    };
    // The signals are blocked first, before anything could miss one.
    let started = Signals::new(&[Signal::TERM, Signal::INT])
        .map_err(failed("the signals could not be waited for"))
        .and_then(|signals| {
            std::fs::read(&path)
                .map_err(failed("the table cannot be read"))
                .and_then(|bytes| {
                    crate::table::read(&bytes).map_err(failed("the table is refused"))
                })
                .map(|table| (signals, table))
        })
        .and_then(|(signals, table)| {
            Reflecting::open(Settings::of(protocol), table, journal)
                .map_err(failed("a network's socket could not be opened"))
                .map(|reflecting| (signals, reflecting))
        });
    match started {
        Ok((signals, reflecting)) => reflecting.serve(signals, supervisor, journal),
        Err(text) => {
            journal.say(Priority::Error, &REFLECTOR_NOT_STARTED, on_one_line(text));
            atomos_arguments::FAILURE.status
        }
    }
}

/// What a failure of `what` is said as: `what`, and the error whole.
fn failed<E: std::error::Error>(what: &'static str) -> impl FnOnce(E) -> String {
    move |error| format!("{what}: {}", said(&error))
}

/// What was counted since it was last said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Datagrams heard.
    pub heard: u64,
    /// Datagrams sent.
    pub sent: u64,
    /// Datagrams that could not be sent.
    pub unsent: u64,
    /// Reads that failed for another reason than that nothing was there.
    pub unread: u64,
    /// Records (multicast DNS) or pairs (SSDP) held back as not allowed, or
    /// with no room left to remember them.
    pub withheld: u64,
    /// Datagrams over their sender's budget.
    pub over_sender: u64,
    /// Datagrams over their network's budget.
    pub over_network: u64,
    /// Records not multicast into a network as they were multicast there
    /// within the second (multicast DNS).
    pub repeated: u64,
    /// Records or questions (multicast DNS), or datagrams (SSDP), not sent
    /// to a place, as what went there for one datagram heard came to its
    /// bound.
    pub amplified: u64,
    /// Records or questions (multicast DNS), or datagrams (SSDP), not sent
    /// as they would pass the bytes their sender's or their network's
    /// budget lets be sent.
    pub over_bytes: u64,
    /// Datagrams ignored: the machine's own, from beyond the link,
    /// malformed, misplaced, a probe, a gateway's.
    pub ignored: u64,
}

impl Counts {
    fn any(self) -> bool {
        self != Self::default()
    }
}

atomos_error::error! {
    /// Why the reflector's loop failed.
    #[derive(Debug)]
    pub enum Error {
        /// The loop could not be made, a source not inserted, or a dispatch
        /// failed.
        #[error(transparent)]
        Loop(#[from] atomos_event_loop::Error),
        /// A network's socket could not be duplicated for the loop.
        #[error("a network's socket could not be handed to the loop")]
        Socket(#[source] std::io::Error),
    }
}

/// The engine of the protocol served.
#[derive(Debug)]
enum Engine {
    /// Multicast DNS's, which remembers far more than SSDP's.
    Mdns(Box<mdns::Reflector>),
    /// SSDP's.
    Ssdp(ssdp::Reflector),
}

/// Which socket of a network a datagram was heard on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    /// The group's.
    Group,
    /// The SSDP search socket's.
    Search,
    /// The multicast DNS socket's at the machine's own address, where the
    /// hosts of a network answer the questions asked of them within it.
    Own,
}

/// One network's sockets, and the card they are bound to.
#[derive(Debug)]
struct Card {
    index: u32,
    network: Network,
    group: UdpSocket,
    search: Option<UdpSocket>,
    own: Option<UdpSocket>,
}

/// One network's budgets: of the datagrams heard, and of the bytes sent for
/// them.
#[derive(Debug)]
struct Limiters {
    heard: Limiter,
    sent: Limiter,
}

/// Everything the loop's callbacks work on.
#[derive(Debug)]
struct State {
    settings: Settings,
    engine: Engine,
    /// The cards there, by their networks' names as the engine says them.
    cards: BTreeMap<String, Card>,
    /// The cards not there, by the names the kernel is asked for them by.
    absent: Vec<InterfaceName>,
    /// The machine's own addresses and its pair's, on every network: what
    /// is never reflected, refused before it spends a budget.
    table: Table,
    limiters: BTreeMap<String, Limiters>,
    counts: Counts,
    pending: Vec<Pending>,
    ticks: u64,
    watchdog: Option<Duration>,
    told: Vec<&'static str>,
    ended: bool,
    restart: bool,
}

/// The reflector, its sockets open and its table read, not yet serving.
#[derive(Debug)]
pub struct Reflecting {
    state: State,
}

impl Reflecting {
    /// The reflector of `table` for `settings`: a socket for each network
    /// whose card is there, joined to the group; for SSDP a search socket on
    /// each announcing network; for multicast DNS one at the machine's own
    /// address on each network with a pair within it. A network whose card
    /// is not there is said and left out.
    ///
    /// # Errors
    ///
    /// What opening a socket on a card that is there failed with.
    pub fn open(
        settings: Settings,
        table: Table,
        journal: &mut dyn Journal,
    ) -> Result<Self, std::io::Error> {
        let probe = net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
        let mut cards = BTreeMap::new();
        let mut absent = Vec::new();
        for network in &table.networks {
            let Ok(index) = atomos_syscall_process::netdevice::name_to_index(&probe, &network.name)
            else {
                let text = on_one_line(format_args!(
                    "the card of the network {} is not there: nothing is reflected to or from it \
                     until it is",
                    network.name
                ));
                journal.record(
                    &Entry::new(Priority::Warning, &REFLECTOR_CARD_ABSENT, &text)
                        .with(&[Field::new(NETWORK, &Personal(network.name.as_str()))]),
                );
                absent.push(network.name.clone());
                continue;
            };
            let group = opened(
                (network, index),
                SocketAddrV4::new(settings.protocol.group(), settings.port),
                Some(settings.protocol.group()),
                &settings,
            )?;
            let announces = table.listeners_of(network.name.as_str()).next().is_some();
            let search = (settings.protocol == Protocol::Ssdp && announces)
                .then(|| {
                    opened(
                        (network, index),
                        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, table.search_port),
                        None,
                        &settings,
                    )
                })
                .transpose()?;
            let within = table.pairs.iter().any(|pair| {
                pair.announcer == network.name.as_str() && pair.listener == pair.announcer
            });
            let own = (settings.protocol == Protocol::Mdns && within)
                .then(|| {
                    opened(
                        (network, index),
                        SocketAddrV4::new(network.address, settings.port),
                        None,
                        &settings,
                    )
                })
                .transpose()?;
            cards.insert(
                network.name.to_string(),
                Card {
                    index,
                    network: network.clone(),
                    group,
                    search,
                    own,
                },
            );
        }
        for pair in &table.pairs {
            let text = on_one_line(format_args!(
                "{} heard on {} is reflected into {}, as far as {}'s clients may reach it",
                settings.protocol.word(),
                pair.announcer,
                pair.listener,
                pair.listener
            ));
            journal.record(
                &Entry::new(Priority::Info, &REFLECTION_IN_FORCE, &text).with(&[
                    Field::new(PROTOCOL, &Technical(settings.protocol.word())),
                    Field::new(FROM, &Personal(&pair.announcer)),
                    Field::new(INTO, &Personal(&pair.listener)),
                ]),
            );
        }
        let engine = match settings.protocol {
            Protocol::Mdns => {
                Engine::Mdns(Box::new(mdns::Reflector::new(table.clone(), settings.port)))
            }
            Protocol::Ssdp => Engine::Ssdp(ssdp::Reflector::new(table.clone(), settings.port)),
        };
        Ok(Self {
            state: State {
                settings,
                engine,
                cards,
                absent,
                table,
                limiters: BTreeMap::new(),
                counts: Counts::default(),
                pending: Vec::new(),
                ticks: 0,
                watchdog: None,
                told: Vec::new(),
                ended: false,
                restart: false,
            },
        })
    }

    /// Serves until `end` has an event or a card changes: what is heard
    /// reflected, the watchdog told, what was counted said each
    /// [`COUNTS_EVERY`] ticks. As it ends, multicast DNS says goodbye to
    /// every record it passed, and systemd is told it is stopping. The
    /// exit code: 0 ended, [`RESTART`] for a card changed, 1 for the loop
    /// failing.
    pub fn serve<E>(
        mut self,
        end: E,
        supervisor: &mut dyn Supervisor,
        journal: &mut dyn Journal,
    ) -> u8
    where
        E: EventSource<Ret = ()> + 'static,
    {
        self.state.watchdog = supervisor.watchdog();
        let looped = self.looped(end, supervisor, journal);
        // Its last words, after systemd is told it stops (decision 0256 §1).
        last_words(supervisor, || {
            let code = match looped {
                Ok(()) if self.state.restart => RESTART,
                Ok(()) => 0,
                Err(error) => {
                    journal.say(
                        Priority::Error,
                        &REFLECTOR_LOOP_FAILED,
                        on_one_line(format_args!(
                            "the reflector's loop failed: {}",
                            said(&error)
                        )),
                    );
                    1
                }
            };
            self.state.say_counts();
            self.state.flush(journal);
            code
        })
    }

    fn looped<E>(
        &mut self,
        end: E,
        supervisor: &mut dyn Supervisor,
        journal: &mut dyn Journal,
    ) -> Result<(), Error>
    where
        E: EventSource<Ret = ()> + 'static,
    {
        let mut event_loop: EventLoop<State> = EventLoop::new()?;
        let handle = event_loop.handle();
        handle.insert_source(end, |_, state: &mut State| state.ended = true)?;
        let tick = self.state.settings.tick;
        handle.insert_source(Timer::from_duration(tick), move |_, state: &mut State| {
            state.tick();
            TimeoutAction::ToDuration(tick)
        })?;
        for card in self.state.cards.values() {
            let sockets = [
                Some((Heard::Group, &card.group)),
                card.search.as_ref().map(|search| (Heard::Search, search)),
                card.own.as_ref().map(|own| (Heard::Own, own)),
            ];
            for (heard, socket) in sockets.into_iter().flatten() {
                let readable = Generic::<_, Infallible>::new(
                    socket.as_fd().try_clone_to_owned().map_err(Error::Socket)?,
                );
                // Each callback reads its own socket, of its own network.
                let socket = socket.try_clone().map_err(Error::Socket)?;
                let network = card.network.clone();
                handle.insert_source(readable, move |_, state: &mut State| {
                    state.drain(&network, heard, &socket);
                    Ok(PostAction::Continue)
                })?;
            }
        }
        supervisor.tell("READY=1");
        let stop = event_loop.stop();
        // Each turn tells and writes what the dispatch before it left, and
        // ends the run once a changed network asked it to, or a stop signal
        // did and every goodbye is said: one to a record multicast within
        // the second goes at a later turn, once a tick has come after it.
        event_loop.run(&mut self.state, |state| {
            for told in state.told.drain(..) {
                supervisor.tell(told);
            }
            if state.restart || (state.ended && state.said_goodbye(Instant::now())) {
                stop.stop();
            }
            state.flush(journal);
            None
        })?;
        Ok(())
    }
}

impl State {
    /// As it ends for good, the goodbyes of every record multicast DNS
    /// passed that may be said at `now`, and whether every one has been:
    /// started again, with the same table, it passes the same records
    /// anew, and a goodbye would only have the listeners forget them until
    /// they ask again, so a restart says none.
    fn said_goodbye(&mut self, now: Instant) -> bool {
        let Engine::Mdns(reflector) = &mut self.engine else {
            return true;
        };
        let goodbyes = reflector.goodbyes(now);
        let said = !reflector.has_passed();
        for sent in goodbyes {
            let (network, by, to, bytes) = self.mdns_way(sent);
            self.send(&network, by, to, &bytes);
        }
        said
    }

    /// Every datagram waiting on a network's socket, up to
    /// [`MOST_AT_ONCE`], taken in turn.
    fn drain(&mut self, network: &Network, heard: Heard, socket: &UdpSocket) {
        let mut buffer = vec![0_u8; self.settings.protocol.longest() + 1];
        for _ in 0..MOST_AT_ONCE {
            let (length, from) = match net::recvfrom(socket, &mut buffer, RecvFlags::DONTWAIT) {
                Ok((length, _, from)) => (length, sender(from)),
                Err(errno) => {
                    // Nothing more there, or an error the socket held,
                    // which reading it cleared: counted, and the socket
                    // read again when it is next ready.
                    self.counts.unread += u64::from(errno != Errno::AGAIN);
                    return;
                }
            };
            self.counts.heard += 1;
            // One byte more than the longest is read, so that a datagram
            // cut short to it is known to be too long.
            if length > self.settings.protocol.longest() {
                self.counts.ignored += 1;
                continue;
            }
            self.heard(network, heard, from, &buffer[..length]);
        }
    }

    /// One datagram heard: one from a reflector or from no client of the
    /// link ignored before it spends anything, the rest admitted by its
    /// budgets, reflected by the engine, and what that comes to sent.
    fn heard(&mut self, network: &Network, heard: Heard, from: SocketAddrV4, datagram: &[u8]) {
        let now = Instant::now();
        // Ending, it reflects nothing more: what it passed is said goodbye
        // to.
        if self.ended || self.table.is_own(*from.ip()) || !network.is_client_address(*from.ip()) {
            self.counts.ignored += 1;
            return;
        }
        let limiters = self
            .limiters
            .entry(network.name.to_string())
            .or_insert_with(|| Limiters {
                heard: Limiter::new(limit::PER_SENDER, limit::PER_NETWORK, now),
                sent: Limiter::new(limit::PER_SENDER_SENT, limit::PER_NETWORK_SENT, now),
            });
        match limiters.heard.admit(*from.ip(), now) {
            Ok(()) => {}
            Err(Refusal::Sender) => {
                self.counts.over_sender += 1;
                return;
            }
            Err(Refusal::Network) => {
                self.counts.over_network += 1;
                return;
            }
        }
        let allowance = limiters.sent.allowance(*from.ip(), now);
        let most = usize::try_from(allowance).unwrap_or(usize::MAX);
        let network_name = network.name.as_str();
        let outgoing: Vec<(String, Heard, SocketAddrV4, Vec<u8>)> = match &mut self.engine {
            Engine::Mdns(reflector) => {
                let outcome = match heard {
                    Heard::Own => {
                        reflector.heard_directly_within(network_name, from, datagram, most, now)
                    }
                    Heard::Group | Heard::Search => {
                        reflector.heard_within(network_name, from, datagram, most, now)
                    }
                };
                if let Ok(outcome) = outcome {
                    self.counts.withheld += u64::try_from(outcome.withheld).unwrap_or(u64::MAX);
                    self.counts.repeated += u64::try_from(outcome.repeated).unwrap_or(u64::MAX);
                    self.counts.amplified += u64::try_from(outcome.amplified).unwrap_or(u64::MAX);
                    self.counts.over_bytes += u64::try_from(outcome.over_bytes).unwrap_or(u64::MAX);
                    outcome
                        .sent
                        .into_iter()
                        .map(|sent| self.mdns_way(sent))
                        .collect()
                } else {
                    self.counts.ignored += 1;
                    Vec::new()
                }
            }
            Engine::Ssdp(reflector) => {
                let outcome = match heard {
                    Heard::Group | Heard::Own => reflector.heard(network_name, from, datagram, now),
                    Heard::Search => reflector.answered(network_name, from, datagram, now),
                };
                if let Ok(outcome) = outcome {
                    self.counts.withheld += u64::try_from(outcome.withheld).unwrap_or(u64::MAX);
                    self.counts.amplified += u64::try_from(outcome.amplified).unwrap_or(u64::MAX);
                    outcome
                        .sent
                        .into_iter()
                        .map(|sent| self.ssdp_way(sent))
                        .collect()
                } else {
                    self.counts.ignored += 1;
                    Vec::new()
                }
            }
        };
        // Each datagram sent while the bytes the budgets allow hold it:
        // multicast DNS's engine has held what it sends to them already, so
        // that what it remembers as sent was; SSDP's is held here.
        let mut used: u64 = 0;
        for (into, by, to, bytes) in outgoing {
            let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if used + length > allowance {
                self.counts.over_bytes += 1;
                continue;
            }
            used += length;
            self.send(&into, by, to, &bytes);
        }
        if let Some(limiters) = self.limiters.get_mut(network.name.as_str()) {
            limiters.sent.spend(*from.ip(), used, now);
        }
    }

    /// Where an mDNS datagram goes: the network it leaves by, the socket
    /// and the address it is sent to.
    fn mdns_way(&self, sent: mdns::Sent) -> (String, Heard, SocketAddrV4, Vec<u8>) {
        match sent {
            mdns::Sent::Multicast { network, bytes } => (
                network,
                Heard::Group,
                SocketAddrV4::new(self.settings.protocol.group(), self.settings.port),
                bytes,
            ),
            mdns::Sent::Unicast { network, to, bytes } => (network, Heard::Group, to, bytes),
            mdns::Sent::Asked { network, to, bytes } => (network, Heard::Own, to, bytes),
        }
    }

    /// Where an SSDP datagram goes: the network it leaves by, the socket
    /// and the address it is sent to.
    fn ssdp_way(&self, sent: ssdp::Sent) -> (String, Heard, SocketAddrV4, Vec<u8>) {
        let group = SocketAddrV4::new(self.settings.protocol.group(), self.settings.port);
        match sent {
            ssdp::Sent::Multicast { network, bytes } => (network, Heard::Group, group, bytes),
            ssdp::Sent::Search { network, bytes } => (network, Heard::Search, group, bytes),
            ssdp::Sent::Unicast { network, to, bytes } => (network, Heard::Group, to, bytes),
            ssdp::Sent::Searched { network, to, bytes } => (network, Heard::Search, to, bytes),
        }
    }

    fn send(&mut self, network: &str, by: Heard, to: SocketAddrV4, bytes: &[u8]) {
        let socket = self.cards.get(network).and_then(|card| match by {
            Heard::Group => Some(&card.group),
            Heard::Search => card.search.as_ref(),
            Heard::Own => card.own.as_ref(),
        });
        match socket.map(|socket| socket.send_to(bytes, to)) {
            Some(Ok(_)) => self.counts.sent += 1,
            _ => self.counts.unsent += 1,
        }
    }

    /// Once a second: forget what expired, tell the watchdog, look at the
    /// cards, say what was counted.
    fn tick(&mut self) {
        self.ticks += 1;
        let now = Instant::now();
        match &mut self.engine {
            Engine::Mdns(reflector) => reflector.expire(now),
            Engine::Ssdp(reflector) => reflector.expire(now),
        }
        if let Some(watchdog) = self.watchdog {
            let every = (watchdog.as_secs() / 2).max(1);
            if self.ticks.is_multiple_of(every) {
                self.told.push("WATCHDOG=1");
            }
        }
        if self.ticks.is_multiple_of(CARDS_EVERY) {
            let probe = net::socket(AddressFamily::INET, SocketType::DGRAM, None).ok();
            self.look_at_cards(|name| {
                probe.as_ref().and_then(|probe| {
                    atomos_syscall_process::netdevice::name_to_index(probe, name).ok()
                })
            });
        }
        if self.ticks.is_multiple_of(COUNTS_EVERY) {
            self.say_counts();
        }
    }

    /// Whether each card is as it was when the reflector started, by
    /// `index_of`, the index a card of a name has now; where one is not, it
    /// ends to be started anew.
    fn look_at_cards(&mut self, index_of: impl Fn(&InterfaceName) -> Option<u32>) {
        let changed = self
            .cards
            .values()
            .find(|card| index_of(&card.network.name) != Some(card.index))
            .map(|card| card.network.name.clone())
            .or_else(|| {
                self.absent
                    .iter()
                    .find(|name| index_of(name).is_some())
                    .cloned()
            });
        if let Some(name) = changed {
            self.defer(
                Priority::Notice,
                &REFLECTOR_CARDS_CHANGED,
                format_args!(
                    "the card of the network {name} appeared, vanished or was numbered anew: the \
                     reflector starts again"
                ),
                vec![Field::new(NETWORK, &Personal(name.as_str()))],
            );
            self.restart = true;
        }
    }

    fn say_counts(&mut self) {
        let counts = std::mem::take(&mut self.counts);
        if !counts.any() {
            return;
        }
        let each = [
            (HEARD, counts.heard),
            (SENT, counts.sent),
            (UNSENT, counts.unsent),
            (UNREAD, counts.unread),
            (WITHHELD, counts.withheld),
            (REPEATED, counts.repeated),
            (AMPLIFIED, counts.amplified),
            (OVER_SENDER, counts.over_sender),
            (OVER_NETWORK, counts.over_network),
            (OVER_BYTES, counts.over_bytes),
            (IGNORED, counts.ignored),
        ];
        self.defer(
            Priority::Info,
            &REFLECTOR_COUNTS,
            format_args!(
                "since last said: {} heard, {} sent, {} not sent, {} not read, {} withheld as not \
                 allowed, {} not multicast again within the second, {} past what one datagram \
                 heard may be multiplied by, {} over a sender's budget, {} over a network's, {} \
                 over the bytes a budget lets be sent, {} ignored",
                counts.heard,
                counts.sent,
                counts.unsent,
                counts.unread,
                counts.withheld,
                counts.repeated,
                counts.amplified,
                counts.over_sender,
                counts.over_network,
                counts.over_bytes,
                counts.ignored
            ),
            each.iter()
                .map(|(name, count)| Field::new(name.clone(), count))
                .collect(),
        );
    }

    /// `text`, an instance of `message` at `priority` with `fields`, kept
    /// for the journal until the loop's callback returned: said from the
    /// line that calls this.
    #[track_caller]
    fn defer(
        &mut self,
        priority: Priority,
        message: &'static atomos_catalogue::Entry,
        text: impl Display,
        fields: Vec<Field>,
    ) {
        self.pending.push(Pending {
            priority,
            message,
            text: on_one_line(text),
            fields,
            location: Location::caller(),
        });
    }

    /// What the callbacks said, said to `journal`, each from its own line.
    fn flush(&mut self, journal: &mut dyn Journal) {
        for pending in self.pending.drain(..) {
            journal.record(
                &Entry::new(pending.priority, pending.message, &pending.text)
                    .with(&pending.fields)
                    .at(pending.location),
            );
        }
    }
}

/// The IPv4 address a datagram came from; the unspecified address, which
/// no network's client has, for none -- an IPv4 socket hears nothing else.
fn sender(from: Option<SocketAddrAny>) -> SocketAddrV4 {
    from.and_then(|from| SocketAddrV4::try_from(from).ok())
        .unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
}

/// A socket on `network`'s card, of index `index`, bound to `bound`, joined
/// to `group` where it is one, its multicast leaving by that card from the
/// machine's address on it -- never another of the card's, a router pair's
/// virtual one, nor another card's, which the kernel may pick for a group
/// -- and looped back as `settings` say, of its protocol's hop limit, not
/// blocking.
fn opened(
    (network, index): (&Network, u32),
    bound: SocketAddrV4,
    group: Option<Ipv4Addr>,
    settings: &Settings,
) -> Result<UdpSocket, std::io::Error> {
    let hop_limit = settings.protocol.hop_limit();
    let made = net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
    sockopt::set_socket_reuseaddr(&made, true)?;
    sockopt::set_socket_bindtodevice(&made, Some(&network.name))?;
    sockopt::set_ip_multicast_if(&made, index, network.address)?;
    net::bind(&made, &bound)?;
    fs::fcntl_setfl(&made, OFlags::NONBLOCK)?;
    let socket = UdpSocket::from(made);
    if let Some(group) = group {
        socket.join_multicast_v4(&group, &network.address)?;
    }
    socket.set_multicast_loop_v4(settings.looped)?;
    socket.set_multicast_ttl_v4(hop_limit)?;
    socket.set_ttl(hop_limit)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use atomos_event_loop::make_ping;
    use atomos_interface_name::InterfaceName;
    use atomos_journal::message::reflect::{REFLECTOR_CARDS_CHANGED, REFLECTOR_COUNTS};
    use atomos_journal::notify::Told;
    use atomos_journal::{Priority, Recording};
    use atomos_testkit::network_namespace::isolated;
    use atomos_testkit::timeout::Timeout;

    use super::{HEARD, NETWORK, SENT};
    use crate::table::{Network, Table};

    /// The search port a machine's table names (atomos-config's
    /// `REFLECTOR_SEARCH_PORT`). A test that opens a reflector runs
    /// [`isolated`], in a network of its own, where the protocols' own
    /// ports and this one are the test's: a reflector binds its group's
    /// address and every address of the loopback with `SO_REUSEADDR`,
    /// which another test's reflector in the same network would share.
    const SEARCH_PORT: u16 = 61_900;

    /// The value of the field `name` of the entries of `message` in
    /// `journal`, in order.
    fn values_of(
        journal: &Recording,
        message: &atomos_catalogue::Entry,
        name: &atomos_journal::entry::FieldName,
    ) -> Vec<String> {
        journal
            .of(message)
            .iter()
            .flat_map(|entry| &entry.fields)
            .filter(|(field, _)| field == name.word())
            .map(|(_, value)| value.clone())
            .collect()
    }

    /// A reflector on the loopback, which every machine has, with no pair:
    /// it hears and sends nothing, and a test of it reaches no service.
    fn on_the_loopback(absent: &[&str]) -> super::Reflecting {
        let mut networks = vec![Network {
            name: InterfaceName::LOOPBACK,
            address: Ipv4Addr::LOCALHOST,
            prefix: 8,
            routers: Vec::new(),
        }];
        networks.extend(absent.iter().map(|name| Network {
            name: InterfaceName::read(name.as_bytes()).expect("a card's name"),
            address: Ipv4Addr::new(10, 9, 9, 1),
            prefix: 24,
            routers: Vec::new(),
        }));
        let settings = super::Settings {
            protocol: super::Protocol::Ssdp,
            port: crate::ssdp::PORT,
            tick: Duration::from_millis(10),
            looped: false,
        };
        let table = Table {
            search_port: SEARCH_PORT,
            networks,
            pairs: Vec::new(),
        };
        super::Reflecting::open(settings, table, &mut Recording::default()).expect("opened")
    }

    /// A reflector of multicast DNS on the loopback whose one pair, the
    /// loopback to itself, reaches `127.0.0.2` on every port, having passed
    /// one service of it: how many datagrams that sent.
    fn having_passed() -> (super::Reflecting, u64) {
        use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message, Record};

        use crate::table::{Pair, Ports, Reach};

        let lo = Network {
            name: InterfaceName::LOOPBACK,
            address: Ipv4Addr::LOCALHOST,
            prefix: 8,
            routers: Vec::new(),
        };
        let device = Ipv4Addr::new(127, 0, 0, 2);
        let settings = super::Settings {
            protocol: super::Protocol::Mdns,
            port: atomos_mdns::browse::PORT,
            tick: Duration::from_millis(10),
            looped: false,
        };
        let table = Table {
            search_port: SEARCH_PORT,
            networks: vec![lo.clone()],
            pairs: vec![Pair {
                announcer: "lo".to_owned(),
                listener: "lo".to_owned(),
                reach: vec![Reach {
                    host: Some(device),
                    ports: Ports::Every,
                }],
            }],
        };
        let port = settings.port;
        let mut reflecting =
            super::Reflecting::open(settings, table, &mut Recording::default()).expect("opened");
        let record = |owner: &str, data: Data| Record {
            name: owner.parse().expect("a name"),
            class: CLASS_IN,
            ttl: 120,
            data,
        };
        let response = Message {
            flags: Flags::default().with(Flag::Response, true),
            answers: vec![
                record(
                    "Files._smb._tcp.local",
                    Data::Service {
                        priority: 0,
                        weight: 0,
                        port: 445,
                        target: "files.local".parse().expect("a name"),
                    },
                ),
                record("files.local", Data::Address4(device)),
            ],
            ..Message::default()
        }
        .bytes()
        .expect("a response");
        reflecting.state.heard(
            &lo,
            super::Heard::Group,
            std::net::SocketAddrV4::new(device, port),
            &response,
        );
        let sent = reflecting.state.counts.sent;
        assert_eq!(sent, 1, "{:?}", reflecting.state.counts);
        (reflecting, sent)
    }

    #[test]
    fn a_reflector_says_goodbye_as_it_ends_and_none_as_it_starts_again() {
        // Technique: partition of how the reflector ends (ended, to be
        // started again). Oracle: the module's rule -- goodbyes only as it
        // ends for good, as a restart passes the same records anew -- read
        // in the counts it says as it ends: one goodbye sent, or none.
        isolated(Timeout::Start, || {
            for (restart, goodbyes) in [(false, 1), (true, 0)] {
                let (mut reflecting, sent) = having_passed();
                let (ping, ended) = make_ping().expect("a ping");
                if restart {
                    reflecting.state.look_at_cards(|_| Some(u32::MAX));
                } else {
                    ping.ping();
                }
                let mut journal = Recording::default();
                let code = reflecting.serve(ended, &mut Told::default(), &mut journal);
                assert_eq!(code, if restart { super::RESTART } else { 0 });
                // What was sent since it was passed, the goodbyes: said
                // once the second after the record's multicast has passed
                // (RFC 6762 section 6), the counts said in between among
                // the entries.
                let said: u64 = values_of(&journal, &REFLECTOR_COUNTS, &SENT)
                    .iter()
                    .filter_map(|count| count.parse::<u64>().ok())
                    .sum();
                assert_eq!(said, sent + goodbyes, "{restart}: {journal:?}");
            }
        });
    }

    #[test]
    fn a_card_numbered_anew_ends_the_reflector_to_be_started_again() {
        // State transition (a card's index changed); oracle: the module's
        // rule -- a card that appears, vanishes or is numbered anew ends
        // the reflector with RESTART, said at Notice.
        isolated(Timeout::Start, || {
            let mut reflecting = on_the_loopback(&[]);
            reflecting.state.look_at_cards(|_| Some(u32::MAX));
            assert!(reflecting.state.restart);
            let (_ping, never) = make_ping().expect("a ping");
            let mut told = Told::default();
            let mut journal = Recording::default();
            assert_eq!(
                reflecting.serve(never, &mut told, &mut journal),
                super::RESTART
            );
            assert_eq!(told.states(), ["READY=1", "STOPPING=1"]);
            assert_eq!(
                values_of(&journal, &REFLECTOR_CARDS_CHANGED, &NETWORK),
                ["lo"],
                "{journal:?}"
            );
            assert_eq!(
                journal.of(&REFLECTOR_CARDS_CHANGED)[0].priority,
                Priority::Notice
            );
        });
    }

    #[test]
    fn a_card_that_was_absent_and_appears_ends_the_reflector_and_one_unchanged_does_not() {
        // Partition (cards unchanged; an absent card appearing); oracle: as
        // above.
        isolated(Timeout::Start, || {
            let mut reflecting = on_the_loopback(&["atomosgone0"]);
            let lo = reflecting.state.cards["lo"].index;
            reflecting
                .state
                .look_at_cards(|name| (*name == InterfaceName::LOOPBACK).then_some(lo));
            assert!(!reflecting.state.restart, "nothing changed");
            reflecting.state.look_at_cards(|_| Some(lo));
            assert!(reflecting.state.restart, "atomosgone0 appeared");
        });
    }

    #[test]
    fn a_line_said_holds_none_of_the_control_characters_a_device_put_into_it() {
        // Technique: equivalence partitioning of a character by whether it
        // is a control character. Oracle: the journal's one line per
        // entry on a stream (sd-daemon(3)): a line's end, a tab or an
        // escape a device sent is written as a space; the rest stays.
        assert_eq!(
            super::on_one_line("a device\nnamed\tthis\u{1b}[2J, \u{fc}n\u{ef}"),
            "a device named this [2J, \u{fc}n\u{ef}"
        );
        // Kept for the journal so too: one line, at the line that said it.
        isolated(Timeout::Start, || {
            let mut reflecting = on_the_loopback(&[]);
            let said = (Priority::Notice, &REFLECTOR_CARDS_CHANGED);
            reflecting.state.defer(said.0, said.1, "a\r\nb", Vec::new());
            let line = line!() - 1;
            let mut journal = Recording::default();
            reflecting.state.flush(&mut journal);
            assert_eq!(journal.entries[0].text, "a  b");
            assert_eq!(journal.entries[0].line, Some(line));
        });
    }

    #[test]
    fn a_sender_over_its_budget_and_a_network_over_its_own_are_counted_and_passed_no_further() {
        // Technique: boundary values of the two budgets (decision 0284: 50
        // at once from a sender, 500 from a network) and error guessing --
        // what is no multicast DNS. Oracle: the module's order -- what is
        // admitted is read by the engine, which ignores what it cannot
        // read; what a budget refuses is counted as its and goes no
        // further.
        isolated(Timeout::Start, || {
            let (mut reflecting, _) = having_passed();
            let lo = reflecting.state.cards["lo"].network.clone();
            let port = reflecting.state.settings.port;
            let from = |third: u8, fourth: u8| {
                std::net::SocketAddrV4::new(Ipv4Addr::new(127, 0, third, fourth), port)
            };
            for _ in 0..60 {
                reflecting
                    .state
                    .heard(&lo, super::Heard::Group, from(0, 2), b"no message");
            }
            let counts = reflecting.state.counts;
            assert!(counts.over_sender >= 10, "{counts:?}");
            assert!(counts.ignored >= 49, "{counts:?}");
            for third in 1..=3 {
                for fourth in 1..=250 {
                    reflecting.state.heard(
                        &lo,
                        super::Heard::Group,
                        from(third, fourth),
                        b"no message",
                    );
                }
            }
            let counts = reflecting.state.counts;
            assert!(counts.over_network > 0, "{counts:?}");
        });
    }

    #[test]
    fn what_a_sender_s_datagrams_make_the_reflector_send_stops_at_its_budget_of_bytes() {
        // Verifies: REQ-NET-865. Technique: boundary of the budget of bytes
        // sent -- twenty responses of about 8,000 bytes from one sender at
        // once, each of new records, which the budget of datagrams heard
        // admits (50 at once) and which come to about 120 datagrams of
        // 1,300 bytes and more. Oracle: the budget's definition
        // (`limit::PER_SENDER_SENT`): at most its burst, 73,600 bytes, and
        // what its rate earns while the test runs, is sent for one sender;
        // a datagram past it is counted and not sent. Breaker: without the
        // budget, every datagram is sent.
        use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message, Record};

        use crate::limit::PER_SENDER_SENT;

        isolated(Timeout::Start, || {
            let (mut reflecting, before) = having_passed();
            let lo = reflecting.state.cards["lo"].network.clone();
            let port = reflecting.state.settings.port;
            let device = std::net::SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), port);
            let record = |owner: String, data: Data| Record {
                name: owner.parse().expect("a name"),
                class: CLASS_IN,
                ttl: 120,
                data,
            };
            let started = std::time::Instant::now();
            for response in 0..20 {
                let instances: Vec<String> = (0..6)
                    .map(|instance| format!("Big{response}x{instance}._smb._tcp.local"))
                    .collect();
                let mut answers = vec![record(
                    "files.local".to_owned(),
                    Data::Address4(Ipv4Addr::new(127, 0, 0, 2)),
                )];
                // Each instance's service and then its text: a datagram
                // of the two, of 1,300 bytes and more, each.
                for instance in &instances {
                    answers.push(record(
                        instance.clone(),
                        Data::Service {
                            priority: 0,
                            weight: 0,
                            port: 445,
                            target: "files.local".parse().expect("a name"),
                        },
                    ));
                    answers.push(record(
                        instance.clone(),
                        Data::Text(vec![vec![b'x'; 255]; 5]),
                    ));
                }
                let bytes = Message {
                    flags: Flags::default().with(Flag::Response, true),
                    answers,
                    ..Message::default()
                }
                .multicast_bytes()
                .expect("a response");
                reflecting
                    .state
                    .heard(&lo, super::Heard::Group, device, &bytes);
            }
            let counts = reflecting.state.counts;
            let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let earned = u64::from(PER_SENDER_SENT.rate).saturating_mul(elapsed) / 1_000;
            // Datagrams of a service and its text, 1,300 bytes and more,
            // within the burst and what the rate earned; and at most one
            // shorter for each response, cut where the budget ran out.
            let most = (u64::from(PER_SENDER_SENT.burst) + earned).div_ceil(1_300) + 20;
            assert!(counts.over_bytes > 0, "{counts:?}");
            assert!(
                counts.sent - before <= most,
                "{} sent, at most {most}: {counts:?}",
                counts.sent - before
            );
        });
    }

    #[test]
    fn what_a_sender_s_searches_make_the_ssdp_reflector_send_stops_at_its_budget_of_bytes() {
        // Verifies: REQ-NET-865. Technique: boundary of the budget of bytes
        // sent -- fifty searches at once from one host of the loopback,
        // which the budget of datagrams heard admits (50 at once), each
        // passed to forty hosts of its own network: about 160,000 bytes,
        // past the sender's burst. Oracle: the budget's definition
        // (`limit::PER_SENDER_SENT`), which the SSDP engine's datagrams are
        // held to here: at most its burst, and what its rate earns while
        // the test runs, goes out for one sender; a datagram past it is
        // counted and not sent. Breaker: without the budget, all 2,000 go.
        use crate::limit::PER_SENDER_SENT;
        use crate::table::{Pair, Ports, Reach};

        isolated(Timeout::Start, || {
            let lo = Network {
                name: InterfaceName::LOOPBACK,
                address: Ipv4Addr::LOCALHOST,
                prefix: 8,
                routers: Vec::new(),
            };
            let settings = super::Settings {
                protocol: super::Protocol::Ssdp,
                port: crate::ssdp::PORT,
                tick: Duration::from_millis(10),
                looped: false,
            };
            let table = Table {
                search_port: SEARCH_PORT,
                networks: vec![lo.clone()],
                pairs: vec![Pair {
                    announcer: "lo".to_owned(),
                    listener: "lo".to_owned(),
                    reach: (10..50)
                        .map(|fourth| Reach {
                            host: Some(Ipv4Addr::new(127, 0, 1, fourth)),
                            ports: Ports::Every,
                        })
                        .collect(),
                }],
            };
            let mut reflecting =
                super::Reflecting::open(settings, table, &mut Recording::default())
                    .expect("opened");
            let search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\
                           MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
            let asker = std::net::SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 50_000);
            let started = std::time::Instant::now();
            for _ in 0..50 {
                reflecting
                    .state
                    .heard(&lo, super::Heard::Group, asker, search);
            }
            let counts = reflecting.state.counts;
            let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let earned = u64::from(PER_SENDER_SENT.rate).saturating_mul(elapsed) / 1_000;
            // Each search sent to a host is longer than 60 bytes: its
            // request line, HOST, MAN and ST.
            let most = (u64::from(PER_SENDER_SENT.burst) + earned) / 60;
            assert!(counts.over_bytes > 0, "{counts:?}");
            assert!(
                counts.sent + counts.unsent <= most,
                "{} let go, at most {most}: {counts:?}",
                counts.sent + counts.unsent
            );
        });
    }

    #[test]
    fn what_is_no_ssdp_message_is_ignored() {
        // Technique: error guessing -- a datagram that is no SSDP message,
        // from a client of the link. Oracle: the module's rule: the engine
        // reads it, and what it cannot read is counted as ignored.
        isolated(Timeout::Start, || {
            let mut reflecting = on_the_loopback(&[]);
            let lo = reflecting.state.cards["lo"].network.clone();
            let port = reflecting.state.settings.port;
            reflecting.state.heard(
                &lo,
                super::Heard::Group,
                std::net::SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), port),
                b"no message",
            );
            assert_eq!(reflecting.state.counts.ignored, 1);
        });
    }

    #[test]
    fn each_tick_forgets_and_in_turn_tells_the_watchdog_looks_at_the_cards_and_says_its_counts() {
        // Technique: state transition over the ticks, up to the counts'
        // interval, with a watchdog of four seconds -- told every other
        // tick, half its interval as sd_watchdog_enabled(3) asks -- and
        // with none. Oracle: sd_notify(3), and the module's intervals:
        // the cards looked at every CARDS_EVERY ticks, unchanged here, and
        // the counts said every COUNTS_EVERY.
        isolated(Timeout::Start, || {
            let mut reflecting = on_the_loopback(&[]);
            reflecting.state.watchdog = Some(Duration::from_secs(4));
            reflecting.state.counts.heard = 1;
            for _ in 0..super::COUNTS_EVERY {
                reflecting.state.tick();
            }
            let told = super::COUNTS_EVERY / 2;
            assert_eq!(
                reflecting.state.told,
                vec!["WATCHDOG=1"; usize::try_from(told).expect("a count")]
            );
            assert!(!reflecting.state.restart, "the loopback is as it was");
            let mut journal = Recording::default();
            reflecting.state.flush(&mut journal);
            // What was heard.
            assert_eq!(
                values_of(&journal, &REFLECTOR_COUNTS, &HEARD),
                ["1"],
                "{journal:?}"
            );
            let mut unwatched = on_the_loopback(&[]);
            unwatched.state.tick();
            assert_eq!(
                unwatched.state.told,
                Vec::<&str>::new(),
                "no watchdog, nothing told"
            );
        });
    }

    #[test]
    fn a_search_socket_whose_port_is_taken_keeps_the_reflector_from_opening() {
        // Technique: error guessing -- the search port held by a socket that
        // does not share it. Oracle: `Reflecting::open`'s contract: what
        // opening a socket on a card that is there failed with is returned.
        isolated(Timeout::Start, || {
            use crate::table::{Pair, Ports, Reach};

            let holder =
                std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("a port of its own");
            let taken = holder.local_addr().expect("its address").port();
            let lo = Network {
                name: InterfaceName::LOOPBACK,
                address: Ipv4Addr::LOCALHOST,
                prefix: 8,
                routers: Vec::new(),
            };
            let settings = super::Settings {
                protocol: super::Protocol::Ssdp,
                port: crate::ssdp::PORT,
                tick: Duration::from_millis(10),
                looped: false,
            };
            let table = Table {
                search_port: taken,
                networks: vec![lo],
                pairs: vec![Pair {
                    announcer: "lo".to_owned(),
                    listener: "lo".to_owned(),
                    reach: vec![Reach {
                        host: Some(Ipv4Addr::new(127, 0, 0, 2)),
                        ports: Ports::Every,
                    }],
                }],
            };
            let refused = super::Reflecting::open(settings, table, &mut Recording::default())
                .expect_err("its search port is taken");
            assert_eq!(refused.kind(), std::io::ErrorKind::AddrInUse);
        });
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of no
    /// protocol and no table, which only a hand-made invocation is.
    /// Oracle: specification (the tree's usage status; nothing opened and
    /// nothing said before it).
    #[test]
    fn an_invocation_of_no_protocol_ends_with_the_usage_status() {
        let invocation = atomos_arguments::Invocation {
            path: vec![crate::command_line::COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        let (mut told, mut said) = (Told::default(), Vec::new());
        assert_eq!(super::run(&invocation, &mut told, &mut said), 2);
        assert!(told.states().is_empty() && said.is_empty());
    }
}
