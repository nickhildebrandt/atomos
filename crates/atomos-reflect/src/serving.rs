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

use std::collections::HashMap;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsFd as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_error::said;
use atomos_event_loop::{
    EventLoop, EventSource, Generic, PostAction, Signals, TimeoutAction, Timer,
};
use atomos_journal::Priority;
use atomos_journal::notify::Supervisor;
use atomos_syscall::fs::{self, OFlags};
use atomos_syscall::net::{
    self, AddressFamily, RecvFlags, SocketAddrAny, SocketType, netdevice, sockopt,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::command_line::{COMMAND_LINE, PROTOCOL, TABLE};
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
            Self::Mdns => mdns::PORT,
            Self::Ssdp => ssdp::PORT,
        }
    }

    /// Its group.
    #[must_use]
    pub fn group(self) -> Ipv4Addr {
        match self {
            Self::Mdns => mdns::GROUP,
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

/// `text` said on `journal` at `priority`, as every line of the
/// reflector's: on one line, whatever a device put into it -- a control
/// character, a line's end among them, written as a space.
pub fn say(journal: &mut dyn Write, priority: Priority, text: impl std::fmt::Display) {
    let text: String = text
        .to_string()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let _ = writeln!(journal, "{priority}atomos-reflect: {text}");
}

/// The reflector run as `invocation` asks, the tree's reading of its
/// command line: its signals blocked, its table read, a socket opened on
/// each network, and the loop served until `SIGTERM` -- what it ends with,
/// each failure said on `journal`. An invocation of no protocol or no
/// table, which the tree never gives, ends with the usage status.
pub fn run(
    invocation: &Invocation,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Write,
) -> u8 {
    let protocol = invocation
        .operand::<Protocol>(PROTOCOL)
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
            say(journal, Priority::Error, text);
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
    /// Records (multicast DNS) or pairs (SSDP) held back as not allowed.
    pub withheld: u64,
    /// Datagrams over their sender's budget.
    pub over_sender: u64,
    /// Datagrams over their network's budget.
    pub over_network: u64,
    /// Datagrams ignored: the machine's own, from beyond the link,
    /// malformed, misplaced, a probe, a gateway's.
    pub ignored: u64,
}

impl Counts {
    fn any(self) -> bool {
        self != Self::default()
    }
}

/// The engine of the protocol served.
#[derive(Debug)]
enum Engine {
    Mdns(mdns::Reflector),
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

/// Everything the loop's callbacks work on.
#[derive(Debug)]
struct State {
    settings: Settings,
    engine: Engine,
    cards: HashMap<String, Card>,
    absent: Vec<String>,
    /// The machine's own addresses and its pair's, on every network: what
    /// is never reflected, refused before it spends a budget.
    table: Table,
    limiters: HashMap<String, Limiter>,
    counts: Counts,
    lines: Vec<(Priority, String)>,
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
        journal: &mut dyn Write,
    ) -> Result<Self, std::io::Error> {
        let probe = net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
        let mut cards = HashMap::new();
        let mut absent = Vec::new();
        for network in &table.networks {
            let Ok(index) = netdevice::name_to_index(&probe, &network.name) else {
                say(
                    journal,
                    Priority::Warning,
                    format_args!(
                        "the card of the network {} is not there: nothing is reflected to or \
                         from it until it is",
                        network.name
                    ),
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
            let announces = table.listeners_of(&network.name).next().is_some();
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
            let within = table
                .pairs
                .iter()
                .any(|pair| pair.announcer == network.name && pair.listener == network.name);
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
                network.name.clone(),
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
            say(
                journal,
                Priority::Info,
                format_args!(
                    "{} heard on {} is reflected into {}, as far as {}'s clients may reach it",
                    settings.protocol.word(),
                    pair.announcer,
                    pair.listener,
                    pair.listener
                ),
            );
        }
        let engine = match settings.protocol {
            Protocol::Mdns => Engine::Mdns(mdns::Reflector::new(table.clone(), settings.port)),
            Protocol::Ssdp => Engine::Ssdp(ssdp::Reflector::new(table.clone(), settings.port)),
        };
        Ok(Self {
            state: State {
                settings,
                engine,
                cards,
                absent,
                table,
                limiters: HashMap::new(),
                counts: Counts::default(),
                lines: Vec::new(),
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
        journal: &mut dyn Write,
    ) -> u8
    where
        E: EventSource<Ret = ()> + 'static,
    {
        self.state.watchdog = supervisor.watchdog();
        let code = match self.looped(end, supervisor, journal) {
            Ok(()) if self.state.restart => RESTART,
            Ok(()) => 0,
            Err(error) => {
                say(
                    journal,
                    Priority::Error,
                    format_args!("the reflector's loop failed: {}", said(&error)),
                );
                1
            }
        };
        supervisor.tell("STOPPING=1");
        // Only as it ends for good: started again, with the same table, it
        // passes the same records anew, and a goodbye would only have the
        // listeners forget them until they ask again.
        if code == 0 {
            self.say_goodbye();
        }
        self.state.say_counts();
        self.state.flush(journal);
        code
    }

    fn looped<E>(
        &mut self,
        end: E,
        supervisor: &mut dyn Supervisor,
        journal: &mut dyn Write,
    ) -> Result<(), atomos_event_loop::Error>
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
                let readable = Generic::new(
                    socket
                        .as_fd()
                        .try_clone_to_owned()
                        .map_err(atomos_event_loop::Error::Source)?,
                );
                // Each callback reads its own socket, of its own network.
                let socket = socket
                    .try_clone()
                    .map_err(atomos_event_loop::Error::Source)?;
                let network = card.network.clone();
                handle.insert_source(readable, move |(), state: &mut State| {
                    state.drain(&network, heard, &socket);
                    Ok(PostAction::Continue)
                })?;
            }
        }
        supervisor.tell("READY=1");
        while !self.state.ended && !self.state.restart {
            event_loop.dispatch(None, &mut self.state)?;
            for told in self.state.told.drain(..) {
                supervisor.tell(told);
            }
            self.state.flush(journal);
        }
        Ok(())
    }

    /// The goodbyes of every record passed, sent as the reflector stops.
    fn say_goodbye(&mut self) {
        if let Engine::Mdns(reflector) = &self.state.engine {
            let goodbyes = reflector.goodbyes();
            for sent in goodbyes {
                self.state.send_mdns(&sent);
            }
        }
    }
}

impl State {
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
        if self.table.is_own(*from.ip()) || !network.is_client_address(*from.ip()) {
            self.counts.ignored += 1;
            return;
        }
        let limiter = self
            .limiters
            .entry(network.name.clone())
            .or_insert_with(|| Limiter::new(limit::PER_SENDER, limit::PER_NETWORK, now));
        match limiter.admit(*from.ip(), now) {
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
        let network = network.name.as_str();
        match &mut self.engine {
            Engine::Mdns(reflector) => match match heard {
                Heard::Own => reflector.heard_directly(network, from, datagram, now),
                Heard::Group | Heard::Search => reflector.heard(network, from, datagram, now),
            } {
                Ok(outcome) => {
                    self.counts.withheld += u64::try_from(outcome.withheld).unwrap_or(u64::MAX);
                    for sent in &outcome.sent {
                        self.send_mdns(sent);
                    }
                }
                Err(_) => self.counts.ignored += 1,
            },
            Engine::Ssdp(reflector) => {
                let outcome = match heard {
                    Heard::Group | Heard::Own => reflector.heard(network, from, datagram, now),
                    Heard::Search => reflector.answered(network, from, datagram, now),
                };
                match outcome {
                    Ok(outcome) => {
                        self.counts.withheld += u64::try_from(outcome.withheld).unwrap_or(u64::MAX);
                        for sent in &outcome.sent {
                            self.send_ssdp(sent);
                        }
                    }
                    Err(_) => self.counts.ignored += 1,
                }
            }
        }
    }

    fn send_mdns(&mut self, sent: &mdns::Sent) {
        let (network, by, to, bytes) = match sent {
            mdns::Sent::Multicast { network, bytes } => (
                network,
                Heard::Group,
                SocketAddrV4::new(self.settings.protocol.group(), self.settings.port),
                bytes,
            ),
            mdns::Sent::Unicast { network, to, bytes } => (network, Heard::Group, *to, bytes),
            mdns::Sent::Asked { network, to, bytes } => (network, Heard::Own, *to, bytes),
        };
        self.send(network, by, to, bytes);
    }

    fn send_ssdp(&mut self, sent: &ssdp::Sent) {
        let group = SocketAddrV4::new(self.settings.protocol.group(), self.settings.port);
        match sent {
            ssdp::Sent::Multicast { network, bytes } => {
                self.send(network, Heard::Group, group, bytes);
            }
            ssdp::Sent::Search { network, bytes } => {
                self.send(network, Heard::Search, group, bytes);
            }
            ssdp::Sent::Unicast { network, to, bytes } => {
                self.send(network, Heard::Group, *to, bytes);
            }
            ssdp::Sent::Searched { network, to, bytes } => {
                self.send(network, Heard::Search, *to, bytes);
            }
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
                probe
                    .as_ref()
                    .and_then(|probe| netdevice::name_to_index(probe, name).ok())
            });
        }
        if self.ticks.is_multiple_of(COUNTS_EVERY) {
            self.say_counts();
        }
    }

    /// Whether each card is as it was when the reflector started, by
    /// `index_of`, the index a card of a name has now; where one is not, it
    /// ends to be started anew.
    fn look_at_cards(&mut self, index_of: impl Fn(&str) -> Option<u32>) {
        let changed = self
            .cards
            .iter()
            .find(|(name, card)| index_of(name) != Some(card.index))
            .map(|(name, _)| name.clone())
            .or_else(|| {
                self.absent
                    .iter()
                    .find(|name| index_of(name).is_some())
                    .cloned()
            });
        if let Some(name) = changed {
            self.lines.push((
                Priority::Notice,
                format!(
                    "the card of the network {name} appeared, vanished or was numbered anew: the \
                     reflector starts again"
                ),
            ));
            self.restart = true;
        }
    }

    fn say_counts(&mut self) {
        let counts = std::mem::take(&mut self.counts);
        if !counts.any() {
            return;
        }
        self.lines.push((
            Priority::Info,
            format!(
                "since last said: {} heard, {} sent, {} not sent, {} withheld as not allowed, {} \
                 over a sender's budget, {} over a network's, {} ignored",
                counts.heard,
                counts.sent,
                counts.unsent,
                counts.withheld,
                counts.over_sender,
                counts.over_network,
                counts.ignored
            ),
        ));
    }

    fn flush(&mut self, journal: &mut dyn Write) {
        for (priority, line) in self.lines.drain(..) {
            say(journal, priority, line);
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
    use atomos_journal::notify::Supervisor;

    use crate::table::{Network, Table};

    #[derive(Default)]
    struct Told(Vec<String>);

    impl Supervisor for Told {
        fn tell(&mut self, state: &str) {
            self.0.push(state.to_owned());
        }

        fn watchdog(&self) -> Option<Duration> {
            None
        }
    }

    /// A reflector on the loopback, which every machine has, with no pair:
    /// it hears and sends nothing, and a test of it reaches no service.
    fn on_the_loopback(absent: &[&str]) -> super::Reflecting {
        let mut networks = vec![Network {
            name: "lo".to_owned(),
            address: Ipv4Addr::LOCALHOST,
            prefix: 8,
            routers: Vec::new(),
        }];
        networks.extend(absent.iter().map(|name| Network {
            name: (*name).to_owned(),
            address: Ipv4Addr::new(10, 9, 9, 1),
            prefix: 24,
            routers: Vec::new(),
        }));
        let settings = super::Settings {
            protocol: super::Protocol::Ssdp,
            port: atomos_testkit::listening::candidate(),
            tick: Duration::from_millis(10),
            looped: false,
        };
        let table = Table {
            search_port: atomos_testkit::listening::candidate(),
            networks,
            pairs: Vec::new(),
        };
        super::Reflecting::open(settings, table, &mut Vec::new()).expect("opened")
    }

    /// A reflector of multicast DNS on the loopback whose one pair, the
    /// loopback to itself, reaches `127.0.0.2` on every port, having passed
    /// one service of it: how many datagrams that sent.
    fn having_passed() -> (super::Reflecting, u64) {
        use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message, Record};

        use crate::table::{Pair, Ports, Reach};

        let lo = Network {
            name: "lo".to_owned(),
            address: Ipv4Addr::LOCALHOST,
            prefix: 8,
            routers: Vec::new(),
        };
        let device = Ipv4Addr::new(127, 0, 0, 2);
        let settings = super::Settings {
            protocol: super::Protocol::Mdns,
            port: atomos_testkit::listening::candidate(),
            tick: Duration::from_millis(10),
            looped: false,
        };
        let table = Table {
            search_port: atomos_testkit::listening::candidate(),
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
            super::Reflecting::open(settings, table, &mut Vec::new()).expect("opened");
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
        for (restart, goodbyes) in [(false, 1), (true, 0)] {
            let (mut reflecting, sent) = having_passed();
            let (ping, ended) = make_ping().expect("a ping");
            if restart {
                reflecting.state.look_at_cards(|_| Some(u32::MAX));
            } else {
                ping.ping();
            }
            let mut journal = Vec::new();
            let code = reflecting.serve(ended, &mut Told::default(), &mut journal);
            assert_eq!(code, if restart { super::RESTART } else { 0 });
            let said = String::from_utf8_lossy(&journal).into_owned();
            assert!(
                said.contains(&format!("{} sent", sent + goodbyes)),
                "{restart}: {said}"
            );
        }
    }

    #[test]
    fn a_card_numbered_anew_ends_the_reflector_to_be_started_again() {
        // State transition (a card's index changed); oracle: the module's
        // rule -- a card that appears, vanishes or is numbered anew ends
        // the reflector with RESTART, said at Notice.
        let mut reflecting = on_the_loopback(&[]);
        reflecting.state.look_at_cards(|_| Some(u32::MAX));
        assert!(reflecting.state.restart);
        assert!(
            reflecting.state.lines[0]
                .1
                .contains("the card of the network lo appeared, vanished or was numbered anew")
        );
        let (_ping, never) = make_ping().expect("a ping");
        let mut told = Told::default();
        let mut journal = Vec::new();
        assert_eq!(
            reflecting.serve(never, &mut told, &mut journal),
            super::RESTART
        );
        assert_eq!(told.0, ["READY=1", "STOPPING=1"]);
        assert!(String::from_utf8_lossy(&journal).contains("<5>atomos-reflect: the card"));
    }

    #[test]
    fn a_card_that_was_absent_and_appears_ends_the_reflector_and_one_unchanged_does_not() {
        // Partition (cards unchanged; an absent card appearing); oracle: as
        // above.
        let mut reflecting = on_the_loopback(&["atomosgone0"]);
        let lo = reflecting.state.cards["lo"].index;
        reflecting
            .state
            .look_at_cards(|name| (name == "lo").then_some(lo));
        assert!(!reflecting.state.restart, "nothing changed");
        reflecting.state.look_at_cards(|_| Some(lo));
        assert!(reflecting.state.restart, "atomosgone0 appeared");
    }

    #[test]
    fn a_line_said_holds_none_of_the_control_characters_a_device_put_into_it() {
        // Technique: equivalence partitioning of a character by whether it
        // is a control character. Oracle: the journal's one line per
        // entry (sd-daemon(3)): a line's end or a tab a device sent is
        // written as a space.
        let mut journal = Vec::new();
        super::say(
            &mut journal,
            atomos_journal::Priority::Warning,
            "a device\nnamed\tthis",
        );
        assert_eq!(
            String::from_utf8_lossy(&journal),
            "<4>atomos-reflect: a device named this\n"
        );
    }

    #[test]
    fn a_sender_over_its_budget_and_a_network_over_its_own_are_counted_and_passed_no_further() {
        // Technique: boundary values of the two budgets (decision 0284: 50
        // at once from a sender, 500 from a network) and error guessing --
        // what is no multicast DNS. Oracle: the module's order -- what is
        // admitted is read by the engine, which ignores what it cannot
        // read; what a budget refuses is counted as its and goes no
        // further.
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
    }

    #[test]
    fn what_is_no_ssdp_message_is_ignored() {
        // Technique: error guessing -- a datagram that is no SSDP message,
        // from a client of the link. Oracle: the module's rule: the engine
        // reads it, and what it cannot read is counted as ignored.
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
    }

    #[test]
    fn each_tick_forgets_and_in_turn_tells_the_watchdog_looks_at_the_cards_and_says_its_counts() {
        // Technique: state transition over the ticks, up to the counts'
        // interval, with a watchdog of four seconds -- told every other
        // tick, half its interval as sd_watchdog_enabled(3) asks -- and
        // with none. Oracle: sd_notify(3), and the module's intervals:
        // the cards looked at every CARDS_EVERY ticks, unchanged here, and
        // the counts said every COUNTS_EVERY.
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
        assert!(
            reflecting
                .state
                .lines
                .iter()
                .any(|(_, line)| line.starts_with("since last said: 1 heard")),
            "{:?}",
            reflecting.state.lines
        );
        let mut unwatched = on_the_loopback(&[]);
        unwatched.state.tick();
        assert_eq!(
            unwatched.state.told,
            Vec::<&str>::new(),
            "no watchdog, nothing told"
        );
    }

    #[test]
    fn a_search_socket_whose_port_is_taken_keeps_the_reflector_from_opening() {
        // Technique: error guessing -- the search port held by a socket that
        // does not share it. Oracle: `Reflecting::open`'s contract: what
        // opening a socket on a card that is there failed with is returned.
        use crate::table::{Pair, Ports, Reach};

        let holder =
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("a port of its own");
        let taken = holder.local_addr().expect("its address").port();
        let lo = Network {
            name: "lo".to_owned(),
            address: Ipv4Addr::LOCALHOST,
            prefix: 8,
            routers: Vec::new(),
        };
        let settings = super::Settings {
            protocol: super::Protocol::Ssdp,
            port: atomos_testkit::listening::candidate(),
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
        let refused = super::Reflecting::open(settings, table, &mut Vec::new())
            .expect_err("its search port is taken");
        assert_eq!(refused.kind(), std::io::ErrorKind::AddrInUse);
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
        assert!(told.0.is_empty() && said.is_empty());
    }
}
