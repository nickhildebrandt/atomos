// SPDX-License-Identifier: Apache-2.0

//! `atomos-time synchronise`: the clock kept from the servers the build
//! names and, on a virtual machine, from the hypervisor's clock (decision
//! 0207). The process holds no capability: it asks, measures and decides,
//! and hands what the controller decides to the steerer.
//!
//! One thread waits on every server's socket at once (`poll(2)`) and on the
//! earliest timer of the sources and the controller; each server's key
//! exchange runs on a thread of its own, its name asked of the resolver
//! with checking disabled first ([`crate::lookup`]), and comes back over a
//! channel. A server whose key exchange fails is asked again after 4 s,
//! then 8 s, doubling to 1024 s; one that refused this client with an
//! authenticated answer is left for an hour. As it starts and after every
//! round the status record is written anew, beside itself and then renamed
//! over it.

use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{Dates, NtsClient, Validity};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_ntp::algorithm::ClockAction;
use atomos_ntp::algorithm::kalman::{AlgorithmConfiguration, KalmanControllerMessage};
use atomos_ntp::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
use atomos_ntp::packet::NtpLeapIndicator;
use atomos_ntp::source::{Measurement, NtpSource, NtpSourceAction, NtsSession, OneWaySource};
use atomos_ntp::system::{System, SystemAction};
use atomos_ntp::time::{NtpDuration, NtpInstant, NtpTimestamp};
use atomos_publicsuffix::SuffixList;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{RecvFlags, recvmsg, sockopt};
use atomos_syscall::time::{ClockId, Timespec, Timex, clock_adjtime, clock_gettime};
use atomos_syscall_process::Errno;

use crate::configuration::{Configuration, operator};
use crate::hypervisor::{Reading, Reads, Unread};
use crate::key_exchange::{self, Agreed};
use crate::lookup;
use crate::program::{Context, say};
use crate::status::{self, State, Status};
use crate::steered::{self, Steered};
use crate::steering::{Leap, Refusal, Request};

/// How long a key exchange's every step may take.
pub const EXCHANGED_WITHIN: Duration = Duration::from_secs(10);

/// How long a resolver has to answer.
pub const RESOLVED_WITHIN: Duration = Duration::from_secs(5);

/// The first wait after a key exchange failed; each failure doubles it.
pub const FIRST_RETRY: Duration = Duration::from_secs(4);

/// The longest wait after failures.
pub const LAST_RETRY: Duration = Duration::from_secs(1024);

/// How long a server that refused this client is left alone.
pub const REFUSED_FOR: Duration = Duration::from_secs(3600);

/// How often the hypervisor's clock is read.
pub const HYPERVISOR_EVERY: Duration = Duration::from_secs(1);

/// How long udev has to name the hypervisor's clock before it is said to
/// be missing.
pub const HYPERVISOR_PATIENCE: Duration = Duration::from_secs(10);

/// How long the thread waits at most while key exchanges are under way,
/// whose results come over a channel no `poll(2)` sees.
const EXCHANGES_LOOKED_AT_EVERY: Duration = Duration::from_millis(250);

/// The seconds from NTP's era to 1970's.
const SINCE_1900: i64 = 2_208_988_800;

/// The largest datagram an NTS answer is read into: a header, the unique
/// identifier, eight cookies and the authenticator, with room.
const LONGEST_ANSWER: usize = 4096;

/// How the hypervisor's readings vary, a variance in seconds squared: a
/// microsecond's, generous for a cross-timestamp of tens of nanoseconds.
const HYPERVISOR_NOISE: f64 = 1e-12;

/// How far off the hypervisor's clock may be at most, in seconds.
const HYPERVISOR_ACCURACY: f64 = 1e-6;

/// Why the rest of the controller's word is not done.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Halt {
    /// The steerer refused the step, or it was never asked.
    Refused(NtpDuration),
    /// A step or a frequency may or may not have been made.
    InDoubt,
}

/// What came of a request to the steerer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It was made.
    Made,
    /// The steerer refused it, and why.
    Refused(Refusal),
    /// It was never sent.
    NotMade,
    /// It reached the steerer, and no answer said what came of it.
    InDoubt,
}

impl Outcome {
    /// Whether `action`, which came to this, says the clock is set since
    /// the machine booted (decision 0207): a step made, a mark of
    /// synchronised made, or a step the steerer refused because the clock
    /// is set already -- after which the controller slews alone.
    const fn sets_the_clock(self, action: ClockAction) -> bool {
        match (action, self) {
            (ClockAction::Step(_), Self::Made | Self::Refused(Refusal::AlreadySet)) => true,
            (ClockAction::Leap(leap), Self::Made) => matches!(
                leap,
                NtpLeapIndicator::NoWarning | NtpLeapIndicator::Leap61 | NtpLeapIndicator::Leap59
            ),
            _ => false,
        }
    }
}

/// The time `time`, of the wall clock, as NTP counts it: seconds from
/// 1900, modulo its era.
#[must_use]
pub fn timestamp(time: Timespec) -> NtpTimestamp {
    let seconds = (time.tv_sec + SINCE_1900).rem_euclid(1 << 32);
    NtpTimestamp::from_seconds_nanoseconds(
        u32::try_from(seconds).unwrap_or(0),
        u32::try_from(time.tv_nsec).unwrap_or(0),
    )
}

/// The wall clock now, as NTP counts it.
fn wall_clock() -> NtpTimestamp {
    clock_gettime(ClockId::Realtime).map_or_else(|_| NtpTimestamp::default(), timestamp)
}

/// The wait after `failures` failed key exchanges in a row.
#[must_use]
pub fn retry_after(failures: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(LAST_RETRY)
}

/// Where a server stands.
#[derive(Debug)]
enum Standing {
    /// Its key exchange is due at the moment.
    Waiting(Instant),
    /// Its key exchange is under way.
    Exchanging,
    /// It is asked the time.
    Asking(Box<Asked>),
}

/// Why a server whose keys were agreed while the clock was not set is
/// asked for them again once it is.
const UNSET_AGAIN: &str = "its certificate was judged before the clock was set; keys agreed again";

/// A server asked the time.
#[derive(Debug)]
struct Asked {
    /// Its source.
    source: NtpSource,
    /// The socket it is asked on, connected to it.
    socket: UdpSocket,
    /// When its timer runs out.
    timer: Option<Instant>,
    /// When its last request left.
    sent: NtpTimestamp,
    /// How its certificate was taken: one judged while the clock was not
    /// set is asked again once it is (decision 0207).
    validity: Validity,
}

/// A server of the configuration's.
#[derive(Debug)]
struct Server {
    /// Its name.
    name: String,
    /// Its operator, as written in the status record; none where it is
    /// not known.
    operator: Option<String>,
    /// Its operator, as the selection counts it; none where it is not
    /// known.
    counted: Option<Operator>,
    /// Where it stands.
    standing: Standing,
    /// Its key exchanges failed in a row.
    failures: u32,
    /// What went wrong last, for the status record.
    reason: Option<String>,
}

/// The hypervisor's clock.
#[derive(Debug)]
struct Guest {
    /// Its source, once it was read.
    source: Option<OneWaySource>,
    /// Why it was not read last, for the status record.
    reason: Option<String>,
    /// When it is read next.
    next: Instant,
    /// Since when it is waited for.
    since: Instant,
    /// Whether its absence was said.
    missed: bool,
}

/// What a key exchange's thread hands back.
type Exchanged = (usize, Result<(Agreed, SocketAddr), Unexchanged>);

/// Why a key exchange's thread came back with nothing.
#[derive(Debug, thiserror::Error)]
pub enum Unexchanged {
    /// The server's name has no address.
    #[error("{name} could not be resolved")]
    Unresolved {
        /// The name.
        name: String,
        /// Why.
        source: lookup::Error,
    },
    /// No address of it agreed keys.
    #[error(transparent)]
    Exchange(#[from] key_exchange::Error),
}

/// The synchronising process.
#[derive(Debug)]
pub struct Synchroniser {
    system: System,
    servers: Vec<Server>,
    guest: Option<Guest>,
    system_timer: Option<Instant>,
    steered: Option<Steered>,
    socket: PathBuf,
    status: PathBuf,
    quorum: usize,
    client: Arc<NtsClient>,
    epoch: i64,
    resolvers: Resolvers,
    /// Whether the clock was set since the machine booted, as far as this
    /// process knows: found so by the kernel's mark as it started
    /// ([`Synchroniser::found`]), or by the steerer since. Only while it
    /// is not are certificates judged by the image's dates.
    set: bool,
    key_exchange: u16,
    done: Sender<Exchanged>,
    finished: Receiver<Exchanged>,
}

/// The resolvers a server's name is asked of, as they stand when it is
/// asked: on the machine `resolv.conf(5)` read again at every key exchange
/// ([`Resolvers::of`]), so that a machine that joins another network asks
/// that network's resolvers -- a laptop's DHCP lease rewrites the file.
#[derive(Clone)]
pub struct Resolvers(Arc<dyn Fn() -> Vec<SocketAddr> + Send + Sync>);

impl Resolvers {
    /// The resolvers `asked` answers each time.
    pub fn new(asked: impl Fn() -> Vec<SocketAddr> + Send + Sync + 'static) -> Self {
        Self(Arc::new(asked))
    }

    /// The resolvers the file at `path` names when asked -- none where it
    /// cannot be read.
    #[must_use]
    pub fn of(path: PathBuf) -> Self {
        Self::new(move || {
            std::fs::read_to_string(&path)
                .map_or_else(|_| Vec::new(), |text| lookup::resolvers(&text))
        })
    }

    /// The resolvers as they stand now.
    #[must_use]
    pub fn now(&self) -> Vec<SocketAddr> {
        (self.0)()
    }
}

impl fmt::Debug for Resolvers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Resolvers").finish_non_exhaustive()
    }
}

impl Synchroniser {
    /// A synchroniser of the clock by `configuration`, its servers'
    /// operators told by `suffixes`, asking servers over `client`'s TLS and
    /// their names of `resolvers`, steering through the socket at `socket`,
    /// writing its record at `status`, the kernel's frequency correction
    /// being `frequency` now.
    #[must_use]
    pub fn new(
        configuration: &Configuration,
        suffixes: &SuffixList,
        client: NtsClient,
        resolvers: Resolvers,
        context: &Context,
        frequency: f64,
    ) -> Self {
        let mut counted: HashMap<String, Operator> = HashMap::new();
        let started = Instant::now();
        let servers = configuration
            .servers
            .iter()
            .map(|server| {
                let zone = operator(&server.name, suffixes);
                let next = Operator(u32::try_from(counted.len()).unwrap_or(u32::MAX));
                let counted = zone
                    .clone()
                    .map(|zone| *counted.entry(zone).or_insert(next));
                Server {
                    name: server.name.clone(),
                    operator: zone,
                    counted,
                    standing: Standing::Waiting(started),
                    failures: 0,
                    reason: None,
                }
            })
            .collect();
        let quorum = configuration.quorum(suffixes);
        let (done, finished) = channel();
        Self {
            system: System::new(
                Synchronisation {
                    agreeing_operators: quorum,
                    agreeing_unattributed: configuration.unattributed_quorum(suffixes),
                },
                AlgorithmConfiguration::default(),
                frequency,
            ),
            servers,
            guest: configuration.hypervisor.map(|_| Guest {
                source: None,
                reason: None,
                next: started,
                since: started,
                missed: false,
            }),
            system_timer: None,
            steered: None,
            socket: context.socket.clone(),
            status: context.status.clone(),
            quorum,
            client: Arc::new(client),
            epoch: configuration.epoch,
            resolvers,
            set: false,
            key_exchange: context.key_exchange,
            done,
            finished,
        }
    }

    /// The source identity of the hypervisor's clock: after every server's.
    fn guest_id(&self) -> SourceId {
        SourceId(u32::try_from(self.servers.len()).unwrap_or(u32::MAX))
    }

    /// One round: the key exchanges due started and those done taken in,
    /// the hypervisor read, the timers run, the sockets waited on for at
    /// most `longest`, what came read, and the record written.
    pub fn round(
        &mut self,
        hypervisor: &mut dyn Reads,
        longest: Duration,
        journal: &mut dyn Write,
    ) {
        self.exchanges(journal);
        self.hypervisor(hypervisor, journal);
        self.timers(journal);
        self.waited(longest, journal);
        self.recorded(journal);
    }

    /// Key exchanges started where due, and those done taken in.
    fn exchanges(&mut self, journal: &mut dyn Write) {
        let now = Instant::now();
        for index in 0..self.servers.len() {
            if matches!(self.servers[index].standing, Standing::Waiting(at) if at <= now) {
                self.servers[index].standing = Standing::Exchanging;
                self.exchange(index);
            }
        }
        while let Ok((index, result)) = self.finished.try_recv() {
            match result {
                Ok((agreed, address)) => self.asking(index, agreed, address, journal),
                Err(error) => {
                    let server = &mut self.servers[index];
                    server.failures = server.failures.saturating_add(1);
                    let wait = retry_after(server.failures);
                    say(
                        journal,
                        Priority::Warning,
                        format_args!(
                            "no keys agreed with {}, asked again in {} s: {}",
                            server.name,
                            wait.as_secs(),
                            said(&error)
                        ),
                    );
                    server.reason = Some(said(&error));
                    server.standing = Standing::Waiting(Instant::now() + wait);
                }
            }
        }
    }

    /// The key exchange of server `index`, on a thread of its own.
    fn exchange(&self, index: usize) {
        let name = self.servers[index].name.clone();
        let client = Arc::clone(&self.client);
        let resolvers = self.resolvers.now();
        let port = self.key_exchange;
        let done = self.done.clone();
        let dates = Dates {
            epoch: self.epoch,
            unsynchronised: !self.set,
        };
        std::thread::spawn(move || {
            let result = exchanged(&client, &name, &resolvers, port, dates);
            let _ = done.send((index, result));
        });
    }

    /// Server `index` asked from now on, with what its key exchange agreed,
    /// at `address`.
    fn asking(
        &mut self,
        index: usize,
        agreed: Agreed,
        address: SocketAddr,
        journal: &mut dyn Write,
    ) {
        // An exchange begun before the clock was set, ended after it: its
        // certificate, judged by the image's dates, is judged again, by the
        // clock.
        if agreed.validity != Validity::Current && self.set {
            let server = &mut self.servers[index];
            say(
                journal,
                Priority::Info,
                format_args!(
                    "the clock was set while keys were agreed with {}: they are agreed again, its \
                     certificate judged by the clock",
                    server.name
                ),
            );
            server.reason = Some(UNSET_AGAIN.to_owned());
            server.standing = Standing::Waiting(Instant::now());
            return;
        }
        let socket = match connected(address) {
            Ok(socket) => socket,
            Err(error) => {
                let server = &mut self.servers[index];
                server.failures = server.failures.saturating_add(1);
                server.reason = Some(said(&error));
                server.standing = Standing::Waiting(Instant::now() + retry_after(server.failures));
                return;
            }
        };
        let id = SourceId(u32::try_from(index).unwrap_or(u32::MAX));
        let server = &mut self.servers[index];
        say(
            journal,
            Priority::Info,
            format_args!(
                "keys agreed with {}, {} cookie(s); asking the time at {address}",
                server.name,
                agreed.cookies.len()
            ),
        );
        match agreed.validity {
            Validity::Current => {}
            Validity::Within { window } => say(
                journal,
                Priority::Info,
                format_args!(
                    "{}'s certificate was judged while the clock is not set: counted only for a \
                     time from {} to {} seconds since 1970, and asked again once the clock is set",
                    server.name, window.begins, window.ends
                ),
            ),
            Validity::Lapsed { window } => say(
                journal,
                Priority::Warning,
                format_args!(
                    "{}'s certificate ended after the image's date and before the clock as it \
                     reads, at {} seconds since 1970: taken while the clock is not set, \
                     counted only for a time before that and only where a second operator \
                     agrees, and asked again once the clock is set",
                    server.name, window.ends
                ),
            ),
        }
        server.reason = None;
        let session = NtsSession::new(
            agreed.client_to_server,
            agreed.server_to_client,
            agreed.cookies,
        );
        let (source, actions) = self.system.create_ntp_source(
            id,
            (server.counted, agreed.validity),
            SourceConfiguration::default(),
            address,
            session,
        );
        server.standing = Standing::Asking(Box::new(Asked {
            source,
            socket,
            timer: None,
            sent: NtpTimestamp::default(),
            validity: agreed.validity,
        }));
        self.source_actions(index, actions, journal);
    }

    /// What server `index`'s source asked for, done.
    fn source_actions(
        &mut self,
        index: usize,
        actions: Vec<NtpSourceAction>,
        journal: &mut dyn Write,
    ) {
        let id = SourceId(u32::try_from(index).unwrap_or(u32::MAX));
        for action in actions {
            let Standing::Asking(asked) = &mut self.servers[index].standing else {
                return;
            };
            match action {
                NtpSourceAction::Send(packet) => {
                    asked.sent = wall_clock();
                    if let Err(error) = asked.socket.send(&packet) {
                        self.servers[index].reason = Some(said(&error));
                    }
                }
                NtpSourceAction::SetTimer(after) => asked.timer = Some(Instant::now() + after),
                NtpSourceAction::UpdateSystem(update) => {
                    if update.message.is_some() {
                        self.servers[index].failures = 0;
                    }
                    let actions = self.system.handle_source_update(id, update, wall_clock());
                    self.system_actions(actions, journal);
                }
                NtpSourceAction::Reset => {
                    self.system.handle_source_remove(id);
                    let server = &mut self.servers[index];
                    server.failures = server.failures.saturating_add(1);
                    server.reason = Some("its cookies or its answers ran out".to_owned());
                    server.standing =
                        Standing::Waiting(Instant::now() + retry_after(server.failures));
                }
                NtpSourceAction::Demobilise => {
                    self.system.handle_source_remove(id);
                    let server = &mut self.servers[index];
                    say(
                        journal,
                        Priority::Warning,
                        format_args!(
                            "{} refused this client, and is left alone for an hour",
                            server.name
                        ),
                    );
                    server.reason = Some("it refused this client".to_owned());
                    server.standing = Standing::Waiting(Instant::now() + REFUSED_FOR);
                }
            }
        }
    }

    /// What the system asked for, done. A step not taken, or taken for all
    /// this process knows, takes the rest of its word with it -- the error
    /// estimates and the leap that assumed it, and the sources' news of it
    /// -- and the kernel is told the clock is unsynchronised. A step not
    /// taken the system puts back; one in doubt, or a frequency the kernel
    /// may not run at, it neither puts back nor builds on, but measures the
    /// clock afresh. Error estimates and a leap state not taken are told
    /// again with the controller's next word; the kernel grows its maximum
    /// error by itself meanwhile.
    fn system_actions(&mut self, actions: Vec<SystemAction>, journal: &mut dyn Write) {
        let mut halted = None;
        for action in actions {
            match action {
                SystemAction::Clock(_)
                | SystemAction::UpdateSources(KalmanControllerMessage::Step { .. })
                    if halted.is_some() => {}
                SystemAction::Clock(action) => {
                    let outcome = self.steer(steered::request(action), journal);
                    if outcome.sets_the_clock(action) {
                        self.clock_set(journal);
                    }
                    halted = match (action, outcome) {
                        (_, Outcome::Made)
                        | (ClockAction::ErrorEstimates { .. } | ClockAction::Leap(_), _) => None,
                        (ClockAction::Step(step), Outcome::NotMade | Outcome::Refused(_)) => {
                            Some(Halt::Refused(step))
                        }
                        (ClockAction::Step(_) | ClockAction::Frequency(_), _) => {
                            Some(Halt::InDoubt)
                        }
                    };
                }
                SystemAction::UpdateSources(message) => self.sources_told(&message),
                SystemAction::SetTimer(after) => self.system_timer = Some(Instant::now() + after),
            }
        }
        match halted {
            None => return,
            Some(Halt::Refused(step)) => self.system.handle_step_refused(step),
            Some(Halt::InDoubt) => {
                let restart = self.system.handle_step_unknown();
                self.system_actions(restart, journal);
            }
        }
        self.steer(Request::Leap(Leap::Unsynchronised), journal);
    }

    /// The clock set since the machine booted: from now on the controller
    /// slews alone, and every server whose keys were agreed while the clock
    /// was not set is asked for keys again -- its certificate judged now by
    /// a clock that is set, where an ended certificate is ended, however
    /// it was taken before (decision 0207). An exchange still under way
    /// is judged again as it ends ([`Self::asking`]).
    fn clock_set(&mut self, journal: &mut dyn Write) {
        self.set = true;
        self.system.handle_clock_set();
        let now = Instant::now();
        for (index, server) in self.servers.iter_mut().enumerate() {
            if !matches!(&server.standing, Standing::Asking(asked) if asked.validity != Validity::Current)
            {
                continue;
            }
            self.system
                .handle_source_remove(SourceId(u32::try_from(index).unwrap_or(u32::MAX)));
            say(
                journal,
                Priority::Info,
                format_args!(
                    "the clock is set: keys are agreed with {} again, its certificate judged by \
                     the clock",
                    server.name
                ),
            );
            server.reason = Some(UNSET_AGAIN.to_owned());
            server.standing = Standing::Waiting(now);
        }
    }

    /// Whether the clock was set before this process started, as the
    /// kernel's mark says it before the process marks the clock
    /// unsynchronised itself -- `marked`, the kernel's state: a process
    /// started again on a machine whose clock was set finds it set, as the
    /// steerer does, and steps nothing and takes no lapsed certificate. A
    /// kernel that will not say counts as set: the strict side.
    pub fn found(&mut self, marked: Result<(bool, i64), Errno>, journal: &mut dyn Write) {
        if marked.is_ok_and(|(unsynchronised, _)| unsynchronised) {
            return;
        }
        say(
            journal,
            Priority::Info,
            "the clock was set before this process started: it is slewed, never stepped",
        );
        self.clock_set(journal);
    }

    /// The controller's `message` passed to every source.
    fn sources_told(&mut self, message: &KalmanControllerMessage) {
        for server in &mut self.servers {
            if let Standing::Asking(asked) = &mut server.standing {
                asked.source.handle_system_update(message);
            }
        }
        if let Some(source) = self.guest.as_mut().and_then(|guest| guest.source.as_mut()) {
            source.handle_system_update(message);
        }
    }

    /// `request` asked of the steerer, the connection made again where it
    /// was lost; what came of it.
    pub fn steer(&mut self, request: Request, journal: &mut dyn Write) -> Outcome {
        let asked = |mut steered: Steered| {
            let answer = steered.ask(request);
            (steered, answer)
        };
        let answered = match self.steered.take().map(asked) {
            // None kept, or one the steerer has closed since -- it was
            // restarted, and the request was never sent: asked on a new
            // connection.
            None | Some((_, Err(steered::Error::Unsent(_)))) => {
                Steered::connect(&self.socket).map(asked)
            }
            Some(kept) => Ok(kept),
        };
        match answered {
            Ok((steered, Ok(_))) => {
                self.steered = Some(steered);
                Outcome::Made
            }
            // A refusal keeps the connection; any failure lets it go, and
            // the next request makes it again.
            Ok((steered, Err(error @ steered::Error::Refused { source, .. }))) => {
                say(journal, Priority::Warning, said(&error));
                self.steered = Some(steered);
                Outcome::Refused(source)
            }
            Ok((_, Err(error))) if error.in_doubt() => {
                say(
                    journal,
                    Priority::Error,
                    format_args!("{request} may have been made: {}", said(&error)),
                );
                Outcome::InDoubt
            }
            // No steerer to connect to, or a new connection it closed before
            // the request was sent: not asked.
            Ok((_, Err(error))) | Err(error) => {
                say(
                    journal,
                    Priority::Error,
                    format_args!("{request} could not be asked: {}", said(&error)),
                );
                Outcome::NotMade
            }
        }
    }

    /// The hypervisor's clock read when due: its source made at its first
    /// reading, its absence said once udev had time enough to name it.
    fn hypervisor(&mut self, clock: &mut dyn Reads, journal: &mut dyn Write) {
        let guest_id = self.guest_id();
        let Some(guest) = self.guest.as_mut() else {
            return;
        };
        let now = Instant::now();
        if guest.next > now {
            return;
        }
        guest.next = now + HYPERVISOR_EVERY;
        let reading = match clock.read() {
            Ok(reading) => reading,
            Err(error @ Unread::Unnamed(_)) => {
                guest.reason = Some(said(&error));
                if !guest.missed && now.duration_since(guest.since) >= HYPERVISOR_PATIENCE {
                    guest.missed = true;
                    say(
                        journal,
                        Priority::Warning,
                        format_args!(
                            "the hypervisor's clock is not there, and the clock is kept from its \
                             servers alone: {}",
                            said(&error)
                        ),
                    );
                }
                return;
            }
            // Said once for each reason, not each second it lasts.
            Err(error @ Unread::Refused(_)) => {
                let reason = said(&error);
                if guest.reason.as_deref() != Some(reason.as_str()) {
                    say(
                        journal,
                        Priority::Warning,
                        format_args!("the hypervisor's clock could not be read: {reason}"),
                    );
                }
                guest.reason = Some(reason);
                return;
            }
        };
        guest.reason = None;
        let system = &mut self.system;
        let source = guest.source.get_or_insert_with(|| {
            system.create_hypervisor_source(
                guest_id,
                SourceConfiguration::default(),
                HYPERVISOR_NOISE,
                HYPERVISOR_ACCURACY,
            )
        });
        let update = source.handle_measurement(measurement(reading));
        let actions =
            self.system
                .handle_one_way_source_update(guest_id, update, timestamp(reading.at));
        self.system_actions(actions, journal);
    }

    /// Every timer that ran out, run.
    fn timers(&mut self, journal: &mut dyn Write) {
        let now = Instant::now();
        for index in 0..self.servers.len() {
            let Standing::Asking(asked) = &mut self.servers[index].standing else {
                continue;
            };
            if asked.timer.is_none_or(|timer| timer > now) {
                continue;
            }
            asked.timer = None;
            let polled = asked.source.handle_timer(NtpInstant::now());
            self.polled(index, polled, journal);
        }
        if self.system_timer.is_some_and(|timer| timer <= now) {
            self.system_timer = None;
            let actions = self.system.handle_timer(wall_clock());
            self.system_actions(actions, journal);
        }
    }

    /// What server `index`'s source made of its timer, done -- or, where it
    /// could not seal a request or draw its randomness, the session given
    /// up, as the remedy of every fault of a session is a new one.
    fn polled(
        &mut self,
        index: usize,
        polled: Result<Vec<NtpSourceAction>, atomos_ntp::packet::Error>,
        journal: &mut dyn Write,
    ) {
        match polled {
            Ok(actions) => self.source_actions(index, actions, journal),
            Err(error) => {
                say(
                    journal,
                    Priority::Warning,
                    format_args!(
                        "no request could be made of {}: {}",
                        self.servers[index].name,
                        said(&error)
                    ),
                );
                self.source_actions(index, vec![NtpSourceAction::Reset], journal);
                self.servers[index].reason = Some(said(&error));
            }
        }
    }

    /// The sockets waited on until the next timer, or `longest`, and what
    /// came on them read.
    fn waited(&mut self, longest: Duration, journal: &mut dyn Write) {
        let now = Instant::now();
        let mut until = now + longest;
        for server in &self.servers {
            match &server.standing {
                Standing::Asking(asked) => until = until.min(asked.timer.unwrap_or(until)),
                Standing::Waiting(at) => until = until.min(*at),
                Standing::Exchanging => until = until.min(now + EXCHANGES_LOOKED_AT_EVERY),
            }
        }
        if let Some(timer) = self.system_timer {
            until = until.min(timer);
        }
        if let Some(guest) = &self.guest {
            until = until.min(guest.next);
        }
        let (asking, ready): (Vec<usize>, _) = {
            let (asking, mut descriptors): (Vec<usize>, Vec<PollFd<'_>>) = self
                .servers
                .iter()
                .enumerate()
                .filter_map(|(index, server)| match &server.standing {
                    Standing::Asking(asked) => {
                        Some((index, PollFd::new(&asked.socket, PollFlags::IN)))
                    }
                    _ => None,
                })
                .unzip();
            let wait = until.saturating_duration_since(now);
            let timeout = Timespec {
                tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(wait.subsec_nanos()),
            };
            let ready = poll(&mut descriptors, Some(&timeout)).map(|_| {
                descriptors
                    .iter()
                    .map(|descriptor| !descriptor.revents().is_empty())
                    .collect()
            });
            (asking, ready)
        };
        self.read(&asking, ready, journal);
    }

    /// What came on the sockets of the servers `asking` that `ready` says
    /// have something, read -- nothing where `poll(2)` failed, which it
    /// does only when a signal came or the kernel had no memory for it: the
    /// next round waits again.
    fn read(&mut self, asking: &[usize], ready: Result<Vec<bool>, Errno>, journal: &mut dyn Write) {
        let ready = match ready {
            Ok(ready) => ready,
            Err(error) => {
                say(
                    journal,
                    Priority::Warning,
                    format_args!(
                        "the servers' sockets could not be waited on: {}",
                        said(&error)
                    ),
                );
                return;
            }
        };
        for (index, ready) in asking.iter().zip(ready) {
            if ready {
                self.received(*index, journal);
            }
        }
    }

    /// What came on server `index`'s socket, read and handed to its source.
    fn received(&mut self, index: usize, journal: &mut dyn Write) {
        let Standing::Asking(asked) = &mut self.servers[index].standing else {
            return;
        };
        let mut datagram = [0_u8; LONGEST_ANSWER];
        let Ok(received) = recvmsg(
            &asked.socket,
            &mut datagram,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC,
        ) else {
            return;
        };
        if received.came > received.length {
            return;
        }
        let arrived = received.time.map_or_else(wall_clock, timestamp);
        let actions = asked.source.handle_incoming(
            &datagram[..received.length],
            NtpInstant::now(),
            asked.sent,
            arrived,
        );
        self.source_actions(index, actions, journal);
    }

    /// The status record, as the system and every source stand.
    #[must_use]
    pub fn status(&self) -> Status {
        let used = self.system.used_sources();
        let snapshot = self.system.system_snapshot();
        let mut sources: Vec<status::Source> = self
            .servers
            .iter()
            .enumerate()
            .map(|(index, server)| {
                let id = SourceId(u32::try_from(index).unwrap_or(u32::MAX));
                let (state, offset, uncertainty) = match &server.standing {
                    Standing::Asking(asked) => {
                        let observed = asked.source.observe();
                        (
                            standing(observed.unanswered_polls, used.contains(&id)),
                            Some(nanoseconds(observed.timedata.offset)),
                            Some(nanoseconds(observed.timedata.uncertainty)),
                        )
                    }
                    _ => (State::Unreached, None, None),
                };
                status::Source {
                    name: server.name.clone(),
                    operator: server.operator.clone(),
                    state,
                    offset,
                    uncertainty,
                    reason: server.reason.clone(),
                }
            })
            .collect();
        if let Some(guest) = &self.guest {
            let guest_id = self.guest_id();
            let observed = guest.source.as_ref().map(OneWaySource::observe);
            sources.push(status::Source {
                name: "hypervisor".to_owned(),
                operator: Some("kvm".to_owned()),
                state: match observed {
                    Some(_) if used.contains(&guest_id) => State::Agreeing,
                    Some(_) => State::Outvoted,
                    None => State::Unreached,
                },
                offset: observed.map(|observed| nanoseconds(observed.offset)),
                uncertainty: observed.map(|observed| nanoseconds(observed.uncertainty)),
                reason: guest.reason.clone(),
            });
        }
        let first = used.first().and_then(|first| {
            sources
                .get(usize::try_from(first.0).unwrap_or(usize::MAX))
                .and_then(|source| source.offset)
        });
        Status {
            synchronised: snapshot.synchronised,
            offset: first,
            uncertainty: snapshot
                .synchronised
                .then(|| nanoseconds(snapshot.time_snapshot.root_dispersion(wall_clock()))),
            quorum: self.quorum,
            sources,
        }
    }

    /// The status record written beside itself, then renamed over it --
    /// everyone's to read (0644), whatever the unit's `UMask=`, as
    /// `atomos-time status` is asked by the claims and by `atomos-node`
    /// under accounts of their own, and it holds nothing secret.
    fn recorded(&self, journal: &mut dyn Write) {
        let beside = self.status.with_extension("new");
        let written = std::fs::write(&beside, self.status().written())
            .and_then(|()| {
                std::fs::set_permissions(&beside, std::fs::Permissions::from_mode(0o644))
            })
            .and_then(|()| std::fs::rename(&beside, &self.status));
        if let Err(error) = written {
            say(
                journal,
                Priority::Warning,
                format_args!(
                    "the status record {}: {}",
                    self.status.display(),
                    said(&error)
                ),
            );
        }
    }
}

/// Where a server asked stands, by how many requests in a row it left
/// unanswered and whether the selection `used` it: eight unanswered is
/// unreached, whatever its last answer still counts for.
const fn standing(unanswered: u32, used: bool) -> State {
    if unanswered >= 8 {
        State::Unreached
    } else if used {
        State::Agreeing
    } else {
        State::Outvoted
    }
}

/// A reading of the hypervisor's clock, as a measurement of a clock read
/// directly: of stratum nought, a reference clock.
fn measurement(reading: Reading) -> Measurement<()> {
    Measurement {
        delay: (),
        offset: NtpDuration::from_seconds(seconds(reading.offset)),
        localtime: timestamp(reading.at),
        monotime: NtpInstant::now(),
        stratum: 0,
        root_delay: NtpDuration::ZERO,
        root_dispersion: NtpDuration::from_seconds(seconds(reading.uncertainty)),
        // It carries no word of leap seconds, and casts no vote on them.
        leap: NtpLeapIndicator::Unknown,
        precision: -20,
    }
}

/// `nanoseconds` as seconds.
fn seconds(nanoseconds: i64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "an offset of more than 2^53 ns, 104 days, needs no nanosecond"
    )]
    let seconds = nanoseconds as f64 / 1e9;
    seconds
}

/// `duration` in whole nanoseconds.
fn nanoseconds(duration: NtpDuration) -> i64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a float cast to an integer saturates in Rust, which is what is wanted"
    )]
    let nanoseconds = (duration.to_seconds() * 1e9).round() as i64;
    nanoseconds
}

/// A UDP socket connected to `address`, its datagrams' arrival timed by the
/// kernel.
fn connected(address: SocketAddr) -> Result<UdpSocket, std::io::Error> {
    let local: SocketAddr = if address.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local)?;
    socket.connect(address)?;
    sockopt::set_socket_timestampns(&socket, true).map_err(std::io::Error::from)?;
    Ok(socket)
}

/// The key exchange with `name` on `port`: its addresses asked of
/// `resolvers`, each tried in turn, and the NTP server's address it
/// agreed.
///
/// # Errors
///
/// [`Unexchanged`]: no address, or none that agreed keys -- the last one's
/// reason.
pub fn exchanged(
    client: &NtsClient,
    name: &str,
    resolvers: &[SocketAddr],
    port: u16,
    dates: Dates,
) -> Result<(Agreed, SocketAddr), Unexchanged> {
    let mut identifiers =
        || atomos_cryptography::random::public_array::<2>().map_or(0, u16::from_be_bytes);
    let resolve = |name: &str, identifiers: &mut dyn FnMut() -> u16| {
        lookup::addresses(name, resolvers, RESOLVED_WITHIN, identifiers).map_err(|source| {
            Unexchanged::Unresolved {
                name: name.to_owned(),
                source,
            }
        })
    };
    let mut last = Unexchanged::Unresolved {
        name: name.to_owned(),
        source: lookup::Error::Addressless {
            name: name.to_owned(),
        },
    };
    for address in resolve(name, &mut identifiers)? {
        let at = SocketAddr::new(address, port);
        match key_exchange::exchange(client, name, at, dates, EXCHANGED_WITHIN) {
            Ok(agreed) => {
                // A name always has an address where it resolves at all.
                let host: IpAddr = if agreed.server == name {
                    address
                } else {
                    let found = resolve(&agreed.server, &mut identifiers)?;
                    found.first().copied().unwrap_or(address)
                };
                let port = agreed.port;
                return Ok((agreed, SocketAddr::new(host, port)));
            }
            Err(error) => last = Unexchanged::Exchange(error),
        }
    }
    Err(last)
}

/// The kernel's frequency correction now, as a fraction.
#[must_use]
pub fn frequency() -> f64 {
    clock_adjtime(&Timex::READ).map_or(0.0, |(_, read)| {
        #[expect(
            clippy::cast_precision_loss,
            reason = "the kernel's frequency is at most 500 ppm times 2^16, far inside an f64"
        )]
        let scaled = read.freq as f64;
        scaled / 65_536.0 / 1e6
    })
}

/// `atomos-time synchronise`: the clock kept, a round after another while
/// `going_on` says so -- for ever, on the machine -- over `client`, the
/// key exchange's TLS client as the machine's store made it
/// ([`NtsClient::machine`]), the hypervisor's clock read through
/// `hypervisor` where the configuration says there is one.
pub fn synchronise(
    context: &Context,
    client: Result<NtsClient, atomos_cryptography::tls::Error>,
    hypervisor: &mut dyn Reads,
    journal: &mut dyn Write,
    going_on: &mut dyn FnMut() -> bool,
) -> ExitCode {
    let configuration = match crate::program::configuration(&context.configuration) {
        Ok(configuration) => configuration,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return ExitCode::FAILURE;
        }
    };
    let suffixes = match crate::program::suffixes(&context.suffixes) {
        Ok(suffixes) => suffixes,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return ExitCode::FAILURE;
        }
    };
    let client = match client {
        Ok(client) => client,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return ExitCode::FAILURE;
        }
    };
    let mut synchroniser = Synchroniser::new(
        &configuration,
        &suffixes,
        client,
        Resolvers::of(context.resolvers.clone()),
        context,
        frequency(),
    );
    // Whether the clock was set before, read before this process marks it
    // unsynchronised; then the kernel's own discipline gives way to the
    // controller's, and the clock counts as unsynchronised until the
    // quorum holds.
    synchroniser.found(crate::kernel::synchronisation(), journal);
    synchroniser.steer(Request::Release, journal);
    synchroniser.steer(Request::Leap(Leap::Unsynchronised), journal);
    say(
        journal,
        Priority::Info,
        format_args!(
            "keeping the clock from {} server(s), {} known operator(s) and {} of none known to \
             agree{}",
            configuration.servers.len(),
            synchroniser.quorum,
            configuration.unattributed_quorum(&suffixes),
            if configuration.hypervisor.is_some() {
                ", and the hypervisor's clock"
            } else {
                ""
            }
        ),
    );
    // The record written before the first round: a machine with nothing
    // to keep the clock by -- no server it reaches, no hypervisor's clock
    // -- waits a whole round's longest before it writes it again, and what
    // asks meanwhile (`atomos-time status`, the claims) finds the state.
    synchroniser.recorded(journal);
    while going_on() {
        synchroniser.round(hypervisor, LAST_RETRY, journal);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use atomos_cryptography::nts::{Algorithm, Key};
    use atomos_cryptography::tls::{
        NtsClient, Server as TlsServer, Uninterrupted, Validity, Window,
    };
    use atomos_ntp::algorithm::kalman::KalmanControllerMessage;
    use atomos_ntp::identifiers::ReferenceId;
    use atomos_ntp::packet::{self, Answer, NtpLeapIndicator};
    use atomos_ntp::source::NtpSourceAction;
    use atomos_ntp::system::SystemAction;
    use atomos_ntp::time::{NtpDuration, NtpTimestamp};
    use atomos_publicsuffix::SuffixList;
    use atomos_syscall::net::{
        AddressFamily, RecvFlags, Shutdown, SocketAddrUnix, SocketType, accept, bind, listen, recv,
        send, shutdown, socket,
    };
    use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{
        EXCHANGES_LOOKED_AT_EVERY, FIRST_RETRY, HYPERVISOR_PATIENCE, LAST_RETRY, Outcome,
        REFUSED_FOR, Standing, Synchroniser, UNSET_AGAIN, measurement, nanoseconds, retry_after,
        seconds, standing, synchronise, timestamp,
    };
    use crate::configuration::{Configuration, Hypervisor, Server};
    use crate::hypervisor::{Reading, Reads, Unread};
    use crate::key_exchange::Agreed;
    use crate::program::{self, Context};
    use crate::status::{State, Status};
    use crate::steering::{Bounds, Change, Kernel, Leap, Moment, Refusal, Reply, Request, Steerer};

    /// Nanoseconds in a second.
    const NANOSECONDS: i64 = 1_000_000_000;

    /// The image's date the tests' steerer is bounded by, 2026-12-01: before
    /// the model's wall clock, whose horizon is after it.
    const EPOCH: i64 = 1_796_083_200;

    fn configuration(names: &[&str], hypervisor: bool) -> Configuration {
        Configuration {
            servers: names
                .iter()
                .map(|name| Server {
                    name: (*name).to_owned(),
                    nearby: false,
                })
                .collect(),
            hypervisor: hypervisor.then_some(Hypervisor::Kvm),
            epoch: 0,
        }
    }

    /// The places in `directory` -- one under the system's temporary
    /// directory, as the synchroniser connects to the steerer's socket by
    /// its path, which a socket's address holds 108 bytes of (§5d rule
    /// 31) -- and key exchanges asked on port 1, where nothing of the
    /// loopback listens.
    fn context(directory: &Path) -> Context {
        Context {
            configuration: directory.join("time.yaml"),
            status: directory.join("status"),
            socket: directory.join("steer"),
            resolvers: directory.join("resolv.conf"),
            suffixes: PathBuf::from(atomos_publicsuffix::DEBIAN),
            key_exchange: 1,
        }
    }

    /// Debian's Public Suffix List, as the build machine and an image
    /// have it.
    fn debian_suffixes() -> SuffixList {
        program::suffixes(Path::new(atomos_publicsuffix::DEBIAN))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn client() -> NtsClient {
        let server = TlsServer::self_certified("localhost").expect("a server");
        NtsClient::trusting_only(server.certificate().as_bytes()).expect("a client")
    }

    fn synchroniser(names: &[&str], hypervisor: bool, directory: &Path) -> Synchroniser {
        Synchroniser::new(
            &configuration(names, hypervisor),
            &debian_suffixes(),
            client(),
            super::Resolvers::of(directory.join("resolv.conf")),
            &context(directory),
            0.0,
        )
    }

    fn said(journal: &[u8]) -> String {
        String::from_utf8(journal.to_vec()).expect("text")
    }

    /// The kernel as a model, whose wall clock is `behind` the true time
    /// by what the shared cell says: a step takes it off. It is `marked`
    /// synchronised where a steerer before this one set it.
    #[derive(Debug)]
    struct Model {
        behind: Arc<Mutex<i64>>,
        changes: Vec<Change>,
        marked: bool,
    }

    impl Kernel for Model {
        fn now(&mut self) -> Result<Moment, i32> {
            Ok(Moment {
                seconds: 1_800_000_000,
                nanoseconds: 0,
            })
        }

        fn marked_synchronised(&mut self) -> Result<bool, i32> {
            Ok(self.marked)
        }

        fn change(&mut self, change: Change) -> Result<(), i32> {
            if let Change::Step(step) = change {
                *self.behind.lock().expect("the cell") -= step;
            }
            self.changes.push(change);
            Ok(())
        }
    }

    /// `work` done while a steerer over [`Model`], bounded by `epoch`,
    /// answers on the socket in `directory`; what it came to, what the
    /// kernel was asked, and what the steerer said. `work` must let go of
    /// its connection before it ends: the steerer ends with its last.
    fn steering<T>(
        directory: &Path,
        (behind, epoch): (&Arc<Mutex<i64>>, i64),
        work: impl FnOnce() -> T + Send,
    ) -> (T, Vec<Change>, String)
    where
        T: Send,
    {
        steering_marked(directory, (behind, epoch, false), work)
    }

    /// [`steering`], over a kernel that marks the clock synchronised
    /// where `marked` says: a steerer started over a clock set before.
    fn steering_marked<T>(
        directory: &Path,
        (behind, epoch, marked): (&Arc<Mutex<i64>>, i64, bool),
        work: impl FnOnce() -> T + Send,
    ) -> (T, Vec<Change>, String)
    where
        T: Send,
    {
        let path = directory.join("steer");
        let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
        listen(&listener, 4).expect("listening");
        let owner = program::owner(&path).expect("the owner");
        let mut steerer = Steerer::new(
            Model {
                behind: Arc::clone(behind),
                changes: Vec::new(),
                marked,
            },
            Bounds::of_the_image(epoch),
        );
        let mut journal = Vec::new();
        let done = std::thread::scope(|scope| {
            let answering =
                scope.spawn(|| program::steer(&listener, owner, &mut steerer, &mut journal));
            // The steerer ended whatever `work` came to, so that a failing
            // test fails rather than waits on it for ever.
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
            shutdown(&listener, Shutdown::Both).expect("shut");
            assert_eq!(
                answering.join().expect("the steerer ends"),
                ExitCode::FAILURE
            );
            done.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        });
        (done, steerer.kernel().changes.clone(), said(&journal))
    }

    /// The hypervisor's clock as a test has it: the readings prepared, in
    /// turn.
    struct Prepared(VecDeque<Result<Reading, Unread>>);

    impl Reads for Prepared {
        fn read(&mut self) -> Result<Reading, Unread> {
            self.0.pop_front().expect("a reading prepared")
        }
    }

    /// A hypervisor whose clock is ahead of the model's wall clock by what
    /// the shared cell says, read each time a second later.
    struct Ahead {
        behind: Arc<Mutex<i64>>,
        second: i64,
    }

    impl Reads for Ahead {
        fn read(&mut self) -> Result<Reading, Unread> {
            self.second += 1;
            Ok(Reading {
                offset: *self.behind.lock().expect("the cell"),
                uncertainty: 0,
                at: Timespec {
                    tv_sec: 1_800_000_000 + self.second,
                    tv_nsec: 0,
                },
            })
        }
    }

    fn unnamed() -> Unread {
        Unread::Unnamed(std::io::Error::from(std::io::ErrorKind::NotFound))
    }

    /// The hypervisor's clock due at once.
    fn due(synchroniser: &mut Synchroniser) {
        synchroniser.guest.as_mut().expect("a guest").next = Instant::now();
    }

    #[test]
    fn a_timestamp_counts_the_seconds_from_1900_within_its_era() {
        let at = |tv_sec, tv_nsec| Timespec { tv_sec, tv_nsec };
        assert_eq!(
            timestamp(at(0, 5)),
            NtpTimestamp::from_seconds_nanoseconds(2_208_988_800, 5)
        );
        // The era turns over in 2036.
        assert_eq!(
            timestamp(at((1 << 32) - 2_208_988_800 + 7, 0)),
            NtpTimestamp::from_seconds_nanoseconds(7, 0)
        );
    }

    #[test]
    fn a_failed_key_exchange_is_asked_again_after_a_wait_that_doubles() {
        assert_eq!(retry_after(0), FIRST_RETRY);
        assert_eq!(retry_after(1), FIRST_RETRY);
        assert_eq!(retry_after(2), FIRST_RETRY * 2);
        assert_eq!(retry_after(4), FIRST_RETRY * 8);
        assert_eq!(retry_after(9), LAST_RETRY);
        assert_eq!(retry_after(u32::MAX), LAST_RETRY);
    }

    #[test]
    fn a_server_asked_agrees_where_used_is_outvoted_where_not_and_unreached_after_eight() {
        assert_eq!(standing(0, true), State::Agreeing);
        assert_eq!(standing(7, true), State::Agreeing);
        assert_eq!(standing(0, false), State::Outvoted);
        assert_eq!(standing(7, false), State::Outvoted);
        assert_eq!(standing(8, true), State::Unreached);
        assert_eq!(standing(8, false), State::Unreached);
        assert_eq!(standing(u32::MAX, true), State::Unreached);
    }

    #[test]
    fn offsets_convert_between_seconds_and_nanoseconds() {
        assert!((seconds(1_500_000_000) - 1.5).abs() < f64::EPSILON);
        assert_eq!(nanoseconds(NtpDuration::from_seconds(-0.25)), -250_000_000);
        assert_eq!(nanoseconds(NtpDuration::ZERO), 0);
    }

    #[test]
    fn a_reading_of_the_hypervisor_is_a_measurement_of_a_reference_clock() {
        let at = Timespec {
            tv_sec: 1_800_000_000,
            tv_nsec: 0,
        };
        let measured = measurement(Reading {
            offset: 2 * NANOSECONDS,
            uncertainty: 500,
            at,
        });
        assert_eq!(measured.stratum, 0);
        assert_eq!(measured.localtime, timestamp(at));
        assert_eq!(measured.leap, NtpLeapIndicator::Unknown);
        assert!((measured.offset.to_seconds() - 2.0).abs() < 1e-9);
        assert!((measured.root_dispersion.to_seconds() - 5e-7).abs() < 1e-9);
        assert_eq!(measured.root_delay, NtpDuration::ZERO);
    }

    #[test]
    fn the_kernel_s_frequency_is_read_within_its_limits() {
        assert!(super::frequency().abs() <= 500e-6);
    }

    #[test]
    fn the_hypervisor_s_clock_alone_steps_the_clock_and_synchronises_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Vec::new();
        let ((first, last, rounds), changes, _) =
            steering(directory.path(), (&behind, EPOCH), || {
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
                let first = synchroniser.status();
                let mut rounds = 1;
                while !synchroniser.status().synchronised && rounds < 64 {
                    due(&mut synchroniser);
                    synchroniser.hypervisor(&mut hypervisor, &mut journal);
                    rounds += 1;
                }
                (first, synchroniser.status(), rounds)
            });
        // Its first reading is the source's alone, not yet trusted: the
        // clock is unsynchronised, the offset recorded.
        assert!(!first.synchronised);
        assert_eq!(first.sources[0].name, "hypervisor");
        assert_eq!(first.sources[0].state, State::Outvoted);
        assert_eq!(first.sources[0].offset, Some(3 * NANOSECONDS));
        // A few readings on, the clock was stepped by the three seconds it
        // was behind, once, and is synchronised with nothing left to take.
        assert!(rounds < 64, "{rounds} readings");
        assert!(last.synchronised, "{last:?}");
        assert_eq!(last.sources[0].state, State::Agreeing);
        assert_eq!(last.offset, Some(0));
        assert_eq!(*behind.lock().expect("the cell"), 0);
        assert_eq!(changes[0], Change::Step(3 * NANOSECONDS));
        assert_eq!(
            changes
                .iter()
                .filter(|change| matches!(change, Change::Step(_)))
                .count(),
            1
        );
        assert!(changes.contains(&Change::Status(Leap::None)), "{changes:?}");
        assert_eq!(said(&journal), "");
    }

    #[test]
    fn a_step_the_steerer_refuses_leaves_the_clock_unsynchronised() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Vec::new();
        // An epoch past the model's wall clock: every step lands before it.
        let (status, changes, steerer) =
            steering(directory.path(), (&behind, 1_900_000_000), || {
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                for _ in 0..16 {
                    due(&mut synchroniser);
                    synchroniser.hypervisor(&mut hypervisor, &mut journal);
                }
                synchroniser.status()
            });
        // Asked, refused, and nothing of what assumed it said to the
        // kernel but that the clock is unsynchronised.
        assert!(
            steerer.contains("refused a step of 3000000000 ns"),
            "{steerer}"
        );
        assert!(
            changes
                .iter()
                .all(|change| *change == Change::Status(Leap::Unsynchronised)),
            "{changes:?}"
        );
        assert_ne!(changes.len(), 0);
        assert!(!status.synchronised, "{status:?}");
        // The estimate still sees the clock three seconds behind.
        let offset = status.sources[0].offset.expect("an offset");
        assert!(
            (offset - 3 * NANOSECONDS).abs() < NANOSECONDS / 100,
            "{offset} ns"
        );
        assert!(
            said(&journal).contains("<4>atomos-time: "),
            "{}",
            said(&journal)
        );
    }

    #[test]
    fn a_clock_set_before_is_slewed_once_the_steerer_refuses_its_step() {
        // The steerer finds the clock set by one before it -- the kernel
        // marks it synchronised -- and the synchroniser, started afresh,
        // finds the clock three seconds behind the hypervisor's: its step
        // is refused for a clock already set, and from then on it slews.
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Vec::new();
        let (status, changes, steerer) =
            steering_marked(directory.path(), (&behind, EPOCH, true), || {
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                for _ in 0..24 {
                    due(&mut synchroniser);
                    synchroniser.hypervisor(&mut hypervisor, &mut journal);
                }
                synchroniser.status()
            });
        // One step asked, and refused for what it is: none made.
        assert_eq!(
            steerer.matches("refused a step of 3000000000 ns").count(),
            1,
            "{steerer}"
        );
        assert!(steerer.contains("slewed and never stepped"), "{steerer}");
        assert!(
            !changes
                .iter()
                .any(|change| matches!(change, Change::Step(_))),
            "{changes:?}"
        );
        assert_eq!(*behind.lock().expect("the cell"), 3 * NANOSECONDS);
        // The clock slewed forward instead, at the controller's largest
        // slew, 200 parts per million, and the kernel told how far it is
        // still off: three seconds, more than `wait` takes for synchronised.
        assert!(
            changes
                .iter()
                .any(|change| matches!(change, Change::Frequency(fraction) if *fraction > 150e-6)),
            "{changes:?}"
        );
        assert!(
            changes.iter().any(|change| matches!(
                change,
                Change::Errors { maximum, .. } if *maximum >= 3_000_000
            )),
            "{changes:?}"
        );
        assert!(status.sources[0].offset.is_some(), "{status:?}");
    }

    /// The hypervisor's clock `behind` nanoseconds ahead of a steerer that
    /// answers every request as made but the first `unanswered` one: read,
    /// and its connection closed unanswered. The status once that request
    /// was asked, what the steerer heard, and the journal.
    fn unanswered(behind: i64, unanswered: fn(&Request) -> bool) -> (Status, Vec<Request>, String) {
        let directory = tempfile::tempdir().expect("a directory");
        let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        let path = directory.path().join("steer");
        bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
        listen(&listener, 4).expect("listening");
        let behind = Arc::new(Mutex::new(behind));
        let mut journal = Vec::new();
        let (status, heard) = std::thread::scope(|scope| {
            let answering = scope.spawn(|| {
                let mut heard: Vec<Request> = Vec::new();
                while let Ok(connection) = accept(&listener) {
                    let mut message = [0_u8; 32];
                    while let Ok((put, 1..)) = recv(&connection, &mut message, RecvFlags::empty()) {
                        let request = Request::read(&message[..put]).expect("a request");
                        let first = unanswered(&request) && !heard.iter().any(unanswered);
                        heard.push(request);
                        if first {
                            break;
                        }
                        let made = Reply::Applied(Moment {
                            seconds: 1_800_000_000,
                            nanoseconds: 0,
                        });
                        send(&connection, &made.written()).expect("answered");
                    }
                }
                heard
            });
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            for _ in 0..64 {
                if said(&journal).contains("may have been made") {
                    break;
                }
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
            }
            let status = synchroniser.status();
            drop(synchroniser);
            shutdown(&listener, Shutdown::Both).expect("shut");
            (status, answering.join().expect("the steerer ends"))
        });
        (status, heard, said(&journal))
    }

    /// What `heard` holds after the first request `which` picks.
    fn after(heard: &[Request], which: fn(&Request) -> bool) -> Option<&Request> {
        let at = heard.iter().position(which).expect("asked");
        heard.get(at + 1)
    }

    #[test]
    fn a_step_the_steerer_never_answers_is_neither_undone_nor_built_on() {
        let step = |request: &Request| matches!(request, Request::Step(_));
        let (status, heard, journal) = unanswered(3 * NANOSECONDS, step);
        assert!(
            journal.contains("<3>atomos-time: a step of 3000000000 ns may have been made: "),
            "{journal}"
        );
        // Nothing that assumed the step followed it, but that the clock is
        // unsynchronised.
        assert_eq!(
            after(&heard, step),
            Some(&Request::Leap(Leap::Unsynchronised)),
            "{heard:?}"
        );
        assert!(!status.synchronised, "{status:?}");
        // Not undone -- an estimate put back would read three seconds --
        // but measured afresh: the filter starts again with nothing.
        let offset = status.sources[0].offset.expect("an offset");
        assert!(offset.abs() < NANOSECONDS / 2, "{offset} ns");
    }

    #[test]
    fn a_frequency_the_steerer_never_answers_leaves_the_clock_measured_afresh() {
        let frequency = |request: &Request| matches!(request, Request::Frequency(_));
        let (status, heard, journal) = unanswered(NANOSECONDS / 20, frequency);
        assert!(journal.contains("may have been made: "), "{journal}");
        // The error estimates that assumed the slew are not told; the
        // clock is unsynchronised, and its estimate starts again.
        assert_eq!(
            after(&heard, frequency),
            Some(&Request::Leap(Leap::Unsynchronised)),
            "{heard:?}"
        );
        assert!(!status.synchronised, "{status:?}");
        let offset = status.sources[0].offset.expect("an offset");
        assert!(offset.abs() < NANOSECONDS / 100, "{offset} ns");
    }

    #[test]
    fn a_small_offset_is_slewed_and_the_slew_ended_by_the_system_s_timer() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(NANOSECONDS / 20));
        let (_responder, address) = responder();
        let mut journal = Vec::new();
        let ((slewing, ended), changes, _) = steering(directory.path(), (&behind, EPOCH), || {
            // A server asked beside the hypervisor hears the controller's
            // word too.
            let mut synchroniser = synchroniser(&["localhost"], true, directory.path());
            synchroniser.asking(0, agreed(8).0, address, &mut journal);
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            for _ in 0..64 {
                if synchroniser.system_timer.is_some() {
                    break;
                }
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
            }
            let slewing = synchroniser.system_timer.is_some();
            // The slew's end is waited for, and comes.
            synchroniser.system_timer = Some(Instant::now());
            synchroniser.waited(LAST_RETRY, &mut journal);
            synchroniser.timers(&mut journal);
            (slewing, synchroniser.system_timer.is_none())
        });
        assert!(slewing, "{changes:?}");
        assert!(ended);
        // No step: 50 ms is slewed away, the frequency turned and turned
        // back.
        assert!(
            !changes
                .iter()
                .any(|change| matches!(change, Change::Step(_))),
            "{changes:?}"
        );
        let frequencies: Vec<f64> = changes
            .iter()
            .filter_map(|change| match change {
                Change::Frequency(frequency) => Some(*frequency),
                _ => None,
            })
            .collect();
        assert!(frequencies.len() >= 2, "{changes:?}");
        assert!(
            frequencies.iter().any(|frequency| *frequency > 0.0),
            "{changes:?}"
        );
        assert!(!said(&journal).contains("<4>"), "{}", said(&journal));
    }

    #[test]
    fn a_hypervisor_s_clock_not_there_is_said_once_udev_had_time_to_name_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&[], true, directory.path());
        let mut hypervisor = Prepared(VecDeque::from([
            Err(unnamed()),
            Err(unnamed()),
            Err(unnamed()),
            Err(Unread::Refused(Errno::NOTTY)),
            Err(Unread::Refused(Errno::NOTTY)),
        ]));
        let mut journal = Vec::new();
        // Within its patience, a missing device is waited for in silence.
        due(&mut synchroniser);
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(said(&journal), "");
        // And not read again before its second is up.
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(hypervisor.0.len(), 4);
        let status = synchroniser.status();
        assert_eq!(status.sources[0].state, State::Unreached);
        assert!(
            status.sources[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.starts_with("it could not be opened: ")),
            "{status:?}"
        );
        // Its patience spent, its absence is said -- once.
        let guest = synchroniser.guest.as_mut().expect("a guest");
        guest.since = Instant::now()
            .checked_sub(HYPERVISOR_PATIENCE)
            .expect("a machine up for ten seconds");
        for _ in 0..2 {
            due(&mut synchroniser);
            synchroniser.hypervisor(&mut hypervisor, &mut journal);
        }
        let lines = said(&journal);
        assert_eq!(lines.matches("is not there").count(), 1, "{lines}");
        assert!(
            lines.starts_with("<4>atomos-time: the hypervisor's clock is not there"),
            "{lines}"
        );
        // A device that does not answer is said once while it says the
        // same.
        for _ in 0..2 {
            due(&mut synchroniser);
            synchroniser.hypervisor(&mut hypervisor, &mut journal);
        }
        assert_eq!(
            said(&journal)
                .matches("could not be read: the kernel refused to read it")
                .count(),
            1
        );
        assert_eq!(hypervisor.0.len(), 0);

        // A machine without one never reads it.
        let mut synchroniser = super::Synchroniser::new(
            &configuration(&["ptbtime1.ptb.de"], false),
            &debian_suffixes(),
            client(),
            super::Resolvers::of(directory.path().join("resolv.conf")),
            &context(directory.path()),
            0.0,
        );
        synchroniser.hypervisor(&mut Prepared(VecDeque::new()), &mut journal);
        assert_eq!(synchroniser.status().sources.len(), 1);
    }

    #[test]
    fn a_request_the_steerer_cannot_take_is_said_and_its_connection_made_again() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut journal = Vec::new();
        // No steerer: said, and asked anew next time.
        let mut alone = synchroniser(&[], false, directory.path());
        assert_eq!(
            alone.steer(Request::Release, &mut journal),
            Outcome::NotMade
        );
        assert!(alone.steered.is_none());
        assert!(
            said(&journal)
                .contains("<3>atomos-time: the kernel's own discipline off could not be asked"),
            "{}",
            said(&journal)
        );

        let behind = Arc::new(Mutex::new(0));
        let mut journal = Vec::new();
        let (kept, changes, _) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], false, directory.path());
            assert_eq!(
                synchroniser.steer(Request::Step(1), &mut journal),
                Outcome::Refused(Refusal::TooSmall)
            );
            let kept = synchroniser.steered.is_some();
            assert_eq!(
                synchroniser.steer(Request::Frequency(1e-6), &mut journal),
                Outcome::Made
            );
            kept
        });
        assert!(kept);
        assert_eq!(changes, [Change::Frequency(1e-6)]);
        assert!(
            said(&journal).starts_with("<4>atomos-time: "),
            "{}",
            said(&journal)
        );

        // A steerer that reads the request and hangs up: what came of it is
        // not known, said, and the connection let go.
        let path = directory.path().join("closing");
        let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
        listen(&listener, 4).expect("listening");
        let hanging_up = std::thread::spawn(move || {
            let connection = accept(&listener).expect("a connection");
            recv(&connection, &mut [0; 32], RecvFlags::empty()).expect("a request");
        });
        let mut synchroniser = synchroniser(&[], false, directory.path());
        synchroniser.socket = path;
        let mut journal = Vec::new();
        assert_eq!(
            synchroniser.steer(Request::Release, &mut journal),
            Outcome::InDoubt
        );
        hanging_up.join().expect("hung up");
        assert!(synchroniser.steered.is_none());
        assert!(
            said(&journal).starts_with(
                "<3>atomos-time: the kernel's own discipline off may have been made: "
            ),
            "{}",
            said(&journal)
        );

        // A steerer restarted between two requests: the first answered on
        // one connection, the second, never sent on it, asked again on a
        // new one.
        let path = directory.path().join("restarted");
        let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
        listen(&listener, 4).expect("listening");
        let (closed, wait) = std::sync::mpsc::channel();
        let answering = std::thread::spawn(move || {
            let made = Reply::Applied(Moment {
                seconds: 1_800_000_000,
                nanoseconds: 0,
            });
            for _ in 0..2 {
                let connection = accept(&listener).expect("a connection");
                recv(&connection, &mut [0; 32], RecvFlags::empty()).expect("a request");
                send(&connection, &made.written()).expect("answered");
                // Shut down, which acts on the socket however many
                // descriptors name it, then closed.
                shutdown(&connection, Shutdown::Both).expect("shut down");
                drop(connection);
                closed.send(()).expect("told");
            }
        });
        synchroniser.socket = path;
        let mut journal = Vec::new();
        assert_eq!(
            synchroniser.steer(Request::Release, &mut journal),
            Outcome::Made
        );
        wait.recv().expect("the first connection closed");
        assert_eq!(
            synchroniser.steer(Request::Frequency(1e-6), &mut journal),
            Outcome::Made
        );
        answering.join().expect("answered twice");
        assert_eq!(said(&journal), "");
    }

    /// The keys of a session both ends hold: the client's sealing key and
    /// the server's, made from the same bytes.
    fn keys() -> (Key, Key, Key, Key) {
        let key = |byte| {
            Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[byte; 32])).expect("a key")
        };
        (key(7), key(9), key(7), key(9))
    }

    /// A session agreed with a server answering at `address`, holding
    /// `cookies` cookies; the server's two keys beside it.
    fn agreed(cookies: usize) -> (Agreed, Key, Key) {
        let (client_to_server, server_to_client, opening, sealing) = keys();
        (
            Agreed {
                client_to_server,
                server_to_client,
                cookies: (0..cookies)
                    .map(|cookie| vec![u8::try_from(cookie).expect("few"); 16])
                    .collect(),
                server: "localhost".to_owned(),
                port: 123,
                validity: Validity::Current,
            },
            opening,
            sealing,
        )
    }

    /// The request `responder` took, opened with `opening`, answered with
    /// the wall clock's time, sealed with `sealing`, and a cookie.
    fn answered(responder: &UdpSocket, opening: &Key, sealing: &Key) {
        let mut datagram = [0_u8; 2048];
        let (length, from) = heard(responder, &mut datagram);
        // The request is the client's, sealed with its key.
        let request = packet::read(&datagram[..length], opening).expect("an authentic request");
        let now = timestamp(clock_gettime(ClockId::Realtime).expect("the time"));
        let answer = request
            .answer(
                &Answer {
                    leap: NtpLeapIndicator::NoWarning,
                    stratum: 1,
                    precision: -20,
                    root_delay: NtpDuration::ZERO,
                    root_dispersion: NtpDuration::ZERO,
                    reference_id: ReferenceId::from_bytes(*b"PTB\0"),
                    reference_timestamp: now,
                    receive: now,
                    transmit: now,
                },
                &[vec![42; 16]],
                sealing,
            )
            .expect("an answer");
        responder.send_to(&answer, from).expect("answered");
    }

    /// A responder on a port of the loopback, bound to port 0 and held.
    fn responder() -> (UdpSocket, SocketAddr) {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let address = socket.local_addr().expect("its address");
        (socket, address)
    }

    /// A request `responder` took, within the strictest bound.
    fn heard(responder: &UdpSocket, datagram: &mut [u8]) -> (usize, SocketAddr) {
        Uninterrupted::new(responder, Timeout::Answer.duration())
            .received(|socket| socket.recv_from(datagram))
            .expect("a request")
    }

    /// The timer of server `index` run out.
    fn timed_out(synchroniser: &mut Synchroniser, index: usize) {
        let Standing::Asking(asked) = &mut synchroniser.servers[index].standing else {
            panic!("server {index} is not asked");
        };
        asked.timer = Some(Instant::now());
    }

    /// The window of a certificate judged while the clock was not set, as
    /// wide as the dates a test needs no further.
    const WIDE: Window = Window {
        begins: i64::MIN,
        ends: i64::MAX,
    };

    #[test]
    fn every_server_whose_keys_were_agreed_before_the_clock_was_set_is_asked_again_once_it_is() {
        // Three servers asked: one whose certificate had lapsed when its
        // keys were agreed, one whose certificate was current by the image's
        // dates alone, one judged by a clock that was set. Once the clock is
        // set, the first two are dropped and their keys agreed afresh, their
        // certificates judged by a clock that is set (decision 0207): a
        // session agreed before the clock was set is judged again, however
        // its certificate was taken. The third is asked on.
        let directory = tempfile::tempdir().expect("a directory");
        let (_responder, address) = responder();
        let mut journal = Vec::new();
        let mut synchroniser = synchroniser(
            &["ptbtime1.ptb.de", "ptbtime2.ptb.de", "sth1.nts.netnod.se"],
            false,
            directory.path(),
        );
        let (mut lapsed, _, _) = agreed(8);
        lapsed.validity = Validity::Lapsed { window: WIDE };
        synchroniser.asking(0, lapsed, address, &mut journal);
        let (mut within, _, _) = agreed(8);
        within.validity = Validity::Within { window: WIDE };
        synchroniser.asking(1, within, address, &mut journal);
        let (current, _, _) = agreed(8);
        synchroniser.asking(2, current, address, &mut journal);
        let before = said(&journal);
        assert!(
            before.contains(
                "<4>atomos-time: ptbtime1.ptb.de's certificate ended after the image's date"
            ),
            "{before}"
        );
        assert!(
            before.contains(
                "<6>atomos-time: ptbtime2.ptb.de's certificate was judged while the clock is not set"
            ),
            "{before}"
        );
        assert!(
            !before.contains("sth1.nts.netnod.se's certificate"),
            "{before}"
        );
        synchroniser.clock_set(&mut journal);
        assert!(synchroniser.set);
        for index in [0, 1] {
            assert!(matches!(
                synchroniser.servers[index].standing,
                Standing::Waiting(_)
            ));
            assert_eq!(
                synchroniser.servers[index].reason.as_deref(),
                Some(UNSET_AGAIN)
            );
        }
        // The breaker: a session agreed by a set clock is not asked again.
        assert!(matches!(
            synchroniser.servers[2].standing,
            Standing::Asking(_)
        ));
        assert_eq!(synchroniser.servers[2].reason, None);
        let after = said(&journal);
        for name in ["ptbtime1.ptb.de", "ptbtime2.ptb.de"] {
            assert!(
                after.contains(&format!(
                    "the clock is set: keys are agreed with {name} again"
                )),
                "{after}"
            );
        }
        assert!(
            !after.contains("agreed with sth1.nts.netnod.se again"),
            "{after}"
        );
    }

    #[test]
    fn keys_agreed_by_an_unset_clock_and_ended_after_it_was_set_are_judged_again() {
        // A key exchange begun while the clock was not set, ended after it
        // was: what it agreed under the image's dates is not taken, whether
        // the certificate had lapsed by them or not.
        for validity in [
            Validity::Lapsed { window: WIDE },
            Validity::Within { window: WIDE },
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let (_responder, address) = responder();
            let mut journal = Vec::new();
            let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
            synchroniser.clock_set(&mut journal);
            let (mut unset, _, _) = agreed(8);
            unset.validity = validity;
            synchroniser.asking(0, unset, address, &mut journal);
            assert!(matches!(
                synchroniser.servers[0].standing,
                Standing::Waiting(_)
            ));
            assert_eq!(synchroniser.servers[0].reason.as_deref(), Some(UNSET_AGAIN));
            assert!(
                said(&journal).contains(
                    "the clock was set while keys were agreed with ptbtime1.ptb.de: they are \
                     agreed again"
                ),
                "{}",
                said(&journal)
            );
        }
    }

    #[test]
    fn a_clock_the_kernel_marks_set_or_will_not_say_of_is_found_set() {
        // A process started again on a machine whose clock was set judges
        // certificates by the clock and slews; one started on a clock
        // marked unsynchronised -- every boot's -- does not; a kernel that
        // will not say counts as set.
        let directory = tempfile::tempdir().expect("a directory");
        for (marked, set) in [
            (Ok((true, 16_000_000)), false),
            (Ok((false, 1_000)), true),
            (Err(Errno::PERM), true),
        ] {
            let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
            let mut journal = Vec::new();
            synchroniser.found(marked, &mut journal);
            assert_eq!(synchroniser.set, set, "{}", said(&journal));
            assert_eq!(
                said(&journal).contains("the clock was set before this process started"),
                set
            );
        }
    }

    #[test]
    fn a_server_is_asked_its_answer_measured_and_its_silence_counted() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(0));
        let (responder, address) = responder();
        let mut journal = Vec::new();
        let ((measured, silent, reset), _, _) =
            steering(directory.path(), (&behind, EPOCH), || {
                // A server of no known operator and one of a known one, never
                // reached: the known operator's agreement is the quorum.
                let mut synchroniser =
                    synchroniser(&["localhost", "ptbtime1.ptb.de"], false, directory.path());
                let (agreed, opening, sealing) = agreed(8);
                synchroniser.asking(0, agreed, address, &mut journal);
                // Its first request goes at once, and its timer is set anew.
                synchroniser.timers(&mut journal);
                synchroniser.timers(&mut journal);
                answered(&responder, &opening, &sealing);
                synchroniser.waited(Timeout::Answer.duration(), &mut journal);
                let measured = synchroniser.status();
                // A step of the clock is told to the server asked -- and to no
                // other -- whose offset moves with it.
                synchroniser.system_actions(
                    vec![SystemAction::UpdateSources(KalmanControllerMessage::Step {
                        steer: 1.0,
                    })],
                    &mut journal,
                );
                let stepped = synchroniser.status();
                assert_eq!(stepped.sources[1].offset, None);
                let moved = stepped.sources[0].offset.expect("an offset")
                    - measured.sources[0].offset.expect("an offset");
                assert!(
                    (moved + NANOSECONDS).abs() < NANOSECONDS / 1000,
                    "{moved} ns"
                );
                // Then eight requests unanswered: unreached.
                for _ in 0..8 {
                    timed_out(&mut synchroniser, 0);
                    synchroniser.timers(&mut journal);
                    let mut datagram = [0_u8; 2048];
                    heard(&responder, &mut datagram);
                }
                let silent = synchroniser.status();
                // And the ninth time, the session is given up.
                timed_out(&mut synchroniser, 0);
                synchroniser.timers(&mut journal);
                let server = &synchroniser.servers[0];
                let reset = (
                    matches!(server.standing, Standing::Waiting(_)),
                    server.failures,
                    server.reason.clone(),
                );
                (measured, silent, reset)
            });
        let lines = said(&journal);
        assert!(lines.contains("<6>atomos-time: keys agreed with localhost, 8 cookie(s); asking the time at 127.0.0.1:"), "{lines}");
        let source = &measured.sources[0];
        assert_eq!(
            (source.name.as_str(), source.operator.as_deref()),
            ("localhost", None)
        );
        // Measured, and outvoted for want of the known operator's agreement.
        assert_eq!(source.state, State::Outvoted);
        assert!(!measured.synchronised);
        // The responder answers with the wall clock: nothing between them
        // but the loopback's moment.
        let offset = source.offset.expect("an offset measured");
        assert!(offset.abs() < NANOSECONDS / 10, "{offset} ns");
        assert_eq!(source.reason, None);
        assert_eq!(silent.sources[0].state, State::Unreached);
        assert_eq!(
            reset,
            (
                true,
                1,
                Some("its cookies or its answers ran out".to_owned())
            )
        );
    }

    #[test]
    fn a_datagram_cut_short_or_none_at_all_is_passed_over() {
        let directory = tempfile::tempdir().expect("a directory");
        let (responder, address) = responder();
        let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
        let (agreed, _, _) = agreed(8);
        let mut journal = Vec::new();
        synchroniser.asking(0, agreed, address, &mut journal);
        synchroniser.timers(&mut journal);
        let mut datagram = [0_u8; 2048];
        let (_, from) = heard(&responder, &mut datagram);
        // Nothing there yet.
        synchroniser.received(0, &mut journal);
        // More than an answer can be: read cut short, and dropped.
        responder.send_to(&[0; 5000], from).expect("sent");
        synchroniser.read(&[0], Ok(vec![true]), &mut journal);
        // A failed wait reads nothing, and says so.
        synchroniser.read(&[0], Err(Errno::INTR), &mut journal);
        assert!(
            said(&journal).contains("<4>atomos-time: the servers' sockets could not be waited on")
        );
        assert!(matches!(
            synchroniser.servers[0].standing,
            Standing::Asking(_)
        ));
        assert_eq!(synchroniser.status().sources[0].offset, Some(0));
        // Never answered, it is unreached.
        assert_eq!(synchroniser.status().sources[0].state, State::Unreached);
    }

    #[test]
    fn a_refusal_or_a_failed_session_leaves_the_server_waiting() {
        let directory = tempfile::tempdir().expect("a directory");
        let (responder, address) = responder();
        let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
        let mut journal = Vec::new();

        // A refusal: left an hour, and what follows in the same breath is
        // not done.
        synchroniser.asking(0, agreed(8).0, address, &mut journal);
        let before = Instant::now();
        synchroniser.source_actions(
            0,
            vec![
                NtpSourceAction::Demobilise,
                NtpSourceAction::SetTimer(std::time::Duration::ZERO),
            ],
            &mut journal,
        );
        let Standing::Waiting(at) = synchroniser.servers[0].standing else {
            panic!("not waiting");
        };
        assert!(at >= before + REFUSED_FOR);
        assert_eq!(
            synchroniser.servers[0].reason.as_deref(),
            Some("it refused this client")
        );
        assert!(said(&journal).contains(
            "<4>atomos-time: localhost refused this client, and is left alone for an hour"
        ));
        // A server no longer asked reads nothing, nor one with nothing come.
        synchroniser.received(0, &mut journal);
        synchroniser.read(&[0], Ok(vec![false]), &mut journal);
        assert!(matches!(
            synchroniser.servers[0].standing,
            Standing::Waiting(_)
        ));

        // A request that could not be made: a new session, later.
        synchroniser.asking(0, agreed(8).0, address, &mut journal);
        synchroniser.polled(0, Err(packet::Error::Length), &mut journal);
        assert!(matches!(
            synchroniser.servers[0].standing,
            Standing::Waiting(_)
        ));
        assert_eq!(synchroniser.servers[0].failures, 1);
        assert!(said(&journal).contains("no request could be made of localhost"));
        assert_eq!(
            synchroniser.servers[0].reason.as_deref(),
            Some("an NTP packet cut short, or a field framed past its end")
        );

        // A request that could not be sent: said in the record.
        drop(responder);
        synchroniser.asking(0, agreed(8).0, address, &mut journal);
        for _ in 0..2 {
            synchroniser.source_actions(0, vec![NtpSourceAction::Send(vec![0; 48])], &mut journal);
        }
        assert!(
            synchroniser.servers[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("refused")),
            "{:?}",
            synchroniser.servers[0].reason
        );

        // A server of the other family is asked from a socket of its own.
        let other: SocketAddr = (std::net::Ipv6Addr::LOCALHOST, 123).into();
        synchroniser.asking(0, agreed(8).0, other, &mut journal);
        let Standing::Asking(asked) = &synchroniser.servers[0].standing else {
            panic!("not asked");
        };
        assert!(asked.socket.local_addr().expect("bound").is_ipv6());

        // An address no socket may be connected to: later, too.
        let broadcast: SocketAddr = ([255, 255, 255, 255], 123).into();
        synchroniser.asking(0, agreed(8).0, broadcast, &mut journal);
        assert!(matches!(
            synchroniser.servers[0].standing,
            Standing::Waiting(_)
        ));
        assert_eq!(synchroniser.servers[0].failures, 2);
        assert!(synchroniser.servers[0].reason.is_some());
    }

    #[test]
    fn key_exchanges_that_fail_are_asked_again_later_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(
            &["unresolvable.example", "127.0.0.1"],
            false,
            directory.path(),
        );
        let mut journal = Vec::new();
        let deadline = Instant::now() + Timeout::Answer.duration();
        while synchroniser
            .servers
            .iter()
            .any(|server| server.failures == 0)
        {
            assert!(Instant::now() < deadline, "{}", said(&journal));
            synchroniser.round(
                &mut Prepared(VecDeque::new()),
                EXCHANGES_LOOKED_AT_EVERY,
                &mut journal,
            );
        }
        let lines = said(&journal);
        assert!(lines.contains("<4>atomos-time: no keys agreed with unresolvable.example, asked again in 4 s: unresolvable.example could not be resolved"), "{lines}");
        assert!(
            lines.contains("no keys agreed with 127.0.0.1, asked again in 4 s"),
            "{lines}"
        );
        let status = synchroniser.status();
        assert!(!status.synchronised);
        assert!(
            status
                .sources
                .iter()
                .all(|source| source.state == State::Unreached && source.reason.is_some())
        );
        // A name under `example` -- reserved (RFC 2606), a top-level
        // domain the list does not know -- and an address are of no known
        // operator: none to agree.
        assert_eq!(status.quorum, 0);
        assert!(
            status
                .sources
                .iter()
                .all(|source| source.operator.is_none())
        );
        // The record was written as the round ended.
        let written = std::fs::read_to_string(directory.path().join("status")).expect("the record");
        assert_eq!(
            crate::status::Status::read(&written).expect("a record"),
            status
        );
        // Everyone's to read, whatever the process's umask.
        let mode = std::fs::metadata(directory.path().join("status"))
            .expect("the record")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    fn the_resolvers_are_read_again_each_time_they_are_asked_for() {
        // A machine that joins another network asks its resolvers: the file
        // is read when a name is to be asked, never once for good.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("resolv.conf");
        let resolvers = super::Resolvers::of(path.clone());
        assert_eq!(format!("{resolvers:?}"), "Resolvers { .. }");
        assert_eq!(resolvers.now(), Vec::<SocketAddr>::new());
        std::fs::write(&path, "nameserver 192.0.2.53\n").expect("written");
        assert_eq!(
            resolvers.now(),
            vec![SocketAddr::from(([192, 0, 2, 53], 53))]
        );
        std::fs::write(&path, "nameserver 198.51.100.53\n").expect("written");
        assert_eq!(
            resolvers.now(),
            vec![SocketAddr::from(([198, 51, 100, 53], 53))]
        );
    }

    #[test]
    fn a_status_record_that_cannot_be_written_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        synchroniser.status = directory.path().join("missing").join("status");
        let mut journal = Vec::new();
        synchroniser.recorded(&mut journal);
        assert!(
            said(&journal).contains("<4>atomos-time: the status record "),
            "{}",
            said(&journal)
        );
    }

    #[test]
    fn a_client_the_machine_s_store_cannot_make_ends_the_program() {
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        std::fs::write(
            &context.configuration,
            configuration(&["ptbtime1.ptb.de"], false).written(),
        )
        .expect("written");
        let mut journal = Vec::new();
        assert_eq!(
            synchronise(
                &context,
                Err(atomos_cryptography::tls::Error::Rootless),
                &mut Prepared(VecDeque::new()),
                &mut journal,
                &mut || false
            ),
            ExitCode::FAILURE
        );
        assert!(
            said(&journal).starts_with("<3>atomos-time: "),
            "{}",
            said(&journal)
        );
    }

    #[test]
    fn the_program_reads_its_configuration_and_then_keeps_the_clock() {
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        let mut journal = Vec::new();
        let mut never = || false;
        let mut hypervisor = Prepared(VecDeque::new());
        // No configuration.
        assert_eq!(
            synchronise(
                &context,
                NtsClient::machine(),
                &mut hypervisor,
                &mut journal,
                &mut never
            ),
            ExitCode::FAILURE
        );
        assert!(said(&journal).contains("could not be read"));
        // No Public Suffix List to tell operators by.
        let written = configuration(&["ptbtime1.ptb.de"], false);
        std::fs::write(&context.configuration, written.written()).expect("written");
        let mut listless = context.clone();
        listless.suffixes = directory.path().join("missing.dat");
        let mut journal = Vec::new();
        assert_eq!(
            synchronise(
                &listless,
                NtsClient::machine(),
                &mut hypervisor,
                &mut journal,
                &mut never
            ),
            ExitCode::FAILURE
        );
        assert!(
            said(&journal).contains("missing.dat could not be read"),
            "{}",
            said(&journal)
        );
        // Servers alone: the kernel released and told unsynchronised --
        // here asked of a steerer that is not there -- and no round.
        std::fs::write(
            &context.configuration,
            configuration(&["ptbtime1.ptb.de"], false).written(),
        )
        .expect("written");
        let mut journal = Vec::new();
        assert_eq!(
            synchronise(
                &context,
                NtsClient::machine(),
                &mut hypervisor,
                &mut journal,
                &mut never
            ),
            ExitCode::SUCCESS
        );
        let lines = said(&journal);
        assert!(
            lines.contains("the kernel's own discipline off could not be asked"),
            "{lines}"
        );
        assert!(
            lines.contains("unsynchronised could not be asked"),
            "{lines}"
        );
        assert!(
            lines.contains(
                "<6>atomos-time: keeping the clock from 1 server(s), 1 known operator(s) and 0 of none \
                 known to agree\n"
            ),
            "{lines}"
        );

        // And the hypervisor's clock: one round, which reads it.
        std::fs::write(&context.configuration, configuration(&[], true).written())
            .expect("written");
        let mut hypervisor = Prepared(VecDeque::from([Err(unnamed())]));
        let mut once = {
            let mut rounds = 0;
            move || {
                rounds += 1;
                rounds == 1
            }
        };
        let mut journal = Vec::new();
        assert_eq!(
            synchronise(
                &context,
                NtsClient::machine(),
                &mut hypervisor,
                &mut journal,
                &mut once
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(hypervisor.0.len(), 0);
        assert!(
            said(&journal)
                .contains("0 server(s), 0 known operator(s) and 0 of none known to agree, and the hypervisor's clock")
        );
    }

    #[test]
    fn the_record_is_there_from_the_start_with_nothing_to_keep_the_clock_by() {
        // Requirement: `atomos-time status` answers from the moment the
        // time service runs (the claim `time:kept`) -- on a machine with no
        // server it reaches and no hypervisor's clock, whose first round
        // waits `LAST_RETRY`, as anywhere: the installed machines of the
        // QEMU tier, on a network the internet is not on (2026-12-23).
        // Technique: a boundary -- no source at all, and no round. Oracle:
        // the record read back, unsynchronised and of no source.
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        std::fs::write(&context.configuration, configuration(&[], false).written())
            .expect("written");
        let mut journal = Vec::new();
        assert_eq!(
            synchronise(
                &context,
                NtsClient::machine(),
                &mut Prepared(VecDeque::new()),
                &mut journal,
                &mut || false
            ),
            ExitCode::SUCCESS
        );
        let written = std::fs::read_to_string(&context.status).unwrap_or_else(|error| {
            panic!(
                "no record: {}\n{}",
                atomos_error::said(&error),
                said(&journal)
            )
        });
        let status = Status::read(&written).expect("a record");
        assert!(!status.synchronised, "{written}");
        assert!(status.sources.is_empty(), "{written}");
    }
}
