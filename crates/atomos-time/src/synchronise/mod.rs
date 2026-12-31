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
//! then 8 s, doubling to 1024 s -- at once, and the waits started over,
//! where the kernel announces a route made meanwhile ([`routes`]); one that
//! refused this client with an authenticated answer is left for an hour.
//! As it starts and after every round the status record is written anew,
//! beside itself and then renamed over it.
//!
//! Its parts: `clock`, the controller's word handed to the steerer, the
//! clock found set or raised at the start, the time saved and the word to
//! stop; `guest`, the hypervisor's clock as a source; `recorded`, the
//! status record filled and written; [`routes`], the kernel's word that a
//! route came.

mod clock;
mod guest;
mod recorded;
pub mod routes;

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::tls::{Dates, NtsClient, Validity};
use atomos_error::said;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::Message;
use atomos_journal::message::time::{
    NTS_KEYS_AGREED, NTS_KEYS_AGREED_AGAIN, NTS_KEYS_NOT_AGREED, SERVER_CERTIFICATE_LAPSED,
    SERVER_CERTIFICATE_PROVISIONAL, SERVER_SILENT, TIME_ANSWER_NOT_TAKEN,
    TIME_CONFIGURATION_UNREADABLE, TIME_REQUEST_FAILED, TIME_ROUTES_UNHEARD, TIME_SERVER_LOOP,
    TIME_SERVER_REFUSED_CLIENT, TIME_SERVERS_ASKED_AGAIN, TIME_SERVICE_NOT_STARTED,
    TIME_SOCKETS_UNPOLLED, TIME_SYNCHRONISATION_STARTED,
};
use atomos_journal::{Journal, Priority};
use atomos_ntp::algorithm::ClockAction;
use atomos_ntp::algorithm::kalman::{AlgorithmConfiguration, KalmanControllerMessage};
use atomos_ntp::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
use atomos_ntp::packet::NtpLeapIndicator;
use atomos_ntp::source::{
    NtpSource, NtpSourceAction, NtsSession, OneWaySource, Unselectable, Untaken,
};
use atomos_ntp::system::{System, SystemAction};
use atomos_ntp::time::{NtpDuration, NtpInstant, NtpTimestamp};
use atomos_publicsuffix::SuffixList;
#[cfg(doc)]
use atomos_revocation::machine::Machine;
use atomos_revocation::machine::Renewal;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{RecvFlags, recvmsg, sockopt};
use atomos_syscall::signal::{Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd};
use atomos_syscall::time::{ClockId, Timespec, Timex, clock_adjtime, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::configuration::{Configuration, operator};
use crate::hypervisor::Reads;
use crate::key_exchange::{self, Agreed};
use crate::lookup;
use crate::program::Context;
use crate::saved::{self, Saver};
use crate::steered::{self, Steered};
use crate::steering::{Bounds, Leap, Moment, Refusal, Request};

/// How long a key exchange's every step may take.
pub const EXCHANGED_WITHIN: Duration = Duration::from_secs(10);

/// How long a server's whole address lookup may take: every question of it, every
/// resolver asked and a question asked again over TCP (REQ-TIME-168).
pub const RESOLVED_WITHIN: Duration = Duration::from_secs(5);

/// The first wait after a key exchange failed; each failure doubles it.
pub const FIRST_RETRY: Duration = Duration::from_secs(4);

/// The longest wait after failures.
pub const LAST_RETRY: Duration = Duration::from_secs(1024);

/// How long a server that refused this client is left alone.
pub const REFUSED_FOR: Duration = Duration::from_secs(3600);

/// How often the hypervisor's clock is read while it is open: its
/// sampling, as a reference clock's. Until it is open it is read only when
/// udev's naming may have brought it ([`Reads::awaited`]).
pub const HYPERVISOR_EVERY: Duration = Duration::from_secs(1);

/// How long the thread waits at most while key exchanges are under way,
/// whose results come over a channel no `poll(2)` sees.
const EXCHANGES_LOOKED_AT_EVERY: Duration = Duration::from_millis(250);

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
    NtpTimestamp::from_unix(time.tv_sec, u32::try_from(time.tv_nsec).unwrap_or(0))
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

/// The soonest a server whose last key exchange began at `begun` is asked
/// again for a route made, at `now`: [`FIRST_RETRY`] after it began.
fn soonest_again(begun: Option<Instant>, now: Instant) -> Instant {
    begun.map_or(now, |begun| (begun + FIRST_RETRY).max(now))
}

/// Where a server stands.
#[derive(Debug)]
enum Standing {
    /// Its key exchange is due at the moment.
    Waiting(Instant),
    /// Its key exchange is under way, begun at this moment.
    Exchanging(Instant),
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
    /// When its last request left; the era's start before the first.
    sent: NtpTimestamp,
    /// Whether its silence was said: since its last answer, or since the
    /// session began where none came.
    silent: bool,
    /// How its certificate was taken: one judged while the clock was not
    /// set is asked again once it is (decision 0207).
    validity: Validity,
}

/// A server of the configuration's.
#[derive(Debug)]
struct Server {
    /// Its name.
    name: String,
    /// Whether it is the clock of a machine of the project's that runs a
    /// network this one is on, asked as atomos's machines ask each other.
    nearby: bool,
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
    /// When its last key exchange began: a route made asks it again no
    /// sooner than [`FIRST_RETRY`] after, so that routes made one after the
    /// other ask no server faster than its first wait would.
    begun: Option<Instant>,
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
    /// When it is read next; none while it is awaited, read again only
    /// when what tells of it wakes the round ([`Reads::awaited`]).
    next: Option<Instant>,
    /// Whether its absence was said: the kernel holds no clock of KVM's.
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
    /// The floor certificates are judged by while the clock is not set:
    /// the image's date, raised to the latest time the machine vouches for
    /// once the steerer said it ([`Synchroniser::floored`]).
    floor: i64,
    /// The image's date, which `floor` is raised from where the machine
    /// vouches for a later time.
    image: i64,
    /// When the steerer is next asked to keep the time as the latest the
    /// machine vouches for ([`Synchroniser::vouch`]): never, once it said
    /// it keeps none this boot.
    vouch_next: Option<Instant>,
    /// Since when the clock has stayed synchronised without a break, as
    /// each round's end saw it ([`Synchroniser::vouch`]): none while it is
    /// not.
    synchronised_since: Option<Instant>,
    resolvers: Resolvers,
    /// Whether the clock was set since the machine booted, as far as this
    /// process knows: found so by the kernel's mark as it started
    /// ([`Synchroniser::found`]), or by the steerer since. Only while it
    /// is not are certificates judged by the image's dates.
    set: bool,
    /// This boot's last trusted moment, and whether its clock jumped since
    /// ([`crate::trust::carried`]): what its record carries, taken from the
    /// record it finds as it starts -- this boot's, since the record lies
    /// in the runtime directory -- so that a process started again within
    /// the boot forgets no jump.
    trusted: Option<atomos_time_record::BootMoment>,
    jumped: bool,
    key_exchange: u16,
    done: Sender<Exchanged>,
    finished: Receiver<Exchanged>,
    /// What becomes readable when the process is to stop -- on the machine
    /// the signalfd of `SIGTERM` ([`stop_signal`]) -- waited on with the
    /// servers' sockets, so that the word to stop ends a round's wait at
    /// once ([`Synchroniser::stop_on`]).
    stop: Option<OwnedFd>,
    /// What the kernel announces the routes made on -- on the machine
    /// [`routes::announcements`] -- waited on with the servers' sockets
    /// ([`Synchroniser::routes_on`]).
    routes: Option<OwnedFd>,
    /// The machine's revocation source's renewal, waited on with the
    /// servers' sockets: this loop renews the lists its key exchanges are
    /// judged by, and no thread of its own ([`Synchroniser::renewing_on`]).
    renewal: Option<Renewal>,
    /// When a route was last made, as the kernel announced it: a key
    /// exchange begun before then that fails is asked again without its
    /// wait.
    routed: Option<Instant>,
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
                    nearby: server.nearby,
                    operator: zone,
                    counted,
                    standing: Standing::Waiting(started),
                    failures: 0,
                    begun: None,
                    reason: None,
                }
            })
            .collect();
        let quorum = configuration.quorum(suffixes);
        let (done, finished) = channel();
        let (trusted, jumped) = remembered(&context.status, crate::trust::read().ok());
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
                next: Some(started),
                missed: false,
            }),
            system_timer: None,
            steered: None,
            socket: context.socket.clone(),
            status: context.status.clone(),
            quorum,
            client: Arc::new(client),
            floor: configuration.epoch,
            image: configuration.epoch,
            vouch_next: Some(started),
            synchronised_since: None,
            resolvers,
            set: false,
            trusted,
            jumped,
            key_exchange: context.key_exchange,
            done,
            finished,
            stop: None,
            routes: None,
            renewal: None,
            routed: None,
        }
    }

    /// One round: the key exchanges due started and those done taken in,
    /// the hypervisor read where due -- and where that found that nothing
    /// can set the clock, the waiters told at once -- the timers run, the
    /// sockets -- and what tells of the hypervisor's clock while it is
    /// awaited -- waited on for at most `longest`, what came read, and the
    /// record written.
    pub fn round(
        &mut self,
        hypervisor: &mut dyn Reads,
        longest: Duration,
        journal: &mut dyn Journal,
    ) {
        self.exchanges(journal);
        self.hypervisor(hypervisor, journal);
        self.unsettable_marked(journal);
        self.timers(journal);
        self.waited(longest, hypervisor.awaited(), journal);
        self.recorded(journal);
    }

    /// Key exchanges started where due, and those done taken in.
    fn exchanges(&mut self, journal: &mut dyn Journal) {
        let now = Instant::now();
        for index in 0..self.servers.len() {
            if matches!(self.servers[index].standing, Standing::Waiting(at) if at <= now) {
                self.servers[index].standing = Standing::Exchanging(now);
                self.servers[index].begun = Some(now);
                self.exchange(index);
            }
        }
        while let Ok((index, result)) = self.finished.try_recv() {
            match result {
                Ok((agreed, address)) => self.asking(index, agreed, address, journal),
                Err(error) => self.unexchanged(index, &error, journal),
            }
        }
    }

    /// Server `index`'s key exchange failed with `error`: asked again after
    /// its wait -- or without it, [`FIRST_RETRY`] after the exchange began
    /// at the latest and its waits started over, where a route was made
    /// since the exchange began, which it may have lacked.
    fn unexchanged(&mut self, index: usize, error: &Unexchanged, journal: &mut dyn Journal) {
        let routed = self.routed;
        let way_back = self.way_back(error);
        let server = &mut self.servers[index];
        let begun_before_a_route = matches!(server.standing,
            Standing::Exchanging(begun) if routed.is_some_and(|routed| begun <= routed));
        if begun_before_a_route {
            server.failures = 0;
            said_of_server(
                journal,
                (Priority::Warning, &NTS_KEYS_NOT_AGREED),
                &server.name,
                format_args!(
                    "no keys agreed with {}, asked again without its wait, as a route was made \
                     since: {}{way_back}",
                    server.name,
                    said(error)
                ),
            );
            server.reason = Some(format!("{}{way_back}", said(error)));
            server.standing = Standing::Waiting(soonest_again(server.begun, Instant::now()));
            return;
        }
        server.failures = server.failures.saturating_add(1);
        let wait = retry_after(server.failures);
        said_of_server(
            journal,
            (Priority::Warning, &NTS_KEYS_NOT_AGREED),
            &server.name,
            format_args!(
                "no keys agreed with {}, asked again in {} s: {}{way_back}",
                server.name,
                wait.as_secs(),
                said(error)
            ),
        );
        server.reason = Some(format!("{}{way_back}", said(error)));
        server.standing = Standing::Waiting(Instant::now() + wait);
    }

    /// What a key exchange refused by its TLS -- its certificate among the
    /// reasons -- adds while the clock is not set and its certificates are
    /// judged at a time the machine vouches for: that time, and the one way
    /// to lower it where it lies ahead of the true time, so that a machine
    /// whose every server's certificate seems ended says why and what to
    /// do (decision 0207, *A time ahead, by an operator's fault*). Nothing
    /// otherwise.
    fn way_back(&self, error: &Unexchanged) -> String {
        if self.set
            || self.floor <= self.image
            || !matches!(error, Unexchanged::Exchange(key_exchange::Error::Tls(_)))
        {
            return String::new();
        }
        format!(
            "; its certificate was judged at {} at the earliest, the latest time the machine \
             vouches for -- where that lies ahead of the true time, every server's certificate \
             seems to have ended: as root, `atomos-time vouched forget`, and the machine started \
             again",
            Moment::whole(self.floor)
        )
    }

    /// The routes the kernel announces on `routes` waited on with the
    /// servers' sockets from now on ([`routes::announcements`]).
    pub fn routes_on(&mut self, routes: OwnedFd) {
        self.routes = Some(routes);
    }

    /// The machine's revocation source renewed by `renewal` at each event
    /// of its lists' directories, waited on with the servers' sockets from
    /// now on ([`Machine::open_in_loop`]).
    pub fn renewing_on(&mut self, renewal: Renewal) {
        self.renewal = Some(renewal);
    }

    /// What the announcements waiting on the socket
    /// [`Synchroniser::routes_on`] took said, `came`, done: where a route
    /// was made, every server waiting after a failed key exchange is asked
    /// again without its wait -- [`FIRST_RETRY`] after its last exchange
    /// began at the latest --, its waits started over, and one whose
    /// exchange is under way is when it fails.
    fn announced(&mut self, came: Result<bool, Errno>, journal: &mut dyn Journal) {
        let came = match came {
            Ok(came) => came,
            Err(error) => {
                // Let go: a socket that cannot be read stays readable, and
                // would end every round's wait at once.
                journal.say(
                    Priority::Warning,
                    &TIME_ROUTES_UNHEARD,
                    format_args!(
                        "the kernel's routes could not be read, and are heard no more: a \
                         server is asked again after its wait alone: {}",
                        said(&error)
                    ),
                );
                self.routes = None;
                return;
            }
        };
        if !came {
            return;
        }
        let now = Instant::now();
        self.routed = Some(now);
        let mut asked = 0_usize;
        for server in &mut self.servers {
            if let Standing::Waiting(at) = server.standing
                && server.failures > 0
            {
                server.failures = 0;
                server.standing = Standing::Waiting(soonest_again(server.begun, now).min(at));
                asked += 1;
            }
        }
        if asked > 0 {
            journal.say(
                Priority::Info,
                &TIME_SERVERS_ASKED_AGAIN,
                format_args!("a route was made: {asked} server(s) asked again without their waits"),
            );
        }
    }

    /// The dates a key exchange judges its certificates by: while the
    /// clock is not set, by no time earlier than its floor -- the image's
    /// date, or the latest time the machine vouches for, as the steerer
    /// said it ([`Synchroniser::floored`]).
    const fn dates(&self) -> Dates {
        Dates {
            floor: self.floor,
            unsynchronised: !self.set,
        }
    }

    /// The key exchange of server `index`, on a thread of its own.
    fn exchange(&self, index: usize) {
        let name = self.servers[index].name.clone();
        let nearby = self.servers[index].nearby;
        let client = Arc::clone(&self.client);
        let resolvers = self.resolvers.now();
        let port = self.key_exchange;
        let done = self.done.clone();
        let dates = self.dates();
        std::thread::spawn(move || {
            let result = exchanged(&client, &name, nearby, &resolvers, port, dates);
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
        journal: &mut dyn Journal,
    ) {
        // An exchange begun before the clock was set, ended after it: its
        // certificate, judged by the image's dates, is judged again, by the
        // clock.
        if agreed.validity != Validity::Current && self.set {
            let server = &mut self.servers[index];
            said_of_server(
                journal,
                (Priority::Info, &NTS_KEYS_AGREED_AGAIN),
                &server.name,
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
        let (socket, local) = match connected(address) {
            Ok(connected) => connected,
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
        said_of_server(
            journal,
            (Priority::Info, &NTS_KEYS_AGREED),
            &server.name,
            format_args!(
                "keys agreed with {}, {} cookie(s); asking the time at {address}",
                server.name,
                agreed.cookies.len()
            ),
        );
        match agreed.validity {
            Validity::Current => {}
            Validity::Within { window } => said_of_server(
                journal,
                (Priority::Info, &SERVER_CERTIFICATE_PROVISIONAL),
                &server.name,
                format_args!(
                    "{}'s certificate was judged while the clock is not set: counted only for a \
                     time from {} to {} seconds since 1970, and asked again once the clock is set",
                    server.name, window.begins, window.ends
                ),
            ),
            Validity::Lapsed { window } => said_of_server(
                journal,
                (Priority::Warning, &SERVER_CERTIFICATE_LAPSED),
                &server.name,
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
            (local, address),
            session,
        );
        server.standing = Standing::Asking(Box::new(Asked {
            source,
            socket,
            timer: None,
            sent: NtpTimestamp::default(),
            silent: false,
            validity: agreed.validity,
        }));
        self.source_actions(index, actions, journal);
    }

    /// What server `index`'s source asked for, done.
    fn source_actions(
        &mut self,
        index: usize,
        actions: Vec<NtpSourceAction>,
        journal: &mut dyn Journal,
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
                        self.taken(index);
                    }
                    self.followed(index, update.snapshot.looped, journal);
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
                    said_of_server(
                        journal,
                        (Priority::Warning, &TIME_SERVER_REFUSED_CLIENT),
                        &server.name,
                        format_args!(
                            "{} refused this client, and is left alone for an hour",
                            server.name
                        ),
                    );
                    server.reason = Some("it refused this client".to_owned());
                    // No failure: a route made in the hour does not cut it
                    // short.
                    server.failures = 0;
                    server.standing = Standing::Waiting(Instant::now() + REFUSED_FOR);
                }
                NtpSourceAction::Untaken(untaken) => self.untaken(index, untaken, journal),
            }
        }
    }

    /// Server `index`'s answer measured: its failures counted afresh, and
    /// the reason an answer of its was not taken gone with that answer, so
    /// that the next such answer is said again.
    fn taken(&mut self, index: usize) {
        let server = &mut self.servers[index];
        server.failures = 0;
        if server.reason.as_deref() == Some(Untaken::Untimed.to_string().as_str()) {
            server.reason = None;
        }
    }

    /// Server `index`'s answer not taken, as `untaken` says: said once as
    /// it begins, and its reason until an answer of the server's is taken
    /// again -- an answer of the server's own, sealed, comes once a
    /// request, which a reason said again would repeat.
    fn untaken(&mut self, index: usize, untaken: Untaken, journal: &mut dyn Journal) {
        let server = &mut self.servers[index];
        let reason = untaken.to_string();
        if server.reason.as_deref() != Some(reason.as_str()) {
            said_of_server(
                journal,
                (Priority::Warning, &TIME_ANSWER_NOT_TAKEN),
                &server.name,
                format_args!("{}'s answer is not taken: {reason}", server.name),
            );
            server.reason = Some(reason);
        }
    }

    /// Whether server `index` follows this machine, as its last answer
    /// said (RFC 5905 section 7.3, a timing loop): said once as it begins,
    /// and its reason while it lasts.
    fn followed(&mut self, index: usize, looped: bool, journal: &mut dyn Journal) {
        let server = &mut self.servers[index];
        let reason = Unselectable::Loop.to_string();
        let told = server.reason.as_deref() == Some(reason.as_str());
        if looped && !told {
            said_of_server(
                journal,
                (Priority::Warning, &TIME_SERVER_LOOP),
                &server.name,
                format_args!(
                    "{} follows this machine (a timing loop): its time is not taken",
                    server.name
                ),
            );
            server.reason = Some(reason);
        } else if !looped && told {
            server.reason = None;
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
    fn system_actions(&mut self, actions: Vec<SystemAction>, journal: &mut dyn Journal) {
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

    /// Every timer that ran out, run -- and where a server's last request
    /// had no answer taken by then, said once as its silence begins, after
    /// an answer or at the session's first request alike: lost on its way
    /// either way, too late, or not the server's, so that a clock set a
    /// poll later says why.
    fn timers(&mut self, journal: &mut dyn Journal) {
        let now = Instant::now();
        for index in 0..self.servers.len() {
            let server = &mut self.servers[index];
            let Standing::Asking(asked) = &mut server.standing else {
                continue;
            };
            if asked.timer.is_none_or(|timer| timer > now) {
                continue;
            }
            asked.timer = None;
            let asked_before = asked.sent != NtpTimestamp::default();
            if asked.source.snapshot().reach.unanswered_polls() == 0 {
                asked.silent = false;
            } else if asked_before && !asked.silent {
                asked.silent = true;
                said_of_server(
                    journal,
                    (Priority::Info, &SERVER_SILENT),
                    &server.name,
                    format_args!(
                        "no answer of {}'s to its last request was taken: it is asked again",
                        server.name
                    ),
                );
            }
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
        journal: &mut dyn Journal,
    ) {
        match polled {
            Ok(actions) => self.source_actions(index, actions, journal),
            Err(error) => {
                said_of_server(
                    journal,
                    (Priority::Warning, &TIME_REQUEST_FAILED),
                    &self.servers[index].name,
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

    /// The sockets waited on until the next timer, or `longest`, or the word
    /// to stop ([`Synchroniser::stop_on`]), or what tells of the hypervisor's
    /// clock while it is `awaited` -- which makes it due -- and what came on
    /// them read: the servers' and the kernel's announcements of its routes
    /// ([`Synchroniser::routes_on`]).
    fn waited(
        &mut self,
        longest: Duration,
        awaited: Option<BorrowedFd<'_>>,
        journal: &mut dyn Journal,
    ) {
        let now = Instant::now();
        let mut until = now + longest;
        for server in &self.servers {
            match &server.standing {
                Standing::Asking(asked) => until = until.min(asked.timer.unwrap_or(until)),
                Standing::Waiting(at) => until = until.min(*at),
                Standing::Exchanging(_) => until = until.min(now + EXCHANGES_LOOKED_AT_EVERY),
            }
        }
        if let Some(timer) = self.system_timer {
            until = until.min(timer);
        }
        if let Some(next) = self.guest.as_ref().and_then(|guest| guest.next) {
            until = until.min(next);
        }
        let (asking, ready): (Vec<usize>, _) = {
            // The revocation source's descriptor, where it has one: it
            // outlives the set that borrows it.
            let events = self.renewal.as_ref().and_then(Renewal::events);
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
            // What tells of the hypervisor's clock, then the routes', then
            // the word to stop: `read` takes the servers', the hypervisor's
            // and the routes' alone.
            if let Some(awaited) = &awaited {
                descriptors.push(PollFd::new(awaited, PollFlags::IN));
            }
            if let Some(routes) = &self.routes {
                descriptors.push(PollFd::new(routes, PollFlags::IN));
            }
            if let Some(events) = &events {
                descriptors.push(PollFd::new(events, PollFlags::IN));
            }
            if let Some(stop) = &self.stop {
                descriptors.push(PollFd::new(stop, PollFlags::IN));
            }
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
        self.read((&asking, awaited.is_some()), ready, journal);
    }

    /// What came on the sockets of the servers `asking` that `ready` says
    /// have something, read, the hypervisor's clock made due where what
    /// tells of it -- `told`, after the sockets -- has something, then
    /// the routes announced where the next of `ready` says so, and then the
    /// revocation source renewed where the next after says so -- nothing
    /// where `poll(2)` failed, which it does only when a signal came or the
    /// kernel had no memory for it: the next round waits again.
    fn read(
        &mut self,
        (asking, told): (&[usize], bool),
        ready: Result<Vec<bool>, Errno>,
        journal: &mut dyn Journal,
    ) {
        let ready = match ready {
            Ok(ready) => ready,
            Err(error) => {
                journal.say(
                    Priority::Warning,
                    &TIME_SOCKETS_UNPOLLED,
                    format_args!(
                        "the servers' sockets could not be waited on: {}",
                        said(&error)
                    ),
                );
                return;
            }
        };
        if told
            && ready.get(asking.len()) == Some(&true)
            && let Some(guest) = &mut self.guest
        {
            guest.next = Some(Instant::now());
        }
        for (index, ready) in asking.iter().zip(&ready) {
            if *ready {
                self.received(*index, journal);
            }
        }
        let announcements = asking.len() + usize::from(told);
        let came = match (&self.routes, ready.get(announcements)) {
            (Some(routes), Some(true)) => Some(routes::came(routes)),
            _ => None,
        };
        let source = announcements + usize::from(self.routes.is_some());
        if let Some(renewal) = &mut self.renewal
            && renewal.events().is_some()
            && ready.get(source) == Some(&true)
        {
            renewal.renew();
        }
        if let Some(came) = came {
            self.announced(came, journal);
        }
    }

    /// What came on server `index`'s socket, read and handed to its source.
    fn received(&mut self, index: usize, journal: &mut dyn Journal) {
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
        if received.data_cut {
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
}

/// The field an entry about one time server names it in, as the
/// configuration names it.
pub const TIME_SERVER: FieldName = FieldName::new("ATOMOS_TIME_SERVER");

/// `text`, an instance of `message` at `priority` about the time server
/// `server`, said in `journal` from the line that calls it, the server
/// named in [`TIME_SERVER`].
#[track_caller]
fn said_of_server(
    journal: &mut dyn Journal,
    (priority, message): (Priority, &'static Message),
    server: &str,
    text: impl fmt::Display,
) {
    let text = text.to_string();
    let fields = [(TIME_SERVER, server)];
    journal.record(&Entry::new(priority, message, &text).with(&fields));
}

/// What this boot's record at `path` remembers -- its last trusted moment
/// and whether its clock jumped -- as the clocks read `now`: nothing where
/// there is no record, it cannot be read, or its trusted moment was read
/// later in the boot than now, which no record of this boot's was.
fn remembered(
    path: &std::path::Path,
    now: Option<atomos_time_record::BootMoment>,
) -> (Option<atomos_time_record::BootMoment>, bool) {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| atomos_time_record::Status::read(&text).ok())
        .filter(|status| {
            status
                .trusted
                .is_none_or(|trusted| now.is_some_and(|now| trusted.boottime <= now.boottime))
        })
        .map_or((None, false), |status| (status.trusted, status.jumped))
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
/// kernel, and the address it sends from.
fn connected(address: SocketAddr) -> Result<(UdpSocket, IpAddr), std::io::Error> {
    let local: SocketAddr = if address.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local)?;
    socket.connect(address)?;
    sockopt::set_socket_timestampns(&socket, true).map_err(std::io::Error::from)?;
    let local = socket.local_addr()?.ip();
    Ok((socket, local))
}

/// The key exchange with `name` on `port` -- a `nearby` one asked as
/// atomos's machines ask each other ([`key_exchange::exchange`]): its
/// addresses asked of `resolvers`, each tried in turn, and the NTP server's
/// address it agreed.
///
/// # Errors
///
/// [`Unexchanged`]: no address, or none that agreed keys -- the last one's
/// reason.
pub fn exchanged(
    client: &NtsClient,
    name: &str,
    nearby: bool,
    resolvers: &[SocketAddr],
    port: u16,
    dates: Dates,
) -> Result<(Agreed, SocketAddr), Unexchanged> {
    // Each query's identifier drawn at random (RFC 5452), or no query
    // asked: an identifier that could be foretold is never sent.
    let mut identifiers =
        || atomos_cryptography::random::public_array::<2>().map(u16::from_be_bytes);
    let resolve = |name: &str,
                   identifiers: &mut dyn FnMut() -> Result<
        u16,
        atomos_cryptography::random::Unavailable,
    >| {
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
        match key_exchange::exchange(client, name, nearby, at, dates, EXCHANGED_WITHIN) {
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

/// What [`synchronise`] is handed by its `main`: the key exchange's TLS
/// client, the renewal of the revocation source that client judges by
/// where it judges by one, the descriptor of the word to stop, and that of
/// the routes' announcements.
pub type Given = (
    Result<NtsClient, atomos_cryptography::tls::Error>,
    Option<Renewal>,
    Result<OwnedFd, Errno>,
    Result<OwnedFd, Errno>,
);

/// `atomos-time synchronise`: the clock kept, a round after another until
/// `stop` is readable -- on the machine the signalfd of `SIGTERM`
/// ([`stop_signal`]), systemd's word to stop -- over `client`, the key
/// exchange's TLS client as the machine's store made it
/// ([`NtsClient::machine`]) -- the machine's revocation source renewed by
/// `renewal` in its loop, where it judges by one --, the servers asked
/// again as `routes` announces
/// a route made -- on the machine the kernel's announcements
/// ([`routes::announcements`]) --, the hypervisor's clock read through
/// `hypervisor` where the configuration says there is one.
pub fn synchronise(
    context: &Context,
    (client, renewal, stop, routes): Given,
    hypervisor: &mut dyn Reads,
    journal: &mut dyn Journal,
) -> ExitCode {
    let configuration = match crate::program::configuration(&context.configuration) {
        Ok(configuration) => configuration,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_CONFIGURATION_UNREADABLE,
                said(&error),
            );
            return ExitCode::FAILURE;
        }
    };
    let suffixes = match crate::program::suffixes(&context.suffixes) {
        Ok(suffixes) => suffixes,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_CONFIGURATION_UNREADABLE,
                said(&error),
            );
            return ExitCode::FAILURE;
        }
    };
    let client = match client {
        Ok(client) => client,
        Err(error) => {
            journal.say(Priority::Error, &TIME_SERVICE_NOT_STARTED, said(&error));
            return ExitCode::FAILURE;
        }
    };
    let stop = match stop {
        Ok(stop) => stop,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_SERVICE_NOT_STARTED,
                format_args!("no word to stop can be waited for: {}", said(&error)),
            );
            return ExitCode::FAILURE;
        }
    };
    let routes = match routes {
        Ok(routes) => routes,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_SERVICE_NOT_STARTED,
                format_args!("no route made can be waited for: {}", said(&error)),
            );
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
    synchroniser.started(
        atomos_time_record::waiting::synchronisation(),
        (
            saved::read(&context.saved),
            saved::moment(SystemTime::now()),
        ),
        journal,
    );
    journal.say(
        Priority::Info,
        &TIME_SYNCHRONISATION_STARTED,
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
    // The time saved while the clock is synchronised, every minute and as
    // the process stops.
    let mut saver = Saver::new(
        context.saved.clone(),
        Bounds::of_the_image(configuration.epoch),
    );
    synchroniser.stop_on(stop);
    synchroniser.routes_on(routes);
    if let Some(renewal) = renewal {
        synchroniser.renewing_on(renewal);
    }
    synchroniser.kept(
        hypervisor,
        &mut saver,
        &mut atomos_time_record::waiting::synchronisation,
        journal,
    );
    ExitCode::SUCCESS
}

/// The word to stop, systemd's `SIGTERM`, read from a descriptor rather
/// than caught: blocked in the calling thread and so in every thread it
/// starts after -- the program calls this before it starts any, so that no
/// thread ends the process by the signal's default action -- and the
/// signalfd it is pending on, readable from the moment it comes, whatever
/// the process is doing then.
///
/// # Errors
///
/// What the C library or the kernel answered: `EMFILE` where the process
/// has as many descriptors as it may.
pub fn stop_signal() -> Result<OwnedFd, Errno> {
    let set = SignalSet::empty().with(Signal::TERM)?;
    pthread_sigmask(Masking::Block, set)?;
    signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use atomos_cryptography::nts::{Algorithm, Key};
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_cryptography::tls::{
        NtsClient, Server as TlsServer, Uninterrupted, Validity, Window,
    };
    use atomos_journal::message::Message;
    use atomos_journal::message::time::{
        NTS_KEYS_AGREED, NTS_KEYS_AGREED_AGAIN, NTS_KEYS_NOT_AGREED, SERVER_CERTIFICATE_LAPSED,
        SERVER_CERTIFICATE_PROVISIONAL, SERVER_SILENT, TIME_ANSWER_NOT_TAKEN, TIME_REQUEST_FAILED,
        TIME_ROUTES_UNHEARD, TIME_SERVER_LOOP, TIME_SERVER_REFUSED_CLIENT,
        TIME_SERVERS_ASKED_AGAIN, TIME_SERVICE_NOT_STARTED, TIME_SYNCHRONISATION_STARTED,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_ntp::algorithm::kalman::KalmanControllerMessage;
    use atomos_ntp::identifiers::ReferenceId;
    use atomos_ntp::packet::{self, Answer, NtpLeapIndicator};
    use atomos_ntp::source::NtpSourceAction;
    use atomos_ntp::system::SystemAction;
    use atomos_ntp::time::{NtpDuration, NtpTimestamp};
    use atomos_publicsuffix::SuffixList;
    use atomos_syscall::net::{
        AddressFamily, Shutdown, SocketAddrUnix, SocketType, bind, listen, shutdown, socket,
    };
    use atomos_syscall::ptp::Reading;
    use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use atomos_time_record::{State, Status};

    use super::{
        EXCHANGES_LOOKED_AT_EVERY, FIRST_RETRY, LAST_RETRY, REFUSED_FOR, Standing, Synchroniser,
        UNSET_AGAIN, Unexchanged, nanoseconds, retry_after, seconds, synchronise, timestamp,
    };
    use crate::configuration::{Configuration, Hypervisor, Server};
    use crate::hypervisor::{Reads, Unread};
    use crate::key_exchange::{self, Agreed};
    use crate::lookup;
    use crate::program::{self, Context};
    use crate::steering::{Bounds, Change, Kernel, Moment, Steerer};

    /// Nanoseconds in a second.
    pub(super) const NANOSECONDS: i64 = 1_000_000_000;

    /// The image's date the tests' steerer is bounded by, 2026-12-01: before
    /// the model's wall clock, whose horizon is after it.
    pub(super) const EPOCH: i64 = 1_796_083_200;

    pub(super) fn configuration(names: &[&str], hypervisor: bool) -> Configuration {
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
    pub(super) fn context(directory: &Path) -> Context {
        Context {
            configuration: directory.join("time.yaml"),
            status: directory.join("status"),
            socket: directory.join("steer"),
            resolvers: directory.join("resolv.conf"),
            suffixes: PathBuf::from(atomos_publicsuffix::DEBIAN),
            key_exchange: 1,
            saved: directory.join("clock"),
        }
    }

    /// Debian's Public Suffix List, as the build machine and an image
    /// have it.
    pub(super) fn debian_suffixes() -> SuffixList {
        program::suffixes(Path::new(atomos_publicsuffix::DEBIAN))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Nothing judged by revocation: each test's servers are of its own
    /// world, and the machine's lists are never asked in one.
    pub(super) fn unchecked() -> Checked {
        Checked::Not(Unchecked::TestAuthority)
    }

    pub(super) fn client() -> NtsClient {
        let server = TlsServer::self_certified("localhost").expect("a server");
        NtsClient::trusting_only(
            server.certificate().as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client")
    }

    pub(super) fn synchroniser(names: &[&str], hypervisor: bool, directory: &Path) -> Synchroniser {
        Synchroniser::new(
            &configuration(names, hypervisor),
            &debian_suffixes(),
            client(),
            super::Resolvers::of(directory.join("resolv.conf")),
            &context(directory),
            0.0,
        )
    }

    /// The names of the messages `journal` was told, in order.
    pub(super) fn said(journal: &Recording) -> Vec<&'static str> {
        journal.said()
    }

    /// Each entry `journal` was told, in order: its priority, its
    /// message's name and its text.
    fn told(journal: &Recording) -> Vec<(Priority, &'static str, &str)> {
        journal
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.priority,
                    entry.message.map_or("", |message| message.name),
                    entry.text.as_str(),
                )
            })
            .collect()
    }

    /// The servers the entries of `message` in `journal` name, in order,
    /// as their field [`super::TIME_SERVER`] holds them.
    pub(super) fn servers(journal: &Recording, message: &Message) -> Vec<String> {
        journal
            .of(message)
            .iter()
            .map(|entry| {
                let [(name, server)] = entry.fields.as_slice() else {
                    panic!("one field: {entry:?}");
                };
                assert_eq!(name, super::TIME_SERVER.word());
                server.clone()
            })
            .collect()
    }

    /// The kernel as a model, whose wall clock is `behind` the true time
    /// by what the shared cell says: a step takes it off. It is `marked`
    /// synchronised where a steerer before this one set it. Its boot's
    /// time moves on by the steerer's hold at every reading, so that the
    /// synchronising process's own asking is what a test holds it to.
    #[derive(Debug)]
    pub(super) struct Model {
        pub(super) behind: Arc<Mutex<i64>>,
        pub(super) changes: Vec<Change>,
        pub(super) marked: bool,
        pub(super) boot: i64,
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

        fn boottime(&mut self) -> Result<i64, i32> {
            self.boot += crate::vouched::HELD * 1_000_000_000;
            Ok(self.boot)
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
    pub(super) fn steering<T>(
        directory: &Path,
        (behind, epoch): (&Arc<Mutex<i64>>, i64),
        work: impl FnOnce() -> T + Send,
    ) -> (T, Vec<Change>, Recording)
    where
        T: Send,
    {
        steering_marked(directory, (behind, epoch, false), work)
    }

    /// [`steering`], over a kernel that marks the clock synchronised
    /// where `marked` says: a steerer started over a clock set before.
    pub(super) fn steering_marked<T>(
        directory: &Path,
        (behind, epoch, marked): (&Arc<Mutex<i64>>, i64, bool),
        work: impl FnOnce() -> T + Send,
    ) -> (T, Vec<Change>, Recording)
    where
        T: Send,
    {
        steering_keeping(directory, (behind, epoch, marked), None, work)
    }

    /// [`steering_marked`], the steerer keeping the time the machine
    /// vouches for in `record`'s anchor, as `record`'s judgement found it
    /// at the start, where one is given.
    pub(super) fn steering_keeping<T>(
        directory: &Path,
        (behind, epoch, marked): (&Arc<Mutex<i64>>, i64, bool),
        record: Option<(Box<dyn crate::vouched::Anchor>, crate::vouched::Judged)>,
        work: impl FnOnce() -> T + Send,
    ) -> (T, Vec<Change>, Recording)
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
                boot: 0,
            },
            Bounds::of_the_image(epoch),
        );
        if let Some((anchor, judged)) = record {
            steerer = steerer.keeping(anchor, &judged);
        }
        let mut journal = Recording::default();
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
        (done, steerer.kernel().changes.clone(), journal)
    }

    /// The hypervisor's clock as a test has it: the readings prepared, in
    /// turn.
    pub(super) struct Prepared(pub(super) VecDeque<Result<Reading, Unread>>);

    impl Reads for Prepared {
        fn read(&mut self) -> Result<Reading, Unread> {
            self.0.pop_front().expect("a reading prepared")
        }
    }

    /// A hypervisor whose clock is ahead of the model's wall clock by what
    /// the shared cell says, read each time a second later.
    pub(super) struct Ahead {
        pub(super) behind: Arc<Mutex<i64>>,
        pub(super) second: i64,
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

    /// A word to stop that came already: a pipe whose writing end is
    /// closed, readable at once.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the program's word to stop is a result, and so is the tests'"
    )]
    pub(super) fn stopped() -> Result<std::os::fd::OwnedFd, Errno> {
        let (stop, _) = std::io::pipe().expect("a pipe");
        Ok(stop.into())
    }

    /// A socket of route netlink in no group: no route is ever announced on
    /// it, whatever the machine the test runs on does.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the program's routes are a result, and so are the tests'"
    )]
    pub(super) fn unrouted() -> Result<std::os::fd::OwnedFd, Errno> {
        let socket = atomos_syscall::net::netlink::socket(
            atomos_syscall::net::netlink::ROUTE,
            atomos_syscall::net::Waiting::Returns,
        )
        .expect("a socket of route netlink");
        Ok(socket)
    }

    /// The hypervisor's clock as a test has it, which says the word to
    /// stop as it is read: the round that reads it is the last.
    pub(super) struct Stopping {
        pub(super) readings: Prepared,
        pub(super) stopping: Option<std::io::PipeWriter>,
    }

    impl Reads for Stopping {
        fn read(&mut self) -> Result<Reading, Unread> {
            self.stopping = None;
            self.readings.read()
        }
    }

    /// The hypervisor's clock due at once.
    pub(super) fn due(synchroniser: &mut Synchroniser) {
        synchroniser.guest.as_mut().expect("a guest").next = Some(Instant::now());
    }

    /// Verifies: REQ-TIME-244. Technique: boundary. Oracle: specification.
    ///
    /// The wall clock's reading as the synchronising process takes it: the
    /// seconds from 1970 moved to NTP's era of 1900, and the era turning in
    /// 2036.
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

    /// Verifies: REQ-TIME-167. Technique: boundary. Oracle: specification.
    #[test]
    fn a_failed_key_exchange_is_asked_again_after_a_wait_that_doubles() {
        assert_eq!(retry_after(0), FIRST_RETRY);
        assert_eq!(retry_after(1), FIRST_RETRY);
        assert_eq!(retry_after(2), FIRST_RETRY * 2);
        assert_eq!(retry_after(4), FIRST_RETRY * 8);
        assert_eq!(retry_after(9), LAST_RETRY);
        assert_eq!(retry_after(u32::MAX), LAST_RETRY);
    }

    /// Verifies: REQ-TIME-244. Technique: partition. Oracle: specification.
    #[test]
    fn offsets_convert_between_seconds_and_nanoseconds() {
        assert!((seconds(1_500_000_000) - 1.5).abs() < f64::EPSILON);
        assert_eq!(nanoseconds(NtpDuration::from_seconds(-0.25)), -250_000_000);
        assert_eq!(nanoseconds(NtpDuration::ZERO), 0);
    }

    /// Verifies: REQ-TIME-244. Technique: partition. Oracle: invariant.
    #[test]
    fn the_kernel_s_frequency_is_read_within_its_limits() {
        assert!(super::frequency().abs() <= 500e-6);
    }

    /// The keys of a session both ends hold: the client's sealing key and
    /// the server's, made from the same bytes.
    pub(super) fn keys() -> (Key, Key, Key, Key) {
        let key = |byte| {
            Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[byte; 32])).expect("a key")
        };
        (key(7), key(9), key(7), key(9))
    }

    /// A session agreed with a server answering at `address`, holding
    /// `cookies` cookies; the server's two keys beside it.
    pub(super) fn agreed(cookies: usize) -> (Agreed, Key, Key) {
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
    pub(super) fn answered(responder: &UdpSocket, opening: &Key, sealing: &Key) {
        answered_over(responder, (opening, sealing), NtpDuration::ZERO);
    }

    /// [`answered`], its round trip as the client measures it `longer`
    /// than the loopback's: the answer says it left that long before the
    /// request came -- which no honest server says, and which the client's
    /// arithmetic (RFC 5905 section 8) takes as a round trip that long
    /// more, half of it each way. A path that long, without a pause.
    pub(super) fn answered_over(
        responder: &UdpSocket,
        (opening, sealing): (&Key, &Key),
        longer: NtpDuration,
    ) {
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
                    receive: now + longer / 2,
                    transmit: now - longer / 2,
                },
                &[vec![42; 16]],
                sealing,
            )
            .expect("an answer");
        responder.send_to(&answer, from).expect("answered");
    }

    /// The request `responder` took, opened with `opening`, answered by a
    /// server of stratum 2 that follows the machine it came from -- its
    /// reference that machine's address, as RFC 5905 names it -- sealed
    /// with `sealing`.
    pub(super) fn answered_by_a_follower(responder: &UdpSocket, opening: &Key, sealing: &Key) {
        answered_saying(responder, (opening, sealing), |now, from| Answer {
            leap: NtpLeapIndicator::NoWarning,
            stratum: 2,
            precision: -20,
            root_delay: NtpDuration::ZERO,
            root_dispersion: NtpDuration::ZERO,
            reference_id: ReferenceId::of_address(from),
            reference_timestamp: now,
            receive: now,
            transmit: now,
        });
    }

    /// The request `responder` hears, answered sealed with what `said`
    /// makes of the time and the client's address.
    fn answered_saying(
        responder: &UdpSocket,
        (opening, sealing): (&Key, &Key),
        said: impl FnOnce(NtpTimestamp, IpAddr) -> Answer,
    ) {
        let mut datagram = [0_u8; 2048];
        let (length, from) = heard(responder, &mut datagram);
        let request = packet::read(&datagram[..length], opening).expect("an authentic request");
        let now = timestamp(clock_gettime(ClockId::Realtime).expect("the time"));
        let answer = request
            .answer(&said(now, from.ip()), &[vec![42; 16]], sealing)
            .expect("an answer");
        responder.send_to(&answer, from).expect("answered");
    }

    /// A responder on a port of the loopback, bound to port 0 and held.
    pub(super) fn responder() -> (UdpSocket, SocketAddr) {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let address = socket.local_addr().expect("its address");
        (socket, address)
    }

    /// A request `responder` took, within the strictest bound.
    pub(super) fn heard(responder: &UdpSocket, datagram: &mut [u8]) -> (usize, SocketAddr) {
        Uninterrupted::new(responder, Timeout::Answer.duration())
            .received(|socket| socket.recv_from(datagram))
            .expect("a request")
    }

    /// The timer of server `index` run out.
    pub(super) fn timed_out(synchroniser: &mut Synchroniser, index: usize) {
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

    /// Verifies: REQ-TIME-50, REQ-TIME-75. Technique: state-transition, partition. Oracle: specification.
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
        let mut journal = Recording::default();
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
        assert_eq!(
            servers(&journal, &SERVER_CERTIFICATE_LAPSED),
            ["ptbtime1.ptb.de"],
            "{journal:?}"
        );
        assert_eq!(
            journal.of(&SERVER_CERTIFICATE_LAPSED)[0].priority,
            Priority::Warning
        );
        assert_eq!(
            servers(&journal, &SERVER_CERTIFICATE_PROVISIONAL),
            ["ptbtime2.ptb.de"],
            "{journal:?}"
        );
        assert_eq!(
            journal.of(&SERVER_CERTIFICATE_PROVISIONAL)[0].priority,
            Priority::Info
        );
        assert_eq!(
            servers(&journal, &NTS_KEYS_AGREED),
            ["ptbtime1.ptb.de", "ptbtime2.ptb.de", "sth1.nts.netnod.se"]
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
        assert_eq!(
            servers(&journal, &NTS_KEYS_AGREED_AGAIN),
            ["ptbtime1.ptb.de", "ptbtime2.ptb.de"],
            "{journal:?}"
        );
    }

    /// Verifies: REQ-TIME-50. Technique: state-transition. Oracle: specification.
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
            let mut journal = Recording::default();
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
            assert_eq!(said(&journal), ["nts-keys-agreed-again"]);
            assert_eq!(
                servers(&journal, &NTS_KEYS_AGREED_AGAIN),
                ["ptbtime1.ptb.de"]
            );
        }
    }

    /// Verifies: REQ-TIME-64, REQ-TIME-229, REQ-TIME-75. Technique: partition. Oracle: specification.
    #[test]
    fn a_server_that_follows_this_machine_is_unsynchronised_said_once_over_ipv4_and_ipv6() {
        for loopback in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::from(Ipv6Addr::LOCALHOST),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let responder = UdpSocket::bind((loopback, 0)).expect("a port of the loopback");
            let address = responder.local_addr().expect("its address");
            let mut journal = Recording::default();
            let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
            let (agreed, opening, sealing) = agreed(8);
            synchroniser.asking(0, agreed, address, &mut journal);
            // Two answers of a follower: the loop said once, its time
            // never taken.
            for _ in 0..2 {
                timed_out(&mut synchroniser, 0);
                synchroniser.timers(&mut journal);
                answered_by_a_follower(&responder, &opening, &sealing);
                synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
            }
            let status = synchroniser.status();
            let source = &status.sources[0];
            assert_eq!(source.state, State::Unsynchronised, "{loopback}");
            assert_eq!(
                source.reason.as_deref(),
                Some("it follows this machine (a timing loop)")
            );
            assert_eq!(
                servers(&journal, &TIME_SERVER_LOOP),
                ["localhost"],
                "{journal:?}"
            );
            assert_eq!(journal.of(&TIME_SERVER_LOOP)[0].priority, Priority::Warning);
            // Following another again, the reason goes.
            synchroniser.followed(0, false, &mut journal);
            assert_eq!(synchroniser.servers[0].reason, None);
        }
    }

    /// Verifies: REQ-TIME-259, REQ-TIME-251. Technique: state-transition. Oracle: specification.
    ///
    /// A server that answers with a transmit timestamp of nought: its
    /// answer not taken, and why said once while it lasts -- two such
    /// answers, one line --, the reason its status says; an answer of its
    /// measured ends it, and the next such answer is said again.
    #[test]
    fn an_answer_without_a_time_is_said_once_while_it_lasts_and_again_after_one_taken() {
        let directory = tempfile::tempdir().expect("a directory");
        let (responder, address) = responder();
        let mut journal = Recording::default();
        let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
        let (agreed, opening, sealing) = agreed(8);
        synchroniser.asking(0, agreed, address, &mut journal);
        let untimed = |now: NtpTimestamp, _: IpAddr| Answer {
            leap: NtpLeapIndicator::NoWarning,
            stratum: 1,
            precision: -20,
            root_delay: NtpDuration::ZERO,
            root_dispersion: NtpDuration::ZERO,
            reference_id: ReferenceId::from_bytes(*b"PTB\0"),
            reference_timestamp: now,
            receive: NtpTimestamp::default(),
            transmit: NtpTimestamp::default(),
        };
        let untimed_round = |synchroniser: &mut Synchroniser, journal: &mut Recording| {
            timed_out(synchroniser, 0);
            synchroniser.timers(journal);
            answered_saying(&responder, (&opening, &sealing), untimed);
            synchroniser.waited(Timeout::Answer.duration(), None, journal);
        };
        let reason = "it answered with a transmit timestamp of nought, which is no time";
        for _ in 0..2 {
            untimed_round(&mut synchroniser, &mut journal);
        }
        let status = synchroniser.status();
        assert_eq!(status.sources[0].reason.as_deref(), Some(reason));
        assert_eq!(
            servers(&journal, &TIME_ANSWER_NOT_TAKEN),
            ["localhost"],
            "{journal:?}"
        );
        let entries = journal.of(&TIME_ANSWER_NOT_TAKEN);
        assert_eq!(entries[0].priority, Priority::Warning);
        assert_eq!(
            entries[0].text,
            format!("localhost's answer is not taken: {reason}")
        );
        // An answer of its measured, a round of its own: the reason goes,
        // and the next answer without a time is said again.
        timed_out(&mut synchroniser, 0);
        synchroniser.timers(&mut journal);
        answered(&responder, &opening, &sealing);
        synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
        assert_eq!(synchroniser.servers[0].reason, None, "{journal:?}");
        untimed_round(&mut synchroniser, &mut journal);
        assert_eq!(
            servers(&journal, &TIME_ANSWER_NOT_TAKEN),
            ["localhost", "localhost"],
            "{journal:?}"
        );
    }

    /// Verifies: REQ-TIME-229, REQ-TIME-36, REQ-TIME-19. Technique: scenario. Oracle: specification.
    #[test]
    fn a_server_is_asked_its_answer_measured_and_its_silence_counted() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(0));
        let (responder, address) = responder();
        let mut journal = Recording::default();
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
                synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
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
                // Its silence said once, as it began, and not at every
                // request after.
                assert_eq!(
                    servers(&journal, &SERVER_SILENT),
                    ["localhost"],
                    "{journal:?}"
                );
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
        assert_eq!(
            servers(&journal, &NTS_KEYS_AGREED),
            ["localhost"],
            "{journal:?}"
        );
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

    /// Verifies: M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// A session whose first request has no answer -- the red that set the
    /// clock a poll late (clockdevicewait, 2026-12-27) -- says so at its
    /// second request, once while the silence lasts, and anew once an
    /// answer came and the request after it is not answered either. Three
    /// requests at most go while a source was never reached: its fourth
    /// timer gives the session up.
    #[test]
    fn a_session_s_first_request_unanswered_is_said_at_its_second() {
        let directory = tempfile::tempdir().expect("a directory");
        let (responder, address) = responder();
        let mut journal = Recording::default();
        let mut synchroniser = synchroniser(
            // A server of no known operator beside a known one never
            // reached: its answer is measured and outvoted, and sets nothing.
            &["localhost", "ptbtime1.ptb.de"],
            false,
            directory.path(),
        );
        let (agreed, opening, sealing) = agreed(8);
        synchroniser.asking(0, agreed, address, &mut journal);
        let silence = "no answer of localhost's to its last request was taken: it is asked again";
        let silences = |journal: &Recording| {
            journal
                .of(&SERVER_SILENT)
                .iter()
                .filter(|entry| entry.priority == Priority::Info && entry.text == silence)
                .count()
        };
        let mut datagram = [0_u8; 2048];
        // The first request goes, and is lost: nothing said yet.
        synchroniser.timers(&mut journal);
        heard(&responder, &mut datagram);
        assert_eq!(silences(&journal), 0);
        // The second goes: the first's loss said.
        timed_out(&mut synchroniser, 0);
        synchroniser.timers(&mut journal);
        heard(&responder, &mut datagram);
        assert_eq!(silences(&journal), 1, "{journal:?}");
        // The third goes, the silence lasting: not said again. It is
        // answered.
        timed_out(&mut synchroniser, 0);
        synchroniser.timers(&mut journal);
        answered(&responder, &opening, &sealing);
        synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
        assert_eq!(silences(&journal), 1, "{journal:?}");
        assert!(synchroniser.status().sources[0].offset.is_some());
        // The fourth goes after an answer: nothing to say. It is lost.
        timed_out(&mut synchroniser, 0);
        synchroniser.timers(&mut journal);
        heard(&responder, &mut datagram);
        assert_eq!(silences(&journal), 1, "{journal:?}");
        // The fifth: said anew; the sixth, the silence lasting: not again.
        for _ in 0..2 {
            timed_out(&mut synchroniser, 0);
            synchroniser.timers(&mut journal);
            heard(&responder, &mut datagram);
            assert_eq!(silences(&journal), 2, "{journal:?}");
        }
    }

    /// Verifies: REQ-TIME-248. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_datagram_cut_short_or_none_at_all_is_passed_over() {
        let directory = tempfile::tempdir().expect("a directory");
        let (responder, address) = responder();
        let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
        let (agreed, _, _) = agreed(8);
        let mut journal = Recording::default();
        synchroniser.asking(0, agreed, address, &mut journal);
        synchroniser.timers(&mut journal);
        let mut datagram = [0_u8; 2048];
        let (_, from) = heard(&responder, &mut datagram);
        // Nothing there yet.
        synchroniser.received(0, &mut journal);
        // More than an answer can be: read cut short, and dropped.
        responder.send_to(&[0; 5000], from).expect("sent");
        synchroniser.read((&[0], false), Ok(vec![true]), &mut journal);
        // A failed wait reads nothing, and says so.
        synchroniser.read((&[0], false), Err(Errno::INTR), &mut journal);
        assert!(
            said(&journal).contains(&"time-sockets-unpolled"),
            "{journal:?}"
        );
        assert!(matches!(
            synchroniser.servers[0].standing,
            Standing::Asking(_)
        ));
        assert_eq!(synchroniser.status().sources[0].offset, Some(0));
        // Never answered, it is unreached.
        assert_eq!(synchroniser.status().sources[0].state, State::Unreached);
    }

    /// Verifies: REQ-TIME-167, REQ-TIME-193. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    fn a_refusal_or_a_failed_session_leaves_the_server_waiting() {
        let directory = tempfile::tempdir().expect("a directory");
        let (responder, address) = responder();
        let mut synchroniser = synchroniser(&["localhost"], false, directory.path());
        let mut journal = Recording::default();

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
        assert_eq!(
            servers(&journal, &TIME_SERVER_REFUSED_CLIENT),
            ["localhost"],
            "{journal:?}"
        );
        // A server no longer asked reads nothing, nor one with nothing come.
        synchroniser.received(0, &mut journal);
        synchroniser.read((&[0], false), Ok(vec![false]), &mut journal);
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
        assert_eq!(servers(&journal, &TIME_REQUEST_FAILED), ["localhost"]);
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

    /// Verifies: REQ-TIME-167, REQ-TIME-35, REQ-TIME-45, REQ-TIME-159. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    fn key_exchanges_that_fail_are_asked_again_later_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(
            &["unresolvable.example", "127.0.0.1"],
            false,
            directory.path(),
        );
        let mut journal = Recording::default();
        let deadline = Instant::now() + Timeout::Answer.duration();
        while synchroniser
            .servers
            .iter()
            .any(|server| server.failures == 0)
        {
            assert!(Instant::now() < deadline, "{journal:?}");
            synchroniser.round(
                &mut Prepared(VecDeque::new()),
                EXCHANGES_LOOKED_AT_EVERY,
                &mut journal,
            );
        }
        let mut failed = servers(&journal, &NTS_KEYS_NOT_AGREED);
        failed.sort();
        assert_eq!(failed, ["127.0.0.1", "unresolvable.example"], "{journal:?}");
        assert!(
            journal
                .of(&NTS_KEYS_NOT_AGREED)
                .iter()
                .all(|entry| entry.priority == Priority::Warning)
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
        assert_eq!(Status::read(&written).expect("a record"), status);
        // Everyone's to read, whatever the process's umask.
        let mode = std::fs::metadata(directory.path().join("status"))
            .expect("the record")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    /// A synchroniser of one server it cannot reach, its first key
    /// exchange failed and waited after, hearing the routes on the second of
    /// a pair of sockets whose first is handed back.
    fn failed_once(directory: &Path) -> (Synchroniser, std::os::fd::OwnedFd, Recording) {
        let mut synchroniser = synchroniser(&["unresolvable.example"], false, directory);
        let mut journal = Recording::default();
        let deadline = Instant::now() + Timeout::Answer.duration();
        while synchroniser.servers[0].failures == 0 {
            assert!(Instant::now() < deadline, "{:?}", said(&journal));
            synchroniser.round(
                &mut Prepared(VecDeque::new()),
                EXCHANGES_LOOKED_AT_EVERY,
                &mut journal,
            );
        }
        let (announcing, heard) = super::routes::tests::pair();
        synchroniser.routes_on(heard);
        (synchroniser, announcing, journal)
    }

    /// Verifies: REQ-UPDATE-243. Technique: state-transition. Oracle: specification.
    ///
    /// The time service acts when the network comes: a route made has a
    /// server waiting after a failure asked again without its wait, no
    /// sooner than [`FIRST_RETRY`] after its last exchange began, its waits
    /// started over; the kernel's announcements written as it writes them.
    #[test]
    fn a_route_made_has_a_server_waiting_after_a_failure_asked_without_its_wait() {
        let directory = tempfile::tempdir().expect("a directory");
        let (mut synchroniser, announcing, _) = failed_once(directory.path());
        let Standing::Waiting(before) = synchroniser.servers[0].standing else {
            unreachable!("waiting after its failure");
        };
        assert!(before > Instant::now(), "a wait after the failure");
        // A local route says no way: the wait stands.
        atomos_syscall::net::send(
            &announcing,
            &super::routes::tests::announced(super::routes::tests::made(
                super::routes::tests::LOCAL,
            )),
        )
        .expect("announced");
        let mut journal = Recording::default();
        synchroniser.waited(Duration::ZERO, None, &mut journal);
        assert!(matches!(synchroniser.servers[0].standing, Standing::Waiting(at) if at == before));
        assert_eq!(synchroniser.servers[0].failures, 1);
        assert_eq!(synchroniser.routed, None);
        assert!(journal.entries.is_empty(), "{:?}", journal.entries);
        // A unicast route: the round's longest wait ended by it, and the
        // server, whose exchange began a moment ago and which waits the
        // longest wait, due its first wait after that exchange began -- or
        // now, where the test was held past it.
        let begun = Instant::now();
        synchroniser.servers[0].begun = Some(begun);
        synchroniser.servers[0].standing = Standing::Waiting(begun + LAST_RETRY);
        atomos_syscall::net::send(
            &announcing,
            &super::routes::tests::announced(super::routes::tests::made(
                atomos_netlink::route::UNICAST,
            )),
        )
        .expect("announced");
        let started = Instant::now();
        synchroniser.waited(LAST_RETRY, None, &mut journal);
        assert!(started.elapsed() < Timeout::Answer.duration());
        let Standing::Waiting(at) = synchroniser.servers[0].standing else {
            unreachable!("waiting after the route");
        };
        assert!(
            at >= begun + FIRST_RETRY,
            "asked no sooner than its first wait"
        );
        assert!(at <= (begun + FIRST_RETRY).max(Instant::now()));
        assert_eq!(synchroniser.servers[0].failures, 0);
        assert!(synchroniser.routed.is_some());
        assert_eq!(
            told(&journal),
            [(
                Priority::Info,
                TIME_SERVERS_ASKED_AGAIN.name,
                "a route was made: 1 server(s) asked again without their waits"
            )]
        );
        // Another route, with no server waiting after a failure: its moment
        // kept, nothing said.
        let first = synchroniser.routed;
        atomos_syscall::net::send(
            &announcing,
            &super::routes::tests::announced(super::routes::tests::made(
                atomos_netlink::route::UNICAST,
            )),
        )
        .expect("announced");
        let mut journal = Recording::default();
        synchroniser.waited(LAST_RETRY, None, &mut journal);
        assert!(synchroniser.routed > first);
        assert!(journal.entries.is_empty(), "{:?}", journal.entries);
        // A server failed again whose last exchange began longer ago than
        // the first wait: due now.
        let long_ago = Instant::now()
            .checked_sub(FIRST_RETRY)
            .expect("a moment the first wait ago");
        synchroniser.servers[0].begun = Some(long_ago);
        synchroniser.servers[0].failures = 3;
        synchroniser.servers[0].standing = Standing::Waiting(Instant::now() + LAST_RETRY);
        atomos_syscall::net::send(
            &announcing,
            &super::routes::tests::announced(super::routes::tests::made(
                atomos_netlink::route::UNICAST,
            )),
        )
        .expect("announced");
        synchroniser.waited(LAST_RETRY, None, &mut journal);
        assert!(
            matches!(synchroniser.servers[0].standing, Standing::Waiting(at) if at <= Instant::now())
        );
        assert_eq!(synchroniser.servers[0].failures, 0);
        // A server that refused this client keeps its hour.
        synchroniser.servers[0].failures = 2;
        let mut journal = Recording::default();
        let (_responder, address) = responder();
        synchroniser.asking(0, agreed(8).0, address, &mut journal);
        synchroniser.source_actions(0, vec![NtpSourceAction::Demobilise], &mut journal);
        assert_eq!(synchroniser.servers[0].failures, 0);
        let Standing::Waiting(refused) = synchroniser.servers[0].standing else {
            unreachable!("waiting after the refusal");
        };
        atomos_syscall::net::send(
            &announcing,
            &super::routes::tests::announced(super::routes::tests::made(
                atomos_netlink::route::UNICAST,
            )),
        )
        .expect("announced");
        synchroniser.waited(LAST_RETRY, None, &mut journal);
        assert!(matches!(synchroniser.servers[0].standing, Standing::Waiting(at) if at == refused));
    }

    /// Verifies: REQ-UPDATE-243. Technique: state-transition. Oracle: specification.
    ///
    /// A route made while a key exchange is under way is not lost to its
    /// failure: the server is asked again without its wait, no sooner than
    /// [`FIRST_RETRY`] after the exchange began, and one begun after the
    /// route waits as before.
    #[test]
    fn a_key_exchange_begun_before_a_route_was_made_is_asked_again_without_its_wait() {
        let directory = tempfile::tempdir().expect("a directory");
        let (mut synchroniser, _announcing, _) = failed_once(directory.path());
        // Begun at the very moment of the route: before it, as a route
        // and an exchange begun in the same instant are taken.
        let begun = Instant::now();
        synchroniser.servers[0].standing = Standing::Exchanging(begun);
        synchroniser.servers[0].begun = Some(begun);
        synchroniser.routed = Some(begun);
        let failure = Unexchanged::Unresolved {
            name: "unresolvable.example".to_owned(),
            source: lookup::Error::Addressless {
                name: "unresolvable.example".to_owned(),
            },
        };
        let mut journal = Recording::default();
        synchroniser.unexchanged(0, &failure, &mut journal);
        assert!(matches!(synchroniser.servers[0].standing,
            Standing::Waiting(at) if at >= begun + FIRST_RETRY
                && at <= (begun + FIRST_RETRY).max(Instant::now())));
        assert_eq!(synchroniser.servers[0].failures, 0);
        let not_agreed = journal.of(&NTS_KEYS_NOT_AGREED);
        let [entry] = not_agreed.as_slice() else {
            panic!("one entry of keys not agreed: {:?}", journal.entries);
        };
        assert_eq!(entry.priority, Priority::Warning);
        assert!(
            entry.text.starts_with(
                "no keys agreed with unresolvable.example, asked again without its wait, as a \
                 route was made since: unresolvable.example could not be resolved"
            ),
            "{entry:?}"
        );
        // Begun after the last route -- the first wait after it, any moment
        // after does --: its wait doubles from the first.
        synchroniser.servers[0].standing = Standing::Exchanging(begun + FIRST_RETRY);
        let mut journal = Recording::default();
        synchroniser.unexchanged(0, &failure, &mut journal);
        assert!(
            matches!(synchroniser.servers[0].standing, Standing::Waiting(at) if at > Instant::now())
        );
        assert_eq!(synchroniser.servers[0].failures, 1);
        assert!(
            journal
                .of(&NTS_KEYS_NOT_AGREED)
                .iter()
                .any(|entry| entry.text.contains("asked again in 4 s")),
            "{:?}",
            journal.entries
        );
    }

    /// Verifies: REQ-TIME-273. Technique: decision-table -- a certificate
    /// refused while the clock is not set and judged at a time vouched for,
    /// at the image's date, once the clock is set, and another failure.
    /// Oracle: specification: only the first names the time vouched for
    /// and the one way to lower it, in the entry and in the status.
    #[test]
    fn a_certificate_refused_at_a_time_vouched_for_names_the_way_back() {
        let directory = tempfile::tempdir().expect("a directory");
        let (mut synchroniser, _announcing, _) = failed_once(directory.path());
        let refused = Unexchanged::Exchange(key_exchange::Error::Tls(
            atomos_cryptography::tls::Error::Unmet {
                host: "ptbtime1.ptb.de".to_owned(),
                why: "certificate verify failed: certificate has expired".to_owned(),
            },
        ));
        let unresolved = Unexchanged::Unresolved {
            name: "unresolvable.example".to_owned(),
            source: lookup::Error::Addressless {
                name: "unresolvable.example".to_owned(),
            },
        };
        let image = synchroniser.image;
        for (floor, set, failure, named) in [
            (image + 86_400 * 3_650, false, &refused, true),
            (image, false, &refused, false),
            (image + 86_400 * 3_650, true, &refused, false),
            (image + 86_400 * 3_650, false, &unresolved, false),
        ] {
            synchroniser.floor = floor;
            synchroniser.set = set;
            let mut journal = Recording::default();
            synchroniser.unexchanged(0, failure, &mut journal);
            let [entry]: [_; 1] = journal
                .of(&NTS_KEYS_NOT_AGREED)
                .try_into()
                .expect("one entry of keys not agreed");
            let way_back = format!(
                "its certificate was judged at {} at the earliest, the latest time the machine \
                 vouches for",
                Moment::whole(floor)
            );
            assert_eq!(
                entry.text.contains(&way_back)
                    && entry.text.contains("as root, `atomos-time vouched forget`"),
                named,
                "{floor} {set}: {entry:?}"
            );
            assert_eq!(
                synchroniser.servers[0]
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("vouched forget")),
                named
            );
        }
    }

    /// Verifies: REQ-UPDATE-243. Technique: fault-injection. Oracle: specification.
    ///
    /// A socket of routes that cannot be read -- a pipe in its place -- ends
    /// no round's wait for ever: the routes are heard no more, said, and
    /// the server's wait is unchanged.
    #[test]
    fn routes_that_cannot_be_read_are_let_go_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let (mut synchroniser, _announcing, _) = failed_once(directory.path());
        let (pipe, writer) = std::io::pipe().expect("a pipe");
        drop(writer);
        synchroniser.routes_on(pipe.into());
        let mut journal = Recording::default();
        synchroniser.waited(Duration::ZERO, None, &mut journal);
        assert!(synchroniser.routes.is_none());
        assert_eq!(synchroniser.servers[0].failures, 1);
        assert_eq!(
            told(&journal),
            [(
                Priority::Warning,
                TIME_ROUTES_UNHEARD.name,
                "the kernel's routes could not be read, and are heard no more: a server is asked \
                 again after its wait alone: Socket operation on non-socket (os error 88)"
            )]
        );
    }

    /// Verifies: REQ-UPDATE-243. Technique: fault-injection. Oracle: specification.
    ///
    /// A process that may open no socket of routes ends, said: a version
    /// whose time service cannot hear the network come fails its trial
    /// rather than wait out a server's doubled waits unsaid.
    #[test]
    fn the_program_ends_where_no_route_can_be_waited_for() {
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        std::fs::write(&context.configuration, configuration(&[], false).written())
            .expect("written");
        let mut journal = Recording::default();
        assert_eq!(
            synchronise(
                &context,
                (
                    NtsClient::machine(unchecked()),
                    None,
                    stopped(),
                    Err(Errno::PERM)
                ),
                &mut Prepared(VecDeque::new()),
                &mut journal,
            ),
            ExitCode::FAILURE
        );
        assert!(
            journal
                .of(&TIME_SERVICE_NOT_STARTED)
                .iter()
                .any(|entry| entry.priority == Priority::Error
                    && entry.text.starts_with("no route made can be waited for: ")),
            "{:?}",
            journal.entries
        );
    }

    /// Verifies: REQ-TIME-172. Technique: state-transition. Oracle: specification.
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

    /// Verifies: REQ-TIME-247. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_client_the_machine_s_store_cannot_make_ends_the_program() {
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        std::fs::write(
            &context.configuration,
            configuration(&["ptbtime1.ptb.de"], false).written(),
        )
        .expect("written");
        let mut journal = Recording::default();
        assert_eq!(
            synchronise(
                &context,
                (
                    Err(atomos_cryptography::tls::Error::Rootless),
                    None,
                    stopped(),
                    unrouted()
                ),
                &mut Prepared(VecDeque::new()),
                &mut journal,
            ),
            ExitCode::FAILURE
        );
        assert_eq!(said(&journal), ["time-service-not-started"]);
        assert_eq!(journal.entries[0].priority, Priority::Error);
    }

    /// Verifies: REQ-TIME-37, REQ-TIME-188. Technique: scenario, fault-injection. Oracle: specification.
    #[test]
    fn the_program_reads_its_configuration_and_then_keeps_the_clock() {
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        let mut journal = Recording::default();
        let mut hypervisor = Prepared(VecDeque::new());
        // No configuration.
        assert_eq!(
            synchronise(
                &context,
                (NtsClient::machine(unchecked()), None, stopped(), unrouted()),
                &mut hypervisor,
                &mut journal,
            ),
            ExitCode::FAILURE
        );
        assert_eq!(said(&journal), ["time-configuration-unreadable"]);
        // No Public Suffix List to tell operators by.
        let written = configuration(&["ptbtime1.ptb.de"], false);
        std::fs::write(&context.configuration, written.written()).expect("written");
        let mut listless = context.clone();
        listless.suffixes = directory.path().join("missing.dat");
        let mut journal = Recording::default();
        assert_eq!(
            synchronise(
                &listless,
                (NtsClient::machine(unchecked()), None, stopped(), unrouted()),
                &mut hypervisor,
                &mut journal,
            ),
            ExitCode::FAILURE
        );
        assert_eq!(said(&journal), ["time-configuration-unreadable"]);
        // Servers alone: the kernel released and told unsynchronised --
        // here asked of a steerer that is not there -- and no round.
        std::fs::write(
            &context.configuration,
            configuration(&["ptbtime1.ptb.de"], false).written(),
        )
        .expect("written");
        let mut journal = Recording::default();
        assert_eq!(
            synchronise(
                &context,
                (NtsClient::machine(unchecked()), None, stopped(), unrouted()),
                &mut hypervisor,
                &mut journal,
            ),
            ExitCode::SUCCESS
        );
        // Neither the release nor the status could be asked -- nor the
        // floor, where the clock is not set -- and then the keeping begins.
        // The test machine's kernel may mark its clock set: found so, or
        // not, as it says.
        let found_set = said(&journal).contains(&"clock-found-set");
        let told: Vec<&str> = said(&journal)
            .into_iter()
            .filter(|name| *name != "clock-found-set")
            .collect();
        let floor_asked = usize::from(!found_set);
        assert_eq!(
            told,
            [
                &["steerer-not-asked"; 2][..],
                &["steerer-not-asked"; 1][..floor_asked],
                &["time-synchronisation-started"][..],
            ]
            .concat(),
            "{journal:?}"
        );

        // And the hypervisor's clock: one round, which reads it.
        std::fs::write(&context.configuration, configuration(&[], true).written())
            .expect("written");
        let (stop, stopping) = std::io::pipe().expect("a pipe");
        let mut hypervisor = Stopping {
            readings: Prepared(VecDeque::from([Err(Unread::Unnamed)])),
            stopping: Some(stopping),
        };
        let mut journal = Recording::default();
        assert_eq!(
            synchronise(
                &context,
                (
                    NtsClient::machine(unchecked()),
                    None,
                    Ok(stop.into()),
                    unrouted()
                ),
                &mut hypervisor,
                &mut journal,
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(hypervisor.readings.0.len(), 0);
        assert_eq!(
            journal.of(&TIME_SYNCHRONISATION_STARTED).len(),
            1,
            "{journal:?}"
        );
    }

    /// Verifies: REQ-TIME-45. Technique: boundary, scenario. Oracle: specification.
    #[test]
    fn the_record_is_there_from_the_start_with_nothing_to_keep_the_clock_by() {
        // `atomos-time status` answers from the moment the time service
        // runs (the claim `time:kept`) -- on a machine with no server it
        // reaches and no hypervisor's clock, whose first round waits
        // `LAST_RETRY`, as anywhere: the installed machines of the QEMU
        // tier, on a network the internet is not on (2026-12-23). The
        // input: a boundary -- no source at all, and no round. Judged by
        // the record read back, unsynchronised and of no source.
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        std::fs::write(&context.configuration, configuration(&[], false).written())
            .expect("written");
        let mut journal = Recording::default();
        assert_eq!(
            synchronise(
                &context,
                (NtsClient::machine(unchecked()), None, stopped(), unrouted()),
                &mut Prepared(VecDeque::new()),
                &mut journal,
            ),
            ExitCode::SUCCESS
        );
        let written = std::fs::read_to_string(&context.status).unwrap_or_else(|error| {
            panic!("no record: {}\n{journal:?}", atomos_error::said(&error))
        });
        let status = Status::read(&written).expect("a record");
        assert!(!status.synchronised, "{written}");
        assert!(status.sources.is_empty(), "{written}");
    }
}
