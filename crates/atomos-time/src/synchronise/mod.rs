// SPDX-License-Identifier: Apache-2.0

//! `atomos-time synchronise`: the clock kept from the servers the build
//! names and, on a virtual machine, from the hypervisor's clock (decision
//! 0207). The process holds no capability: it asks, measures and decides,
//! and hands what the controller decides to the steerer.
//!
//! One thread waits on every server's socket at once (`poll(2)`) and on the
//! earliest timer of the sources and the controller; each server's key
//! exchange runs on a thread of its own, its name asked of the resolver
//! with checking disabled first ([`crate::lookup`]) -- and where the name
//! gives no address, or none that agrees keys, the addresses shipped
//! beside it ([`exchanged`]) -- and comes back over a channel. A server
//! whose key exchange fails is asked again after 4 s,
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
    SERVER_CERTIFICATE_PROVISIONAL, SERVER_SILENT, TIME_ANSWER_MEASURED, TIME_ANSWER_NOT_TAKEN,
    TIME_ANSWER_UNMEASURED, TIME_CONFIGURATION_UNREADABLE, TIME_REQUEST_FAILED, TIME_REQUEST_SENT,
    TIME_ROUTES_UNHEARD, TIME_SERVER_LOOP, TIME_SERVER_REFUSED_CLIENT, TIME_SERVERS_ASKED_AGAIN,
    TIME_SERVICE_NOT_STARTED, TIME_SOCKETS_UNPOLLED, TIME_SYNCHRONISATION_STARTED,
};
use atomos_journal::{Journal, Priority};
use atomos_ntp::algorithm::kalman::{AlgorithmConfiguration, KalmanControllerMessage};
use atomos_ntp::algorithm::{ClockAction, ObservableSourceTimedata};
use atomos_ntp::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
use atomos_ntp::packet::NtpLeapIndicator;
use atomos_ntp::source::{
    NtpSource, NtpSourceAction, NtsSession, OneWaySource, Unselectable, Untaken,
};
use atomos_ntp::system::{System, SystemAction};
use atomos_ntp::time::{NtpDuration, NtpInstant, NtpTimestamp};
use atomos_publicsuffix::SuffixList;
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
    /// Whether what came and measured nothing was said since its last
    /// request left: once a request, so that datagrams sent in its name,
    /// which anybody can, flood no journal.
    unmeasured: bool,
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
    /// The addresses shipped beside its name, asked where its name gives
    /// none that agrees keys.
    hints: Vec<IpAddr>,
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
type Exchanged = (usize, Result<Agreement, Unexchanged>);

/// What a key exchange agreed, and where.
#[derive(Debug)]
pub struct Agreement {
    /// The keys, the cookies and the server to ask.
    pub agreed: Agreed,
    /// Where the time is asked: the server the answer names, at the
    /// address that agreed where that is the server itself.
    pub at: SocketAddr,
    /// Where the server was reached at an address shipped beside its name
    /// rather than at one its name gave: which, and why.
    pub hinted: Option<Hinted>,
}

/// A server reached at an address shipped beside its name (the brief
/// clockhints): a locator, its certificate proving the name all the same.
#[derive(Debug)]
pub struct Hinted {
    /// The address that agreed keys.
    pub address: IpAddr,
    /// Why the name did not serve.
    pub why: Unnamed,
    /// What asking by the name came to.
    pub named: Unexchanged,
}

impl Hinted {
    /// What the status record says of server `name` reached so: `asked
    /// <name> by its hint <address>: <why>`.
    #[must_use]
    pub fn reason(&self, name: &str) -> String {
        format!(
            "asked {name} by its hint {}: {}",
            self.address,
            self.why.said()
        )
    }
}

/// Why a server's name did not serve its key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unnamed {
    /// It gave no address: the resolver answered with none, refused, or
    /// did not answer in time.
    Unresolved,
    /// It gave addresses, and none of them agreed keys.
    Unagreed,
}

impl Unnamed {
    /// The words it is said in.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Unresolved => "the name did not resolve",
            Self::Unagreed => "no address the name gave agreed keys",
        }
    }
}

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
    /// Its name did not serve, and no address shipped beside it agreed
    /// keys and named where the time is asked either: the last one's
    /// reason -- its key exchange's failure, or the host its answer named
    /// for the time giving no address.
    #[error(
        "{name}: {}, and no address shipped beside it agreed keys either",
        .why.said()
    )]
    Unhinted {
        /// The name.
        name: String,
        /// Why the name did not serve.
        why: Unnamed,
        /// Why the last address shipped beside it served none.
        source: Box<Unexchanged>,
    },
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
                    hints: server.addresses.clone(),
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
                Ok(agreement) => self.asking(
                    index,
                    agreement.agreed,
                    agreement.at,
                    agreement.hinted,
                    journal,
                ),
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
        let hints = self.servers[index].hints.clone();
        let client = Arc::clone(&self.client);
        let resolvers = self.resolvers.now();
        let port = self.key_exchange;
        let done = self.done.clone();
        let dates = self.dates();
        std::thread::spawn(move || {
            let result = exchanged(&client, (&name, nearby, &hints), &resolvers, port, dates);
            let _ = done.send((index, result));
        });
    }

    /// Server `index` asked from now on, with what its key exchange agreed,
    /// at `address` -- reached at an address shipped beside its name where
    /// `hinted` says so, which its record and the journal say.
    fn asking(
        &mut self,
        index: usize,
        agreed: Agreed,
        address: SocketAddr,
        hinted: Option<Hinted>,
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
        let by_hint = hinted.as_ref().map_or_else(String::new, |hinted| {
            format!(
                " at {}, an address shipped beside its name, as {}: {}",
                hinted.address,
                hinted.why.said(),
                said(&hinted.named)
            )
        });
        said_of_server(
            journal,
            (Priority::Info, &NTS_KEYS_AGREED),
            &server.name,
            format_args!(
                "keys agreed with {}{by_hint}, {} cookie(s); asking the time at {address}",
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
        // Reached by a hint: what the record says of it, the name's
        // failure, which a person is to see while the clock is kept by it.
        server.reason = hinted.map(|hinted| hinted.reason(&server.name));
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
            unmeasured: false,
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
                    asked.unmeasured = false;
                    let sent = asked.socket.send(&packet);
                    let server = &mut self.servers[index];
                    match sent {
                        Ok(_) => said_of_server(
                            journal,
                            (Priority::Debug, &TIME_REQUEST_SENT),
                            &server.name,
                            format_args!("asked {} the time", server.name),
                        ),
                        Err(error) => server.reason = Some(said(&error)),
                    }
                }
                NtpSourceAction::SetTimer(after) => asked.timer = Some(Instant::now() + after),
                NtpSourceAction::UpdateSystem(update) => {
                    let measured = update.message.is_some().then(|| asked.source.observe());
                    if measured.is_some() {
                        self.taken(index);
                    }
                    self.followed(index, update.snapshot.looped, journal);
                    let actions = self.system.handle_source_update(id, update, wall_clock());
                    if let Some(measured) = measured {
                        self.measured(index, &measured.timedata, journal);
                    }
                    self.system_actions(actions, journal);
                }
                NtpSourceAction::Unmeasured(why) => self.unmeasured(index, why, journal),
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

    /// What came from server `index` measured nothing, for `why`: said at
    /// the debug level, the first time since its last request left alone.
    fn unmeasured(&mut self, index: usize, why: impl fmt::Display, journal: &mut dyn Journal) {
        let server = &mut self.servers[index];
        let Standing::Asking(asked) = &mut server.standing else {
            return;
        };
        if std::mem::replace(&mut asked.unmeasured, true) {
            return;
        }
        said_of_server(
            journal,
            (Priority::Debug, &TIME_ANSWER_UNMEASURED),
            &server.name,
            format_args!("what came from {} measured nothing: {why}", server.name),
        );
    }

    /// Server `index`'s answer measured, its filter now holding `timedata`:
    /// said at the debug level with how many sources the selection took
    /// with it, before the clock is steered by them.
    fn measured(
        &self,
        index: usize,
        timedata: &ObservableSourceTimedata,
        journal: &mut dyn Journal,
    ) {
        let server = &self.servers[index];
        said_of_server(
            journal,
            (Priority::Debug, &TIME_ANSWER_MEASURED),
            &server.name,
            format_args!(
                "{}'s answer measured: its clock {:+.6} s from this one's, within {:.6} s, over a \
                 round trip of {:.6} s; {} source(s) agree",
                server.name,
                timedata.offset.to_seconds(),
                timedata.uncertainty.to_seconds(),
                timedata.delay.to_seconds(),
                self.system.used_sources().len()
            ),
        );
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
    /// tells of it -- `told`, after the sockets -- has something, and then
    /// the routes announced where the next of `ready` says so -- nothing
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
        let came = match (&self.routes, ready.get(asking.len() + usize::from(told))) {
            (Some(routes), Some(true)) => Some(routes::came(routes)),
            _ => None,
        };
        if let Some(came) = came {
            self.announced(came, journal);
        }
    }

    /// What came on server `index`'s socket, read and handed to its source;
    /// a datagram longer than any answer, or a read that failed -- the
    /// server's port closed, say -- passed over, and said as what measured
    /// nothing.
    fn received(&mut self, index: usize, journal: &mut dyn Journal) {
        let Standing::Asking(asked) = &mut self.servers[index].standing else {
            return;
        };
        let mut datagram = [0_u8; LONGEST_ANSWER];
        let received = match recvmsg(
            &asked.socket,
            &mut datagram,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC,
        ) {
            Ok(received) => received,
            // Nothing came.
            Err(error) if error == Errno::AGAIN => return,
            Err(error) => {
                let why = format!("its socket was not read: {}", said(&error));
                self.unmeasured(index, why, journal);
                return;
            }
        };
        if received.data_cut {
            let why = format!(
                "it is {} bytes, longer than any answer, {LONGEST_ANSWER}",
                received.full_length
            );
            self.unmeasured(index, why, journal);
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

/// The key exchange with `server` on `port` -- its name, whether it is a
/// `nearby` one, asked as atomos's machines ask each other
/// ([`key_exchange::exchange`]), and the addresses shipped beside its name
/// -- and where the time is asked then: first at the addresses its name
/// gives, asked of `resolvers`, each tried in turn; where it gives none,
/// or none of them agrees keys, at those shipped beside it that it did not
/// give, in their order (the brief clockhints). Every one is asked by the
/// name -- as TLS's server name and as the name its certificate must carry
/// --, so that an address shipped beside it is a locator and never a proof:
/// one that answers with another name's certificate agrees nothing.
///
/// The time is asked of the server the key exchange's answer names, at the
/// address that agreed where that is the server itself, else at the first
/// address its own name gives.
///
/// # Errors
///
/// [`Unexchanged`]: no address, or none that agreed keys -- the last one's
/// reason, and where addresses shipped beside the name were asked too,
/// why the name did not serve.
pub fn exchanged(
    client: &NtsClient,
    (name, nearby, hints): (&str, bool, &[IpAddr]),
    resolvers: &[SocketAddr],
    port: u16,
    dates: Dates,
) -> Result<Agreement, Unexchanged> {
    // Each query's identifier drawn at random (RFC 5452), or no query
    // asked: an identifier that could be foretold is never sent.
    let mut identifiers =
        || atomos_cryptography::random::public_array::<2>().map(u16::from_be_bytes);
    let at = |address: IpAddr| {
        key_exchange::exchange(
            client,
            name,
            nearby,
            SocketAddr::new(address, port),
            dates,
            EXCHANGED_WITHIN,
        )
    };
    let given = resolved(name, resolvers, &mut identifiers);
    let mut named = Unexchanged::Unresolved {
        name: name.to_owned(),
        source: lookup::Error::Addressless {
            name: name.to_owned(),
        },
    };
    let mut tried: Vec<IpAddr> = Vec::new();
    match given {
        Ok(addresses) => {
            for address in addresses {
                tried.push(address);
                match at(address) {
                    Ok(agreed) => {
                        let asked =
                            asked_at((name, &agreed), address, resolvers, &mut identifiers)?;
                        return Ok(Agreement {
                            agreed,
                            at: asked,
                            hinted: None,
                        });
                    }
                    Err(error) => named = Unexchanged::Exchange(error),
                }
            }
        }
        Err(error) => named = error,
    }
    let why = if tried.is_empty() {
        Unnamed::Unresolved
    } else {
        Unnamed::Unagreed
    };
    let mut last = None;
    for &address in hints.iter().filter(|address| !tried.contains(address)) {
        // An address whose answer names another host for the time, which
        // gives no address -- DNS is what failed here -- served nothing:
        // the next is asked.
        let asked = at(address)
            .map_err(Unexchanged::Exchange)
            .and_then(|agreed| {
                asked_at((name, &agreed), address, resolvers, &mut identifiers)
                    .map(|asked| (agreed, asked))
            });
        match asked {
            Ok((agreed, asked)) => {
                return Ok(Agreement {
                    agreed,
                    at: asked,
                    hinted: Some(Hinted {
                        address,
                        why,
                        named,
                    }),
                });
            }
            Err(error) => last = Some(Box::new(error)),
        }
    }
    Err(match last {
        Some(source) => Unexchanged::Unhinted {
            name: name.to_owned(),
            why,
            source,
        },
        None => named,
    })
}

/// `name`'s addresses, asked of `resolvers` with checking disabled
/// ([`lookup::addresses`]), each query's identifier drawn by
/// `identifiers`.
fn resolved(
    name: &str,
    resolvers: &[SocketAddr],
    identifiers: &mut dyn FnMut() -> Result<u16, atomos_cryptography::random::Unavailable>,
) -> Result<Vec<IpAddr>, Unexchanged> {
    lookup::addresses(name, resolvers, RESOLVED_WITHIN, identifiers).map_err(|source| {
        Unexchanged::Unresolved {
            name: name.to_owned(),
            source,
        }
    })
}

/// Where the time is asked of the server `name`, whose keys `agreed` at
/// `address`: the server and port the answer names -- at `address` where
/// that is the server asked, else at the first address its own name gives,
/// asked of `resolvers`.
///
/// # Errors
///
/// [`Unexchanged::Unresolved`] where the server the answer names gives no
/// address.
fn asked_at(
    (name, agreed): (&str, &Agreed),
    address: IpAddr,
    resolvers: &[SocketAddr],
    identifiers: &mut dyn FnMut() -> Result<u16, atomos_cryptography::random::Unavailable>,
) -> Result<SocketAddr, Unexchanged> {
    let host = if agreed.server == name {
        address
    } else {
        // A name always has an address where it resolves at all.
        let found = resolved(&agreed.server, resolvers, identifiers)?;
        found.first().copied().unwrap_or(address)
    };
    Ok(SocketAddr::new(host, agreed.port))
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

/// `atomos-time synchronise`: the clock kept, a round after another until
/// `stop` is readable -- on the machine the signalfd of `SIGTERM`
/// ([`stop_signal`]), systemd's word to stop -- over `client`, the key
/// exchange's TLS client as the machine's store made it
/// ([`NtsClient::machine`]), the servers asked again as `routes` announces
/// a route made -- on the machine the kernel's announcements
/// ([`routes::announcements`]) --, the hypervisor's clock read through
/// `hypervisor` where the configuration says there is one.
pub fn synchronise(
    context: &Context,
    (client, stop, routes): (
        Result<NtsClient, atomos_cryptography::tls::Error>,
        Result<OwnedFd, Errno>,
        Result<OwnedFd, Errno>,
    ),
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
mod tests;
