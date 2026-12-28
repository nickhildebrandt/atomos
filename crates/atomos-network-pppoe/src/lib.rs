// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager's PPPoE client: the host's side of a PPPoE
//! line, as a pure automaton on the protocol of `atomos-pppoe` (roadmap
//! M21.9, [decision 0145](../../../docs/decisions/0145-the-pppoe-client.md)):
//! discovery, the PPP link through its phases -- LCP, the method the
//! owner's policy admits (A-7), IPCP -- and the dialling again after a
//! session ends, driven by [`Event`]s and answering with [`Action`]s, one
//! [`Client::step`] at a time, as `atomos-dhcp`'s client is (decision
//! 0137). It opens no socket, reads no clock and draws its randomness from
//! what each step is handed ([`Randomness`]): what sends and receives, and
//! when a timer expires, is the driver's -- the network manager's engine
//! over the descriptors the reconciler hands it, a test over a socket of
//! its own.
//!
//! What it learns it reports as typed [`Fact`]s -- the session the
//! reconciler connects the kernel's PPPoE socket to, the link's MTU, the
//! address IPCP agreed, why a session ended and when it is dialled again --
//! and never acts on itself: the engine that runs it holds no privilege,
//! and the reconciler decides what reaches the kernel.
//!
//! IPv4 alone is carried, inside and outside (the owner, 2026-12-15; Q-570
//! keeps a router's uplink to a provider so): IPv6CP is never opened, a
//! concentrator's IPv6CP is Protocol-Rejected as pppd's `noipv6` does, and
//! that it was offered is noted -- with IPv4 refused, it names the line a
//! DS-Lite line ([`Failure::Ipv6Only`]).
//!
//! ## The driver's part
//!
//! - [`Event::Discovery`] for every frame of the discovery socket, whole;
//!   [`Event::Ppp`] for every PPP packet of the session -- the kernel's
//!   channel hands them so, and a driver of its own takes them out of the
//!   session's frames that come from the concentrator in the session.
//! - [`Action::SendDiscovery`] sent as it is; [`Action::SendPpp`] into the
//!   session.
//! - [`Action::Arm`] sets the timer it names -- once, to its new deadline,
//!   whatever was set before -- and [`Action::Disarm`] stops it; an expiry
//!   is [`Event::Expired`] -- the watch's [`Timer::Echo`] as
//!   [`Event::EchoDue`], with how long nothing was received
//!   (`PPPIOCGIDLE`, atomos-syscall's `ppp::get_idle`).
//! - The kernel's side of the session -- the `PPPoX` socket, `/dev/ppp`'s
//!   channel and unit -- is atomos-syscall's `ppp` and
//!   `net::SocketAddrPppoe`.

#![forbid(unsafe_code)]

mod authentication;
mod discovery;
mod drawn;
mod ipcp;
mod lcp;
mod link;

use std::time::Duration;

use atomos_network_plan::Authentication;
use atomos_pppoe::ethernet::Address;
use atomos_pppoe::negotiation;
use atomos_pppoe::ppp::Method;
use atomos_pppoe::ppp::lcp::PPPOE_MRU;
use atomos_pppoe::redial::{REFUSED, SPREAD};

use crate::authentication::{Credentials, Policy};
use crate::discovery::{Discovery, Outcome, Wanted};
use crate::link::Link;

pub use discovery::Established;
pub use ipcp::Ipv4;
pub use link::Watch;

/// How long a session must carry IP before its end is taken as a line's
/// ordinary hang-up, dialled again at once (quirk Q-10).
pub const STABLE: Duration = Duration::from_secs(60);

/// The waits before dialling again after a failure: a second, doubling to
/// a minute, each spread as a refusal's is.
const RETRY: atomos_monotonic::Backoff =
    atomos_monotonic::Backoff::new(Duration::from_secs(1), Duration::from_secs(60))
        .spread_by(SPREAD);

/// The wait after a line refused IPv4 and offered IPv6: a DS-Lite line
/// does not change by dialling again.
const RETRY_IPV6_ONLY: Duration = Duration::from_mins(30);

/// What a concentrator is given beyond two round trips to answer: the
/// Restart timer's first period, and a renewal's wait for its
/// Terminate-Ack.
const RENEWAL_WAIT: Duration = Duration::from_millis(100);

/// The shortest first period of the Restart timer, however short the round
/// trip: a concentrator's own processing (the lab saw one attach 175 ms
/// after its PADS).
const LEAST_RESTART: Duration = Duration::from_millis(200);

/// The longest service name: what a PADI of 1484 bytes holds beside its
/// other tags (RFC 2516 section 5.1).
const LONGEST_SERVICE: usize = 1400;

/// Where a client's randomness comes from: a magic number, a Host-Uniq, the
/// spread of the waits -- values a peer is not to guess, none of them a
/// secret. The engine hands the kernel's (`getrandom(2)`, through
/// `atomos-syscall`'s `random`); a test, numbers of its own. The same
/// shape as `atomos-dhcp`'s (decision 0137): each step is handed it, and
/// draws what it chooses where it chooses it.
pub trait Randomness {
    /// `bytes` filled at random.
    fn fill(&mut self, bytes: &mut [u8]);
}

/// A PPP packet for the session: its protocol field and what follows,
/// wiped when it goes, and printed by its protocol and length alone -- a
/// PAP request carries the password itself (RFC 1334 section 2.2.1), and
/// an action is printed where a test fails or a driver logs.
#[derive(Clone, PartialEq, Eq)]
pub struct Packet(Vec<u8>);

impl Packet {
    /// `bytes`, kept as they are: no copy of them is made.
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The packet's bytes, to be sent.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        atomos_secret::Zeroize::zeroize(&mut self.0);
    }
}

/// Its protocol and its length: never its bytes.
impl std::fmt::Debug for Packet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let protocol = self
            .0
            .first_chunk::<2>()
            .map_or(0, |field| u16::from_be_bytes(*field));
        write!(
            formatter,
            "Packet {{ protocol: {protocol:#06x}, length: {} }}",
            self.0.len()
        )
    }
}

/// What a client dials with.
#[derive(Debug)]
pub struct Settings {
    /// The hardware address of the card the session runs over.
    pub hardware: Address,
    /// The service asked for: empty for any, as almost every provider has.
    pub service: Vec<u8>,
    /// The concentrator's name, where only that one will do.
    pub concentrator: Option<Vec<u8>>,
    /// The concentrator that worked last, preferred among several (quirk
    /// Q-1); from the first session that carries IP, the client prefers
    /// that session's concentrator itself.
    pub preferred: Option<Address>,
    /// The session a machine left behind -- it crashed, or lost power --
    /// ended first, as a concentrator that allows one session a line
    /// refuses the next until it times the old one out (quirk Q-6).
    pub left_behind: Option<LeftBehind>,
    /// Whether a payload of 1500 is offered (RFC 4638): the card carries
    /// 1508 bytes.
    pub larger_payload: bool,
    /// The account the provider issued.
    pub account: Vec<u8>,
    /// Its password.
    pub password: atomos_secret::Bytes,
    /// The methods the session admits: PAP beside CHAP only where the
    /// configuration acknowledges it (A-7, Q-547's answer).
    pub authentication: Authentication,
    /// How the link is watched.
    pub watch: Watch,
}

/// A session a machine left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeftBehind {
    /// Its identifier.
    pub session: u16,
    /// Its concentrator's hardware address.
    pub concentrator: Address,
}

/// Settings a client cannot dial with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An account longer than PAP carries.
    #[error(
        "a PPPoE account of {length} bytes: a session carries {most} at the most",
        most = atomos_pppoe::ppp::pap::LONGEST
    )]
    Account {
        /// Its length.
        length: usize,
    },
    /// A password longer than PAP carries.
    #[error(
        "a PPPoE password of {length} bytes: a session carries {most} at the most",
        most = atomos_pppoe::ppp::pap::LONGEST
    )]
    Password {
        /// Its length.
        length: usize,
    },
    /// A service name longer than a PADI holds.
    #[error("a PPPoE service name of {length} bytes: a PADI holds 1400 at the most")]
    Service {
        /// Its length.
        length: usize,
    },
    /// A watch that would never or always find the line dead.
    #[error(
        "a PPP link watched every {interval:?} and dead after {failures} unanswered echoes: \
         at least a second, and at least one"
    )]
    Watch {
        /// The interval.
        interval: Duration,
        /// The failures.
        failures: u8,
    },
}

/// What happens to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    /// Dial.
    Start,
    /// Hang up, and dial no more.
    Stop,
    /// Renew the session: one Terminate-Request, waited for no longer than
    /// two round trips, the PADT, and a PADI at once -- one path for a
    /// renewal the engine schedules before the provider's deadline and one
    /// a person asks for (M21.33).
    Renew,
    /// A frame of the discovery socket, whole.
    Discovery(&'a [u8]),
    /// A PPP packet of the session: its protocol field and what follows.
    Ppp(&'a [u8]),
    /// A timer expired: any but [`Timer::Echo`].
    Expired(Timer),
    /// The watch's [`Timer::Echo`] expired, nothing having been received on
    /// the link for `received_idle`.
    EchoDue {
        /// How long nothing was received.
        received_idle: Duration,
    },
}

/// What a client asks its driver to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// This frame, onto the discovery socket.
    SendDiscovery(Vec<u8>),
    /// This PPP packet, into the session.
    SendPpp(Packet),
    /// This timer, set to expire after this long: once, whatever was set.
    Arm(Timer, Duration),
    /// This timer, stopped.
    Disarm(Timer),
    /// What the client learnt.
    Report(Fact),
}

/// The timers a client sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Timer {
    /// A PADI's or a PADR's wait for its answer.
    Discovery,
    /// The offers gathered after the first.
    Offers,
    /// A control protocol's Restart timer (RFC 1661 section 4.6).
    Restart(Protocol),
    /// The method's wait: PAP's request sent again, CHAP's challenge or
    /// answer awaited.
    Authentication,
    /// The watch: an Echo-Request where the line was idle.
    Echo,
    /// The probe of a larger payload (RFC 4638 section 5.2).
    Probe,
    /// A session carried IP for [`STABLE`].
    Stable,
    /// The wait before dialling again.
    Redial,
}

/// A control protocol with an automaton.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// The Link Control Protocol.
    Lcp,
    /// The IP Control Protocol.
    Ipcp,
}

/// As the RFCs name it.
impl std::fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Lcp => "LCP",
            Self::Ipcp => "IPCP",
        })
    }
}

/// What a client learnt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    /// A concentrator confirmed a session: the reconciler's to connect.
    Discovered(Established),
    /// LCP is open: what the link receives and sends at the most -- the
    /// MTU raised later where the probe of a larger payload came back.
    Link {
        /// The most we receive.
        mru: u16,
        /// The most we send.
        mtu: u16,
    },
    /// The concentrator accepted us: by the method agreed, or by none
    /// where it asked for none, and its words.
    Authenticated {
        /// The method.
        method: Option<Method>,
        /// What it said, made safe to print.
        message: String,
    },
    /// IPCP is open.
    Ipv4(Ipv4),
    /// IPv4 is carried no longer: its address goes.
    Withdrawn,
    /// Something worth saying that changes nothing.
    Noted(Notice),
    /// The session, or the attempt at one, ended: why, and how long until
    /// it is dialled again -- never, once stopped.
    Ended {
        /// Why.
        failure: Failure,
        /// When it is dialled again.
        redial: Option<Duration>,
        /// How long since the concentrator confirmed the session: what a
        /// provider's deadline is counted from. `None` where none was.
        age: Option<Duration>,
    },
}

/// Something a client noticed that changes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// The session a machine left behind was ended (quirk Q-6).
    LeftBehindEnded {
        /// Its identifier.
        session: u16,
    },
    /// A concentrator refused in discovery: its error tag and its words.
    Refused {
        /// Who.
        concentrator: Address,
        /// The tag, as RFC 2516 names it.
        error: &'static str,
        /// Its words, made safe to print.
        text: String,
    },
    /// The concentrator rejected Echo-Requests: the line is not watched.
    EchoRejected,
    /// The concentrator answers no Echo-Request while traffic flows: the
    /// line is not watched by echoes (quirk Q-9).
    EchoesUnanswered,
    /// A larger payload was offered and not had: the concentrator did not
    /// agree to it in discovery (RFC 4638 section 4), or the probe of it
    /// never came back (section 5.2) -- 1492 for this session, as the
    /// profile is to remember.
    LargerPayloadRefused,
    /// The concentrator offered IPv6CP, which was Protocol-Rejected: IPv4
    /// alone is carried (quirk Q-12).
    Ipv6Offered,
    /// The concentrator's Identification (RFC 1570).
    Identification {
        /// Its words, made safe to print.
        message: String,
    },
    /// The concentrator's Time-Remaining (RFC 1570).
    TimeRemaining {
        /// The session's age when it said so: the deadline is this and
        /// the seconds.
        age: Duration,
        /// The seconds it says the session has.
        seconds: u32,
        /// Its words, made safe to print.
        message: String,
    },
}

/// Why a session, or an attempt at one, ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// It was asked to stop.
    Stopped,
    /// OpenSSL would not compute CHAP's MD5.
    NoMd5,
    /// The concentrator asked for a session refused it in discovery: an
    /// error tag in its PADS, or a session RFC 2516 reserves.
    SessionRefused {
        /// The error tag, as RFC 2516 names it.
        error: &'static str,
        /// Its words, made safe to print.
        text: String,
    },
    /// The concentrator insisted on a method the policy does not admit
    /// (A-7, M4.29).
    MethodRefused {
        /// The method.
        method: Method,
    },
    /// The concentrator refused the account or its password.
    AuthenticationRefused {
        /// The method it was proved by.
        method: Method,
        /// What the concentrator said, made safe to print.
        message: String,
    },
    /// The concentrator never answered the method.
    AuthenticationUnanswered {
        /// The method.
        method: Method,
    },
    /// A control protocol's requests went unanswered.
    Unanswered {
        /// Which.
        protocol: Protocol,
    },
    /// A control protocol never converged.
    Unconverged {
        /// Which.
        protocol: Protocol,
    },
    /// The concentrator rejected what a control protocol cannot do
    /// without.
    Rejected {
        /// Which.
        protocol: Protocol,
    },
    /// IPCP agreed no address a host can have.
    NoNetwork,
    /// Echo-Requests went unanswered while nothing else came.
    LineDead,
    /// Our own magic number came back: the link is looped back.
    LoopedBack,
    /// The concentrator ended the link with a Terminate-Request.
    Terminated {
        /// What it said, made safe to print.
        message: String,
    },
    /// The concentrator ended the session with a PADT.
    EndedByConcentrator,
    /// The session was renewed: ended by us, and dialled again at once.
    Renewed,
    /// The concentrator refused IPv4 -- IPCP Protocol-Rejected, or its
    /// IP-Address Configure-Rejected -- and offered IPv6CP: a DS-Lite line,
    /// whose IPv4 is tunnelled over IPv6, which atomos -- IPv4 inside and
    /// outside (the owner, 2026-12-15) -- does not carry.
    Ipv6Only,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopped => formatter.write_str("the session was stopped"),
            Self::NoMd5 => formatter
                .write_str("OpenSSL would not compute MD5, which CHAP's response is (RFC 1994)"),
            Self::SessionRefused { error, text } => write!(
                formatter,
                "the access concentrator refused the session: {error} \"{text}\""
            ),
            Self::MethodRefused { method } => write!(
                formatter,
                "the access concentrator insists on {method}, which this session refuses: {}",
                authentication::refusal(*method)
            ),
            Self::AuthenticationRefused { method, message } => write!(
                formatter,
                "the access concentrator refused the account by {method}: \"{message}\""
            ),
            Self::AuthenticationUnanswered { method } => write!(
                formatter,
                "the access concentrator never answered {method} within {} seconds",
                link::AUTHENTICATION_WAIT.as_secs()
            ),
            Self::Unanswered { protocol } => write!(
                formatter,
                "the access concentrator answered none of {} {protocol} Configure-Requests",
                negotiation::MAX_CONFIGURE
            ),
            Self::Unconverged { protocol } => write!(
                formatter,
                "{protocol} did not agree within {} requests and refusals",
                negotiation::MOST_EXCHANGES
            ),
            Self::Rejected { protocol } => write!(
                formatter,
                "the access concentrator rejected what {protocol} cannot do without"
            ),
            Self::NoNetwork => formatter
                .write_str("the access concentrator agreed no IPv4 address a host can have"),
            Self::LineDead => formatter.write_str(
                "the line is dead: Echo-Requests went unanswered while nothing else came",
            ),
            Self::LoopedBack => {
                formatter.write_str("the link is looped back: our own magic number came back")
            }
            Self::Terminated { message } => write!(
                formatter,
                "the access concentrator ended the link: \"{message}\""
            ),
            Self::EndedByConcentrator => {
                formatter.write_str("the access concentrator ended the session with a PADT")
            }
            Self::Renewed => formatter.write_str("the session was renewed"),
            Self::Ipv6Only => formatter.write_str(
                "the access concentrator refused IPv4 and offered IPv6: a DS-Lite line, which \
                 atomos, IPv4 inside and outside, does not carry",
            ),
        }
    }
}

/// `bytes` a peer sent, made safe to print: printable ASCII as it is, every
/// other byte as `\xNN`, at most 200 bytes of it (the glossary's word,
/// CONTRIBUTING section 5d).
pub(crate) fn escaped(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(200)
        .flat_map(|byte| std::ascii::escape_default(*byte))
        .map(char::from)
        .collect()
}

/// The waits after failures, doubling.
#[derive(Debug, Default)]
struct Backoff {
    /// Failures in a row since the last stable session.
    failures: u32,
    /// Refusals of the method or the password in a row.
    refusals: u32,
    /// Whether the one ending by the concentrator dialled again at once
    /// since the last stable session was had.
    ended_once: bool,
}

impl Backoff {
    /// The wait before dialling again after `failure`, the session having
    /// been `stable`, spread by `random`.
    fn after(&mut self, failure: &Failure, stable: bool, random: &mut dyn Randomness) -> Duration {
        if stable {
            *self = Self::default();
        }
        // The concentrator ending a session is dialled again at once --
        // after a stable session always, its deadline (quirk Q-10), and
        // otherwise once, before the waits begin.
        if matches!(
            failure,
            Failure::Terminated { .. } | Failure::EndedByConcentrator
        ) && !self.ended_once
        {
            self.ended_once = !stable;
            return Duration::ZERO;
        }
        if *failure == Failure::Ipv6Only {
            return SPREAD.of(RETRY_IPV6_ONLY, drawn::number(random));
        }
        let (waits, count) = if matches!(
            failure,
            Failure::SessionRefused { .. }
                | Failure::MethodRefused { .. }
                | Failure::AuthenticationRefused { .. }
        ) {
            (REFUSED, &mut self.refusals)
        } else {
            (RETRY, &mut self.failures)
        };
        let wait = waits.drawn(*count, drawn::number(random));
        *count = count.saturating_add(1);
        wait
    }
}

/// Where a client is.
#[derive(Debug)]
enum Stage {
    /// Not started.
    Idle,
    /// Discovering a concentrator.
    Discovering(Discovery),
    /// In a session.
    Session {
        link: Box<Link>,
        established: Established,
        /// Whether [`Timer::Stable`] was set: the session carries IP.
        timed: bool,
        /// Whether it expired.
        stable: bool,
        /// Whether the concentrator's PADT ended it: none is sent back.
        terminated: bool,
        /// When the concentrator confirmed it, on the driver's clock.
        confirmed: Duration,
    },
    /// Waiting to dial again.
    Waiting,
    /// Stopped, for good.
    Stopped,
}

/// A PPPoE client: one line's sessions, one after the other.
#[derive(Debug)]
pub struct Client {
    wanted: Wanted,
    credentials: Credentials,
    authentication: Authentication,
    watch: Watch,
    left_behind: Option<LeftBehind>,
    backoff: Backoff,
    stage: Stage,
    /// The driver's clock, as the event being handled came.
    now: Duration,
    /// The last round trip discovery measured: what the Restart timer
    /// begins at.
    round_trip: Option<Duration>,
    /// Whether a Start came while a stopped session was still closing: it
    /// is dialled once it has closed.
    restart: bool,
}

impl Client {
    /// A client that dials with `settings`; nothing sent before
    /// [`Event::Start`].
    ///
    /// # Errors
    ///
    /// [`Error`], for settings no session can be dialled with.
    pub fn new(settings: Settings) -> Result<Self, Error> {
        let Settings {
            hardware,
            service,
            concentrator,
            preferred,
            left_behind,
            larger_payload,
            account,
            password,
            authentication,
            watch,
        } = settings;
        let credentials = Credentials::new(account, password)?;
        if service.len() > LONGEST_SERVICE {
            return Err(Error::Service {
                length: service.len(),
            });
        }
        if watch.failures == 0 || watch.interval < Duration::from_secs(1) {
            return Err(Error::Watch {
                interval: watch.interval,
                failures: watch.failures,
            });
        }
        Ok(Self {
            wanted: Wanted {
                hardware,
                service,
                name: concentrator,
                preferred,
                larger_payload,
            },
            credentials,
            authentication,
            watch,
            left_behind,
            backoff: Backoff::default(),
            stage: Stage::Idle,
            now: Duration::ZERO,
            round_trip: None,
            restart: false,
        })
    }

    /// What `event` makes the client do, `now` on the driver's monotonic
    /// clock, from whatever start (`CLOCK_MONOTONIC`) -- what round trips
    /// and a session's age are measured on --, drawing from `random` what
    /// it chooses.
    pub fn step(
        &mut self,
        now: Duration,
        event: Event<'_>,
        random: &mut dyn Randomness,
    ) -> Vec<Action> {
        self.now = now;
        let mut actions = Vec::new();
        match event {
            Event::Start => match self.stage {
                Stage::Idle | Stage::Stopped => self.dial(random, &mut actions),
                // A session still closing, perhaps stopped: dialled again
                // once it has closed, should it end stopped.
                Stage::Session { .. } => self.restart = true,
                Stage::Discovering(_) | Stage::Waiting => {}
            },
            Event::Stop => {
                self.restart = false;
                self.stop(&mut actions);
            }
            Event::Renew => self.renew(random, &mut actions),
            Event::Discovery(frame) => self.discovery(frame, random, &mut actions),
            Event::Ppp(packet) => {
                if let Stage::Session {
                    link, confirmed, ..
                } = &mut self.stage
                {
                    let age = now.saturating_sub(*confirmed);
                    link.receive(packet, &self.credentials, age, random, &mut actions);
                }
            }
            Event::Expired(timer) => self.expired(timer, random, &mut actions),
            Event::EchoDue { received_idle } => {
                if let Stage::Session { link, .. } = &mut self.stage {
                    link.echo_due(received_idle, random, &mut actions);
                }
            }
        }
        self.settle(random, &mut actions);
        actions
    }

    /// `timer` expired: the stage's, where it is one of the stage's -- one
    /// the driver did not stop in time is passed by.
    fn expired(&mut self, timer: Timer, random: &mut dyn Randomness, actions: &mut Vec<Action>) {
        match (&mut self.stage, timer) {
            (Stage::Discovering(discovery), _) => {
                discovery.expired(timer, random, self.now, actions);
            }
            (Stage::Session { stable, .. }, Timer::Stable) => *stable = true,
            (Stage::Session { link, .. }, _) => {
                link.expired(timer, &self.credentials, random, actions);
            }
            (Stage::Waiting, Timer::Redial) => self.dial(random, actions),
            (Stage::Idle | Stage::Waiting | Stage::Stopped, _) => {}
        }
    }

    /// A discovery begun, the session left behind ended first, once.
    fn dial(&mut self, random: &mut dyn Randomness, actions: &mut Vec<Action>) {
        self.restart = false;
        if let Some(left) = self.left_behind.take() {
            actions.push(Action::SendDiscovery(discovery::termination(
                self.wanted.hardware,
                left.concentrator,
                left.session,
            )));
            actions.push(Action::Report(Fact::Noted(Notice::LeftBehindEnded {
                session: left.session,
            })));
        }
        let discovery = Discovery::start(self.wanted.clone(), random, self.now, actions);
        self.stage = Stage::Discovering(discovery);
    }

    /// Asked to stop: a session hung up, a discovery or a wait abandoned.
    fn stop(&mut self, actions: &mut Vec<Action>) {
        match &mut self.stage {
            Stage::Session { link, .. } => link.close(Failure::Stopped, actions),
            Stage::Discovering(_) => {
                actions.push(Action::Disarm(Timer::Discovery));
                actions.push(Action::Disarm(Timer::Offers));
                self.stopped(actions);
            }
            Stage::Waiting => {
                actions.push(Action::Disarm(Timer::Redial));
                self.stopped(actions);
            }
            Stage::Idle | Stage::Stopped => self.stage = Stage::Stopped,
        }
    }

    /// Stopped, and said so.
    fn stopped(&mut self, actions: &mut Vec<Action>) {
        self.stage = Stage::Stopped;
        actions.push(Action::Report(Fact::Ended {
            failure: Failure::Stopped,
            redial: None,
            age: None,
        }));
    }

    /// Asked to renew: a session ended quickly and dialled again at once,
    /// a discovery or a wait begun again now.
    fn renew(&mut self, random: &mut dyn Randomness, actions: &mut Vec<Action>) {
        match &mut self.stage {
            Stage::Session { link, .. } => {
                // Two round trips and a little: what a concentrator that
                // is there takes to acknowledge.
                let wait = self.round_trip.unwrap_or(RENEWAL_WAIT) * 2 + RENEWAL_WAIT;
                link.renew(wait, actions);
            }
            Stage::Discovering(_) => {
                actions.push(Action::Disarm(Timer::Offers));
                self.dial(random, actions);
            }
            Stage::Waiting => {
                actions.push(Action::Disarm(Timer::Redial));
                self.dial(random, actions);
            }
            Stage::Idle | Stage::Stopped => {}
        }
    }

    /// A frame of the discovery socket: discovery's, or the PADT that ends
    /// the session.
    fn discovery(&mut self, frame: &[u8], random: &mut dyn Randomness, actions: &mut Vec<Action>) {
        match &mut self.stage {
            Stage::Discovering(discovery) => match discovery
                .receive(frame, random, self.now, actions)
            {
                None => {}
                Some(Outcome::Refused(failure)) => {
                    let wait = self.backoff.after(&failure, false, random);
                    actions.push(Action::Arm(Timer::Redial, wait));
                    actions.push(Action::Report(Fact::Ended {
                        failure,
                        redial: Some(wait),
                        age: None,
                    }));
                    self.stage = Stage::Waiting;
                }
                Some(Outcome::Established(established)) => {
                    self.round_trip = Some(established.round_trip);
                    actions.push(Action::Report(Fact::Discovered(established.clone())));
                    // Offered and not agreed to: said, so that the profile
                    // remembers, as a probe that never came back is.
                    if self.wanted.larger_payload && !established.larger_payload {
                        actions.push(Action::Report(Fact::Noted(Notice::LargerPayloadRefused)));
                    }
                    let limit = if established.larger_payload {
                        lcp::LARGER_MRU
                    } else {
                        PPPOE_MRU
                    };
                    // The Restart timer begins at two round trips and a
                    // little, at least LEAST_RESTART (RFC 1661 section 4.6).
                    let initial = (established.round_trip * 2 + RENEWAL_WAIT).max(LEAST_RESTART);
                    let link = Link::open(
                        limit,
                        Policy::new(self.authentication),
                        self.watch,
                        initial,
                        random,
                        actions,
                    );
                    self.stage = Stage::Session {
                        link: Box::new(link),
                        established,
                        timed: false,
                        stable: false,
                        terminated: false,
                        confirmed: self.now,
                    };
                }
            },
            Stage::Session {
                link,
                established,
                terminated,
                ..
            } => {
                if discovery::terminates(frame, self.wanted.hardware, established) {
                    *terminated = true;
                    link.lower_down(Failure::EndedByConcentrator, actions);
                }
            }
            Stage::Idle | Stage::Waiting | Stage::Stopped => {}
        }
    }

    /// After every event: a session that started carrying IP timed for its
    /// stability, and one whose link is over ended.
    fn settle(&mut self, random: &mut dyn Randomness, actions: &mut Vec<Action>) {
        let Stage::Session {
            link,
            established,
            timed,
            stable,
            terminated,
            confirmed,
        } = &mut self.stage
        else {
            return;
        };
        if link.carried() && !*timed {
            *timed = true;
            // The concentrator that carried IP is the one preferred from now
            // on (quirk Q-1): a renewal asks it at once, without the window
            // for others' offers. One that only confirmed a session, and
            // then failed to authenticate or to carry IP, is not.
            self.wanted.preferred = Some(established.concentrator);
            actions.push(Action::Arm(Timer::Stable, STABLE));
        }
        let Some(failure) = link.over().cloned() else {
            return;
        };
        let stable = *stable && link.carried();
        if !*terminated {
            actions.push(Action::SendDiscovery(discovery::termination(
                self.wanted.hardware,
                established.concentrator,
                established.session,
            )));
        }
        actions.push(Action::Disarm(Timer::Stable));
        let age = Some(self.now.saturating_sub(*confirmed));
        match failure {
            Failure::Stopped if self.restart => {
                // Started again while it closed: dialled at once.
                actions.push(Action::Report(Fact::Ended {
                    failure,
                    redial: Some(Duration::ZERO),
                    age,
                }));
                self.dial(random, actions);
            }
            Failure::Stopped => {
                self.stage = Stage::Stopped;
                actions.push(Action::Report(Fact::Ended {
                    failure,
                    redial: None,
                    age,
                }));
            }
            Failure::Renewed => {
                // A renewal dials at once; a stable session renewed still
                // clears the counts, as any stable session does.
                if stable {
                    self.backoff = Backoff::default();
                }
                actions.push(Action::Report(Fact::Ended {
                    failure,
                    redial: Some(Duration::ZERO),
                    age,
                }));
                self.dial(random, actions);
            }
            _ => {
                let wait = self.backoff.after(&failure, stable, random);
                actions.push(Action::Arm(Timer::Redial, wait));
                actions.push(Action::Report(Fact::Ended {
                    failure,
                    redial: Some(wait),
                    age,
                }));
                self.stage = Stage::Waiting;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The client's LCP and IPCP against the access concentrator's, both on
    //! the one automaton of `atomos-pppoe` (decision 0145, roadmap M21.34):
    //! whatever a concentrator offers that the provider simulator can play,
    //! the two ends agree on the same method, the same payloads and the same
    //! addresses -- or, where the owner's policy admits nothing the
    //! concentrator verifies, never open.

    use std::collections::VecDeque;
    use std::net::Ipv4Addr;

    use atomos_network_plan::Authentication;
    use atomos_pppoe::negotiation::concentrator::{AddressOptions, Addressing, Link, LinkOptions};
    use atomos_pppoe::negotiation::{Event, Negotiator, Options, Output, State};
    use atomos_pppoe::ppp::lcp::{DEFAULT_MRU, LEAST_MRU, PPPOE_MRU};
    use atomos_pppoe::ppp::{Method, control};
    use proptest::sample::{select, subsequence};
    use proptest::strategy::Strategy as _;

    use crate::authentication::Policy;
    use crate::{Failure, Randomness, drawn, ipcp, lcp};

    /// Randomness the same every run: a counter stirred.
    struct Seeded(u64);

    impl Randomness for Seeded {
        fn fill(&mut self, bytes: &mut [u8]) {
            for byte in bytes {
                self.0 = self
                    .0
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *byte = self.0.to_be_bytes()[0];
            }
        }
    }

    /// Packets delivered before a negotiation counts as never ending: two
    /// automata that each gave up answer each other's requests from Stopped
    /// for as long as both keep asking (RFC 1661's table, Stopped and RCR).
    const MOST_DELIVERED: usize = 1000;

    /// The client's automaton and the concentrator's, opened and up at once,
    /// over a link that loses nothing: their packets delivered in the order
    /// they were sent until neither sends any more, or [`MOST_DELIVERED`] of
    /// them were.
    fn negotiated<C: Options, A: Options>(
        client: &mut Negotiator<C>,
        concentrator: &mut Negotiator<A>,
    ) {
        let mut flight: VecDeque<(bool, Vec<u8>)> = VecDeque::new();
        let sent =
            |to_client: bool, outputs: Vec<Output>, flight: &mut VecDeque<(bool, Vec<u8>)>| {
                for output in outputs {
                    if let Output::Send(packet) = output {
                        flight.push_back((to_client, packet));
                    }
                }
            };
        for event in [Event::Open, Event::Up] {
            sent(false, client.event(event), &mut flight);
            sent(true, concentrator.event(event), &mut flight);
        }
        for _ in 0..MOST_DELIVERED {
            let Some((to_client, packet)) = flight.pop_front() else {
                return;
            };
            let packet = control::read(&packet).expect("a packet of the automaton's");
            if to_client {
                sent(false, client.receive(packet, false), &mut flight);
            } else {
                sent(true, concentrator.receive(packet, false), &mut flight);
            }
        }
    }

    /// An address one host can have.
    fn host() -> impl proptest::strategy::Strategy<Value = Ipv4Addr> {
        (1..=223_u8, 0..=255_u8, 0..=255_u8, 1..=254_u8)
            .prop_filter("not the loopback's", |(a, ..)| *a != 127)
            .prop_map(|(a, b, c, d)| Ipv4Addr::new(a, b, c, d))
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PPPOE-5, REQ-PPPOE-2. Technique: property. Oracle: specification.
        /// Whichever method a concentrator asks for first and whichever of CHAP
        /// and PAP it verifies, the client and the concentrator open LCP on the
        /// same method -- CHAP wherever the concentrator asks for it or
        /// verifies it, PAP only where the owner acknowledged it and the
        /// concentrator verifies nothing else -- and never open on one where
        /// those leave none; and each end sends no more than the other
        /// receives, nor than either's line carries. Its inputs: property
        /// (combinatorial over the concentrator's options and the client's);
        /// decided by RFC 1661 sections 4 and 6.1, A-7's policy; asked by A-7,
        /// decision 0145, M21.34.
        #[test]
        fn the_client_and_a_concentrator_agree_on_the_method_and_the_payloads(
            asked in select(vec![Method::Pap, Method::ChapMd5, Method::MsChapV1, Method::Eap]),
            verified in subsequence(vec![Method::ChapMd5, Method::Pap], 1..=2),
            reversed in proptest::bool::ANY,
            payload in select(vec![PPPOE_MRU, DEFAULT_MRU]),
            mru in proptest::option::of(400..=1500_u16),
            limit in select(vec![PPPOE_MRU, DEFAULT_MRU]),
            authentication in select(vec![Authentication::Chap, Authentication::ChapAndPap]),
            seed in 0..=u64::MAX,
        ) {
            let mut verified = verified;
            if reversed {
                verified.reverse();
            }
            let mru = mru.map(|mru| mru.min(payload));
            // RFC 4638's larger payload is agreed in discovery only where
            // the concentrator's line carries it: the client's limit is
            // never more than the line's.
            let limit = limit.min(payload);
            let mut random = Seeded(seed);
            let mut concentrator = Negotiator::new(LinkOptions::new(Link {
                method: asked,
                verified: verified.clone(),
                mru,
                payload,
                magic: drawn::magic(&mut random),
            }));
            let options = lcp::LinkOptions::new(limit, Policy::new(authentication), &mut random);
            let mut client = Negotiator::new(options);
            negotiated(&mut client, &mut concentrator);
            // CHAP, wherever it is asked for or the concentrator moves to it
            // on the client's Nak; else PAP, where the owner acknowledged it
            // and the concentrator, verifying it alone, asks for it again.
            let agreed = if asked == Method::ChapMd5 || verified.contains(&Method::ChapMd5) {
                Some(Method::ChapMd5)
            } else {
                (verified.contains(&Method::Pap) && authentication.admits_pap())
                    .then_some(Method::Pap)
            };
            // Open on a method: a client that refused every method asked for
            // Rejects the option once it refuses (RFC 1661 section 4.6), and
            // LCP opens on none -- which the concentrator ends the link on.
            let opened = (client.state(), concentrator.state()) == (State::Opened, State::Opened);
            let method = opened.then(|| concentrator.options().method()).flatten();
            proptest::prop_assert_eq!(method, agreed);
            if opened {
                proptest::prop_assert_eq!(client.options().method(), method);
                let received = mru.unwrap_or(DEFAULT_MRU).clamp(LEAST_MRU, limit);
                proptest::prop_assert_eq!(client.options().mtu(), received);
                proptest::prop_assert_eq!(concentrator.options().mtu(), limit.min(payload));
                proptest::prop_assert_eq!(client.options().mru(), limit.min(payload));
                // Neither end sends more than the line carries.
                proptest::prop_assert!(client.options().mtu() <= payload);
                proptest::prop_assert!(concentrator.options().mtu() <= payload);
            }
        }

        /// Verifies: REQ-PPPOE-6. Technique: property. Oracle: specification.
        /// The client opens IPCP at the address the concentrator hands out,
        /// knows the concentrator's own, and has the name servers it has, in
        /// its order, and no other. Its inputs: property (any addresses, any
        /// name servers present or not); decided by RFC 1332 section 3.3, RFC
        /// 1877 section 1, quirk Q-8; asked by RFC 1332, RFC 1877, Q-8.
        #[test]
        fn the_client_opens_ipcp_at_the_address_and_with_the_name_servers_a_concentrator_hands_out(
            local in host(),
            handed in host(),
            name_servers in [proptest::option::of(host()), proptest::option::of(host())],
        ) {
            let mut concentrator = Negotiator::new(AddressOptions::new(Addressing {
                local,
                handed,
                name_servers,
            }));
            let mut client = Negotiator::new(ipcp::AddressOptions::new());
            negotiated(&mut client, &mut concentrator);
            proptest::prop_assert_eq!(client.state(), State::Opened);
            proptest::prop_assert_eq!(concentrator.state(), State::Opened);
            proptest::prop_assert_eq!(
                client.options().agreed(),
                Some(ipcp::Ipv4 {
                    local: handed,
                    peer: Some(local),
                    name_servers: name_servers.into_iter().flatten().collect(),
                })
            );
            proptest::prop_assert_eq!(concentrator.options().handed(), handed);
        }
    }

    /// Randomness that hands out `drawn`, eight bytes at a time.
    struct Drawn(u64);

    impl Randomness for Drawn {
        fn fill(&mut self, bytes: &mut [u8]) {
            for (byte, drawn) in bytes.iter_mut().zip(self.0.to_be_bytes().iter().cycle()) {
                *byte = *drawn;
            }
        }
    }

    /// Verifies: REQ-PPPOE-12. Technique: boundary. Oracle: the waits the
    /// client kept before the one backoff took them (`RETRY` and
    /// `redial::Waits` of dialrefused, 34d7b02d5e9), recorded before they
    /// were deleted. The first eight failures in a row wait a second
    /// doubling to a minute, the first eight refusals half a minute
    /// doubling to five, each at the lowest, the stated and the highest
    /// share of its spread of a fifth.
    #[test]
    fn the_first_eight_waits_after_failures_and_refusals_are_the_old_waits() {
        let refusal = Failure::AuthenticationRefused {
            method: Method::Pap,
            message: String::new(),
        };
        let waits = |failure: &Failure, drawn: u64| -> Vec<u128> {
            let mut backoff = super::Backoff::default();
            (0..8)
                .map(|_| backoff.after(failure, false, &mut Drawn(drawn)).as_millis())
                .collect()
        };
        let failure = Failure::NoNetwork;
        assert_eq!(
            waits(&failure, 20),
            [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000]
        );
        assert_eq!(
            waits(&failure, 0),
            [800, 1_600, 3_200, 6_400, 12_800, 25_600, 48_000, 48_000]
        );
        assert_eq!(
            waits(&failure, 40),
            [1_200, 2_400, 4_800, 9_600, 19_200, 38_400, 72_000, 72_000]
        );
        assert_eq!(
            waits(&refusal, 20),
            [
                30_000, 60_000, 120_000, 240_000, 300_000, 300_000, 300_000, 300_000
            ]
        );
        assert_eq!(
            waits(&refusal, 0),
            [
                24_000, 48_000, 96_000, 192_000, 240_000, 240_000, 240_000, 240_000
            ]
        );
    }
}
