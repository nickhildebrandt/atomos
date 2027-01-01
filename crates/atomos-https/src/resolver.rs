// SPDX-License-Identifier: Apache-2.0

//! The machine's resolver, asked as every client of this crate asks it: the
//! C library's `getaddrinfo`, asked again where it says its failure is
//! temporary, under one deadline ([`socket_addresses`]); remembered for as
//! long as a client lasts ([`Remembering`]); and as the client's driver asks
//! it -- by its policy, of the family it allows, or one address for every
//! host ([`Addressing`]). A module of its own beside the crate's root, so
//! that neither file is longer than the rule's bound (C-LENGTH-1).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_http_agent::policy::{Family, Lookups, Policy};
use atomos_syscall::net::netdb;

/// How many times a name is asked where the answer is that the failure is
/// temporary, and how long is waited before the second time; twice that
/// before the third.
const ASKED: u32 = 3;
const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// The addresses `host` has on `port`, as the machine's resolver says
/// them: the C library's `getaddrinfo`, asked itself so that its failure
/// keeps its code (atomos-syscall's `netdb`) -- an address written as one
/// is its own answer. The resolver is asked again where its code says its
/// failure is temporary (`EAI_AGAIN`): three
/// times at most, a second and then two between. Seen on a build machine
/// whose router loses a question now and then: four of one night's gate
/// runs failed on a name that answered when it was asked again. A name
/// that is not there, or any other failure, is said at once.
///
/// Where `within` gives a bound, the asks and the pauses between them end
/// by one deadline, `within` from now. Each ask is made on a thread of its
/// own and waited for until the deadline: the C library's call cannot be
/// cancelled, so a lookup given up on runs on, on its thread, to its own
/// end, and its answer is dropped. A pause that would end at the deadline
/// or past it is not taken: the temporary failure is said at once. With no
/// bound, the resolver is asked on the calling thread, for as long as the
/// C library takes (resolv.conf(5)'s `timeout` and `attempts`).
///
/// # Errors
///
/// The resolver's failure, its [`netdb::Error`] beneath; a host that
/// holds a NUL, which no C string carries, as
/// [`std::io::ErrorKind::InvalidInput`]; a lookup with
/// no answer by the deadline as [`Overdue`], of the kind
/// [`std::io::ErrorKind::TimedOut`].
pub fn socket_addresses(
    host: &str,
    port: u16,
    within: Option<Duration>,
) -> Result<Vec<SocketAddr>, std::io::Error> {
    machine().socket_addresses(host, port, within)
}

atomos_error::error! {
    /// A lookup whose deadline passed before the machine's resolver answered it
    /// ([`socket_addresses`]): given up on there, its call left to end on its
    /// own thread.
    #[error("the machine's resolver gave no answer within {within:?}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Overdue {
        /// The bound the lookup was given.
        pub within: Duration,
    }
}

/// The machine's resolver, asked as [`socket_addresses`] asks it, each host
/// and port once for as long as this lasts -- a client's life, where the
/// client says so: the addresses found are remembered, a failure is not.
/// What it remembers is locked while the resolver is asked, so that
/// lookups made at once -- the archive's release files, the first packages
/// of a build -- ask it once between them rather than each: several
/// lookups at once of one name once stalled a build five seconds. A lookup
/// that waits behind another waits as long as that one's bound.
#[derive(Debug, Default)]
pub struct Remembering {
    known: Mutex<BTreeMap<(String, u16), Vec<SocketAddr>>>,
}

impl Remembering {
    /// [`socket_addresses`], the addresses found before for `host` on
    /// `port` where there are any.
    ///
    /// # Errors
    ///
    /// As [`socket_addresses`]'s.
    pub fn socket_addresses(
        &self,
        host: &str,
        port: u16,
        within: Option<Duration>,
    ) -> Result<Vec<SocketAddr>, std::io::Error> {
        self.remembered(host, port, || socket_addresses(host, port, within))
    }

    /// The addresses `ask` finds for `host` on `port`, asked where none
    /// were found before, and remembered where it finds them.
    fn remembered(
        &self,
        host: &str,
        port: u16,
        ask: impl FnOnce() -> Result<Vec<SocketAddr>, std::io::Error>,
    ) -> Result<Vec<SocketAddr>, std::io::Error> {
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (host.to_owned(), port);
        if let Some(found) = known.get(&key) {
            return Ok(found.clone());
        }
        let found = ask()?;
        known.insert(key, found.clone());
        Ok(found)
    }
}

/// What asks a resolver for the addresses a host has on a port.
type Finding = fn(&str, u16) -> Result<Vec<SocketAddr>, std::io::Error>;

/// The clock a lookup's deadline is reckoned on: the machine's, or a
/// test's that moves as the test says.
trait Clock {
    /// Now.
    fn now(&self) -> Instant;
}

/// The machine's monotonic clock, as the standard library reads it.
#[derive(Debug, Clone, Copy)]
struct Monotonic;

impl Clock for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// How a lookup is made: what asks the resolver -- the C library's
/// ([`found`]) or a test's -- the clock its deadline is reckoned on, how it
/// pauses before it asks again, and its first pause.
struct Lookup<F, C, P> {
    found: F,
    clock: C,
    paused: P,
    first_pause: Duration,
}

/// The machine's lookup: the C library's resolver, the monotonic clock, and
/// the calling thread paused.
#[expect(
    clippy::disallowed_methods,
    reason = "a retry's backoff: the resolver said its failure is temporary, and nothing says \
              when a question to it is answered again"
)]
fn machine() -> Lookup<Finding, Monotonic, fn(Duration)> {
    Lookup {
        found: found as Finding,
        clock: Monotonic,
        paused: std::thread::sleep as fn(Duration),
        first_pause: FIRST_PAUSE,
    }
}

/// The addresses the C library's resolver gives `host` on `port`
/// (`getaddrinfo`), asked itself through atomos-syscall: its failure keeps
/// its code beneath the error, a system call's failed as that call's error.
fn found(host: &str, port: u16) -> Result<Vec<SocketAddr>, std::io::Error> {
    let named = CString::new(host).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a host's name holds a NUL",
        )
    })?;
    netdb::getaddrinfo(&named, port).map_err(std::io::Error::from)
}

impl<F, C, P> Lookup<F, C, P>
where
    F: Fn(&str, u16) -> Result<Vec<SocketAddr>, std::io::Error> + Clone + Send + 'static,
    C: Clock,
    P: Fn(Duration),
{
    /// [`socket_addresses`], made as this lookup makes it.
    fn socket_addresses(
        &self,
        host: &str,
        port: u16,
        within: Option<Duration>,
    ) -> Result<Vec<SocketAddr>, std::io::Error> {
        // A deadline further than the clock can say is none.
        let deadline = within.and_then(|within| {
            self.clock
                .now()
                .checked_add(within)
                .map(|deadline| (within, deadline))
        });
        let mut pause = self.first_pause;
        let mut asked = 1;
        loop {
            match self.answer(host, port, deadline) {
                Err(error) if asked < ASKED && temporary(&error) => {
                    let resumed = self.clock.now().checked_add(pause);
                    if let Some((_, deadline)) = deadline
                        && resumed.is_none_or(|resumed| resumed >= deadline)
                    {
                        return Err(error);
                    }
                    (self.paused)(pause);
                    pause *= 2;
                    asked += 1;
                }
                answered => return answered,
            }
        }
    }

    /// What the resolver answers for `host` on `port`: asked on the calling
    /// thread where there is no deadline; else on a thread of its own,
    /// waited for until the deadline -- `within` from when the lookup began
    /// -- and [`Overdue`] where nothing came by then.
    fn answer(
        &self,
        host: &str,
        port: u16,
        deadline: Option<(Duration, Instant)>,
    ) -> Result<Vec<SocketAddr>, std::io::Error> {
        let Some((within, deadline)) = deadline else {
            return (self.found)(host, port);
        };
        let overdue = || std::io::Error::new(std::io::ErrorKind::TimedOut, Overdue { within });
        let left = deadline.saturating_duration_since(self.clock.now());
        if left.is_zero() {
            return Err(overdue());
        }
        let (answering, answered) = std::sync::mpsc::sync_channel(1);
        let found = self.found.clone();
        let host = host.to_owned();
        // The C library's call cannot be cancelled: one given up on runs
        // on to its own end, and its answer goes nowhere.
        std::thread::Builder::new()
            .name("atomos-https lookup".to_owned())
            .spawn(move || {
                let _ = answering.send(found(host.as_str(), port));
            })?;
        let answer = answered.recv_timeout(left);
        // A thread that ended without an answer, which the lookup gives it
        // no way to, is no answer either.
        answer.unwrap_or_else(|_| Err(overdue()))
    }
}

/// Whether `error` is the resolver saying it could not ask now.
fn temporary(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|error| error.downcast_ref::<netdb::Error>())
        == Some(&netdb::Error::Again)
}

/// Why a host has no addresses the client's driver connects to.
#[derive(Debug)]
pub(crate) enum Unresolved {
    /// The lookup outlasted its deadline ([`Overdue`]).
    Late,
    /// The resolver says the name is unknown (`EAI_NONAME`): its words.
    Unknown(std::io::Error),
    /// The resolver failed otherwise, in its words: unreachable, failed
    /// for good, or a system call beneath it.
    Failed(std::io::Error),
    /// The resolver answered no address of the family asked for.
    Empty,
}

impl From<std::io::Error> for Unresolved {
    fn from(error: std::io::Error) -> Self {
        let inner = error.get_ref();
        if inner.is_some_and(<dyn std::error::Error + Send + Sync>::is::<Overdue>) {
            Self::Late
        } else if inner
            .and_then(|inner| inner.downcast_ref::<netdb::Error>())
            .is_some_and(netdb::Error::unknown)
        {
            Self::Unknown(error)
        } else {
            Self::Failed(error)
        }
    }
}

/// What the client's driver asks for a host's addresses: the machine's
/// resolver ([`Machine`]), or a test's.
pub(crate) trait Resolve: Send + Sync + std::fmt::Debug + 'static {
    /// The addresses of `host` on `port`, within `within` where there is a
    /// bound, as [`socket_addresses`] says them.
    ///
    /// # Errors
    ///
    /// As [`socket_addresses`]'s.
    fn resolve(
        &self,
        host: &str,
        port: u16,
        within: Option<Duration>,
    ) -> Result<Vec<SocketAddr>, std::io::Error>;
}

/// The machine's resolver, as [`socket_addresses`] asks it.
#[derive(Debug, Default)]
pub(crate) struct Machine;

impl Resolve for Machine {
    fn resolve(
        &self,
        host: &str,
        port: u16,
        within: Option<Duration>,
    ) -> Result<Vec<SocketAddr>, std::io::Error> {
        socket_addresses(host, port, within)
    }
}

/// How a client finds a host's addresses: its resolver asked at every
/// connection, or once a host and port for as long as the client lasts,
/// as its policy says; or one address for every host
/// ([`crate::Client::connecting_to`]).
#[derive(Debug)]
pub(crate) enum Addressing {
    /// The resolver, asked at every connection.
    Each(Box<dyn Resolve>),
    /// The resolver, asked once a host and port.
    Remembered(Box<dyn Resolve>, Remembering),
    /// One address, whatever the host.
    At(SocketAddr),
}

impl Addressing {
    /// `policy`'s, over the machine's resolver.
    pub(crate) fn of(policy: &Policy) -> Self {
        Self::over(policy, Box::new(Machine))
    }

    /// `policy`'s, over `resolver`.
    pub(crate) fn over(policy: &Policy, resolver: Box<dyn Resolve>) -> Self {
        match policy.lookups() {
            Lookups::Each => Self::Each(resolver),
            Lookups::Remembered(_) => Self::Remembered(resolver, Remembering::default()),
        }
    }

    /// The addresses of `host` -- a name, or an address itself, an IPv6
    /// one in its brackets or not -- on `port`, of `family`, by `deadline`.
    ///
    /// # Errors
    ///
    /// [`Unresolved`]: late, failed, or no address of the family.
    pub(crate) fn addresses(
        &self,
        host: &str,
        port: u16,
        family: Family,
        deadline: Option<Instant>,
    ) -> Result<Vec<SocketAddr>, Unresolved> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let within = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        let found = match (self, bare.parse::<IpAddr>()) {
            (Self::At(address), _) => vec![*address],
            (_, Ok(address)) => vec![SocketAddr::new(address, port)],
            (Self::Each(resolver), Err(_)) => resolver.resolve(bare, port, within)?,
            (Self::Remembered(resolver, remembering), Err(_)) => {
                remembering.remembered(bare, port, || resolver.resolve(bare, port, within))?
            }
        };
        let kept: Vec<_> = found
            .into_iter()
            .filter(|address| family == Family::Any || address.is_ipv4())
            .collect();
        if kept.is_empty() {
            return Err(Unresolved::Empty);
        }
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use atomos_http_agent::policy::{self, Family};
    use atomos_testkit::timeout::Timeout;

    use super::{Addressing, Resolve, Unresolved};

    /// What the C library's resolver says where a name is not there
    /// (`EAI_NONAME`), as `gai_strerror` words it.
    const NOT_THERE: &str = "Name or service not known";

    /// The resolver's failure that it says in `said`, as the standard
    /// library hands it on.
    fn failure(said: &str) -> std::io::Error {
        std::io::Error::other(format!("failed to lookup address information: {said}"))
    }

    /// A clock that moves only as the test moves it: each pause dated on
    /// it, never waited for.
    #[derive(Debug, Clone)]
    struct Moved(Arc<std::sync::Mutex<std::time::Instant>>);

    impl Moved {
        fn new() -> Self {
            Self(Arc::new(std::sync::Mutex::new(std::time::Instant::now())))
        }

        /// The clock moved on by `by`.
        fn on(&self, by: Duration) {
            *self.0.lock().expect("the clock") += by;
        }
    }

    impl super::Clock for Moved {
        fn now(&self) -> std::time::Instant {
            *self.0.lock().expect("the clock")
        }
    }

    /// What the C library's resolver says where it could not ask now
    /// (`EAI_AGAIN`), by its code.
    fn again() -> std::io::Error {
        std::io::Error::other(super::netdb::Error::Again)
    }

    /// An address of the documentation's (RFC 5737) on `port`.
    fn at(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    /// What a resolver answers: the addresses it found, or its failure.
    type Found = Result<Vec<SocketAddr>, std::io::Error>;

    /// A resolver of the test's own and the clock it is asked on: each ask
    /// answered with the next of `answers` and counted, each pause noted
    /// and passed on `clock` alone -- dated, never waited for.
    #[derive(Debug, Clone)]
    struct Scripted {
        answers: Arc<std::sync::Mutex<std::collections::VecDeque<Found>>>,
        asked: Arc<std::sync::atomic::AtomicU32>,
        pauses: Arc<std::sync::Mutex<Vec<Duration>>>,
        clock: Moved,
    }

    impl Scripted {
        fn new(answers: Vec<Found>) -> Self {
            Self {
                answers: Arc::new(std::sync::Mutex::new(answers.into())),
                asked: Arc::default(),
                pauses: Arc::default(),
                clock: Moved::new(),
            }
        }

        /// The next answer, the ask counted.
        fn answer(&self) -> Found {
            // Ordering: Relaxed -- a count whose own value is all that is read; no other data
            // is published through it.
            self.asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.answers
                .lock()
                .expect("the answers")
                .pop_front()
                .expect("an answer scripted for each ask")
        }

        /// `pause` noted, and passed on the clock.
        fn pause(&self, pause: Duration) {
            self.pauses.lock().expect("the pauses").push(pause);
            self.clock.on(pause);
        }

        /// What a lookup of this resolver, its clock and its pauses finds
        /// for `registry.test` on port 443, within `within`.
        fn looked_up(&self, within: Option<Duration>) -> Found {
            let (answering, pausing) = (self.clone(), self.clone());
            super::Lookup {
                found: move |_: &str, _: u16| answering.answer(),
                clock: self.clock.clone(),
                paused: move |pause: Duration| pausing.pause(pause),
                first_pause: super::FIRST_PAUSE,
            }
            .socket_addresses("registry.test", 443, within)
        }

        /// How many times the resolver was asked.
        fn asked(&self) -> u32 {
            // Ordering: Relaxed -- the count is read once the lookup, which made it, has
            // returned with its answer; no other data is published through it.
            self.asked.load(std::sync::atomic::Ordering::Relaxed)
        }

        /// The pauses taken, in turn.
        fn pauses(&self) -> Vec<Duration> {
            self.pauses.lock().expect("the pauses").clone()
        }
    }

    /// Requirement: the machine's resolver is asked as the standard library
    /// asks the C library, within the caller's bound or without one.
    /// Technique: equivalence partition -- bounded and unbounded, IPv4 and
    /// IPv6, a host no C string carries, remembered or not. Oracle:
    /// getaddrinfo(3) -- an address written as one is its own answer -- and
    /// the standard library's refusal of a NUL in a name.
    #[test]
    fn the_machine_s_resolver_answers_within_the_bound_or_without_one() {
        let within = Some(Timeout::Answer.duration());
        let loopback = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
        assert_eq!(
            super::socket_addresses("127.0.0.1", 443, within).expect("answered"),
            [loopback(443)]
        );
        assert_eq!(
            super::socket_addresses("::1", 8080, None).expect("answered"),
            [SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 8080))]
        );
        let refused = super::socket_addresses("a\0b", 443, within).expect_err("no C string");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::InvalidInput,
            "{}",
            atomos_error::said(&refused)
        );
        let remembering = super::Remembering::default();
        assert_eq!(
            remembering
                .socket_addresses("127.0.0.1", 80, within)
                .expect("answered"),
            [loopback(80)]
        );
    }

    /// Requirement: a temporary failure is asked again after a pause.
    /// Technique: state transition -- a failure the resolver says is
    /// temporary, then its answer -- on a clock the test moves. Oracle:
    /// the answer, two asks and one pause of a second.
    #[test]
    fn a_temporary_failure_is_asked_again_after_a_pause_and_then_answered() {
        for within in [None, Some(Timeout::Answer.duration())] {
            let scripted = Scripted::new(vec![Err(again()), Ok(vec![at(443)])]);
            let answered = scripted.looked_up(within);
            assert_eq!(answered.expect("answered the second time"), [at(443)]);
            assert_eq!(scripted.asked(), 2, "{within:?}");
            assert_eq!(scripted.pauses(), [Duration::from_secs(1)], "{within:?}");
        }
    }

    /// Requirement: a name whose failure is temporary each time is asked
    /// three times at most, a second and then two between. Oracle: the
    /// last failure, the asks counted and the pauses noted.
    #[test]
    fn a_name_is_asked_three_times_at_most_where_its_failure_stays_temporary() {
        let scripted = Scripted::new((0..4).map(|_| Err(again())).collect());
        let failed = scripted.looked_up(None).expect_err("temporary each time");
        assert!(super::temporary(&failed), "{}", atomos_error::said(&failed));
        assert_eq!(scripted.asked(), super::ASKED);
        assert_eq!(
            scripted.pauses(),
            [Duration::from_secs(1), Duration::from_secs(2)]
        );
    }

    /// Requirement: any failure but a temporary one is said at once.
    /// Oracle: the resolver's own words, one ask, no pause.
    #[test]
    fn a_failure_that_is_not_temporary_is_said_at_once() {
        let scripted = Scripted::new(vec![Err(failure(NOT_THERE)), Ok(vec![at(443)])]);
        let failed = scripted
            .looked_up(Some(Timeout::Answer.duration()))
            .expect_err("not there");
        assert_eq!(
            failed.to_string(),
            format!("failed to lookup address information: {NOT_THERE}")
        );
        assert_eq!(scripted.asked(), 1);
        assert_eq!(scripted.pauses(), Vec::<Duration>::new());
    }

    /// Requirement: the asks and the pauses end by one deadline. Technique:
    /// boundary value on a clock the test moves -- three seconds: the
    /// first pause, a second, ends before the deadline; the second, two
    /// more, would end exactly at it. Oracle: the temporary failure said
    /// then, two asks, one pause; and a deadline already passed asks
    /// nothing.
    #[test]
    fn a_pause_that_would_end_at_the_deadline_is_not_taken() {
        let scripted = Scripted::new((0..3).map(|_| Err(again())).collect());
        let failed = scripted
            .looked_up(Some(Duration::from_secs(3)))
            .expect_err("temporary");
        assert!(super::temporary(&failed), "{}", atomos_error::said(&failed));
        assert_eq!(scripted.asked(), 2);
        assert_eq!(scripted.pauses(), [Duration::from_secs(1)]);
        let scripted = Scripted::new(vec![Ok(vec![at(443)])]);
        let late = scripted
            .looked_up(Some(Duration::ZERO))
            .expect_err("too late");
        assert_eq!(
            overdue(&late),
            Some(&super::Overdue {
                within: Duration::ZERO
            })
        );
        assert_eq!(scripted.asked(), 0);
    }

    /// The lookup given up on at its deadline that `error` carries, if any.
    fn overdue(error: &std::io::Error) -> Option<&super::Overdue> {
        error.get_ref()?.downcast_ref()
    }

    /// Requirement: a lookup ends by its caller's deadline, though the C
    /// library's call cannot be cancelled. Technique: a resolver that
    /// answers only once the test lets it, after the verdict, so that
    /// nothing can come within the 30 ms -- the bound under test, handed to
    /// the code and held by its cause, the error the lookup says, never by
    /// how soon it came (CONTRIBUTING.md 5d, rule 45). Oracle:
    /// [`super::Overdue`], of the kind of a timeout.
    #[test]
    fn a_lookup_past_its_deadline_is_given_up_on_at_the_deadline() {
        let (letting, held) = mpsc::channel::<()>();
        let held = Arc::new(std::sync::Mutex::new(held));
        let lookup = super::Lookup {
            found: move |_: &str, _: u16| {
                // Until the test lets it go, or has gone.
                let _ = held.lock().expect("the hold").recv();
                Ok(vec![at(443)])
            },
            clock: super::Monotonic,
            paused: drop::<Duration>,
            first_pause: super::FIRST_PAUSE,
        };
        let within = Duration::from_millis(30);
        let given_up = lookup
            .socket_addresses("registry.test", 443, Some(within))
            .expect_err("given up");
        drop(letting);
        assert_eq!(given_up.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(overdue(&given_up), Some(&super::Overdue { within }));
        assert_eq!(
            given_up.to_string(),
            "the machine's resolver gave no answer within 30ms"
        );
    }

    /// Requirement: a client that remembers asks each host and port once
    /// for as long as it lasts, and never remembers a failure. Technique:
    /// state transition over one host on two ports and another that fails
    /// first. Oracle: the asks counted and the addresses answered.
    #[test]
    fn a_remembering_lookup_asks_each_host_and_port_once_and_remembers_no_failure() {
        let remembering = super::Remembering::default();
        let asked = std::cell::Cell::new(0);
        let ask = |answer: Found| {
            asked.set(asked.get() + 1);
            answer
        };
        let found = |host: &str, port: u16, answer: Found| {
            remembering.remembered(host, port, || ask(answer))
        };
        assert_eq!(
            found("registry.test", 443, Ok(vec![at(443)])).expect("found"),
            [at(443)]
        );
        // Asked before: the first answer, the resolver not asked.
        assert_eq!(
            found("registry.test", 443, Ok(vec![at(8443)])).expect("remembered"),
            [at(443)]
        );
        assert_eq!(asked.get(), 1);
        assert_eq!(
            found("registry.test", 80, Ok(vec![at(80)])).expect("found"),
            [at(80)]
        );
        assert_eq!(asked.get(), 2);
        let failed = found("mirror.test", 443, Err(again())).expect_err("failed");
        assert!(super::temporary(&failed), "{}", atomos_error::said(&failed));
        assert_eq!(
            found("mirror.test", 443, Ok(vec![at(443)])).expect("asked again"),
            [at(443)]
        );
        assert_eq!(asked.get(), 4);
    }

    /// A resolver of the test's own: each host the next of its answers,
    /// the asks counted.
    #[derive(Debug)]
    struct Counted {
        answers: std::sync::Mutex<std::collections::VecDeque<Found>>,
        asked: Arc<std::sync::atomic::AtomicU32>,
    }

    impl Counted {
        /// The resolver, and its count of asks.
        fn new(answers: Vec<Found>) -> (Box<Self>, Arc<std::sync::atomic::AtomicU32>) {
            let asked = Arc::default();
            let counted = Self {
                answers: std::sync::Mutex::new(answers.into()),
                asked: Arc::clone(&asked),
            };
            (Box::new(counted), asked)
        }
    }

    impl Resolve for Counted {
        fn resolve(&self, _: &str, _: u16, _: Option<Duration>) -> Found {
            // Ordering: Relaxed -- a count read once the lookups made it.
            self.asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.answers
                .lock()
                .expect("the answers")
                .pop_front()
                .expect("an answer scripted for each ask")
        }
    }

    /// Requirement: a client asks its resolver as its policy says -- at
    /// every connection, or once a host and port -- never for an address
    /// written as one, and one address stands for every host where it is
    /// given. Technique: equivalence partition of the policies and of the
    /// hosts: a name, IPv4 and IPv6 written, in brackets or not. Oracle:
    /// the asks counted and the addresses answered.
    #[test]
    fn a_client_asks_its_resolver_as_its_policy_says_and_never_for_an_address() {
        let answers = || (0..2).map(|_| Ok(vec![at(443)])).collect::<Vec<_>>();
        let asked = |addressing: &Addressing| {
            for host in [
                "registry.test",
                "registry.test",
                "192.0.2.7",
                "[2001:db8::1]",
                "::1",
            ] {
                let found = addressing
                    .addresses(host, 443, Family::Any, None)
                    .expect("found");
                assert_eq!(found.len(), 1, "{host}");
            }
        };
        // Ordering: Relaxed -- each count is read once its lookups are made.
        let count =
            |asks: &std::sync::atomic::AtomicU32| asks.load(std::sync::atomic::Ordering::Relaxed);
        let (resolver, asks) = Counted::new(answers());
        let each = Addressing::over(&policy::FEEDS, resolver);
        asked(&each);
        assert!(matches!(each, Addressing::Each(_)));
        assert_eq!(count(&asks), 2);
        let (resolver, asks) = Counted::new(answers());
        let remembered = Addressing::over(&policy::REGISTRY, resolver);
        asked(&remembered);
        assert!(matches!(remembered, Addressing::Remembered(..)));
        assert_eq!(count(&asks), 1);
        let at_one = Addressing::At(at(8443));
        assert_eq!(
            at_one
                .addresses("anything.test", 443, Family::Any, None)
                .expect("the one"),
            [at(8443)]
        );
    }

    /// Requirement: a client of IPv4 alone is handed no IPv6 address, and a
    /// host that has none of its family is said as found nowhere; a lookup
    /// past its deadline as late; a name the resolver says unknown as
    /// unknown, by its code; any other failure in the resolver's words.
    /// Technique: partition of the answers. Oracle: the addresses kept and
    /// the [`Unresolved`] said; getaddrinfo(3) for the code.
    #[test]
    fn a_host_s_addresses_are_those_of_the_family_asked_and_a_failure_its_kind() {
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let (resolver, _) = Counted::new(vec![
            Ok(vec![v6, at(443)]),
            Ok(vec![v6]),
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                super::Overdue {
                    within: Duration::ZERO,
                },
            )),
            Err(failure(NOT_THERE)),
            // `EAI_NONAME`, -2 in the C library's netdb.h.
            Err(std::io::Error::from(
                atomos_syscall::net::netdb::Error::Resolver {
                    code: -2,
                    said: NOT_THERE.to_owned(),
                },
            )),
        ]);
        let addressing = Addressing::Each(resolver);
        let found = |host: &str| addressing.addresses(host, 443, Family::V4, None);
        assert_eq!(found("dual.test").expect("its IPv4"), [at(443)]);
        assert!(matches!(found("six.test"), Err(Unresolved::Empty)));
        assert!(matches!(found("slow.test"), Err(Unresolved::Late)));
        assert!(
            matches!(found("gone.test"), Err(Unresolved::Failed(error)) if error.to_string().contains(NOT_THERE))
        );
        assert!(
            matches!(found("nowhere.test"), Err(Unresolved::Unknown(error)) if error.to_string() == NOT_THERE)
        );
        assert!(matches!(found("::1"), Err(Unresolved::Empty)));
    }
}
