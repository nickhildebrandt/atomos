// SPDX-License-Identifier: Apache-2.0

//! The machine's resolver, asked as every client of this crate asks it: the
//! C library's `getaddrinfo`, asked again where it says its failure is
//! temporary, under one deadline ([`socket_addresses`]); remembered for as
//! long as a client lasts ([`Remembering`]); and as `ureq` asks a resolver
//! ([`Patient`]). A module of its own beside the crate's root, so that
//! neither file is longer than the rule's bound (C-LENGTH-1).

use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs as _};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

/// How many times a name is asked where the answer is that the failure is
/// temporary, and how long is waited before the second time; twice that
/// before the third.
const ASKED: u32 = 3;
const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// What the C library's resolver says where it could not ask now
/// (`EAI_AGAIN`), as `gai_strerror` puts it in words, which is all the
/// standard library hands on: its error keeps no code of the resolver's.
/// The words are the C locale's, which a Rust program never leaves -- it
/// calls no `setlocale`.
const TEMPORARY: &str = "Temporary failure in name resolution";

/// The addresses `host` has on `port`, as the machine's resolver says
/// them: the C library's `getaddrinfo`, as the standard library asks it --
/// an address written as one is its own answer, and asks nothing. The
/// resolver is asked again where it says its failure is temporary: three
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
/// The resolver's failure, as the standard library says it; a lookup with
/// no answer by the deadline as [`Overdue`], of the kind
/// [`std::io::ErrorKind::TimedOut`].
pub fn socket_addresses(
    host: &str,
    port: u16,
    within: Option<Duration>,
) -> Result<Vec<SocketAddr>, std::io::Error> {
    machine().socket_addresses(host, port, within)
}

/// A lookup whose deadline passed before the machine's resolver answered it
/// ([`socket_addresses`]): given up on there, its call left to end on its
/// own thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the machine's resolver gave no answer within {within:?}")]
pub struct Overdue {
    /// The bound the lookup was given.
    pub within: Duration,
}

/// The machine's resolver, asked as [`socket_addresses`] asks it, each host
/// and port once for as long as this lasts -- a client's life, where the
/// client says so: the addresses found are remembered, a failure is not.
/// What it remembers is locked while the resolver is asked, so that
/// lookups made at once -- the archive's release files, the first packages
/// of a build -- ask it once between them rather than each: several
/// lookups at once of one name once stalled a build five seconds. A lookup
/// that waits behind another waits as long as that one's bound.
///
/// `ureq` asks for a name at every request, a kept connection or not, and
/// a resolver that loses a question is waited out by the C library for
/// five seconds before it asks again. Measured on a build machine whose
/// router lost about every other one: a fresh build fetching seventy-six
/// packages, one after another, stood still for five seconds at every
/// third, and took more than twice as long as apt fetching them itself. A
/// build lasts minutes; an address the archive moves within one is the next
/// build's to find.
#[derive(Debug, Default)]
pub(crate) struct Remembering {
    known: Mutex<BTreeMap<(String, u16), Vec<SocketAddr>>>,
}

impl Remembering {
    /// [`socket_addresses`], the addresses found before for `host` on
    /// `port` where there are any.
    ///
    /// # Errors
    ///
    /// As [`socket_addresses`]'s.
    pub(crate) fn socket_addresses(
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

/// The machine's resolver as `ureq` asks it: [`socket_addresses`], every
/// host and port asked afresh -- or remembered for as long as this lasts,
/// where it is made [`remembering`](Patient::remembering). The bound
/// `ureq` gives a lookup is its deadline, and one given up on there is
/// `ureq`'s timeout; the addresses are those of the family its
/// configuration asks for, the first sixteen -- as many as `ureq` holds.
#[derive(Debug, Default)]
pub(crate) struct Patient {
    remembering: Option<Remembering>,
}

impl Patient {
    /// A resolver that asks each host and port once for as long as it
    /// lasts ([`Remembering`]).
    #[must_use]
    pub(crate) fn remembering() -> Self {
        Self {
            remembering: Some(Remembering::default()),
        }
    }
}

impl Resolver for Patient {
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let (host, port) = host_and_port(uri)?;
        // As `ureq` reads its bound: none where it never passes, a second
        // where it has passed already.
        let within = timeout.not_zero().map(|after| *after);
        let found = match &self.remembering {
            Some(remembering) => remembering.socket_addresses(host, port, within),
            None => socket_addresses(host, port, within),
        };
        resolved(found, timeout.reason, config.ip_family(), self.empty())
    }
}

/// The host and port `uri` names: its host -- an IPv6 address without the
/// brackets a URI writes it in -- and its port, or its scheme's, which is
/// HTTP's or HTTPS's.
fn host_and_port(uri: &ureq::http::Uri) -> Result<(&str, u16), ureq::Error> {
    let scheme_port = match uri.scheme_str() {
        Some("https") => Some(443),
        Some("http") => Some(80),
        _ => None,
    };
    let (Some(host), Some(port)) = (uri.host(), scheme_port) else {
        return Err(ureq::Error::BadUri(format!(
            "{uri} is no address of HTTP's or HTTPS's"
        )));
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    Ok((host, uri.port_u16().unwrap_or(port)))
}

/// A lookup's answer, `found`, as `ureq`'s resolver says it, in `into`:
/// the addresses of `family`, in the resolver's order, the first as many as
/// `into` holds -- sixteen, as `ureq`'s own resolver keeps -- and none said
/// as no host; one given up on at its deadline ([`Overdue`]) as the
/// timeout `ureq` named, for `reason`; any other failure as it is.
fn resolved(
    found: Result<Vec<SocketAddr>, std::io::Error>,
    reason: ureq::Timeout,
    family: ureq::config::IpFamily,
    mut into: ResolvedSocketAddrs,
) -> Result<ResolvedSocketAddrs, ureq::Error> {
    let found = match found {
        Ok(found) => found,
        Err(error) if given_up(&error) => return Err(ureq::Error::Timeout(reason)),
        Err(error) => return Err(ureq::Error::Io(error)),
    };
    for address in family.keep_wanted(found.into_iter()) {
        if into.try_push(address).is_err() {
            break;
        }
    }
    if into.is_empty() {
        return Err(ureq::Error::HostNotFound);
    }
    Ok(into)
}

/// Whether `error` is a lookup given up on at its deadline ([`Overdue`]).
fn given_up(error: &std::io::Error) -> bool {
    matches!(error.get_ref(), Some(inner) if inner.is::<Overdue>())
}

/// What a lookup's deadline is reckoned on: the monotonic clock
/// ([`Monotonic`]), or a test's that moves only as the test moves it.
trait Clock {
    /// The time now.
    fn now(&self) -> Instant;
}

/// The monotonic clock (`CLOCK_MONOTONIC`, as the standard library reads
/// it).
#[derive(Debug, Clone, Copy)]
struct Monotonic;

impl Clock for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// What asks a resolver for the addresses a host has on a port.
type Finding = fn(&str, u16) -> Result<Vec<SocketAddr>, std::io::Error>;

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
/// (`getaddrinfo`), as the standard library asks it.
fn found(host: &str, port: u16) -> Result<Vec<SocketAddr>, std::io::Error> {
    Ok((host, port).to_socket_addrs()?.collect())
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
        std::thread::spawn(move || {
            let _ = answering.send(found(host.as_str(), port));
        });
        // Waited for until the deadline its caller set, and given up on
        // there.
        let answer = answered.recv_timeout(left);
        // A thread that ended without an answer, which the lookup gives it
        // no way to, is no answer either.
        answer.unwrap_or_else(|_| Err(overdue()))
    }
}

/// Whether `error` is the resolver saying it could not ask now.
fn temporary(error: &std::io::Error) -> bool {
    error.to_string().contains(TEMPORARY)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;
    use ureq::unversioned::transport::{NextTimeout, time};

    use crate::tests::{NOT_THERE, failure};

    /// A clock that moves only as the test moves it: a pause is dated on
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
    /// (`EAI_AGAIN`), as `gai_strerror` words it.
    const AGAIN: &str = "Temporary failure in name resolution";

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
            let scripted = Scripted::new(vec![Err(failure(AGAIN)), Ok(vec![at(443)])]);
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
        let scripted = Scripted::new((0..4).map(|_| Err(failure(AGAIN))).collect());
        let failed = scripted.looked_up(None).expect_err("temporary each time");
        assert!(
            failed.to_string().contains(AGAIN),
            "{}",
            atomos_error::said(&failed)
        );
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
        let scripted = Scripted::new((0..3).map(|_| Err(failure(AGAIN))).collect());
        let failed = scripted
            .looked_up(Some(Duration::from_secs(3)))
            .expect_err("temporary");
        assert!(
            failed.to_string().contains(AGAIN),
            "{}",
            atomos_error::said(&failed)
        );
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
        let failed = found("mirror.test", 443, Err(failure(AGAIN))).expect_err("failed");
        assert!(
            failed.to_string().contains(AGAIN),
            "{}",
            atomos_error::said(&failed)
        );
        assert_eq!(
            found("mirror.test", 443, Ok(vec![at(443)])).expect("asked again"),
            [at(443)]
        );
        assert_eq!(asked.get(), 4);
    }

    /// Requirement: `ureq` asks the machine's resolver for the host and the
    /// port an address names, its scheme's where it names none. Technique:
    /// equivalence partition of addresses -- HTTPS and HTTP, IPv4 and
    /// IPv6, a port named or not, a scheme of neither -- asked bounded and
    /// unbounded, remembered and not. Oracle: RFC 3986 section 3.2.2 (an
    /// IPv6 address in brackets) and the schemes' ports (RFC 9110 sections
    /// 4.2.1 and 4.2.2).
    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "ureq's Resolver is handed the agent's configuration, which it reads and \
                  never makes an agent (CONTRIBUTING.md 5d, rule 38)"
    )]
    fn ureq_asks_the_machine_s_resolver_for_the_host_and_port_an_address_names() {
        use ureq::unversioned::resolver::Resolver as _;

        let config = ureq::config::Config::default();
        let bounded = NextTimeout {
            after: time::Duration::Exact(Timeout::Answer.duration()),
            reason: ureq::Timeout::Resolve,
        };
        let unbounded = NextTimeout {
            after: time::Duration::NotHappening,
            reason: ureq::Timeout::Global,
        };
        let resolved = |patient: &super::Patient, uri: &str, timeout: NextTimeout| {
            patient
                .resolve(&uri.parse().expect("a URI"), &config, timeout)
                .map(|found| found[..].to_vec())
        };
        assert_eq!(
            resolved(&super::Patient::default(), "https://127.0.0.1/v2/", bounded)
                .expect("resolved"),
            [SocketAddr::from(([127, 0, 0, 1], 443))]
        );
        let remembering = super::Patient::remembering();
        for _ in 0..2 {
            assert_eq!(
                resolved(&remembering, "http://[::1]:8080/", unbounded).expect("resolved"),
                [SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 8080))]
            );
        }
        let other = resolved(&super::Patient::default(), "ftp://archive.test/", bounded)
            .expect_err("no address of HTTP's");
        assert_eq!(
            other.to_string(),
            "bad uri: ftp://archive.test/ is no address of HTTP's or HTTPS's"
        );
        assert_eq!(
            super::host_and_port(&"http://archive.test/".parse().expect("a URI")).expect("HTTP's"),
            ("archive.test", 80)
        );
        // A path alone names no host, and no scheme.
        assert_eq!(
            super::host_and_port(&"/archive".parse().expect("a URI"))
                .expect_err("no host")
                .to_string(),
            "bad uri: /archive is no address of HTTP's or HTTPS's"
        );
    }

    /// Requirement: a lookup's answer is said to `ureq` as its own resolver
    /// says one. Technique: equivalence partition of answers -- more than
    /// `ureq` holds, both families, none of the family asked for, given up
    /// on, failed. Oracle: `ureq`'s `DefaultResolver` -- its sixteen
    /// addresses, its family's filter, `HostNotFound` and its timeout.
    #[test]
    fn a_lookup_s_answer_is_said_to_ureq_as_its_own_resolver_says_one() {
        use ureq::config::IpFamily;
        use ureq::unversioned::resolver::Resolver as _;

        let said = |found, family| {
            super::resolved(
                found,
                ureq::Timeout::Resolve,
                family,
                super::Patient::default().empty(),
            )
        };
        let many: Vec<SocketAddr> = (1..=20).map(at).collect();
        let kept = said(Ok(many.clone()), IpFamily::Any).expect("kept");
        assert_eq!(&kept[..], &many[..16]);
        let six = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let both = vec![at(443), six, at(444)];
        let kept = said(Ok(both.clone()), IpFamily::Ipv6Only).expect("kept");
        assert_eq!(&kept[..], [six]);
        let kept = said(Ok(both), IpFamily::Ipv4Only).expect("kept");
        assert_eq!(&kept[..], [at(443), at(444)]);
        let none = said(Ok(vec![at(443)]), IpFamily::Ipv6Only).expect_err("no IPv6 address");
        assert!(matches!(none, ureq::Error::HostNotFound), "{none:?}");
        let given_up = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            super::Overdue {
                within: Duration::from_secs(1),
            },
        );
        let late = said(Err(given_up), IpFamily::Any).expect_err("given up");
        assert!(
            matches!(late, ureq::Error::Timeout(ureq::Timeout::Resolve)),
            "{late:?}"
        );
        let failed = said(Err(failure(NOT_THERE)), IpFamily::Any).expect_err("not there");
        assert!(
            matches!(&failed, ureq::Error::Io(error) if error.to_string().contains(NOT_THERE)),
            "{failed:?}"
        );
    }
}
