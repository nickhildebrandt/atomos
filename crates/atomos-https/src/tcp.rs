// SPDX-License-Identifier: Apache-2.0

//! The client's TCP step: a connection to the first of a host's addresses
//! that takes one, read and written through atomos-cryptography's
//! `Uninterrupted` (CONTRIBUTING.md §5d rule 38), so that a stop and a
//! continue -- `Ctrl-Z` and `fg` on `atomos build`, a debugger, a cgroup's
//! freezer -- interrupts no read: each read and write waits out a signal
//! and ends by the deadline its step gives, however slowly a peer takes or
//! gives its bytes.
//!
//! The addresses race by Happy Eyeballs (RFC 8305): in the resolver's
//! order -- the C library's, A and AAAA as RFC 6724 sorts them -- the two
//! families taking turns from the first's, each attempt begun 250 ms after
//! the one before it, or at once where an attempt has just failed, and
//! none given up while a later one is tried: the first connection made is
//! kept, the others closed. A family whose network takes SYNs and never
//! answers -- IPv6 on a build host whose route to it is broken -- so costs
//! a quarter of a second, not the time to connect. The attempts share one
//! deadline, the step's time to connect. Any failure moves on to the next
//! address -- `EPERM` and `EACCES` among them, which a firewall of the
//! machine's says when it refuses one family, and one that is no address's
//! fails at once for each, costing nothing. The last failure is said.
//!
//! Through a proxy ([`crate::Client::through`]) the connection is made to
//! the proxy, its own address looked up; for an `https` address a tunnel
//! to the target is opened through it (`CONNECT`, [`crate::Proxy`]) before
//! anything else is said, asked and its answer read by the one client's
//! machine a byte at a time, so that nothing of what follows is the
//! proxy's to take.

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{HEARD, Stopped};
use atomos_http::client::Failed;
use atomos_http_agent::{Bounded, Failure, Stream};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::net::{AddressFamily, SocketType};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::proxy::Untunnelled;

/// How a connection is watched for its peer's network gone, by the kernel:
/// probed once it has been quiet for `quiet`, again every `between`, and
/// ended once it has been quiet for `unanswered` with a probe unanswered --
/// or once what was sent has been unanswered that long (`SO_KEEPALIVE`,
/// `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_USER_TIMEOUT`; tcp(7), RFC 5482).
/// A probe is answered by the peer's kernel, whatever its program does:
/// a device that takes minutes over a page is quiet and answers, one whose
/// network is gone answers nothing. The read waiting on it then fails with
/// `ETIMEDOUT`, which a step's own time would have said only after a
/// page's whole time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Liveness {
    /// How long the connection is quiet before its first probe.
    pub(crate) quiet: Duration,
    /// How long after a probe the next is sent.
    pub(crate) between: Duration,
    /// How long the connection may be quiet, a probe unanswered, before it
    /// is ended.
    pub(crate) unanswered: Duration,
}

/// The liveness of a connection to a device of the local network (decision
/// 0224, desktop-quality SC-7): its network gone is noticed within ten
/// seconds of its last word -- ended at `unanswered`, by a timer that runs
/// every `between`.
pub(crate) const NEARBY: Liveness = Liveness {
    quiet: Duration::from_secs(2),
    between: Duration::from_secs(1),
    unanswered: Duration::from_secs(8),
};

// Desktop-quality SC-7 (a scan ends within 10 s of a network loss) held
// against the kernel's rule (`tcp_keepalive_timer`): a probed connection is
// ended once it has been quiet for the user timeout with a probe out, its
// timer running every interval -- so a probe is out before the user
// timeout, and the timeout and one interval more are the latest it is
// noticed. Whole seconds, as the kernel keeps a keepalive's times.
const _: () = assert!(
    NEARBY.quiet.as_secs() + NEARBY.between.as_secs() <= NEARBY.unanswered.as_secs()
        && NEARBY.unanswered.as_secs() + NEARBY.between.as_secs() <= 10
        && NEARBY.unanswered.subsec_nanos() == 0
);

/// `stream` watched as `liveness` says.
pub(crate) fn watched(stream: &TcpStream, liveness: Liveness) -> Result<(), std::io::Error> {
    use atomos_syscall::net::sockopt;
    sockopt::set_socket_keepalive(stream, true)?;
    sockopt::set_tcp_keepalive_idle(stream, liveness.quiet)?;
    sockopt::set_tcp_keepalive_interval(stream, liveness.between)?;
    sockopt::set_tcp_user_timeout(stream, Some(liveness.unanswered))?;
    Ok(())
}

/// A tunnel to `target`, a `host:port`, opened through `proxy` over
/// `stream` by `connecting`'s time: its `CONNECT` written and its answer
/// read by the one client's machine, a byte at a time -- nothing of what
/// follows is the proxy's to take ([`atomos_http_agent::tunnelled`]) -- and
/// judged by the proxy's rules ([`crate::Proxy::opened`]).
///
/// # Errors
///
/// [`Failure::Proxy`] holding the proxy's refusal ([`Untunnelled`]), or
/// the connection's own failure or its time passed, of the proxy's host
/// and port.
pub(crate) fn tunnelled(
    stream: &mut dyn Stream,
    proxy: &crate::Proxy,
    target: &str,
    connecting: &Bounded,
) -> Result<(), Failure> {
    let refused = |untunnelled: Untunnelled| {
        Failure::Proxy(std::io::Error::new(
            ErrorKind::ConnectionRefused,
            untunnelled,
        ))
    };
    let named = proxy.to_string();
    // An IPv6 proxy's host is held in its brackets.
    let (host, port) = proxy.address();
    let at = format!("{host}:{port}");
    let answer =
        atomos_http_agent::tunnelled(stream, &at, target, |head| proxy.credited(head), connecting)
            .map_err(|failure| match failure {
                Failure::Malformed {
                    cause: Failed::Head(why),
                    ..
                } => refused(Untunnelled::Statusless {
                    proxy: named.clone(),
                    why,
                }),
                Failure::Malformed { cause: why, .. } => refused(Untunnelled::Unanswered {
                    proxy: named.clone(),
                    why,
                }),
                Failure::Connection { cause, .. } if cause.kind() == ErrorKind::UnexpectedEof => {
                    refused(Untunnelled::Closed {
                        proxy: named.clone(),
                    })
                }
                failure => failure,
            })?;
    proxy.opened(&answer).map_err(refused)
}

/// A connection to the first of `addresses` that takes one by `deadline`,
/// raced by Happy Eyeballs ([`raced`]), or as long as it takes where there
/// is no deadline; or the last failure; or [`Stopped`] within [`HEARD`]
/// once `stop` is set.
pub(crate) fn opened(
    addresses: &[SocketAddr],
    deadline: Option<Instant>,
    stop: Option<&AtomicBool>,
) -> Result<TcpStream, std::io::Error> {
    let within = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
    raced(addresses, within, ATTEMPT_DELAY, stop)
}

/// How long an attempt to connect is given alone before the next address's
/// begins beside it: RFC 8305's Connection Attempt Delay, at the 250 ms it
/// recommends (section 5).
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// `addresses` in the order they are tried (RFC 8305, section 4): the
/// resolver's, the two families taking turns from the first's -- one
/// address of a family, then one of the other, while both have any left --
/// so that a family whose network does not answer holds up no more than
/// every other attempt.
fn interleaved(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let Some(first) = addresses.first() else {
        return Vec::new();
    };
    let (preferred, other): (Vec<SocketAddr>, Vec<SocketAddr>) = addresses
        .iter()
        .partition(|address| address.is_ipv4() == first.is_ipv4());
    let mut ordered = Vec::with_capacity(addresses.len());
    let (mut preferred, mut other) = (preferred.into_iter(), other.into_iter());
    loop {
        match (preferred.next(), other.next()) {
            (None, None) => return ordered,
            (one, another) => ordered.extend(one.into_iter().chain(another)),
        }
    }
}

/// A connection begun to `address` on a socket that does not wait for it:
/// it is made once the socket is writable and holds no error.
///
/// # Errors
///
/// What the kernel answered at once: no route, no such family, a firewall
/// of the machine's refusing it.
fn begun(address: &SocketAddr) -> Result<OwnedFd, std::io::Error> {
    let family = if address.is_ipv4() {
        AddressFamily::INET
    } else {
        AddressFamily::INET6
    };
    let socket = atomos_syscall::net::socket(family, SocketType::STREAM, None)?;
    atomos_syscall::fs::fcntl_setfl(&socket, OFlags::NONBLOCK)?;
    match atomos_syscall::net::connect(&socket, address) {
        Ok(()) | Err(Errno::INPROGRESS) => Ok(socket),
        Err(errno) => Err(errno.into()),
    }
}

/// The first of `addresses` that takes a connection, by Happy Eyeballs
/// (RFC 8305, section 5): tried in [`interleaved`] order, each begun
/// `delay` after the one before it, or at once where an attempt has just
/// failed, and none given up while another is tried -- the first made, the
/// earliest begun of those that answer together, is kept and the others
/// closed. All of it within `within`, or as long as
/// it takes where there is no bound; else the last failure. While `stop`
/// is held no wait is longer than [`HEARD`], and once it is set the race
/// ends, every attempt closed.
///
/// # Errors
///
/// No address taken in time, or the last failure where every address
/// failed; [`Stopped`], once `stop` is set.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn raced(
    addresses: &[SocketAddr],
    within: Option<Duration>,
    delay: Duration,
    stop: Option<&AtomicBool>,
) -> Result<TcpStream, std::io::Error> {
    let deadline = within.map(|within| Instant::now() + within);
    let ordered = interleaved(addresses);
    let mut untried = ordered.iter().peekable();
    let mut racing: Vec<OwnedFd> = Vec::new();
    let mut failed = std::io::Error::new(ErrorKind::AddrNotAvailable, "no address to connect to");
    let mut next = Instant::now();
    loop {
        let now = Instant::now();
        if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
            return Err(std::io::Error::other(Stopped));
        }
        if deadline.is_some_and(|deadline| now >= deadline) {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                format!("no address of {} taken in time", addresses.len()),
            ));
        }
        if racing.is_empty() || now >= next {
            match untried.next() {
                Some(address) => {
                    match begun(address) {
                        Ok(socket) => {
                            racing.push(socket);
                            next = now + delay;
                        }
                        Err(error) => {
                            failed = error;
                            next = now;
                        }
                    }
                    continue;
                }
                None if racing.is_empty() => return Err(failed),
                None => {}
            }
        }
        let until = [
            untried.peek().map(|_| next),
            deadline,
            stop.map(|_| now + HEARD),
        ]
        .into_iter()
        .flatten()
        .min();
        let mut waited: Vec<PollFd<'_>> = racing
            .iter()
            .map(|socket| PollFd::new(socket, PollFlags::OUT))
            .collect();
        atomos_syscall::io::retry_on_intr(|| {
            let left =
                until.map(|until| Timespec::from(until.saturating_duration_since(Instant::now())));
            atomos_syscall::event::poll(&mut waited, left.as_ref())
        })?;
        let answered: Vec<usize> = waited
            .iter()
            .enumerate()
            .filter(|(_, waited)| !waited.revents().is_empty())
            .map(|(index, _)| index)
            .collect();
        drop(waited);
        // The earliest begun first, as the resolver prefers it: the first
        // made among those that answered is kept, and every one failed goes.
        let mut gone = Vec::new();
        for index in answered {
            match atomos_syscall::net::sockopt::socket_error(&racing[index])? {
                None => {
                    let stream = TcpStream::from(racing.swap_remove(index));
                    stream.set_nonblocking(false)?;
                    return Ok(stream);
                }
                Some(errno) => {
                    failed = errno.into();
                    next = Instant::now();
                    gone.push(index);
                }
            }
        }
        for index in gone.into_iter().rev() {
            drop(racing.remove(index));
        }
    }
}

/// Whether `socket` may be asked over again: nothing waiting on it -- a
/// server that sent what was not asked for, or closed it, is done -- looked
/// at without waiting and without taking a byte.
pub(crate) fn open(socket: &TcpStream) -> bool {
    let looked = socket
        .set_nonblocking(true)
        .and_then(|()| socket.peek(&mut [0]));
    let waiting = matches!(&looked, Err(error) if error.kind() == ErrorKind::WouldBlock);
    socket.set_nonblocking(false).is_ok() && waiting
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{ATTEMPT_DELAY, interleaved, open, opened, raced};

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// A connection to a listener of the loopback's, and the listener's
    /// end of it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(address(0)).expect("a port");
        let client =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("a connection");
        let (server, _) = listener.accept().expect("accepted");
        (client, server)
    }

    /// A port of the loopback address `at` names, of its family, bound and
    /// held by the test and listened on by nothing: a SYN to it is answered
    /// with a reset, and no other test takes the port while it is held.
    fn refusing(at: SocketAddr) -> (std::os::fd::OwnedFd, SocketAddr) {
        use atomos_syscall::net::{AddressFamily, SocketType};
        let family = if at.is_ipv4() {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        let held = atomos_syscall::net::socket(family, SocketType::STREAM, None).expect("a socket");
        atomos_syscall::net::bind(&held, &at).expect("bound");
        let at = atomos_syscall::net::getsockname(&held)
            .and_then(SocketAddr::try_from)
            .expect("its address");
        (held, at)
    }

    /// A loopback listener that takes SYNs and never answers them: its
    /// queue of one is full -- two connections, Linux's backlog and one
    /// more -- so the kernel drops every SYN after them, as a network that
    /// swallows a family does. Held for as long as the value lives.
    fn silent() -> (std::os::fd::OwnedFd, [TcpStream; 2], SocketAddr) {
        use atomos_syscall::net::{AddressFamily, SocketType};
        let listener = atomos_syscall::net::socket(AddressFamily::INET, SocketType::STREAM, None)
            .expect("a socket");
        atomos_syscall::net::bind(&listener, &address(0)).expect("bound");
        atomos_syscall::net::listen(&listener, 1).expect("listening");
        let at = atomos_syscall::net::getsockname(&listener)
            .and_then(SocketAddr::try_from)
            .expect("its address");
        let filled = [
            TcpStream::connect(at).expect("the first in its queue"),
            TcpStream::connect(at).expect("the second in its queue"),
        ];
        (listener, filled, at)
    }

    #[test]
    fn an_address_that_fails_hands_over_to_the_next_at_once() {
        // Requirement: a failed attempt starts the next one without the
        // attempt delay (RFC 8305, section 5). Technique: a delay longer
        // than the whole time to connect, an address the kernel refuses as it is asked (the limited
        // broadcast, ENETUNREACH), one that answers with a reset, and a
        // listener. Oracle: the listener's connection, within the time.
        let listener = TcpListener::bind(address(0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (_held, refusing) = refusing(address(0));
        let broadcast = SocketAddr::from(([255, 255, 255, 255], 80));
        let stream = raced(
            &[broadcast, refusing, address(port)],
            Some(Timeout::Answer.duration()),
            // Longer than the bound: waited for, it would fail the test.
            Timeout::Answer.duration() * 2,
            None,
        )
        .expect("the third taken");
        assert_eq!(stream.peer_addr().expect("its peer").port(), port);
        // A socket whose calls wait, as every one this step hands on is.
        let flags = atomos_syscall::fs::fcntl_getfl(&stream).expect("its flags");
        assert!(
            !flags.contains(atomos_syscall::fs::OFlags::NONBLOCK),
            "{flags:?}"
        );
    }

    #[test]
    fn an_address_that_never_answers_is_raced_by_the_next_after_the_delay() {
        // Requirement: an attempt that neither succeeds nor fails holds the
        // next one up by the attempt delay alone (RFC 8305, section 5).
        // Technique: a listener whose queue drops every SYN, first; a
        // listener that answers, second. Oracle: the second's connection,
        // made no sooner than the delay.
        let (_listener, _filled, silent) = silent();
        let answering = TcpListener::bind(address(0)).expect("a port");
        let port = answering.local_addr().expect("its address").port();
        let started = std::time::Instant::now();
        let stream = raced(
            &[silent, address(port)],
            Some(Timeout::Answer.duration()),
            ATTEMPT_DELAY,
            None,
        )
        .expect("the second taken");
        assert!(
            started.elapsed() >= ATTEMPT_DELAY,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(stream.peer_addr().expect("its peer").port(), port);
    }

    /// How long a connection takes to a name whose first family's
    /// addresses take SYNs and never answer -- IPv6 on a host whose route
    /// to it is broken -- and whose other family's answer: one of each, and
    /// two of each, the silent family first as RFC 6724 sorts IPv6 first.
    /// The time to connect of the OCI client's agent, 10 s, bounds it.
    #[test]
    #[ignore = "a measurement: run it with --ignored when measurement 0370 is taken again, alone, in a release build"]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_where_one_family_never_answers() {
        const RUNS: usize = 21;
        let (_one, _filled_one, first) = silent();
        let (_two, _filled_two, second) = silent();
        let answering = TcpListener::bind(address(0)).expect("a port");
        let port = answering.local_addr().expect("its address").port();
        // The silent family stands in for IPv6 here: the loopback's IPv4
        // listeners are interleaved as the other family's would be.
        println!("addresses\tfastest ms\tmedian ms\tslowest ms");
        for (named, addresses) in [
            ("one silent, one answering", vec![first, address(port)]),
            (
                "two silent, then two answering",
                vec![first, second, address(port), address(port)],
            ),
        ] {
            let mut runs = Vec::new();
            for _ in 0..RUNS {
                let started = std::time::Instant::now();
                // Taken in the order given: what interleaving would do with
                // two families is the measurement's second row by hand.
                let ordered: Vec<SocketAddr> = match addresses.as_slice() {
                    [one, two, three, four] => vec![*one, *three, *two, *four],
                    other => other.to_vec(),
                };
                let stream = raced(&ordered, Some(Duration::from_secs(10)), ATTEMPT_DELAY, None)
                    .expect("connected");
                runs.push(started.elapsed());
                drop(stream);
                drop(answering.accept().expect("accepted"));
            }
            runs.sort_unstable();
            let milliseconds = |run: Duration| run.as_secs_f64() * 1e3;
            println!(
                "{named}\t{:.1}\t{:.1}\t{:.1}",
                milliseconds(runs[0]),
                milliseconds(runs[RUNS / 2]),
                milliseconds(runs[RUNS - 1])
            );
        }
    }

    #[test]
    fn an_earlier_attempt_still_racing_is_waited_for_once_the_last_has_failed() {
        // Requirement: no attempt is given up while another is tried (RFC
        // 8305, section 5): once every address is begun and the last
        // fails, the earlier one still racing is waited for to the end.
        // Technique: a silent IPv4 listener first, then an IPv6 loopback
        // port that refuses, the families taking turns. Oracle: the
        // deadline's timeout, not the refusal, said last.
        let (_listener, _filled, silent) = silent();
        let (_held, refusing) = refusing(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)));
        let waited = raced(
            &[silent, refusing],
            Some(ATTEMPT_DELAY * 3),
            ATTEMPT_DELAY,
            None,
        )
        .expect_err("never answered");
        assert_eq!(waited.kind(), ErrorKind::TimedOut);
        assert_eq!(waited.to_string(), "no address of 2 taken in time");
    }

    #[test]
    fn once_the_time_to_connect_has_passed_no_address_is_tried_or_waited_for() {
        let late =
            raced(&[address(1)], Some(Duration::ZERO), ATTEMPT_DELAY, None).expect_err("too late");
        assert_eq!(late.kind(), ErrorKind::TimedOut);
        assert_eq!(late.to_string(), "no address of 1 taken in time");
        // One begun and never answered: given up at the deadline.
        let (_listener, _filled, silent) = silent();
        let given_up =
            raced(&[silent], Some(ATTEMPT_DELAY), ATTEMPT_DELAY, None).expect_err("never answered");
        assert_eq!(given_up.kind(), ErrorKind::TimedOut);
        assert_eq!(given_up.to_string(), "no address of 1 taken in time");
    }

    #[test]
    fn with_no_bound_each_address_takes_as_long_as_it_takes_and_the_last_failure_is_said() {
        let (_first, one) = refusing(address(0));
        let (_second, other) = refusing(address(0));
        let failed = raced(&[one, other], None, ATTEMPT_DELAY, None).expect_err("none taken");
        assert_eq!(failed.kind(), ErrorKind::ConnectionRefused);
        let none = raced(&[], None, ATTEMPT_DELAY, None).expect_err("no address");
        assert_eq!(none.kind(), ErrorKind::AddrNotAvailable);
        assert_eq!(none.to_string(), "no address to connect to");
        // The kernel's own connect, with no bound: the listener takes it.
        let listener = TcpListener::bind(address(0)).expect("a port");
        let at = listener.local_addr().expect("its address");
        let stream = opened(&[at], None, None).expect("taken with no bound");
        assert_eq!(stream.peer_addr().expect("its peer"), at);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_race_heeds_its_stop_and_ends_once_it_is_set() {
        // Requirement: a connection's step heeds its request's stop
        // (decision 0200, amended 2026-12-29; the coordinator's ruling on
        // cifetch, decision 1): while it is held the race goes on as it
        // would, and once set none is begun or waited for. Technique: a
        // stop held unset over a silent address and an answering one, then
        // the same race with the stop set. Oracle: the answering one taken
        // after the delay; then the stop's failure, and no connection
        // made to the listener.
        let (_listener, _filled, silent) = silent();
        let answering = TcpListener::bind(address(0)).expect("a port");
        let port = answering.local_addr().expect("its address").port();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let stream = raced(
            &[silent, address(port)],
            Some(Timeout::Answer.duration()),
            ATTEMPT_DELAY,
            Some(&stop),
        )
        .expect("the second taken");
        assert_eq!(stream.peer_addr().expect("its peer").port(), port);
        drop(answering.accept().expect("its connection"));
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let stopped = opened(&[address(port)], None, Some(&stop)).expect_err("stopped");
        assert!(
            stopped.get_ref().is_some_and(
                <dyn std::error::Error + Send + Sync>::is::<atomos_cryptography::tls::Stopped>
            ),
            "{stopped:?}"
        );
        answering
            .set_nonblocking(true)
            .expect("a look that does not wait");
        assert_eq!(
            answering.accept().map(drop).map_err(|error| error.kind()),
            Err(ErrorKind::WouldBlock),
            "nothing was begun"
        );
    }

    #[test]
    fn the_families_take_turns_from_the_first_s() {
        let v6 = |port| SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
        assert_eq!(
            interleaved(&[v6(1), v6(2), v6(3), address(4), address(5)]),
            [v6(1), address(4), v6(2), address(5), v6(3)]
        );
        assert_eq!(
            interleaved(&[address(1), v6(2), v6(3), v6(4)]),
            [address(1), v6(2), v6(3), v6(4)]
        );
        assert_eq!(interleaved(&[]), []);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn an_interleaving_keeps_every_address_and_each_family_s_order(
            families in proptest::collection::vec(proptest::bool::ANY, 0..24),
        ) {
            // Technique: property over every sequence of families; oracle:
            // RFC 8305 section 4 -- the same addresses, the first first,
            // each family in the resolver's order, and the two alternating
            // for as long as both have addresses left.
            let addresses: Vec<SocketAddr> = families
                .iter()
                .zip(1_u16..)
                .map(|(v4, port)| if *v4 {
                    address(port)
                } else {
                    SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))
                })
                .collect();
            let ordered = interleaved(&addresses);
            let mut sorted = ordered.clone();
            sorted.sort_by_key(SocketAddr::port);
            proptest::prop_assert_eq!(&sorted, &addresses);
            proptest::prop_assert_eq!(ordered.first(), addresses.first());
            for family in [true, false] {
                let ports = |list: &[SocketAddr]| -> Vec<u16> {
                    list.iter().filter(|at| at.is_ipv4() == family).map(SocketAddr::port).collect()
                };
                proptest::prop_assert_eq!(ports(&ordered), ports(&addresses));
            }
            let fewer = families.iter().filter(|v4| **v4).count()
                .min(families.iter().filter(|v4| !**v4).count());
            for pair in ordered.windows(2).take((2 * fewer).saturating_sub(1)) {
                proptest::prop_assert_ne!(pair[0].is_ipv4(), pair[1].is_ipv4());
            }
        }
    }

    #[test]
    fn a_watched_connection_is_probed_and_ended_as_its_liveness_says() {
        // Oracle: tcp(7) -- what the kernel keeps of a connection's
        // options, read back; a connection nobody watches keeps the
        // kernel's own (no probes, no user timeout).
        use atomos_syscall::net::sockopt;
        let (client, server) = pair();
        super::watched(&client, super::NEARBY).expect("watched");
        assert_eq!(sockopt::socket_keepalive(&client), Ok(true));
        assert_eq!(
            sockopt::tcp_keepalive_idle(&client),
            Ok(super::NEARBY.quiet)
        );
        assert_eq!(
            sockopt::tcp_keepalive_interval(&client),
            Ok(super::NEARBY.between)
        );
        assert_eq!(
            sockopt::tcp_user_timeout(&client),
            Ok(Some(super::NEARBY.unanswered))
        );
        assert_eq!(sockopt::socket_keepalive(&server), Ok(false));
        assert_eq!(sockopt::tcp_user_timeout(&server), Ok(None));
        // A socket that is no TCP connection cannot be watched, and says so.
        let datagrams = std::net::UdpSocket::bind(address(0)).expect("a socket");
        let unwatched = TcpStream::from(std::os::fd::OwnedFd::from(datagrams));
        assert!(super::watched(&unwatched, super::NEARBY).is_err());
    }

    #[test]
    fn a_connection_with_something_waiting_on_it_is_not_asked_over_again() {
        let (client, mut server) = pair();
        server.write_all(b"x").expect("unasked");
        // Until the byte has come, the connection looks open.
        let mut peeked = [0_u8; 1];
        client.peek(&mut peeked).expect("arrived");
        assert!(!open(&client), "a server that said what was not asked");
        // The byte is still there: the look took nothing.
        let mut taken = [0_u8; 1];
        (&client).read_exact(&mut taken).expect("still there");
        assert_eq!(&taken, b"x");
        assert!(open(&client));
    }

    /// The bound of a tunnel's step: the time to connect, from now.
    fn connecting() -> atomos_http_agent::Bounded {
        atomos_http_agent::Times::new(
            atomos_testkit::timeout::Timeout::Answer.duration(),
            atomos_http_agent::policy::Steps::NONE,
        )
        .of(atomos_http_agent::Step::Connect)
    }

    /// What a tunnel through a proxy that answers `answer` came to, and
    /// what the proxy read: the client's machine's `CONNECT`, credited.
    fn tunnelled(answer: &'static [u8]) -> (Result<(), String>, String) {
        let (client, mut server) = pair();
        let proxy = crate::Proxy::read("http://user:secret@proxy.test:3128").expect("a proxy");
        server.write_all(answer).expect("answered");
        server.shutdown(std::net::Shutdown::Write).expect("ended");
        let mut plain =
            crate::network::Plain(atomos_cryptography::tls::Uninterrupted::unbounded(client));
        let opened = super::tunnelled(&mut plain, &proxy, "registry.test:443", &connecting())
            .map_err(|failure| atomos_error::said(&failure));
        // The `CONNECT`, read whole before the client lets go of what the
        // proxy said and it did not read.
        let mut heard = Vec::new();
        let mut byte = [0_u8];
        while !heard.ends_with(b"\r\n\r\n") {
            server.read_exact(&mut byte).expect("the CONNECT");
            heard.push(byte[0]);
        }
        drop(plain);
        (opened, String::from_utf8(heard).expect("text"))
    }

    // Requirement: F6 of the review of httpsclient (decision 0405 point 1)
    // -- a tunnel's `CONNECT` is written and its answer read by the one
    // client's machine, the proxy's credentials with it, and nothing after
    // the answer's head taken from the tunnel. Oracle: what the proxy read,
    // and the byte after the answer read through the tunnel.
    #[test]
    fn a_tunnel_s_answer_is_taken_and_nothing_after_it() {
        let (client, mut server) = pair();
        let proxy = crate::Proxy::read("http://user:secret@proxy.test:3128").expect("a proxy");
        server
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 Connection established\r\n\r\nT")
            .expect("answered");
        let mut plain =
            crate::network::Plain(atomos_cryptography::tls::Uninterrupted::unbounded(client));
        super::tunnelled(&mut plain, &proxy, "registry.test:443", &connecting()).expect("open");
        let mut after = [0_u8];
        plain
            .read_exact(&mut after)
            .expect("the tunnel's first byte");
        assert_eq!(&after, b"T");
        drop(plain);
        let mut heard = String::new();
        server.read_to_string(&mut heard).expect("the CONNECT");
        assert_eq!(
            heard,
            "CONNECT registry.test:443 HTTP/1.1\r\nHost: registry.test:443\r\n\
             Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\r\n"
        );
    }

    // Requirement: a proxy's answer to `CONNECT` the machine refuses is the
    // proxy's refusal, named, and lasting: a head that does not read, a
    // switch; a connection closed before it, not lasting. Technique:
    // partition of the answers. Oracle: the failure said.
    #[test]
    fn a_proxy_s_answer_the_machine_refuses_is_its_refusal() {
        for (answer, said) in [
            (
                &b"SSH-2.0-OpenSSH_9.6\r\n\r\n"[..],
                "the proxy http://proxy.test:3128 answered no HTTP head: ",
            ),
            (
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n",
                "the proxy http://proxy.test:3128 answered no HTTP/1.1: ",
            ),
            (
                b"HTTP/1.1 200 OK",
                "the proxy http://proxy.test:3128 closed the connection before its tunnel",
            ),
        ] {
            let (opened, heard) = tunnelled(answer);
            let why = opened.expect_err("refused");
            assert!(why.contains(said), "{why}");
            assert!(!why.contains("secret"), "{why}");
            assert!(heard.starts_with("CONNECT registry.test:443 "), "{heard}");
        }
    }

    /// Verifies: REQ-CRYPTO-289. Technique: partition. Oracle: specification.
    ///
    /// A `2xx` to `CONNECT` that carries `Content-Length`,
    /// `Transfer-Encoding` or both opens the tunnel, and every byte the
    /// proxy sends after its head is the tunnel's, as it came: none is
    /// read as the answer's content, whatever length the head names.
    #[test]
    fn a_tunnel_opens_whatever_framing_its_answer_names_and_its_bytes_are_the_tunnel_s() {
        for head in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            let (client, mut server) = pair();
            let proxy = crate::Proxy::read("http://proxy.test:3128").expect("a proxy");
            server
                .write_all(&[head, b"0\r\n\r\nhello"].concat())
                .expect("answered");
            server.shutdown(std::net::Shutdown::Write).expect("ended");
            let mut plain =
                crate::network::Plain(atomos_cryptography::tls::Uninterrupted::unbounded(client));
            let opened = super::tunnelled(&mut plain, &proxy, "registry.test:443", &connecting());
            assert!(opened.is_ok(), "{head:?}: {opened:?}");
            let mut after = Vec::new();
            plain.read_to_end(&mut after).expect("the tunnel's bytes");
            assert_eq!(after, b"0\r\n\r\nhello", "{head:?}");
        }
    }
}
