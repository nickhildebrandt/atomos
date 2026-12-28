// SPDX-License-Identifier: Apache-2.0

//! The client's TCP step: a connection to the first of a host's addresses
//! that takes one, read and written through atomos-cryptography's
//! `Uninterrupted` (CONTRIBUTING.md §5d rule 38), so that a stop and a
//! continue -- `Ctrl-Z` and `fg` on `atomos build`, a debugger, a cgroup's
//! freezer -- interrupts no read: each read and write waits out a signal
//! and ends by the deadline its step gives, however slowly a peer takes or
//! gives its bytes.
//!
//! The addresses are tried in the resolver's order -- the C library's, A
//! and AAAA as RFC 6724 sorts them -- and share the time to connect as
//! curl shares it: the first given 2^(n-1)/(2^n-1) of what is left, more
//! than half, the next as much of what is left then, never less than 10
//! ms. Where an address fails early, the later ones inherit what it did not
//! use. Any failure moves on to the next address -- `EPERM` and `EACCES`
//! among them, which a firewall of the machine's says when it refuses one
//! family, and one that is no address's fails at once for each, costing
//! nothing. The last failure is said.
//!
//! Through a proxy ([`crate::Client::through`]) the connection is made to
//! the proxy, its own address looked up; for an `https` address a tunnel
//! to the target is opened through it (`CONNECT`, [`crate::Proxy`]) before
//! anything else is said, asked and its answer read by the one client's
//! machine a byte at a time, so that nothing of what follows is the
//! proxy's to take.

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use atomos_http::client::Failed;
use atomos_http_agent::{Bounded, Failure, Stream};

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
/// [`Failure::Connection`] holding the proxy's refusal ([`Untunnelled`]),
/// or the connection's own failure or its time passed.
pub(crate) fn tunnelled(
    stream: &mut dyn Stream,
    proxy: &crate::Proxy,
    target: &str,
    connecting: &Bounded,
) -> Result<(), Failure> {
    let refused = |untunnelled: Untunnelled| {
        Failure::Connection(std::io::Error::new(
            ErrorKind::ConnectionRefused,
            untunnelled,
        ))
    };
    let named = proxy.to_string();
    let answer =
        atomos_http_agent::tunnelled(stream, target, |head| proxy.credited(head), connecting)
            .map_err(|failure| match failure {
                Failure::Malformed(Failed::Head(why)) => refused(Untunnelled::Statusless {
                    proxy: named.clone(),
                    why,
                }),
                Failure::Malformed(why) => refused(Untunnelled::Unanswered {
                    proxy: named.clone(),
                    why,
                }),
                Failure::Connection(error) if error.kind() == ErrorKind::UnexpectedEof => {
                    refused(Untunnelled::Closed {
                        proxy: named.clone(),
                    })
                }
                failure => failure,
            })?;
    proxy.opened(&answer).map_err(refused)
}

/// The least share of the time to connect an address is given: enough for
/// a SYN and its answer on a link nearby.
const LEAST_SHARE: Duration = Duration::from_millis(10);

/// The share of `left` the first of `untried` addresses is given:
/// 2^(n-1)/(2^n-1) of it, the first term of a halving series that sums to
/// the whole -- all of it for the last address, more than half for any
/// other -- never under [`LEAST_SHARE`], never over `left`.
fn share(left: Duration, untried: usize) -> Duration {
    // Past 64 addresses the share is half of what is left to the
    // nanosecond; u128 holds a century's nanoseconds times 2^63.
    let terms = u32::try_from(untried).unwrap_or(u32::MAX).clamp(1, 64);
    let whole = (1_u128 << terms) - 1;
    let first = 1_u128 << (terms - 1);
    let nanos = left.as_nanos() * first / whole;
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
        .max(LEAST_SHARE)
        .min(left)
}

/// A connection to the first of `addresses` that takes one by `deadline`,
/// each given its [`share`] of what is left, or as long as it takes where
/// there is no deadline; or the last failure.
pub(crate) fn opened(
    addresses: &[SocketAddr],
    deadline: Option<Instant>,
) -> Result<TcpStream, std::io::Error> {
    connected(addresses, deadline, |address, share| match share {
        Some(share) => TcpStream::connect_timeout(address, share),
        None => TcpStream::connect(address),
    })
}

/// The first of `addresses` that `connect` makes a connection to, each
/// given its [`share`] of what is left before `deadline`, or as long as it
/// takes where there is none; or the last failure.
fn connected(
    addresses: &[SocketAddr],
    deadline: Option<Instant>,
    mut connect: impl FnMut(&SocketAddr, Option<Duration>) -> Result<TcpStream, std::io::Error>,
) -> Result<TcpStream, std::io::Error> {
    let mut failed = std::io::Error::new(ErrorKind::AddrNotAvailable, "no address to connect to");
    for (tried, address) in addresses.iter().enumerate() {
        let given = match deadline {
            None => None,
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        format!("no address of {} taken in time", addresses.len()),
                    ));
                }
                Some(share(left, addresses.len() - tried))
            }
        };
        match connect(address, given) {
            Ok(stream) => return Ok(stream),
            Err(error) => failed = error,
        }
    }
    Err(failed)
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
    use std::time::{Duration, Instant};

    use super::{LEAST_SHARE, connected, open, opened, share};

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// A connection to a listener of the loopback's, and the listener's
    /// end of it.
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(address(0)).expect("a port");
        let client =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("a connection");
        let (server, _) = listener.accept().expect("accepted");
        (client, server)
    }

    #[test]
    fn the_first_address_that_takes_a_connection_is_kept_each_given_a_share() {
        // An AAAA record whose network is not there, an A record that
        // refuses, a firewall of the machine's refusing a third, and the
        // fourth listening: each moves on, in the resolver's order.
        let listener = TcpListener::bind(address(0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let unreachable = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 1));
        let addresses = [unreachable, address(2), address(3), address(port)];
        let mut given = Vec::new();
        let stream = connected(
            &addresses,
            Some(Instant::now() + Duration::from_secs(3)),
            |at, share| {
                given.push((*at, share.expect("a share")));
                match at.port() {
                    1 => Err(std::io::Error::from(ErrorKind::NetworkUnreachable)),
                    2 => Err(std::io::Error::from(ErrorKind::ConnectionRefused)),
                    3 => Err(std::io::Error::from(ErrorKind::PermissionDenied)),
                    _ => TcpStream::connect(at),
                }
            },
        )
        .expect("the fourth taken");
        assert_eq!(stream.peer_addr().expect("its peer").port(), port);
        assert_eq!(
            given.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
            addresses
        );
        // The first is given 8/15 of the three seconds; each later one,
        // what was left as the first of fewer -- all of it, the last.
        let shares: Vec<_> = given.iter().map(|(_, share)| *share).collect();
        assert!(shares[0] <= Duration::from_secs(3) * 8 / 15, "{shares:?}");
        assert!(shares[0] > Duration::from_secs(1), "{shares:?}");
        assert!(shares[1] > shares[0], "{shares:?}");
        assert!(shares[2] > shares[1], "{shares:?}");
        assert!(shares[3] > Duration::from_secs(2), "{shares:?}");
    }

    #[test]
    fn a_share_is_the_first_of_a_halving_series_never_under_ten_milliseconds() {
        let ten = Duration::from_secs(10);
        assert_eq!(share(ten, 1), ten);
        assert_eq!(share(ten, 2), ten * 2 / 3);
        // A registry's eight A records: the first given more than half,
        // where an equal share gave it 1.25 s -- one lost SYN's
        // retransmission.
        assert_eq!(share(ten, 8), Duration::from_nanos(5_019_607_843));
        assert_eq!(share(ten, 100), ten / 2);
        assert_eq!(share(ten, usize::MAX), ten / 2);
        assert_eq!(share(Duration::from_millis(15), 8), LEAST_SHARE);
        assert_eq!(
            share(Duration::from_millis(4), 2),
            Duration::from_millis(4),
            "never more than is left"
        );
    }

    #[test]
    fn with_no_bound_each_address_takes_as_long_as_it_takes_and_the_last_failure_is_said() {
        let failed = connected(&[address(1), address(2)], None, |at, share| {
            assert_eq!(share, None);
            Err(std::io::Error::other(format!("refused at {}", at.port())))
        })
        .expect_err("none taken");
        assert_eq!(failed.to_string(), "refused at 2");
        let none = connected(&[], None, |_, _| unreachable!("no address")).expect_err("no address");
        assert_eq!(none.kind(), ErrorKind::AddrNotAvailable);
        assert_eq!(none.to_string(), "no address to connect to");
        // The kernel's own connect, with no bound: the listener takes it.
        let listener = TcpListener::bind(address(0)).expect("a port");
        let at = listener.local_addr().expect("its address");
        let stream = opened(&[at], None).expect("taken with no bound");
        assert_eq!(stream.peer_addr().expect("its peer"), at);
    }

    #[test]
    fn once_the_time_to_connect_has_passed_no_address_is_tried() {
        let passed = Some(Instant::now());
        let late = connected(&[address(1)], passed, |_, _| unreachable!("late"));
        let late = late.expect_err("too late");
        assert_eq!(late.kind(), ErrorKind::TimedOut);
        assert_eq!(late.to_string(), "no address of 1 taken in time");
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
        let whole = Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        atomos_http_agent::Times::new(whole, atomos_http_agent::policy::Steps::NONE)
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
    // switch; a connection closed before it, not lasting; a
    // `2xx` that frames content refused by the proxy's own rule
    // (`Untunnelled::Framed`). Technique: partition of the answers.
    // Oracle: the failure said.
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
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                "the proxy http://proxy.test:3128 answered its tunnel with content",
            ),
        ] {
            let (opened, heard) = tunnelled(answer);
            let why = opened.expect_err("refused");
            assert!(why.contains(said), "{why}");
            assert!(!why.contains("secret"), "{why}");
            assert!(heard.starts_with("CONNECT registry.test:443 "), "{heard}");
        }
    }
}
