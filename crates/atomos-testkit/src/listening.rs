// SPDX-License-Identifier: Apache-2.0

//! A server a test starts, on a port of the loopback proven its own; a
//! port of the loopback that refuses, held; and a local socket whose queue
//! of connections is [`full`].
//!
//! **The race this ends.** A port found free -- bound to port 0, read, and
//! given back -- is free only at the moment it is read. Between that and the
//! server's own bind the kernel may hand it to anybody: to another test's
//! server, which found its port the same way, or to any socket bound to port
//! 0 meanwhile. The server then fails to bind and ends, and a client asks the
//! other one, which answers: a test of whether a port speaks TLS heard the
//! clear text of a parallel test's HTTP server there (QA, 2026-12-14). A
//! client that connects is no proof either -- it proves that somebody
//! listens, not who.
//!
//! **The methods, and when each is the one.** Four were weighed:
//!
//! - *An inherited listening socket* (systemd's `LISTEN_FDS`, or a plain
//!   inherited descriptor): race-free by construction, but none of the
//!   servers the tests start takes one -- `openssl s_server`, busybox's
//!   `httpd`, `sshd -D`, Unbound, QEMU's forwarded ports -- each binds its
//!   port by its number itself.
//! - *Port 0 handed to the server, the port it got read from what it says*:
//!   race-free by construction, as the kernel picks the port at the server's
//!   own bind, and in need of no table. Where a server binds port 0 and says
//!   the port it got -- `openssl s_server -accept 127.0.0.1:0` and its
//!   `ACCEPT 127.0.0.1:<port>` line, which atomos-cryptography's test server
//!   reads -- this form is preferred, and needs nothing of this module. The
//!   rest cannot take it: `sshd` refuses `Port 0`, Unbound and busybox's
//!   `httpd` say no port they were not told, and QEMU names a forwarded port
//!   only in its human monitor's `info usernet`, a table of text for a person
//!   and no interface.
//! - *A network namespace of the server's own* (`unshare --net`), which no
//!   other test shares and the test's client enters: race-free by
//!   construction, as nothing but what the test starts there binds a port
//!   there, so a fixed port is the server's -- and the only form for a
//!   server that must sit on an address the test's namespace has not, as
//!   the Kea and Unbound oracles of atomos-modules' `tests/networks.rs` do,
//!   on a network of dummy and paired cards. It needs nothing of this
//!   module.
//! - *Proof of ownership by the kernel's own word*, which holds for every
//!   server: [`started`] hands the server a candidate port, then waits until
//!   the kernel says the port is the server's (below). A server that could
//!   not bind ends; its process is then a zombie (`/proc/<pid>/stat`, state
//!   `Z`) -- read from the kernel too, so that nothing here needs the
//!   process handle -- and it is started again on another candidate.
//!
//! The third is [`started`], for a server that must be told its port in the
//! test's own network namespace: the one method correct for all of them,
//! with no fixed sleep standing in for "listening". The process it is named
//! is the server's own, never one that started it: `unshare` without
//! `--fork`, and a shell that `exec`s the server, leave the server in the
//! process the test started (atomos-testd's Unbound); behind `--fork` the
//! server is a child of that process, which names it as its parent
//! ([`crate::processes::descendants`]), and that child is the process to
//! name.
//!
//! **What a candidate is.** A number, and no more: nothing trusts one until
//! the kernel says whose it is. It is drawn at random from the ports the
//! kernel never hands out by itself -- the unprivileged ones outside its
//! range for a socket bound to port 0 and for an outgoing connection
//! (`ip_local_port_range`) -- and never bound by this process to find it:
//!
//! - no socket bound to port 0 and no connection made meanwhile, by any
//!   test or program, is given it between the draw and the server's bind,
//!   however long the server takes to start: the kernel gives those only
//!   ports of its range;
//! - no socket of this process's holds it. A port found free by a socket
//!   bound to port 0 and closed was not free at once where another thread
//!   of the test process started a program meanwhile: the fork carries a
//!   copy of every descriptor until the program executes (CONTRIBUTING.md
//!   §5d rule 36), the copy kept the socket bound, and the server's bind
//!   failed -- for one candidate in a hundred beside one thread starting
//!   programs, one in twenty beside four, and five in a row on a busy build
//!   machine (2026-12-18).
//!
//! What it may meet is a port a program bound by its number: a service of
//! the machine, or another test's server on a candidate of its own. That
//! server ends, or the proof finds another's socket there, and it is
//! started again on another; the chance of it is the number of such ports
//! held at once in some thirty thousand.
//!
//! **What the proof is.** Three things the kernel says, all at one look:
//!
//! - the server's network namespace (`/proc/<pid>/ns/net`) is the test's
//!   own, so that the port the server holds is the one the test reaches;
//! - every socket bound to the port in that namespace that takes what a
//!   client sends to `127.0.0.1` -- a TCP socket in `LISTEN`, a datagram
//!   socket bound and not connected, bound to `127.0.0.1` or `0.0.0.0`, to
//!   either mapped into IPv6, or to `::` and not `IPV6_V6ONLY`, as the
//!   kernel's socket diagnostics list them ([`crate::sockets`]) -- is one of
//!   the server's own descriptors (`/proc/<pid>/fd`, `socket:[inode]`); one
//!   that is not is somebody else's, and the server is stopped and started
//!   again on another candidate. A socket at an address no such client
//!   reaches -- another of the loopback's, the machine's own, `::1`, `::`
//!   that is IPv6's alone -- is nobody's concern: the kernel gives one port
//!   number to sockets at addresses that cannot meet;
//! - there is one.
//!
//! A look that finds no socket of the server's there yet is taken again
//! until the attempt's time is up: the server has not bound it yet. The
//! diagnostics list every socket bound there for the whole of the look, so
//! that is all it means.
//!
//! **What it proves, and no more.** At that look, the port is the server's
//! and a client of `127.0.0.1` reaches it. A TCP listener keeps it so for as
//! long as it listens: the kernel binds no second socket to a port a
//! listener holds, `SO_REUSEADDR` or not. Two kinds of socket it lets be
//! shared by a later one of the same user that sets the same option: a TCP
//! listener with `SO_REUSEPORT`, and a datagram socket with `SO_REUSEADDR`.
//! For those the proof is of the moment. A sharer would have to
//! bind this very port, which is a candidate only of a test drawn the same
//! number -- one in some thirty thousand -- and so through [`started`] too,
//! whose own proof finds this server's socket and stops it. None of the
//! servers the tests start sets `SO_REUSEPORT`: Unbound, which does by
//! default, is told `so-reuseport: no`.
//!
//! Nothing here starts a process. The caller starts the server and names
//! its process; this module reads what the kernel says and, for a server
//! that did not come to listen, signals it and what it started to end,
//! which the caller's handle then reaps.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::OwnedFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType, Waiting};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal};

use crate::sockets::Socket;
use crate::timeout::Timeout;

/// How many candidates a server is started on before the failure is taken
/// for its own rather than a port taken in between: a server that ends on
/// five ports drawn one after another ends for a reason of its own.
const ATTEMPTS: usize = 5;

/// How long a look at the kernel's word waits before the next.
const BETWEEN_LOOKS: Duration = Duration::from_millis(10);

/// Where the kernel says the range of ports it hands out by itself, and the
/// first port a process without privileges may bind, in this process's
/// network namespace.
const KERNEL_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
const UNPRIVILEGED: &str = "/proc/sys/net/ipv4/ip_unprivileged_port_start";

/// The first unprivileged port where the kernel does not say it: its own
/// default, and the only value before Linux 4.11.
const FIRST_UNPRIVILEGED: u16 = 1024;

/// The transport a server listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A stream socket in the `LISTEN` state.
    Tcp,
    /// A datagram socket bound and not connected.
    Udp,
}

/// A server that did not come to listen on a port of its own.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotListening {
    /// It could not be started, ended on every candidate, found another's
    /// socket there, or did not listen in time: each attempt, its port and
    /// how it went, with its cause.
    #[error("the server listened on no port of its own: {}", .attempts.join("; "))]
    Attempts {
        /// Each attempt, its port and how it went.
        attempts: Vec<String>,
    },
    /// What the kernel says of its process or of the port could not be
    /// read, so whose the port is cannot be proven.
    #[error("the sockets of process {pid} cannot be read: {why}")]
    Unreadable {
        /// The process.
        pid: u32,
        /// What the kernel said.
        why: String,
    },
    /// Its process is in a network namespace other than the test's: a port
    /// it holds is not the one the test reaches.
    #[error("process {pid} is in a network namespace other than the test's")]
    Elsewhere {
        /// The process.
        pid: u32,
    },
}

/// What the kernel says of a server and a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holding {
    /// The port is its own, and takes a connection to `127.0.0.1`.
    Listens,
    /// It runs, and no socket of its own takes `127.0.0.1` there yet.
    NotYet,
    /// A socket that is none of its own takes `127.0.0.1` on the port.
    Taken,
    /// It is in a network namespace other than the test's.
    Elsewhere,
    /// It has ended: a zombie, with how it ended as `waitpid` would say
    /// it, or gone, its status collected already.
    Ended(Option<ExitStatus>),
}

/// Start a server with `start` on a port of the loopback, and return it and
/// the port once the kernel says the port is its own (the module's proof).
///
/// `start` is handed a candidate port -- a number drawn, which another may
/// hold -- and starts the server on it, told `127.0.0.1`, or says why it
/// could not (a program not to be started, a socket of the test's own not
/// to be bound); `pid` names the process that is to hold the socket
/// (`std::process::Child::id`). The server is started again on another
/// candidate where it could not be started, ends before it listens, or
/// finds another's socket there, up to five times; each attempt has
/// [`Timeout::Start`] from when `start` returns. A server stopped -- one
/// that found another's socket, or still not listening when its time is up
/// -- is sent `SIGKILL`, and so is every process it started, as the kernel
/// lists them then. Its handle is dropped here: one that waits in its
/// `Drop` reaps it; a bare `Child` stays a zombie until the test process
/// ends, which holds no port. The process must hold the socket itself: one
/// that a child of its own holds is another's.
///
/// # Errors
///
/// [`NotListening`], with every attempt and its cause -- the error a start
/// returned, the status a server ended with -- where none listened; where
/// what the kernel says of the process or the port cannot be read, as of a
/// process of another user's; or where it is in another network namespace.
///
/// # Panics
///
/// Where no candidate can be drawn ([`candidate`]).
#[expect(
    clippy::disallowed_methods,
    reason = "a server told its port by number is started on candidates and proven to hold one, or started again on the next (CONTRIBUTING.md §5d rule 37)"
)]
pub fn started<T>(
    transport: Transport,
    start: impl FnMut(u16) -> Result<T, std::io::Error>,
    pid: impl Fn(&T) -> u32,
) -> Result<(T, u16), NotListening> {
    started_by(
        std::iter::repeat_with(candidate),
        (start, pid),
        |process, port| {
            holding(Path::new("/proc"), process, port, || {
                crate::sockets::bound(transport, port)
            })
        },
        Timeout::Start.duration(),
    )
}

/// A port of the loopback that refuses a connection, held for as long as
/// the socket returned with it is: bound and never listening, so that the
/// kernel answers a connection with a reset and no other program takes the
/// port meanwhile -- which a port bound and given back would not keep from
/// it. The socket is closed on `exec`: a process a parallel test starts
/// meanwhile does not inherit it, and does not keep the port bound after it.
///
/// # Panics
///
/// If the loopback has no port to bind: the machine is out of them.
#[must_use]
pub fn refusing() -> (OwnedFd, SocketAddrV4) {
    let held = atomos_syscall::net::socket(AddressFamily::INET, SocketType::STREAM, None)
        .expect("a socket of the loopback's");
    atomos_syscall::net::bind(&held, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("a port of the loopback");
    let at = atomos_syscall::net::getsockname(&held)
        .ok()
        .and_then(|address| SocketAddrV4::try_from(address).ok())
        .expect("the IPv4 address it was bound to");
    (held, at)
}

/// A port of the loopback that refuses a datagram, held for as long as the
/// socket returned with it is: bound, and connected to the discard port of
/// the loopback (RFC 863), from which no client ever sends. The kernel hands
/// a connected socket only what comes from the address it is connected to,
/// and answers every other datagram to the port as it answers one to a port
/// nobody holds -- ICMP's port unreachable, which a client's connected socket
/// reads as a refusal at once -- while no other program takes the port
/// meanwhile, as one bound and given back would not keep from it. Closed on
/// `exec`, as every socket the standard library opens is.
///
/// # Panics
///
/// If the loopback has no port to bind: the machine is out of them.
#[must_use]
pub fn refusing_datagrams() -> (UdpSocket, SocketAddrV4) {
    let (held, port) = refusing_on(Ipv4Addr::LOCALHOST.into());
    (held, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}

/// A port of the IPv6 loopback, `[::1]`, that refuses a datagram, held as
/// [`refusing_datagrams`] holds one of IPv4's: the kernel answers a datagram
/// to it with `ICMPv6`'s port unreachable. atomos-syscall's test of a flow
/// label the kernel writes into an error's address sends there.
///
/// # Panics
///
/// If the loopback has no port to bind: the machine is out of them.
#[must_use]
pub fn refusing_ipv6_datagrams() -> (UdpSocket, SocketAddrV6) {
    let (held, port) = refusing_on(Ipv6Addr::LOCALHOST.into());
    (held, SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0))
}

/// A socket bound to a port of `loopback` and connected to its discard
/// port, and the port: what [`refusing_datagrams`] and
/// [`refusing_ipv6_datagrams`] hold.
fn refusing_on(loopback: IpAddr) -> (UdpSocket, u16) {
    let held = UdpSocket::bind((loopback, 0)).expect("a port of the loopback");
    held.connect((loopback, DISCARD))
        .expect("connected to the discard port");
    let port = held
        .local_addr()
        .expect("the address it was bound to")
        .port();
    (held, port)
}

/// A local stream socket listening at `path` with a backlog of nought, its
/// queue of connections filled: clients connected to it, never accepted,
/// until the next is refused for want of room (`EAGAIN`, unix(7)) -- the
/// listener a connect that waits for room is tested against, since a full
/// queue gives no event to wait for. The listener, which blocks, and the
/// clients that hold its queue, which do not.
///
/// # Panics
///
/// Where the socket cannot be made, bound or listened on, or a client is
/// refused otherwise than for want of room.
#[must_use]
pub fn full(path: &Path) -> (OwnedFd, Vec<OwnedFd>) {
    let address = SocketAddrUnix::new(path).expect("a socket's path");
    let listener = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
        .expect("a socket");
    atomos_syscall::net::bind(&listener, &address).expect("bound");
    atomos_syscall::net::listen(&listener, 0).expect("listening");
    let mut queued = Vec::new();
    loop {
        let client = atomos_syscall::net::socket_waiting(
            AddressFamily::UNIX,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )
        .expect("a socket");
        match atomos_syscall::net::connect(&client, &address) {
            Ok(()) => queued.push(client),
            refused => {
                assert_eq!(refused, Err(Errno::AGAIN), "refused for want of room");
                return (listener, queued);
            }
        }
    }
}

/// The discard port (RFC 863): no client sends from it.
const DISCARD: u16 = 9;

/// The loop of [`started`], with what it reads the kernel by and how long
/// it waits handed in: `candidates` to start on, `server` the starting and
/// naming of it, `observe` what the kernel says of a process and a port, and
/// `patience` how long each attempt waits from when its server is started.
/// Every attempt that fails is said with its cause.
fn started_by<T>(
    candidates: impl Iterator<Item = u16>,
    (mut start, pid): (
        impl FnMut(u16) -> Result<T, std::io::Error>,
        impl Fn(&T) -> u32,
    ),
    observe: impl Fn(u32, u16) -> Result<Holding, std::io::Error>,
    patience: Duration,
) -> Result<(T, u16), NotListening> {
    let mut attempts = Vec::new();
    for port in candidates.take(ATTEMPTS) {
        let server = match start(port) {
            Ok(server) => server,
            Err(error) => {
                attempts.push(format!(
                    "port {port}: not started: {}",
                    atomos_error::said(&error)
                ));
                continue;
            }
        };
        let process = pid(&server);
        let deadline = Instant::now() + patience;
        let failed = loop {
            match observe(process, port) {
                Ok(Holding::Listens) => return Ok((server, port)),
                Ok(Holding::Ended(Some(status))) => {
                    break format!("it ended before it listened, {status}");
                }
                Ok(Holding::Ended(None)) => {
                    break "it ended before it listened, its status collected already".to_owned();
                }
                Ok(Holding::Taken) => {
                    stop(process);
                    break "a socket not its own takes 127.0.0.1 there".to_owned();
                }
                Ok(Holding::Elsewhere) => {
                    stop(process);
                    return Err(NotListening::Elsewhere { pid: process });
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the kit's timed wait for a server to listen on its port: the kernel says nothing when a socket starts to listen, so its socket list is asked again"
                )]
                _ if Instant::now() < deadline => std::thread::sleep(BETWEEN_LOOKS),
                Ok(Holding::NotYet) => {
                    stop(process);
                    attempts.push(format!("port {port}: not listening within {patience:?}"));
                    return Err(NotListening::Attempts { attempts });
                }
                // Refused until the time was up: not a process between one
                // state and the next, whose descriptors the kernel shows
                // nobody while it ends.
                Err(error) => {
                    stop(process);
                    return Err(NotListening::Unreadable {
                        pid: process,
                        why: atomos_error::said(&error),
                    });
                }
            }
        };
        drop(server);
        attempts.push(format!("port {port}: {failed}"));
    }
    Err(NotListening::Attempts { attempts })
}

/// Two TCP listeners on the loopback address at a port and the next, as a
/// stand-in takes them for a program that finds its second channel at the
/// port after its first (`swtpm`'s, as the TPM stack's TCTI asks): the
/// first a [`candidate`], both bound here, which proves them this
/// process's, and drawn again where either is taken.
///
/// Never a port the kernel gives a socket bound to port 0: it gives those
/// of one parity and an outgoing connection's of the other
/// (`inet_csk_find_open_port`, `__inet_hash_connect`), so the port after it
/// is one any connection on the machine may hold, a closed one for a
/// minute in `TIME_WAIT`. Beside the coverage stage's connections all 64
/// tries of that form met one held (2026-12-28), and after 20,000 closed
/// connections on the loopback every try did.
///
/// # Panics
///
/// Where no pair is free in 64 draws.
#[expect(
    clippy::disallowed_methods,
    reason = "a stand-in binds its two ports by number; a pair either of which is taken is drawn \
              again (CONTRIBUTING.md §5d rule 37)"
)]
#[must_use]
pub fn side_by_side() -> (std::net::TcpListener, std::net::TcpListener) {
    std::iter::repeat_with(candidate)
        .take(64)
        .find_map(|port| {
            let first = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
            let next =
                std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port.checked_add(1)?)).ok()?;
            Some((first, next))
        })
        .expect("two free ports side by side in 64 draws")
}

/// A port of the loopback to start a server on, or to hand code under test
/// in this process that binds a port by its number and says itself when it
/// could not, and is asked again on another: a number drawn at random from
/// the unprivileged ports outside the kernel's own range (the module's
/// words), never a reservation. A port another process is to bind goes
/// through [`started`]; a port a protocol fixes for several of a test's
/// sockets is the protocol's own, in a network of the test's own
/// ([`crate::network_namespace::isolated`]), never a candidate.
///
/// # Panics
///
/// Where the kernel's range cannot be read, or the machine gives no
/// randomness.
#[must_use]
pub fn candidate() -> u16 {
    let random =
        atomos_cryptography::random::public_array::<4>().expect("randomness to draw a port by");
    drawn_by(
        Path::new(KERNEL_RANGE),
        Path::new(UNPRIVILEGED),
        u32::from_ne_bytes(random),
    )
}

/// The port `random` picks ([`drawn`]) by the kernel's range and first
/// unprivileged port as the files `range` and `unprivileged` say them; the
/// latter, there since Linux 4.11, 1024 where it is not.
///
/// # Panics
///
/// Where `range` cannot be read, or is no range.
fn drawn_by(range: &Path, unprivileged: &Path, random: u32) -> u16 {
    let range = std::fs::read_to_string(range).expect("the kernel's range of ports");
    let unprivileged = std::fs::read_to_string(unprivileged).ok();
    drawn(&range, unprivileged.as_deref(), random)
        .unwrap_or_else(|| panic!("no range of ports in {range:?}"))
}

/// The port `random` picks among the unprivileged ports -- from the first
/// `unprivileged` says, and never port 0 -- outside the kernel's own range,
/// `range` as `ip_local_port_range` writes it; among all unprivileged ports
/// where its range leaves none outside it. None where `range` is no range.
fn drawn(range: &str, unprivileged: Option<&str>, random: u32) -> Option<u16> {
    let mut bounds = range.split_whitespace().map(str::parse::<u16>);
    let (low, high) = (bounds.next()?.ok()?, bounds.next()?.ok()?);
    if bounds.next().is_some() || low > high {
        return None;
    }
    let first = unprivileged
        .map_or(Some(FIRST_UNPRIVILEGED), |text| text.trim().parse().ok())?
        .max(1);
    let below = u32::from(low.saturating_sub(first));
    let above = u32::from(u16::MAX - high.max(first - 1));
    let outside = below + above;
    let port = if outside == 0 {
        u32::from(first) + random % (u32::from(u16::MAX - first) + 1)
    } else {
        match random % outside {
            index if index < below => u32::from(first) + index,
            index => u32::from(high.max(first - 1)) + 1 + index - below,
        }
    };
    u16::try_from(port).ok()
}

/// `process`, and every process it started, sent `SIGKILL`: a server that
/// never listened, ended, with what it forked -- and a program past its
/// bound ([`crate::run`]). Each is stopped as it is found, and the processes
/// are looked for again until nothing new appears
/// ([`crate::processes::stopped_descendants`]): a child the server forked
/// while one look read would outlive the test, a process left running, and
/// a stopped process forks nothing. The test's own
/// process is never signalled, nor a process that is gone already or a
/// number no process can have. Whether `process` took it.
pub(crate) fn stop(process: u32) -> bool {
    if process == std::process::id() {
        return false;
    }
    // Listed before any is ended: a child of a process that has ended is
    // no longer listed as its.
    let started = crate::processes::stopped_descendants(process);
    let signalled = |pid: u32| {
        i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .is_some_and(|pid| {
                atomos_syscall_process::process::kill_process(pid, Signal::KILL).is_ok()
            })
    };
    let took = signalled(process);
    for pid in started {
        signalled(pid);
    }
    took
}

/// What the kernel says of `process` and `port` (the module's proof), at
/// one look: its state, namespace and descriptors as `proc` has them, and
/// the sockets bound to the port as `bound` lists them ([`crate::sockets`]);
/// of a process that has ended, how, as its zombie's `stat` says
/// (`exit_status`). A process that is ending shows its descriptors and its
/// namespace to nobody for a moment, its state not yet a zombie's: that
/// refusal is an error here, and the next look finds it ended.
fn holding(
    proc: &Path,
    process: u32,
    port: u16,
    bound: impl FnOnce() -> Result<Vec<Socket>, std::io::Error>,
) -> Result<Holding, std::io::Error> {
    let own = proc.join(process.to_string());
    match std::fs::read_to_string(own.join("stat")) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Holding::Ended(None)),
        Err(error) => return Err(error),
        Ok(stat) if zombie_or_dead(&stat) => return Ok(Holding::Ended(exit_status(&stat))),
        Ok(_) => {}
    }
    if std::fs::read_link(own.join("ns/net"))? != std::fs::read_link(proc.join("self/ns/net"))? {
        return Ok(Holding::Elsewhere);
    }
    let taking: Vec<Socket> = bound()?
        .into_iter()
        .filter(|socket| socket.port == port && socket.takes_loopback())
        .collect();
    if taking.is_empty() {
        return Ok(Holding::NotYet);
    }
    let sockets = sockets(&own)?;
    Ok(
        if taking.iter().all(|socket| sockets.contains(&socket.inode)) {
            Holding::Listens
        } else {
            Holding::Taken
        },
    )
}

/// The inodes of the sockets among a process's descriptors (`fd/`, each a
/// link to `socket:[inode]` where it is one). A descriptor closed while it
/// is read is none of its.
pub(crate) fn sockets(own: &Path) -> Result<BTreeSet<u64>, std::io::Error> {
    let mut inodes = BTreeSet::new();
    for entry in std::fs::read_dir(own.join("fd"))? {
        let Ok(target) = std::fs::read_link(entry?.path()) else {
            continue;
        };
        if let Some(inode) = target
            .to_str()
            .and_then(|target| target.strip_prefix("socket:[")?.strip_suffix(']'))
            .and_then(|inode| inode.parse().ok())
        {
            inodes.insert(inode);
        }
    }
    Ok(inodes)
}

/// Whether the process `pid` has ended, as the kernel says: a zombie its
/// parent has not reaped, or gone. A process whose state cannot be read for
/// another reason is taken to run.
pub(crate) fn ended(pid: u32) -> bool {
    std::fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("stat")).map_or_else(
        |error| error.kind() == ErrorKind::NotFound,
        |stat| zombie_or_dead(&stat),
    )
}

/// Whether a process's `stat` says it has ended: its state, the field after
/// the parenthesised name -- which may hold anything, a parenthesis too --
/// `Z`, a zombie its parent has not reaped, or `X`, dead.
fn zombie_or_dead(stat: &str) -> bool {
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().chars().next())
        .is_some_and(|state| matches!(state, 'Z' | 'X'))
}

/// How a process ended, as its zombie's `stat` says: its 52nd field,
/// `exit_code`, the status `waitpid` returns (`proc_pid_stat(5)`, Linux 3.5
/// and later), counted from the state, the third, after the parenthesised
/// name. A `stat` without it says nothing of how.
fn exit_status(stat: &str) -> Option<ExitStatus> {
    let (_, rest) = stat.rsplit_once(')')?;
    let code = rest.split_whitespace().nth(52 - 3)?.parse().ok()?;
    Some(ExitStatus::from_raw(code))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ExitStatus, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        DISCARD, Holding, KERNEL_RANGE, NotListening, Transport, UNPRIVILEGED, candidate, drawn,
        drawn_by, ended, exit_status, full, holding, refusing, refusing_datagrams,
        refusing_ipv6_datagrams, side_by_side, started, started_by, stop, zombie_or_dead,
    };
    use crate::sockets::{Socket, bound};
    use crate::timeout::Timeout;

    /// No process has it: above the kernel's `pid_max`, whose limit is 2^22.
    const NO_PROCESS: u32 = 0x7fff_ffff;

    /// The network namespace a stand-in `/proc` says the test is in.
    const OURS: &str = "net:[4026531840]";

    /// A stand-in `/proc` under `proc`: the test in [`OURS`], and a server
    /// `pid` in `namespace`, running, with a descriptor of each of
    /// `sockets`, and one that is no socket.
    fn stand_in(proc: &Path, pid: u32, namespace: &str, sockets: &[u64]) -> PathBuf {
        let ours = proc.join("self/ns");
        std::fs::create_dir_all(&ours).expect("the test's namespaces");
        // A link to nothing: asked of itself, not of where it points.
        if std::fs::symlink_metadata(ours.join("net")).is_err() {
            std::os::unix::fs::symlink(OURS, ours.join("net")).expect("its network namespace");
        }
        let server = proc.join(pid.to_string());
        for directory in ["fd", "ns"] {
            std::fs::create_dir_all(server.join(directory)).expect("the server's directories");
        }
        std::fs::write(server.join("stat"), format!("{pid} (server) S 1")).expect("its state");
        std::os::unix::fs::symlink(namespace, server.join("ns/net")).expect("its namespace");
        std::os::unix::fs::symlink("/dev/null", server.join("fd/0")).expect("a descriptor");
        for (index, inode) in sockets.iter().enumerate() {
            std::os::unix::fs::symlink(
                format!("socket:[{inode}]"),
                server.join(format!("fd/{}", index + 3)),
            )
            .expect("a socket of its own");
        }
        server
    }

    /// A socket as the diagnostics list one: at `address`, port 8080, the
    /// inode `inode`.
    fn listed(address: IpAddr, v6only: bool, inode: u64) -> Socket {
        Socket {
            address,
            port: 8080,
            v6only,
            inode,
        }
    }

    /// What the kernel says of this process and `port`, at one look.
    fn looked(transport: Transport, port: u16) -> Holding {
        holding(Path::new("/proc"), std::process::id(), port, || {
            bound(transport, port)
        })
        .expect("readable")
    }

    /// A socket of `transport` bound to `at` -- `IPV6_V6ONLY` set as
    /// `v6only` says where it is IPv6's, `SO_REUSEADDR` and `SO_REUSEPORT`
    /// as `shared` says -- listening where it is TCP's, closed on `exec`.
    fn socket_at(
        transport: Transport,
        at: SocketAddr,
        v6only: bool,
        shared: bool,
    ) -> std::io::Result<OwnedFd> {
        let family = if at.is_ipv4() {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        let kind = match transport {
            Transport::Tcp => SocketType::STREAM,
            Transport::Udp => SocketType::DGRAM,
        };
        let socket = atomos_syscall::net::socket(family, kind, None)?;
        if at.is_ipv6() {
            sockopt::set_ipv6_v6only(&socket, v6only)?;
        }
        sockopt::set_socket_reuseaddr(&socket, shared)?;
        sockopt::set_socket_reuseport(&socket, shared)?;
        atomos_syscall::net::bind(&socket, &at)?;
        if transport == Transport::Tcp {
            atomos_syscall::net::listen(&socket, 8)?;
        }
        Ok(socket)
    }

    /// A server's socket of `transport` at 127.0.0.1 -- `SO_REUSEADDR` and
    /// `SO_REUSEPORT` as `shared` says -- and on its port a socket at each
    /// of `beside`, its address, `IPV6_V6ONLY` and sharing: the server's
    /// port bound to port 0 again where a program holds the port at one of
    /// those addresses already, which the kernel's port for 127.0.0.1 may
    /// be (the module's words).
    fn on_one_port(
        transport: Transport,
        shared: bool,
        beside: &[(IpAddr, bool, bool)],
    ) -> (OwnedFd, u16, Vec<OwnedFd>) {
        let until = std::time::Instant::now() + Timeout::Answer.duration();
        loop {
            let server = socket_at(
                transport,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                false,
                shared,
            )
            .expect("a port of the loopback");
            let port = port_of(&server);
            let others: std::io::Result<Vec<OwnedFd>> = beside
                .iter()
                .map(|&(address, v6only, shared)| {
                    socket_at(transport, SocketAddr::new(address, port), v6only, shared)
                })
                .collect();
            match others {
                Ok(others) => return (server, port, others),
                Err(error)
                    if error.kind() == std::io::ErrorKind::AddrInUse
                        && std::time::Instant::now() < until => {}
                Err(error) => panic!("{port}: {}", atomos_error::said(&error)),
            }
        }
    }

    /// The port a socket is bound to.
    fn port_of(socket: &OwnedFd) -> u16 {
        atomos_syscall::net::getsockname(socket)
            .ok()
            .and_then(|address| SocketAddr::try_from(address).ok())
            .expect("its address")
            .port()
    }

    /// The inode of a socket of this process's, as its descriptor links it.
    fn inode_of(socket: &OwnedFd) -> u64 {
        std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd()))
            .expect("its link")
            .to_str()
            .and_then(|target| target.strip_prefix("socket:[")?.strip_suffix(']'))
            .and_then(|inode| inode.parse().ok())
            .expect("a socket's inode")
    }

    /// `socket` held by another process, and no longer by this one: a
    /// `sleep` it is the standard input of -- handed over at its start, as
    /// it executes, never left open in this process for another test's
    /// program to inherit.
    fn held_elsewhere(socket: OwnedFd) -> Child {
        crate::run::command("sleep")
            .arg("60")
            .stdin(Stdio::from(socket))
            .spawn()
            .expect("sleep runs")
    }

    /// A child of this process's in a user and a network namespace of its
    /// own (`unshare`), there once it echoed a line it was given -- `cat`,
    /// which `unshare` starts once the namespaces are made -- with the end
    /// it reads from, which keeps it there.
    fn in_a_network_of_its_own() -> (Child, std::process::ChildStdin) {
        let mut child = crate::run::command("unshare")
            .args(["--user", "--net", "--", "cat"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("unshare runs");
        let mut told = child.stdin.take().expect("its input");
        std::io::Write::write_all(&mut told, b"there\n").expect("told");
        let mut echoed = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().expect("its output")),
            &mut echoed,
        )
        .expect("echoed");
        assert_eq!(echoed, "there\n", "cat runs in the namespaces");
        (child, told)
    }

    /// A process held to be stopped and reaped.
    fn ended_and_reaped(mut child: Child) {
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_zombie_or_a_dead_process_has_ended_whatever_its_name_says() {
        assert!(zombie_or_dead("4711 (openssl) Z 1 4711 4711 0 -1"));
        assert!(zombie_or_dead("4711 (a) b) X 1"));
        assert!(!zombie_or_dead("4711 (sshd: Z) S 1 4711"));
        assert!(!zombie_or_dead("4711 (httpd) R 1"));
        assert!(!zombie_or_dead("no parenthesis"));
        assert!(!zombie_or_dead("4711 (cut)"));
    }

    #[test]
    fn a_zombie_s_exit_status_is_its_fifty_second_field_whatever_its_name_says() {
        // The fields after the name, the state the third: the 52nd is 49
        // after it -- an exit with 1, and a kill by signal 9.
        let stat = |code: &str| {
            let middle = vec!["0"; 48].join(" ");
            format!("4711 (a) b) Z {middle} {code}")
        };
        assert_eq!(exit_status(&stat("256")), Some(ExitStatus::from_raw(256)));
        assert_eq!(
            exit_status(&stat("9")).map(|status| status.to_string()),
            Some("signal: 9 (SIGKILL)".to_owned())
        );
        // A kernel that writes fewer fields, a field that is no number, and
        // a state without a name: nothing said of how.
        assert_eq!(exit_status("4711 (openssl) Z 1"), None);
        assert_eq!(exit_status(&stat("x")), None);
        assert_eq!(exit_status("no parenthesis"), None);
    }

    #[test]
    fn this_process_runs_and_one_that_is_gone_has_ended() {
        assert!(!ended(std::process::id()));
        assert!(ended(NO_PROCESS));
    }

    #[test]
    fn this_process_is_found_listening_on_a_port_of_its_own_and_not_on_another() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        assert_eq!(looked(Transport::Tcp, port), Holding::Listens);
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let datagrams = socket.local_addr().expect("its address").port();
        assert_eq!(looked(Transport::Udp, datagrams), Holding::Listens);
        // A port nobody listens on, held.
        let (_held, refused) = refusing();
        assert_eq!(looked(Transport::Tcp, refused.port()), Holding::NotYet);
    }

    #[test]
    fn a_server_is_found_listening_at_one_look_while_sockets_come_and_go_beside_it() {
        // The tables under /proc/net, read a page at a time, skipped a row
        // now and then while other tests' sockets came and went -- the
        // server's among them. The diagnostics list every socket bound
        // there for the whole of a look: one look finds the server, at
        // every round. Enough sockets are held beside it that each table
        // spans many pages, and as many again are opened and closed for as
        // long as the rounds last.
        let stop = Arc::new(AtomicBool::new(false));
        let churning = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut opened = 0_u64;
                // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the thread
                // ends and reads nothing the test wrote before setting it.
                while !stop.load(Ordering::Relaxed) {
                    let held: Vec<(TcpListener, UdpSocket)> = (0..64)
                        .map(|_| {
                            (
                                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port"),
                                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port"),
                            )
                        })
                        .collect();
                    opened += 2 * held.len() as u64;
                    drop(held);
                }
                opened
            })
        };
        let beside: Vec<(TcpListener, UdpSocket)> = (0..256)
            .map(|_| {
                (
                    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port"),
                    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port"),
                )
            })
            .collect();
        let (_held, refused) = refusing();
        for round in 0..64 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
            for (transport, port) in [
                (
                    Transport::Tcp,
                    listener.local_addr().expect("its address").port(),
                ),
                (
                    Transport::Udp,
                    socket.local_addr().expect("its address").port(),
                ),
            ] {
                assert_eq!(looked(transport, port), Holding::Listens, "round {round}");
            }
            assert_eq!(
                looked(Transport::Tcp, refused.port()),
                Holding::NotYet,
                "round {round}"
            );
        }
        // Ordering: Relaxed -- the stop flag publishes no data; the join below synchronises, and
        // the count comes back by it.
        stop.store(true, Ordering::Relaxed);
        let opened = churning.join().expect("the churning thread");
        drop(beside);
        assert!(opened > 0, "sockets came and went beside the rounds");
    }

    #[test]
    fn a_socket_at_an_address_no_client_of_the_loopback_reaches_takes_nothing_from_the_server() {
        // The flake of 2026-12-18, made to happen: the kernel gave a test's
        // datagram socket at 127.0.0.1 a port a system service's IPv6-only
        // socket at `::` held, and a browser's at the machine's own address
        // -- sockets of other processes that no client of 127.0.0.1
        // reaches, which the proof took for another's. Here a `sleep` holds
        // such sockets on the server's port: at `::` IPv6's alone and at
        // another address of the loopback's; then at `::1`, which `::`
        // would not let be bound beside it.
        let wildcard = (IpAddr::V6(Ipv6Addr::UNSPECIFIED), true, false);
        let other = (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), false, false);
        let six = (IpAddr::V6(Ipv6Addr::LOCALHOST), true, false);
        for transport in [Transport::Tcp, Transport::Udp] {
            for beside in [vec![wildcard, other], vec![six]] {
                let (_server, port, others) = on_one_port(transport, false, &beside);
                let holders: Vec<Child> = others.into_iter().map(held_elsewhere).collect();
                let found = bound(transport, port).expect("the diagnostics");
                for &(address, v6only, _) in &beside {
                    assert!(
                        found
                            .iter()
                            .any(|socket| socket.address == address && socket.v6only == v6only),
                        "{transport:?}: {address}, IPV6_V6ONLY {v6only}: {found:?}"
                    );
                }
                assert_eq!(
                    looked(transport, port),
                    Holding::Listens,
                    "{transport:?}: {found:?}"
                );
                holders.into_iter().for_each(ended_and_reaped);
            }
        }
    }

    #[test]
    fn a_sharer_of_the_port_that_takes_the_loopback_takes_it_from_the_server() {
        // What the proof is for: a socket of another process that shares
        // the server's port and takes what is sent to 127.0.0.1 -- a TCP
        // listener with SO_REUSEPORT at 127.0.0.1, a datagram socket with
        // SO_REUSEADDR at `::` that takes IPv4 too.
        for (transport, sharer) in [
            (Transport::Tcp, (IpAddr::V4(Ipv4Addr::LOCALHOST), false)),
            (Transport::Udp, (IpAddr::V6(Ipv6Addr::UNSPECIFIED), false)),
        ] {
            let (server, port, mut others) =
                on_one_port(transport, true, &[(sharer.0, sharer.1, true)]);
            let shared = others.pop().expect("the sharer");
            let shared_inode = inode_of(&shared);
            let elsewhere = held_elsewhere(shared);
            assert_eq!(looked(transport, port), Holding::Taken, "{transport:?}");
            // Its own, and it is the server's.
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            stand_in(
                temporary.path(),
                4711,
                OURS,
                &[inode_of(&server), shared_inode],
            );
            assert_eq!(
                holding(temporary.path(), 4711, port, || bound(transport, port)).expect("readable"),
                Holding::Listens,
                "{transport:?}"
            );
            ended_and_reaped(elsewhere);
        }
    }

    #[test]
    fn a_listener_that_is_another_process_s_takes_the_port_from_the_server() {
        // The race itself: the port listens, and the socket that listens
        // there is none of the server's. The test's own listener stands for
        // the foreign one, and a stand-in `/proc` for a server whose
        // descriptors hold no socket of it.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let found = bound(Transport::Tcp, port).expect("the diagnostics");
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        stand_in(temporary.path(), 4711, OURS, &[]);
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok());
        assert_eq!(
            holding(temporary.path(), 4711, port, || Ok(found.clone())).expect("readable"),
            Holding::Taken,
            "a connection answered is no proof of whose the port is"
        );
        // Its descriptor of the socket, and it is its own.
        let own = found
            .iter()
            .find(|socket| socket.address == IpAddr::V4(Ipv4Addr::LOCALHOST))
            .expect("the listener, listed");
        stand_in(temporary.path(), 4712, OURS, &[own.inode]);
        assert_eq!(
            holding(temporary.path(), 4712, port, || Ok(found.clone())).expect("readable"),
            Holding::Listens
        );
        drop(listener);
    }

    #[test]
    fn a_port_is_the_server_s_only_where_every_socket_taking_the_loopback_is_and_one_is_there() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        let looked = |pid: u32, found: Vec<Socket>, sockets: &[u64]| {
            stand_in(proc, pid, OURS, sockets);
            holding(proc, pid, 8080, || Ok(found)).expect("readable")
        };
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let wildcard = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        // Its own on the loopback, and another's on the IPv6 wildcard that
        // takes IPv4 too -- a sharer: not proven; IPv6's alone, and at `::1`
        // or another address of the loopback's: nobody's concern.
        let shared = vec![listed(loopback, false, 1), listed(wildcard, false, 2)];
        assert_eq!(looked(4711, shared.clone(), &[1]), Holding::Taken);
        assert_eq!(looked(4712, shared, &[1, 2]), Holding::Listens);
        for beside in [
            listed(wildcard, true, 2),
            listed(IpAddr::V6(Ipv6Addr::LOCALHOST), false, 2),
            listed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), false, 2),
        ] {
            assert_eq!(
                looked(4713, vec![listed(loopback, false, 1), beside], &[1]),
                Holding::Listens,
                "{beside:?}"
            );
            std::fs::remove_dir_all(proc.join("4713")).expect("removed");
        }
        // Its own, at addresses the test's client does not reach: not yet.
        assert_eq!(
            looked(4714, vec![listed(wildcard, true, 1)], &[1]),
            Holding::NotYet
        );
        // At the wildcard of either, and at the loopback mapped into IPv6:
        // proven.
        for address in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            wildcard,
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ] {
            assert_eq!(
                looked(4715, vec![listed(address, false, 1)], &[1]),
                Holding::Listens,
                "{address}"
            );
            std::fs::remove_dir_all(proc.join("4715")).expect("removed");
        }
        // A listener listed without an inode is no descriptor of its; one
        // on another port is not on this one.
        assert_eq!(
            looked(
                4716,
                vec![listed(loopback, false, 1), listed(loopback, false, 0)],
                &[1]
            ),
            Holding::Taken
        );
        let elsewhere = Socket {
            port: 8081,
            ..listed(loopback, false, 2)
        };
        assert_eq!(
            looked(4717, vec![listed(loopback, false, 1), elsewhere], &[1]),
            Holding::Listens
        );
    }

    #[test]
    fn a_server_in_another_network_namespace_is_elsewhere_and_one_unreadable_says_so() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        stand_in(proc, 4711, "net:[4026532000]", &[1]);
        assert_eq!(
            holding(proc, 4711, 8080, || Ok(Vec::new())).expect("readable"),
            Holding::Elsewhere
        );
        // A namespace that cannot be read is not taken for the test's.
        let server = stand_in(proc, 4712, OURS, &[1]);
        std::fs::remove_file(server.join("ns/net")).expect("removed");
        assert!(holding(proc, 4712, 8080, || Ok(Vec::new())).is_err());
        // Nor are sockets the kernel would not list.
        stand_in(proc, 4713, OURS, &[1]);
        let refused = holding(proc, 4713, 8080, || {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        });
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn a_process_that_is_gone_or_a_zombie_has_ended_and_one_unreadable_says_so() {
        let unasked = || -> std::io::Result<Vec<Socket>> { panic!("no socket asked of") };
        assert_eq!(
            holding(Path::new("/proc"), NO_PROCESS, 1, unasked).expect("readable"),
            Holding::Ended(None)
        );
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let zombie = stand_in(temporary.path(), 4711, OURS, &[]);
        std::fs::write(zombie.join("stat"), "4711 (openssl) Z 1").expect("its state");
        assert_eq!(
            holding(temporary.path(), 4711, 1, unasked).expect("readable"),
            Holding::Ended(None)
        );
        let middle = vec!["0"; 48].join(" ");
        std::fs::write(
            zombie.join("stat"),
            format!("4711 (openssl) Z {middle} 256"),
        )
        .expect("its state");
        assert_eq!(
            holding(temporary.path(), 4711, 1, unasked).expect("readable"),
            Holding::Ended(Some(ExitStatus::from_raw(256)))
        );
        // A state that is a directory, and descriptors that are no
        // directory: not read.
        let odd = temporary.path().join("4712");
        std::fs::create_dir_all(odd.join("stat")).expect("a directory");
        assert!(holding(temporary.path(), 4712, 1, unasked).is_err());
        let odd = stand_in(temporary.path(), 4714, OURS, &[]);
        std::fs::remove_dir_all(odd.join("fd")).expect("removed");
        std::fs::write(odd.join("fd"), "").expect("no directory");
        let found = vec![listed(IpAddr::V4(Ipv4Addr::LOCALHOST), false, 1)];
        assert!(holding(temporary.path(), 4714, 8080, || Ok(found)).is_err());
    }

    #[test]
    fn a_descriptor_that_is_no_link_or_no_socket_is_passed_over() {
        // A descriptor closed while it is read: its entry is there, and no
        // link is read from it. And links that are no socket's.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let server = stand_in(temporary.path(), 4711, OURS, &[]);
        std::fs::write(server.join("fd/3"), "").expect("no link");
        for (descriptor, target) in [("4", "socket:[one]"), ("5", "pipe:[1]"), ("6", "socket:[1")] {
            std::os::unix::fs::symlink(target, server.join("fd").join(descriptor))
                .expect("a descriptor");
        }
        let found = vec![listed(IpAddr::V4(Ipv4Addr::LOCALHOST), false, 1)];
        assert_eq!(
            holding(temporary.path(), 4711, 8080, || Ok(found)).expect("readable"),
            Holding::Taken
        );
    }

    #[test]
    fn a_server_is_started_on_a_candidate_and_returned_once_it_listens_there() {
        // The test's own process as the server: its socket, bound to the
        // candidate, found among its own descriptors. A candidate another
        // holds is a start that failed, said with why, and the next is
        // tried.
        let (listener, port) = started(
            Transport::Tcp,
            |port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)),
            |_| std::process::id(),
        )
        .expect("listening");
        assert_eq!(listener.local_addr().expect("its address").port(), port);
        let (socket, port) = started(
            Transport::Udp,
            |port| UdpSocket::bind((Ipv4Addr::LOCALHOST, port)),
            |_| std::process::id(),
        )
        .expect("listening");
        assert_eq!(socket.local_addr().expect("its address").port(), port);
    }

    #[test]
    fn a_candidate_is_an_unprivileged_port_outside_the_kernel_s_own_range() {
        let range = std::fs::read_to_string(KERNEL_RANGE).expect("the kernel's range");
        let mut bounds = range
            .split_whitespace()
            .map(|bound| bound.parse::<u16>().expect("a port"));
        let (low, high) = (
            bounds.next().expect("its low"),
            bounds.next().expect("its high"),
        );
        let first: u16 = std::fs::read_to_string(UNPRIVILEGED)
            .map_or(1024, |text| text.trim().parse().expect("a port"));
        for _ in 0..256 {
            #[expect(
                clippy::disallowed_methods,
                reason = "the candidate's own test: where it is drawn from"
            )]
            let port = candidate();
            assert!(port >= first.max(1), "{port}");
            assert!(!(low..=high).contains(&port), "{port} in {low}..={high}");
        }
    }

    #[test]
    fn two_listeners_side_by_side_are_at_a_port_and_the_next_outside_the_kernel_s_range() {
        // Requirement: a stand-in's two channels at a port and the next,
        // neither a port the kernel hands a socket bound to port 0 or an
        // outgoing connection, so that no connection made meanwhile holds
        // the second. Technique: partition, the ports against the range.
        // Oracle: specification (ip-sysctl, ip_local_port_range).
        let range = std::fs::read_to_string(KERNEL_RANGE).expect("the kernel's range");
        let mut bounds = range
            .split_whitespace()
            .map(|bound| bound.parse::<u16>().expect("a port"));
        let (low, high) = (
            bounds.next().expect("its low"),
            bounds.next().expect("its high"),
        );
        for _ in 0..16 {
            let (first, next) = side_by_side();
            let first = first.local_addr().expect("its address").port();
            assert_eq!(next.local_addr().expect("its address").port(), first + 1);
            assert!(!(low..=high).contains(&first), "{first} in {low}..={high}");
        }
    }

    #[test]
    fn a_port_is_drawn_below_or_above_the_kernel_s_range_and_all_where_it_leaves_none() {
        let draw = |range: &str, unprivileged: Option<&str>, random: u32| {
            drawn(range, unprivileged, random)
        };
        // Debian's ranges: 1024 to 32767, and 61000 to 65535.
        let debian = "32768\t60999\n";
        assert_eq!(draw(debian, Some("1024\n"), 0), Some(1024));
        assert_eq!(draw(debian, Some("1024"), 31_743), Some(32_767));
        assert_eq!(draw(debian, Some("1024"), 31_744), Some(61_000));
        assert_eq!(draw(debian, Some("1024"), 31_744 + 4_535), Some(65_535));
        assert_eq!(draw(debian, Some("1024"), 31_744 + 4_536), Some(1024));
        // Before Linux 4.11, 1024; never port 0.
        assert_eq!(draw(debian, None, 0), Some(1024));
        assert_eq!(draw(debian, Some("0"), 0), Some(1));
        // A range below the first unprivileged port, and one that takes them
        // all.
        assert_eq!(draw("100 200", Some("1024"), 0), Some(1024));
        assert_eq!(draw("1024 65535", Some("1024"), 0), Some(1024));
        assert_eq!(draw("1024 65535", Some("1024"), 64_512), Some(1024));
        assert_eq!(draw("1 65535", Some("0"), 65_534), Some(65_535));
        // No range, or no port.
        for range in [
            "",
            "32768",
            "32768 60999 1",
            "60999 32768",
            "a b",
            "70000 80000",
        ] {
            assert_eq!(draw(range, Some("1024"), 0), None, "{range:?}");
        }
        assert_eq!(draw(debian, Some("x"), 0), None);
    }

    #[test]
    fn a_port_is_drawn_by_the_files_the_kernel_says_its_range_in() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let (range, unprivileged) = (
            temporary.path().join("ip_local_port_range"),
            temporary.path().join("ip_unprivileged_port_start"),
        );
        std::fs::write(&range, "32768\t60999\n").expect("written");
        // Without the first unprivileged port's file, as before Linux 4.11.
        assert_eq!(drawn_by(&range, &unprivileged, 0), 1024);
        std::fs::write(&unprivileged, "2000\n").expect("written");
        assert_eq!(drawn_by(&range, &unprivileged, 0), 2000);
    }

    #[test]
    #[should_panic(expected = "no range of ports in \"60999 32768\"")]
    fn a_range_that_is_none_is_said() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let range = temporary.path().join("ip_local_port_range");
        std::fs::write(&range, "60999 32768").expect("written");
        drawn_by(&range, &temporary.path().join("absent"), 0);
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        #[test]
        fn every_port_drawn_is_unprivileged_and_outside_the_range_where_one_is(
            low in 0u16.., span in 0u16.., first in 0u16.., random in 0u32..
        ) {
            let high = low.saturating_add(span);
            let range = format!("{low} {high}");
            let port = drawn(&range, Some(&first.to_string()), random).expect("a port");
            prop_assert!(port >= first.max(1));
            // A port outside it is there where the range begins above the
            // first unprivileged port or ends below the last.
            let outside = first.max(1) < low || high < u16::MAX;
            prop_assert_eq!(!(low..=high).contains(&port), outside);
        }
    }

    #[test]
    fn a_server_that_ends_or_finds_the_port_taken_is_started_again_on_the_next_candidate() {
        // The first candidate taken by a foreign listener: the server ends
        // there, and is found listening on the third, the second taken too.
        let started_on = RefCell::new(Vec::new());
        let looks = RefCell::new(0);
        let found = started_by(
            [4711, 4712, 4713].into_iter(),
            (
                |port| {
                    started_on.borrow_mut().push(port);
                    Ok(port)
                },
                |_: &u16| NO_PROCESS,
            ),
            |_, port| {
                *looks.borrow_mut() += 1;
                match (port, *looks.borrow()) {
                    // Ending: its descriptors refused for a moment, then a
                    // zombie.
                    (4711, 1) => Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
                    (4711, _) => Ok(Holding::Ended(None)),
                    (4712, _) => Ok(Holding::Taken),
                    (_, 4) => Ok(Holding::NotYet),
                    _ => Ok(Holding::Listens),
                }
            },
            Timeout::Answer.duration(),
        );
        assert_eq!(found, Ok((4713, 4713)));
        assert_eq!(*started_on.borrow(), [4711, 4712, 4713]);
        let taken = started_by(
            [4711].into_iter(),
            (Ok, |_: &u16| NO_PROCESS),
            |_, _| Ok(Holding::Taken),
            Timeout::Answer.duration(),
        );
        assert_eq!(
            taken.map_err(|error| error.to_string()),
            Err("the server listened on no port of its own: \
                 port 4711: a socket not its own takes 127.0.0.1 there"
                .to_owned())
        );
    }

    #[test]
    fn a_server_not_started_is_said_with_why_and_started_on_the_next_candidate() {
        // The cause of a start that failed is in the error: the bind of a
        // server of the test's own, a program not to be found.
        let found = started_by(
            [4711, 4712].into_iter(),
            (
                |port| {
                    if port == 4711 {
                        Err(std::io::Error::from(std::io::ErrorKind::AddrInUse))
                    } else {
                        Ok(port)
                    }
                },
                |_: &u16| NO_PROCESS,
            ),
            |_, _| Ok(Holding::Listens),
            Timeout::Answer.duration(),
        );
        assert_eq!(found, Ok((4712, 4712)));
        let never = started_by(
            [4711].into_iter(),
            (
                |_| -> std::io::Result<u16> { Err(std::io::Error::from_raw_os_error(2)) },
                |_: &u16| NO_PROCESS,
            ),
            |_, _| Ok(Holding::Listens),
            Timeout::Answer.duration(),
        );
        assert_eq!(
            never.map_err(|error| error.to_string()),
            Err("the server listened on no port of its own: \
                 port 4711: not started: No such file or directory (os error 2)"
                .to_owned())
        );
    }

    #[test]
    fn a_server_that_ended_is_said_with_how_it_ended() {
        // A real server that cannot listen: its exit status, as its zombie
        // says it, in each attempt -- on ports held where nothing listens,
        // so that no listener of the machine's is found there first.
        let held: Vec<_> = (0..5).map(|_| refusing()).collect();
        let ended = started_by(
            held.iter().map(|(_, at)| at.port()),
            (
                |_| crate::run::command("sh").args(["-c", "exit 7"]).spawn(),
                Child::id,
            ),
            |process, port| {
                holding(Path::new("/proc"), process, port, || {
                    bound(Transport::Tcp, port)
                })
            },
            Timeout::Start.duration(),
        );
        let Err(NotListening::Attempts { attempts }) = &ended else {
            panic!("{ended:?}");
        };
        assert_eq!(attempts.len(), 5, "{attempts:?}");
        assert!(
            attempts
                .iter()
                .all(|attempt| attempt.ends_with(": it ended before it listened, exit status: 7")),
            "{attempts:?}"
        );
    }

    #[test]
    fn each_attempt_has_its_own_time_from_when_its_server_is_started() {
        // A server slow to start -- QEMU, its TPM and its serial line first --
        // is given its whole time after that, not what is left of it.
        // Twenty looks' time, and a start that takes twice that.
        let patience = super::BETWEEN_LOOKS * 20;
        let looks = RefCell::new(0);
        let found = started_by(
            [4711].into_iter(),
            (
                |port| {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "the case's subject: a server whose start takes twice the looks' time, which only the clock passing makes"
                    )]
                    std::thread::sleep(patience * 2);
                    Ok(port)
                },
                |_: &u16| NO_PROCESS,
            ),
            |_, _| {
                *looks.borrow_mut() += 1;
                Ok(if *looks.borrow() == 1 {
                    Holding::NotYet
                } else {
                    Holding::Listens
                })
            },
            patience,
        );
        assert_eq!(found, Ok((4711, 4711)));
    }

    #[test]
    fn a_server_that_never_listens_is_stopped_and_every_attempt_is_said() {
        let never = started_by(
            [4711].into_iter(),
            (Ok, |_: &u16| NO_PROCESS),
            |_, _| Ok(Holding::NotYet),
            Duration::ZERO,
        );
        assert_eq!(
            never,
            Err(NotListening::Attempts {
                attempts: vec!["port 4711: not listening within 0ns".to_owned()]
            })
        );
        let ending = started_by(
            [1, 2, 3, 4, 5, 6].into_iter(),
            (Ok, |_: &u16| NO_PROCESS),
            |_, port| {
                Ok(Holding::Ended(
                    (port % 2 == 0).then(|| ExitStatus::from_raw(256)),
                ))
            },
            Timeout::Answer.duration(),
        );
        let Err(NotListening::Attempts { attempts }) = &ending else {
            panic!("{ending:?}");
        };
        assert_eq!(attempts.len(), 5, "five candidates, not six");
        assert_eq!(
            ending.map(|_| ()).map_err(|error| error.to_string()),
            Err("the server listened on no port of its own: \
                 port 1: it ended before it listened, its status collected already; \
                 port 2: it ended before it listened, exit status: 1; \
                 port 3: it ended before it listened, its status collected already; \
                 port 4: it ended before it listened, exit status: 1; \
                 port 5: it ended before it listened, its status collected already"
                .to_owned())
        );
    }

    #[test]
    fn a_server_whose_sockets_cannot_be_read_or_that_is_elsewhere_is_stopped_and_named() {
        let unreadable = started_by(
            [4711].into_iter(),
            (Ok, |_: &u16| NO_PROCESS),
            |_, _| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            Duration::ZERO,
        );
        assert_eq!(
            unreadable.map_err(|error| error.to_string()),
            Err(format!(
                "the sockets of process {NO_PROCESS} cannot be read: permission denied"
            ))
        );
        let elsewhere = started_by(
            [4711, 4712].into_iter(),
            (Ok, |_: &u16| NO_PROCESS),
            |_, _| Ok(Holding::Elsewhere),
            Timeout::Answer.duration(),
        );
        assert_eq!(
            elsewhere.map_err(|error| error.to_string()),
            Err(format!(
                "process {NO_PROCESS} is in a network namespace other than the test's"
            ))
        );
    }

    #[test]
    fn a_process_is_signalled_with_what_it_started_and_this_one_never() {
        // A shell that started a process of its own and waits for it: both
        // ended by the one stop, the shell's child as the kernel listed it.
        let mut shell = crate::run::command("sh")
            .args(["-c", "sleep 60 & wait"])
            .spawn()
            .expect("sh runs");
        let until = std::time::Instant::now() + Timeout::Answer.duration();
        let started = loop {
            let started = crate::processes::descendants(shell.id());
            if !started.is_empty() {
                break started;
            }
            assert!(std::time::Instant::now() < until, "sh started nothing");
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a poll of the shell's children until it has started one; the event is the child's own word, a line on a pipe it inherits"
            )]
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(stop(shell.id()));
        let _ = shell.wait();
        for pid in started {
            assert_eq!(
                crate::processes::ended_within(pid, Timeout::Answer.duration()),
                Ok(true),
                "{pid} still runs"
            );
        }
        assert!(!stop(std::process::id()), "the test's own process");
        assert!(!stop(NO_PROCESS), "no process has it");
        assert!(!stop(u32::MAX), "no process id is that large");
    }

    #[test]
    fn a_port_that_refuses_refuses_stays_taken_and_is_no_child_s() {
        let (held, at) = refusing();
        let refused = TcpStream::connect(at).expect_err("nobody listens");
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(
            TcpListener::bind(at).map_err(|error| error.kind()).err(),
            Some(std::io::ErrorKind::AddrInUse),
            "no other program takes it"
        );
        assert!(
            atomos_syscall::io::fcntl_getfd(&held)
                .expect("its flags")
                .contains(atomos_syscall::io::FdFlags::CLOEXEC),
            "a process started meanwhile does not inherit it"
        );
        drop(held);
    }

    #[test]
    fn a_port_that_refuses_datagrams_refuses_them_at_once_and_stays_taken() {
        let (held, at) = refusing_datagrams();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a client");
        client.connect(at).expect("connected");
        client.send(b"question").expect("sent");
        let mut client =
            atomos_cryptography::tls::Uninterrupted::new(client, Timeout::Answer.duration());
        let mut answer = [0u8; 16];
        assert_eq!(
            client
                .received(|socket| socket.recv(&mut answer))
                .map_err(|error| error.kind())
                .err(),
            Some(std::io::ErrorKind::ConnectionRefused),
            "the kernel's own refusal, not silence"
        );
        assert_eq!(
            UdpSocket::bind(at).map_err(|error| error.kind()).err(),
            Some(std::io::ErrorKind::AddrInUse),
            "no other program takes it"
        );
        assert_eq!(
            held.peer_addr().expect("connected").port(),
            DISCARD,
            "connected to the port nobody sends from"
        );
    }

    /// Verifies: REQ-TEST-443 (a port held to refuse a datagram, here on the
    /// IPv6 loopback). Technique: partition (the IPv6 loopback beside IPv4's,
    /// above). Oracle: specification -- udp(7) and ipv6(7): a datagram to a
    /// port whose one socket is connected elsewhere finds no socket, and the
    /// kernel answers it with `ICMPv6`'s port unreachable, which a connected
    /// client reads as `ECONNREFUSED`; a port held is bound to no other.
    #[test]
    fn a_port_of_the_ipv6_loopback_that_refuses_datagrams_refuses_them_and_stays_taken() {
        let (held, at) = refusing_ipv6_datagrams();
        assert_eq!(*at.ip(), std::net::Ipv6Addr::LOCALHOST);
        let client = UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)).expect("a client");
        client.connect(at).expect("connected");
        client.send(b"question").expect("sent");
        let mut client =
            atomos_cryptography::tls::Uninterrupted::new(client, Timeout::Answer.duration());
        let mut answer = [0u8; 16];
        assert_eq!(
            client
                .received(|socket| socket.recv(&mut answer))
                .map_err(|error| error.kind())
                .err(),
            Some(std::io::ErrorKind::ConnectionRefused),
            "the kernel's own refusal, not silence"
        );
        assert_eq!(
            UdpSocket::bind(at).map_err(|error| error.kind()).err(),
            Some(std::io::ErrorKind::AddrInUse),
            "no other program takes it"
        );
        assert_eq!(
            held.peer_addr().expect("connected").port(),
            DISCARD,
            "connected to the port nobody sends from"
        );
    }

    #[test]
    fn the_cloud_machine_script_proves_a_port_as_this_module_does() {
        // ci/cloud-machine.sh's holds_port, the shell's twin of `holding`
        // that ci/release-install.sh's QEMU is proven by, asked what this
        // module is asked. This process's listener, asked of it and of its
        // parent -- whose child holds it, as QEMU under `timeout` does --
        // proven, beside another process's IPv6-only listener on the port;
        // not where another process shares the port at 127.0.0.1; a port
        // nobody listens on not, nor this listener asked of a process that
        // holds no socket of it -- nor a process in a network of its own,
        // whose child it is or not: a child there, as a test runner's other
        // programs may be, holds nothing of this network's and is passed
        // over. And its candidates are this module's.
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/cloud-machine.sh");
        let run = |function: &str, arguments: &[String]| {
            crate::run::command("bash")
                .arg("-c")
                .arg(format!(r#". "$1" && shift && {function} "$@""#))
                .arg(function)
                .arg(&script)
                .args(arguments)
                .output()
                .expect("bash runs")
        };
        let holds = |pid: u32, port: u16| {
            run("holds_port", &[pid.to_string(), port.to_string()])
                .status
                .success()
        };
        let (listener, port, mut others) = on_one_port(
            Transport::Tcp,
            true,
            &[(IpAddr::V6(Ipv6Addr::UNSPECIFIED), true, false)],
        );
        let parent = std::os::unix::process::parent_id();
        let (_held, refused) = refusing();
        let other = crate::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs");
        let other_pid = other.id();
        let v6only = held_elsewhere(others.pop().expect("IPv6's own listener"));
        let (elsewhere, _told) = in_a_network_of_its_own();
        let proven = [
            holds(std::process::id(), port),
            holds(parent, port),
            holds(std::process::id(), refused.port()),
            holds(other_pid, port),
            holds(elsewhere.id(), port),
        ];
        let sharer = held_elsewhere(
            socket_at(
                Transport::Tcp,
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                false,
                true,
            )
            .expect("a sharer of the port"),
        );
        // Asked of the parent: the sharer is held by a child of this
        // process's, and so of this process's own to the script.
        let proven_shared = holds(parent, port);
        for child in [other, v6only, sharer, elsewhere] {
            ended_and_reaped(child);
        }
        drop(listener);
        assert_eq!(proven, [true, true, false, false, false]);
        assert!(!proven_shared, "another process's listener shares the port");
        let range = std::fs::read_to_string(KERNEL_RANGE).expect("the kernel's range");
        for _ in 0..32 {
            let said = run("candidate_port", &[]);
            assert!(said.status.success(), "{said:?}");
            let number: u16 = String::from_utf8_lossy(&said.stdout)
                .trim()
                .parse()
                .expect("a port");
            assert!(number >= 1, "{number}");
            let mut bounds = range.split_whitespace().map(str::parse::<u16>);
            let (Some(Ok(low)), Some(Ok(high))) = (bounds.next(), bounds.next()) else {
                panic!("no range in {range:?}");
            };
            assert!(
                !(low..=high).contains(&number),
                "{number} in {low}..={high}"
            );
        }
    }

    #[test]
    #[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
    fn a_server_whose_port_a_foreign_listener_took_is_found_on_another() {
        // The finding of 2026-12-14, made to happen: a clear-text listener
        // takes the first candidate before OpenSSL's server binds it. A
        // client would be answered there -- by the wrong server -- and the
        // server itself ends; it is started again, and the port returned is
        // the one it listens on.
        let foreign = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let taken = foreign.local_addr().expect("its address").port();
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let made = crate::run::command("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:P-256", "-nodes", "-days", "1"])
            .args(["-subj", "/CN=site.example", "-keyout", "site.key"])
            .args(["-out", "site.pem"])
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(made.status.success());
        #[expect(
            clippy::disallowed_methods,
            reason = "the start's own test: a taken port first, then candidates, as `started` draws them"
        )]
        let candidates = std::iter::once(taken).chain(std::iter::repeat_with(candidate));
        let (mut server, port) = started_by(
            candidates,
            (
                |port: u16| {
                    crate::run::command("openssl")
                        .args(["s_server", "-www", "-accept"])
                        .arg(format!("127.0.0.1:{port}"))
                        .args(["-cert", "site.pem", "-key", "site.key"])
                        .current_dir(at)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                },
                Child::id,
            ),
            |process, port| {
                holding(Path::new("/proc"), process, port, || {
                    bound(Transport::Tcp, port)
                })
            },
            Timeout::Start.duration(),
        )
        .expect("listening");
        let _ = server.kill();
        let _ = server.wait();
        assert_ne!(
            port, taken,
            "the foreign listener's port is not the server's"
        );
        drop(foreign);
    }

    /// State transition, oracle unix(7) (a listener's queue holds its
    /// backlog and one more) and accept(2): a connect that does not wait
    /// is refused for want of room (`EAGAIN`) while the queue is full, and
    /// taken once the listener accepts one and so makes room for it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_full_queue_refuses_a_connect_for_want_of_room_until_one_is_accepted() {
        // In a shallow directory, for the length of the socket's path
        // (§5d rule 31).
        let directory = crate::shallow::directory("full-queue").expect("a directory");
        let path = directory.path().join("full");
        let (listener, queued) = full(&path);
        assert!(!queued.is_empty(), "the queue holds one at least");
        let address = atomos_syscall::net::SocketAddrUnix::new(&path).expect("an address");
        let client = || {
            atomos_syscall::net::socket_waiting(
                AddressFamily::UNIX,
                SocketType::STREAM,
                None,
                atomos_syscall::net::Waiting::Returns,
            )
            .expect("a socket")
        };
        assert_eq!(
            atomos_syscall::net::connect(client(), &address),
            Err(atomos_syscall_process::Errno::AGAIN)
        );
        let accepted = atomos_syscall::net::accept(&listener).expect("the first accepted");
        assert_eq!(atomos_syscall::net::connect(client(), &address), Ok(()));
        drop((accepted, queued));
    }
}
