// SPDX-License-Identifier: Apache-2.0

//! A server a test starts, on a port of the loopback proven its own; and a
//! port of the loopback that refuses, held.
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
//! - *Proof of ownership by the kernel's own tables*, which holds for every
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
//! server is a child of that process (`/proc/<pid>/task/<tid>/children`),
//! and that child is the process to name. The candidates are still numbers
//! found free -- in this module alone, where the contract stage permits a port
//! bound and given back (§5d rule 37) -- because a number is all they are:
//! nothing trusts one until the kernel says whose it is.
//!
//! **What the proof is.** Three things the kernel says, all at one look:
//!
//! - the server's network namespace (`/proc/<pid>/ns/net`) is the test's
//!   own, so that the port the server holds is the one the test reaches;
//! - every socket listening on the port in that namespace -- a TCP socket
//!   in `LISTEN`, a datagram socket bound and not connected, in the tables
//!   `/proc/<pid>/net/{tcp,tcp6}` or `{udp,udp6}`, at any address -- is one
//!   of the server's own descriptors (`/proc/<pid>/fd`, `socket:[inode]`);
//!   one that is not is somebody else's, and the server is stopped and
//!   started again on another candidate;
//! - one of the server's takes a connection to `127.0.0.1`: bound there,
//!   to `0.0.0.0`, or to `::ffff:127.0.0.1`. An IPv6 wildcard alone does not
//!   count: whether it takes IPv4 too is its own option (`IPV6_V6ONLY`),
//!   which the tables do not show -- a server is told `127.0.0.1`.
//!
//! A look that finds no socket of the server's there yet is taken again
//! until the attempt's time is up: the kernel writes a table a page at a
//! time, and a reading beside sockets that come and go may skip a row, the
//! server's among them -- never make one up (the reading of `holding`, below).
//!
//! **What it proves, and no more.** At that look, the port is the server's
//! and a client of `127.0.0.1` reaches it. A TCP listener keeps it so for as
//! long as it listens: the kernel binds no second socket to a port a
//! listener holds, `SO_REUSEADDR` or not. Two kinds of socket it lets be
//! shared by a later one of the same user that sets the same option: a TCP
//! listener with `SO_REUSEPORT`, and a datagram socket with `SO_REUSEADDR`.
//! For those the proof is of the moment. A sharer would have to
//! bind this very port, which no candidate drawn while the server holds it
//! is -- the kernel hands out no port in use -- so it is a server started on
//! a candidate drawn before, and so through [`started`] too, whose own
//! proof finds this server's socket and stops it. None of the servers the
//! tests start sets `SO_REUSEPORT`: Unbound, which does by default, is told
//! `so-reuseport: no`.
//!
//! Nothing here starts a process. The caller starts the server and names
//! its process; this module reads the kernel's tables and, for a server that
//! did not come to listen, signals it and what it started to end, which the
//! caller's handle then reaps.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::net::{AddressFamily, SocketFlags, SocketType};
use rustix::process::{Pid, Signal};

use crate::timeout::Timeout;

/// How many candidates a server is started on before the failure is taken
/// for its own rather than a port taken in between: a server that ends on
/// five ports found free one after another ends for a reason of its own.
const ATTEMPTS: usize = 5;

/// How long a look at the kernel's tables waits before the next.
const BETWEEN_LOOKS: Duration = Duration::from_millis(10);

/// The transport a server listens on, as the kernel tables its sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A stream socket in the `LISTEN` state.
    Tcp,
    /// A datagram socket bound and not connected.
    Udp,
}

impl Transport {
    /// The kernel's tables of the transport, IPv4's and IPv6's, under a
    /// process's own `net/`: the tables of its network namespace.
    const fn tables(self) -> [&'static str; 2] {
        match self {
            Self::Tcp => ["net/tcp", "net/tcp6"],
            Self::Udp => ["net/udp", "net/udp6"],
        }
    }

    /// The state, as the tables write it, of a socket that takes what comes:
    /// `TCP_LISTEN`, and for a datagram socket not connected `TCP_CLOSE`,
    /// which the kernel tables UDP with too.
    const fn listening_state(self) -> &'static str {
        match self {
            Self::Tcp => "0A",
            Self::Udp => "07",
        }
    }
}

/// A server that did not come to listen on a port of its own.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotListening {
    /// It ended on every candidate, found another's socket there, or did not
    /// listen in time: each attempt, its port and how it went.
    #[error("the server listened on no port of its own: {}", .attempts.join("; "))]
    Attempts {
        /// Each attempt, its port and how it went.
        attempts: Vec<String>,
    },
    /// The kernel's tables of its process could not be read, so whose the
    /// port is cannot be proven.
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

/// What the kernel's tables say of a server and a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holding {
    /// The port is its own, and takes a connection to `127.0.0.1`.
    Listens,
    /// It runs, and no socket of its own takes `127.0.0.1` there yet.
    NotYet,
    /// A socket that is none of its own listens on the port.
    Taken,
    /// It is in a network namespace other than the test's.
    Elsewhere,
    /// It has ended: a zombie, or gone.
    Ended,
}

/// A socket a kernel table has listening on a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    /// Its inode: what a descriptor of it links to, `socket:[inode]`.
    inode: u64,
    /// Whether it takes a connection to `127.0.0.1`.
    loopback: bool,
}

/// Start a server with `start` on a port of the loopback, and return it and
/// the port once the kernel says the port is its own (the module's proof).
///
/// `start` is handed a candidate port -- found free a moment ago, and maybe
/// taken since -- and starts the server on it, told `127.0.0.1`; `pid` names
/// the process that is to hold the socket (`std::process::Child::id`). The
/// server is started again on another candidate where it ends before it
/// listens, or another's socket listens there, up to five times; each
/// attempt has [`Timeout::Start`] from when `start` returns. A server stopped
/// -- one that found another's socket, or still not listening when its time
/// is up -- is sent `SIGKILL`, and so is every process it started, as the
/// kernel lists them then. Its handle is dropped here: one that waits in its
/// `Drop` reaps it; a bare `Child` stays a zombie until the test process
/// ends, which holds no port. The process must hold the socket itself: one
/// that a child of its own holds is another's.
///
/// # Errors
///
/// [`NotListening`], with every attempt, where none listened; where the
/// kernel's tables of the process cannot be read, as in a process of another
/// user's; or where it is in another network namespace.
pub fn started<T>(
    transport: Transport,
    start: impl FnMut(u16) -> T,
    pid: impl Fn(&T) -> u32,
) -> Result<(T, u16), NotListening> {
    started_by(
        std::iter::repeat_with(|| candidate(transport)),
        (start, pid),
        |process, port| holding(Path::new("/proc"), process, transport, port),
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
    let held = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("a socket of the loopback's");
    rustix::net::bind(&held, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("a port of the loopback");
    let at = rustix::net::getsockname(&held)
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
    let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of the loopback");
    held.connect((Ipv4Addr::LOCALHOST, DISCARD))
        .expect("connected to the discard port");
    let port = held
        .local_addr()
        .expect("the address it was bound to")
        .port();
    (held, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}

/// The discard port (RFC 863): no client sends from it.
const DISCARD: u16 = 9;

/// The loop of [`started`], with what it reads the kernel by and how long
/// it waits handed in: `candidates` to start on, `server` the starting and
/// naming of it, `observe` what the kernel says of a process and a port, and
/// `patience` how long each attempt waits from when its server is started.
fn started_by<T>(
    candidates: impl Iterator<Item = u16>,
    (mut start, pid): (impl FnMut(u16) -> T, impl Fn(&T) -> u32),
    observe: impl Fn(u32, u16) -> std::io::Result<Holding>,
    patience: Duration,
) -> Result<(T, u16), NotListening> {
    let mut attempts = Vec::new();
    for port in candidates.take(ATTEMPTS) {
        let server = start(port);
        let process = pid(&server);
        let deadline = Instant::now() + patience;
        let failed = loop {
            match observe(process, port) {
                Ok(Holding::Listens) => return Ok((server, port)),
                Ok(Holding::Ended) => break "it ended before it listened",
                Ok(Holding::Taken) => {
                    stop(process);
                    break "a socket not its own listens there";
                }
                Ok(Holding::Elsewhere) => {
                    stop(process);
                    return Err(NotListening::Elsewhere { pid: process });
                }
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
                        why: error.to_string(),
                    });
                }
            }
        };
        drop(server);
        attempts.push(format!("port {port}: {failed}"));
    }
    Err(NotListening::Attempts { attempts })
}

/// A port of the loopback found free: bound to port 0, read, and given back
/// at once -- a candidate, never a reservation (the module's own words), and
/// the one place this is done (§5d rule 37). For code under test in this
/// process that binds a port by its number and says itself when it could
/// not, and is asked again on another; a port another process is to bind
/// goes through [`started`].
///
/// # Panics
///
/// If the loopback has no port to bind: the machine is out of them.
#[must_use]
pub fn candidate(transport: Transport) -> u16 {
    let loopback = (Ipv4Addr::LOCALHOST, 0);
    match transport {
        Transport::Tcp => TcpListener::bind(loopback).and_then(|bound| bound.local_addr()),
        Transport::Udp => UdpSocket::bind(loopback).and_then(|bound| bound.local_addr()),
    }
    .expect("a port of the loopback")
    .port()
}

/// `process`, and every process it started as the kernel lists them now,
/// sent `SIGKILL`: a server that never listened, ended, with what it forked.
/// The test's own process is never signalled, nor a process that is gone
/// already or a number no process can have. Whether `process` took it.
fn stop(process: u32) -> bool {
    if process == std::process::id() {
        return false;
    }
    // Listed before any is signalled: a child of a process that has ended
    // is no longer listed as its.
    let started = descendants(Path::new("/proc"), process);
    let signalled = |pid: u32| {
        i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .is_some_and(|pid| rustix::process::kill_process(pid, Signal::KILL).is_ok())
    };
    let took = signalled(process);
    for pid in started {
        signalled(pid);
    }
    took
}

/// The processes `process` started, and theirs, as the kernel under `proc`
/// lists each task's children (`task/<tid>/children`). A task whose list
/// cannot be read has none; a number listed twice is taken once.
fn descendants(proc: &Path, process: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let mut next = vec![process];
    while let Some(parent) = next.pop() {
        let Ok(tasks) = std::fs::read_dir(proc.join(parent.to_string()).join("task")) else {
            continue;
        };
        for task in tasks.flatten() {
            let Ok(children) = std::fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for child in children
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
            {
                if child != process && !found.contains(&child) {
                    found.push(child);
                    next.push(child);
                }
            }
        }
    }
    found
}

/// What the kernel's tables under `proc` say of `process` and `port` (the
/// module's proof), at one look. A process that is ending shows its
/// descriptors and its namespace to nobody for a moment, its state not yet a
/// zombie's: that refusal is an error here, and the next look finds it
/// ended.
///
/// A look is sound in what it finds and not in what it misses. The kernel
/// writes a table a page at a time, each `read` starting again where the
/// last one stopped by counting the sockets before it; a socket opened or
/// closed in between moves that count, and the reading skips a row or
/// repeats one -- on a host where other tests open and close sockets all
/// the time, now and then the server's own. A row is never made up: every
/// one read was a socket on the port, so [`Holding::Listens`] and
/// [`Holding::Taken`] stand at once. [`Holding::NotYet`] is the one answer a
/// skipped row gives, and it is no verdict: the caller looks again within
/// the attempt's time, as [`started_by`] does.
fn holding(proc: &Path, process: u32, transport: Transport, port: u16) -> std::io::Result<Holding> {
    let own = proc.join(process.to_string());
    match std::fs::read_to_string(own.join("stat")) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Holding::Ended),
        Err(error) => return Err(error),
        Ok(stat) if zombie_or_dead(&stat) => return Ok(Holding::Ended),
        Ok(_) => {}
    }
    if std::fs::read_link(own.join("ns/net"))? != std::fs::read_link(proc.join("self/ns/net"))? {
        return Ok(Holding::Elsewhere);
    }
    let mut rows = Vec::new();
    for table in transport.tables() {
        match std::fs::read_to_string(own.join(table)) {
            // A kernel without IPv6 has no table of it.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(text) => rows.extend(listening_on(&text, transport, port)),
        }
    }
    if rows.is_empty() {
        return Ok(Holding::NotYet);
    }
    let sockets = sockets(&own)?;
    if rows.iter().any(|row| !sockets.contains(&row.inode)) {
        return Ok(Holding::Taken);
    }
    Ok(if rows.iter().any(|row| row.loopback) {
        Holding::Listens
    } else {
        Holding::NotYet
    })
}

/// The inodes of the sockets among a process's descriptors (`fd/`, each a
/// link to `socket:[inode]` where it is one). A descriptor closed while it
/// is read is none of its.
fn sockets(own: &Path) -> std::io::Result<BTreeSet<u64>> {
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

/// The sockets a kernel table (`/proc/net/tcp` and its kind) has listening
/// on `port`: a row's local address is `ADDRESS:PORT` in hexadecimal, its
/// state the fourth field and its inode the tenth. A row that is not one --
/// the heading -- is passed over.
fn listening_on(table: &str, transport: Transport, port: u16) -> Vec<Row> {
    table
        .lines()
        .filter_map(|row| {
            let fields: Vec<&str> = row.split_whitespace().collect();
            let (address, local) = fields.get(1)?.rsplit_once(':')?;
            let listening = u16::from_str_radix(local, 16).ok() == Some(port)
                && *fields.get(3)? == transport.listening_state();
            let inode = fields.get(9)?.parse().ok()?;
            listening.then(|| Row {
                inode,
                loopback: takes_loopback(address),
            })
        })
        .collect()
}

/// Whether a socket bound to `address`, as a kernel table writes it, takes
/// a connection to `127.0.0.1`. The table writes each 32-bit word of the
/// address as the processor holds it, in hexadecimal: eight digits for
/// IPv4, thirty-two for IPv6.
fn takes_loopback(address: &str) -> bool {
    let bytes = (0..address.len() / 8)
        .map(|word| {
            let digits = address.get(word * 8..word * 8 + 8)?;
            Some(u32::from_str_radix(digits, 16).ok()?.to_ne_bytes())
        })
        .collect::<Option<Vec<[u8; 4]>>>()
        .filter(|_| address.len().is_multiple_of(8))
        .map(|words| words.concat());
    match bytes.as_deref() {
        Some(&[a, b, c, d]) => {
            let address = Ipv4Addr::new(a, b, c, d);
            address == Ipv4Addr::LOCALHOST || address.is_unspecified()
        }
        Some(bytes) => <[u8; 16]>::try_from(bytes)
            .is_ok_and(|v6| Ipv6Addr::from(v6).to_ipv4_mapped() == Some(Ipv4Addr::LOCALHOST)),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        DISCARD, Holding, NotListening, Row, Transport, candidate, descendants, ended, holding,
        listening_on, refusing, refusing_datagrams, started, started_by, stop, takes_loopback,
        zombie_or_dead,
    };
    use crate::timeout::Timeout;

    /// No process has it: above the kernel's `pid_max`, whose limit is 2^22.
    const NO_PROCESS: u32 = 0x7fff_ffff;

    /// The network namespace a stand-in `/proc` says the test is in.
    const OURS: &str = "net:[4026531840]";

    /// What the kernel's table of TCP sockets says of a listener on
    /// 127.0.0.1:8080, inode 4711, and of a connection from that port,
    /// inode 4712 -- as `/proc/net/tcp` writes them, heading and all.
    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4711 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 4712 1 0000000000000000 20 4 30 10 -1\n";

    /// A row of a table: a socket listening at `address`, port 8080, inode
    /// `inode`.
    fn row(address: &str, inode: u64) -> String {
        format!("   0: {address}:1F90 00000000:0000 0A 0 0 0 1000 0 {inode}\n")
    }

    /// A stand-in `/proc` under `proc`: the test in [`OURS`], and a server
    /// `pid` in `namespace`, running, its TCP table `tcp`, a descriptor of
    /// each of `sockets`, and one that is no socket.
    fn stand_in(proc: &Path, pid: u32, namespace: &str, tcp: &str, sockets: &[u64]) -> PathBuf {
        let ours = proc.join("self/ns");
        std::fs::create_dir_all(&ours).expect("the test's namespaces");
        // A link to nothing: asked of itself, not of where it points.
        if std::fs::symlink_metadata(ours.join("net")).is_err() {
            std::os::unix::fs::symlink(OURS, ours.join("net")).expect("its network namespace");
        }
        let server = proc.join(pid.to_string());
        for directory in ["fd", "net", "ns"] {
            std::fs::create_dir_all(server.join(directory)).expect("the server's directories");
        }
        std::fs::write(server.join("stat"), format!("{pid} (server) S 1")).expect("its state");
        std::os::unix::fs::symlink(namespace, server.join("ns/net")).expect("its namespace");
        std::fs::write(server.join("net/tcp"), tcp).expect("its table");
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

    #[test]
    fn a_listening_row_on_the_port_is_found_and_a_connection_from_it_is_not() {
        let listener = Row {
            inode: 4711,
            loopback: true,
        };
        assert_eq!(listening_on(TCP, Transport::Tcp, 8080), [listener]);
        assert_eq!(listening_on(TCP, Transport::Tcp, 8081), []);
        // A datagram socket is tabled in another state.
        assert_eq!(listening_on(TCP, Transport::Udp, 8080), []);
        let udp = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n  512: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 9 2 0000000000000000 0\n";
        assert_eq!(
            listening_on(udp, Transport::Udp, 53),
            [Row {
                inode: 9,
                loopback: true
            }]
        );
    }

    #[test]
    fn a_row_cut_short_is_passed_over_and_one_without_an_inode_is_nobody_s() {
        for row in [
            "",
            "   0: 0100007F",
            "   0: 0100007F:1F90 00000000:0000",
            "   0: 0100007F:1F90 00000000:0000 0A 0 0 0 1000 0",
            "   0: 0100007F:1F90 00000000:0000 0A 0 0 0 1000 0 none",
        ] {
            assert_eq!(listening_on(row, Transport::Tcp, 8080), [], "{row:?}");
        }
        // A listener has a file, and so an inode: one tabled with none is
        // nobody's descriptor, so another's (`holding`).
        assert_eq!(
            listening_on(&row("0100007F", 0), Transport::Tcp, 8080),
            [Row {
                inode: 0,
                loopback: true
            }]
        );
    }

    #[test]
    fn an_address_takes_the_loopback_where_it_is_it_its_wildcard_or_its_mapping() {
        // As an x86 kernel writes them: each 32-bit word as it holds it.
        for (address, takes) in [
            ("0100007F", true),
            ("00000000", true),
            ("0200007F", false),
            ("0101A8C0", false),
            ("0000000000000000FFFF00000100007F", true),
            ("0000000000000000FFFF00000200007F", false),
            // ::1, and the wildcard, which may be IPv6's alone.
            ("00000000000000000000000001000000", false),
            ("00000000000000000000000000000000", false),
            ("", false),
            ("0100007", false),
            ("0100007F0", false),
            ("0100007G", false),
            ("0000000000000000FFFF0000", false),
        ] {
            assert_eq!(takes_loopback(address), takes, "{address:?}");
        }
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
    fn this_process_runs_and_one_that_is_gone_has_ended() {
        assert!(!ended(std::process::id()));
        assert!(ended(NO_PROCESS));
    }

    /// What the kernel's tables say of this process and `port`, looked at
    /// again while a look finds no row of the port, until
    /// [`Timeout::Answer`] is over: what [`started_by`] does within each
    /// attempt, as a look may miss a row a reading skipped (the module's
    /// proof). The first answer that is not [`Holding::NotYet`], or that.
    fn seen(transport: Transport, port: u16) -> Holding {
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        loop {
            let looked =
                holding(Path::new("/proc"), std::process::id(), transport, port).expect("readable");
            if looked != Holding::NotYet || std::time::Instant::now() >= deadline {
                return looked;
            }
            std::thread::sleep(super::BETWEEN_LOOKS);
        }
    }

    #[test]
    fn this_process_is_found_listening_on_a_port_of_its_own_and_not_on_another() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        assert_eq!(seen(Transport::Tcp, port), Holding::Listens);
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let datagrams = socket.local_addr().expect("its address").port();
        assert_eq!(seen(Transport::Udp, datagrams), Holding::Listens);
        // A port nobody listens on, held: no socket of the table is there,
        // at any look -- a reading that skips a row never makes one.
        let (_held, refused) = refusing();
        assert_eq!(
            holding(
                Path::new("/proc"),
                std::process::id(),
                Transport::Tcp,
                refused.port()
            )
            .expect("readable"),
            Holding::NotYet
        );
    }

    #[test]
    fn a_server_is_found_listening_while_sockets_come_and_go_beside_it() {
        // The flake of stage 2 on fix/stage3-vm-2, made to happen: the
        // tables are read a page at a time, and sockets opened and closed
        // meanwhile -- the other tests' -- may make a reading skip a row,
        // the server's among them. A look then finds the server not yet
        // listening, never another's socket nor one that is not there, and
        // the look after finds it: within the time every attempt has, the
        // answer is the server's port, at every round. Enough sockets are
        // held beside it that each table spans many pages, and as many again
        // are opened and closed for as long as the rounds last.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churning = {
            let stop = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut opened = 0_u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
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
                assert_eq!(seen(transport, port), Holding::Listens, "round {round}");
            }
            assert_eq!(
                holding(
                    Path::new("/proc"),
                    std::process::id(),
                    Transport::Tcp,
                    refused.port()
                )
                .expect("readable"),
                Holding::NotYet,
                "round {round}"
            );
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let opened = churning.join().expect("the churning thread");
        drop(beside);
        assert!(opened > 0, "sockets came and went beside the rounds");
    }

    #[test]
    fn a_listener_that_is_another_process_s_takes_the_port_from_the_server() {
        // The race itself: the port listens, and the socket that listens
        // there is none of the server's. The test's own listener stands for
        // the foreign one, and a stand-in `/proc` for a server whose
        // descriptors hold no socket of it.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let table = std::fs::read_to_string(
            Path::new("/proc")
                .join(std::process::id().to_string())
                .join("net/tcp"),
        )
        .expect("the table");
        let inode = listening_on(&table, Transport::Tcp, port)[0].inode;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        stand_in(temporary.path(), 4711, OURS, &table, &[]);
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok());
        assert_eq!(
            holding(temporary.path(), 4711, Transport::Tcp, port).expect("readable"),
            Holding::Taken,
            "a connection answered is no proof of whose the port is"
        );
        // Its descriptor of the socket, and it is its own.
        stand_in(temporary.path(), 4712, OURS, &table, &[inode]);
        assert_eq!(
            holding(temporary.path(), 4712, Transport::Tcp, port).expect("readable"),
            Holding::Listens
        );
        drop(listener);
    }

    #[test]
    fn a_port_is_the_server_s_only_where_every_listener_on_it_is_and_one_takes_the_loopback() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        let looked = |pid: u32, table: &str, sockets: &[u64]| {
            stand_in(proc, pid, OURS, table, sockets);
            holding(proc, pid, Transport::Tcp, 8080).expect("readable")
        };
        // Its own on the loopback, and another's on the IPv6 wildcard -- a
        // sharer with SO_REUSEPORT, or one IPv6's alone: not proven.
        let shared = row("0100007F", 1) + &row("00000000000000000000000000000000", 2);
        assert_eq!(looked(4711, &shared, &[1]), Holding::Taken);
        assert_eq!(looked(4712, &shared, &[1, 2]), Holding::Listens);
        // Its own, at addresses the test's client does not reach: not yet.
        assert_eq!(
            looked(4713, &row("00000000000000000000000001000000", 1), &[1]),
            Holding::NotYet
        );
        assert_eq!(looked(4714, &row("0200007F", 1), &[1]), Holding::NotYet);
        // At the wildcard, and at the loopback mapped into IPv6: proven.
        assert_eq!(looked(4715, &row("00000000", 1), &[1]), Holding::Listens);
        assert_eq!(
            looked(4716, &row("0000000000000000FFFF00000100007F", 1), &[1]),
            Holding::Listens
        );
        // A listener tabled without an inode is no descriptor of its.
        assert_eq!(
            looked(4717, &(row("0100007F", 1) + &row("0100007F", 0)), &[1]),
            Holding::Taken
        );
    }

    #[test]
    fn a_server_in_another_network_namespace_is_elsewhere_and_one_unreadable_says_so() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        stand_in(proc, 4711, "net:[4026532000]", &row("0100007F", 1), &[1]);
        assert_eq!(
            holding(proc, 4711, Transport::Tcp, 8080).expect("readable"),
            Holding::Elsewhere
        );
        // The real tables: this process is in its own namespace.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        assert_eq!(
            holding(Path::new("/proc"), std::process::id(), Transport::Tcp, port)
                .expect("readable"),
            Holding::Listens
        );
        // A namespace that cannot be read is not taken for the test's.
        let server = stand_in(proc, 4712, OURS, &row("0100007F", 1), &[1]);
        std::fs::remove_file(server.join("ns/net")).expect("removed");
        assert!(holding(proc, 4712, Transport::Tcp, 8080).is_err());
    }

    #[test]
    fn a_process_that_is_gone_or_a_zombie_has_ended_and_one_unreadable_says_so() {
        let proc = Path::new("/proc");
        assert_eq!(
            holding(proc, NO_PROCESS, Transport::Tcp, 1).expect("readable"),
            Holding::Ended
        );
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let zombie = stand_in(temporary.path(), 4711, OURS, "", &[]);
        std::fs::write(zombie.join("stat"), "4711 (openssl) Z 1").expect("its state");
        assert_eq!(
            holding(temporary.path(), 4711, Transport::Tcp, 1).expect("readable"),
            Holding::Ended
        );
        // A state that is a directory, a table that is one, and descriptors
        // that are no directory: not read.
        let odd = temporary.path().join("4712");
        std::fs::create_dir_all(odd.join("stat")).expect("a directory");
        assert!(holding(temporary.path(), 4712, Transport::Tcp, 1).is_err());
        let odd = stand_in(temporary.path(), 4713, OURS, "", &[]);
        std::fs::remove_file(odd.join("net/tcp")).expect("removed");
        std::fs::create_dir_all(odd.join("net/tcp")).expect("a directory");
        assert!(holding(temporary.path(), 4713, Transport::Tcp, 1).is_err());
        // No table of either IP for the transport asked: not yet.
        assert_eq!(
            holding(temporary.path(), 4713, Transport::Udp, 1).expect("readable"),
            Holding::NotYet
        );
        let odd = stand_in(temporary.path(), 4714, OURS, &row("0100007F", 1), &[]);
        std::fs::remove_dir_all(odd.join("fd")).expect("removed");
        std::fs::write(odd.join("fd"), "").expect("no directory");
        assert!(holding(temporary.path(), 4714, Transport::Tcp, 8080).is_err());
    }

    #[test]
    fn a_descriptor_that_is_no_link_or_no_socket_is_passed_over() {
        // A descriptor closed while it is read: its entry is there, and no
        // link is read from it. And links that are no socket's.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let server = stand_in(temporary.path(), 4711, OURS, &row("0100007F", 1), &[]);
        std::fs::write(server.join("fd/3"), "").expect("no link");
        for (descriptor, target) in [("4", "socket:[one]"), ("5", "pipe:[1]"), ("6", "socket:[1")] {
            std::os::unix::fs::symlink(target, server.join("fd").join(descriptor))
                .expect("a descriptor");
        }
        assert_eq!(
            holding(temporary.path(), 4711, Transport::Tcp, 8080).expect("readable"),
            Holding::Taken
        );
    }

    #[test]
    fn a_server_is_started_on_a_candidate_and_returned_once_it_listens_there() {
        // The test's own process as the server: its socket, bound to the
        // candidate, found among its own descriptors. A candidate taken
        // before it is bound is a server that ended -- a number no process
        // has -- and the next is tried.
        let (listener, port) = started(
            Transport::Tcp,
            |port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)),
            |bound| bound.as_ref().map_or(NO_PROCESS, |_| std::process::id()),
        )
        .expect("listening");
        assert_eq!(
            listener
                .expect("bound")
                .local_addr()
                .expect("its address")
                .port(),
            port
        );
        let (socket, port) = started(
            Transport::Udp,
            |port| UdpSocket::bind((Ipv4Addr::LOCALHOST, port)),
            |bound| bound.as_ref().map_or(NO_PROCESS, |_| std::process::id()),
        )
        .expect("listening");
        assert_eq!(
            socket
                .expect("bound")
                .local_addr()
                .expect("its address")
                .port(),
            port
        );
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
                    port
                },
                |_: &u16| NO_PROCESS,
            ),
            |_, port| {
                *looks.borrow_mut() += 1;
                match (port, *looks.borrow()) {
                    // Ending: its descriptors refused for a moment, then a
                    // zombie.
                    (4711, 1) => Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
                    (4711, _) => Ok(Holding::Ended),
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
            (|port| port, |_: &u16| NO_PROCESS),
            |_, _| Ok(Holding::Taken),
            Timeout::Answer.duration(),
        );
        assert_eq!(
            taken.map_err(|error| error.to_string()),
            Err("the server listened on no port of its own: \
                 port 4711: a socket not its own listens there"
                .to_owned())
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
                    std::thread::sleep(patience * 2);
                    port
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
            (|port| port, |_: &u16| NO_PROCESS),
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
            (|port| port, |_: &u16| NO_PROCESS),
            |_, _| Ok(Holding::Ended),
            Timeout::Answer.duration(),
        );
        let Err(NotListening::Attempts { attempts }) = &ending else {
            panic!("{ending:?}");
        };
        assert_eq!(attempts.len(), 5, "five candidates, not six");
        assert_eq!(
            ending.map(|_| ()).map_err(|error| error.to_string()),
            Err("the server listened on no port of its own: \
                 port 1: it ended before it listened; port 2: it ended before it listened; \
                 port 3: it ended before it listened; port 4: it ended before it listened; \
                 port 5: it ended before it listened"
                .to_owned())
        );
    }

    #[test]
    fn a_server_whose_sockets_cannot_be_read_or_that_is_elsewhere_is_stopped_and_named() {
        let unreadable = started_by(
            [4711].into_iter(),
            (|port| port, |_: &u16| NO_PROCESS),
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
            (|port| port, |_: &u16| NO_PROCESS),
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
        let mut shell = std::process::Command::new("sh")
            .args(["-c", "sleep 60 & wait"])
            .spawn()
            .expect("sh runs");
        let until = std::time::Instant::now() + Timeout::Answer.duration();
        let started = loop {
            let started = descendants(Path::new("/proc"), shell.id());
            if !started.is_empty() {
                break started;
            }
            assert!(std::time::Instant::now() < until, "sh started nothing");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(stop(shell.id()));
        let _ = shell.wait();
        for pid in started {
            while !ended(pid) {
                assert!(std::time::Instant::now() < until, "{pid} still runs");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(!stop(std::process::id()), "the test's own process");
        assert!(!stop(NO_PROCESS), "no process has it");
        assert!(!stop(u32::MAX), "no process id is that large");
    }

    #[test]
    fn descendants_are_each_task_s_children_taken_once_and_unreadable_ones_none() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let proc = temporary.path();
        let children = |pid: u32, task: u32, listed: &str| {
            let task = proc.join(format!("{pid}/task/{task}"));
            std::fs::create_dir_all(&task).expect("a task");
            std::fs::write(task.join("children"), listed).expect("its children");
        };
        // Two threads of 1, a grandchild 3, a child listed twice, and a
        // number that would make a cycle back to 1.
        children(1, 1, "2 ");
        children(1, 5, "4 2");
        children(2, 2, "3 1 x");
        // A task whose list is no file.
        std::fs::create_dir_all(proc.join("4/task/4/children")).expect("a directory");
        let mut found = descendants(proc, 1);
        found.sort_unstable();
        assert_eq!(found, [2, 3, 4]);
        assert_eq!(descendants(proc, 9), Vec::<u32>::new());
    }

    #[test]
    fn a_candidate_is_a_port_of_the_loopback_for_either_transport() {
        for transport in [Transport::Tcp, Transport::Udp] {
            assert_ne!(candidate(transport), 0, "{transport:?}");
        }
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
            rustix::io::fcntl_getfd(&held)
                .expect("its flags")
                .contains(rustix::io::FdFlags::CLOEXEC),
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

    #[test]
    fn the_cloud_machine_script_proves_a_port_as_this_module_does() {
        // ci/cloud-machine.sh's holds_port, the shell's twin of `holding`
        // that ci/release-install.sh's QEMU is proven by, asked what this
        // module is asked. This process's listener, asked of it and of its
        // parent -- whose child holds it, as QEMU under `timeout` does --
        // proven; a port nobody listens on not, nor this listener asked of
        // a process that holds no socket of it.
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/cloud-machine.sh");
        let holds = |pid: u32, port: u16| {
            std::process::Command::new("bash")
                .arg("-c")
                .arg(r#". "$1" && holds_port "$2" "$3""#)
                .arg("holds_port")
                .arg(&script)
                .args([pid.to_string(), port.to_string()])
                .status()
                .expect("bash runs")
                .success()
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let parent = rustix::process::getppid()
            .and_then(|parent| u32::try_from(parent.as_raw_nonzero().get()).ok())
            .expect("a parent");
        let (_held, refused) = refusing();
        let mut other = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs");
        let proven = [
            holds(std::process::id(), port),
            holds(parent, port),
            holds(std::process::id(), refused.port()),
            holds(other.id(), port),
        ];
        let _ = other.kill();
        let _ = other.wait();
        drop(listener);
        assert_eq!(proven, [true, true, false, false]);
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
        let made = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:P-256", "-nodes", "-days", "1"])
            .args(["-subj", "/CN=site.example", "-keyout", "site.key"])
            .args(["-out", "site.pem"])
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(made.status.success());
        let candidates =
            std::iter::once(taken).chain(std::iter::repeat_with(|| candidate(Transport::Tcp)));
        let (mut server, port) = started_by(
            candidates,
            (
                |port: u16| {
                    std::process::Command::new("openssl")
                        .args(["s_server", "-www", "-accept"])
                        .arg(format!("127.0.0.1:{port}"))
                        .args(["-cert", "site.pem", "-key", "site.key"])
                        .current_dir(at)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .expect("openssl's server runs")
                },
                std::process::Child::id,
            ),
            |process, port| holding(Path::new("/proc"), process, Transport::Tcp, port),
            Timeout::Start.duration(),
        )
        .expect("listening");
        let _ = server.kill();
        let _ = server.wait();
        drop(foreign);
        assert_ne!(
            port, taken,
            "the foreign listener's port is not the server's"
        );
    }
}
