// SPDX-License-Identifier: Apache-2.0

//! The kernel's socket diagnostics (`NETLINK_SOCK_DIAG`, `sock_diag(7)`),
//! asked two ways: the sockets the kernel has bound to a port in this
//! process's network namespace, waiting for what comes -- a TCP socket in
//! `LISTEN`, a datagram socket bound and not connected --, which
//! [`crate::listening`] proves a server's port by ([`bound`]); and whether
//! the client's end of one TCP connection is held open ([`Diagnostics`]),
//! which [`crate::hosted`] counts the connections its clients hold open at
//! once by.
//!
//! **One request, one reader.** Both ask with `inet_diag_req_v2` and are
//! answered with `inet_diag_msg`, each written and read by atomos-netlink's
//! one reader of the sockets' diagnostics (`atomos_netlink::diagnostics`,
//! decision 0312 §4), which the test daemon's inventory of a machine's
//! sockets reads with too; each request is framed, and its answer read
//! whole or refused, by atomos-netlink, the one reading of netlink. A
//! message of another request -- one given up on -- is passed over, and a
//! dump the kernel changed under it is asked again.
//!
//! ## The sockets bound to a port
//!
//! **Why the diagnostics, and not the tables under `/proc/net`.** Two things
//! the tables cannot say, both of which made a proof of a port fail where
//! nothing was wrong (2026-12-18):
//!
//! - *A complete answer.* The kernel writes a table a page at a time, each
//!   `read` starting again where the last stopped by counting the sockets
//!   before it; a socket opened or closed in between moves that count, and a
//!   reading skips a row or repeats one -- now and then the server's own. A
//!   dump asked only for the port's sockets (`idiag_sport`, and the states)
//!   is filtered by the kernel while it walks its hash tables, each bucket
//!   under its lock, and fits one message: the kernel walks every bucket in
//!   one pass and never starts again by counting, so every socket bound
//!   there for the whole of the dump is listed, once.
//! - *Whether an IPv6 socket takes IPv4.* An IPv6 socket bound to `::`
//!   takes IPv4 too unless it is `IPV6_V6ONLY`, which the tables do not
//!   show and the diagnostics do (`INET_DIAG_SKV6ONLY`, for a socket in
//!   `LISTEN` or `CLOSE`). The kernel gives one port number to sockets at
//!   addresses that cannot meet -- `127.0.0.1` beside a system service's
//!   IPv6-only `::`, beside a browser's socket at the machine's own address:
//!   both found on the port of a test's datagram socket, which the proof
//!   then took for another's. Only the diagnostics tell the one from a
//!   sharer of the port.
//!
//! **What a look is, and costs.** One dump for IPv4's sockets and one for
//! IPv6's, over a netlink socket of this process's, in the namespace the
//! process is in. The kernel answers a request to its own netlink socket
//! within the call that sends it, and each further part of a dump within
//! the `recv` that takes the one before, so the answer is read without
//! waiting -- no timeout to set, no signal to wait through (CONTRIBUTING.md
//! §5d rule 38). It costs what the port's sockets cost, not what the
//! namespace's do: a table of a quarter of a million connections in
//! `TIME_WAIT` took 0.4 s to read, each look.
//!
//! **A kernel that cannot answer.** One without the diagnostics of a
//! transport (`tcp_diag`, `udp_diag`, which the kernel loads when asked)
//! refuses the dump, and the refusal is said; it never reads as a port no
//! socket is bound to.
//!
//! [`read`] is pure, and fuzzed (§7).
//!
//! ## Whether a client's end is held open
//!
//! As the kernel's socket diagnostics and the client's own descriptors say
//! at the moment they are asked: what a server counts the connections its
//! clients hold open at once by.
//!
//! **Why the client's end.** A server learns that a client closed its end
//! only when the client's `FIN` or `RST` has crossed to it and the server's
//! own thread has read it -- later, by however long the kernel and the
//! scheduler take. A client that closes one connection and opens the next at
//! once is, for that while, counted with both open: a count kept from the
//! server's side errs upward, and a limit tested by it fails for a client
//! that kept it.
//!
//! **Why its descriptors, not its socket alone.** A `close(2)` takes the
//! descriptor out of the process's table before it returns; the socket
//! closes -- orphaned, its `FIN` or reset sent -- only when the last
//! reference to its open file is let go. That is the client's close where
//! nothing else holds one, and later where something does: a program
//! another thread starts carries a copy of every descriptor until its exec
//! (rust-lang/rust#114554), and a process that reads `/proc/<pid>/fd/<n>`
//! holds the file for the length of its call -- Microsoft Defender's agent
//! reads the descriptors of the tests' processes as they connect
//! (measurement 0123). For that while the socket is open, truly, and the
//! kernel says so. So an end is held open where the socket is open
//! ([`Diagnostics::open`]) and a descriptor of the client's process names
//! it ([`descriptors`]): the table a close has left before the client can
//! connect again, whoever else still holds the file. Reading them is such a
//! read itself: a client that closes meanwhile closes its socket when the
//! read lets go, a moment later, and is counted by its descriptors all the
//! same.
//!
//! **What a look is.** One exact lookup per connection, by its addresses and
//! ports (`SOCK_DIAG_BY_FAMILY` without `NLM_F_DUMP`, acknowledged): no
//! table read a page at a time, which may skip a row or show one twice
//! while sockets come and go. A socket is open where a file
//! still holds it -- the kernel names its inode, and names none once the
//! socket is orphaned -- and neither end has closed: `SYN_SENT` or
//! `ESTABLISHED`, or `FIN_WAIT1` and `FIN_WAIT2` where the client shut down
//! only its sending. One the server closed (`CLOSE_WAIT`, `LAST_ACK`, a
//! reset's `CLOSE`) is not open, nor one the kernel no longer has.
//!
//! **A kernel that cannot answer.** One without TCP's diagnostics
//! (`tcp_diag`) answers every lookup as it answers one for a socket it does
//! not have, `ENOENT`, and every end would read as closed. So the
//! diagnostics prove themselves first, by finding the server's own listener
//! listening, and refuse to be used where they do not.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;

use atomos_netlink::diagnostics::{self, CLOSE, Ends, Family, InetRequest, LISTEN};
use atomos_netlink::{Answer, Heard, Requests};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP};

use crate::listening::Transport;
/// `ENOENT`: the kernel has no such socket.
const NOT_FOUND: i32 = 2;
/// Room for one part of a dump: the kernel makes none longer than 32 KiB
/// (`netlink_dump`); one longer than this is said as cut. The answer to a
/// lookup -- `inet_diag_msg` and the few small attributes the kernel adds
/// unasked -- fits many times over.
const PART: usize = 64 * 1024;

/// The states of an end that neither side has closed: `ESTABLISHED`,
/// `SYN_SENT`, `FIN_WAIT1` and `FIN_WAIT2` -- the last two, with a
/// descriptor still holding the socket, an end that shut down its sending
/// and still reads.
const OPEN: [u8; 4] = [1, 2, 4, 5];

/// A socket bound to the port asked about, as the diagnostics list it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socket {
    /// The address it is bound to.
    pub address: IpAddr,
    /// The port it is bound to.
    pub port: u16,
    /// Whether it is an IPv6 socket that takes no IPv4 (`IPV6_V6ONLY`).
    /// Of a socket of IPv4, or of one the kernel did not say it of, false:
    /// a socket taken to reach further than it may, never less far.
    pub v6only: bool,
    /// Its inode: what a descriptor of it links to, `socket:[inode]`; 0
    /// for a socket that has no file.
    pub inode: u64,
}

impl Socket {
    /// Whether it takes what a client sends to `127.0.0.1` at its port:
    /// bound there or to `0.0.0.0`; or an IPv6 socket bound to the IPv4
    /// loopback or wildcard mapped into IPv6, or to `::` and not
    /// `IPV6_V6ONLY`. A socket bound to another address -- another of the
    /// loopback's, the machine's own, `::1` -- does not.
    #[must_use]
    pub fn takes_loopback(&self) -> bool {
        let takes = |address: Ipv4Addr| address == Ipv4Addr::LOCALHOST || address.is_unspecified();
        match self.address {
            IpAddr::V4(address) => takes(address),
            IpAddr::V6(address) if address.is_unspecified() => !self.v6only,
            IpAddr::V6(address) => address.to_ipv4_mapped().is_some_and(takes),
        }
    }
}

/// What came from the kernel, or did not, that is no answer to a request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A datagram longer than the room it was read into.
    #[error("a socket diagnostics datagram of {0} bytes, longer than the room it was read into")]
    Cut(usize),
    /// Nothing more came, and the answer had not ended.
    #[error("the answer to socket diagnostics request {0} ended without its end")]
    Unended(u32),
    /// The listener the diagnostics were proven by is not found listening:
    /// a kernel without TCP's diagnostics, or no listener there.
    #[error(
        "the kernel's socket diagnostics do not find {0} listening: no TCP diagnostics \
         (tcp_diag), or nothing listens there"
    )]
    Unproven(SocketAddr),
}

/// The sockets of `transport` bound to `port` in this process's network
/// namespace that wait for what comes (the module's words): of IPv4 and of
/// IPv6, each listed once.
///
/// # Errors
///
/// What the kernel said -- a sandbox that refuses the netlink socket --, a
/// refusal of the dump or an answer that is none
/// ([`atomos_netlink::Error`]), or [`Error`], each made an I/O error.
pub fn bound(transport: Transport, port: u16) -> Result<Vec<Socket>, std::io::Error> {
    let socket = diagnostics()?;
    let mut requests = Requests::default();
    let mut buffer = vec![0u8; PART];
    let mut found = Vec::new();
    for family in [Family::V4, Family::V6] {
        let asked = by_port(family, transport, port);
        found.extend(atomos_netlink::redumped(|| {
            dumped(&socket, &mut requests, &asked, &mut buffer)
        })?);
    }
    Ok(found)
}

/// A netlink socket of the sockets' diagnostics, bound.
fn diagnostics() -> Result<OwnedFd, std::io::Error> {
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::SOCK_DIAG,
        Waiting::Blocks,
    )?;
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    Ok(socket)
}

/// The sockets the dump `asked` lists, every part of the answer read as
/// the kernel makes it until its end, and the answer, read, which says
/// whether the kernel changed them meanwhile.
#[expect(
    clippy::disallowed_methods,
    reason = "the test kit asks the kernel's socket diagnostics over netlink (ci/raw-datagram-senders.tsv)"
)]
fn dumped(
    socket: &OwnedFd,
    requests: &mut Requests,
    asked: &InetRequest,
    buffer: &mut [u8],
) -> Result<(Vec<Socket>, Answer), std::io::Error> {
    let request = requests.framed(diagnostics::Diagnostics::InetRequest(*asked), NLM_F_DUMP);
    atomos_syscall::net::sendto(socket, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
    let mut answer = request.answer();
    let mut found = Vec::new();
    loop {
        let part = part(socket, buffer, request.sequence())?;
        if read(&mut answer, part, &mut found).map_err(std::io::Error::other)? {
            return Ok((found, answer));
        }
    }
}

/// The next datagram of the answer to request `sequence`, read without
/// waiting: the kernel queues each before the call that asks for it
/// returns.
fn part<'a>(
    socket: &OwnedFd,
    buffer: &'a mut [u8],
    sequence: u32,
) -> Result<&'a [u8], std::io::Error> {
    let length = received(
        atomos_syscall::net::recv(socket, &mut *buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC)
            .map(|(_, length)| length),
        sequence,
    )?;
    buffer
        .get(..length)
        .ok_or_else(|| std::io::Error::other(Error::Cut(length)))
}

/// The length of the datagram of request `sequence` a `recv` took -- its
/// whole length, which may be more than the room it was given;
/// [`Error::Unended`] where nothing had come.
fn received(
    taken: Result<usize, atomos_syscall_process::Errno>,
    sequence: u32,
) -> Result<usize, std::io::Error> {
    match taken {
        Ok(length) => Ok(length),
        Err(atomos_syscall_process::Errno::AGAIN) => {
            Err(std::io::Error::other(Error::Unended(sequence)))
        }
        Err(error) => Err(error.into()),
    }
}

/// The dump of the sockets of `transport` and of `family` bound to `port`,
/// in the states that wait for what comes, at any address.
fn by_port(family: Family, transport: Transport, port: u16) -> InetRequest {
    let (transport, state) = match transport {
        Transport::Tcp => (diagnostics::Transport::Tcp, LISTEN),
        // `TCP_CLOSE`, which the kernel gives a datagram socket that is not
        // connected.
        Transport::Udp => (diagnostics::Transport::Udp, CLOSE),
    };
    InetRequest {
        transport,
        states: 1 << state,
        ends: family.any(port),
    }
}

/// The exact lookup of the TCP socket at `local` connected to `remote`, in
/// any state: none where the two are of different families, which no
/// connection's ends are.
const fn lookup(local: SocketAddr, remote: SocketAddr) -> Option<InetRequest> {
    match Ends::of(local, remote) {
        Some(ends) => Some(InetRequest {
            transport: diagnostics::Transport::Tcp,
            states: u32::MAX,
            ends,
        }),
        None => None,
    }
}

/// The sockets one datagram of a dump's `answer` lists, added to `found`;
/// whether the answer has ended.
///
/// # Errors
///
/// [`atomos_netlink::Error`]: a message cut short or of no socket's family,
/// or the kernel's refusal -- an error, or an end that carries one.
pub fn read(
    answer: &mut Answer,
    datagram: &[u8],
    found: &mut Vec<Socket>,
) -> Result<bool, atomos_netlink::Error> {
    let heard = answer.read(datagram, |message: diagnostics::Diagnostics| {
        if let diagnostics::Diagnostics::InetResponse(response) = message {
            // The kernel's facts as the one reader of them reads them
            // (decision 0312): `v6only` said of an IPv6 socket alone.
            let socket = diagnostics::inet(&response);
            found.push(Socket {
                address: socket.local.ip(),
                port: socket.local.port(),
                v6only: socket.v6only,
                inode: u64::from(socket.inode),
            });
        }
    })?;
    Ok(heard != Heard::Continues)
}

/// The kernel's socket diagnostics, asked one connection at a time.
///
/// Nothing is waited for: the kernel answers a request to its own netlink
/// socket within the `sendto` that sends it (`netlink_unicast` runs the
/// handler in the sender's context and queues the answer and its
/// acknowledgement before it returns), so the answer is read without
/// blocking -- no timeout to set, no signal to wait through
/// (CONTRIBUTING.md §5d rule 38).
#[derive(Debug)]
pub struct Diagnostics {
    socket: OwnedFd,
    requests: Requests,
    buffer: Vec<u8>,
}

impl Diagnostics {
    /// A socket to ask the kernel over, closed on `exec`, proven to answer
    /// by finding `listener` -- the server's own -- listening.
    ///
    /// # Errors
    ///
    /// What the kernel said: a sandbox that refuses the socket, or
    /// [`Error::Unproven`] where the listener is not found.
    pub fn new(listener: SocketAddr) -> Result<Self, std::io::Error> {
        let mut diagnostics = Self {
            socket: diagnostics()?,
            requests: Requests::default(),
            buffer: vec![0u8; PART],
        };
        match diagnostics.found(listener, anywhere(listener))? {
            Some((LISTEN, _)) => Ok(diagnostics),
            _ => Err(std::io::Error::other(Error::Unproven(listener))),
        }
    }

    /// The inode of the TCP socket at `local` connected to `remote`, where
    /// it is open (the module's words); none where it is not. Open is the
    /// socket's: whether its client still holds it, its descriptors say
    /// ([`descriptors`]).
    ///
    /// # Errors
    ///
    /// What the kernel said, or an answer that is none.
    pub fn open(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<u32>, std::io::Error> {
        Ok(self.found(local, remote)?.and_then(open))
    }

    /// The state and the inode of the TCP socket at `local` connected to
    /// `remote`, or bound there and listening where `remote` is the
    /// unspecified address: none where the kernel has no such socket. An
    /// answer to an earlier request, given up on, is read past.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test kit asks the kernel's socket diagnostics over netlink (ci/raw-datagram-senders.tsv)"
    )]
    fn found(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<(u8, u32)>, std::io::Error> {
        let Some(asked) = lookup(local, remote) else {
            return Ok(None);
        };
        let request = self
            .requests
            .framed(diagnostics::Diagnostics::InetRequest(asked), NLM_F_ACK);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
        let mut answer = request.answer();
        let mut found = None;
        loop {
            let part = part(&self.socket, &mut self.buffer, request.sequence())?;
            if looked(&mut answer, part, &mut found).map_err(std::io::Error::other)? {
                return Ok(found);
            }
        }
    }
}

/// What one datagram of a lookup's `answer` says of the socket asked
/// about, kept in `found`: its state and inode, or none where the kernel
/// has no such socket (`ENOENT`). Whether the answer has ended.
///
/// # Errors
///
/// [`atomos_netlink::Error`]: an answer that cannot be read, or the kernel's
/// refusal for another reason.
fn looked(
    answer: &mut Answer,
    datagram: &[u8],
    found: &mut Option<(u8, u32)>,
) -> Result<bool, atomos_netlink::Error> {
    let heard = answer.read(datagram, |message: diagnostics::Diagnostics| {
        if let diagnostics::Diagnostics::InetResponse(response) = message {
            let socket = diagnostics::inet(&response);
            *found = Some((socket.state, socket.inode));
        }
    });
    match heard {
        Ok(heard) => Ok(heard != Heard::Continues),
        Err(error) if error.errno() == Some(NOT_FOUND) => {
            *found = None;
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

/// The inodes of the sockets this process's descriptors name, as its
/// `/proc/self/fd` lists them: the client's side of a look, where the client
/// is the test's own code (the module's words). Each is named for as long as
/// a descriptor of this process holds it, and none once the process's last
/// close of it has returned, whatever else holds its file.
///
/// Reading a descriptor's link holds its file for the call, as any reader
/// of `/proc` does: a socket another thread closes meanwhile closes a moment
/// later, which is the reason a look asks this table and not the socket.
///
/// # Errors
///
/// What the kernel said where `/proc/self/fd` cannot be listed.
pub fn descriptors() -> Result<BTreeSet<u64>, std::io::Error> {
    crate::listening::sockets(std::path::Path::new("/proc/self"))
}

/// The inode of a socket in `state`, where it is open (the module's words):
/// a file holds it, and neither end has closed.
fn open((state, inode): (u8, u32)) -> Option<u32> {
    (inode != 0 && OPEN.contains(&state)).then_some(inode)
}

/// The unspecified address of `listener`'s family, port nought: the remote
/// end a listener is looked up by.
const fn anywhere(listener: SocketAddr) -> SocketAddr {
    Family::of(listener).any(0).local()
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::OwnedFd;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_netlink::diagnostics::{
        Ends, Family, InetResponse, LISTEN, PacketResponse, UnixResponse,
    };
    use atomos_netlink::{Answer, Requests};
    use atomos_syscall::net::netlink::SocketAddrNetlink;
    use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NLM_F_ACK, NLM_F_DUMP, NLM_F_MULTIPART, NetlinkHeader,
        NetlinkMessage, NetlinkPayload, NetlinkSerializable,
    };

    use super::{
        Diagnostics, Error, PART, Socket, anywhere, bound, by_port, descriptors, diagnostics,
        dumped, looked, lookup, open, part, read, received,
    };
    use crate::listening::Transport;
    use crate::timeout::Timeout;

    /// A message of request `sequence`, as the kernel writes it, padded to
    /// four bytes as the next starts.
    fn message(sequence: u32, payload: NetlinkPayload<diagnostics::Diagnostics>) -> Vec<u8> {
        framed(sequence, payload)
    }

    /// A message of request `sequence` of any payload the sockets'
    /// diagnostics carry, as [`message`] writes it.
    fn framed<T: NetlinkSerializable>(sequence: u32, payload: NetlinkPayload<T>) -> Vec<u8> {
        let mut header = NetlinkHeader::default();
        header.sequence_number = sequence;
        header.flags = NLM_F_MULTIPART;
        let mut message = NetlinkMessage::new(header, payload);
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    /// An `inet_diag_msg` of request `sequence`: a socket of the family of
    /// `address`, at it and `port`, in `state`, with `inode`, and
    /// `INET_DIAG_SKV6ONLY` where `v6only` says it.
    fn described(
        sequence: u32,
        address: IpAddr,
        (port, state, inode): (u16, u8, u32),
        v6only: Option<bool>,
    ) -> Vec<u8> {
        let response = InetResponse {
            state,
            ends: Ends::of(SocketAddr::new(address, port), SocketAddr::new(address, 0))
                .expect("one family"),
            device: 0,
            uid: 0,
            inode,
            v6only,
            cgroup: None,
        };
        message(
            sequence,
            NetlinkPayload::InnerMessage(diagnostics::Diagnostics::InetResponse(response)),
        )
    }

    /// `framed`, one message, with an attribute of `kind` holding `value`
    /// added at its end, its length counting it.
    fn with_attribute(mut framed: Vec<u8>, kind: u16, value: &[u8]) -> Vec<u8> {
        framed.extend(u16::try_from(4 + value.len()).expect("short").to_ne_bytes());
        framed.extend(kind.to_ne_bytes());
        framed.extend(value);
        framed.resize(framed.len().next_multiple_of(4), 0);
        let length = u32::try_from(framed.len()).expect("short");
        framed[..4].copy_from_slice(&length.to_ne_bytes());
        framed
    }

    /// `inet_diag_req_v2` of the family `AF_UNSPEC`, which the kernel has no
    /// handler of the sockets' diagnostics for: every state, no end named,
    /// no cookie. No request of atomos's own can name it.
    struct Unspecified;

    impl NetlinkSerializable for Unspecified {
        fn message_type(&self) -> u16 {
            20
        }

        fn buffer_len(&self) -> usize {
            56
        }

        fn serialize(&self, buffer: &mut [u8]) {
            buffer.fill(0);
            buffer[1] = 6;
            buffer[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
            buffer[48..56].copy_from_slice(&[0xff; 8]);
        }
    }

    /// The end of dump `sequence`, carrying `code`.
    fn done(sequence: u32, code: i32) -> Vec<u8> {
        let mut done = DoneMessage::default();
        done.code = code;
        message(sequence, NetlinkPayload::Done(done))
    }

    /// The kernel's answer `code` to request `sequence`: nought
    /// acknowledges it, an errno negated refuses it.
    fn acknowledged(sequence: u32, code: i32) -> Vec<u8> {
        let mut error = ErrorMessage::default();
        error.code = std::num::NonZeroI32::new(code);
        message(sequence, NetlinkPayload::Error(error))
    }

    /// The answer to a socket's first request, the one the messages of
    /// sequence 1 answer.
    fn first() -> Answer {
        Requests::default()
            .framed(
                diagnostics::Diagnostics::InetRequest(by_port(Family::V4, Transport::Tcp, 1)),
                NLM_F_DUMP,
            )
            .answer()
    }

    /// Verifies: REQ-NETLINK-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_asks_for_one_port_of_one_transport_in_the_states_that_wait() {
        // Specification: netlink(7)'s `nlmsghdr`, then sock_diag(7)'s
        // `inet_diag_req_v2`, the port in network order as the kernel
        // compares it.
        let asked = Requests::default()
            .framed(
                diagnostics::Diagnostics::InetRequest(by_port(Family::V6, Transport::Udp, 0x1234)),
                NLM_F_DUMP,
            )
            .bytes()
            .to_vec();
        assert_eq!(asked.len(), 72);
        assert_eq!(asked[..4], 72u32.to_ne_bytes(), "its length");
        assert_eq!(asked[4..6], 20u16.to_ne_bytes(), "SOCK_DIAG_BY_FAMILY");
        assert_eq!(asked[6..8], 0x0301u16.to_ne_bytes(), "a request, a dump");
        assert_eq!(asked[8..12], 1u32.to_ne_bytes(), "its sequence");
        assert_eq!(asked[16..20], [10, 17, 0, 0], "AF_INET6, UDP, no extension");
        assert_eq!(asked[20..24], (1u32 << 7).to_ne_bytes(), "unconnected");
        assert_eq!(
            asked[24..28],
            [0x12, 0x34, 0, 0],
            "the port, in network order"
        );
        assert_eq!(asked[28..64], [0u8; 36], "no address, no interface");
        assert_eq!(asked[64..72], [0xff; 8], "no cookie");
        let listening = Requests::default()
            .framed(
                diagnostics::Diagnostics::InetRequest(by_port(Family::V4, Transport::Tcp, 80)),
                NLM_F_DUMP,
            )
            .bytes()
            .to_vec();
        assert_eq!(listening[16..20], [2, 6, 0, 0], "AF_INET, TCP");
        assert_eq!(listening[20..24], (1u32 << 10).to_ne_bytes(), "listening");
    }

    /// Verifies: REQ-NETLINK-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_lookup_names_one_socket_by_its_ports_and_addresses_in_network_order() {
        let asked = Requests::default()
            .framed(
                diagnostics::Diagnostics::InetRequest(
                    lookup(
                        SocketAddr::from((Ipv4Addr::LOCALHOST, 0x1234)),
                        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 80)),
                    )
                    .expect("one family"),
                ),
                NLM_F_ACK,
            )
            .bytes()
            .to_vec();
        assert_eq!(asked.len(), 72);
        assert_eq!(asked[6..8], 5u16.to_ne_bytes(), "a request, acknowledged");
        assert_eq!(asked[16..20], [2, 6, 0, 0], "AF_INET, TCP");
        assert_eq!(asked[20..24], [0xff; 4], "in any state");
        assert_eq!(asked[24..28], [0x12, 0x34, 0, 80], "the ports");
        assert_eq!(
            asked[28..44],
            [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(asked[44..48], [10, 0, 0, 2]);
        assert_eq!(asked[64..72], [0xff; 8], "no cookie");
        let six = Requests::default()
            .framed(
                diagnostics::Diagnostics::InetRequest(
                    lookup(
                        SocketAddr::from((Ipv6Addr::LOCALHOST, 443)),
                        SocketAddr::from((Ipv6Addr::LOCALHOST, 8443)),
                    )
                    .expect("one family"),
                ),
                NLM_F_ACK,
            )
            .bytes()
            .to_vec();
        assert_eq!(six[16], 10, "AF_INET6");
        assert_eq!(six[28..44], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(six[44..60], Ipv6Addr::LOCALHOST.octets());
    }

    /// Verifies: REQ-NETLINK-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_dump_is_read_socket_by_socket_to_its_end() {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut part = described(1, loopback, (8080, 10, 4711), None);
        // An IPv6-only wildcard, an attribute of another kind beside it
        // (`INET_DIAG_SHUTDOWN`).
        part.extend(with_attribute(
            described(
                1,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                (8080, 10, 4712),
                Some(true),
            ),
            8,
            &[0],
        ));
        part.extend(message(1, NetlinkPayload::Noop));
        // An IPv4 socket said IPv6's alone is none.
        part.extend(described(
            1,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            (8080, 10, 4714),
            Some(true),
        ));
        // Another request's answer, passed over.
        part.extend(described(
            9,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            (1, 10, 1),
            None,
        ));
        part.extend(described(
            1,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            (8080, 10, 4713),
            Some(false),
        ));
        let mut answer = first();
        let mut found = Vec::new();
        assert!(
            !read(&mut answer, &part, &mut found).expect("read"),
            "no end yet"
        );
        let socket = |address: IpAddr, v6only, inode| Socket {
            address,
            port: 8080,
            v6only,
            inode,
        };
        assert_eq!(
            found,
            [
                socket(loopback, false, 4711),
                socket(IpAddr::V6(Ipv6Addr::UNSPECIFIED), true, 4712),
                socket(IpAddr::V4(Ipv4Addr::UNSPECIFIED), false, 4714),
                socket(IpAddr::V6(Ipv6Addr::LOCALHOST), false, 4713),
            ]
        );
        assert!(read(&mut answer, &done(1, 0), &mut found).expect("the end"));
        assert!(
            !read(&mut first(), &[], &mut found).expect("nothing"),
            "no end"
        );
    }

    /// Verifies: REQ-NETLINK-3, REQ-NETLINK-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_and_a_socket_of_no_inet_family_are_said() {
        let said = |datagram: &[u8]| read(&mut first(), datagram, &mut Vec::new());
        assert_eq!(
            said(&acknowledged(1, -2)).expect_err("refused").errno(),
            Some(2)
        );
        assert_eq!(said(&done(1, -13)).expect_err("refused").errno(), Some(13));
        // AF_UNSPEC: no socket the dump asked for.
        let whole = described(1, IpAddr::V4(Ipv4Addr::LOCALHOST), (1, 10, 1), None);
        let mut unspecified = whole.clone();
        unspecified[16] = 0;
        assert!(matches!(
            said(&unspecified),
            Err(atomos_netlink::Error::Undecodable)
        ));
        assert!(matches!(
            said(&whole[..40]),
            Err(atomos_netlink::Error::Undecodable)
        ));
    }

    #[test]
    fn a_socket_takes_the_loopback_where_it_is_bound_its_wildcard_or_its_mapping() {
        let at = |address: IpAddr, v6only: bool| Socket {
            address,
            port: 1,
            v6only,
            inode: 1,
        };
        for (address, v6only, takes) in [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), false, true),
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), false, true),
            (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), false, false),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), false, false),
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), false, true),
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), true, false),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), false, false),
            (
                IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                false,
                true,
            ),
            (
                IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
                false,
                true,
            ),
            (
                IpAddr::V6(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped()),
                false,
                false,
            ),
        ] {
            assert_eq!(
                at(address, v6only).takes_loopback(),
                takes,
                "{address} {v6only}"
            );
        }
    }

    /// Verifies: REQ-NETLINK-1, REQ-NETLINK-2. Technique: scenario. Oracle: observation.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_kernel_lists_the_sockets_waiting_on_a_port_and_nothing_else() {
        // A listener and a datagram socket of this process's, each found with
        // its inode; a connection to the listener is none that waits, and
        // its client's end, on a port of its own, is not listed there. Of
        // what the kernel lists on a port, the sockets at 127.0.0.1: one
        // at another address another program may hold on the same number
        // (the module's words).
        let at_loopback = |transport: Transport, port: u16| -> Vec<Socket> {
            bound(transport, port)
                .expect("the diagnostics")
                .into_iter()
                .filter(|socket| socket.address == IpAddr::V4(Ipv4Addr::LOCALHOST))
                .collect()
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connected");
        let (_accepted, _) = TcpListener::accept(&listener).expect("accepted");
        let found = at_loopback(Transport::Tcp, port);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].port, port);
        assert_ne!(found[0].inode, 0);
        let end = client.local_addr().expect("its end").port();
        assert_eq!(at_loopback(Transport::Tcp, end), []);
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let datagrams = socket.local_addr().expect("its address").port();
        assert_eq!(at_loopback(Transport::Udp, datagrams).len(), 1);
        // A datagram socket connected waits for nobody else.
        UdpSocket::connect(&socket, (Ipv4Addr::LOCALHOST, 9)).expect("connected");
        assert_eq!(at_loopback(Transport::Udp, datagrams), []);
        // An IPv6 wildcard of either kind, said so.
        for v6only in [true, false] {
            let six = atomos_syscall::net::socket(AddressFamily::INET6, SocketType::DGRAM, None)
                .expect("a socket");
            sockopt::set_ipv6_v6only(&six, v6only).expect("IPV6_V6ONLY");
            atomos_syscall::net::bind(
                &six,
                &std::net::SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            )
            .expect("bound");
            let port = atomos_syscall::net::getsockname(&six)
                .ok()
                .and_then(|address| std::net::SocketAddr::try_from(address).ok())
                .expect("its address")
                .port();
            let found = bound(Transport::Udp, port).expect("the diagnostics");
            assert!(
                found
                    .iter()
                    .any(|socket| socket.address.is_unspecified() && socket.v6only == v6only),
                "{found:?}"
            );
        }
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: observation.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test kit asks the kernel's socket diagnostics over netlink (ci/raw-datagram-senders.tsv)"
    )]
    fn a_dump_refused_or_longer_than_its_room_is_said() {
        let socket = diagnostics().expect("a netlink socket");
        let mut requests = Requests::default();
        let mut buffer = vec![0u8; super::PART];
        // A family the diagnostics have no handler for: AF_UNSPEC.
        let refusal = requests.framed(Unspecified, NLM_F_DUMP);
        atomos_syscall::net::sendto(&socket, refusal.bytes(), &SocketAddrNetlink::new(0, 0))
            .expect("asked");
        let datagram = part(&socket, &mut buffer, refusal.sequence()).expect("answered");
        let refused = read(&mut refusal.answer(), datagram, &mut Vec::new())
            .expect_err("refused")
            .errno();
        assert!(refused.is_some(), "{refused:?}");
        // An answer longer than the room for it.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let mut room = [0u8; 32];
        let cut = dumped(
            &socket,
            &mut requests,
            &by_port(Family::V4, Transport::Tcp, port),
            &mut room,
        )
        .expect_err("cut")
        .into_inner()
        .and_then(|error| error.downcast::<Error>().ok())
        .map(|error| *error);
        assert!(
            matches!(cut, Some(Error::Cut(length)) if length > 32),
            "{cut:?}"
        );
        assert_eq!(
            Error::Cut(88).to_string(),
            "a socket diagnostics datagram of 88 bytes, longer than the room it was read into"
        );
    }

    /// Verifies: REQ-NETLINK-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_receive_is_its_length_nothing_come_is_an_unended_answer_and_a_failure_is_said() {
        assert_eq!(received(Ok(88), 4).expect("a length"), 88);
        let unended =
            received(Err(atomos_syscall_process::Errno::AGAIN), 4).expect_err("nothing came");
        assert_eq!(
            unended
                .into_inner()
                .and_then(|error| error.downcast::<Error>().ok())
                .map(|error| *error),
            Some(Error::Unended(4))
        );
        assert_eq!(
            Error::Unended(4).to_string(),
            "the answer to socket diagnostics request 4 ended without its end"
        );
        let failed = received(Err(atomos_syscall_process::Errno::BADF), 4).expect_err("no socket");
        assert_eq!(
            failed.raw_os_error(),
            Some(atomos_syscall_process::Errno::BADF.raw_os_error())
        );
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_lookup_is_the_socket_s_state_and_inode_none_where_it_is_gone() {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // The socket, then the acknowledgement, each a datagram of its own
        // as the kernel sends them.
        let mut answer = first();
        let mut found = None;
        let socket = described(1, loopback, (80, 8, 4711), None);
        assert!(!looked(&mut answer, &socket, &mut found).expect("read"));
        assert!(looked(&mut answer, &acknowledged(1, 0), &mut found).expect("read"));
        assert_eq!(found, Some((8, 4711)));
        // ENOENT: the kernel has no such socket.
        let mut gone = Some((1, 1));
        assert!(looked(&mut first(), &acknowledged(1, -2), &mut gone).expect("read"));
        assert_eq!(gone, None);
        // Refused for another reason: said.
        let refused = looked(&mut first(), &acknowledged(1, -1), &mut None).expect_err("EPERM");
        assert_eq!(refused.errno(), Some(1));
    }

    /// Verifies: REQ-NETLINK-8. Technique: partition (the Unix family, the
    /// packet family). Oracle: specification.
    /// A socket of another family than the internet's -- a Unix socket's
    /// `unix_diag_msg` or a packet socket's `packet_diag_msg`, which the
    /// kernel answers no inet request with -- is no socket either reader
    /// hands on: the dump's sockets are the inet ones, and a lookup finds
    /// the inet socket alone.
    #[test]
    fn a_socket_of_the_unix_or_the_packet_family_in_an_answer_is_passed_over() {
        let unix = message(
            1,
            NetlinkPayload::InnerMessage(diagnostics::Diagnostics::UnixResponse(UnixResponse {
                kind: 1,
                state: LISTEN,
                inode: 4710,
                name: None,
                peer: None,
                uid: None,
            })),
        );
        let packet = framed(
            1,
            NetlinkPayload::InnerMessage(diagnostics::Diagnostics::PacketResponse(
                PacketResponse {
                    kind: 3,
                    protocol: 0x0003,
                    inode: 4712,
                    device: Some(2),
                    uid: Some(0),
                },
            )),
        );
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let inet = described(1, loopback, (80, LISTEN, 4711), None);
        let datagram = [unix.clone(), packet.clone(), inet.clone(), done(1, 0)].concat();
        let mut found = Vec::new();
        assert!(read(&mut first(), &datagram, &mut found).expect("read"));
        assert_eq!(
            found.iter().map(|socket| socket.inode).collect::<Vec<_>>(),
            [4711]
        );
        for other in [unix, packet] {
            let mut answer = first();
            let mut looked_up = None;
            assert!(
                !looked(&mut answer, &[other, inet.clone()].concat(), &mut looked_up)
                    .expect("read")
            );
            assert_eq!(looked_up, Some((LISTEN, 4711)));
        }
    }

    /// Verifies: REQ-NETLINK-8. Technique: partition. Oracle: observation.
    /// A part of an answer asked for where the kernel has queued nothing
    /// is an answer that never ended, said with its request's number --
    /// never a wait.
    #[test]
    fn a_part_asked_for_where_nothing_came_is_an_unended_answer() {
        let socket = diagnostics().expect("a socket diagnostics socket");
        let mut buffer = vec![0u8; PART];
        let unended = part(&socket, &mut buffer, 7).expect_err("nothing came");
        assert_eq!(
            unended
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<Error>()),
            Some(&Error::Unended(7))
        );
    }

    #[test]
    fn an_end_is_held_open_where_a_descriptor_holds_it_and_neither_side_has_closed() {
        for state in [1, 2, 4, 5] {
            assert_eq!(open((state, 4711)), Some(4711), "{state}");
        }
        // CLOSE_WAIT, LAST_ACK, TIME_WAIT, CLOSE, LISTEN: the server closed,
        // or both, or no connection.
        for state in [6, 7, 8, 9, 10, 11] {
            assert_eq!(open((state, 4711)), None, "{state}");
        }
        // Orphaned: no descriptor holds it, whatever its state.
        assert_eq!(open((1, 0)), None);
        // A listener is asked for from anywhere of its own family.
        assert_eq!(
            anywhere(SocketAddr::from((Ipv4Addr::LOCALHOST, 80))),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        );
        assert_eq!(
            anywhere(SocketAddr::from((Ipv6Addr::LOCALHOST, 80))),
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        );
    }

    /// Verifies: REQ-NETLINK-3. Technique: scenario. Oracle: observation.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_kernel_says_an_end_is_open_while_its_client_holds_it_and_not_once_its_server_closed_it()
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let server = listener.local_addr().expect("its address");
        let mut diagnostics = Diagnostics::new(server).expect("the kernel's socket diagnostics");
        let mut open = |client: &TcpStream| {
            diagnostics
                .open(client.local_addr().expect("its address"), server)
                .expect("asked")
        };
        // Open, then shut down for sending: still open, as a client that
        // asked and reads the answer holds it.
        let client = TcpStream::connect(server).expect("connected");
        let (accepted, _) = TcpListener::accept(&listener).expect("accepted");
        let inode = open(&client).expect("open");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shut down for sending");
        assert_eq!(open(&client), Some(inode));
        // Closed by the server, its client's end still held: not open.
        let mut closed = TcpStream::connect(server).expect("connected");
        let (by_the_server, _) = TcpListener::accept(&listener).expect("accepted");
        drop(by_the_server);
        assert_eq!(closed.read(&mut [0u8; 1]).expect("the server's end"), 0);
        assert_eq!(open(&closed), None);
        drop(accepted);
        // A connection the kernel has no socket of: none, not a refusal.
        assert_eq!(
            diagnostics
                .open(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), server)
                .expect("asked"),
            None
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_client_s_end_is_no_descriptor_of_this_process_the_moment_its_close_returns() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let server = listener.local_addr().expect("its address");
        let mut diagnostics = Diagnostics::new(server).expect("the kernel's socket diagnostics");
        let mut inode = |client: &TcpStream| {
            diagnostics
                .open(client.local_addr().expect("its address"), server)
                .expect("asked")
                .map(u64::from)
                .expect("open")
        };
        let ours = || descriptors().expect("this process's descriptors");
        // An orderly close, and an answer left unread, as a client that
        // gives a transfer up leaves one -- a reset: either way the
        // descriptor is gone when the close returns, whatever else -- a
        // program another test thread starts, an agent reading /proc --
        // holds the file a moment longer.
        let closed = TcpStream::connect(server).expect("connected");
        let (_first, _) = TcpListener::accept(&listener).expect("accepted");
        let given_up = TcpStream::connect(server).expect("connected");
        let (answering, _) = TcpListener::accept(&listener).expect("accepted");
        (&answering).write_all(b"never read").expect("answered");
        for client in [closed, given_up] {
            let socket = inode(&client);
            assert!(ours().contains(&socket), "held, its descriptor named");
            drop(client);
            assert!(!ours().contains(&socket), "closed, its descriptor gone");
        }
        drop(answering);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn an_end_another_process_still_holds_is_open_with_no_descriptor_of_this_one_naming_it() {
        // What a program started on another thread does until its exec, and
        // an agent reading /proc for the length of its call, held still: a
        // child with a copy of the client's descriptor -- `cat`'s standard
        // output -- which it closes when its input ends.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let server = listener.local_addr().expect("its address");
        let mut diagnostics = Diagnostics::new(server).expect("the kernel's socket diagnostics");
        let client = TcpStream::connect(server).expect("connected");
        let (accepted, _) = TcpListener::accept(&listener).expect("accepted");
        let address = client.local_addr().expect("its address");
        let socket = diagnostics
            .open(address, server)
            .expect("asked")
            .expect("open");
        let mut carrying = crate::run::command("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(OwnedFd::from(client.try_clone().expect("a copy")))
            .spawn()
            .expect("cat runs");
        drop(client);
        // Closed by its client, open by the kernel's word: the client's
        // descriptors alone say which.
        assert_eq!(
            diagnostics.open(address, server).expect("asked"),
            Some(socket)
        );
        assert!(
            !descriptors()
                .expect("this process's")
                .contains(&u64::from(socket))
        );
        // The copy closed, the socket closes: its FIN reaches the server.
        drop(carrying.stdin.take());
        assert!(carrying.wait().expect("cat ends").success());
        let mut reading = Uninterrupted::new(accepted, Timeout::Answer.duration());
        assert_eq!(reading.read(&mut [0u8; 1]).expect("the client's FIN"), 0);
    }

    /// Verifies: REQ-NETLINK-2. Technique: scenario. Oracle: observation.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test kit asks the kernel's socket diagnostics over netlink (ci/raw-datagram-senders.tsv)"
    )]
    fn an_answer_left_from_an_earlier_request_is_read_past_to_this_one_s() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let server = listener.local_addr().expect("its address");
        let client = TcpStream::connect(server).expect("connected");
        let local = client.local_addr().expect("its address");
        let mut diagnostics = Diagnostics::new(server).expect("the kernel's socket diagnostics");
        // A request given up on before its answer was read -- the lookup of
        // a socket the kernel has none of, refused --: answered first, and
        // passed over.
        let given_up = diagnostics.requests.framed(
            diagnostics::Diagnostics::InetRequest(
                lookup(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), server).expect("one family"),
            ),
            NLM_F_ACK,
        );
        atomos_syscall::net::sendto(
            &diagnostics.socket,
            given_up.bytes(),
            &SocketAddrNetlink::new(0, 0),
        )
        .expect("asked");
        assert!(diagnostics.open(local, server).expect("asked").is_some());
        drop(listener);
    }

    /// Verifies: REQ-NETLINK-1. Technique: partition. Oracle: specification.
    /// Ends of two families are no connection's: none is asked for, and
    /// none is open.
    #[test]
    fn ends_of_two_families_name_no_connection() {
        let four = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let six = SocketAddr::from((Ipv6Addr::LOCALHOST, 2));
        assert_eq!(lookup(four, six), None);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let server = listener.local_addr().expect("its address");
        let mut diagnostics = Diagnostics::new(server).expect("the kernel's socket diagnostics");
        assert_eq!(diagnostics.open(server, six).expect("asked"), None);
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: observation.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn diagnostics_are_proven_by_their_listener_and_refused_where_none_listens() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let server = listener.local_addr().expect("its address");
        assert!(Diagnostics::new(server).is_ok());
        // A port bound and never listening, as a kernel without TCP's
        // diagnostics says of every socket: no proof.
        let (_held, refusing) = crate::listening::refusing();
        let refused = Diagnostics::new(SocketAddr::V4(refusing)).expect_err("unproven");
        assert_eq!(
            refused.to_string(),
            format!(
                "the kernel's socket diagnostics do not find {refusing} listening: no TCP \
                 diagnostics (tcp_diag), or nothing listens there"
            )
        );
        // Nor a connection where a listener was named.
        let client = TcpStream::connect(server).expect("connected");
        let local = client.local_addr().expect("its address");
        let (_accepted, _) = TcpListener::accept(&listener).expect("accepted");
        assert!(Diagnostics::new(local).is_err(), "a client's end");
    }
}
