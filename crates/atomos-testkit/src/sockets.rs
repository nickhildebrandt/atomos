// SPDX-License-Identifier: Apache-2.0

//! The sockets the kernel has bound to a port in this process's network
//! namespace, waiting for what comes -- a TCP socket in `LISTEN`, a datagram
//! socket bound and not connected -- as its socket diagnostics list them
//! (`NETLINK_SOCK_DIAG`, `sock_diag(7)`): what [`crate::listening`] proves a
//! server's port by.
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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::listening::Transport;

/// `SOCK_DIAG_BY_FAMILY`: the request, and each socket of the answer.
const BY_FAMILY: u16 = 20;
/// `NLMSG_NOOP`, passed over.
const NOTHING: u16 = 1;
/// `NLMSG_ERROR`: a request refused.
const FAILED: u16 = 2;
/// `NLMSG_DONE`: the end of a dump, with its status.
const DONE: u16 = 3;
/// `NLM_F_REQUEST | NLM_F_DUMP` (`NLM_F_ROOT | NLM_F_MATCH`).
const DUMP: u16 = 0x0001 | 0x0300;
/// `AF_INET` and `AF_INET6`.
const INET: u8 = 2;
const INET6: u8 = 10;
/// `IPPROTO_TCP` and `IPPROTO_UDP`.
const TCP: u8 = 6;
const UDP: u8 = 17;
/// The states asked for, a bit each: `TCP_LISTEN` (10), and `TCP_CLOSE`
/// (7), which the kernel gives a datagram socket that is not connected.
const LISTENING: u32 = 1 << 10;
const UNCONNECTED: u32 = 1 << 7;
/// The length of `nlmsghdr`, and of a request: the header and
/// `inet_diag_req_v2`'s 56 bytes.
const HEADER: usize = 16;
const REQUEST_LENGTH: u32 = 72;
/// The length of `inet_diag_msg`, and where in it the family, the local
/// port, the local address and the inode are: `idiag_family` first, then
/// the state, the timer and the retransmits, `inet_diag_sockid` --
/// `idiag_sport`, `idiag_dport`, `idiag_src` -- and after its 48 bytes four
/// words of expiry, queues and owner.
const SOCKET: usize = 72;
const FAMILY: usize = 0;
const PORT: usize = 4;
const ADDRESS: usize = 8;
const INODE: usize = 68;
/// `INET_DIAG_SKV6ONLY`: a byte, whether an IPv6 socket is `IPV6_V6ONLY`.
const V6ONLY: u16 = 11;
/// The type bits of an attribute's kind (`NLA_TYPE_MASK`): the two above
/// them say nesting and byte order.
const KIND: u16 = 0x3fff;
/// `INET_DIAG_NOCOOKIE`: no one socket asked for.
const NO_COOKIE: [u8; 8] = [0xff; 8];
/// Room for one part of a dump: the kernel makes none longer than 32 KiB
/// (`netlink_dump`); one longer than this is said as cut.
const PART: usize = 64 * 1024;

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

/// What came from the kernel that is no answer to the dump.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// A message shorter than it says it is, or than its kind is.
    #[error("a socket diagnostics message cut short")]
    Cut,
    /// The kernel refused the dump, with this error number: a kernel
    /// without the transport's diagnostics, or a sandbox that forbids them.
    #[error("the kernel refused the socket diagnostics dump: errno {0}")]
    Refused(i32),
    /// A message of a kind no dump is answered with.
    #[error("a socket diagnostics answer of kind {0}, which no dump is answered with")]
    Unexpected(u16),
    /// A socket of a family the dump did not ask for.
    #[error("a socket diagnostics answer of address family {0}")]
    Family(u8),
    /// Nothing more came, and the dump had not ended.
    #[error("socket diagnostics dump {0} ended without its end")]
    Unended(u32),
}

/// The sockets of `transport` bound to `port` in this process's network
/// namespace that wait for what comes (the module's words): of IPv4 and of
/// IPv6, each listed once.
///
/// # Errors
///
/// What the kernel said -- a sandbox that refuses the netlink socket -- or
/// [`Unread`], made an I/O error: a refusal of the dump, or an answer that
/// is none.
pub fn bound(transport: Transport, port: u16) -> std::io::Result<Vec<Socket>> {
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(rustix::net::netlink::SOCK_DIAG),
    )?;
    rustix::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    let mut buffer = vec![0u8; PART];
    let mut found = Vec::new();
    for (sequence, family) in [(1, INET), (2, INET6)] {
        dumped(
            &socket,
            &request(sequence, family, transport, port),
            &mut buffer,
            &mut found,
        )?;
    }
    Ok(found)
}

/// The sockets the dump `asked` lists, added to `found`: every part of the
/// answer read, as the kernel makes it, until its end.
fn dumped(
    socket: &OwnedFd,
    asked: &[u8],
    buffer: &mut [u8],
    found: &mut Vec<Socket>,
) -> std::io::Result<()> {
    rustix::net::sendto(
        socket,
        asked,
        SendFlags::empty(),
        &SocketAddrNetlink::new(0, 0),
    )?;
    let sequence = u32::from_ne_bytes([asked[8], asked[9], asked[10], asked[11]]);
    loop {
        let received = received(
            rustix::net::recv(socket, &mut *buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC)
                .map(|(_, length)| length),
            sequence,
        )?;
        let part = buffer
            .get(..received)
            .ok_or_else(|| std::io::Error::other(Unread::Cut))?;
        if read(part, sequence, found).map_err(std::io::Error::other)? {
            return Ok(());
        }
    }
}

/// The length of the part of dump `sequence` a `recv` took -- its whole
/// length, which may be more than the room it was given; [`Unread::Unended`]
/// where nothing had come, as the kernel queues each part before the call
/// that asks for it returns.
fn received(taken: rustix::io::Result<usize>, sequence: u32) -> std::io::Result<usize> {
    match taken {
        Ok(length) => Ok(length),
        Err(rustix::io::Errno::AGAIN) => Err(std::io::Error::other(Unread::Unended(sequence))),
        Err(error) => Err(error.into()),
    }
}

/// The dump of the sockets of `transport` and of the family `family` bound
/// to `port`, in the states that wait for what comes: an `nlmsghdr`, then
/// `inet_diag_req_v2` naming the port in network order, as the kernel
/// compares it, and no address, interface or cookie.
fn request(sequence: u32, family: u8, transport: Transport, port: u16) -> Vec<u8> {
    let (protocol, states) = match transport {
        Transport::Tcp => (TCP, LISTENING),
        Transport::Udp => (UDP, UNCONNECTED),
    };
    let mut request = Vec::with_capacity(REQUEST_LENGTH as usize);
    request.extend_from_slice(&REQUEST_LENGTH.to_ne_bytes());
    request.extend_from_slice(&BY_FAMILY.to_ne_bytes());
    request.extend_from_slice(&DUMP.to_ne_bytes());
    request.extend_from_slice(&sequence.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&[family, protocol, 0, 0]);
    request.extend_from_slice(&states.to_ne_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&[0u8; 2 + 16 + 16 + 4]);
    request.extend_from_slice(&NO_COOKIE);
    request
}

/// One part of the kernel's answer to dump `sequence`, its sockets added to
/// `found`; whether the dump has ended. A message of another request is
/// passed over.
///
/// # Errors
///
/// [`Unread`]: a message cut short, of a kind or family no dump is
/// answered with, or the kernel's refusal -- an error, or an end that
/// carries one.
pub fn read(messages: &[u8], sequence: u32, found: &mut Vec<Socket>) -> Result<bool, Unread> {
    let mut rest = messages;
    while !rest.is_empty() {
        let header = rest.get(..HEADER).ok_or(Unread::Cut)?;
        let length =
            usize::try_from(u32::from_ne_bytes(word(header, 0)?)).map_err(|_| Unread::Cut)?;
        let message = rest
            .get(..length)
            .filter(|_| length >= HEADER)
            .ok_or(Unread::Cut)?;
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        if u32::from_ne_bytes(word(message, 8)?) != sequence {
            continue;
        }
        let body = &message[HEADER..];
        match u16::from_ne_bytes([message[4], message[5]]) {
            BY_FAMILY => found.push(socket(body)?),
            NOTHING => {}
            FAILED | DONE => {
                // `NLMSG_ERROR`'s error, and the status an end carries:
                // nought, or the negated number of what failed.
                return match i32::from_ne_bytes(word(body, 0)?) {
                    0 => Ok(true),
                    status => Err(Unread::Refused(status.saturating_neg())),
                };
            }
            kind => return Err(Unread::Unexpected(kind)),
        }
    }
    Ok(false)
}

/// The socket an `inet_diag_msg` and its attributes describe.
fn socket(body: &[u8]) -> Result<Socket, Unread> {
    let fixed = body.get(..SOCKET).ok_or(Unread::Cut)?;
    let address = match fixed[FAMILY] {
        INET => IpAddr::V4(Ipv4Addr::from(word(fixed, ADDRESS)?)),
        INET6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&fixed[ADDRESS..ADDRESS + 16]);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        family => return Err(Unread::Family(family)),
    };
    let mut v6only = false;
    let mut attributes = &body[SOCKET..];
    while !attributes.is_empty() {
        let length = usize::from(u16::from_ne_bytes([
            *attributes.first().ok_or(Unread::Cut)?,
            *attributes.get(1).ok_or(Unread::Cut)?,
        ]));
        let attribute = attributes
            .get(..length)
            .filter(|_| length >= 4)
            .ok_or(Unread::Cut)?;
        if u16::from_ne_bytes([attribute[2], attribute[3]]) & KIND == V6ONLY {
            // Said of an IPv6 socket alone: an IPv4 socket takes no IPv6.
            let flag = *attribute.get(4).ok_or(Unread::Cut)?;
            v6only = address.is_ipv6() && flag != 0;
        }
        attributes = attributes
            .get(length.next_multiple_of(4)..)
            .unwrap_or_default();
    }
    Ok(Socket {
        address,
        port: u16::from_be_bytes([fixed[PORT], fixed[PORT + 1]]),
        v6only,
        inode: u64::from(u32::from_ne_bytes(word(fixed, INODE)?)),
    })
}

/// The four bytes of `bytes` from `at`.
fn word(bytes: &[u8], at: usize) -> Result<[u8; 4], Unread> {
    bytes
        .get(at..at + 4)
        .and_then(|word| <[u8; 4]>::try_from(word).ok())
        .ok_or(Unread::Cut)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};

    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};

    use super::{
        BY_FAMILY, DONE, FAILED, INET, INET6, NOTHING, SOCKET, Socket, Unread, V6ONLY, bound,
        dumped, read, received, request,
    };
    use crate::listening::Transport;

    /// A netlink message of `kind` for request `sequence`, `body` after its
    /// header, padded to four bytes as the kernel pads it.
    fn message(kind: u16, sequence: u32, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(16 + body.len()).expect("short");
        let mut message = Vec::new();
        message.extend_from_slice(&length.to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&0x0002u16.to_ne_bytes());
        message.extend_from_slice(&sequence.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(body);
        message.resize(message.len().next_multiple_of(4), 0);
        message
    }

    /// An `inet_diag_msg` of a socket of `family` at `address` (its bytes),
    /// port `port`, inode `inode`, with `attributes` after it.
    fn described(family: u8, address: &[u8], port: u16, inode: u32, attributes: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; SOCKET];
        body[0] = family;
        body[1] = 10;
        body[4..6].copy_from_slice(&port.to_be_bytes());
        body[8..8 + address.len()].copy_from_slice(address);
        body[68..72].copy_from_slice(&inode.to_ne_bytes());
        body.extend_from_slice(attributes);
        body
    }

    /// An attribute of `kind` holding `value`, padded.
    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let length = u16::try_from(4 + value.len()).expect("short");
        let mut attribute = Vec::new();
        attribute.extend_from_slice(&length.to_ne_bytes());
        attribute.extend_from_slice(&kind.to_ne_bytes());
        attribute.extend_from_slice(value);
        attribute.resize(attribute.len().next_multiple_of(4), 0);
        attribute
    }

    #[test]
    fn a_dump_asks_for_one_port_of_one_transport_in_the_states_that_wait() {
        let asked = request(7, INET6, Transport::Udp, 0x1234);
        assert_eq!(asked.len(), 72);
        assert_eq!(asked[..4], 72u32.to_ne_bytes(), "its length");
        assert_eq!(asked[4..6], 20u16.to_ne_bytes(), "SOCK_DIAG_BY_FAMILY");
        assert_eq!(asked[6..8], 0x0301u16.to_ne_bytes(), "a request, a dump");
        assert_eq!(asked[8..12], 7u32.to_ne_bytes(), "its sequence");
        assert_eq!(asked[16..20], [10, 17, 0, 0], "AF_INET6, UDP, no extension");
        assert_eq!(asked[20..24], (1u32 << 7).to_ne_bytes(), "unconnected");
        assert_eq!(
            asked[24..28],
            [0x12, 0x34, 0, 0],
            "the port, in network order"
        );
        assert_eq!(asked[28..64], [0u8; 36], "no address, no interface");
        assert_eq!(asked[64..72], [0xff; 8], "no cookie");
        let listening = request(8, INET, Transport::Tcp, 80);
        assert_eq!(listening[16..20], [2, 6, 0, 0], "AF_INET, TCP");
        assert_eq!(listening[20..24], (1u32 << 10).to_ne_bytes(), "listening");
    }

    #[test]
    fn a_dump_is_read_socket_by_socket_to_its_end() {
        let v6only = attribute(V6ONLY, &[1]);
        // A nested flag on a kind is no other kind; an attribute of another
        // kind is passed over.
        let marked = attribute(V6ONLY | 0x8000, &[0]);
        let other = attribute(8, &[0, 0, 0, 0]);
        let mut part = message(
            BY_FAMILY,
            3,
            &described(INET, &[127, 0, 0, 1], 8080, 4711, &[]),
        );
        part.extend(message(
            BY_FAMILY,
            3,
            &described(
                INET6,
                &Ipv6Addr::UNSPECIFIED.octets(),
                8080,
                4712,
                &[other, v6only].concat(),
            ),
        ));
        part.extend(message(NOTHING, 3, &[]));
        // An IPv4 socket said IPv6's alone is none.
        part.extend(message(
            BY_FAMILY,
            3,
            &described(INET, &[0, 0, 0, 0], 8080, 4714, &attribute(V6ONLY, &[1])),
        ));
        // Another request's answer, passed over.
        part.extend(message(
            BY_FAMILY,
            9,
            &described(INET, &[10, 0, 0, 1], 1, 1, &[]),
        ));
        part.extend(message(
            BY_FAMILY,
            3,
            &described(INET6, &Ipv6Addr::LOCALHOST.octets(), 8080, 4713, &marked),
        ));
        let mut found = Vec::new();
        assert_eq!(read(&part, 3, &mut found), Ok(false), "no end yet");
        assert_eq!(
            found,
            [
                Socket {
                    address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: 8080,
                    v6only: false,
                    inode: 4711
                },
                Socket {
                    address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    port: 8080,
                    v6only: true,
                    inode: 4712
                },
                Socket {
                    address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    port: 8080,
                    v6only: false,
                    inode: 4714
                },
                Socket {
                    address: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    port: 8080,
                    v6only: false,
                    inode: 4713
                },
            ]
        );
        assert_eq!(
            read(&message(DONE, 3, &0i32.to_ne_bytes()), 3, &mut found),
            Ok(true)
        );
        assert_eq!(read(&[], 3, &mut found), Ok(false), "nothing, no end");
    }

    #[test]
    fn a_refusal_a_cut_and_what_no_dump_is_answered_with_are_said() {
        let mut found = Vec::new();
        let mut said = |messages: &[u8]| read(messages, 3, &mut found);
        assert_eq!(
            said(&message(FAILED, 3, &(-2i32).to_ne_bytes())),
            Err(Unread::Refused(2))
        );
        assert_eq!(
            said(&message(DONE, 3, &(-13i32).to_ne_bytes())),
            Err(Unread::Refused(13))
        );
        assert_eq!(said(&message(FAILED, 3, &[])), Err(Unread::Cut), "no error");
        assert_eq!(said(&message(16, 3, &[])), Err(Unread::Unexpected(16)));
        assert_eq!(
            said(&message(BY_FAMILY, 3, &described(1, &[], 1, 1, &[]))),
            Err(Unread::Family(1))
        );
        let whole = message(BY_FAMILY, 3, &described(INET, &[127, 0, 0, 1], 1, 1, &[]));
        for cut in [&whole[..10], &whole[..40]] {
            assert_eq!(said(cut), Err(Unread::Cut), "{}", cut.len());
        }
        // A length below a header's, and a socket shorter than its kind.
        let mut short = whole.clone();
        short[..4].copy_from_slice(&8u32.to_ne_bytes());
        assert_eq!(said(&short), Err(Unread::Cut));
        assert_eq!(said(&message(BY_FAMILY, 3, &[0; 40])), Err(Unread::Cut));
        // Attributes cut: a length alone, a length below a header's, one
        // longer than what is left, and a flag without its byte.
        for attributes in [
            vec![8u8],
            vec![2, 0, 11, 0],
            vec![12, 0, 11, 0, 1, 0, 0, 0],
            vec![4, 0, 11, 0],
        ] {
            let socket = described(INET, &[127, 0, 0, 1], 1, 1, &attributes);
            assert_eq!(
                said(&message(BY_FAMILY, 3, &socket)),
                Err(Unread::Cut),
                "{attributes:?}"
            );
        }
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

    #[test]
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
        let (_accepted, _) = listener.accept().expect("accepted");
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
        socket.connect((Ipv4Addr::LOCALHOST, 9)).expect("connected");
        assert_eq!(at_loopback(Transport::Udp, datagrams), []);
        // An IPv6 wildcard of either kind, said so.
        for v6only in [true, false] {
            let six = rustix::net::socket_with(
                AddressFamily::INET6,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("a socket");
            sockopt::set_ipv6_v6only(&six, v6only).expect("IPV6_V6ONLY");
            rustix::net::bind(
                &six,
                &std::net::SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            )
            .expect("bound");
            let port = rustix::net::getsockname(&six)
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

    #[test]
    fn a_dump_refused_unended_or_longer_than_its_room_is_said() {
        let netlink = || {
            let socket = rustix::net::socket_with(
                AddressFamily::NETLINK,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                Some(rustix::net::netlink::SOCK_DIAG),
            )
            .expect("a netlink socket");
            rustix::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
            socket
        };
        let unread = |result: std::io::Result<()>| {
            result
                .expect_err("no answer")
                .into_inner()
                .and_then(|error| error.downcast::<Unread>().ok())
                .map(|unread| *unread)
        };
        let mut buffer = vec![0u8; super::PART];
        let mut found = Vec::new();
        // A family the diagnostics have no handler for: AF_UNSPEC.
        let mut asked = request(1, INET, Transport::Tcp, 1);
        asked[16] = 0;
        let refused = unread(dumped(&netlink(), &asked, &mut buffer, &mut found));
        assert!(matches!(refused, Some(Unread::Refused(_))), "{refused:?}");
        // A message the kernel answers nothing to: no end comes.
        let mut noop = message(NOTHING, 5, &[]);
        noop[6..8].copy_from_slice(&1u16.to_ne_bytes());
        assert_eq!(
            unread(dumped(&netlink(), &noop, &mut buffer, &mut found)),
            Some(Unread::Unended(5))
        );
        // An answer longer than the room for it.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let mut room = [0u8; 32];
        assert_eq!(
            unread(dumped(
                &netlink(),
                &request(2, INET, Transport::Tcp, port),
                &mut room,
                &mut found
            )),
            Some(Unread::Cut)
        );
    }

    #[test]
    fn a_receive_is_its_length_nothing_come_is_an_unended_dump_and_a_failure_is_said() {
        assert_eq!(received(Ok(88), 4).expect("a length"), 88);
        let unended = received(Err(rustix::io::Errno::AGAIN), 4).expect_err("nothing came");
        assert_eq!(
            unended
                .into_inner()
                .and_then(|error| error.downcast::<Unread>().ok())
                .map(|unread| *unread),
            Some(Unread::Unended(4))
        );
        let failed = received(Err(rustix::io::Errno::BADF), 4).expect_err("no socket");
        assert_eq!(
            failed.raw_os_error(),
            Some(rustix::io::Errno::BADF.raw_os_error())
        );
    }
}
