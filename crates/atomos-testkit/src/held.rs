// SPDX-License-Identifier: Apache-2.0

//! Whether the client's end of a TCP connection is held open, as the
//! kernel's socket diagnostics (`NETLINK_SOCK_DIAG`, `sock_diag(7)`) and the
//! client's own descriptors say at the moment they are asked: what a server
//! counts the connections its clients hold open at once by.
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
//! ports (`SOCK_DIAG_BY_FAMILY` without `NLM_F_DUMP`): no table read a page
//! at a time, which may skip a row or show one twice while sockets come and
//! go (the reading of [`crate::listening`]). A socket is open where a file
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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;

use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};

/// `SOCK_DIAG_BY_FAMILY`: the request, and its answer.
const BY_FAMILY: u16 = 20;
/// `NLMSG_ERROR`: a request refused, or a socket not found.
const FAILED: u16 = 2;
/// `NLM_F_REQUEST`: an exact lookup, no dump.
const REQUEST: u16 = 0x0001;
/// `AF_INET` and `AF_INET6`.
const INET: u8 = 2;
const INET6: u8 = 10;
/// `IPPROTO_TCP`.
const TCP: u8 = 6;
/// The length of `nlmsghdr`, and of a request: the header and
/// `inet_diag_req_v2`'s 56 bytes.
const HEADER: usize = 16;
const REQUEST_LENGTH: u32 = 72;
/// Where `inet_diag_msg` holds the socket's state and its inode, after the
/// header: `idiag_state` the second byte, `idiag_inode` after the family,
/// the state, the timer, the retransmits, the 48 bytes of `inet_diag_sockid`
/// and four words of expiry, queues and owner.
const STATE: usize = HEADER + 1;
const INODE: usize = HEADER + 68;
/// `INET_DIAG_NOCOOKIE`: the socket asked for by its addresses alone.
const NO_COOKIE: [u8; 8] = [0xff; 8];
/// `ENOENT`: the kernel has no such socket.
const NOT_FOUND: i32 = 2;
/// Room for the answer to one lookup: `inet_diag_msg` and the few small
/// attributes the kernel adds unasked (its shutdown, socket options and
/// control group); a page holds it many times over, and one cut short is
/// said as [`Undiagnosed::Cut`].
const ANSWER: usize = 4096;

/// The states of an end that neither side has closed: `ESTABLISHED`,
/// `SYN_SENT`, `FIN_WAIT1` and `FIN_WAIT2` -- the last two, with a
/// descriptor still holding the socket, an end that shut down its sending
/// and still reads.
const OPEN: [u8; 4] = [1, 2, 4, 5];
/// `TCP_LISTEN`.
const LISTEN: u8 = 10;

/// What the kernel answered that is no answer to the lookup.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undiagnosed {
    /// A message shorter than it says it is, or than its kind is.
    #[error("a socket diagnostics message cut short")]
    Cut,
    /// The kernel refused the request, with this error number.
    #[error("the kernel refused the socket diagnostics request: errno {0}")]
    Refused(i32),
    /// No answer to the request among what came.
    #[error("no answer to socket diagnostics request {0}")]
    Unanswered(u32),
    /// The listener the diagnostics were proven by is not found listening:
    /// a kernel without TCP's diagnostics, or no listener there.
    #[error(
        "the kernel's socket diagnostics do not find {0} listening: no TCP diagnostics \
         (tcp_diag), or nothing listens there"
    )]
    Unproven(SocketAddr),
}

/// The kernel's socket diagnostics, asked one connection at a time.
///
/// Nothing is waited for: the kernel answers a request to its own netlink
/// socket within the `sendto` that sends it (`netlink_unicast` runs the
/// handler in the sender's context and queues the answer before it
/// returns), so the answer is read without blocking -- no timeout to set,
/// no signal to wait through (CONTRIBUTING.md §5d rule 38).
#[derive(Debug)]
pub struct Diagnostics {
    socket: OwnedFd,
    sequence: u32,
    buffer: Vec<u8>,
}

impl Diagnostics {
    /// A socket to ask the kernel over, closed on `exec`, proven to answer
    /// by finding `listener` -- the server's own -- listening.
    ///
    /// # Errors
    ///
    /// What the kernel said: a sandbox that refuses the socket, or
    /// [`Undiagnosed::Unproven`] where the listener is not found.
    pub fn new(listener: SocketAddr) -> Result<Self, std::io::Error> {
        let socket = atomos_syscall::net::netlink::socket(
            atomos_syscall::net::netlink::SOCK_DIAG,
            Waiting::Blocks,
        )?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
        let mut diagnostics = Self {
            socket,
            sequence: 0,
            buffer: vec![0u8; ANSWER],
        };
        match diagnostics.found(listener, anywhere(listener))? {
            Some((LISTEN, _)) => Ok(diagnostics),
            _ => Err(std::io::Error::other(Undiagnosed::Unproven(listener))),
        }
    }

    /// The inode of the TCP socket at `local` connected to `remote`, where
    /// it is open (the module's words); none where it is not. Open is the
    /// socket's: whether its client still holds it, its descriptors say
    /// ([`descriptors`]).
    ///
    /// # Errors
    ///
    /// What the kernel said, or [`Undiagnosed`] for an answer that is none.
    pub fn open(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<u32>, std::io::Error> {
        Ok(self.found(local, remote)?.and_then(open))
    }

    /// The state and the inode of the TCP socket at `local` connected to
    /// `remote`, or bound there and listening where `remote` is the
    /// unspecified address: none where the kernel has no such socket.
    fn found(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<(u8, u32)>, std::io::Error> {
        self.sequence = self.sequence.wrapping_add(1);
        let sequence = self.sequence;
        atomos_syscall::net::sendto(
            &self.socket,
            &request(sequence, local, remote),
            &SocketAddrNetlink::new(0, 0),
        )?;
        // An answer to an earlier request, given up on, may come first: read
        // until this one's, every one there already.
        loop {
            let (received, _) =
                atomos_syscall::net::recv(&self.socket, &mut self.buffer, RecvFlags::DONTWAIT)?;
            match answered(&self.buffer[..received], sequence) {
                Err(Undiagnosed::Unanswered(_)) => {}
                answer => return answer.map_err(std::io::Error::other),
            }
        }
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
fn anywhere(listener: SocketAddr) -> SocketAddr {
    let address = match listener.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    SocketAddr::new(address, 0)
}

/// The exact lookup of the TCP socket at `local` connected to `remote`: an
/// `nlmsghdr`, then `inet_diag_req_v2` naming every state, no extension and
/// no cookie. The ports are in network order, the addresses as their bytes,
/// an IPv4 address in the first of four words.
fn request(sequence: u32, local: SocketAddr, remote: SocketAddr) -> Vec<u8> {
    let family = if local.is_ipv4() { INET } else { INET6 };
    let mut request = Vec::new();
    request.extend_from_slice(&REQUEST_LENGTH.to_ne_bytes());
    request.extend_from_slice(&BY_FAMILY.to_ne_bytes());
    request.extend_from_slice(&REQUEST.to_ne_bytes());
    request.extend_from_slice(&sequence.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&[family, TCP, 0, 0]);
    request.extend_from_slice(&u32::MAX.to_ne_bytes());
    request.extend_from_slice(&local.port().to_be_bytes());
    request.extend_from_slice(&remote.port().to_be_bytes());
    for address in [local, remote] {
        let mut word = [0u8; 16];
        match address {
            SocketAddr::V4(address) => word[..4].copy_from_slice(&address.ip().octets()),
            SocketAddr::V6(address) => word = address.ip().octets(),
        }
        request.extend_from_slice(&word);
    }
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&NO_COOKIE);
    request
}

/// The answer to request `sequence` in one read of netlink messages: the
/// socket's state and inode, none where the kernel has no such socket.
///
/// # Errors
///
/// [`Undiagnosed`]: what the kernel answered instead, or no answer to this
/// request among the messages.
fn answered(messages: &[u8], sequence: u32) -> Result<Option<(u8, u32)>, Undiagnosed> {
    let mut at = 0;
    while at + HEADER <= messages.len() {
        let word = |from: usize| {
            messages
                .get(from..from + 4)
                .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                .ok_or(Undiagnosed::Cut)
        };
        let length = u32::from_ne_bytes(word(at)?) as usize;
        let kind = u16::from_ne_bytes([messages[at + 4], messages[at + 5]]);
        if length < HEADER || at + length > messages.len() {
            return Err(Undiagnosed::Cut);
        }
        let message = &messages[at..at + length];
        if u32::from_ne_bytes(word(at + 8)?) == sequence {
            return match kind {
                BY_FAMILY if message.len() >= INODE + 4 => Ok(Some((
                    message[STATE],
                    u32::from_ne_bytes(word(at + INODE)?),
                ))),
                FAILED if message.len() >= HEADER + 4 => {
                    match i32::from_ne_bytes(word(at + HEADER)?).saturating_neg() {
                        NOT_FOUND => Ok(None),
                        errno => Err(Undiagnosed::Refused(errno)),
                    }
                }
                _ => Err(Undiagnosed::Cut),
            };
        }
        at += length.next_multiple_of(4);
    }
    Err(Undiagnosed::Unanswered(sequence))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
    use std::os::fd::OwnedFd;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_syscall::net::netlink::SocketAddrNetlink;

    use super::{
        Diagnostics, INODE, STATE, Undiagnosed, answered, anywhere, descriptors, open, request,
    };
    use crate::timeout::Timeout;

    /// An answer to request `sequence`: `inet_diag_msg` of a socket in
    /// `state` with `inode`, its other fields nought.
    fn found(sequence: u32, state: u8, inode: u32) -> Vec<u8> {
        let mut message = vec![0u8; INODE + 4 + 8];
        let length = u32::try_from(message.len()).expect("short");
        message[..4].copy_from_slice(&length.to_ne_bytes());
        message[4..6].copy_from_slice(&20u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message[STATE] = state;
        message[INODE..INODE + 4].copy_from_slice(&inode.to_ne_bytes());
        message
    }

    /// The kernel's refusal of request `sequence`, with `errno`.
    fn refused(sequence: u32, errno: i32) -> Vec<u8> {
        let mut message = vec![0u8; 36];
        message[..4].copy_from_slice(&36u32.to_ne_bytes());
        message[4..6].copy_from_slice(&2u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message[16..20].copy_from_slice(&(-errno).to_ne_bytes());
        message
    }

    #[test]
    fn a_request_names_one_socket_by_its_ports_and_addresses_in_network_order() {
        let asked = request(
            7,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0x1234)),
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 80)),
        );
        assert_eq!(asked.len(), 72);
        assert_eq!(asked[..4], 72u32.to_ne_bytes(), "its length");
        assert_eq!(asked[4..6], 20u16.to_ne_bytes(), "SOCK_DIAG_BY_FAMILY");
        assert_eq!(asked[6..8], 1u16.to_ne_bytes(), "a request, no dump");
        assert_eq!(asked[8..12], 7u32.to_ne_bytes(), "its sequence");
        assert_eq!(asked[16..20], [2, 6, 0, 0], "AF_INET, TCP");
        assert_eq!(asked[20..24], [0xff; 4], "in any state");
        assert_eq!(asked[24..28], [0x12, 0x34, 0, 80], "the ports");
        assert_eq!(
            asked[28..44],
            [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(asked[44..48], [10, 0, 0, 2]);
        assert_eq!(asked[64..72], [0xff; 8], "no cookie");
        let six = request(
            8,
            SocketAddr::from((Ipv6Addr::LOCALHOST, 443)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 8443)),
        );
        assert_eq!(six[16], 10, "AF_INET6");
        assert_eq!(six[28..44], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(six[44..60], Ipv6Addr::LOCALHOST.octets());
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
    }

    #[test]
    fn an_answer_is_the_socket_s_state_and_inode_none_where_it_is_gone() {
        assert_eq!(answered(&found(3, 8, 4711), 3), Ok(Some((8, 4711))));
        assert_eq!(answered(&refused(3, 2), 3), Ok(None));
        assert_eq!(answered(&refused(3, 1), 3), Err(Undiagnosed::Refused(1)));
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

    #[test]
    fn an_answer_to_another_request_is_passed_over_and_one_cut_short_is_said() {
        let mut both = found(2, 1, 1);
        both.extend(found(3, 1, 9));
        assert_eq!(
            answered(&both, 3),
            Ok(Some((1, 9))),
            "the earlier one passed over"
        );
        assert_eq!(
            answered(&found(2, 1, 1), 3),
            Err(Undiagnosed::Unanswered(3))
        );
        assert_eq!(answered(&[], 3), Err(Undiagnosed::Unanswered(3)));
        // Longer than what came, shorter than a header, shorter than its
        // kind, or of no kind an answer has.
        let mut long = found(3, 1, 9);
        long[..4].copy_from_slice(&999u32.to_ne_bytes());
        let mut short = found(3, 1, 9);
        short[..4].copy_from_slice(&8u32.to_ne_bytes());
        let mut truncated = found(3, 1, 9);
        truncated.truncate(INODE);
        truncated[..4].copy_from_slice(&u32::try_from(INODE).expect("short").to_ne_bytes());
        let mut unknown = found(3, 1, 9);
        unknown[4..6].copy_from_slice(&3u16.to_ne_bytes());
        let mut refusal = refused(3, 2);
        refusal.truncate(16);
        refusal[..4].copy_from_slice(&16u32.to_ne_bytes());
        for message in [long, short, truncated, unknown, refusal] {
            assert_eq!(answered(&message, 3), Err(Undiagnosed::Cut), "{message:?}");
        }
        assert_eq!(
            Undiagnosed::Refused(1).to_string(),
            "the kernel refused the socket diagnostics request: errno 1"
        );
    }

    #[test]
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
        let (accepted, _) = listener.accept().expect("accepted");
        let inode = open(&client).expect("open");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shut down for sending");
        assert_eq!(open(&client), Some(inode));
        // Closed by the server, its client's end still held: not open.
        let mut closed = TcpStream::connect(server).expect("connected");
        let (by_the_server, _) = listener.accept().expect("accepted");
        drop(by_the_server);
        assert_eq!(closed.read(&mut [0u8; 1]).expect("the server's end"), 0);
        assert_eq!(open(&closed), None);
        drop(accepted);
    }

    #[test]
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
        let (_first, _) = listener.accept().expect("accepted");
        let given_up = TcpStream::connect(server).expect("connected");
        let (answering, _) = listener.accept().expect("accepted");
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
    fn an_end_another_process_still_holds_is_open_with_no_descriptor_of_this_one_naming_it() {
        // What a program started on another thread does until its exec, and
        // an agent reading /proc for the length of its call, held still: a
        // child with a copy of the client's descriptor -- `cat`'s standard
        // output -- which it closes when its input ends.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let server = listener.local_addr().expect("its address");
        let mut diagnostics = Diagnostics::new(server).expect("the kernel's socket diagnostics");
        let client = TcpStream::connect(server).expect("connected");
        let (accepted, _) = listener.accept().expect("accepted");
        let address = client.local_addr().expect("its address");
        let socket = diagnostics
            .open(address, server)
            .expect("asked")
            .expect("open");
        let mut carrying = std::process::Command::new("/bin/cat")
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

    #[test]
    fn an_answer_left_from_an_earlier_request_is_read_past_to_this_one_s() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let server = listener.local_addr().expect("its address");
        let client = TcpStream::connect(server).expect("connected");
        let local = client.local_addr().expect("its address");
        let mut diagnostics = Diagnostics::new(server).expect("the kernel's socket diagnostics");
        // A request given up on before its answer was read: answered
        // first, and passed over.
        atomos_syscall::net::sendto(
            &diagnostics.socket,
            &request(4711, local, server),
            &SocketAddrNetlink::new(0, 0),
        )
        .expect("asked");
        assert!(diagnostics.open(local, server).expect("asked").is_some());
        assert_eq!(diagnostics.sequence, 2, "the listener's, then this one");
        drop(listener);
    }

    #[test]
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
        let (_accepted, _) = listener.accept().expect("accepted");
        assert!(Diagnostics::new(local).is_err(), "a client's end");
    }
}
