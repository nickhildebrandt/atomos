// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/net/send_recv.rs`,
//! `src/net/send_recv/msg.rs`; its control data held as bytes and read by safe
//! code is atomos's own (decision 0125).
//!
//! A message sent and received with descriptors beside it: `sendmsg(2)` and
//! `recvmsg(2)`, and the `SCM_RIGHTS` of unix(7) -- how a process hands an
//! open file to another over a Unix socket.
//!
//! The control data a descriptor travels in is held as the bytes the kernel
//! reads and writes (`cmsg(3)`): a header of the length, the level and the
//! type, then the data, each message padded to the size of a `size_t`. It
//! is written and read here, field by field, by safe code; the one call
//! that makes the received numbers owned descriptors is in `raw`, which
//! owns each once.
//!
//! Every descriptor received is closed when the process executes a program
//! (`MSG_CMSG_CLOEXEC`), as every descriptor this crate makes is.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use super::{LONGEST, RecvFlags, SocketAddrAny, SocketAddress};
use crate::malformed::field;
use crate::raw;
use crate::time::Timespec;

/// The most descriptors one message carries (`SCM_MAX_FD`): the kernel
/// refuses a message with more ([`Errno::INVAL`]).
pub const MAX_DESCRIPTORS: usize = 253;

bitflags! {
    /// `MSG_*` of a send.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SendFlags: u32 {
        /// `MSG_DONTWAIT`: this send does not wait for room.
        const DONTWAIT = libc::MSG_DONTWAIT.cast_unsigned();
        /// `MSG_NOSIGNAL`: a stream whose other end is gone answers
        /// `EPIPE` alone, with no `SIGPIPE`.
        const NOSIGNAL = libc::MSG_NOSIGNAL.cast_unsigned();
    }
}

/// What one [`recvmsg`] received.
#[derive(Debug)]
pub struct Received {
    /// How many bytes were put in the buffer: at most its length.
    pub length: usize,
    /// The count `recvmsg(2)` returned. With [`RecvFlags::TRUNC`], on a
    /// datagram or a record socket, it is the whole datagram's or record's
    /// length, more than [`length`](Self::length) where the buffer could not
    /// hold it (recv(2), `MSG_TRUNC`); otherwise it is `length`. The pair is
    /// the one [`recv`](super::recv) and [`recvfrom`](super::recvfrom)
    /// return.
    pub full_length: usize,
    /// Whether the datagram or record was longer than the buffer, the rest
    /// of it not put there -- discarded, unless the receive peeked
    /// (`MSG_TRUNC` in the flags the kernel returned, recvmsg(2)). Said
    /// with [`RecvFlags::TRUNC`] or without it.
    pub data_cut: bool,
    /// The address it came from, where the socket's family has one.
    pub from: Option<SocketAddrAny>,
    /// The moment the kernel received it, by the wall clock, where the
    /// socket was asked for it ([`super::sockopt::set_socket_timestampns`]).
    pub time: Option<Timespec>,
    /// The descriptors that came beside them, each owned, in the order
    /// they were sent.
    pub descriptors: Vec<OwnedFd>,
    /// Whether descriptors came that the control data could not hold, and
    /// the kernel closed (`MSG_CTRUNC`).
    pub descriptors_cut: bool,
    /// Who sent it, where the socket asked to be told
    /// ([`super::sockopt::set_socket_passcred`]): the `SCM_CREDENTIALS` the
    /// kernel added, which a sender cannot make say another user than its
    /// own without `CAP_SETUID`. Its user and group are the kernel's
    /// mapping of the sender's into the reader's user namespace
    /// (`scm_recv`, `from_kuid_munged`): the overflow user and group
    /// (`/proc/sys/kernel/overflowuid` and `overflowgid`,
    /// `proc_sys_kernel(5)`) for a sender the namespace does not map, and
    /// for a message queued with none, before the socket asked.
    pub credentials: Option<super::sockopt::UCred>,
}

/// What the control data of one receive holds, as the kernel writes it
/// (`cmsg(3)`): every message whose header and data lie whole in the
/// bytes, in order, until one that does not -- a length shorter than a
/// header, or one past the bytes, as the kernel writes a message it cut
/// (`MSG_CTRUNC`) -- which ends the reading, as glibc's `CMSG_NXTHDR`
/// ends it. Every input has a reading: nothing is refused, so that a
/// receive owns every descriptor the kernel installed before the end.
/// Called outside this crate by the fuzz target `walk_control_messages`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ControlMessages {
    /// The descriptor numbers of every `SCM_RIGHTS` message, in order, each
    /// once: four bytes a number, a remainder shorter than one passed over.
    pub numbers: Vec<RawFd>,
    /// The sender the last `SCM_CREDENTIALS` message as long as a
    /// `struct ucred` names, as [`Received::credentials`] says it; none
    /// where there is none, or where it says user -1, which the kernel
    /// never writes there (`from_kuid_munged` answers the overflow user
    /// instead) and which `SO_PEERCRED` says of no peer. A shorter one is
    /// passed over.
    pub credentials: Option<super::sockopt::UCred>,
    /// The moment the kernel received what came, by the wall clock: the
    /// first `SCM_TIMESTAMPNS` message as long as a `struct timespec`, where
    /// the socket was asked for it
    /// ([`super::sockopt::set_socket_timestampns`]); a shorter one is passed
    /// over.
    pub time: Option<Timespec>,
}

impl ControlMessages {
    /// The messages of `control`, the bytes a receive's control data holds:
    /// every input has a meaning, so this is no parser that refuses -- a
    /// header that says a length the bytes do not hold ends the walk, as
    /// `CMSG_NXTHDR` ends it, and the descriptors of the whole messages
    /// before it are still the process's, which the kernel installed.
    /// Called outside this crate by the fuzz target `walk_control_messages`.
    #[must_use]
    pub fn of(control: &[u8]) -> Self {
        let mut read = Self {
            numbers: Vec::new(),
            credentials: None,
            time: None,
        };
        each_message(control, |level, kind, data| {
            if level != libc::SOL_SOCKET {
                return;
            }
            if kind == libc::SCM_RIGHTS {
                let (each, _) = data.as_chunks::<NUMBER>();
                read.numbers
                    .extend(each.iter().copied().map(RawFd::from_ne_bytes));
            } else if kind == libc::SCM_CREDENTIALS
                && let Some(ucred) = data.first_chunk::<UCRED>()
            {
                // `pid`, `uid` and `gid`, a 32-bit word each, in that order.
                read.credentials = super::sockopt::credentials(libc::ucred {
                    pid: libc::pid_t::from_ne_bytes(field::<0, 4, UCRED>(ucred)),
                    uid: libc::uid_t::from_ne_bytes(field::<4, 4, UCRED>(ucred)),
                    gid: libc::gid_t::from_ne_bytes(field::<8, 4, UCRED>(ucred)),
                })
                .ok();
            } else if kind == libc::SCM_TIMESTAMPNS
                && read.time.is_none()
                && let Some(moment) = data.first_chunk::<TIMESPEC>()
            {
                read.time = Some(Timespec {
                    tv_sec: i64::from_ne_bytes(field::<0, 8, TIMESPEC>(moment)),
                    tv_nsec: i64::from_ne_bytes(field::<8, 8, TIMESPEC>(moment)),
                });
            }
        });
        read
    }
}

/// The size of a `size_t`, which every control message's header and data
/// are padded to (`CMSG_ALIGN`).
pub(crate) const ALIGNMENT: usize = std::mem::size_of::<usize>();

/// A control message's header, `struct cmsghdr`: its length, a `size_t`,
/// then its level and its type, an `int` each.
pub(crate) const HEADER: usize = std::mem::size_of::<libc::cmsghdr>().next_multiple_of(ALIGNMENT);

/// Where in a control message's header its level is.
const LEVEL_AT: usize = ALIGNMENT;

/// Where in a control message's header its type is.
const KIND_AT: usize = ALIGNMENT + 4;

/// `length` padded to [`ALIGNMENT`] (`CMSG_ALIGN`); `None` for a length
/// so near the most a `usize` holds that its padding would pass it.
const fn aligned(length: usize) -> Option<usize> {
    length.checked_next_multiple_of(ALIGNMENT)
}

/// The bytes one control message of `data` bytes takes, its padding
/// included (`CMSG_SPACE`); `None` for more than a `usize` counts.
const fn space(data: usize) -> Option<usize> {
    match aligned(data) {
        Some(padded) => HEADER.checked_add(padded),
        None => None,
    }
}

/// `space` of `DATA` bytes, a constant's: worked out when the constant
/// is compiled, so that a length no `usize` counts fails the build.
pub(crate) const fn space_of<const DATA: usize>() -> usize {
    const {
        let Some(taken) = space(DATA) else {
            panic!("a constant's control message takes more bytes than a usize counts");
        };
        taken
    }
}

/// The bytes of a descriptor's number in an `SCM_RIGHTS` message.
const NUMBER: usize = std::mem::size_of::<RawFd>();

/// The bytes of an `SCM_CREDENTIALS` message's data, `struct ucred`.
const UCRED: usize = std::mem::size_of::<libc::ucred>();

/// The bytes of an `SCM_TIMESTAMPNS` message's data, `struct timespec`:
/// two 64-bit words on every machine atomos is built for.
const TIMESPEC: usize = 16;

/// The control data a receive makes room for: the `SCM_CREDENTIALS`
/// message the kernel writes first where the socket asked for it
/// ([`super::sockopt::set_socket_passcred`]), the `SCM_TIMESTAMPNS`
/// message where it asked for that
/// ([`super::sockopt::set_socket_timestampns`]), and one `SCM_RIGHTS`
/// message of [`MAX_DESCRIPTORS`], the most one message carries. Without
/// the room for the first, the kernel installs only the descriptors the
/// rest holds and says `MSG_CTRUNC`: 246 of 253 on a socket that asked.
pub(crate) const CONTROL: usize =
    space_of::<UCRED>() + space_of::<TIMESPEC>() + space_of::<{ MAX_DESCRIPTORS * NUMBER }>();

/// The control data of one `SCM_RIGHTS` message carrying `numbers`, none
/// for none: its header, of the length counted from the bytes written
/// rather than summed, the numbers after it, then the padding to
/// [`ALIGNMENT`].
pub(crate) fn rights(numbers: &[RawFd]) -> Vec<u8> {
    if numbers.is_empty() {
        return Vec::new();
    }
    let mut control: Vec<u8> = std::iter::repeat_n(0, HEADER)
        .chain(numbers.iter().flat_map(|number| number.to_ne_bytes()))
        .collect();
    let header = control
        .len()
        .to_ne_bytes()
        .into_iter()
        .chain(libc::SOL_SOCKET.to_ne_bytes())
        .chain(libc::SCM_RIGHTS.to_ne_bytes());
    for (byte, said) in control.iter_mut().zip(header) {
        *byte = said;
    }
    while !control.len().is_multiple_of(ALIGNMENT) {
        control.push(0);
    }
    control
}

/// Hands `visit` each message of `control` -- its level, its type and its
/// data --, in order. A message whose header says a length the control
/// data does not hold ends the reading, as `CMSG_NXTHDR` ends it; so does
/// one whose padding runs past the bytes, for no header follows it.
pub(crate) fn each_message(control: &[u8], mut visit: impl FnMut(libc::c_int, libc::c_int, &[u8])) {
    let mut rest = control;
    while let Some((header, after)) = rest.split_first_chunk::<HEADER>() {
        let length = usize::from_ne_bytes(field::<0, ALIGNMENT, HEADER>(header));
        // A length shorter than a header, or past the bytes, ends the
        // reading.
        let Some(data) = length
            .checked_sub(HEADER)
            .and_then(|data| after.get(..data))
        else {
            break;
        };
        visit(
            libc::c_int::from_ne_bytes(field::<LEVEL_AT, 4, HEADER>(header)),
            libc::c_int::from_ne_bytes(field::<KIND_AT, 4, HEADER>(header)),
            data,
        );
        rest = aligned(length)
            .and_then(|next| rest.get(next..))
            .unwrap_or_default();
    }
}

/// The descriptors a send hands over, held to [`MAX_DESCRIPTORS`].
fn counted<'a>(descriptors: &'a [BorrowedFd<'a>]) -> Result<&'a [BorrowedFd<'a>], Errno> {
    if descriptors.len() > MAX_DESCRIPTORS {
        return Err(Errno::INVAL);
    }
    Ok(descriptors)
}

/// `sendmsg(2)`: `data` sent on a connected socket, with `descriptors`
/// beside it -- the receiver gets a descriptor of each one's open file --;
/// how many bytes were sent. On a stream the descriptors arrive with the
/// first byte of `data`, so `data` is never empty where they are sent.
///
/// # Errors
///
/// [`Errno::INVAL`] for more than [`MAX_DESCRIPTORS`], before anything is
/// sent; otherwise what the kernel answered: [`Errno::AGAIN`] where the
/// send does not wait and there is no room, `EPIPE` where the other end is
/// gone.
pub fn sendmsg(
    socket: impl AsFd,
    data: &[u8],
    descriptors: &[BorrowedFd<'_>],
    flags: SendFlags,
) -> Result<usize, Errno> {
    raw::net::sendmsg(
        socket.as_fd(),
        data,
        counted(descriptors)?,
        None,
        flags.bits().cast_signed(),
    )
}

/// `sendmsg(2)` of `parts` as one send, in their order, on a connected
/// socket -- a head and the body after it, without copying them together
/// first --; how many bytes went, which may be fewer than all where the
/// socket's room ran out. A peer gone is said as `EPIPE`, never by
/// `SIGPIPE`. At most 1,024 parts (`UIO_MAXIOV`) are sent in one call;
/// the rest are the caller's next.
///
/// # Errors
///
/// What the kernel answered: [`Errno::AGAIN`] where the socket does not
/// wait and has no room, `EPIPE` where the other end is gone.
pub fn send_vectored(socket: impl AsFd, parts: &[std::io::IoSlice<'_>]) -> Result<usize, Errno> {
    raw::net::sendmsg_vectored(socket.as_fd(), parts)
}

/// `sendmsg(2)` to `address`: [`sendmsg`] of a datagram on a socket that is
/// not connected -- how a service hands systemd a descriptor to keep
/// (`FDSTORE=1` on `NOTIFY_SOCKET`).
///
/// # Errors
///
/// As [`sendmsg`]: `ECONNREFUSED` where nothing is bound at the address.
pub fn sendmsg_to(
    socket: impl AsFd,
    data: &[u8],
    descriptors: &[BorrowedFd<'_>],
    address: &impl SocketAddress,
) -> Result<usize, Errno> {
    raw::net::sendmsg(
        socket.as_fd(),
        data,
        counted(descriptors)?,
        Some(address.encoded().bytes()),
        0,
    )
}

/// `recvmsg(2)`: what came, up to the buffer's length -- whether the buffer
/// cut it, and with [`RecvFlags::TRUNC`] its whole length, as
/// [`recv`](super::recv) says it --, every descriptor sent beside it,
/// owned and closed when the process executes a program, the sender's
/// address, and the moment the kernel received it where the socket keeps
/// that (`SCM_TIMESTAMPNS`).
///
/// # Errors
///
/// What the kernel answered: [`Errno::AGAIN`] where nothing came and the
/// receive does not wait.
pub fn recvmsg(socket: impl AsFd, buffer: &mut [u8], flags: RecvFlags) -> Result<Received, Errno> {
    let mut address = [0_u8; LONGEST];
    let received = raw::net::recvmsg(
        socket.as_fd(),
        buffer,
        &mut address,
        flags.bits().cast_signed(),
    )?;
    Ok(Received {
        length: received.full_length.min(buffer.len()),
        full_length: received.full_length,
        data_cut: received.flags & libc::MSG_TRUNC != 0,
        from: (received.address > 0).then(|| SocketAddrAny::written(address, received.address)),
        time: received.time,
        descriptors: received.descriptors,
        descriptors_cut: received.flags & libc::MSG_CTRUNC != 0,
        credentials: received.credentials,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Seek as _, Write as _};
    use std::net::{Ipv6Addr, SocketAddrV6};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::super::sockopt::{UCred, set_socket_passcred};
    use super::super::{
        AddressFamily, LONGEST, RecvFlags, SocketAddrAny, SocketAddrUnix, SocketType,
    };
    use super::{
        ALIGNMENT, CONTROL, ControlMessages, HEADER, MAX_DESCRIPTORS, NUMBER, SendFlags, TIMESPEC,
        UCRED, aligned, rights, send_vectored, sendmsg, sendmsg_to, space, space_of,
    };
    use crate::time::Timespec;

    /// A connected pair of Unix sockets of `kind`.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn pair(kind: SocketType) -> (OwnedFd, OwnedFd) {
        let directory = atomos_testkit::shallow::directory("syscall-message")
            .expect("a directory of the test's own");
        let path = directory.path().join("socket");
        let listener = super::super::socket(AddressFamily::UNIX, kind, None).expect("made");
        super::super::bind(&listener, &SocketAddrUnix::new(&path).expect("short")).expect("bound");
        super::super::listen(&listener, 1).expect("listening");
        let client = super::super::socket(AddressFamily::UNIX, kind, None).expect("made");
        super::super::connect(&client, &SocketAddrUnix::new(&path).expect("short"))
            .expect("connected");
        let accepted = super::super::accept(&listener).expect("accepted");
        (client, accepted)
    }

    /// A file of the test's own holding `contents`, its offset at the start.
    fn file(contents: &[u8]) -> std::fs::File {
        let mut file = tempfile::tempfile().expect("a file");
        file.write_all(contents).expect("written");
        file.rewind().expect("rewound");
        file
    }

    /// Parts are sent by one `sendmsg(2)`, in their order, an empty one
    /// among them, and a peer gone is `EPIPE`, never a `SIGPIPE` (the
    /// reactor's vectored send, decision 0381).
    #[test]
    fn parts_are_sent_as_one_in_their_order_and_a_peer_gone_is_an_error_not_a_signal() {
        let (ours, theirs) = pair(SocketType::STREAM);
        let parts = [
            std::io::IoSlice::new(b"head "),
            std::io::IoSlice::new(b""),
            std::io::IoSlice::new(b"and body"),
        ];
        assert_eq!(send_vectored(&ours, &parts), Ok(13));
        let mut received = [0; 13];
        std::fs::File::from(theirs.try_clone().expect("a second descriptor"))
            .read_exact(&mut received)
            .expect("read");
        assert_eq!(&received, b"head and body");
        // The peer reads no more: a descriptor of its socket another test's
        // child may hold for a moment does not keep it open for reading.
        super::super::shutdown_reading(&theirs).expect("shut for reading");
        // SIGPIPE would end the test's process: the error is all there is.
        assert_eq!(send_vectored(&ours, &parts), Err(Errno::PIPE));
    }

    /// Descriptors sent beside bytes arrive as numbers of their own, each owned
    /// by one `OwnedFd`, close-on-exec, and reading the file that was sent.
    ///
    /// Verifies: SC-10
    #[test]
    fn descriptors_sent_beside_bytes_arrive_owned_and_closed_on_exec() {
        let (one_end, other_end) = pair(SocketType::STREAM);
        let (first, second) = (file(b"first"), file(b"second"));
        assert_eq!(
            sendmsg(
                &one_end,
                b"call\0",
                &[first.as_fd(), second.as_fd()],
                SendFlags::NOSIGNAL
            ),
            Ok(5)
        );
        let mut buffer = [0_u8; 16];
        let heard = super::recvmsg(&other_end, &mut buffer, RecvFlags::empty()).expect("received");
        assert_eq!(&buffer[..heard.length], b"call\0");
        assert!(!heard.descriptors_cut);
        let read: Vec<Vec<u8>> = heard
            .descriptors
            .into_iter()
            .map(|descriptor| {
                assert!(
                    crate::io::fcntl_getfd(&descriptor)
                        .expect("its flags")
                        .contains(crate::io::FdFlags::CLOEXEC)
                );
                assert_ne!(descriptor.as_raw_fd(), first.as_raw_fd());
                let mut contents = Vec::new();
                std::fs::File::from(descriptor)
                    .read_to_end(&mut contents)
                    .expect("read");
                contents
            })
            .collect();
        assert_eq!(read, [b"first".to_vec(), b"second".to_vec()]);
        // Bytes alone bring none.
        sendmsg(&one_end, b"x", &[], SendFlags::empty()).expect("sent");
        let heard = super::recvmsg(&other_end, &mut buffer, RecvFlags::empty()).expect("received");
        assert_eq!((heard.length, heard.descriptors.len()), (1, 0));
    }

    /// A datagram reaches the address the kernel reads in its wire form, its
    /// descriptor arrives beside it, and what is received is cut to the buffer
    /// the kernel was told the length of.
    ///
    /// Verifies: SC-6, SC-10
    #[test]
    fn a_datagram_with_a_descriptor_reaches_an_address_and_is_cut_to_the_buffer() {
        let directory = atomos_testkit::shallow::directory("syscall-message")
            .expect("a directory of the test's own");
        let path = directory.path().join("notify");
        let other_end =
            super::super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        super::super::bind(&other_end, &SocketAddrUnix::new(&path).expect("short")).expect("bound");
        let one_end =
            super::super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        let kept = file(b"kept");
        let address = SocketAddrUnix::new(&path).expect("short");
        assert_eq!(
            sendmsg_to(&one_end, b"FDSTORE=1", &[kept.as_fd()], &address),
            Ok(9)
        );
        let mut buffer = [0_u8; 7];
        let heard = super::recvmsg(&other_end, &mut buffer, RecvFlags::empty()).expect("heard");
        assert_eq!(&buffer[..heard.length], b"FDSTORE");
        assert!(heard.data_cut);
        assert_eq!(heard.descriptors.len(), 1);
        let gone = directory.path().join("nobody");
        assert_eq!(
            sendmsg_to(
                &one_end,
                b"x",
                &[],
                &SocketAddrUnix::new(&gone).expect("short")
            ),
            Err(Errno::NOENT)
        );
    }

    #[test]
    fn a_unix_sender_without_a_name_is_said_by_none_and_a_named_one_by_its_address() {
        // recvmsg asks for the sender's address on every call: a Unix
        // socket that bound no name -- either end of a connection, a
        // datagram sent from a socket of no path -- is said by none, as
        // the kernel writes no address for it (unix(7), "unnamed"); a
        // datagram from a bound socket by its own, of the Unix family.
        let (one_end, other_end) = pair(SocketType::STREAM);
        assert_eq!(super::super::send(&one_end, b"x"), Ok(1));
        let mut buffer = [0_u8; 4];
        let heard = super::recvmsg(&other_end, &mut buffer, RecvFlags::empty()).expect("heard");
        assert_eq!((heard.length, heard.from), (1, None));

        let directory = atomos_testkit::shallow::directory("syscall-message")
            .expect("a directory of the test's own");
        let (listening, named) = (
            directory.path().join("listening"),
            directory.path().join("named"),
        );
        let receiver =
            super::super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        super::super::bind(&receiver, &SocketAddrUnix::new(&listening).expect("short"))
            .expect("bound");
        let to = SocketAddrUnix::new(&listening).expect("short");
        let unnamed =
            super::super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        assert_eq!(sendmsg_to(&unnamed, b"a", &[], &to), Ok(1));
        let heard = super::recvmsg(&receiver, &mut buffer, RecvFlags::empty()).expect("heard");
        assert_eq!((heard.length, heard.from), (1, None));

        let sender =
            super::super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        super::super::bind(&sender, &SocketAddrUnix::new(&named).expect("short")).expect("bound");
        assert_eq!(sendmsg_to(&sender, b"b", &[], &to), Ok(1));
        let heard = super::recvmsg(&receiver, &mut buffer, RecvFlags::empty()).expect("heard");
        assert_eq!(
            heard
                .from
                .as_ref()
                .and_then(super::super::SocketAddrAny::family),
            Some(AddressFamily::UNIX)
        );
    }

    #[test]
    fn a_peek_and_a_receive_that_does_not_wait_answer_as_the_kernel_does() {
        let (one_end, other_end) = pair(SocketType::SEQPACKET);
        let mut buffer = [0_u8; 8];
        assert_eq!(
            super::recvmsg(&other_end, &mut buffer, RecvFlags::DONTWAIT).map(drop),
            Err(Errno::AGAIN)
        );
        let shared = file(b"shared");
        sendmsg(&one_end, b"record", &[shared.as_fd()], SendFlags::DONTWAIT).expect("sent");
        // A peek installs copies of its own, and leaves the record.
        let peeked = super::recvmsg(&other_end, &mut buffer, RecvFlags::PEEK).expect("peeked");
        let taken = super::recvmsg(&other_end, &mut buffer, RecvFlags::empty()).expect("taken");
        assert_eq!((peeked.length, taken.length), (6, 6));
        assert_eq!((peeked.descriptors.len(), taken.descriptors.len()), (1, 1));
        assert_ne!(
            peeked.descriptors[0].as_raw_fd(),
            taken.descriptors[0].as_raw_fd()
        );
    }

    #[test]
    fn more_descriptors_than_a_message_carries_are_refused_before_the_call() {
        let (one_end, other_end) = pair(SocketType::STREAM);
        let one = file(b"");
        let many: Vec<BorrowedFd<'_>> = (0..=MAX_DESCRIPTORS).map(|_| one.as_fd()).collect();
        assert_eq!(
            sendmsg(&one_end, b"x", &many, SendFlags::empty()),
            Err(Errno::INVAL)
        );
        assert_eq!(
            sendmsg_to(
                &one_end,
                b"x",
                &many,
                &SocketAddrUnix::new("/nonexistent").expect("short")
            ),
            Err(Errno::INVAL)
        );
        // The most a message carries goes, and every one arrives.
        sendmsg(&one_end, b"x", &many[..MAX_DESCRIPTORS], SendFlags::empty()).expect("sent");
        let mut buffer = [0_u8; 1];
        let heard = super::recvmsg(&other_end, &mut buffer, RecvFlags::empty()).expect("received");
        assert_eq!(heard.descriptors.len(), MAX_DESCRIPTORS);
        assert!(!heard.descriptors_cut);
    }

    #[test]
    fn a_send_to_a_socket_whose_other_end_is_gone_says_so_without_a_signal() {
        let (one_end, other_end) = pair(SocketType::STREAM);
        // Shut down, not only closed: a child another test forks in this
        // process holds a copy of every descriptor until it execs, and a
        // copy would keep the other end alive. Shutting down acts on the
        // socket itself, however many descriptors name it.
        std::os::unix::net::UnixStream::from(other_end)
            .shutdown(std::net::Shutdown::Both)
            .expect("shut down");
        assert_eq!(
            sendmsg(&one_end, b"x", &[], SendFlags::NOSIGNAL),
            Err(Errno::PIPE)
        );
        let unconnected =
            super::super::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        assert_eq!(
            super::recvmsg(&unconnected, &mut [0_u8; 1], RecvFlags::empty()).map(drop),
            Err(Errno::INVAL)
        );
    }

    /// Technique: boundary value -- a datagram and a record of 64 bytes
    /// into 16, and of 16 into 16 -- and equivalence partitioning -- with
    /// `MSG_TRUNC` asked and without. Oracle: recvmsg(2) -- "`MSG_TRUNC`
    /// indicates that the trailing portion of a datagram was discarded
    /// because the datagram was larger than the buffer supplied" -- and
    /// recv(2) -- `MSG_TRUNC` asked returns "the real length of the packet
    /// or datagram, even when it was longer than the passed buffer", for
    /// Unix datagram and sequenced-packet sockets since Linux 3.4.
    #[test]
    fn a_datagram_or_record_longer_than_the_buffer_is_said_cut_and_its_whole_length_on_asking() {
        let datagrams = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        let ends = [
            (OwnedFd::from(datagrams.0), OwnedFd::from(datagrams.1)),
            pair(SocketType::SEQPACKET),
        ];
        let long: Vec<u8> = (0..64).collect();
        for (one_end, other_end) in &ends {
            let mut buffer = [0_u8; 16];
            for (flags, said) in [(RecvFlags::empty(), 16), (RecvFlags::TRUNC, 64)] {
                sendmsg(one_end, &long, &[], SendFlags::empty()).expect("sent");
                let heard = super::recvmsg(other_end, &mut buffer, flags).expect("received");
                assert_eq!((heard.length, heard.full_length), (16, said));
                assert!(heard.data_cut);
                assert_eq!(buffer[..], long[..16]);
            }
            for flags in [RecvFlags::empty(), RecvFlags::TRUNC] {
                sendmsg(one_end, &long[..16], &[], SendFlags::empty()).expect("sent");
                let heard = super::recvmsg(other_end, &mut buffer, flags).expect("received");
                assert_eq!((heard.length, heard.full_length), (16, 16));
                assert!(!heard.data_cut);
            }
        }
    }

    /// Technique: differential -- rustix 1.1.7's own test,
    /// `net_recvmsg_trunc` (`tests/net/recv_trunc.rs`), ported. Oracle:
    /// rustix 1.1.7's recorded result: "Hello, World!!!" into five bytes
    /// with `MSG_TRUNC` gives "Hello", 15 bytes, and `MSG_TRUNC` in the
    /// flags returned.
    #[test]
    fn rustix_s_recvmsg_trunc_case_gives_rustix_s_values() {
        let (sender, receiver) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        let request = b"Hello, World!!!";
        assert_eq!(
            sendmsg(&sender, request, &[], SendFlags::empty()),
            Ok(request.len())
        );
        let mut response = [0_u8; 5];
        let heard = super::recvmsg(&receiver, &mut response, RecvFlags::TRUNC).expect("received");
        assert_eq!(&response, b"Hello");
        assert_eq!((heard.length, heard.full_length), (5, 15));
        assert!(heard.data_cut);
    }

    /// Technique: boundary value -- [`MAX_DESCRIPTORS`], the most a message
    /// carries, to a socket that asked for its sender. Oracle: unix(7) --
    /// `SO_PASSCRED` makes every message received carry an
    /// `SCM_CREDENTIALS` message, and `SCM_MAX_FD` is 253 -- and cmsg(3) --
    /// the control data takes `CMSG_SPACE` of each message's data.
    #[test]
    fn every_descriptor_a_message_carries_arrives_beside_the_sender_s_credentials() {
        let (one_end, other_end) = std::os::unix::net::UnixStream::pair().expect("a pair");
        set_socket_passcred(&other_end, true).expect("credentials asked for");
        let one = file(b"");
        let most: Vec<BorrowedFd<'_>> = (0..MAX_DESCRIPTORS).map(|_| one.as_fd()).collect();
        sendmsg(&one_end, b"x", &most, SendFlags::empty()).expect("sent");
        let mut buffer = [0_u8; 1];
        let heard = super::recvmsg(&other_end, &mut buffer, RecvFlags::empty()).expect("received");
        assert_eq!(heard.descriptors.len(), MAX_DESCRIPTORS);
        assert!(!heard.descriptors_cut);
        assert_eq!(
            heard.credentials,
            Some(UCred {
                pid: crate::process::getpid().ok(),
                uid: crate::process::getuid(),
                gid: crate::process::getgid(),
            })
        );
    }

    /// cmsg(3)'s `CMSG_SPACE` of `data` bytes, as glibc's `bits/socket.h`
    /// defines it -- `CMSG_ALIGN` of the data and of the header, a mask of
    /// a `size_t`'s bytes less one -- over the kernel's own `cmsghdr`.
    const fn cmsg_space(data: usize) -> usize {
        let mask = size_of::<usize>() - 1;
        ((data + mask) & !mask) + ((size_of::<linux_raw_sys::net::cmsghdr>() + mask) & !mask)
    }

    /// Technique: differential -- the reader's sizes against cmsg(3)'s
    /// definition, for every message of rights a receive holds. Oracle:
    /// the kernel's `struct cmsghdr` (linux-raw-sys, from its UAPI headers)
    /// and glibc's: `cmsg_len` a `size_t` at 0, `cmsg_level` and
    /// `cmsg_type` an `int` each after it; cmsg(3)'s `CMSG_SPACE`, as glibc
    /// defines it (libc's own is an `unsafe fn`, which no code outside
    /// `raw` calls).
    #[test]
    fn the_control_header_and_every_message_s_space_are_cmsg_3_s() {
        use std::mem::offset_of;

        use linux_raw_sys::net as kernel;

        assert_eq!(offset_of!(libc::cmsghdr, cmsg_len), 0);
        assert_eq!(offset_of!(libc::cmsghdr, cmsg_level), ALIGNMENT);
        assert_eq!(offset_of!(libc::cmsghdr, cmsg_type), ALIGNMENT + 4);
        assert_eq!(offset_of!(kernel::cmsghdr, cmsg_len), 0);
        assert_eq!(offset_of!(kernel::cmsghdr, cmsg_level), ALIGNMENT);
        assert_eq!(offset_of!(kernel::cmsghdr, cmsg_type), ALIGNMENT + 4);
        assert_eq!(size_of::<libc::cmsghdr>(), size_of::<kernel::cmsghdr>());
        assert_eq!(HEADER, cmsg_space(0));
        assert_eq!(UCRED, size_of::<kernel::ucred>());
        assert_eq!(size_of::<libc::ucred>(), size_of::<kernel::ucred>());
        for data in 0..=MAX_DESCRIPTORS * NUMBER {
            assert_eq!(space(data), Some(cmsg_space(data)), "{data} bytes");
        }
        assert_eq!(
            CONTROL,
            cmsg_space(size_of::<kernel::ucred>())
                + cmsg_space(size_of::<libc::timespec>())
                + cmsg_space(MAX_DESCRIPTORS * NUMBER)
        );
        assert_eq!(TIMESPEC, size_of::<libc::timespec>());
    }

    #[test]
    fn the_control_data_s_layout_is_the_kernel_s() {
        // x86-64's and every LP64 target's: a 16-byte header, a descriptor
        // padded to eight.
        assert_eq!(HEADER, 16);
        assert_eq!(space(NUMBER), Some(24));
        assert_eq!(CONTROL, 16 + 16 + 16 + 16 + 16 + 1016);
        let control = rights(&[3, 4]);
        assert_eq!(control.len(), 24);
        assert_eq!(&control[..8], &24_usize.to_ne_bytes());
        assert_eq!(ControlMessages::of(&control).numbers, [3, 4]);
        assert_eq!(rights(&[]), Vec::<u8>::new());
        assert_eq!(
            libc::SCM_RIGHTS.cast_unsigned(),
            linux_raw_sys::net::SCM_RIGHTS
        );
        assert_eq!(SendFlags::DONTWAIT.bits(), linux_raw_sys::net::MSG_DONTWAIT);
        assert_eq!(SendFlags::NOSIGNAL.bits(), linux_raw_sys::net::MSG_NOSIGNAL);
        assert_eq!(
            libc::MSG_CTRUNC.cast_unsigned(),
            linux_raw_sys::net::MSG_CTRUNC
        );
        assert_eq!(
            libc::MSG_TRUNC.cast_unsigned(),
            linux_raw_sys::net::MSG_TRUNC
        );
        assert_eq!(
            libc::SCM_CREDENTIALS.cast_unsigned(),
            linux_raw_sys::net::SCM_CREDENTIALS
        );
        assert_eq!(
            libc::MSG_CMSG_CLOEXEC.cast_unsigned(),
            linux_raw_sys::net::MSG_CMSG_CLOEXEC
        );
    }

    /// Verifies: REQ-SYSCALL-20. Technique: boundary -- the longest length
    /// padded within a `usize`, and one byte past it; the data of the
    /// longest message, one byte more, and the most a `usize` holds, whose
    /// padding alone passes it. Oracle: specification --
    /// cmsg(3)'s `CMSG_ALIGN` and `CMSG_SPACE`, whose result past the most
    /// a `size_t` holds is no length.
    #[test]
    fn a_length_whose_padding_or_space_no_usize_counts_is_none() {
        let last = usize::MAX - (ALIGNMENT - 1);
        assert_eq!(aligned(last), Some(last));
        assert_eq!(aligned(last + 1), None);
        assert_eq!(aligned(usize::MAX), None);
        let most = last - HEADER;
        assert_eq!(space(most), Some(usize::MAX - (ALIGNMENT - 1)));
        assert_eq!(space(most + 1), None);
        assert_eq!(space(usize::MAX), None);
        assert_eq!(space_of::<{ NUMBER }>(), space(NUMBER).expect("small"));
    }

    /// A control message of `kind` at `SOL_SOCKET` whose data is `data`,
    /// padded as the kernel pads it.
    fn message(kind: libc::c_int, data: &[u8]) -> Vec<u8> {
        let mut control = vec![0_u8; space(data.len()).expect("a length a vector holds")];
        control[..ALIGNMENT].copy_from_slice(&(HEADER + data.len()).to_ne_bytes());
        control[ALIGNMENT..ALIGNMENT + 4].copy_from_slice(&libc::SOL_SOCKET.to_ne_bytes());
        control[ALIGNMENT + 4..ALIGNMENT + 8].copy_from_slice(&kind.to_ne_bytes());
        control[HEADER..HEADER + data.len()].copy_from_slice(data);
        control
    }

    /// A `struct ucred` of `pid`, `uid` and `gid`, as the kernel writes it.
    fn ucred(pid: i32, uid: u32, gid: u32) -> Vec<u8> {
        [pid.to_ne_bytes(), uid.to_ne_bytes(), gid.to_ne_bytes()].concat()
    }

    /// Technique: equivalence partitioning -- messages of another kind or
    /// another level, rights, and headers whose length runs past the bytes or is shorter
    /// than a header. Oracle: cmsg(3) -- `CMSG_NXTHDR` ends at a header
    /// whose length the control data does not hold; unix(7) -- an
    /// `SCM_RIGHTS` message's data is the numbers, an `int` each.
    ///
    /// Verifies: SC-10
    #[test]
    fn control_data_of_another_kind_or_cut_short_yields_no_descriptor() {
        // SCM_CREDENTIALS, passed over; then rights; then a header whose
        // length runs past the data, which ends the reading.
        let mut control = message(libc::SCM_CREDENTIALS, &ucred(0, 0, 0));
        control.extend(rights(&[7]));
        let mut runaway = rights(&[9]);
        runaway[..8].copy_from_slice(&1000_usize.to_ne_bytes());
        control.extend(runaway);
        assert_eq!(ControlMessages::of(&control).numbers, [7]);
        // A message of IP's level whose kind has SCM_RIGHTS's number --
        // `IP_TOS`, ip(7) -- is no rights: the level tells them apart.
        let mut other_level = rights(&[8]);
        other_level[ALIGNMENT..ALIGNMENT + 4].copy_from_slice(&libc::IPPROTO_IP.to_ne_bytes());
        other_level.extend(rights(&[7]));
        assert_eq!(libc::IP_TOS, libc::SCM_RIGHTS);
        assert_eq!(ControlMessages::of(&other_level).numbers, [7]);
        let mut short = rights(&[5]);
        short[..8].copy_from_slice(&3_usize.to_ne_bytes());
        assert_eq!(ControlMessages::of(&short).numbers, Vec::<i32>::new());
        assert_eq!(
            ControlMessages::of(&[0_u8; 7]),
            ControlMessages {
                numbers: Vec::new(),
                credentials: None,
                time: None
            }
        );
        // A length the arithmetic cannot hold ends the reading too.
        let mut endless = rights(&[6]);
        endless[..8].copy_from_slice(&usize::MAX.to_ne_bytes());
        let mut control = rights(&[7]);
        control.extend(endless);
        assert_eq!(ControlMessages::of(&control).numbers, [7]);
    }

    /// Technique: equivalence partitioning -- a mapped user, the overflow
    /// user, and user -1 -- and boundary value -- data of a `struct ucred`
    /// less one byte, and whole. Oracle: the kernel's source --
    /// `scm_recv` (`include/net/scm.h`) writes the sender's ids through
    /// `from_kuid_munged` and `from_kgid_munged` (`kernel/user_namespace.c`),
    /// which answer `overflowuid` and `overflowgid` (`proc_sys_kernel(5)`) for
    /// an id the reader's namespace does not map and never -1; and the
    /// process by `pid_vnr`, nought where the reader cannot see it.
    #[test]
    fn an_scm_credentials_message_says_the_kernel_s_mapping_of_the_sender() {
        let read = |data: &[u8]| ControlMessages::of(&message(libc::SCM_CREDENTIALS, data));
        // Root, of a process the reader cannot see.
        assert_eq!(
            read(&ucred(0, 0, 0))
                .credentials
                .map(|sender| (sender.pid, sender.uid.as_raw())),
            Some((None, 0))
        );
        // Process 7, user 1000 and group 100.
        let sender = read(&ucred(7, 1000, 100)).credentials.expect("a sender");
        assert_eq!(sender.pid.map(|pid| pid.as_raw_nonzero().get()), Some(7));
        assert_eq!((sender.uid.as_raw(), sender.gid.as_raw()), (1000, 100));
        // A sender the reader's namespace does not map: the overflow ids,
        // kept as what the kernel says of it.
        let overflow = |path: &str| -> u32 {
            std::fs::read_to_string(path)
                .expect("the setting")
                .trim_end()
                .parse()
                .expect("a number")
        };
        let (uid, gid) = (
            overflow("/proc/sys/kernel/overflowuid"),
            overflow("/proc/sys/kernel/overflowgid"),
        );
        assert_eq!(
            read(&ucred(7, uid, gid))
                .credentials
                .map(|sender| (sender.uid.as_raw(), sender.gid.as_raw())),
            Some((uid, gid))
        );
        // -1, which the kernel never writes here, names nobody.
        assert_eq!(read(&ucred(7, u32::MAX, u32::MAX)).credentials, None);
        // A message shorter than a `struct ucred` names nobody; the last
        // whole one is the sender.
        assert_eq!(read(&ucred(7, 0, 0)[..UCRED - 1]).credentials, None);
        let mut two = message(libc::SCM_CREDENTIALS, &ucred(7, 1, 1));
        two.extend(message(libc::SCM_CREDENTIALS, &ucred(8, 2, 2)));
        two.extend(message(libc::SCM_CREDENTIALS, &ucred(9, 3, 3)[..UCRED - 1]));
        assert_eq!(
            ControlMessages::of(&two)
                .credentials
                .map(|sender| sender.uid.as_raw()),
            Some(2)
        );
    }

    /// A `struct timespec` of `seconds` and `nanoseconds`, as the kernel
    /// writes it.
    fn timespec(seconds: i64, nanoseconds: i64) -> Vec<u8> {
        [seconds.to_ne_bytes(), nanoseconds.to_ne_bytes()].concat()
    }

    /// Technique: boundary value -- data of a `struct timespec` less one
    /// byte, and whole -- and equivalence partitioning -- one moment, two,
    /// and one beside the other kinds. Oracle: socket(7) -- `SO_TIMESTAMPNS`
    /// writes one `SCM_TIMESTAMPNS` message of a `struct timespec`, the
    /// moment the datagram was received.
    #[test]
    fn an_scm_timestampns_message_says_the_first_whole_moment() {
        let read = |data: &[u8]| ControlMessages::of(&message(libc::SCM_TIMESTAMPNS, data)).time;
        let moment = |tv_sec, tv_nsec| Some(Timespec { tv_sec, tv_nsec });
        assert_eq!(read(&timespec(1_767_225_600, 7)), moment(1_767_225_600, 7));
        // A message shorter than a `struct timespec` says no moment, and
        // the first whole one is the moment.
        assert_eq!(read(&timespec(1, 1)[..TIMESPEC - 1]), None);
        let mut three = message(libc::SCM_TIMESTAMPNS, &timespec(1, 1)[..TIMESPEC - 1]);
        three.extend(message(libc::SCM_TIMESTAMPNS, &timespec(2, 2)));
        three.extend(message(libc::SCM_TIMESTAMPNS, &timespec(3, 3)));
        assert_eq!(ControlMessages::of(&three).time, moment(2, 2));
        // Beside the sender and the rights, each read as its own.
        let mut all = message(libc::SCM_CREDENTIALS, &ucred(7, 1000, 100));
        all.extend(message(libc::SCM_TIMESTAMPNS, &timespec(4, 4)));
        all.extend(rights(&[9]));
        let read = ControlMessages::of(&all);
        assert_eq!(read.time, moment(4, 4));
        assert_eq!(read.numbers, [9]);
        assert_eq!(
            read.credentials.map(|sender| sender.uid.as_raw()),
            Some(1000)
        );
        // At another level, the kind's number is no moment.
        let mut other_level = message(libc::SCM_TIMESTAMPNS, &timespec(5, 5));
        other_level[ALIGNMENT..ALIGNMENT + 4].copy_from_slice(&libc::IPPROTO_IP.to_ne_bytes());
        assert_eq!(ControlMessages::of(&other_level).time, None);
        assert_eq!(
            libc::SCM_TIMESTAMPNS.cast_unsigned(),
            linux_raw_sys::net::SCM_TIMESTAMPNS
        );
    }

    /// The test's own walk of `control`, by cmsg(3)'s rules and none of
    /// the reader's code: each header read where all of it lies in the
    /// bytes, its message where its length is no shorter than a header and
    /// its data lies in the bytes; the next header at its length rounded
    /// up to a `size_t`. The numbers of the `SCM_RIGHTS` messages, and the
    /// last whole `SCM_CREDENTIALS` message's ids.
    fn walked(control: &[u8]) -> (Vec<i32>, Option<(i32, u32, u32)>) {
        let (mut numbers, mut credentials) = (Vec::new(), None);
        let mut rest = control;
        while rest.len() >= HEADER {
            let length = usize::from_ne_bytes(rest[..8].try_into().expect("eight bytes"));
            if length < HEADER || length > rest.len() {
                break;
            }
            let level = i32::from_ne_bytes(rest[8..12].try_into().expect("four bytes"));
            let kind = i32::from_ne_bytes(rest[12..16].try_into().expect("four bytes"));
            let data = &rest[HEADER..length];
            if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
                for at in (0..data.len() / 4).map(|index| index * 4) {
                    numbers.push(i32::from_ne_bytes(
                        data[at..at + 4].try_into().expect("four bytes"),
                    ));
                }
            }
            if level == libc::SOL_SOCKET && kind == libc::SCM_CREDENTIALS && data.len() >= 12 {
                let word = |at: usize| data[at..at + 4].try_into().expect("four bytes");
                credentials = Some((
                    i32::from_ne_bytes(word(0)),
                    u32::from_ne_bytes(word(4)),
                    u32::from_ne_bytes(word(8)),
                ));
            }
            rest = rest.get(length.next_multiple_of(8)..).unwrap_or_default();
        }
        (numbers, credentials)
    }

    /// The ids [`walked`] found, as [`ControlMessages`] says a sender.
    fn as_said(credentials: Option<(i32, u32, u32)>) -> Option<UCred> {
        credentials.and_then(|(pid, uid, gid)| {
            super::super::sockopt::credentials(libc::ucred { pid, uid, gid }).ok()
        })
    }

    /// A datagram socket of the standard library's on the loopback's IPv6
    /// address, which sends the flow label its destination says
    /// (`IPV6_FLOWINFO_SEND`) and is told of what the kernel refused of it
    /// (`IPV6_RECVERR`), the option set through the crate's own call.
    fn labelled_sender() -> std::net::UdpSocket {
        let sender = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("bound");
        for option in [libc::IPV6_FLOWINFO_SEND, libc::IPV6_RECVERR] {
            crate::raw::net::setsockopt(
                sender.as_fd(),
                libc::IPPROTO_IPV6,
                option,
                &libc::c_int::from(true),
            )
            .expect("set");
        }
        sender
    }

    /// The address the kernel wrote of the datagram `sender` sent and the
    /// loopback refused, waited for by poll(2): `sin6_addr` as the
    /// datagram's destination and `sin6_flowinfo` as the flow label of its
    /// header, which came back inside the `ICMPv6` error
    /// (`ipv6_recv_error`). Its bytes and their length.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn returned(sender: &std::net::UdpSocket) -> ([u8; LONGEST], usize) {
        let within = crate::time::Timespec {
            tv_sec: 30,
            tv_nsec: 0,
        };
        let mut told = [crate::event::PollFd::new(
            sender,
            crate::event::PollFlags::ERROR,
        )];
        assert_eq!(crate::event::poll(&mut told, Some(&within)), Ok(1));
        let mut address = [0_u8; LONGEST];
        let mut data = [0_u8; 16];
        let came =
            crate::raw::net::recvmsg(sender.as_fd(), &mut data, &mut address, libc::MSG_ERRQUEUE)
                .expect("the error");
        (address, came.address)
    }

    /// The flow label of `sockaddr_in6`'s bytes as the kernel holds it:
    /// `sin6_flowinfo`, a `__be32`, its low 20 bits.
    fn label(address: &[u8; LONGEST]) -> u32 {
        u32::from_be_bytes([address[4], address[5], address[6], address[7]])
            & libc::IPV6_FLOWINFO_FLOWLABEL.cast_unsigned()
    }

    /// Technique: a round trip through the kernel (archreview-r74 Q2-2).
    /// Oracle: specification -- ipv6(7), RFC 6437: a datagram sent with
    /// `IPV6_FLOWINFO_SEND` carries the flow label of its destination's
    /// `sin6_flowinfo`, a `__be32`; the kernel writes the label of a
    /// refused datagram's header, which an `ICMPv6` error brought back, into
    /// the address an error-queue read says (UDP's own receive writes
    /// nought there), in the same network order. The standard library
    /// writes `SocketAddrV6::flowinfo` into that field unchanged, so the
    /// label's network bytes are its value in the machine's order; read
    /// here so, the address is sent by std's `UdpSocket::send_to` under
    /// the label the kernel wrote. Read in the network's order, as rustix
    /// reads it, the label said and the label sent are the bytes reversed.
    #[test]
    fn a_flow_label_the_kernel_wrote_is_sent_again_by_the_standard_library_s_socket() {
        const LABEL: u32 = 0x1_2345;
        let (_held, nobody) = atomos_testkit::listening::refusing_ipv6_datagrams();
        let sender = labelled_sender();
        let refused = SocketAddrV6::new(*nobody.ip(), nobody.port(), LABEL.to_be(), 0);
        sender.send_to(b"label", refused).expect("sent");
        let (written, length) = returned(&sender);
        assert_eq!(label(&written), LABEL, "the label of the datagram sent");
        let read = SocketAddrV6::try_from(SocketAddrAny::written(written, length)).expect("IPv6");
        assert_eq!(read, refused);
        let again = labelled_sender();
        again.send_to(b"label", read).expect("sent again");
        assert_eq!(label(&returned(&again).0), LABEL, "the label sent again");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_numbers_written_are_read_back_whole(
            numbers in proptest::collection::vec(any::<i32>(), 0..=MAX_DESCRIPTORS)
        ) {
            prop_assert_eq!(ControlMessages::of(&rights(&numbers)).numbers, numbers);
        }

        /// Technique: property, over any bytes, and messages of either
        /// kind among them. Oracle: cmsg(3)'s walk, by the test's own code
        /// ([`walked`]): the same numbers and sender; every number inside an
        /// `SCM_RIGHTS` message, so no more of them than its data holds.
        #[test]
        fn any_control_data_is_read_as_a_walk_of_its_headers_reads_it(
            noise in proptest::collection::vec(any::<u8>(), 0..256),
            numbers in proptest::collection::vec(any::<i32>(), 0..8),
            credentials in any::<(i32, u32, u32)>(),
            order in any::<u8>(),
        ) {
            let (pid, uid, gid) = credentials;
            let mut control = Vec::new();
            for part in 0..3 {
                match (usize::from(order) + part) % 3 {
                    0 => control.extend(rights(&numbers)),
                    1 => control.extend(message(libc::SCM_CREDENTIALS, &ucred(pid, uid, gid))),
                    _ => control.extend(&noise),
                }
            }
            for bytes in [&control[..], &noise[..]] {
                let read = ControlMessages::of(bytes);
                let (numbers, credentials) = walked(bytes);
                prop_assert!(read.numbers.len() * NUMBER <= bytes.len());
                prop_assert_eq!(&read.numbers, &numbers);
                prop_assert_eq!(read.credentials, as_said(credentials));
            }
        }
    }
}
