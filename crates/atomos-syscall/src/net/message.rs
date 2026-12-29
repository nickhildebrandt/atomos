// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `net::send_recv::msg` by Dan Gohman
// and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md); its control data held as bytes and read by safe code is
// atomos's own (decision 0125).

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
    /// How many bytes were put in the buffer.
    pub length: usize,
    /// How many came: where [`RecvFlags::TRUNC`] was asked of a datagram
    /// socket, its whole length -- more than were put where the buffer cut
    /// it, which is then said and never taken for whole; else as
    /// [`Received::length`].
    pub came: usize,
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
    /// own without `CAP_SETUID`.
    pub credentials: Option<super::sockopt::UCred>,
}

/// The size of a `size_t`, which every control message's header and data
/// are padded to (`CMSG_ALIGN`).
pub(crate) const ALIGNMENT: usize = std::mem::size_of::<usize>();

/// A control message's header, `struct cmsghdr`: its length, a `size_t`,
/// then its level and its type, an `int` each.
pub(crate) const HEADER: usize = aligned(std::mem::size_of::<libc::cmsghdr>());

/// `length` padded to [`ALIGNMENT`] (`CMSG_ALIGN`).
pub(crate) const fn aligned(length: usize) -> usize {
    length.div_ceil(ALIGNMENT) * ALIGNMENT
}

/// The bytes one control message of `data` bytes takes, its padding
/// included (`CMSG_SPACE`).
pub(crate) const fn space(data: usize) -> usize {
    HEADER + aligned(data)
}

/// The bytes of a descriptor's number in an `SCM_RIGHTS` message.
const NUMBER: usize = std::mem::size_of::<RawFd>();

/// The control data a receive makes room for: one `SCM_RIGHTS` message of
/// [`MAX_DESCRIPTORS`], the most one message carries.
pub(crate) const CONTROL: usize = space(MAX_DESCRIPTORS * NUMBER);

/// The control data of one `SCM_RIGHTS` message carrying `numbers`, none
/// for none.
pub(crate) fn rights(numbers: &[RawFd]) -> Vec<u8> {
    if numbers.is_empty() {
        return Vec::new();
    }
    let length = HEADER + numbers.len() * NUMBER;
    let mut control = vec![0_u8; space(numbers.len() * NUMBER)];
    control[..ALIGNMENT].copy_from_slice(&length.to_ne_bytes());
    control[ALIGNMENT..ALIGNMENT + 4].copy_from_slice(&libc::SOL_SOCKET.to_ne_bytes());
    control[ALIGNMENT + 4..ALIGNMENT + 8].copy_from_slice(&libc::SCM_RIGHTS.to_ne_bytes());
    let (slots, _) = control[HEADER..length].as_chunks_mut::<NUMBER>();
    for (slot, number) in slots.iter_mut().zip(numbers) {
        *slot = number.to_ne_bytes();
    }
    control
}

/// The descriptor numbers of every `SCM_RIGHTS` message in `control`, in
/// order, each once; every other message passed over.
pub(crate) fn rights_in(control: &[u8]) -> Vec<RawFd> {
    let mut numbers = Vec::new();
    each_message(control, |level, kind, data| {
        if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
            let (each, _) = data.as_chunks::<NUMBER>();
            numbers.extend(each.iter().copied().map(RawFd::from_ne_bytes));
        }
    });
    numbers
}

/// The sender an `SCM_CREDENTIALS` message in `control` names, the last
/// where there are several; none where there is none, or one too short for
/// a `struct ucred` or of a user the reader's namespace cannot name.
pub(crate) fn credentials_in(control: &[u8]) -> Option<super::sockopt::UCred> {
    let mut found = None;
    each_message(control, |level, kind, data| {
        if level == libc::SOL_SOCKET
            && kind == libc::SCM_CREDENTIALS
            && let Some(ucred) = data.first_chunk::<12>()
        {
            let word = |at: usize| [ucred[at], ucred[at + 1], ucred[at + 2], ucred[at + 3]];
            found = super::sockopt::credentials(libc::ucred {
                pid: libc::pid_t::from_ne_bytes(word(0)),
                uid: libc::uid_t::from_ne_bytes(word(4)),
                gid: libc::gid_t::from_ne_bytes(word(8)),
            })
            .ok();
        }
    });
    found
}

/// Hands `visit` each message of `control` -- its level, its type and its
/// data --, in order. A message whose header says a length the control
/// data does not hold ends the reading, as `CMSG_NXTHDR` ends it.
pub(crate) fn each_message(control: &[u8], mut visit: impl FnMut(libc::c_int, libc::c_int, &[u8])) {
    let mut at = 0;
    while let Some(header) = control.get(at..at + HEADER) {
        let mut word = [0_u8; ALIGNMENT];
        word.copy_from_slice(&header[..ALIGNMENT]);
        let length = usize::from_ne_bytes(word);
        // A length past the buffer ends the reading, never the arithmetic.
        let start = at + HEADER;
        let Some(data) = length
            .checked_sub(HEADER)
            .and_then(|data| start.checked_add(data))
            .and_then(|end| control.get(start..end))
        else {
            break;
        };
        let integer = |from: usize| {
            let mut bytes = [0_u8; 4];
            bytes.copy_from_slice(&header[from..from + 4]);
            libc::c_int::from_ne_bytes(bytes)
        };
        visit(integer(ALIGNMENT), integer(ALIGNMENT + 4), data);
        at += aligned(length);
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

/// `recvmsg(2)`: what came, up to the buffer's length, every descriptor
/// sent beside it, owned and closed when the process executes a program,
/// the sender's address, and the moment the kernel received it where the
/// socket keeps that (`SCM_TIMESTAMPNS`).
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
        length: received.came.min(buffer.len()),
        came: received.came,
        from: (received.address > 0).then(|| SocketAddrAny::written(address, received.address)),
        time: received_at(&received.control),
        descriptors: received.descriptors,
        descriptors_cut: received.flags & libc::MSG_CTRUNC != 0,
        credentials: credentials_in(&received.control),
    })
}

/// The moment a datagram was received, from the control messages the
/// kernel wrote with it (cmsg(3)): the first `SCM_TIMESTAMPNS` of level
/// `SOL_SOCKET`, a `struct timespec`. Each message is a header -- its
/// length, which counts the header, its level and its type -- and its
/// data, the next after it on the alignment of a `size_t`; a message that
/// says a length shorter than its header or longer than what is left ends
/// the reading, as `CMSG_NXTHDR` does.
pub(super) fn received_at(control: &[u8]) -> Option<Timespec> {
    const WORD: usize = std::mem::size_of::<usize>();
    const HEADER: usize = std::mem::size_of::<libc::cmsghdr>();
    let mut rest = control;
    while rest.len() >= HEADER {
        let length = usize::from_ne_bytes(rest.get(..WORD)?.try_into().ok()?);
        let level = i32::from_ne_bytes(rest.get(WORD..WORD + 4)?.try_into().ok()?);
        let kind = i32::from_ne_bytes(rest.get(WORD + 4..WORD + 8)?.try_into().ok()?);
        if length < HEADER || length > rest.len() {
            return None;
        }
        if level == libc::SOL_SOCKET && kind == libc::SCM_TIMESTAMPNS {
            let data = rest.get(HEADER..length)?;
            return Some(Timespec {
                tv_sec: i64::from_ne_bytes(data.get(..8)?.try_into().ok()?),
                tv_nsec: i64::from_ne_bytes(data.get(8..16)?.try_into().ok()?),
            });
        }
        rest = rest.get(length.next_multiple_of(WORD)..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Seek as _, Write as _};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::super::{AddressFamily, RecvFlags, SocketAddrUnix, SocketType};
    use super::{
        CONTROL, HEADER, MAX_DESCRIPTORS, NUMBER, SendFlags, credentials_in, rights, rights_in,
        send_vectored, sendmsg, sendmsg_to, space,
    };

    /// A connected pair of Unix sockets of `kind`.
    fn pair(kind: SocketType) -> (OwnedFd, OwnedFd) {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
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
        let mut file = atomos_syscall_process::temporary::unnamed_file().expect("a file");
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
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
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

        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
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
            Err(Errno::from_raw_os_error(libc::EPIPE))
        );
        let unconnected =
            super::super::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        assert_eq!(
            super::recvmsg(&unconnected, &mut [0_u8; 1], RecvFlags::empty()).map(drop),
            Err(Errno::from_raw_os_error(libc::EINVAL))
        );
    }

    #[test]
    fn the_control_data_s_layout_is_the_kernel_s() {
        // x86-64's and every LP64 target's: a 16-byte header, a descriptor
        // padded to eight.
        assert_eq!(HEADER, 16);
        assert_eq!(space(NUMBER), 24);
        assert_eq!(CONTROL, 16 + 1016);
        let control = rights(&[3, 4]);
        assert_eq!(control.len(), 24);
        assert_eq!(&control[..8], &24_usize.to_ne_bytes());
        assert_eq!(rights_in(&control), [3, 4]);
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
            libc::MSG_CMSG_CLOEXEC.cast_unsigned(),
            linux_raw_sys::net::MSG_CMSG_CLOEXEC
        );
    }

    /// Control data of another kind, cut short, or with a length past its end
    /// yields no descriptor number beyond the rights it holds whole.
    ///
    /// Verifies: SC-10
    #[test]
    fn control_data_of_another_kind_or_cut_short_yields_no_descriptor() {
        // SCM_CREDENTIALS, passed over; then rights; then a header whose
        // length runs past the data, which ends the reading.
        let mut control = vec![0_u8; 16 + 16];
        control[..8].copy_from_slice(&(16_usize + 12).to_ne_bytes());
        control[8..12].copy_from_slice(&libc::SOL_SOCKET.to_ne_bytes());
        control[12..16].copy_from_slice(&libc::SCM_CREDENTIALS.to_ne_bytes());
        control.extend(rights(&[7]));
        let mut runaway = rights(&[9]);
        runaway[..8].copy_from_slice(&1000_usize.to_ne_bytes());
        control.extend(runaway);
        assert_eq!(rights_in(&control), [7]);
        // Its twelve noughts read as root, of a process the reader cannot
        // see.
        let noughts = credentials_in(&control).expect("credentials");
        assert_eq!((noughts.uid.as_raw(), noughts.pid), (0, None));
        // A sender's credentials: process 7, root.
        let mut said = vec![0_u8; 16 + 16];
        said[..8].copy_from_slice(&(16_usize + 12).to_ne_bytes());
        said[8..12].copy_from_slice(&libc::SOL_SOCKET.to_ne_bytes());
        said[12..16].copy_from_slice(&libc::SCM_CREDENTIALS.to_ne_bytes());
        said[16..20].copy_from_slice(&7_i32.to_ne_bytes());
        said.extend(rights(&[8]));
        let sender = credentials_in(&said).expect("a sender");
        assert_eq!(sender.uid.as_raw(), 0);
        assert_eq!(sender.pid.map(|pid| pid.as_raw_nonzero().get()), Some(7));
        // One the reader cannot name, the overflow of `cred_to_ucred`.
        said[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(credentials_in(&said), None);
        let mut short = rights(&[5]);
        short[..8].copy_from_slice(&3_usize.to_ne_bytes());
        assert_eq!(rights_in(&short), Vec::<i32>::new());
        assert_eq!(rights_in(&[0_u8; 7]), Vec::<i32>::new());
        // A length the arithmetic cannot hold ends the reading too.
        let mut endless = rights(&[6]);
        endless[..8].copy_from_slice(&usize::MAX.to_ne_bytes());
        let mut control = rights(&[7]);
        control.extend(endless);
        assert_eq!(rights_in(&control), [7]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_numbers_written_are_read_back_whole(
            numbers in proptest::collection::vec(any::<i32>(), 0..=MAX_DESCRIPTORS)
        ) {
            prop_assert_eq!(rights_in(&rights(&numbers)), numbers);
        }

        #[test]
        fn any_control_data_is_read_without_a_panic(
            control in proptest::collection::vec(any::<u8>(), 0..256)
        ) {
            let numbers = rights_in(&control);
            prop_assert!(numbers.len() * NUMBER <= control.len());
        }
    }
}
