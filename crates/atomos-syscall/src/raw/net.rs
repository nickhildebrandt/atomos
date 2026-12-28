// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/net`) by Dan
// Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! Sockets: made, bound, connected, listened on, accepted, sent and
//! received on -- a message with its control messages among them -- their
//! options; a network card's index and flags, and the list of every card.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use atomos_syscall_process::Errno;

use super::{Zeroable, checked, counted, owned, zeroed};

/// An address's length as the calls take it.
fn length(bytes: &[u8]) -> Result<libc::socklen_t, Errno> {
    libc::socklen_t::try_from(bytes.len()).map_err(|_| Errno::INVAL)
}

/// The length of an option's value of type `T`, as the calls take it.
fn length_of<T>() -> Result<libc::socklen_t, Errno> {
    libc::socklen_t::try_from(std::mem::size_of::<T>()).map_err(|_| Errno::INVAL)
}

/// `socket(2)`.
pub(crate) fn socket(family: i32, kind: i32, protocol: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: integers only; SC-5 for what it returns.
    owned(unsafe { libc::socket(family, kind, protocol) })
}

/// `socketpair(2)`: two sockets connected to each other.
pub(crate) fn socketpair(
    family: i32,
    kind: i32,
    protocol: i32,
) -> Result<(OwnedFd, OwnedFd), Errno> {
    let mut pair = [-1; 2];
    // SAFETY: integers, and an array of two the call writes the two
    // descriptors into; SC-5 for them, each owned once below.
    checked(unsafe { libc::socketpair(family, kind, protocol, pair.as_mut_ptr()) })?;
    // SAFETY: SC-5 -- the kernel wrote both for this call, which
    // succeeded, and nothing else owns them.
    Ok(unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) })
}

/// `bind(2)`.
pub(crate) fn bind(socket: BorrowedFd<'_>, address: &[u8]) -> Result<(), Errno> {
    let length = length(address)?;
    // SAFETY: SC-2; SC-6 -- the address's bytes and their length, which
    // the call only reads.
    checked(unsafe { libc::bind(socket.as_raw_fd(), address.as_ptr().cast(), length) }).map(drop)
}

/// `connect(2)`.
pub(crate) fn connect(socket: BorrowedFd<'_>, address: &[u8]) -> Result<(), Errno> {
    let length = length(address)?;
    // SAFETY: SC-2; SC-6 as `bind`.
    checked(unsafe { libc::connect(socket.as_raw_fd(), address.as_ptr().cast(), length) }).map(drop)
}

/// `listen(2)`.
pub(crate) fn listen(socket: BorrowedFd<'_>, backlog: i32) -> Result<(), Errno> {
    // SAFETY: SC-2; an integer.
    checked(unsafe { libc::listen(socket.as_raw_fd(), backlog) }).map(drop)
}

/// `shutdown(2)`.
pub(crate) fn shutdown(socket: BorrowedFd<'_>, how: i32) -> Result<(), Errno> {
    // SAFETY: SC-2; an integer.
    checked(unsafe { libc::shutdown(socket.as_raw_fd(), how) }).map(drop)
}

/// `accept4(2)`, the peer's address not asked for.
pub(crate) fn accept4(socket: BorrowedFd<'_>, flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2; both pointers for the address are null, which the call
    // takes as "not asked for"; SC-5 for what it returns.
    owned(unsafe {
        libc::accept4(
            socket.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            flags,
        )
    })
}

/// `accept4(2)`, the peer's address written into `address`: the
/// connection, and the address's length.
pub(crate) fn accept4_from(
    socket: BorrowedFd<'_>,
    flags: i32,
    address: &mut [u8; crate::net::LONGEST],
) -> Result<(OwnedFd, usize), Errno> {
    let mut length = length(address)?;
    // SAFETY: SC-2; SC-6 -- the address's buffer and its length, which the
    // call writes no further than and sets to what it wrote, clamped below;
    // SC-5 for what it returns.
    let connection = owned(unsafe {
        libc::accept4(
            socket.as_raw_fd(),
            address.as_mut_ptr().cast(),
            &raw mut length,
            flags,
        )
    })?;
    Ok((
        connection,
        usize::try_from(length)
            .unwrap_or(0)
            .min(crate::net::LONGEST),
    ))
}

/// `getsockname(2)`: the address's bytes the kernel wrote, and their
/// length.
pub(crate) fn getsockname(
    socket: BorrowedFd<'_>,
    address: &mut [u8; crate::net::LONGEST],
) -> Result<usize, Errno> {
    let mut length = length(address)?;
    // SAFETY: SC-2; SC-6 -- a buffer and its length, which the call
    // writes no further than and sets to what it wrote, clamped by the
    // reader (`SocketAddrAny::written`).
    checked(unsafe {
        libc::getsockname(
            socket.as_raw_fd(),
            address.as_mut_ptr().cast(),
            &raw mut length,
        )
    })?;
    Ok(usize::try_from(length).unwrap_or(0))
}

/// `sendto(2)`, with no flags.
pub(crate) fn sendto(socket: BorrowedFd<'_>, data: &[u8], address: &[u8]) -> Result<usize, Errno> {
    let length = length(address)?;
    // SAFETY: SC-2; the data is a slice the call reads and its length;
    // SC-6 for the address.
    counted(unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            data.as_ptr().cast(),
            data.len(),
            0,
            address.as_ptr().cast(),
            length,
        )
    })
}

/// `send(2)` to whatever the socket is connected or bound to, never
/// raising `SIGPIPE`.
pub(crate) fn send(socket: BorrowedFd<'_>, data: &[u8]) -> Result<usize, Errno> {
    // SAFETY: SC-2; the data is a slice the call reads and its length.
    counted(unsafe {
        libc::send(
            socket.as_raw_fd(),
            data.as_ptr().cast(),
            data.len(),
            libc::MSG_NOSIGNAL,
        )
    })
}

/// `recvfrom(2)`, and the sender's address where `address` is given: how
/// many bytes came, which may be more than the buffer with `MSG_TRUNC`,
/// and the address's length.
pub(crate) fn recvfrom(
    socket: BorrowedFd<'_>,
    buffer: &mut [u8],
    flags: i32,
    address: Option<&mut [u8; crate::net::LONGEST]>,
) -> Result<(usize, usize), Errno> {
    let mut length = libc::socklen_t::try_from(crate::net::LONGEST).map_err(|_| Errno::INVAL)?;
    let (pointer, length_pointer) = match address {
        Some(address) => (address.as_mut_ptr().cast(), &raw mut length),
        None => (std::ptr::null_mut(), std::ptr::null_mut()),
    };
    // SAFETY: SC-2; SC-3 -- the buffer and its length, the count read
    // clamped by the caller; SC-6 -- the address's buffer and its length,
    // or two null pointers, which the call takes as "not asked for".
    let received = counted(unsafe {
        libc::recvfrom(
            socket.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            flags,
            pointer,
            length_pointer,
        )
    })?;
    Ok((received, usize::try_from(length).unwrap_or(0)))
}

/// `sendmsg(2)` of `data`, with `descriptors` beside it as one
/// `SCM_RIGHTS` message where there are any, to `address` where one is
/// given: how many bytes were sent.
pub(crate) fn sendmsg(
    socket: BorrowedFd<'_>,
    data: &[u8],
    descriptors: &[BorrowedFd<'_>],
    address: Option<&[u8]>,
    flags: i32,
) -> Result<usize, Errno> {
    let numbers: Vec<libc::c_int> = descriptors
        .iter()
        .map(std::os::fd::AsRawFd::as_raw_fd)
        .collect();
    let control = crate::net::message::rights(&numbers);
    let mut vector = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    let mut message: libc::msghdr = zeroed();
    message.msg_iov = &raw mut vector;
    message.msg_iovlen = 1;
    if !control.is_empty() {
        message.msg_control = control.as_ptr().cast_mut().cast();
        message.msg_controllen = control.len();
    }
    if let Some(address) = address {
        message.msg_name = address.as_ptr().cast_mut().cast();
        message.msg_namelen = length(address)?;
    }
    // SAFETY: SC-2 for the socket and for every descriptor the control data
    // names, each borrowed for the call; SC-4 -- a `msghdr` of this frame
    // whose pointers are the data's slice and its one `iovec`, the control
    // data and the address, each borrowed for the call with its length,
    // and which the kernel only reads; SC-6 for the address; SC-10 for the
    // control data, written by `net::message::rights` from the numbers of
    // the borrowed descriptors above.
    counted(unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, flags) })
}

/// What `recvmsg(2)` said: how many bytes came -- more than the buffer
/// holds where `MSG_TRUNC` asked for a datagram's whole length -- the
/// length of the sender's address, the control data the kernel wrote,
/// every descriptor an `SCM_RIGHTS` message of it brought, owned, and the
/// message's flags.
pub(crate) struct Received {
    /// The bytes that came.
    pub(crate) came: usize,
    /// The sender's address's length, clamped to its buffer.
    pub(crate) address: usize,
    /// The control data, as long as the kernel wrote it.
    pub(crate) control: Vec<u8>,
    /// The descriptors it brought, each owned once.
    pub(crate) descriptors: Vec<OwnedFd>,
    /// The message's flags (`MSG_CTRUNC` and the like).
    pub(crate) flags: i32,
}

/// `recvmsg(2)` into `buffer`, with `MSG_CMSG_CLOEXEC`, the sender's
/// address into `address`, and room for the control data of
/// `net::message::CONTROL` bytes.
pub(crate) fn recvmsg(
    socket: BorrowedFd<'_>,
    buffer: &mut [u8],
    address: &mut [u8; crate::net::LONGEST],
    flags: i32,
) -> Result<Received, Errno> {
    let mut control = vec![0_u8; crate::net::message::CONTROL];
    let mut vector = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut message: libc::msghdr = zeroed();
    message.msg_name = address.as_mut_ptr().cast();
    message.msg_namelen = length(address)?;
    message.msg_iov = &raw mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len();
    // SAFETY: SC-2; SC-3 -- the one `iovec` is the buffer and its length,
    // the count read clamped by the caller; SC-4 -- a `msghdr` of this
    // frame, borrowed for the call alone; SC-6 -- the address's buffer and
    // its length, which the call sets to what it wrote, clamped below;
    // SC-10 -- the control data a buffer of this frame and its length,
    // which the kernel writes no further than and sets to what it wrote,
    // clamped below.
    let came = counted(unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &raw mut message,
            flags | libc::MSG_CMSG_CLOEXEC,
        )
    })?;
    control.truncate(message.msg_controllen.min(control.len()));
    let descriptors = crate::net::message::rights_in(&control)
        .into_iter()
        .map(|number| {
            // SAFETY: SC-10 -- a number of an `SCM_RIGHTS` message the
            // kernel wrote into this call's control data: a descriptor it
            // installed for this call, which nothing else owns, owned here
            // once, as `rights_in` lists each number it read once.
            unsafe { OwnedFd::from_raw_fd(number) }
        })
        .collect();
    Ok(Received {
        came,
        address: usize::try_from(message.msg_namelen)
            .unwrap_or(0)
            .min(crate::net::LONGEST),
        control,
        descriptors,
        flags: message.msg_flags,
    })
}

/// `sendmsg(2)` of `parts` in their order as one send, with no control
/// data and no address, never raising `SIGPIPE`: how many bytes went.
/// At most `UIO_MAXIOV` parts are handed over; those past it are not sent.
pub(crate) fn sendmsg_vectored(
    socket: BorrowedFd<'_>,
    parts: &[std::io::IoSlice<'_>],
) -> Result<usize, Errno> {
    let parts = &parts[..parts.len().min(MOST_PARTS)];
    let mut message: libc::msghdr = zeroed();
    // An `IoSlice` is a `struct iovec` on Unix, the standard library's
    // promise: the slice is the array the kernel reads.
    message.msg_iov = parts.as_ptr().cast_mut().cast();
    message.msg_iovlen = parts.len();
    // SAFETY: SC-2; SC-4 -- a `msghdr` of this frame whose one pointer is
    // `parts`, an array of `struct iovec` (std's `IoSlice` is
    // ABI-compatible with it) of the length it is told, each element a
    // borrowed slice and its length, which the kernel only reads.
    counted(unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL) })
}

/// `UIO_MAXIOV`: the most parts one `sendmsg(2)` takes.
const MOST_PARTS: usize = 1024;

/// The most messages one [`recvmmsg`] or [`sendmmsg`] makes room for.
pub(crate) const MOST_MESSAGES: usize = 64;

/// What `recvmmsg(2)` wrote of one message: the bytes that came, the
/// sender's address's length, the control data's length, each clamped to
/// its room, and the message's flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Told {
    /// The bytes put in its room.
    pub(crate) length: usize,
    /// The sender's address's length.
    pub(crate) address: usize,
    /// The control data's length.
    pub(crate) control: usize,
    /// `msg_flags`: `MSG_TRUNC`, `MSG_CTRUNC`.
    pub(crate) flags: i32,
}

impl Told {
    /// Whether the message was longer than its room, and cut
    /// (`MSG_TRUNC`).
    pub(crate) const fn cut(&self) -> bool {
        self.flags & libc::MSG_TRUNC != 0
    }
}

/// `recvmmsg(2)` with `MSG_DONTWAIT` and no timeout: up to as many messages
/// as `told` has room for, at most [`MOST_MESSAGES`], each into its
/// `size` bytes of `data`, its sender's address into its slot of
/// `addresses` and its control data into its `control_size` bytes of
/// `control`; how many came, each said in `told`.
pub(crate) fn recvmmsg(
    socket: BorrowedFd<'_>,
    data: &mut [u8],
    size: usize,
    addresses: &mut [[u8; crate::net::LONGEST]],
    control: &mut [u8],
    control_size: usize,
    told: &mut [Told],
) -> Result<usize, Errno> {
    if size == 0 || control_size == 0 {
        return Err(Errno::INVAL);
    }
    let count = told
        .len()
        .min(MOST_MESSAGES)
        .min(data.len() / size)
        .min(addresses.len())
        .min(control.len() / control_size);
    let mut vectors = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; MOST_MESSAGES];
    let mut headers: [libc::mmsghdr; MOST_MESSAGES] = std::array::from_fn(|_| libc::mmsghdr {
        msg_hdr: zeroed(),
        msg_len: 0,
    });
    if count == 0 {
        return Ok(0);
    }
    let address_length =
        libc::socklen_t::try_from(crate::net::LONGEST).map_err(|_| Errno::INVAL)?;
    for ((vector, header), ((room, address), control)) in vectors
        .iter_mut()
        .zip(headers.iter_mut())
        .zip(
            data.chunks_exact_mut(size)
                .zip(addresses.iter_mut())
                .zip(control.chunks_exact_mut(control_size)),
        )
        .take(count)
    {
        vector.iov_base = room.as_mut_ptr().cast();
        vector.iov_len = room.len();
        header.msg_hdr.msg_name = address.as_mut_ptr().cast();
        header.msg_hdr.msg_namelen = address_length;
        header.msg_hdr.msg_iov = std::ptr::from_mut(vector);
        header.msg_hdr.msg_iovlen = 1;
        header.msg_hdr.msg_control = control.as_mut_ptr().cast();
        header.msg_hdr.msg_controllen = control.len();
    }
    let vlen = libc::c_uint::try_from(count).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-2; SC-3 -- each message's one `iovec` is its own disjoint
    // chunk of `data` and that chunk's length, and the kernel writes no
    // further; SC-4 -- the `mmsghdr`s of this frame, `count` of them, each
    // pointing at its own chunks, borrowed mutably for the call alone;
    // SC-6 -- each address's buffer and its length, which the kernel sets
    // to what it wrote, clamped below; SC-10 -- each control buffer its own
    // chunk and its length, clamped below; the timeout is null, which the
    // call takes as none.
    let came = checked(unsafe {
        libc::recvmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            vlen,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut(),
        )
    })?;
    let came = usize::try_from(came).unwrap_or(0).min(count);
    for (said, header) in told.iter_mut().zip(&headers).take(came) {
        *said = Told {
            length: usize::try_from(header.msg_len).unwrap_or(0).min(size),
            address: usize::try_from(header.msg_hdr.msg_namelen)
                .unwrap_or(0)
                .min(crate::net::LONGEST),
            control: header.msg_hdr.msg_controllen.min(control_size),
            flags: header.msg_hdr.msg_flags,
        };
    }
    Ok(came)
}

/// One message [`sendmmsg`] sends: its bytes, the address it goes to and
/// its control data, each in the kernel's form.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Outgoing<'a> {
    /// What it carries.
    pub(crate) data: &'a [u8],
    /// Where it goes, an address's bytes (SC-6).
    pub(crate) address: &'a [u8],
    /// Its control data (SC-10), empty for none.
    pub(crate) control: &'a [u8],
}

/// `sendmmsg(2)` with `MSG_DONTWAIT`: up to [`MOST_MESSAGES`] of
/// `messages` sent in their order; how many went.
pub(crate) fn sendmmsg(socket: BorrowedFd<'_>, messages: &[Outgoing<'_>]) -> Result<usize, Errno> {
    let count = messages.len().min(MOST_MESSAGES);
    let mut vectors = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; MOST_MESSAGES];
    let mut headers: [libc::mmsghdr; MOST_MESSAGES] = std::array::from_fn(|_| libc::mmsghdr {
        msg_hdr: zeroed(),
        msg_len: 0,
    });
    for ((vector, header), message) in vectors
        .iter_mut()
        .zip(headers.iter_mut())
        .zip(messages)
        .take(count)
    {
        vector.iov_base = message.data.as_ptr().cast_mut().cast();
        vector.iov_len = message.data.len();
        header.msg_hdr.msg_name = message.address.as_ptr().cast_mut().cast();
        header.msg_hdr.msg_namelen = length(message.address)?;
        header.msg_hdr.msg_iov = std::ptr::from_mut(vector);
        header.msg_hdr.msg_iovlen = 1;
        if !message.control.is_empty() {
            header.msg_hdr.msg_control = message.control.as_ptr().cast_mut().cast();
            header.msg_hdr.msg_controllen = message.control.len();
        }
    }
    let vlen = libc::c_uint::try_from(count).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-2; SC-4 -- the `mmsghdr`s of this frame, `count` of them,
    // each pointing at one message's data and its one `iovec`, its address
    // and its control data, each borrowed for the call with its length,
    // which the kernel only reads (it writes `msg_len` alone, a field of
    // the frame's own headers); SC-6 for each address; SC-10 for each
    // control data, written by `net::datagrams`.
    let sent = checked(unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            vlen,
            libc::MSG_DONTWAIT,
        )
    })?;
    Ok(usize::try_from(sent).unwrap_or(0).min(count))
}

/// `SO_ATTACH_REUSEPORT_CBPF` (the kernel's `asm-generic/socket.h`, 51),
/// which the C library's headers and `libc` do not name for x86-64.
pub(crate) const SO_ATTACH_REUSEPORT_CBPF: libc::c_int = 51;

/// `setsockopt(SO_ATTACH_REUSEPORT_CBPF)` of `program`, a classic BPF
/// program whose every instruction is one `net::filter::Instruction`
/// makes: the filter of the socket's whole `SO_REUSEPORT` group.
pub(crate) fn attach_reuseport_filter(
    socket: BorrowedFd<'_>,
    program: &[libc::sock_filter],
) -> Result<(), Errno> {
    let fprog = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| Errno::INVAL)?,
        filter: program.as_ptr().cast_mut(),
    };
    let length = length_of::<libc::sock_fprog>()?;
    // SAFETY: as `attach_filter`'s: SC-2; SC-4 -- a `struct sock_fprog`,
    // borrowed for the call, and its size; SC-7's rule for an address
    // beside its count -- its filter is `program`'s address and length,
    // borrowed for the call, which the kernel only reads and copies.
    checked(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_ATTACH_REUSEPORT_CBPF,
            (&raw const fprog).cast(),
            length,
        )
    })
    .map(drop)
}

/// `setsockopt(SO_ATTACH_FILTER)` of `program`, a classic BPF program
/// whose every instruction is one `net::filter::Instruction` makes.
pub(crate) fn attach_filter(
    socket: BorrowedFd<'_>,
    program: &[libc::sock_filter],
) -> Result<(), Errno> {
    let fprog = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| Errno::INVAL)?,
        filter: program.as_ptr().cast_mut(),
    };
    let length = length_of::<libc::sock_fprog>()?;
    // SAFETY: SC-2; SC-4 -- a `struct sock_fprog`, borrowed for the call,
    // and its size; SC-7's rule for an address beside its count -- its
    // filter is `program`'s address and its length `program`'s, borrowed
    // for the call, which the kernel only reads and copies.
    checked(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const fprog).cast(),
            length,
        )
    })
    .map(drop)
}

/// A value an option of `setsockopt(2)` and `getsockopt(2)` is.
///
/// # Safety
///
/// An implementation promises that the type is the C type of every option
/// it is read or written as (SC-4): the kernel writes as many bytes as the
/// option's own type has, up to the length it is told, and a type that
/// does not match would be read with bytes of another's.
// SAFETY: SC-4 -- a declaration, no unsafe operation: it makes every
// implementation an `unsafe impl` that answers for the promise above.
pub(crate) unsafe trait OptionValue: Zeroable {}

// SAFETY: SC-4 -- `int`, the type of SO_REUSEADDR, SO_REUSEPORT,
// SO_BROADCAST, SO_KEEPALIVE, IPV6_V6ONLY, SO_DOMAIN, IP_MULTICAST_TTL,
// IPV6_MULTICAST_IF, IPV6_MULTICAST_HOPS, SO_TIMESTAMPNS, TCP_KEEPIDLE and
// TCP_KEEPINTVL, and the `unsigned int` of TCP_USER_TIMEOUT, of an `int`'s
// size: the options `net::sockopt` reads and sets as one; and of
// SO_LOCK_FILTER, which `net::filter` sets.
unsafe impl OptionValue for libc::c_int {}
// SAFETY: SC-4 -- `struct timeval`, the type of SO_RCVTIMEO and
// SO_SNDTIMEO.
unsafe impl OptionValue for libc::timeval {}
// SAFETY: SC-4 -- `struct linger`, the type of SO_LINGER.
unsafe impl OptionValue for libc::linger {}
// SAFETY: SC-4 -- `struct ucred`, the type of SO_PEERCRED.
unsafe impl OptionValue for libc::ucred {}
// SAFETY: SC-4 -- `struct ip_mreqn`, the type IP_MULTICAST_IF is set with
// to name a network card by its index (ip(7)).
unsafe impl OptionValue for libc::ip_mreqn {}

// SAFETY: SC-4 -- an integer: all-zero bytes are its value 0.
unsafe impl Zeroable for libc::c_int {}

/// `setsockopt(2)` of a value of the option's type.
pub(crate) fn setsockopt<T: OptionValue>(
    socket: BorrowedFd<'_>,
    level: i32,
    name: i32,
    value: &T,
) -> Result<(), Errno> {
    let length = length_of::<T>()?;
    // SAFETY: SC-2; SC-4 -- the option's value is the C type `net::sockopt`
    // pairs with this level and name (an `int`, a `timeval`, a `linger`,
    // an `ip_mreqn`), borrowed for the call, and its size.
    checked(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            std::ptr::from_ref(value).cast(),
            length,
        )
    })
    .map(drop)
}

/// `setsockopt(2)` of an option whose value is bytes of the length it is
/// told -- a network card's name (`SO_BINDTODEVICE`), a congestion
/// control's (`TCP_CONGESTION`) -- without a NUL.
pub(crate) fn setsockopt_bytes(
    socket: BorrowedFd<'_>,
    level: i32,
    name: i32,
    bytes: &[u8],
) -> Result<(), Errno> {
    let length = length(bytes)?;
    // SAFETY: SC-2; SC-4 -- an option defined with bytes of the length it
    // is told, which the kernel copies -- never more than that length,
    // and never more than its own bound (15 bytes of a card's name, 15 of
    // a congestion control's) -- and only reads; the bytes are borrowed
    // for the call.
    checked(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            bytes.as_ptr().cast(),
            length,
        )
    })
    .map(drop)
}

/// `getsockopt(2)` of an option whose value is bytes (`TCP_CONGESTION`)
/// into `bytes`: how many the kernel wrote.
pub(crate) fn getsockopt_bytes(
    socket: BorrowedFd<'_>,
    level: i32,
    name: i32,
    bytes: &mut [u8],
) -> Result<usize, Errno> {
    let mut length = length(bytes)?;
    // SAFETY: SC-2; SC-3 -- a buffer and its length, which the kernel
    // writes no further than and sets to what it wrote, clamped below.
    checked(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            bytes.as_mut_ptr().cast(),
            &raw mut length,
        )
    })?;
    Ok(usize::try_from(length).unwrap_or(0).min(bytes.len()))
}

/// `getsockopt(2)` of an option whose value is an array of group IDs
/// (`SO_PEERGROUPS`) into `groups`: how many the kernel wrote, or, where
/// they do not fit, [`Errno::RANGE`] and how many there are -- the length
/// the kernel says either way, in groups.
pub(crate) fn getsockopt_groups(
    socket: BorrowedFd<'_>,
    level: i32,
    name: i32,
    groups: &mut [libc::gid_t],
) -> (Result<(), Errno>, usize) {
    // A slice longer than a length can say is told the longest: less than
    // it holds, which the kernel never writes past.
    let mut length =
        libc::socklen_t::try_from(std::mem::size_of_val(groups)).unwrap_or(libc::socklen_t::MAX);
    // SAFETY: SC-2; SC-3 -- the slice of `gid_t`s the kernel writes, at most
    // the length it is told, never more than the slice's, borrowed for the
    // call.
    let returned = checked(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            groups.as_mut_ptr().cast(),
            &raw mut length,
        )
    });
    let said = usize::try_from(length).unwrap_or(0) / std::mem::size_of::<libc::gid_t>();
    (returned.map(drop), said)
}

/// `getsockopt(2)` of an option whose value is a descriptor the kernel
/// made for the call (`SO_PEERPIDFD`), owned (SC-5).
pub(crate) fn getsockopt_descriptor(
    socket: BorrowedFd<'_>,
    level: i32,
    name: i32,
) -> Result<OwnedFd, Errno> {
    let descriptor: libc::c_int = getsockopt(socket, level, name)?;
    owned(descriptor)
}

/// `getsockopt(2)` of a value of the option's type.
pub(crate) fn getsockopt<T: OptionValue>(
    socket: BorrowedFd<'_>,
    level: i32,
    name: i32,
) -> Result<T, Errno> {
    let mut value: T = zeroed();
    let mut length = length_of::<T>()?;
    // SAFETY: SC-2; SC-4 -- a value of the option's C type, which the
    // kernel writes no more of than the length says, read only after the
    // call succeeded.
    checked(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            std::ptr::from_mut(&mut value).cast(),
            &raw mut length,
        )
    })?;
    Ok(value)
}

/// A `struct ifreq` that names a network card, the rest of it zero:
/// [`Errno::NODEV`] for a name no card can have -- 16 bytes or more, or
/// with a NUL.
fn interface_request(name: &[u8]) -> Result<libc::ifreq, Errno> {
    let mut request: libc::ifreq = zeroed();
    if name.len() >= request.ifr_name.len() || name.contains(&0) {
        return Err(Errno::NODEV);
    }
    for (to, from) in request.ifr_name.iter_mut().zip(name) {
        *to = from.cast_signed();
    }
    Ok(request)
}

/// `ioctl(SIOCGIFINDEX)`: a network card's index by its name.
pub(crate) fn interface_index(socket: BorrowedFd<'_>, name: &[u8]) -> Result<u32, Errno> {
    let mut request = interface_request(name)?;
    // SAFETY: SC-2; SC-7 -- `SIOCGIFINDEX` is defined with a `struct ifreq`
    // whose name the kernel reads, ended by a NUL within its field (checked
    // by `interface_request`), and whose index it writes.
    checked(unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFINDEX, &raw mut request) })?;
    // SAFETY: SC-4 -- the call succeeded, so the union's index is what it
    // wrote; an `int` is valid for any bits.
    let index = unsafe { request.ifr_ifru.ifru_ifindex };
    u32::try_from(index).map_err(|_| Errno::NODEV)
}

/// `ioctl(SIOCGIFFLAGS)`: a network card's flags by its name, the
/// `short` the kernel writes taken as its bits.
pub(crate) fn interface_flags(socket: BorrowedFd<'_>, name: &[u8]) -> Result<u16, Errno> {
    let mut request = interface_request(name)?;
    // SAFETY: SC-2; SC-7 -- `SIOCGIFFLAGS` is defined with a `struct ifreq`
    // whose name the kernel reads, ended by a NUL within its field (checked
    // by `interface_request`), and whose flags it writes.
    checked(unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut request) })?;
    // SAFETY: SC-4 -- the call succeeded, so the union's flags are what it
    // wrote; a `short` is valid for any bits.
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    Ok(flags.cast_unsigned())
}

/// `if_nameindex(3)`: every network card of the caller's network
/// namespace, which the C library asks the kernel for over rtnetlink --
/// each one's index and name, copied out -- and the list freed (SC-14).
pub(crate) fn interface_names() -> Result<Vec<(u32, Vec<u8>)>, Errno> {
    // SAFETY: SC-14 -- no argument; a list the C library allocates and
    // hands over, or null with the error number set.
    let list = unsafe { libc::if_nameindex() };
    if list.is_null() {
        return Err(Errno::last());
    }
    let mut names = Vec::new();
    let mut at = 0;
    loop {
        // SAFETY: SC-14 -- an entry of the list: the first, or the one
        // after an entry that did not end it.
        let entry = unsafe { *list.add(at) };
        if entry.if_index == 0 || entry.if_name.is_null() {
            break;
        }
        // SAFETY: SC-14 -- a name the C library wrote into the list, ended
        // by its NUL, read while the list lives.
        let name = unsafe { CStr::from_ptr(entry.if_name) };
        names.push((entry.if_index, name.to_bytes().to_vec()));
        at += 1;
    }
    // SAFETY: SC-14 -- the list `if_nameindex` returned, freed once, after
    // its last read.
    unsafe { libc::if_freenameindex(list) };
    Ok(names)
}

/// `getaddrinfo(3)`: the addresses the C library's resolver gives `host`
/// for a stream socket, any family, each copied out as the bytes of its
/// address while the list lives, and the list freed (SC-1, SC-6, SC-14);
/// or the code the call failed with, and the error number beside it for
/// `EAI_SYSTEM`.
pub(crate) fn getaddrinfo(host: &CStr) -> Result<Vec<Vec<u8>>, (i32, Errno)> {
    let mut hints: libc::addrinfo = zeroed();
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut list: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: SC-1 -- `host` a C string borrowed for the call; SC-4 -- the
    // hints a structure the call only reads, its pointers null as the page
    // allows; SC-16 -- no service, null as the page gives it meaning; SC-14
    // -- `list` written by the call alone, read only where it succeeded.
    let code = unsafe {
        libc::getaddrinfo(
            host.as_ptr(),
            std::ptr::null(),
            &raw const hints,
            &raw mut list,
        )
    };
    if code != 0 {
        return Err((code, Errno::last()));
    }
    let mut addresses = Vec::new();
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: SC-14 -- an entry of the list: its head, or the next of
        // one read before, non-null.
        let read = unsafe { &*entry };
        let length = usize::try_from(read.ai_addrlen)
            .unwrap_or(0)
            .min(std::mem::size_of::<libc::sockaddr_storage>());
        // An entry without an address, which the page allows, gives none.
        addresses.extend(std::ptr::NonNull::new(read.ai_addr).map(|address| {
            // SAFETY: SC-6, SC-14 -- an address the C library wrote into
            // the list, `ai_addrlen` bytes long as the page says, clamped
            // to the largest address there is, read while the list lives.
            unsafe { std::slice::from_raw_parts(address.as_ptr().cast::<u8>(), length) }.to_vec()
        }));
        entry = read.ai_next;
    }
    // SAFETY: SC-14 -- the list `getaddrinfo` returned, freed once, after
    // its last read.
    unsafe { libc::freeaddrinfo(list) };
    Ok(addresses)
}

/// `gai_strerror(3)`: the C library's words for `code`, an `EAI_*` code
/// `getaddrinfo` returned, copied out (SC-14).
pub(crate) fn gai_strerror(code: i32) -> String {
    // SAFETY: SC-16 -- an integer alone; SC-14 -- a NUL-ended string the
    // library keeps for the process's life, copied out at once.
    let said = unsafe { libc::gai_strerror(code) };
    // A null pointer, which no C library gives, is no words.
    std::ptr::NonNull::new(said.cast_mut()).map_or_else(String::new, |said| {
        // SAFETY: SC-14 -- as above, non-null.
        unsafe { CStr::from_ptr(said.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    })
}
