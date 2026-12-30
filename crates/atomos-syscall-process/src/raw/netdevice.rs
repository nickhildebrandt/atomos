// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/net`) by Dan
// Gohman and the rustix contributors, under the MIT licence or the Apache License 2.0
// (ATTRIBUTION.md); a card's flags, read and set, are atomos's own.

//! A network card by its name: its index, and its flags read and set.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use super::{checked, zeroed};
use crate::Errno;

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

/// `ioctl(SIOCSIFFLAGS)`: a network card's flags set by its name, its bits
/// handed to the kernel as the `short` it reads.
pub(crate) fn set_interface_flags(
    socket: BorrowedFd<'_>,
    name: &[u8],
    flags: u16,
) -> Result<(), Errno> {
    let mut request = interface_request(name)?;
    request.ifr_ifru.ifru_flags = flags.cast_signed();
    // SAFETY: SC-2; SC-7 -- `SIOCSIFFLAGS` is defined with a `struct ifreq`
    // whose name the kernel reads, ended by a NUL within its field (checked
    // by `interface_request`), and whose flags it reads, written above.
    checked(unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &raw mut request) })
        .map(drop)
}
