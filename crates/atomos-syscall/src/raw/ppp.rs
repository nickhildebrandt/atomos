// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no PPP (roadmap M21.7).
//!
//! The `ioctl`s of the kernel's PPP (`ppp_generic`, `if_ppp.h`): a `PPPoX`
//! socket's channel, and `/dev/ppp`'s channels and units.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;

/// `PPPIOCGCHAN`, `_IOR('t', 55, int)`: a `PPPoX` socket's channel's index.
pub(crate) const GET_CHANNEL: libc::Ioctl = 0x8004_7437;
/// `PPPIOCATTCHAN`, `_IOW('t', 56, int)`: `/dev/ppp` attached to a channel.
pub(crate) const ATTACH_CHANNEL: libc::Ioctl = 0x4004_7438;
/// `PPPIOCCONNECT`, `_IOW('t', 58, int)`: a channel connected to a unit.
pub(crate) const CONNECT: libc::Ioctl = 0x4004_743a;
/// `PPPIOCGUNIT`, `_IOR('t', 86, int)`: the number of the unit a
/// `/dev/ppp` is.
pub(crate) const GET_UNIT: libc::Ioctl = 0x8004_7456;
/// `PPPIOCNEWUNIT`, `_IOWR('t', 62, int)`: `/dev/ppp` made a new unit.
pub(crate) const NEW_UNIT: libc::Ioctl = 0xc004_743e;
/// `PPPIOCGIDLE64`, `_IOR('t', 63, struct ppp_idle64)`: how long a unit
/// has sent and received nothing. `PPPIOCGIDLE` is this request on a
/// 64-bit `time_t`.
pub(crate) const GET_IDLE: libc::Ioctl = 0x8010_743f;
/// `PPPIOCSNPMODE`, `_IOW('t', 75, struct npioctl)`: what a unit does with
/// a network protocol's packets.
pub(crate) const SET_NP_MODE: libc::Ioctl = 0x4008_744b;
/// `PPPIOCSMRU`, `_IOW('t', 82, int)`: a unit's maximum receive unit.
pub(crate) const SET_MRU: libc::Ioctl = 0x4004_7452;

/// `struct npioctl`: a network protocol's number, and the mode, `enum
/// NPmode`, an `int`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NetworkProtocolRequest {
    pub(crate) protocol: libc::c_int,
    pub(crate) mode: libc::c_int,
}

/// `struct ppp_idle64`: the seconds since a unit last sent a data packet,
/// and since it last received one.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Idle {
    pub(crate) sent: i64,
    pub(crate) received: i64,
}

/// An `ioctl` of this module whose argument is an `int` the kernel reads.
fn given(file: BorrowedFd<'_>, request: libc::Ioctl, value: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `request` is one of this module's, each
    // defined with a pointer to an `int` the kernel only reads (`_IOW`,
    // its size an `int`'s): the value, borrowed for the call.
    checked(unsafe { libc::ioctl(file.as_raw_fd(), request, &raw const value) }).map(drop)
}

/// `PPPIOCGCHAN` on a connected `PPPoX` socket: its channel's index, into
/// `index`.
pub(crate) fn get_channel(socket: BorrowedFd<'_>, index: &mut libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `PPPIOCGCHAN` is defined with a pointer to an
    // `int` the kernel writes, borrowed mutably for the call (SC-4).
    checked(unsafe { libc::ioctl(socket.as_raw_fd(), GET_CHANNEL, std::ptr::from_mut(index)) })
        .map(drop)
}

/// `PPPIOCATTCHAN` on `/dev/ppp` opened anew: attached to the channel of
/// `index`.
pub(crate) fn attach_channel(file: BorrowedFd<'_>, index: libc::c_int) -> Result<(), Errno> {
    given(file, ATTACH_CHANNEL, index)
}

/// `PPPIOCNEWUNIT` on `/dev/ppp` opened anew: a new unit of the number in
/// `unit` -- any, for -1 -- whose number the kernel writes back into it.
pub(crate) fn new_unit(file: BorrowedFd<'_>, unit: &mut libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `PPPIOCNEWUNIT` is defined with a pointer to an
    // `int` the kernel reads and writes (`_IOWR`), borrowed mutably for the
    // call (SC-4).
    checked(unsafe { libc::ioctl(file.as_raw_fd(), NEW_UNIT, std::ptr::from_mut(unit)) }).map(drop)
}

/// `PPPIOCGUNIT` on a unit's `/dev/ppp`: its number, into `unit`.
pub(crate) fn get_unit(file: BorrowedFd<'_>, unit: &mut libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `PPPIOCGUNIT` is defined with a pointer to an
    // `int` the kernel writes (`_IOR`), borrowed mutably for the call
    // (SC-4).
    checked(unsafe { libc::ioctl(file.as_raw_fd(), GET_UNIT, std::ptr::from_mut(unit)) }).map(drop)
}

/// `PPPIOCCONNECT` on a channel's `/dev/ppp`: connected to the unit of the
/// number `unit`.
pub(crate) fn connect(channel: BorrowedFd<'_>, unit: libc::c_int) -> Result<(), Errno> {
    given(channel, CONNECT, unit)
}

/// `PPPIOCSMRU` on a unit's `/dev/ppp`: its maximum receive unit.
pub(crate) fn set_mru(unit: BorrowedFd<'_>, mru: libc::c_int) -> Result<(), Errno> {
    given(unit, SET_MRU, mru)
}

/// `PPPIOCSNPMODE` on a unit's `/dev/ppp`: what it does with a network
/// protocol's packets.
pub(crate) fn set_np_mode(
    unit: BorrowedFd<'_>,
    mode: &NetworkProtocolRequest,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 and SC-7 -- `PPPIOCSNPMODE` is defined with a
    // `struct npioctl`, two `int`s, which the kernel only reads, borrowed
    // for the call.
    checked(unsafe { libc::ioctl(unit.as_raw_fd(), SET_NP_MODE, std::ptr::from_ref(mode)) })
        .map(drop)
}

/// `PPPIOCGIDLE64` on a unit's `/dev/ppp`: how long it has been idle, into
/// `idle`.
pub(crate) fn get_idle(unit: BorrowedFd<'_>, idle: &mut Idle) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 and SC-7 -- `PPPIOCGIDLE64` is defined with a
    // `struct ppp_idle64`, two `__s64`s, which the kernel writes, borrowed
    // mutably for the call and read only after it succeeded.
    checked(unsafe { libc::ioctl(unit.as_raw_fd(), GET_IDLE, std::ptr::from_mut(idle)) }).map(drop)
}
