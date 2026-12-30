// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI headers `linux/uinput.h` and `linux/input.h`
//! (Linux 6.12).
//!
//! uinput's requests, made through an open of `/dev/uinput`: the
//! structures the kernel's UAPI declares them with, laid out as its headers
//! lay them out, and one call each.
//!
//! glibc declares none of the structures, so they are declared here,
//! `#[repr(C)]`, field for field and in the headers' order, and `uinput`'s
//! tests hold every size and offset to the header. Every request number is
//! `_IOC(direction, 'U', nr, size)`, computed from the argument's own size,
//! so that a layout and its request cannot disagree. The requests that set
//! a capability -- `UI_SET_EVBIT` and its kind -- are numbered with an
//! `int`, as the header declares them, and take their bit by value as the
//! `unsigned long` `uinput_ioctl_handler` reads its argument as (SC-7).

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;

/// `UINPUT_IOCTL_BASE`, `'U'`: the type byte of every uinput request.
const BASE: libc::Ioctl = 0x55;

/// `_IOC_SIZEBITS`: the bits a request has for its argument's size.
const SIZE_BITS: u32 = 14;

/// `_IOC_NONE`: a request without an argument.
const NONE: libc::Ioctl = 0;

/// `_IOC_WRITE`: a request whose argument the kernel reads.
const WRITE: libc::Ioctl = 1;

/// `_IOC_READ`: a request whose argument the kernel writes.
const READ: libc::Ioctl = 2;

/// `_IOC(direction, 'U', number, size)`. A size its 14 bits cannot hold
/// would run into the direction's bits, and is refused: at compile time for
/// every request this crate names, which are constants.
pub(crate) const fn request(
    direction: libc::Ioctl,
    number: libc::Ioctl,
    size: usize,
) -> libc::Ioctl {
    assert!(
        size < 1 << SIZE_BITS,
        "an argument too large for a request's size"
    );
    (direction << 30) | ((size as libc::Ioctl) << 16) | (BASE << 8) | number
}

/// `UI_DEV_CREATE`: the device made of what was set.
pub(crate) const DEVICE_CREATE: libc::Ioctl = request(NONE, 1, 0);
/// `UI_DEV_DESTROY`: the device taken away.
pub(crate) const DEVICE_DESTROY: libc::Ioctl = request(NONE, 2, 0);
/// `UI_DEV_SETUP`.
pub(crate) const DEVICE_SETUP: libc::Ioctl = request(WRITE, 3, size_of::<Setup>());
/// `UI_ABS_SETUP`.
pub(crate) const ABSOLUTE_SETUP: libc::Ioctl = request(WRITE, 4, size_of::<AbsoluteSetup>());
/// `UI_SET_EVBIT`: an event type the device sends.
pub(crate) const SET_EVENT_BIT: libc::Ioctl = request(WRITE, 100, size_of::<libc::c_int>());
/// `UI_SET_KEYBIT`: a key or button.
pub(crate) const SET_KEY_BIT: libc::Ioctl = request(WRITE, 101, size_of::<libc::c_int>());
/// `UI_SET_RELBIT`: a relative axis.
pub(crate) const SET_RELATIVE_BIT: libc::Ioctl = request(WRITE, 102, size_of::<libc::c_int>());
/// `UI_SET_ABSBIT`: an absolute axis.
pub(crate) const SET_ABSOLUTE_BIT: libc::Ioctl = request(WRITE, 103, size_of::<libc::c_int>());
/// `UI_SET_SWBIT`: a switch.
pub(crate) const SET_SWITCH_BIT: libc::Ioctl = request(WRITE, 109, size_of::<libc::c_int>());
/// `UI_SET_PROPBIT`: a property of the device.
pub(crate) const SET_PROPERTY_BIT: libc::Ioctl = request(WRITE, 110, size_of::<libc::c_int>());

/// The room asked for the device's name in `/sys/class/input`: `input`
/// and a decimal number, far shorter.
pub(crate) const SYSTEM_NAME_ROOM: usize = 64;

/// `UI_GET_SYSNAME(len)`, of [`SYSTEM_NAME_ROOM`] bytes.
pub(crate) const GET_SYSTEM_NAME: libc::Ioctl = request(READ, 44, SYSTEM_NAME_ROOM);

/// `UINPUT_MAX_NAME_SIZE`: a device's name with its NUL.
pub(crate) const NAME_SIZE: usize = 80;

/// `struct input_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub(crate) struct Id {
    pub(crate) bustype: u16,
    pub(crate) vendor: u16,
    pub(crate) product: u16,
    pub(crate) version: u16,
}

/// `struct uinput_setup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct Setup {
    pub(crate) id: Id,
    pub(crate) name: [u8; NAME_SIZE],
    pub(crate) ff_effects_max: u32,
}

/// `struct input_absinfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub(crate) struct AbsoluteInformation {
    pub(crate) value: i32,
    pub(crate) minimum: i32,
    pub(crate) maximum: i32,
    pub(crate) fuzz: i32,
    pub(crate) flat: i32,
    pub(crate) resolution: i32,
}

/// `struct uinput_abs_setup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub(crate) struct AbsoluteSetup {
    pub(crate) code: u16,
    pub(crate) absinfo: AbsoluteInformation,
}

/// `ioctl(request, bit)` of a request that sets a capability: `bit` by
/// value, as the `unsigned long` the kernel's handler reads it as.
pub(crate) fn set_bit(device: BorrowedFd<'_>, request: libc::Ioctl, bit: u16) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `request` is one of the `UI_SET_*BIT`
    // requests this module names, whose argument the kernel's handler takes
    // as the `unsigned long` of `ioctl`'s third parameter and reads as a
    // value, never as an address.
    checked(unsafe { libc::ioctl(device.as_raw_fd(), request, libc::c_ulong::from(bit)) }).map(drop)
}

/// `ioctl(UI_DEV_SETUP)`: the device's identity and name.
pub(crate) fn device_setup(device: BorrowedFd<'_>, setup: &Setup) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct uinput_setup` of integers and an
    // array of them, borrowed for the call, which only reads it; SC-7, the
    // request it is defined with.
    checked(unsafe { libc::ioctl(device.as_raw_fd(), DEVICE_SETUP, std::ptr::from_ref(setup)) })
        .map(drop)
}

/// `ioctl(UI_ABS_SETUP)`: an absolute axis's range and resolution.
pub(crate) fn absolute_setup(device: BorrowedFd<'_>, setup: &AbsoluteSetup) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct uinput_abs_setup` of integers,
    // borrowed for the call, which only reads it; SC-7, the request it is
    // defined with.
    checked(unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            ABSOLUTE_SETUP,
            std::ptr::from_ref(setup),
        )
    })
    .map(drop)
}

/// `ioctl(UI_DEV_CREATE)` or `ioctl(UI_DEV_DESTROY)`: the two requests
/// without an argument.
pub(crate) fn device_request(device: BorrowedFd<'_>, request: libc::Ioctl) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `request` is `UI_DEV_CREATE` or
    // `UI_DEV_DESTROY`, defined without an argument: the kernel reads
    // none.
    checked(unsafe { libc::ioctl(device.as_raw_fd(), request) }).map(drop)
}

/// `ioctl(UI_GET_SYSNAME(64))`: the device's name under
/// `/sys/class/input` written into `name`, ended by its NUL; the count the
/// kernel answers, the bytes it wrote with the NUL, which the safe module
/// clamps to the buffer before it reads one.
pub(crate) fn system_name(
    device: BorrowedFd<'_>,
    name: &mut [u8; SYSTEM_NAME_ROOM],
) -> Result<libc::c_int, Errno> {
    // SAFETY: SC-2; SC-3 -- a buffer of exactly the size the request names,
    // borrowed mutably for the call; SC-7, the request it is defined with.
    checked(unsafe { libc::ioctl(device.as_raw_fd(), GET_SYSTEM_NAME, name.as_mut_ptr()) })
}
