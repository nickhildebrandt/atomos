// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI header `linux/usbdevice_fs.h` and
//! `drivers/usb/core/devio.c` (Linux 6.12).
//!
//! usbfs's requests, made through an open of a device's node under
//! `/dev/bus/usb`: the structures the kernel's UAPI declares them with,
//! laid out as its header lays them out, and one call each.
//!
//! glibc declares none of the structures, so they are declared here,
//! `#[repr(C)]`, field for field and in the header's order, and `usb`'s
//! tests hold every size to the size the kernel's request number carries
//! and every number to `linux-raw-sys`. Every request number is
//! `_IOC(direction, 'U', nr, size)`, computed from the argument's own size,
//! so that a layout and its request cannot disagree.
//!
//! A transfer's direction is the endpoint's, or the control request's,
//! highest bit, which the kernel reads to decide whether it reads the
//! buffer or writes it (`do_proc_bulk`, `do_proc_control`). So no function
//! here takes that bit from its caller: the one that hands the kernel a
//! buffer to write sets it, and the one that hands a buffer only to be read
//! clears it -- a transfer the kernel writes is always into a mutable
//! slice (SC-3, SC-7).

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;

/// `'U'`: the type byte of every usbfs request.
const BASE: libc::Ioctl = 0x55;

/// `_IOC_NONE`: a request without an argument.
const NONE: libc::Ioctl = 0;

/// `_IOC_WRITE`: a request whose argument the kernel reads.
const WRITE: libc::Ioctl = 1;

/// `_IOC_READ`: a request whose argument the kernel writes.
const READ: libc::Ioctl = 2;

/// `USB_DIR_IN`: the bit of an endpoint's address, and of a control
/// request's type, that says the device sends.
pub(crate) const DIRECTION_IN: u8 = 0x80;

/// `_IOC(direction, 'U', number, size)`, as `uinput`'s are made.
pub(crate) const fn request(
    direction: libc::Ioctl,
    number: libc::Ioctl,
    size: usize,
) -> libc::Ioctl {
    assert!(size < 1 << 14, "an argument too large for a request's size");
    (direction << 30) | ((size as libc::Ioctl) << 16) | (BASE << 8) | number
}

/// `USBDEVFS_CONTROL`: `_IOWR('U', 0, struct usbdevfs_ctrltransfer)`.
pub(crate) const CONTROL: libc::Ioctl = request(READ | WRITE, 0, size_of::<ControlTransfer>());
/// `USBDEVFS_BULK`: `_IOWR('U', 2, struct usbdevfs_bulktransfer)`.
pub(crate) const BULK: libc::Ioctl = request(READ | WRITE, 2, size_of::<BulkTransfer>());
/// `USBDEVFS_SETINTERFACE`: `_IOR('U', 4, struct usbdevfs_setinterface)`.
pub(crate) const SET_INTERFACE: libc::Ioctl = request(READ, 4, size_of::<SetInterface>());
/// `USBDEVFS_CLAIMINTERFACE`: `_IOR('U', 15, unsigned int)`.
pub(crate) const CLAIM_INTERFACE: libc::Ioctl = request(READ, 15, size_of::<libc::c_uint>());
/// `USBDEVFS_RELEASEINTERFACE`: `_IOR('U', 16, unsigned int)`.
pub(crate) const RELEASE_INTERFACE: libc::Ioctl = request(READ, 16, size_of::<libc::c_uint>());
/// `USBDEVFS_RESET`: `_IO('U', 20)`.
pub(crate) const RESET: libc::Ioctl = request(NONE, 20, 0);
/// `USBDEVFS_DISCONNECT_CLAIM`: `_IOR('U', 27, struct
/// usbdevfs_disconnect_claim)`.
pub(crate) const DISCONNECT_CLAIM: libc::Ioctl = request(READ, 27, size_of::<DisconnectClaim>());

/// `USBDEVFS_MAXDRIVERNAME`: a driver's name without its NUL.
pub(crate) const DRIVER_NAME: usize = 255;

/// `USBDEVFS_DISCONNECT_CLAIM_IF_DRIVER`: the interface is taken from its
/// driver only where that driver is the one named.
pub(crate) const IF_DRIVER: libc::c_uint = 0x01;

/// `struct usbdevfs_ctrltransfer`.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct ControlTransfer {
    pub(crate) request_type: u8,
    pub(crate) request: u8,
    pub(crate) value: u16,
    pub(crate) index: u16,
    pub(crate) length: u16,
    pub(crate) timeout: u32,
    pub(crate) data: *mut libc::c_void,
}

/// `struct usbdevfs_bulktransfer`.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct BulkTransfer {
    pub(crate) endpoint: libc::c_uint,
    pub(crate) length: libc::c_uint,
    pub(crate) timeout: libc::c_uint,
    pub(crate) data: *mut libc::c_void,
}

/// `struct usbdevfs_setinterface`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct SetInterface {
    pub(crate) interface: libc::c_uint,
    pub(crate) alternate: libc::c_uint,
}

/// `struct usbdevfs_disconnect_claim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct DisconnectClaim {
    pub(crate) interface: libc::c_uint,
    pub(crate) flags: libc::c_uint,
    pub(crate) driver: [libc::c_char; DRIVER_NAME + 1],
}

/// The endpoint `endpoint` as a transfer from the device names it: its
/// direction bit set.
pub(crate) const fn inward(endpoint: u8) -> libc::c_uint {
    (endpoint | DIRECTION_IN) as libc::c_uint
}

/// The endpoint `endpoint` as a transfer to the device names it: its
/// direction bit cleared.
pub(crate) const fn outward(endpoint: u8) -> libc::c_uint {
    (endpoint & !DIRECTION_IN) as libc::c_uint
}

/// A buffer's length as the kernel's 32 bits take it: refused where it
/// does not fit, so that the kernel is never told less than the buffer it
/// may touch is long and the count it answers is never more (SC-3).
fn length32(length: usize) -> Result<libc::c_uint, Errno> {
    libc::c_uint::try_from(length).map_err(|_| Errno::INVAL)
}

/// `ioctl(request, &interface)` of a request that takes an interface's
/// number by its address: `CLAIMINTERFACE`, `RELEASEINTERFACE`.
pub(crate) fn numbered(
    device: BorrowedFd<'_>,
    request: libc::Ioctl,
    number: libc::c_uint,
) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- an `unsigned int` borrowed for the call, which
    // only reads it (`get_user` in `proc_claiminterface` and
    // `proc_releaseinterface`); SC-7, `request` is one of the two this
    // module names with that argument.
    checked(unsafe { libc::ioctl(device.as_raw_fd(), request, std::ptr::from_ref(&number)) })
        .map(drop)
}

/// `ioctl(USBDEVFS_SETINTERFACE)`: an interface's alternate setting chosen.
pub(crate) fn set_interface(device: BorrowedFd<'_>, set: &SetInterface) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct usbdevfs_setinterface` of two
    // integers, borrowed for the call, which only reads it; SC-7, the
    // request it is defined with.
    checked(unsafe { libc::ioctl(device.as_raw_fd(), SET_INTERFACE, std::ptr::from_ref(set)) })
        .map(drop)
}

/// `ioctl(USBDEVFS_DISCONNECT_CLAIM)`: `interface` claimed, taken from its
/// driver first only where that driver is `driver`.
pub(crate) fn disconnect_claim(
    device: BorrowedFd<'_>,
    interface: libc::c_uint,
    driver: &CStr,
) -> Result<(), Errno> {
    let name = driver.to_bytes();
    if name.len() > DRIVER_NAME {
        return Err(Errno::INVAL);
    }
    let mut claim = DisconnectClaim {
        interface,
        flags: IF_DRIVER,
        driver: [0; DRIVER_NAME + 1],
    };
    for (to, from) in claim.driver.iter_mut().zip(name) {
        *to = libc::c_char::from_ne_bytes([*from]);
    }
    // SAFETY: SC-2; SC-4 -- a `struct usbdevfs_disconnect_claim` borrowed
    // for the call, which only reads it, its driver's name ended by a NUL
    // within its array (the name is at most `USBDEVFS_MAXDRIVERNAME`
    // bytes, checked above, the array one longer and all zero past it);
    // SC-7, the request it is defined with.
    checked(unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            DISCONNECT_CLAIM,
            std::ptr::from_ref(&claim),
        )
    })
    .map(drop)
}

/// `ioctl(USBDEVFS_RESET)`: the device reset on its port.
pub(crate) fn reset(device: BorrowedFd<'_>) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-7 -- `USBDEVFS_RESET` is defined without an
    // argument: the kernel reads none.
    checked(unsafe { libc::ioctl(device.as_raw_fd(), RESET) }).map(drop)
}

/// `ioctl(USBDEVFS_BULK)` from the device: `buffer` filled from the bulk
/// endpoint `endpoint`, its direction bit set here, within `timeout`
/// milliseconds; the count the kernel answers, at most the buffer's length.
pub(crate) fn bulk_in(
    device: BorrowedFd<'_>,
    endpoint: u8,
    buffer: &mut [u8],
    timeout: u32,
) -> Result<usize, Errno> {
    let mut transfer = BulkTransfer {
        endpoint: inward(endpoint),
        length: length32(buffer.len())?,
        timeout,
        data: buffer.as_mut_ptr().cast(),
    };
    // SAFETY: SC-2; SC-3 and SC-7 -- the data's address and its length are
    // set from one slice, borrowed mutably for the call, and the endpoint's
    // direction bit, set here, makes it a transfer the kernel writes into
    // it, no more than the length (`do_proc_bulk` copies at most `len`);
    // SC-4, the structure borrowed for the call.
    let count = checked(unsafe {
        libc::ioctl(device.as_raw_fd(), BULK, std::ptr::from_mut(&mut transfer))
    })?;
    Ok(usize::try_from(count).map_or(0, |count| count.min(buffer.len())))
}

/// `ioctl(USBDEVFS_BULK)` to the device: `bytes` sent to the bulk endpoint
/// `endpoint`, its direction bit cleared here, within `timeout`
/// milliseconds; the count the kernel answers, at most their length.
pub(crate) fn bulk_out(
    device: BorrowedFd<'_>,
    endpoint: u8,
    bytes: &[u8],
    timeout: u32,
) -> Result<usize, Errno> {
    let mut transfer = BulkTransfer {
        endpoint: outward(endpoint),
        length: length32(bytes.len())?,
        timeout,
        data: bytes.as_ptr().cast_mut().cast(),
    };
    // SAFETY: SC-2; SC-7 -- the data's address and its length are set from
    // one slice, borrowed for the call, and the endpoint's direction bit,
    // cleared here, makes it a transfer the kernel only reads from it
    // (`copy_from_user` in `do_proc_bulk`); SC-4, the structure borrowed
    // for the call, whose fields the kernel only reads.
    let count = checked(unsafe {
        libc::ioctl(device.as_raw_fd(), BULK, std::ptr::from_mut(&mut transfer))
    })?;
    Ok(usize::try_from(count).map_or(0, |count| count.min(bytes.len())))
}

/// The setup of a control transfer without its direction or its length:
/// `bmRequestType` with its direction bit to be set by the call,
/// `bRequest`, `wValue` and `wIndex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Setup {
    pub(crate) request_type: u8,
    pub(crate) request: u8,
    pub(crate) value: u16,
    pub(crate) index: u16,
}

/// `ioctl(USBDEVFS_CONTROL)` to the device: `bytes` -- none, for most --
/// sent with `setup`, its direction bit cleared here, within `timeout`
/// milliseconds.
pub(crate) fn control_out(
    device: BorrowedFd<'_>,
    setup: Setup,
    bytes: &[u8],
    timeout: u32,
) -> Result<usize, Errno> {
    let mut transfer = ControlTransfer {
        request_type: setup.request_type & !DIRECTION_IN,
        request: setup.request,
        value: setup.value,
        index: setup.index,
        length: u16::try_from(bytes.len()).map_err(|_| Errno::INVAL)?,
        timeout,
        data: bytes.as_ptr().cast_mut().cast(),
    };
    // SAFETY: SC-2; SC-7 -- the data's address and its length are set from
    // one slice, borrowed for the call, and the request type's direction
    // bit, cleared here, makes it a transfer the kernel only reads from it
    // (`copy_from_user` in `do_proc_control`); SC-4, the structure borrowed
    // for the call.
    let count = checked(unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            CONTROL,
            std::ptr::from_mut(&mut transfer),
        )
    })?;
    Ok(usize::try_from(count).map_or(0, |count| count.min(bytes.len())))
}
