// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI header
// `linux/usbdevice_fs.h`, `drivers/usb/core/devio.c` and
// `Documentation/driver-api/usb/usb.rst` (Linux 6.12).

//! A USB device as usbfs offers it to a program (decision 0305, roadmap
//! M22.95): its node under `/dev/bus/usb` opened, an interface claimed --
//! taken from one named driver first where that driver holds it -- and
//! set to an alternate setting, bulk transfers each way, a control
//! request to the device, and the device reset on its port.
//!
//! What the device's node gives to a `read` -- its descriptors -- is read
//! as any file is. A claim the process holds is released when the node's
//! descriptor is closed, so a program that ends holds nothing.
//!
//! Every transfer is bounded: usbfs reads a timeout of nought as no bound
//! at all (`usb_start_wait_urb`), so a [`Duration`] is made whole
//! milliseconds, at least one -- never nought -- and at most the 32 bits
//! the kernel takes. A device gone answers `ENODEV` at once, a transfer in
//! flight included (`usb_kill_anchored_urbs` on disconnect), and a transfer
//! whose time ran out `ETIMEDOUT`: the two are never one.
//!
//! A transfer's direction is not the caller's to say: [`bulk_in`] reads
//! from the device into a mutable buffer and [`bulk_out`] writes a buffer
//! the kernel only reads, each setting the endpoint's direction bit itself
//! (decision 0125's SC-7).

use std::ffi::CStr;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use atomos_syscall_process::Errno;

use crate::fs::{self, Mode, OFlags};
use crate::raw;

/// `USB_TYPE_CLASS | USB_RECIP_OTHER`: a class's request to its "other"
/// recipient, as the printer class sends `SOFT_RESET`.
pub const REQUEST_CLASS_OTHER: u8 = 0x23;

/// The setup of a control request to the device: `bmRequestType` without
/// its direction bit, which the call sets, `bRequest`, `wValue` and
/// `wIndex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setup {
    /// `bmRequestType`: its type and recipient.
    pub request_type: u8,
    /// `bRequest`.
    pub request: u8,
    /// `wValue`.
    pub value: u16,
    /// `wIndex`.
    pub index: u16,
}

/// `open(2)` of a device's node, read and written, closed when the process
/// executes a program, never its terminal.
///
/// # Errors
///
/// What the kernel answered: `EACCES` where the node is not the caller's
/// to open, `ENOENT` where the device has gone.
pub fn open(node: &Path) -> Result<OwnedFd, Errno> {
    fs::open(
        node,
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
}

/// `USBDEVFS_CLAIMINTERFACE`: `interface` claimed for this descriptor.
///
/// # Errors
///
/// `EBUSY` where another driver or descriptor holds it, `ENOENT` where the
/// active configuration has no such interface, `ENODEV` where the device
/// has gone, `ENOTTY` for a descriptor that is no usbfs node.
pub fn claim_interface(device: impl AsFd, interface: u8) -> Result<(), Errno> {
    raw::usb::numbered(device.as_fd(), raw::usb::CLAIM_INTERFACE, interface.into())
}

/// `USBDEVFS_RELEASEINTERFACE`: `interface` let go.
///
/// # Errors
///
/// `EINVAL` where this descriptor does not hold it, and as
/// [`claim_interface`].
pub fn release_interface(device: impl AsFd, interface: u8) -> Result<(), Errno> {
    raw::usb::numbered(
        device.as_fd(),
        raw::usb::RELEASE_INTERFACE,
        interface.into(),
    )
}

/// `USBDEVFS_DISCONNECT_CLAIM`: `interface` claimed, taken first from its
/// driver where -- and only where -- that driver is `driver`: an interface
/// another driver holds stays its.
///
/// # Errors
///
/// `EBUSY` where another driver holds it, `EINVAL` for a driver's name
/// longer than usbfs takes, and as [`claim_interface`].
pub fn disconnect_claim(device: impl AsFd, interface: u8, driver: &CStr) -> Result<(), Errno> {
    raw::usb::disconnect_claim(device.as_fd(), interface.into(), driver)
}

/// `USBDEVFS_SETINTERFACE`: the claimed `interface` set to its
/// `alternate` setting.
///
/// # Errors
///
/// `EINVAL` where the interface has no such setting, and as
/// [`claim_interface`].
pub fn set_interface(device: impl AsFd, interface: u8, alternate: u8) -> Result<(), Errno> {
    raw::usb::set_interface(
        device.as_fd(),
        &raw::usb::SetInterface {
            interface: interface.into(),
            alternate: alternate.into(),
        },
    )
}

/// `USBDEVFS_RESET`: the device reset on its port, as on a new plug; the
/// interfaces it had claimed are to be claimed again.
///
/// # Errors
///
/// `ENODEV` where the device has gone, `ENOTTY` for a descriptor that is
/// no usbfs node.
pub fn reset(device: impl AsFd) -> Result<(), Errno> {
    raw::usb::reset(device.as_fd())
}

/// `USBDEVFS_BULK` from the device's bulk endpoint `endpoint` -- its
/// direction bit is set here, whatever it is given with -- into `buffer`,
/// within `timeout`: how many bytes came, nought for a packet of none.
///
/// # Errors
///
/// `ETIMEDOUT` where nothing came within `timeout`, `ENODEV` where the
/// device has gone, `EPIPE` where the endpoint stalled, `EOVERFLOW` where
/// the device sent more than `buffer` holds -- a length that is no
/// multiple of the endpoint's packet -- `ENOENT` where no interface of
/// the active configuration has the endpoint, `EBUSY` where another
/// descriptor holds the interface that has it (usbfs claims it for this
/// one where nobody does), `EINVAL` for a buffer longer than 32 bits
/// count.
pub fn bulk_in(
    device: impl AsFd,
    endpoint: u8,
    buffer: &mut [u8],
    timeout: Duration,
) -> Result<usize, Errno> {
    raw::usb::bulk_in(device.as_fd(), endpoint, buffer, milliseconds(timeout))
}

/// `USBDEVFS_BULK` of `bytes` to the device's bulk endpoint `endpoint` --
/// its direction bit is cleared here -- within `timeout`: how many were
/// taken.
///
/// # Errors
///
/// As [`bulk_in`].
pub fn bulk_out(
    device: impl AsFd,
    endpoint: u8,
    bytes: &[u8],
    timeout: Duration,
) -> Result<usize, Errno> {
    raw::usb::bulk_out(device.as_fd(), endpoint, bytes, milliseconds(timeout))
}

/// `USBDEVFS_CONTROL` to the device, its request type's direction bit
/// cleared here: `setup`, and `bytes` -- none, for most -- within
/// `timeout`; how many were taken.
///
/// # Errors
///
/// `EPIPE` where the device refused the request, `EINVAL` for more bytes
/// than a control transfer's 16 bits count, and as [`bulk_in`].
pub fn control_out(
    device: impl AsFd,
    setup: Setup,
    bytes: &[u8],
    timeout: Duration,
) -> Result<usize, Errno> {
    raw::usb::control_out(
        device.as_fd(),
        raw::usb::Setup {
            request_type: setup.request_type,
            request: setup.request,
            value: setup.value,
            index: setup.index,
        },
        bytes,
        milliseconds(timeout),
    )
}

/// The longest timeout usbfs bounds, some 24 days: `msecs_to_jiffies`
/// reads a number of milliseconds past `i32::MAX` as no bound at all.
pub const MOST_MILLISECONDS: u32 = 0x7fff_ffff;

/// `timeout` as usbfs takes it: whole milliseconds, rounded up, at least
/// one -- usbfs reads nought as no bound -- and at most
/// [`MOST_MILLISECONDS`].
#[must_use]
pub fn milliseconds(timeout: Duration) -> u32 {
    let whole = timeout.as_millis() + u128::from(!timeout.subsec_nanos().is_multiple_of(1_000_000));
    u32::try_from(whole)
        .unwrap_or(MOST_MILLISECONDS)
        .clamp(1, MOST_MILLISECONDS)
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use super::{
        MOST_MILLISECONDS, REQUEST_CLASS_OTHER, Setup, bulk_in, bulk_out, claim_interface,
        control_out, disconnect_claim, milliseconds, open, release_interface, reset, set_interface,
    };
    use crate::raw::usb::{
        BULK, BulkTransfer, CLAIM_INTERFACE, CONTROL, ControlTransfer, DISCONNECT_CLAIM,
        DisconnectClaim, RELEASE_INTERFACE, RESET, SET_INTERFACE, SetInterface, inward, outward,
        request,
    };

    /// `_IOC_SIZE`: the size of the argument a request number carries.
    const fn size_of_request(request: libc::Ioctl) -> usize {
        ((request >> 16) & 0x3fff) as usize
    }

    fn null() -> OwnedFd {
        OwnedFd::from(File::open("/dev/null").expect("/dev/null"))
    }

    // Requirement: SC-7 of decision 0125 -- an `ioctl` is made only with
    // the request the kernel defines. Technique: exhaustive, every request
    // this module makes. Oracle: reference, the kernel's own header as
    // linux-raw-sys generated it.
    #[test]
    fn every_request_is_numbered_as_the_kernel_s_header_numbers_it() {
        use linux_raw_sys::ioctl as kernel;
        assert_eq!(CONTROL, libc::Ioctl::from(kernel::USBDEVFS_CONTROL));
        assert_eq!(BULK, libc::Ioctl::from(kernel::USBDEVFS_BULK));
        assert_eq!(
            SET_INTERFACE,
            libc::Ioctl::from(kernel::USBDEVFS_SETINTERFACE)
        );
        assert_eq!(
            CLAIM_INTERFACE,
            libc::Ioctl::from(kernel::USBDEVFS_CLAIMINTERFACE)
        );
        assert_eq!(
            RELEASE_INTERFACE,
            libc::Ioctl::from(kernel::USBDEVFS_RELEASEINTERFACE)
        );
        assert_eq!(RESET, libc::Ioctl::from(kernel::USBDEVFS_RESET));
        assert_eq!(
            DISCONNECT_CLAIM,
            libc::Ioctl::from(kernel::USBDEVFS_DISCONNECT_CLAIM)
        );
        // And the numbers made at run time as at compile time: `_IOC`'s
        // directions, none (0), the kernel's reading (2) and both (3).
        let made = [
            (3, 0, size_of::<ControlTransfer>(), kernel::USBDEVFS_CONTROL),
            (3, 2, size_of::<BulkTransfer>(), kernel::USBDEVFS_BULK),
            (
                2,
                4,
                size_of::<SetInterface>(),
                kernel::USBDEVFS_SETINTERFACE,
            ),
            (
                2,
                15,
                size_of::<libc::c_uint>(),
                kernel::USBDEVFS_CLAIMINTERFACE,
            ),
            (
                2,
                16,
                size_of::<libc::c_uint>(),
                kernel::USBDEVFS_RELEASEINTERFACE,
            ),
            (0, 20, 0, kernel::USBDEVFS_RESET),
            (
                2,
                27,
                size_of::<DisconnectClaim>(),
                kernel::USBDEVFS_DISCONNECT_CLAIM,
            ),
        ];
        for (direction, number, size, theirs) in made {
            assert_eq!(
                request(direction, number, size),
                libc::Ioctl::from(theirs),
                "{number}, made at run time"
            );
        }
    }

    // Requirement: SC-4 -- a structure the kernel reads is laid out as its
    // header lays it out. Technique: exhaustive, every structure this
    // module hands the kernel. Oracle: reference, the size the kernel's
    // own request number carries, which `copy_from_user` copies.
    #[test]
    fn every_structure_is_as_long_as_the_kernel_s_request_says() {
        use linux_raw_sys::ioctl as kernel;
        assert_eq!(
            size_of::<ControlTransfer>(),
            size_of_request(libc::Ioctl::from(kernel::USBDEVFS_CONTROL))
        );
        assert_eq!(
            size_of::<BulkTransfer>(),
            size_of_request(libc::Ioctl::from(kernel::USBDEVFS_BULK))
        );
        assert_eq!(
            size_of::<SetInterface>(),
            size_of_request(libc::Ioctl::from(kernel::USBDEVFS_SETINTERFACE))
        );
        assert_eq!(
            size_of::<DisconnectClaim>(),
            size_of_request(libc::Ioctl::from(kernel::USBDEVFS_DISCONNECT_CLAIM))
        );
        assert_eq!(std::mem::offset_of!(ControlTransfer, timeout), 8);
        assert_eq!(std::mem::offset_of!(ControlTransfer, data), 16);
        assert_eq!(std::mem::offset_of!(BulkTransfer, data), 16);
        assert_eq!(std::mem::offset_of!(DisconnectClaim, driver), 8);
    }

    // Requirement: SC-7 -- the kernel writes only into a mutable buffer.
    // Technique: partition of endpoints by their direction bit; oracle:
    // USB 2.0 section 9.6.6, bit 7 of bEndpointAddress is the direction.
    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_transfer_s_direction_is_the_call_s_whatever_the_endpoint_says(endpoint in any::<u8>()) {
            prop_assert_eq!(inward(endpoint), u32::from(endpoint) | 0x80);
            prop_assert_eq!(outward(endpoint), u32::from(endpoint) & 0x7f);
            prop_assert_eq!(inward(endpoint) & 0x7f, outward(endpoint));
        }

        // Requirement: a transfer is always bounded (SC-7 of desktop-quality
        // SC: ENODEV never a timeout, and never an endless wait). Technique:
        // boundary and property; oracle: usbfs reads 0 as no bound.
        #[test]
        fn a_timeout_is_never_unbounded_and_never_shorter_than_asked(nanos in any::<u64>()) {
            let asked = Duration::from_nanos(nanos);
            let given = milliseconds(asked);
            prop_assert!(given >= 1);
            prop_assert!(given <= MOST_MILLISECONDS);
            prop_assert!(
                Duration::from_millis(u64::from(given)) >= asked || given == MOST_MILLISECONDS
            );
        }
    }

    // Requirement: a transfer is always bounded. Technique: boundary --
    // nought, under a millisecond, one, just over, the longest bound, one
    // past it, the 32 bits' end and the longest duration. Oracle: usbfs
    // reads 0 as no bound, and `msecs_to_jiffies` (include/linux/jiffies.h)
    // a number past `i32::MAX` as no bound.
    #[test]
    fn a_timeout_s_boundaries_are_one_millisecond_and_the_kernel_s_31_bits() {
        assert_eq!(MOST_MILLISECONDS, u32::try_from(i32::MAX).expect("31 bits"));
        assert_eq!(milliseconds(Duration::ZERO), 1);
        assert_eq!(milliseconds(Duration::from_nanos(1)), 1);
        assert_eq!(milliseconds(Duration::from_millis(1)), 1);
        assert_eq!(milliseconds(Duration::from_micros(1001)), 2);
        assert_eq!(milliseconds(Duration::from_secs(2)), 2000);
        let most = u64::from(MOST_MILLISECONDS);
        assert_eq!(milliseconds(Duration::from_millis(most)), MOST_MILLISECONDS);
        assert_eq!(
            milliseconds(Duration::from_millis(most + 1)),
            MOST_MILLISECONDS
        );
        assert_eq!(
            milliseconds(Duration::from_millis(u64::from(u32::MAX))),
            MOST_MILLISECONDS
        );
        assert_eq!(milliseconds(Duration::MAX), MOST_MILLISECONDS);
    }

    // Requirement: SC-2, SC-7 -- each call reaches the kernel with its
    // request and the kernel's answer comes back as it is. Technique:
    // exhaustive, every call. Oracle: observation, a descriptor of no
    // usbfs node answers every usbfs request `ENOTTY`
    // (`vfs_ioctl`), proving the request went to the kernel and nothing
    // was made of it.
    #[test]
    fn each_call_to_a_descriptor_that_is_no_device_is_refused_by_the_kernel() {
        let null = null();
        assert_eq!(claim_interface(&null, 1), Err(Errno::NOTTY));
        assert_eq!(release_interface(&null, 1), Err(Errno::NOTTY));
        assert_eq!(set_interface(&null, 1, 1), Err(Errno::NOTTY));
        assert_eq!(disconnect_claim(&null, 1, c"usblp"), Err(Errno::NOTTY));
        assert_eq!(reset(&null), Err(Errno::NOTTY));
        assert_eq!(
            bulk_in(&null, 0x86, &mut [0; 512], Duration::from_millis(10)),
            Err(Errno::NOTTY)
        );
        assert_eq!(
            bulk_out(
                &null,
                0x03,
                b"GET / HTTP/1.1\r\n\r\n",
                Duration::from_millis(10)
            ),
            Err(Errno::NOTTY)
        );
        let soft_reset = Setup {
            request_type: REQUEST_CLASS_OTHER,
            request: 2,
            value: 0,
            index: 1,
        };
        assert_eq!(
            control_out(&null, soft_reset, &[], Duration::from_millis(10)),
            Err(Errno::NOTTY)
        );
    }

    // Requirement: SC-1 and the header's bound -- a driver's name is at
    // most `USBDEVFS_MAXDRIVERNAME` bytes. Technique: boundary, at the
    // bound and one past it; the one past is refused before any call.
    // Oracle: observation, the kernel's `ENOTTY` for the one at the bound
    // (it was called) and `EINVAL` before any call for the one past.
    #[test]
    fn a_driver_s_name_longer_than_usbfs_takes_is_refused_before_the_call() {
        let null = null();
        let longest = c"a".to_bytes().repeat(255);
        let longest = CStr::from_bytes_with_nul(&[longest.as_slice(), &[0]].concat())
            .expect("a name")
            .to_owned();
        assert_eq!(disconnect_claim(&null, 1, &longest), Err(Errno::NOTTY));
        let longer = c"a".to_bytes().repeat(256);
        let longer = CStr::from_bytes_with_nul(&[longer.as_slice(), &[0]].concat())
            .expect("a name")
            .to_owned();
        assert_eq!(disconnect_claim(&null, 1, &longer), Err(Errno::INVAL));
    }

    // Requirement: a control transfer's length is 16 bits (USB 2.0 9.3.5).
    // Technique: boundary, the longest and one past it. Oracle:
    // observation, the kernel's `ENOTTY` for the longest (it was called)
    // and `EINVAL` before any call for the one past.
    #[test]
    fn a_control_transfer_longer_than_sixteen_bits_count_is_refused_before_the_call() {
        let null = null();
        let setup = Setup {
            request_type: REQUEST_CLASS_OTHER,
            request: 2,
            value: 0,
            index: 0,
        };
        let longest = vec![0; usize::from(u16::MAX)];
        assert_eq!(
            control_out(&null, setup, &longest, Duration::from_millis(1)),
            Err(Errno::NOTTY)
        );
        let longer = vec![0; usize::from(u16::MAX) + 1];
        assert_eq!(
            control_out(&null, setup, &longer, Duration::from_millis(1)),
            Err(Errno::INVAL)
        );
    }

    // Requirement: opening a node that is not there says so. Technique:
    // partition, a node absent and a file that is no device. Oracle:
    // observation, open(2)'s `ENOENT` and the kernel's `ENOTTY`.
    #[test]
    fn a_node_that_is_not_there_is_not_opened() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        assert_eq!(
            open(&directory.path().join("001")).map(drop),
            Err(Errno::NOENT)
        );
        let file = directory.path().join("002");
        std::fs::write(&file, b"").expect("written");
        let opened = open(&file).expect("a file opens read and written");
        assert_eq!(reset(&opened), Err(Errno::NOTTY));
    }
}
