// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI header `linux/vhost.h`
// (Linux 6.12): rustix has no vhost request.

//! The request that gives a virtual machine its address on vsock:
//! `/dev/vhost-vsock`'s `VHOST_VSOCK_SET_GUEST_CID`, defined with a pointer
//! to the `__u64` the kernel reads, which glibc does not declare.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::checked;

/// `VHOST_VSOCK_SET_GUEST_CID`: `_IOW(VHOST_VIRTIO, 0x60, __u64)`, with
/// `VHOST_VIRTIO` `0xAF` -- a request the kernel only reads, of an eight
/// bytes' value.
pub(crate) const VHOST_VSOCK_SET_GUEST_CID: libc::Ioctl =
    (1 << 30) | ((size_of::<u64>() as libc::Ioctl) << 16) | (0xaf << 8) | 0x60;

/// `ioctl(VHOST_VSOCK_SET_GUEST_CID)` on `device`, a descriptor of
/// `/dev/vhost-vsock`: `cid` the context ID of the machine the device
/// serves, the kernel's to refuse where another device holds it.
pub(crate) fn vhost_vsock_set_guest_cid(device: BorrowedFd<'_>, cid: u64) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4, the value is the `__u64` the request is defined
    // with, this frame's own for the call, which the kernel only reads;
    // SC-7, `VHOST_VSOCK_SET_GUEST_CID` is that request.
    checked(unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            VHOST_VSOCK_SET_GUEST_CID,
            &raw const cid,
        )
    })
    .map(drop)
}
