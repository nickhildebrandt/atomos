// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's UAPI header `linux/udmabuf.h`
// (Linux 6.12).

//! The request that makes a DMA-BUF of a memfd's pages: `/dev/udmabuf`'s
//! `UDMABUF_CREATE`, with the structure the kernel's header declares it
//! with, which glibc does not.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::owned;

/// `struct udmabuf_create`: the memfd, the flags, and the range of its
/// pages the DMA-BUF is made of, as `linux/udmabuf.h` lays them out.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct UdmabufCreate {
    pub(crate) memfd: u32,
    pub(crate) flags: u32,
    pub(crate) offset: u64,
    pub(crate) size: u64,
}

/// `UDMABUF_FLAGS_CLOEXEC`: the DMA-BUF's descriptor is close-on-exec.
pub(crate) const UDMABUF_FLAGS_CLOEXEC: u32 = 0x01;

/// `UDMABUF_CREATE`: `_IOW('u', 0x42, struct udmabuf_create)`, a request
/// that writes nothing back, of the structure's own size.
pub(crate) const UDMABUF_CREATE: libc::Ioctl =
    (1 << 30) | ((size_of::<UdmabufCreate>() as libc::Ioctl) << 16) | (0x75 << 8) | 0x42;

/// `ioctl(UDMABUF_CREATE)` on `device`, `/dev/udmabuf`: the DMA-BUF the
/// kernel made, owned (SC-5).
pub(crate) fn udmabuf_create(
    device: BorrowedFd<'_>,
    request: &UdmabufCreate,
) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2; SC-4, the structure is the kernel's layout, borrowed for
    // the call, which only reads it; SC-7, `UDMABUF_CREATE` is defined with
    // exactly it; SC-5, the descriptor the kernel returns is owned at once.
    owned(unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            UDMABUF_CREATE,
            std::ptr::from_ref(request),
        )
    })
}
