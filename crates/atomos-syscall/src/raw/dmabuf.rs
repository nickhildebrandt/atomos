// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI header `linux/udmabuf.h` (Linux 6.12).
//!
//! The request that makes a DMA-BUF of a memfd's pages: `/dev/udmabuf`'s
//! `UDMABUF_CREATE`, with the structure the kernel's header declares it
//! with, which glibc does not.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{IOC_READ, IOC_WRITE, checked, ioctl_request, owned};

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
    ioctl_request(IOC_WRITE, b'u', 0x42, size_of::<UdmabufCreate>());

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

/// `struct dma_buf_export_sync_file` (`linux/dma-buf.h`): which fences are
/// asked for, and the sync file the kernel writes back.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ExportSyncFile {
    pub(crate) flags: u32,
    pub(crate) fd: i32,
}

/// `DMA_BUF_SYNC_READ`: the fences a reader of the buffer waits for -- its
/// writers'.
pub(crate) const SYNC_READ: u32 = 1;

/// `DMA_BUF_IOCTL_EXPORT_SYNC_FILE`: `_IOWR('b', 2, struct
/// dma_buf_export_sync_file)`, a request the kernel writes back to.
pub(crate) const EXPORT_SYNC_FILE: libc::Ioctl =
    ioctl_request(IOC_READ | IOC_WRITE, b'b', 2, size_of::<ExportSyncFile>());

/// `ioctl(EXPORT_SYNC_FILE)` on `buffer`, a DMA-BUF: the
/// sync file of the fences `flags` asks for, which the kernel makes
/// close-on-exec, owned (SC-5).
pub(crate) fn export_sync_file(buffer: BorrowedFd<'_>, flags: u32) -> Result<OwnedFd, Errno> {
    let mut request = ExportSyncFile { flags, fd: -1 };
    // SAFETY: SC-2; SC-4, the structure is the kernel's layout, borrowed
    // mutably for the call, which reads the flags and writes the
    // descriptor, integers of which any bytes are a value; SC-7,
    // `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` is defined with exactly it.
    checked(unsafe {
        libc::ioctl(
            buffer.as_raw_fd(),
            EXPORT_SYNC_FILE,
            std::ptr::from_mut(&mut request),
        )
    })?;
    // The call succeeded: the descriptor it wrote is one the kernel
    // installed for it, owned at once (SC-5).
    owned(request.fd)
}
