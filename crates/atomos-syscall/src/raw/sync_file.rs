// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI header `linux/sync_file.h` (Linux 6.12).
//!
//! The request that says what a sync file's fences are: `SYNC_IOC_FILE_INFO`,
//! with the structures the kernel's header declares it with, which glibc
//! does not.

use std::os::fd::{AsRawFd as _, BorrowedFd};

use atomos_syscall_process::Errno;

use super::{IOC_READ, IOC_WRITE, checked, ioctl_request};

/// `struct sync_fence_info`: one fence of a sync file -- its timeline's and
/// driver's names, its status, and when it signalled.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SyncFenceInfo {
    pub(crate) obj_name: [u8; 32],
    pub(crate) driver_name: [u8; 32],
    pub(crate) status: i32,
    pub(crate) flags: u32,
    pub(crate) timestamp_ns: u64,
}

/// `struct sync_file_info`: the sync file's name and status, and its
/// fences' array by its address and count.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SyncFileInfo {
    pub(crate) name: [u8; 32],
    pub(crate) status: i32,
    pub(crate) flags: u32,
    pub(crate) num_fences: u32,
    pub(crate) pad: u32,
    pub(crate) sync_fence_info: u64,
}

/// `SYNC_IOC_FILE_INFO`: `_IOWR('>', 4, struct sync_file_info)`, a request
/// the kernel writes back to.
pub(crate) const SYNC_IOC_FILE_INFO: libc::Ioctl =
    ioctl_request(IOC_READ | IOC_WRITE, b'>', 4, size_of::<SyncFileInfo>());

/// `ioctl(SYNC_IOC_FILE_INFO)` on `file`, a sync file: its status in
/// `request`, and its fences in `fences`, as many as it holds; `request`
/// says after it how many the file has. An empty `fences` asks for the
/// count and the file's status alone; one shorter than the count is
/// refused (`EINVAL`).
pub(crate) fn file_info(
    file: BorrowedFd<'_>,
    request: &mut SyncFileInfo,
    fences: &mut [SyncFenceInfo],
) -> Result<(), Errno> {
    *request = SyncFileInfo {
        num_fences: u32::try_from(fences.len()).map_err(|_| Errno::INVAL)?,
        sync_fence_info: if fences.is_empty() {
            0
        } else {
            fences.as_mut_ptr().expose_provenance() as u64
        },
        ..SyncFileInfo::default()
    };
    // SAFETY: SC-2; SC-4 -- a `struct sync_file_info`, borrowed mutably for
    // the call; SC-7 -- `SYNC_IOC_FILE_INFO` is defined with it, and the
    // fences' address is the slice beside its count, borrowed mutably for
    // the call: the kernel refuses a count short of the file's fences and
    // copies exactly the file's count, never more than the slice holds
    // (`sync_file_ioctl_fence_info`), of structures of integers and byte
    // arrays, of which any bytes are a value.
    checked(unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            SYNC_IOC_FILE_INFO,
            std::ptr::from_mut(request),
        )
    })
    .map(drop)
}
