// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from userfaultfd(2), `ioctl_userfaultfd(2)` and the kernel's UAPI
//! header `linux/userfaultfd.h` (Linux 7.3).
//!
//! `userfaultfd(2)` through `syscall(2)`, which glibc wraps not, and the two
//! requests of its descriptor this crate makes -- the handshake of its
//! interface (`UFFDIO_API`) and a range registered (`UFFDIO_REGISTER`) --
//! with the structures the kernel's header declares them with, which glibc
//! does not.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, owned_long};

/// `UFFD_USER_MODE_ONLY`: faults in user space alone are handled, which
/// the kernel grants a process without privileges whatever
/// `vm.unprivileged_userfaultfd` says.
pub(crate) const USER_MODE_ONLY: libc::c_int = 1;

/// `UFFD_API`: the interface's one version.
pub(crate) const API: u64 = 0xaa;

/// `UFFDIO_REGISTER_MODE_MISSING`: a missing page's fault is told.
pub(crate) const REGISTER_MODE_MISSING: u64 = 1;

/// `struct uffdio_api`, its `api` the version asked.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Api {
    pub(crate) version: u64,
    pub(crate) features: u64,
    pub(crate) ioctls: u64,
}

/// `struct uffdio_register`, its `struct uffdio_range` laid in.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Register {
    pub(crate) start: u64,
    pub(crate) len: u64,
    pub(crate) mode: u64,
    pub(crate) ioctls: u64,
}

/// `UFFDIO_API`: `_IOWR(0xAA, 0x3F, struct uffdio_api)`, in the asm-generic
/// `_IOC` layout x86-64 has.
pub(crate) const UFFDIO_API: libc::Ioctl =
    (3 << 30) | ((size_of::<Api>() as libc::Ioctl) << 16) | (0xaa << 8) | 0x3f;

/// `UFFDIO_REGISTER`: `_IOWR(0xAA, 0x00, struct uffdio_register)`, alike.
pub(crate) const UFFDIO_REGISTER: libc::Ioctl =
    (3 << 30) | ((size_of::<Register>() as libc::Ioctl) << 16) | (0xaa << 8);

/// `userfaultfd(2)` with `flags`, close-on-exec besides.
pub(crate) fn userfaultfd(flags: libc::c_int) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16 -- integers alone; SC-5 for the descriptor it returns.
    owned_long(unsafe { libc::syscall(libc::SYS_userfaultfd, flags | libc::O_CLOEXEC) })
}

/// `ioctl(UFFDIO_API)` on `file`: the handshake `request` asks, the
/// features and requests the kernel grants written back into it.
pub(crate) fn api(file: BorrowedFd<'_>, request: &mut Api) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct uffdio_api` of integers, borrowed
    // mutably for the call; SC-7 -- `UFFDIO_API` is defined with it.
    checked(unsafe { libc::ioctl(file.as_raw_fd(), UFFDIO_API, std::ptr::from_mut(request)) })
        .map(drop)
}

/// `ioctl(UFFDIO_REGISTER)` on `file`: the range and mode `request` names
/// registered, the requests it grants on that range written back into it.
pub(crate) fn register(file: BorrowedFd<'_>, request: &mut Register) -> Result<(), Errno> {
    // SAFETY: SC-2; SC-4 -- a `struct uffdio_register` of integers,
    // borrowed mutably for the call; SC-7 -- `UFFDIO_REGISTER` is defined
    // with it; SC-15 -- the range is two integers the kernel marks the
    // mappings of and reads no byte through: a fault there from user space
    // then waits on this descriptor while it is open, one from the kernel
    // fails (`EFAULT`), as `UFFD_USER_MODE_ONLY` asks -- a wait or a
    // refusal, never a byte changed; no page is filled through it here, and
    // the descriptor is never handed out, so with its last close the marks
    // go (`userfaultfd_release`).
    checked(unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            UFFDIO_REGISTER,
            std::ptr::from_mut(request),
        )
    })
    .map(drop)
}
