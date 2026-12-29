// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! `userfaultfd(2)`: a descriptor through which a process is told of the
//! faults on the ranges it registers, and fills them. Only what atomos asks
//! of it is here: the descriptor opened, for faults in user space alone,
//! with its interface's handshake made, and a range registered for its
//! missing pages -- what the mapping of atomos-syscall-process holds to the
//! kernel (its SC-20): a range of a memory file sealed against writing,
//! mapped shared, is refused registration, so that no process fills its
//! holes (Linux 7.3's `mm/userfaultfd.c`, `userfaultfd_register`).
//!
//! No page is filled through it here: a registered range's fault from user
//! space waits on the descriptor while it is open, one from the kernel
//! fails (`EFAULT`), and each is resolved as any fault once it is closed.

use std::os::fd::{AsFd as _, OwnedFd};

use atomos_syscall_process::Errno;

use crate::raw;
use crate::raw::userfaultfd::{API, Api, REGISTER_MODE_MISSING, Register, USER_MODE_ONLY};

/// A userfaultfd, its handshake made: its descriptor never handed out, so
/// that no other process fills a page through it, and its marks go when it
/// is dropped.
#[derive(Debug)]
pub struct Userfaultfd {
    /// The descriptor.
    file: OwnedFd,
}

impl Userfaultfd {
    /// `userfaultfd(UFFD_USER_MODE_ONLY | O_CLOEXEC)` and
    /// `ioctl(UFFDIO_API)` of the interface's one version, no feature
    /// asked.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::PERM`] where it grants the
    /// process no userfaultfd, [`Errno::NOSYS`] where it has none.
    pub fn open() -> Result<Self, Errno> {
        let file = raw::userfaultfd::userfaultfd(USER_MODE_ONLY)?;
        let mut request = Api {
            version: API,
            ..Api::default()
        };
        raw::userfaultfd::api(file.as_fd(), &mut request)?;
        Ok(Self { file })
    }

    /// `ioctl(UFFDIO_REGISTER)`: the `length` bytes of this process's
    /// address space at `start` registered for their missing pages.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::PERM`] for a mapping the process
    /// may not make writable -- a shared one of a file sealed against
    /// writing among them --, [`Errno::INVAL`] for a range of no mapping
    /// or not aligned to the page.
    pub fn register_missing(&self, start: usize, length: usize) -> Result<(), Errno> {
        let mut request = Register {
            start: u64::try_from(start).map_err(|_| Errno::INVAL)?,
            len: u64::try_from(length).map_err(|_| Errno::INVAL)?,
            mode: REGISTER_MODE_MISSING,
            ioctls: 0,
        };
        raw::userfaultfd::register(self.file.as_fd(), &mut request)
    }
}

#[cfg(test)]
mod tests {
    use linux_raw_sys::general as kernel;
    use linux_raw_sys::ioctl;

    use crate::raw::userfaultfd::{
        API, Api, REGISTER_MODE_MISSING, Register, UFFDIO_API, UFFDIO_REGISTER, USER_MODE_ONLY,
    };

    /// Verifies: SC-4, SC-7. Technique: specification. Oracle: the
    /// kernel's UAPI headers, as linux-raw-sys generates them.
    #[test]
    fn every_constant_and_layout_is_the_kernel_s() {
        assert_eq!(UFFDIO_API, libc::Ioctl::from(ioctl::UFFDIO_API));
        assert_eq!(UFFDIO_REGISTER, libc::Ioctl::from(ioctl::UFFDIO_REGISTER));
        assert_eq!(USER_MODE_ONLY, kernel::UFFD_USER_MODE_ONLY.cast_signed());
        assert_eq!(API, u64::from(kernel::UFFD_API));
        assert_eq!(
            REGISTER_MODE_MISSING,
            u64::from(kernel::UFFDIO_REGISTER_MODE_MISSING)
        );
        assert_eq!(size_of::<Api>(), size_of::<kernel::uffdio_api>());
        assert_eq!(size_of::<Register>(), size_of::<kernel::uffdio_register>());
        assert_eq!(
            std::mem::offset_of!(Register, mode),
            std::mem::offset_of!(kernel::uffdio_register, mode)
        );
    }
}
