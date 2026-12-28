// SPDX-License-Identifier: Apache-2.0

//! The size of a page of memory, moved here from atomos-syscall's
//! `raw::system` with its `SAFETY` comment (decision 0200), so that the
//! CI's driver reads the kernel's figures in pages as every program does.

use crate::Errno;

/// `sysconf(_SC_PAGESIZE)`: the size of a page of memory.
pub(crate) fn page_size() -> Result<usize, Errno> {
    // SAFETY: SC-16 -- an integer naming what is asked; the call reads no
    // memory.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).map_err(|_| Errno::INVAL)
}
