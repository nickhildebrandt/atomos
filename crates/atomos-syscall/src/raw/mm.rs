// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from mmap(2) and munmap(2) (Linux 6.12); rustix
// names its module of them `mm`, as this one is named.

//! A file's pages mapped for reading: `mmap(2)` with its protection and
//! kind fixed -- readable, private -- and `munmap(2)` when the one value
//! that owns the mapping goes (SC-22, SC-23).
//!
//! Nothing here takes a protection or a kind of mapping, so no caller can
//! ask for one that writes or executes, and nothing here changes a
//! mapping's protection after it is made. What may be mapped is decided in
//! [`crate::mm`], whose [`Unchanging`] alone a mapping is made of.

use std::num::NonZeroUsize;
use std::os::fd::AsRawFd as _;

use atomos_syscall_process::Errno;

use crate::mm::Unchanging;

/// A mapping of a file's first bytes, readable and private, owned by this
/// value alone and unmapped when it is dropped (SC-23).
#[derive(Debug)]
pub(crate) struct Region {
    /// Where the kernel placed it: never null.
    start: *const u8,
    /// How many bytes of the file it holds: the length it was asked for.
    length: NonZeroUsize,
}

// SAFETY: SC-22 -- the bytes under the region never change while it is
// mapped, by any process or thread, and no value of this crate writes them:
// a `Region` read from another thread reads what it reads here. SC-23 --
// it is unmapped once, by its `Drop`, on whichever thread drops it.
unsafe impl Send for Region {}

// SAFETY: SC-22 -- as above: shared references to bytes nothing writes
// may be read on any number of threads at once.
unsafe impl Sync for Region {}

impl Region {
    /// `mmap(2)`: the first `file.length()` bytes of `file`, readable and
    /// private (`PROT_READ`, `MAP_PRIVATE`), where the kernel chooses.
    pub(crate) fn map(file: &Unchanging<'_>) -> Result<Self, Errno> {
        let length = file.length();
        // SAFETY: SC-2 -- the descriptor is borrowed for the call; SC-22 --
        // `Unchanging` is made only by `mm`'s checks, of a memory file
        // sealed against writing and shrinking or a regular file of the
        // verified root -- of the layer atomos-init recorded -- and
        // its length is the file's size read after the check, which neither
        // can fall below; the protection and the kind are constants,
        // readable and private, and no address is asked for, so nothing of
        // the process is replaced.
        let start = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                length.get(),
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.descriptor().as_raw_fd(),
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return Err(Errno::last());
        }
        Ok(Self {
            start: start.cast::<u8>().cast_const(),
            length,
        })
    }

    /// The mapped bytes, lent for as long as this value is borrowed.
    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: SC-23 -- `start` and `length` are what `mmap` returned
        // and was asked for, a mapping this value owns until its `Drop`,
        // and the slice's lifetime is this borrow of it: `start` is never
        // null, as the kernel places a mapping it chooses the address of no
        // lower than a page above nought (`vm_unmapped_area`'s lower limit,
        // the larger of a page and `vm.mmap_min_addr`), and `length` is at
        // most `isize::MAX`, as `mm` takes it from a size of `i64` and no
        // larger mapping fits the address space anyway;
        // SC-22 -- nothing writes the bytes while it lives, so a shared
        // slice of them holds.
        unsafe { std::slice::from_raw_parts(self.start, self.length.get()) }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: SC-23 -- the address and length `mmap` returned and was
        // asked for, unmapped once, here, after the last borrow of `bytes`
        // has ended: the mapping is this value's own, and nothing else is
        // unmapped. It fails only for an address or a length that is not
        // one of a mapping (`EINVAL`), which these never are.
        unsafe { libc::munmap(self.start.cast_mut().cast(), self.length.get()) };
    }
}
