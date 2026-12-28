// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from mmap(2) and munmap(2) (Linux 6.12, glibc 2.41).
//!
//! The one `mmap(2)` of atomos, each use of it a [`Kind`] of its own, and
//! `munmap(2)` at the end; and the only reads and writes of memory it maps
//! shared atomos makes -- whole runs of bytes copied in and out, and words
//! read and changed atomically (SC-23).

// The one place `mmap(2)` and `munmap(2)` are called (ci/owners.tsv): a
// second call is refused by Clippy, not by care.
#![expect(
    clippy::disallowed_methods,
    reason = "the one mapping call and its unmapping, each use a kind of its own under SC-23 (CONTRIBUTING.md \u{a7}3; ci/owners.tsv)"
)]

use std::os::fd::AsRawFd as _;
use std::sync::atomic::{AtomicU32, AtomicU64};

use crate::Errno;
use crate::mapping::Kind;

/// Memory mapped, at `address` for `length` bytes; unmapped when it is
/// dropped. Owned by this value alone (SC-23): no reference to its memory
/// is ever handed out but the atomic words of [`Mapping::word`] and
/// [`Mapping::long`], whose lifetime is its own.
#[derive(Debug)]
pub struct Mapping {
    /// Where the kernel mapped it.
    address: *mut libc::c_void,
    /// How long it is, in bytes.
    length: usize,
    /// Whether it may be written: a mapping made read-only faults on a
    /// write, so none is made through it.
    writable: bool,
}

/// `mmap(2)` of `length` bytes as `kind` maps them, with what that kind
/// takes -- a file and an offset into it, a multiple of the page's size,
/// for the shared kind: the one call, each kind one arm of it with its own
/// safety sentence.
///
/// # Errors
///
/// The kernel's, and [`Errno::INVAL`] for an offset past what a file can
/// hold.
pub fn map(length: usize, kind: Kind<'_>) -> Result<Mapping, Errno> {
    let (address, writable) = match kind {
        Kind::Shared {
            file,
            offset,
            writable,
        } => {
            let offset = libc::off_t::try_from(offset).map_err(|_| Errno::INVAL)?;
            let protection = if writable {
                libc::PROT_READ | libc::PROT_WRITE
            } else {
                libc::PROT_READ
            };
            // SAFETY: SC-2 -- the descriptor is borrowed for the call;
            // SC-23, the shared kind -- a null address lets the kernel
            // choose a place no other memory of the process holds, so
            // nothing of ours is replaced; the mapping it returns is owned
            // by the one `Mapping` made of it, and its memory, which
            // another process may write at any moment, is reached by
            // `read`, `write`, `word` and `long` alone, never as a slice.
            let address = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    length,
                    protection,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    offset,
                )
            };
            (address, writable)
        }
    };
    if address == libc::MAP_FAILED {
        return Err(Errno::last());
    }
    Ok(Mapping {
        address,
        length,
        writable,
    })
}

impl Mapping {
    /// How many bytes it maps.
    #[must_use]
    pub const fn mapped(&self) -> usize {
        self.length
    }

    /// The address of `length` bytes from `at`, where they lie within the
    /// mapping and `at` is a multiple of `align`, and -- `writing` -- the
    /// mapping may be written.
    fn checked(
        &self,
        at: usize,
        length: usize,
        align: usize,
        writing: bool,
    ) -> Result<*mut u8, Errno> {
        if writing && !self.writable {
            return Err(Errno::PERM);
        }
        let end = at.checked_add(length).ok_or(Errno::INVAL)?;
        if end > self.length || !at.is_multiple_of(align) {
            return Err(Errno::INVAL);
        }
        // The address arithmetic alone, within the mapping: no memory is
        // read or written by it.
        Ok(self.address.cast::<u8>().wrapping_add(at))
    }

    /// The bytes from `at` copied into `into`: of a region the protocol
    /// that shares it gives this process at the time, which no other
    /// process writes while it is read. A word another process may write
    /// meanwhile is read as the atomic it is ([`Mapping::word`],
    /// [`Mapping::long`]).
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where the run does not lie within the mapping.
    pub fn read(&self, at: usize, into: &mut [u8]) -> Result<(), Errno> {
        let from = self.checked(at, into.len(), 1, false)?;
        // SAFETY: SC-23 -- the run lies within the mapping, checked above,
        // which lives as long as `self`; `into` is a slice of ours, so the
        // two cannot overlap. The bytes are those of a region the protocol
        // that shares it gives this process at the time (a buffer it holds),
        // so no other process writes them while they are copied.
        unsafe { std::ptr::copy_nonoverlapping(from.cast_const(), into.as_mut_ptr(), into.len()) };
        Ok(())
    }

    /// `from` copied into the mapping at `at`.
    ///
    /// # Errors
    ///
    /// As [`Mapping::read`], and [`Errno::PERM`] where it was mapped
    /// read-only.
    pub fn write(&self, at: usize, from: &[u8]) -> Result<(), Errno> {
        let into = self.checked(at, from.len(), 1, true)?;
        // SAFETY: SC-23 -- as `read`: within the mapping, checked above, of
        // a region this process holds at the time; a mapping made
        // read-only faults on the write as the kernel's protection says,
        // which `SharedMapping` refuses before by its own flag.
        unsafe { std::ptr::copy_nonoverlapping(from.as_ptr(), into, from.len()) };
        Ok(())
    }

    /// The 32-bit word at `at`, read and changed atomically only.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where the word does not lie within the mapping or
    /// is not aligned to its size, and [`Errno::PERM`] where it was mapped
    /// read-only: an atomic word may be written.
    pub fn word(&self, at: usize) -> Result<&AtomicU32, Errno> {
        let word = self.checked(at, size_of::<u32>(), align_of::<AtomicU32>(), true)?;
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "the word's alignment for the atomic is checked by `checked` above"
        )]
        let word = word.cast::<u32>();
        // SAFETY: SC-23 -- within the mapping and aligned for the atomic,
        // checked above; the reference lives no longer than `self`, so the
        // memory stays mapped while it does; every access through it is
        // atomic, as the other processes' to such a word are.
        Ok(unsafe { AtomicU32::from_ptr(word) })
    }

    /// The 64-bit word at `at`, read and changed atomically only.
    ///
    /// # Errors
    ///
    /// As [`Mapping::word`].
    pub fn long(&self, at: usize) -> Result<&AtomicU64, Errno> {
        let long = self.checked(at, size_of::<u64>(), align_of::<AtomicU64>(), true)?;
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "the word's alignment for the atomic is checked by `checked` above"
        )]
        let long = long.cast::<u64>();
        // SAFETY: SC-23 -- as `word`.
        Ok(unsafe { AtomicU64::from_ptr(long) })
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: SC-23 -- the mapping is this value's own, made by `map`
        // with this address and length, and no reference into it outlives
        // the value (each borrows it); SC-8 -- no other memory is unmapped.
        // An error is not possible for a mapping the kernel made with these
        // bounds, and none could be acted on at a drop.
        let _unmapped = unsafe { libc::munmap(self.address, self.length) };
    }
}
