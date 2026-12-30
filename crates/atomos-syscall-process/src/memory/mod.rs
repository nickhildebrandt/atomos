// SPDX-License-Identifier: MIT OR Apache-2.0
//
// `page_size` follows rustix 1.1.6's `param` by Dan Gohman and the rustix
// contributors, under the MIT licence or the Apache License 2.0 (ATTRIBUTION.md), moved here
// from atomos-syscall; the secret memory is atomos's own.

//! A process's own memory: the size of its pages ([`page_size`]), and
//! secret memory -- memory the kernel itself does not map, `memfd_secret(2)`'s
//! (Linux 5.14; on by default from 6.5) -- the one place in atomos where
//! a secret is kept (decision 0156, its amendment of 2026-12-27): [`Secret`]
//! bytes of a length, a [`SecretArray`] of a fixed length and a
//! [`SecretText`]. `atomos-secret` holds every secret type of atomos in
//! them; nothing else makes the call.
//!
//! What secret memory gives over a process's ordinary memory: its pages
//! leave the kernel's direct map of all memory, so that neither the
//! kernel's own reads of it nor root's -- `/proc/<pid>/mem`,
//! `process_vm_readv`, `ptrace`, `/proc/kcore`, which atomos keeps readable
//! for forensics (decision 0083) -- reach a secret; they are never swapped
//! (the kernel keeps them unevictable) and left out of a core dump
//! (`VM_DONTDUMP`); they are zeroed by the kernel when they are handed out
//! and when they are given back; and the kernel refuses to hibernate while
//! any is held, which no machine of atomos does (`lockdown=integrity`, the
//! hardening's kernel command line, already makes hibernation unavailable:
//! Linux 6.12, `hibernation_available`).
//!
//! **Shared, guarded regions.** Each page of secret memory costs a page of
//! the memory-lock limit and, when it is made, its removal from the
//! kernel's map, which splits a large page of that map and flushes the
//! processors' address caches. So secrets are not given a page each: a
//! process cuts them from shared regions of [`REGION`] bytes, one at a
//! time, each secret the next [`ALIGNMENT`]-aligned bytes no other was
//! given. The shared region a process cuts from is cut again from its start
//! once no secret cut of it lives -- each secret's bytes are wiped as it
//! goes -- so that a long-lived program lays no new region for each few
//! kilobytes of short-lived secrets; it is held for as long as the process
//! runs. A region a new shared one replaced, and a region of its own, go
//! back to the kernel -- which zeroes their pages -- when the last secret
//! cut of them is gone. A secret longer than a quarter of a
//! region is given a region of its own, of its length in whole pages. Each
//! region's pages are made when it is laid, every one, and each region
//! lies between two pages nothing may touch, so that a write past its end
//! faults rather than reaching other memory; and it is withheld from a
//! forked child, with which a mapping of a file would otherwise be shared.
//! The bytes of secret memory a program holds are therefore its regions':
//! [`REGION`] bytes -- one page -- for a program whose secrets are a few
//! keys and passwords, and the length of each larger secret in whole pages.
//!
//! **The memory-lock limit** (`RLIMIT_MEMLOCK`) is what secret memory is
//! counted against: before Linux 6.12.113 each process's mappings of it,
//! checked when one is made; from 6.12.113 (mainline's 97d34aa65c29, "mm/
//! secretmem: properly account locked pages") every page of it a user's
//! processes hold, counted as each is made and checked against the limit of
//! the process that makes it, with no exception for `CAP_IPC_LOCK`. So a
//! person's programs share one limit, and so do a service's, under its own
//! account. Every unit of atomos has the limit systemd gives (8 MiB, its
//! `DefaultLimitMEMLOCK`): 2,048 regions of one page.
//!
//! **Where it cannot be had** is said by [`Error`], never answered with
//! ordinary memory in its place: a kernel without the call or a system call
//! filter that refuses it ([`Error::Unoffered`]), and the memory-lock limit
//! reached ([`Error::Unlocked`]) -- by the kernel's refusal of the mapping,
//! or of a page as the region's pages are made, never by a signal at a
//! later touch.

use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::{Mutex, PoisonError};

use crate::Errno;
use crate::raw::memory::{Part, Region, Remainder};

/// `sysconf(_SC_PAGESIZE)`: the size of a page of memory, in bytes.
///
/// # Errors
///
/// [`Errno::INVAL`] where the C library says none, which Linux's never
/// does.
pub fn page_size() -> Result<usize, Errno> {
    crate::raw::memory::page_size()
}

/// How many bytes of secret memory a region shared by a process's secrets
/// holds: a page of four KiB -- most secrets, keys, passwords, tokens, are
/// tens of bytes -- and as long as a page where pages are longer.
pub const REGION: usize = 4 * 1024;

/// Where in a region a secret starts: at a multiple of this many bytes, so
/// that no secret shares a word with another, and an array of any integer
/// up to 16 bytes lies aligned.
pub const ALIGNMENT: usize = 16;

/// Why secret memory could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The kernel offers no secret memory: a kernel before Linux 5.14, one
    /// started with `secretmem.enable=0` (the default before 6.5), or a
    /// system call filter without `memfd_secret`.
    #[error(
        "the kernel offers this program no secret memory (memfd_secret(2): Linux 5.14 or newer, secretmem.enable=1, and the call allowed by the program's system call filter)"
    )]
    Unoffered(#[source] Errno),
    /// The memory-lock limit (`RLIMIT_MEMLOCK`) leaves no room for another
    /// region of the length: the program's, or, where the kernel counts
    /// secret memory by its user, its user's.
    #[error(
        "the memory-lock limit (RLIMIT_MEMLOCK) of the program or its user leaves no room for {length} more bytes of secret memory"
    )]
    Unlocked {
        /// The bytes of the region that did not fit.
        length: usize,
    },
    /// The kernel had no memory, or no descriptor, for it.
    #[error("the kernel could not make {length} bytes of secret memory")]
    Unmade {
        /// The bytes of the region asked for.
        length: usize,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
}

/// The shared region secrets are cut of now: none until the first secret.
static SHARED: Mutex<Option<Remainder>> = Mutex::new(None);

/// Secret bytes of a length, all zero when made, lent as a slice.
#[derive(Debug)]
pub struct Secret {
    /// The bytes.
    part: Part,
}

impl Secret {
    /// `length` bytes of secret memory, all zero.
    ///
    /// # Errors
    ///
    /// [`Error`]: why secret memory could not be had.
    pub fn new(length: usize) -> Result<Self, Error> {
        cut(length).map(|part| Self { part })
    }

    /// The bytes, to be read.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.part.bytes()
    }

    /// The bytes, to be written.
    #[must_use]
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.part.bytes_mut()
    }

    /// How many bytes it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.part.length()
    }

    /// Whether it holds no byte.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A plain integer a secret array holds: every pattern of its bits is one
/// of its values, and its alignment divides [`ALIGNMENT`], of which every
/// part cut starts at a multiple. Implemented here alone, for bytes and
/// the 16-bit indices a recovery code's words are (the review of
/// 2026-12-27).
pub trait Plain: Copy + fmt::Debug + plain::Sealed {}

impl Plain for u8 {}
impl Plain for u16 {}

/// The plain integers are this crate's to name.
mod plain {
    /// Implemented for the plain integers alone.
    pub trait Sealed {}
    impl Sealed for u8 {}
    impl Sealed for u16 {}
}

/// `N` secret integers of the kind `T`, all zero when made, lent as an
/// array.
#[derive(Debug)]
pub struct SecretArray<T: Plain, const N: usize> {
    /// The integers: a part cut at `N` of them, here alone.
    part: Part,
    /// What they are.
    kind: PhantomData<T>,
}

impl<T: Plain, const N: usize> SecretArray<T, N> {
    /// `N` integers of secret memory, all zero.
    ///
    /// # Errors
    ///
    /// [`Error`]: why secret memory could not be had.
    pub fn new() -> Result<Self, Error> {
        cut(N.saturating_mul(size_of::<T>())).map(|part| Self {
            part,
            kind: PhantomData,
        })
    }

    /// The integers, to be read: the part's one chunk of `N`.
    ///
    /// # Panics
    ///
    /// Never: the part is cut at `N` integers by `new` alone, so it is one
    /// whole chunk; an array of none is refused as the program is compiled
    /// (`as_chunks`).
    #[must_use]
    pub fn array(&self) -> &[T; N] {
        &self.part.lent::<T>().as_chunks::<N>().0[0]
    }

    /// The integers, to be written: the part's one chunk of `N`.
    ///
    /// # Panics
    ///
    /// Never, as [`SecretArray::array`].
    #[must_use]
    pub fn array_mut(&mut self) -> &mut [T; N] {
        &mut self.part.lent_mut::<T>().as_chunks_mut::<N>().0[0]
    }
}

/// Secret text, lent as a `str`.
#[derive(Debug)]
pub struct SecretText {
    /// The text's bytes: written from a `str` by `copied`, and changed
    /// since only through a `&mut str`, which keeps them UTF-8.
    part: Part,
}

impl SecretText {
    /// `text`, copied into secret memory of its length.
    ///
    /// # Errors
    ///
    /// [`Error`]: why secret memory could not be had.
    pub fn copied(text: &str) -> Result<Self, Error> {
        let mut part = cut(text.len())?;
        part.bytes_mut().copy_from_slice(text.as_bytes());
        Ok(Self { part })
    }

    /// The text, to be read. Its bytes are written from a `str` by `copied`
    /// and changed since only through a `&mut str`, so they are UTF-8: the
    /// check finds them so every time, and an empty text in its place --
    /// for bytes that were not, which nothing writes -- is never lent.
    #[must_use]
    pub fn text(&self) -> &str {
        std::str::from_utf8(self.part.bytes()).unwrap_or_default()
    }

    /// The text, to be changed in place: UTF-8, as [`SecretText::text`].
    #[must_use]
    pub fn text_mut(&mut self) -> &mut str {
        std::str::from_utf8_mut(self.part.bytes_mut()).unwrap_or_default()
    }
}

/// A part of `length` bytes, all zero: from the shared region where it
/// fits, from a new shared region where the shared one is too full, and
/// from a region of its own where it is longer than a quarter of one.
fn cut(length: usize) -> Result<Part, Error> {
    let take = |remainder: &mut Remainder| remainder.take(length, ALIGNMENT);
    if length > REGION / 4 {
        // A region made for the length holds it: the error is for a cut
        // that never fails.
        let mut own = Remainder::new(region(length)?);
        return take(&mut own).ok_or(Error::Unmade {
            length,
            source: Errno::NOMEM,
        });
    }
    // The shared region's state is whole at every point: `take` changes it
    // by one assignment, so a thread that panicked holding the lock left
    // nothing half done.
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(part) = shared.as_mut().and_then(take) {
        return Ok(part);
    }
    let mut fresh = Remainder::new(region(REGION)?);
    // A quarter of a region at most, aligned at its start: it fits, and the
    // error is for a cut that never fails.
    let part = take(&mut fresh).ok_or(Error::Unmade {
        length,
        source: Errno::NOMEM,
    })?;
    *shared = Some(fresh);
    Ok(part)
}

/// A region of at least `length` bytes -- whole pages, one at least -- of
/// secret memory, guarded.
fn region(length: usize) -> Result<Region, Error> {
    let page = page_size().map_err(|source| Error::Unmade { length, source })?;
    let rounded = length
        .max(1)
        .checked_next_multiple_of(page)
        .and_then(NonZeroUsize::new)
        .ok_or(Error::Unmade {
            length,
            source: Errno::NOMEM,
        })?;
    let file = crate::raw::memory::memfd_secret().map_err(|errno| unoffered(errno, length))?;
    let file = std::fs::File::from(file);
    // A length past a file's largest, `i64::MAX`, is refused by `set_len`
    // as no errno says (`IO`).
    let size = u64::try_from(rounded.get()).unwrap_or(u64::MAX);
    file.set_len(size).map_err(|error| Error::Unmade {
        length,
        source: Errno::from_io_error(&error).unwrap_or(Errno::IO),
    })?;
    Region::map(std::os::fd::AsFd::as_fd(&file), rounded, page)
        .map_err(|errno| unlocked(errno, length, rounded.get()))
}

/// What `memfd_secret(2)`'s refusal means: the call missing (`ENOSYS`: a
/// kernel before 5.14, or one started with `secretmem.enable=0`) or refused
/// by the program's filter (`EPERM`, as atomos's units answer a call their
/// filter does not allow), or the kernel short of a descriptor or memory.
fn unoffered(errno: Errno, length: usize) -> Error {
    match errno {
        Errno::NOSYS | Errno::PERM => Error::Unoffered(errno),
        source => Error::Unmade { length, source },
    }
}

/// What the region's refusal means: the memory-lock limit for a region of
/// `rounded` bytes -- `EAGAIN` from the mapping, where the kernel checks it
/// then (mm/secretmem.c's `mlock_future_ok`, before 6.12.113), `EFAULT`
/// from making its pages, where it counts each (the fault's `SIGBUS`, which
/// a page the kernel itself writes answers as `EFAULT`) -- or the kernel
/// short of memory or address space.
fn unlocked(errno: Errno, length: usize, rounded: usize) -> Error {
    match errno {
        Errno::AGAIN | Errno::FAULT => Error::Unlocked { length: rounded },
        source => Error::Unmade { length, source },
    }
}

#[cfg(test)]
mod tests;
