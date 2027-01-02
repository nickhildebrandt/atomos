// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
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

atomos_error::error! {
    /// Why secret memory could not be had.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    laid(length).map(|(_, region)| region)
}

/// [`region`], and the file of secret memory it is laid of.
fn laid(length: usize) -> Result<(std::fs::File, Region), Error> {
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
    let region = Region::map(std::os::fd::AsFd::as_fd(&file), rounded, page)
        .map_err(|errno| unlocked(errno, length, rounded.get()))?;
    Ok((file, region))
}

/// Where in a handed file the secret's length is written, eight bytes in
/// little-endian order before the secret: past the first byte of its page,
/// the one byte of each page `Region::map` writes as it makes the page --
/// on the side that hands the file and on the side that takes it, which
/// lays its own region of the same file.
const SAID_AT: usize = HANDED_AT - SAID;

/// How many bytes say the secret's length.
const SAID: usize = 8;

/// Where in a handed file its secret starts, after its length.
const HANDED_AT: usize = ALIGNMENT;

/// The longest secret handed in a file of its own ([`Handed`]): a region's
/// bytes, less those before it.
pub const LONGEST_HANDED: usize = REGION - HANDED_AT;

/// The magic number of the file system every file of `memfd_secret(2)` is
/// on (`SECRETMEM_MAGIC`, Linux's `include/uapi/linux/magic.h`): what tells a
/// file handed over for secret memory.
pub const SECRETMEM_MAGIC: i64 = 0x5345_434d;

/// A secret in a file of secret memory of its own, to be handed to another
/// process by its descriptor -- over a Unix socket, `SCM_RIGHTS` -- and read
/// there into that process's own secret memory ([`take_handed`]): the one
/// way a secret goes from one process of atomos to another (decision 0156,
/// its amendment of 2026-12-27; the store key the login daemon hands the
/// person's store, decision 0316 point 4). Its bytes are never in ordinary
/// memory on either side, nor in a socket's buffer in the kernel: the
/// kernel maps the file's pages for the processes that hold its descriptor
/// alone, and holds them out of its own map (`memfd_secret(2)`: "visible
/// only to the processes that have access to the file descriptor").
///
/// A file of secret memory takes no seal (`F_ADD_SEALS` is a shared memory
/// file's, `memfd_create(2)`'s, alone) and no `read(2)`: its length is set
/// once and never again (Linux's `secretmem_setattr`), and the side that
/// takes it holds the file to secret memory's file system, to the length a
/// secret of its length is handed in and to the length the file says it
/// holds before it copies the bytes into its own secret memory. Nothing it
/// read can change under it after: the copy is its own.
///
/// The side that hands it writes nothing after: it never wipes the file,
/// so that a taker slower than its sender waits never copies a secret
/// wiped half way. The side that takes it wipes it -- its length among it,
/// so that it is taken once -- and the kernel clears secret memory's pages
/// as the file's last descriptor closes (Linux's `secretmem_free_folio`),
/// where nobody took it.
#[derive(Debug)]
pub struct Handed {
    /// The file of secret memory, whose descriptor is handed over.
    file: std::os::fd::OwnedFd,
    /// The secret's bytes in it, as this process maps them.
    part: Part,
}

impl Handed {
    /// `length` bytes of secret memory in a file of their own, all zero, to
    /// be written and handed over.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] for more than [`LONGEST_HANDED`] bytes; otherwise
    /// why secret memory could not be had.
    pub fn new(length: usize) -> Result<Self, Error> {
        if length > LONGEST_HANDED {
            return Err(Error::Unmade {
                length,
                source: Errno::INVAL,
            });
        }
        let (file, region) = laid(HANDED_AT + length)?;
        // Within the region, as it was laid for the length and where it
        // starts: the error is for a part that never fails.
        let mut part =
            Part::whole_of(region, SAID_AT, SAID + length, false).ok_or(Error::Unmade {
                length,
                source: Errno::NOMEM,
            })?;
        let bytes = part.bytes_mut();
        bytes.fill(0);
        let said = u64::try_from(length).unwrap_or(u64::MAX).to_le_bytes();
        bytes
            .iter_mut()
            .zip(said)
            .for_each(|(byte, said)| *byte = said);
        Ok(Self {
            file: file.into(),
            part,
        })
    }

    /// The secret's bytes, to be written before it is handed over.
    #[must_use]
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        said(self.part.bytes_mut()).1
    }

    /// The file's descriptor, to be handed over.
    #[must_use]
    pub fn descriptor(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.file)
    }
}

atomos_error::error! {
    /// Why a file handed over was not taken.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unhanded {
        /// The file is on another file system than secret memory's: an
        /// ordinary or a shared memory file, which the kernel maps and may
        /// swap.
        #[error(
            "the file handed over is no secret memory: it is on a file system of the magic number {0:#x}, where memfd_secret(2)'s is 0x5345434d"
        )]
        Ordinary(i64),
        /// The file is not as long as one a secret of the length is handed in.
        #[error(
            "the file handed over is {found} bytes long, where one that holds a secret of {length} bytes is {expected}"
        )]
        Length {
            /// Its length.
            found: u64,
            /// The length a secret of `length` bytes is handed in.
            expected: u64,
            /// The secret's length.
            length: usize,
        },
        /// The file says it holds a secret of another length: none where it
        /// was taken before, as taking wipes it.
        #[error(
            "the file handed over says it holds a secret of {said} bytes, where one of {length} is taken: none is a file taken before"
        )]
        Said {
            /// What the file says.
            said: u64,
            /// The secret's length.
            length: usize,
        },
        /// The kernel did not say what the file is, or would not map it.
        #[error("the file handed over could not be read")]
        Unread(#[source] Errno),
        /// This process could have no secret memory to read it into.
        #[error(transparent)]
        Unkept(#[from] Error),
    }
}

/// What a handed file's part says, its first [`SAID`] bytes, and the
/// secret's bytes after them.
fn said(bytes: &mut [u8]) -> (u64, &mut [u8]) {
    bytes
        .split_first_chunk_mut::<SAID>()
        .map_or((0, &mut []), |(said, secret)| {
            (u64::from_le_bytes(*said), secret)
        })
}

/// What the file of secret memory `file` holds -- handed over by another
/// process ([`Handed`]) -- read into `into`, its length the secret's: the
/// file held first to secret memory's file system and to the length a
/// secret of that length is handed in, then mapped in a region of this
/// process's own and copied, and the bytes in the file wiped as they are
/// let go of, for every process that maps it, its length among them. `into`
/// is the caller's own secret memory.
///
/// # Errors
///
/// [`Unhanded`]: why the file was not taken; `into` is left as it was.
pub fn take_handed(file: std::os::fd::OwnedFd, into: &mut [u8]) -> Result<(), Unhanded> {
    read_handed(file, into, true)
}

/// What the file of secret memory `file` holds, read into `into` as
/// [`take_handed`] reads it -- held to secret memory's file system and to
/// the length first -- and left whole: a record a service keeps for its
/// next start in systemd's file descriptor store, which systemd hands back
/// at each start of its unit, read at every one of them (the SSH host key
/// agent's, the coordinator's ruling on speed-r15 D-1 (a), 2026-12-31).
///
/// # Errors
///
/// [`Unhanded`]: why the file was not read; `into` is left as it was.
pub fn read_kept(file: std::os::fd::OwnedFd, into: &mut [u8]) -> Result<(), Unhanded> {
    read_handed(file, into, false)
}

/// [`take_handed`] where the file's bytes are `wiped` as they are let go of,
/// [`read_kept`] where they are not.
fn read_handed(file: std::os::fd::OwnedFd, into: &mut [u8], wiped: bool) -> Result<(), Unhanded> {
    let length = into.len();
    let system = crate::file::fstatfs(std::os::fd::AsFd::as_fd(&file)).map_err(Unhanded::Unread)?;
    if system.f_type != SECRETMEM_MAGIC {
        return Err(Unhanded::Ordinary(system.f_type));
    }
    let page = page_size().map_err(Unhanded::Unread)?;
    let file = std::fs::File::from(file);
    // A length the kernel does not say is none a secret is handed in.
    let found = file.metadata().map_or(0, |metadata| metadata.len());
    let expected = HANDED_AT
        .checked_add(length)
        .filter(|_| length <= LONGEST_HANDED)
        .and_then(|bytes| bytes.checked_next_multiple_of(page))
        .and_then(NonZeroUsize::new);
    let Some(expected) = expected.filter(|expected| u64::try_from(expected.get()) == Ok(found))
    else {
        return Err(Unhanded::Length {
            found,
            expected: expected.map_or(0, |expected| {
                u64::try_from(expected.get()).unwrap_or(u64::MAX)
            }),
            length,
        });
    };
    let mapped = Region::map(std::os::fd::AsFd::as_fd(&file), expected, page);
    let region = mapped.map_err(|errno| unlocked(errno, length, expected.get()))?;
    let mut part = Part::whole_of(region, SAID_AT, SAID + length, false).ok_or(Error::Unmade {
        length,
        source: Errno::NOMEM,
    })?;
    let wanted = u64::try_from(length).unwrap_or(u64::MAX);
    let (said, secret) = said(part.bytes_mut());
    if said != wanted {
        return Err(Unhanded::Said { said, length });
    }
    into.copy_from_slice(secret);
    // Taken: wiped as it is let go of, its length among it.
    if wiped {
        part.wiped_as_it_goes();
    }
    Ok(())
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
