// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Written from mmap(2), munmap(2), mlock(2), mincore(2), shmget(2),
//! shmat(2) and shmctl(2) (Linux 6.12, glibc 2.41).
//!
//! The one `mmap(2)` of atomos, each use of it a [`Kind`] of its own, and
//! `munmap(2)` at the end -- of a System V segment's attach too ([`Segment`]),
//! each attach an [`Attach`] of its own; the only reads and writes of memory it
//! maps shared atomos makes -- through the disjoint areas one split of a
//! mapping makes, each reached in one size of atomics: runs of bytes copied in
//! and out, 32-bit words, 64-bit words (SC-19) --, what is asked of a mapping's
//! whole range by the value that owns it -- its pages locked into memory
//! (`mlock(2)`), and which of them are there (`mincore(2)`), reading none of
//! its bytes (SC-19) -- and the one lending of what it maps as a slice: of a
//! file nothing can change, mapped readable and private (SC-20, SC-21) -- and a
//! run asked of the kernel and never reached, of what a confined program's
//! filter refuses.

// The one place `mmap(2)` and `munmap(2)` are called (ci/owners.tsv): a
// second call is refused by Clippy, not by care.
#![expect(
    clippy::disallowed_methods,
    reason = "the one mapping call and its unmapping, each use a kind of its own under SC-19 (CONTRIBUTING.md \u{a7}3; ci/owners.tsv)"
)]

use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::Errno;
use crate::mapping::{Attach, Kind, SMALLEST_PAGE, Unchanging};

/// The size of a 64-bit word, in bytes: an area of bytes' granule, and a
/// [`Longs`]' word.
const LONG: usize = size_of::<u64>();

/// The size of a 32-bit word, in bytes: a [`Words`]' word.
const WORD: usize = size_of::<u32>();

/// Memory mapped, at `address` for `length` bytes; unmapped, whole, when it
/// is dropped. Owned by this value alone (SC-19), or by the areas it was
/// split into ([`Mapping::split`]), the last of which unmaps it: no
/// reference to its memory is ever handed out but an area's atomics, whose
/// lifetime is the area's -- and the slice of a [`ReadOnly`], which owns
/// the mapping it lends.
#[derive(Debug)]
pub struct Mapping {
    /// Where the kernel mapped it: never nought, checked when it is made.
    address: NonNull<libc::c_void>,
    /// How long it is, in bytes: a reservation's whole length, guards and
    /// all, for the secret kind.
    length: usize,
    /// How far into it the bytes that may be reached start: past the first
    /// guard, for the secret kind.
    window: usize,
    /// How many bytes from there may be reached: none of a reservation.
    reach: usize,
    /// Whether they may be written: a mapping made read-only faults on a
    /// write, so none is made through it.
    writable: bool,
}

/// `mmap(2)` of `length` bytes as `kind` maps them, with what that kind
/// takes: the one call, each kind one arm of it with its own safety
/// sentence.
///
/// # Errors
///
/// The kernel's; [`Errno::INVAL`] for an offset past what a file can hold,
/// and for a length past what an [`Unchanging`] file holds; and
/// [`Errno::NOMEM`] for a secret region whose guards no length holds.
pub fn map(length: usize, kind: Kind<'_>) -> Result<Mapping, Errno> {
    match kind {
        Kind::Shared {
            file,
            offset,
            writable,
        } => {
            let offset = libc::off_t::try_from(offset).map_err(|_| Errno::INVAL)?;
            let protection = libc::PROT_READ | if writable { libc::PROT_WRITE } else { 0 };
            // SAFETY: SC-2 -- the descriptor is borrowed for the call;
            // SC-19, the shared kind -- a null address lets the kernel
            // choose a place no other memory of the process holds, so
            // nothing of ours is replaced; the mapping it returns is owned
            // by the one `Mapping` made of it, and its memory, which
            // another process may write at any moment, is reached only
            // through the areas `split` makes of it, never as a slice.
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
            made(address, length, (0, length), writable)
        }
        Kind::Reservation => {
            // SAFETY: SC-16 -- integers and a null address, which asks the
            // kernel to choose one: no memory of the process is read, and
            // nothing it maps is replaced; SC-19, the reservation kind --
            // untouchable (`PROT_NONE`), private and anonymous, with no
            // memory set aside for it (`MAP_NORESERVE`), owned from here
            // by the one `Mapping` made of it, which reaches none of it.
            let address = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    length,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            made(address, length, (0, 0), false)
        }
        Kind::Secret { file, guard } => {
            let whole = guard
                .checked_mul(2)
                .and_then(|guards| guards.checked_add(length))
                .ok_or(Errno::NOMEM)?;
            let mut reservation = map(whole, Kind::Reservation)?;
            // `guard` into the reservation, within it as `length` and two
            // guards are its length.
            let within = reservation
                .address
                .as_ptr()
                .cast::<u8>()
                .wrapping_add(guard);
            // SAFETY: SC-2 -- the descriptor is borrowed for the call;
            // SC-19, the secret kind -- `MAP_FIXED` replaces only pages of
            // the reservation `reservation` made just now and owns, from
            // `guard` for `length` bytes: a `guard` that is no multiple of
            // the page is refused by the kernel (`EINVAL`), and the pages a
            // length that is none rounds up to end before the reservation's
            // own last page, rounded alike, so nothing past the
            // reservation is replaced; what is mapped is unmapped with the
            // reservation, by its one `Drop`, never alone -- and where the
            // call fails, not at all (below). SC-17 for the file and the
            // protection and kind, constants.
            let address = unsafe {
                libc::mmap(
                    within.cast(),
                    length,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_FIXED,
                    file.as_raw_fd(),
                    0,
                )
            };
            if address == libc::MAP_FAILED {
                let failed = Errno::last();
                // A failed `MAP_FIXED` may have unmapped the reservation's
                // pages it was to replace before it failed, and another
                // thread may have mapped memory of its own there since: the
                // reservation is left as it is -- address space alone,
                // untouchable, no memory set aside -- rather than unmapped
                // whole over what may now be another's (SC-8, SC-19).
                std::mem::forget(reservation);
                return Err(failed);
            }
            debug_assert_eq!(
                address.cast::<u8>(),
                within,
                "MAP_FIXED maps where it is told"
            );
            reservation.window = guard;
            reservation.reach = length;
            reservation.writable = true;
            Ok(reservation)
        }
        Kind::Unchanging(file) => {
            if length > file.length().get() {
                return Err(Errno::INVAL);
            }
            // SAFETY: SC-2 -- the descriptor is borrowed for the call;
            // SC-20, the unchanging kind -- `Unchanging` is made only by
            // `mapping`'s checks, of a memory file sealed against writing
            // and shrinking or a regular file of the verified layer that
            // root alone may write, and `length` is at most its size read
            // after the check, which neither can fall below but for
            // SC-20's one trust; the protection and the kind are
            // constants, readable and private; SC-19 -- no address is
            // asked for, so nothing of the process is replaced, and what
            // is mapped is owned by the one `Mapping` made of it, which a
            // `ReadOnly` owns and lends (SC-21).
            let address = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    length,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    file.descriptor().as_raw_fd(),
                    0,
                )
            };
            made(address, length, (0, length), false)
        }
        Kind::Asked { file, runnable } => asked(length, file, runnable),
    }
}

/// A System V shared memory segment of the process's own
/// (`shmget(2)` with `IPC_PRIVATE`), `length` bytes, the permissions
/// `mode` gives it, removed once its last attach is gone after this value
/// is dropped (`shmctl(2)`'s `IPC_RMID`). Each attach of it is a
/// [`Mapping`] of its own, unmapped by its `Drop` as every mapping is.
#[derive(Debug)]
pub struct Segment {
    /// The kernel's identifier of it.
    id: libc::c_int,
    /// How long it is, in bytes.
    length: usize,
}

impl Segment {
    /// A segment of `length` bytes that the process's own user may use as
    /// `mode`'s permission bits say: `0o700` to attach it executable, which
    /// asks the segment's execute permission.
    ///
    /// # Errors
    ///
    /// The kernel's: [`Errno::INVAL`] for no length, or one past the
    /// machine's bound of a segment; `ENOSPC` or `ENOMEM` past its bound of
    /// all; [`Errno::PERM`] where a filter refuses the call.
    pub fn private(length: usize, mode: u32) -> Result<Self, Errno> {
        let flags = libc::IPC_CREAT | (mode & 0o777).cast_signed();
        // SAFETY: SC-16 -- integers alone: a key that asks a segment of
        // its own, a length and the flags; nothing of the process is read
        // or written.
        let id = unsafe { libc::shmget(libc::IPC_PRIVATE, length, flags) };
        if id < 0 {
            return Err(Errno::last());
        }
        Ok(Self { id, length })
    }

    /// The segment attached as `attach` says, where the kernel chooses: a
    /// writable attach reached through the areas [`Mapping::split`] makes
    /// of it, an executable one by nothing.
    ///
    /// # Errors
    ///
    /// The kernel's: [`Errno::ACCESS`] where the segment's mode does not
    /// grant what is asked -- its execute permission for an executable
    /// attach --, [`Errno::PERM`] where a filter refuses the call.
    pub fn attach(&self, attach: Attach) -> Result<Mapping, Errno> {
        let (flags, reach, writable) = match attach {
            Attach::Writable => (0, self.length, true),
            Attach::Executable => (libc::SHM_RDONLY | libc::SHM_EXEC, 0, false),
        };
        // SAFETY: SC-16 for the identifier and the flags, integers; SC-19,
        // a System V attach -- a null address lets the kernel choose a
        // place no other memory of the process holds, so nothing of ours is
        // replaced; what is attached is owned by the one `Mapping` made of
        // it, and unmapped once by its `Drop`'s `munmap(2)`, which detaches
        // it as `shmdt(2)` does (Linux unmaps an attach's area, and the
        // segment counts the attach gone); a writable attach is reached
        // only through the areas `split` makes of it, as the shared kind's,
        // an executable one by nothing. `shmat` fails with `(void *) -1`,
        // which is `MAP_FAILED`, as `made` reads it.
        let address = unsafe { libc::shmat(self.id, std::ptr::null(), flags) };
        made(address, self.length, (0, reach), writable)
    }
}

impl Drop for Segment {
    fn drop(&mut self) {
        // SAFETY: SC-16 -- an identifier, a command and a null buffer,
        // which `IPC_RMID` reads nothing of: the segment is removed once
        // its last attach is gone, and an attach left lives on until its
        // `Mapping` is dropped. An error could not be acted on at a drop.
        let _removed = unsafe { libc::shmctl(self.id, libc::IPC_RMID, std::ptr::null_mut()) };
    }
}

/// [`map`]'s arm of the asked kind (SC-19): `length` bytes of `file` from
/// its start, or of new memory where there is none, private, where the
/// kernel chooses, readable and runnable where `runnable` says so, else
/// readable and writable -- never both.
fn asked(length: usize, file: Option<BorrowedFd<'_>>, runnable: bool) -> Result<Mapping, Errno> {
    let protection = libc::PROT_READ
        | if runnable {
            libc::PROT_EXEC
        } else {
            libc::PROT_WRITE
        };
    let (flags, descriptor) = file.map_or((libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1), |file| {
        (libc::MAP_PRIVATE, file.as_raw_fd())
    });
    // SAFETY: SC-2 -- the descriptor, where there is one, is
    // borrowed for the call; SC-19, the asked kind -- a null address
    // lets the kernel choose a place no other memory of the process
    // holds, so nothing of ours is replaced; private, so no file is
    // written through it; readable and writable or runnable, never
    // both; owned from here by the one `Mapping` made of it, which
    // reaches none of it, so that no memory Rust reads or writes is
    // ever runnable through it.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            length,
            protection,
            flags,
            descriptor,
            0,
        )
    };
    made(address, length, (0, 0), false)
}

/// The mapping the kernel answered `address` for, of `length` bytes, of
/// which `reach` bytes from `window` may be reached and written where
/// `writable` says.
fn made(
    address: *mut libc::c_void,
    length: usize,
    (window, reach): (usize, usize),
    writable: bool,
) -> Result<Mapping, Errno> {
    if address == libc::MAP_FAILED {
        return Err(Errno::last());
    }
    // The kernel places no mapping whose address it chooses at nought
    // (`vm.mmap_min_addr`); were it to, the mapping is left, never lent.
    let address = NonNull::new(address).ok_or(Errno::INVAL)?;
    Ok(Mapping {
        address,
        length,
        window,
        reach,
        writable,
    })
}

impl Mapping {
    /// How many bytes it maps: a reservation's whole length, guards and
    /// all.
    #[must_use]
    pub const fn mapped(&self) -> usize {
        self.length
    }

    /// Where it starts, as a number: what a call that names a range of the
    /// process's address space is told -- never a pointer, so nothing is
    /// reached through it.
    #[must_use]
    pub fn address(&self) -> usize {
        self.address.addr().get()
    }

    /// `mlock(2)`: every page of it read in, where it was not, and kept in
    /// memory until it is unmapped -- the page cache's own pages, for a
    /// file mapped shared, which every other mapping and read of the file
    /// meets.
    ///
    /// # Errors
    ///
    /// The kernel's: [`Errno::NOMEM`] or [`Errno::PERM`] past the bound
    /// the process may lock (`RLIMIT_MEMLOCK`), [`Errno::AGAIN`] where some
    /// page could not be locked.
    pub fn lock(&self) -> Result<(), Errno> {
        // SAFETY: SC-19 -- the mapping's own range, whole, as the kernel
        // made it for this value, which lives across the call; locking
        // reads none of its bytes into the process's memory.
        super::checked(unsafe { libc::mlock(self.address.as_ptr(), self.length) }).map(drop)
    }

    /// `mincore(2)`: for each page of it, a byte whose lowest bit says
    /// whether the page is in memory, written into the first bytes of
    /// `pages`, which holds at least one byte for each of the smallest page
    /// Linux has ([`SMALLEST_PAGE`]) -- as many as the mapping's pages, or
    /// more, whatever the machine's page is (SC-3). Asking brings no page
    /// in.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where `pages` holds fewer; the kernel's.
    pub fn resident(&self, pages: &mut [u8]) -> Result<(), Errno> {
        if pages.len() < self.length.div_ceil(SMALLEST_PAGE) {
            return Err(Errno::INVAL);
        }
        // SAFETY: SC-19 -- the mapping's own range, whole, which lives
        // across the call; SC-3 -- the kernel writes one byte for each page
        // of that range, never more than one for each `SMALLEST_PAGE` of
        // it, which `pages` was checked above to hold.
        super::checked(unsafe {
            libc::mincore(self.address.as_ptr(), self.length, pages.as_mut_ptr())
        })
        .map(drop)
    }

    /// Where its bytes that may be reached start, and how many there are:
    /// what the secret memory laid over a reservation reads and writes
    /// through its parts (SC-17, SC-18).
    pub(crate) fn reached(&self) -> (*mut u8, usize) {
        (
            self.address.as_ptr().cast::<u8>().wrapping_add(self.window),
            self.reach,
        )
    }

    /// Where it starts and how long it is, whole: what a reservation is
    /// advised by (SC-17).
    pub(crate) fn whole(&self) -> (*mut u8, usize) {
        (self.address.as_ptr().cast::<u8>(), self.length)
    }

    /// The mapping split, once and whole, into disjoint areas, each `parts`
    /// names in turn: an area of bytes reached only by runs copied in and
    /// out, or an area of 32-bit or of 64-bit words reached only as
    /// atomics of that size -- no byte in two areas, and no area offering
    /// another's access, so that no byte is ever reached by atomics of two
    /// sizes (SC-19). Each part's offset and length count from the start of
    /// what may be reached; where a foreign layout keeps words and bytes in
    /// one block, it is split at the layout's own offsets; what lies in no
    /// part is reached by nothing. The mapping lives until its last area
    /// is dropped.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a part that is empty, lies beyond what may be
    /// reached, overlaps another, or is not aligned: a part of bytes or of
    /// 64-bit words starts and ends on 8 bytes, one of 32-bit words on 4;
    /// [`Errno::PERM`] for a part of words of a mapping made read-only,
    /// whose words may be written.
    pub fn split(self, parts: &[Part]) -> Result<Vec<Area>, Errno> {
        let mut laid: Vec<(usize, usize)> = Vec::with_capacity(parts.len());
        for part in parts {
            let granule = match part.kind {
                AreaKind::Bytes | AreaKind::Longs => align_of::<AtomicU64>(),
                AreaKind::Words => align_of::<AtomicU32>(),
            };
            let end = part.offset.checked_add(part.length).ok_or(Errno::INVAL)?;
            if part.length == 0
                || end > self.reach
                || !part.offset.is_multiple_of(granule)
                || !part.length.is_multiple_of(granule)
            {
                return Err(Errno::INVAL);
            }
            if part.kind != AreaKind::Bytes && !self.writable {
                return Err(Errno::PERM);
            }
            if laid
                .iter()
                .any(|&(start, stop)| part.offset < stop && start < end)
            {
                return Err(Errno::INVAL);
            }
            laid.push((part.offset, end));
        }
        let writable = self.writable;
        let mapping = Rc::new(self);
        Ok(parts
            .iter()
            .map(|part| {
                let held = Held {
                    mapping: Rc::clone(&mapping),
                    offset: part.offset,
                    length: part.length,
                };
                match part.kind {
                    AreaKind::Bytes => Area::Bytes(Bytes { held, writable }),
                    AreaKind::Words => Area::Words(Words { held }),
                    AreaKind::Longs => Area::Longs(Longs { held }),
                }
            })
            .collect())
    }
}

/// What a part of a mapping is reached as, once it is split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AreaKind {
    /// Runs of bytes, copied in and out ([`Bytes`]).
    Bytes,
    /// 32-bit words, as atomics ([`Words`]).
    Words,
    /// 64-bit words, as atomics ([`Longs`]).
    Longs,
}

/// A part a mapping is split into: `length` bytes from `offset`, reached as
/// `kind` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// Where it starts, from the start of what may be reached.
    pub offset: usize,
    /// How long it is.
    pub length: usize,
    /// How it is reached.
    pub kind: AreaKind,
}

/// An area a mapping was split into.
#[derive(Debug)]
pub enum Area {
    /// Runs of bytes.
    Bytes(Bytes),
    /// 32-bit words.
    Words(Words),
    /// 64-bit words.
    Longs(Longs),
}

/// The mapping an area holds, and where in what may be reached it lies.
#[derive(Debug)]
struct Held {
    /// The mapping, unmapped once its last area is gone.
    mapping: Rc<Mapping>,
    /// Where the area starts, from the start of what may be reached.
    offset: usize,
    /// How long it is.
    length: usize,
}

impl Held {
    /// Where the area starts.
    fn start(&self) -> *mut u8 {
        self.mapping.reached().0.wrapping_add(self.offset)
    }
}

/// An area of bytes, reached only by runs copied in and out, a 64-bit
/// word at a time as a relaxed atomic -- the area's every byte by no other
/// size (SC-19).
#[derive(Debug)]
pub struct Bytes {
    /// The mapping and the area's place in it.
    held: Held,
    /// Whether it was mapped writable.
    writable: bool,
}

impl Bytes {
    /// How long it is.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.held.length
    }

    /// The area as 64-bit atomics, borrowed no longer than the area.
    fn granules(&self) -> &[AtomicU64] {
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "an area of bytes starts on 8 bytes, checked by `split`"
        )]
        let start = self.held.start().cast_const().cast::<AtomicU64>();
        // SAFETY: SC-19 -- the area lies within what may be reached,
        // starts and ends on 8 bytes, as `split` checked, and stays mapped
        // while the area holds its mapping, which the slice borrows; it is
        // reached as these atomics alone, of one size, no byte of it by any
        // other area; a mapping made read-only is only loaded from,
        // relaxed and 8 bytes at a time, as the standard library allows of
        // read-only memory (`std::sync::atomic`, "Atomic accesses to
        // read-only memory").
        unsafe { std::slice::from_raw_parts(start, self.held.length / LONG) }
    }

    /// The bytes from `at` copied into `into`, each 8 of them read as one
    /// relaxed atomic -- the first and the last word in part where the run
    /// starts or ends inside one -- never by a plain copy, so that the
    /// compiler neither invents, repeats nor tears a read of memory another
    /// process may write meanwhile, whose bytes the protocol judges.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where the run does not lie within the area.
    pub fn read(&self, at: usize, into: &mut [u8]) -> Result<(), Errno> {
        let ((head_index, within, head), first, last) = self.cut(at, into.len())?;
        let granules = self.granules();
        let (into_head, rest) = into.split_at_mut(head);
        let (into_body, into_tail) = rest.as_chunks_mut::<8>();
        for (part, index, within) in [(into_head, head_index, within), (into_tail, last, 0)] {
            if part.is_empty() {
                continue;
            }
            let count = part.len();
            // Ordering: Relaxed -- the area's word is copied out as itself; the
            // area publishes nothing to this thread's other memory, and what
            // another process may write meanwhile is ordered by no access here
            // (SC-19).
            let loaded = granules
                .get(index)
                .ok_or(Errno::INVAL)?
                .load(Ordering::Relaxed)
                .to_ne_bytes();
            part.copy_from_slice(
                loaded
                    .get(within..)
                    .and_then(|word| word.get(..count))
                    .ok_or(Errno::INVAL)?,
            );
        }
        let count = into_body.len();
        let whole = granules
            .get(first..)
            .and_then(|words| words.get(..count))
            .ok_or(Errno::INVAL)?;
        for (chunk, granule) in into_body.iter_mut().zip(whole) {
            // Ordering: Relaxed -- each word copied out as itself; the area
            // publishes nothing to this thread's other memory (SC-19).
            *chunk = granule.load(Ordering::Relaxed).to_ne_bytes();
        }
        Ok(())
    }

    /// `from` copied into the area at `at`, each 8 bytes stored as one
    /// relaxed atomic; the first and the last word in part where the run
    /// starts or ends inside one, its other bytes kept by one atomic
    /// update of the word.
    ///
    /// # Errors
    ///
    /// As [`Bytes::read`], and [`Errno::PERM`] where it was mapped
    /// read-only.
    pub fn write(&self, at: usize, from: &[u8]) -> Result<(), Errno> {
        if !self.writable {
            return Err(Errno::PERM);
        }
        let ((head_index, within, head), first, last) = self.cut(at, from.len())?;
        let granules = self.granules();
        let (from_head, rest) = from.split_at(head);
        let (from_body, from_tail) = rest.as_chunks::<8>();
        for (part, index, within) in [(from_head, head_index, within), (from_tail, last, 0)] {
            if part.is_empty() {
                continue;
            }
            let granule = granules.get(index).ok_or(Errno::INVAL)?;
            // Ordering: Relaxed -- the word's other bytes kept by one atomic
            // update of it alone; the area publishes nothing to other memory,
            // and a reader orders its reading by its own means (SC-19).
            let _kept = granule.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                let mut bytes = old.to_ne_bytes();
                bytes
                    .get_mut(within..)
                    .and_then(|word| word.get_mut(..part.len()))
                    .map(|run| run.copy_from_slice(part))
                    .map(|()| u64::from_ne_bytes(bytes))
            });
        }
        let whole = granules
            .get(first..)
            .and_then(|words| words.get(..from_body.len()))
            .ok_or(Errno::INVAL)?;
        for (chunk, granule) in from_body.iter().zip(whole) {
            // Ordering: Relaxed -- each word copied in as itself; the area
            // publishes nothing to other memory (SC-19).
            granule.store(u64::from_ne_bytes(*chunk), Ordering::Relaxed);
        }
        Ok(())
    }

    /// The run of `length` bytes from `at`, where it lies within the area,
    /// cut at its words: the word its head lies in part of, the index of the
    /// first word it holds whole, and the index of the word its tail lies
    /// in part of. What follows the head is the words held whole, then the
    /// tail's bytes, fewer than a word: the caller counts both by cutting
    /// its own run past the head into words.
    fn cut(&self, at: usize, length: usize) -> Result<(Partial, usize, usize), Errno> {
        let end = at.checked_add(length).ok_or(Errno::INVAL)?;
        if end > self.held.length {
            return Err(Errno::INVAL);
        }
        let within = at % LONG;
        // From `within`, which lies below the word's size, to the word's
        // end, or to the run's end where that comes first.
        let head = if within == 0 {
            0
        } else {
            LONG.abs_diff(within).min(length)
        };
        Ok(((at / LONG, within, head), at.div_ceil(LONG), end / LONG))
    }
}

/// A word a run of bytes starts in part of: its index, where in it the run
/// starts, and how many of its bytes the run holds.
type Partial = (usize, usize, usize);

/// An area of 32-bit words, reached only as atomics of that size (SC-19).
#[derive(Debug)]
pub struct Words {
    /// The mapping and the area's place in it.
    held: Held,
}

impl Words {
    /// How long it is, in bytes.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.held.length
    }

    /// The 32-bit word `at` bytes into the area.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where it does not lie within the area or is not
    /// aligned to its size.
    pub fn word(&self, at: usize) -> Result<&AtomicU32, Errno> {
        if !at.is_multiple_of(WORD) {
            return Err(Errno::INVAL);
        }
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "an area of 32-bit words starts on 4 bytes, checked by `split`"
        )]
        let start = self.held.start().cast_const().cast::<AtomicU32>();
        let count = self.held.length / WORD;
        // SAFETY: SC-19 -- the area lies within what may be reached,
        // starts and ends on 4 bytes, as `split` checked, of a mapping made
        // writable, and stays mapped while the area holds its mapping,
        // which the slice borrows; it is reached as these atomics alone, of
        // one size, no byte of it by any other area.
        let words = unsafe { std::slice::from_raw_parts(start, count) };
        words.get(at / WORD).ok_or(Errno::INVAL)
    }
}

/// An area of 64-bit words, reached only as atomics of that size (SC-19).
#[derive(Debug)]
pub struct Longs {
    /// The mapping and the area's place in it.
    held: Held,
}

impl Longs {
    /// How long it is, in bytes.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.held.length
    }

    /// The 64-bit word `at` bytes into the area.
    ///
    /// # Errors
    ///
    /// As [`Words::word`].
    pub fn long(&self, at: usize) -> Result<&AtomicU64, Errno> {
        if !at.is_multiple_of(LONG) {
            return Err(Errno::INVAL);
        }
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "an area of 64-bit words starts on 8 bytes, checked by `split`"
        )]
        let start = self.held.start().cast_const().cast::<AtomicU64>();
        let count = self.held.length / LONG;
        // SAFETY: SC-19 -- as `Words::word`, on 8 bytes.
        let longs = unsafe { std::slice::from_raw_parts(start, count) };
        longs.get(at / LONG).ok_or(Errno::INVAL)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: SC-19 -- the mapping is this value's own, made by `map`
        // with this address and length -- a reservation with what was
        // mapped fixed inside it, unmapped whole and once, here -- and no
        // reference into it outlives the value (each borrows it); SC-8 --
        // no other memory is unmapped. An error -- `EINVAL` for a file
        // whose pages the kernel rounds otherwise, as a file system of huge
        // pages does -- leaves the mapping mapped, address space lost and
        // nothing else, and none could be acted on at a drop.
        let _unmapped = unsafe { libc::munmap(self.address.as_ptr(), self.length) };
    }
}

/// A file's bytes, mapped readable and private: shared through the page
/// cache, lent as a slice for as long as this value is borrowed, and
/// unmapped when it is dropped (SC-21). Made only of an [`Unchanging`]
/// file, whose bytes nothing changes while it is mapped (SC-20); an empty
/// file maps nothing, and its slice is empty.
///
/// It may be sent to and read from any thread: nothing changes its bytes.
#[derive(Debug)]
pub struct ReadOnly {
    /// The mapping, of the unchanging kind alone, where the file has bytes.
    mapping: Option<Mapping>,
}

// SAFETY: SC-20 -- the bytes under the mapping never change while it is
// mapped, by any process or thread, and nothing of this crate writes them:
// a `ReadOnly` read from another thread reads what it reads here. SC-21 --
// it is unmapped once, by its mapping's `Drop`, on whichever thread drops
// it.
unsafe impl Send for ReadOnly {}

// SAFETY: SC-20 -- as above: shared references to bytes nothing writes
// may be read on any number of threads at once.
unsafe impl Sync for ReadOnly {}

impl ReadOnly {
    /// The bytes of `file`, all of them: nothing mapped where it has none,
    /// which `mmap` refuses.
    pub(crate) fn of(file: Unchanging<'_>) -> Result<Self, Errno> {
        let length = file.length().get();
        Ok(Self {
            mapping: Some(map(length, Kind::Unchanging(file))?),
        })
    }

    /// Nothing mapped: the bytes of an empty file.
    pub(crate) const fn empty() -> Self {
        Self { mapping: None }
    }

    /// The mapped bytes, lent for as long as this value is borrowed.
    fn bytes(&self) -> &[u8] {
        let Some(mapping) = &self.mapping else {
            return &[];
        };
        let (start, length) = mapping.reached();
        // SAFETY: SC-21 -- `start` and `length` are what `mmap` returned
        // and was asked for, the unchanging kind's, of a mapping this value
        // owns until its `Drop`, and the slice's lifetime is this borrow of
        // it: `start` is never null, which `made` checked, and
        // `length` is at most `isize::MAX`, as `mapping` takes it from a
        // size of `i64` and no larger mapping fits the address space
        // anyway; SC-20 -- nothing writes the bytes while it lives, so a
        // shared slice of them holds.
        unsafe { std::slice::from_raw_parts(start.cast_const(), length) }
    }
}

impl std::ops::Deref for ReadOnly {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes()
    }
}

impl AsRef<[u8]> for ReadOnly {
    fn as_ref(&self) -> &[u8] {
        self
    }
}
