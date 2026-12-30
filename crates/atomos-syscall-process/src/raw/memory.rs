// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A process's own memory: the size of its pages, and memory the kernel
//! itself does not map -- `memfd_secret(2)`'s -- held in guarded regions
//! and cut into parts, each owned by one value (SC-17, SC-18).
//!
//! A [`Region`] is laid in calls whose precondition is theirs together: an
//! anonymous reservation that nothing may touch (`PROT_NONE`), one page
//! wider on each side than the secret memory, the secret memory file
//! mapped over its middle (`MAP_FIXED`), and its pages made at once, each
//! by the kernel writing a byte of it (`getrandom(2)`), so that a page the
//! kernel refuses is refused while the region is laid, as an error
//! (`EFAULT`). The pages on either
//! side stay untouchable, so that a write that runs past a region's end, or
//! a read before its start, faults rather than reaching anything else. The
//! reservation is withheld from a forked child (`MADV_DONTFORK`): a mapping
//! of a file is shared, and a child would otherwise read and write its
//! parent's secrets. One `munmap` of the whole reservation ends it.
//!
//! A region is cut into [`Part`]s by its [`Remainder`] alone, which hands
//! each part the next bytes no part was given -- its count only rises --
//! or, once no part of the region lives, the region again from its start,
//! so that no two living parts share a byte (SC-18), set to zero as it is
//! cut. A part lends its bytes as a slice -- of bytes, or of a plain
//! integer -- for as long as it is borrowed: the two lendings, to read and
//! to write, are all the `unsafe` a secret's bytes need -- an array or text
//! is made of the lent slice in safe code, checked.

use std::num::NonZeroUsize;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::Arc;

use super::owned_long;
use crate::Errno;
use crate::memory::Plain;

/// `sysconf(_SC_PAGESIZE)`: the size of a page of memory.
pub(crate) fn page_size() -> Result<usize, Errno> {
    // SAFETY: SC-16 -- an integer naming what is asked; the call reads no
    // memory.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).map_err(|_| Errno::INVAL)
}

/// `memfd_secret(2)`, through `syscall(2)` -- glibc 2.41 has no wrapper --
/// closed when the program becomes another (`O_CLOEXEC`, the one flag it
/// takes): a file of memory the kernel removes from its own map of all
/// memory, empty until it is given its length.
pub(crate) fn memfd_secret() -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16 -- one integer, the flag; SC-5 for the descriptor it
    // returns.
    owned_long(unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) })
}

/// Address space reserved and kept untouchable (`PROT_NONE`), owned by
/// this value alone and unmapped, with whatever was mapped over it, when it
/// is dropped (SC-17).
#[derive(Debug)]
struct Reservation {
    /// Where the kernel placed it: never null, a page's start.
    start: NonNull<u8>,
    /// How many bytes it spans: a multiple of the page size.
    length: NonZeroUsize,
}

impl Reservation {
    /// `mmap(2)`: `length` bytes of private, anonymous address space that
    /// nothing may read, write or run (`PROT_NONE`), with no memory set
    /// aside for it (`MAP_NORESERVE`), where the kernel chooses.
    fn new(length: NonZeroUsize) -> Result<Self, Errno> {
        // SAFETY: SC-16 -- integers and a null address, which asks the
        // kernel to choose one (`mmap(2)`): no memory of the process is
        // read, and nothing it maps is replaced, as no address is given;
        // SC-17 for the reservation, owned from here by this value.
        let start = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                length.get(),
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return Err(Errno::last());
        }
        let start = NonNull::new(start.cast::<u8>()).ok_or(Errno::INVAL)?;
        Ok(Self { start, length })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // SAFETY: SC-17 -- the address and length `mmap` returned and was
        // asked for, unmapped once, here, when the last part of the region
        // laid over it is gone (the region is an `Arc` of the parts', and
        // each part's borrows end before it is dropped), and nothing but
        // the reservation, this value's own, is unmapped. It
        // fails only for an address or a length that is not one of a
        // mapping (`EINVAL`), which these never are.
        unsafe { libc::munmap(self.start.as_ptr().cast(), self.length.get()) };
    }
}

/// Secret memory, guarded: a file of `memfd_secret(2)` mapped readable and
/// writable over the middle of a [`Reservation`] a page wider on each side,
/// owned by the parts cut of it and unmapped when the last goes (SC-17).
#[derive(Debug)]
pub(crate) struct Region {
    /// The reservation, the guard pages and the secret memory within it.
    reservation: Reservation,
    /// How far into the reservation the secret memory starts: a page.
    guard: usize,
    /// How many bytes of secret memory: the file's length.
    length: NonZeroUsize,
}

// SAFETY: SC-18 -- the region's bytes are read and written only through
// the parts cut of it, each of bytes no other part was given, and through a
// part's borrow alone; a region sent to another thread is reached there
// only as it is here. SC-17 -- it is unmapped once, by its reservation's
// `Drop`, on whichever thread drops the last part.
unsafe impl Send for Region {}

// SAFETY: SC-18 -- a shared region lends nothing itself: each part holds
// its own bytes, so shared references to the region on several threads
// read or write no byte at once. Needed: the parts of one region -- every
// short secret of a process lies in the one shared region -- hold it by an
// `Arc`, which is sent to another thread only where what it holds is
// `Sync` as well as `Send`; and a secret held on several threads (a key in
// an `Arc`) is shared only where its part, and so the region, is `Sync`.
unsafe impl Sync for Region {}

impl Region {
    /// `mmap(2)`, `getrandom(2)` and `madvise(2)`, the calls whose
    /// precondition is theirs together: `file`, of `length` bytes -- a
    /// multiple of `page`, the page size -- mapped readable and writable and
    /// shared (`MAP_SHARED`, the one kind secret memory takes) over the
    /// middle of a reservation of `length` and two pages more, a page in
    /// (`MAP_FIXED`); every page of it made at once, by the kernel writing
    /// its first byte -- set back to zero as a part is cut --, so that the
    /// kernel's refusal of a page -- the memory-lock limit, which a kernel that
    /// counts secret memory as it is touched (Linux 6.12.113 and newer,
    /// mainline's 97d34aa65c29) answers with `SIGBUS` at a touch from the
    /// program, and with `EFAULT` at a touch from a call -- is an error
    /// here and never a signal later. (`MADV_POPULATE_WRITE` cannot make
    /// them: it reaches pages as the kernel's page pinning does, which
    /// refuses secret memory, `EINVAL`.) And the whole reservation withheld
    /// from a forked child (`MADV_DONTFORK`).
    pub(crate) fn map(
        file: BorrowedFd<'_>,
        length: NonZeroUsize,
        page: usize,
    ) -> Result<Self, Errno> {
        let guarded = length
            .checked_add(page.checked_mul(2).ok_or(Errno::NOMEM)?)
            .ok_or(Errno::NOMEM)?;
        let reservation = Reservation::new(guarded)?;
        // A page into the reservation, within it as `length` and two
        // pages are its length.
        let within = reservation.start.as_ptr().wrapping_add(page);
        // SAFETY: SC-2 -- the descriptor is borrowed for the call; SC-17 --
        // `MAP_FIXED` replaces only pages of the reservation this value
        // owns, from its second page for `length` bytes, which nothing
        // else maps or reads; the file is secret memory of `length` bytes,
        // given that length before (`ftruncate`), so no page mapped lies
        // past its end; the protection and the kind are constants.
        let start = unsafe {
            libc::mmap(
                within.cast(),
                length.get(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                file.as_raw_fd(),
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return Err(Errno::last());
        }
        debug_assert_eq!(
            start.cast::<u8>(),
            within,
            "MAP_FIXED maps where it is told"
        );
        for first in (0..length.get()).step_by(page) {
            // SAFETY: SC-17 -- one byte, the first of a page of the secret
            // memory this value laid over its reservation and no part was
            // cut of yet, written by the kernel (`getrandom(2)`, which
            // `GRND_INSECURE` keeps from waiting), through `syscall(2)`:
            // the C library's `getrandom` writes from the process itself
            // where the kernel offers it a vDSO's (glibc 2.41, Linux 6.11),
            // and a page refused there is a signal. Written from kernel
            // mode, the page is made as the kernel writes it, and one it
            // refuses is `EFAULT` here.
            let made = unsafe {
                libc::syscall(
                    libc::SYS_getrandom,
                    within.wrapping_add(first),
                    1_usize,
                    libc::GRND_INSECURE,
                )
            };
            if made == -1 {
                return Err(Errno::last());
            }
        }
        // SAFETY: SC-17 -- advice on the reservation this value owns, by
        // its own address and length; `MADV_DONTFORK` changes what a child
        // is given, never what this process holds.
        super::checked(unsafe {
            libc::madvise(
                reservation.start.as_ptr().cast(),
                reservation.length.get(),
                libc::MADV_DONTFORK,
            )
        })?;
        Ok(Self {
            reservation,
            guard: page,
            length,
        })
    }

    /// Where the secret memory starts: a page into the reservation, where
    /// `MAP_FIXED` laid it.
    fn start(&self) -> *mut u8 {
        self.reservation.start.as_ptr().wrapping_add(self.guard)
    }

    /// How many bytes of secret memory the region holds.
    pub(crate) fn length(&self) -> usize {
        self.length.get()
    }

    /// Where the reservation starts and how long it is, guard pages and
    /// all: what a test reads the process's map for.
    #[cfg(test)]
    pub(crate) fn reserved(&self) -> (usize, usize) {
        (
            self.reservation.start.as_ptr().addr(),
            self.reservation.length.get(),
        )
    }

    /// Where the secret memory starts, for a test that reads the
    /// process's map.
    #[cfg(test)]
    pub(crate) fn address(&self) -> usize {
        self.start().addr()
    }
}

/// What is left of a region to cut parts of: every byte from `taken` to
/// its end, which no living part was given (SC-18).
#[derive(Debug)]
pub(crate) struct Remainder {
    /// The region parts are cut of.
    region: Arc<Region>,
    /// How many of its bytes parts were given: rises with each part, and
    /// goes back to nought only where no part of the region lives.
    taken: usize,
}

impl Remainder {
    /// All of `region`, to be cut into parts.
    pub(crate) fn new(region: Region) -> Self {
        Self {
            region: Arc::new(region),
            taken: 0,
        }
    }

    /// A part of `length` bytes, all zero, its start rounded up to a
    /// multiple of `alignment` -- a power of two -- taken from what is left,
    /// or from the region's start again where no part of it lives any more:
    /// none where too little is left and a part still lives.
    pub(crate) fn take(&mut self, length: usize, alignment: usize) -> Option<Part> {
        let size = self.region.length();
        let (offset, end) = match placed(self.taken, length, alignment, size) {
            Some(place) => place,
            // This remainder holds the region's one reference: every part
            // cut of it is gone, each wiped as it went, so the region is
            // cut again from its start rather than another laid -- a call,
            // its pages made, and the kernel's map split anew (measurement
            // 0446).
            None if Arc::get_mut(&mut self.region).is_some() => placed(0, length, alignment, size)?,
            None => return None,
        };
        self.taken = end;
        let mut part = Part {
            region: Arc::clone(&self.region),
            offset,
            length,
            wipes: true,
        };
        // The kernel gives a page all zero, and wrote a byte of each page
        // as the region was laid: set back here, through the part's own
        // slice.
        part.bytes_mut().fill(0);
        Some(part)
    }

    /// The region, for a test that reads its place.
    #[cfg(test)]
    pub(crate) fn region(&self) -> &Region {
        &self.region
    }
}

/// Where a part of `length` bytes starts and ends after `taken` bytes of a
/// region of `size`, its start a multiple of `alignment`: none past the
/// region's end.
fn placed(taken: usize, length: usize, alignment: usize, size: usize) -> Option<(usize, usize)> {
    let offset = taken.checked_next_multiple_of(alignment)?;
    let end = offset.checked_add(length)?;
    (end <= size).then_some((offset, end))
}

/// Bytes of a region that no other part was given, owned by this value
/// alone and lent as a slice for as long as it is borrowed (SC-18).
#[derive(Debug)]
pub(crate) struct Part {
    /// The region, kept mapped while any part of it is held.
    region: Arc<Region>,
    /// Where in the region the part starts.
    offset: usize,
    /// How many bytes it holds.
    length: usize,
    /// Whether its bytes are wiped as it goes: every part's but the one a
    /// process hands a secret over in, which the side that takes it wipes.
    wipes: bool,
}

impl Part {
    /// The `length` bytes of `region` from `offset`, as they lie -- nothing
    /// set to zero --: the one part of a region of its own, as a secret
    /// handed in a file of secret memory is read and written
    /// (`memory::Handed`), wiped as it goes where `wipes` says. None where
    /// they would end past the region.
    pub(crate) fn whole_of(
        region: Region,
        offset: usize,
        length: usize,
        wipes: bool,
    ) -> Option<Self> {
        let end = offset.checked_add(length)?;
        (end <= region.length()).then(|| Self {
            region: Arc::new(region),
            offset,
            length,
            wipes,
        })
    }

    /// The part made to be wiped as it goes, from now on.
    pub(crate) fn wiped_as_it_goes(&mut self) {
        self.wipes = true;
    }

    /// Where the part starts: within its region, as the remainder cut it.
    fn start(&self) -> *mut u8 {
        self.region.start().wrapping_add(self.offset)
    }

    /// The part's bytes, lent for as long as it is borrowed.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.lent()
    }

    /// The part's bytes, to be written, lent for as long as it is
    /// borrowed.
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        self.lent_mut()
    }

    /// The part lent as plain integers of the kind `T`, as many as its
    /// length holds whole, for as long as it is borrowed. A part lent as
    /// anything wider than a byte is cut by `memory::cut`, at a multiple of
    /// `memory::ALIGNMENT`, which every `Plain`'s alignment divides (SC-18).
    pub(crate) fn lent<T: Plain>(&self) -> &[T] {
        let start = self.start().cast::<T>();
        debug_assert!(start.is_aligned(), "a part lent as integers is aligned");
        // SAFETY: SC-18 -- `offset` and `length` lie within the region, as
        // `Remainder::take` checked, which is mapped while this part holds
        // it, and the count is the length in whole `T`s; no other living
        // part was given these bytes, and they are written only through
        // `lent_mut`, which needs this value's one mutable borrow; the
        // start is never null, as the region's is not, and is aligned for
        // `T`, as above; and `T` is a plain integer (`Plain`), of which
        // every pattern of bits is a value.
        unsafe { std::slice::from_raw_parts(start, self.length / size_of::<T>()) }
    }

    /// The part lent as plain integers to be written, as [`Part::lent`].
    pub(crate) fn lent_mut<T: Plain>(&mut self) -> &mut [T] {
        let start = self.start().cast::<T>();
        debug_assert!(start.is_aligned(), "a part lent as integers is aligned");
        // SAFETY: SC-18 -- as `lent`; the borrow is this value's one
        // mutable borrow, so nothing else reads or writes the bytes while
        // it lasts, and any integer written is a pattern of bits the part
        // may hold.
        unsafe { std::slice::from_raw_parts_mut(start, self.length / size_of::<T>()) }
    }

    /// How many bytes the part holds.
    pub(crate) fn length(&self) -> usize {
        self.length
    }

    /// Where the part starts, for a test that reads its place.
    #[cfg(test)]
    pub(crate) fn address(&self) -> usize {
        self.start().addr()
    }
}

impl Drop for Part {
    /// The bytes wiped as the part goes, through its own slice, where it
    /// wipes: they stay in the region, mapped, until its last part is gone.
    fn drop(&mut self) {
        if self.wipes {
            let bytes = self.bytes_mut();
            bytes.fill(0);
            // The wipe is read, so that it is never taken for a dead store.
            std::hint::black_box(bytes);
        }
    }
}
