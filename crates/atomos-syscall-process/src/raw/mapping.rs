// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from mmap(2), munmap(2), mlock(2) and mincore(2)
// (Linux 6.12, glibc 2.41), and, for secret memory, from memfd_secret(2) and
// Linux 6.12's mm/secretmem.c.

//! The one `mmap(2)` of atomos, each use of it a [`Kind`] of its own, and
//! `munmap(2)` at the end; and what is asked of a mapping's whole range --
//! its pages locked into memory (`mlock(2)`), and which of them are there
//! (`mincore(2)`) -- by the value that owns it (SC-20).

// The one place `mmap(2)` and `munmap(2)` are called (ci/owners.tsv): a
// second call is refused by Clippy, not by care.
#![expect(
    clippy::disallowed_methods,
    reason = "the one mapping call and its unmapping, each use a kind of its own under SC-20 (CONTRIBUTING.md \u{a7}3; ci/owners.tsv)"
)]

use std::os::fd::AsRawFd as _;

use crate::Errno;
use crate::mapping::{Kind, SMALLEST_PAGE};

/// Memory mapped, at `address` for `length` bytes; unmapped when it is
/// dropped. Owned by this value alone (SC-20): its address leaves it only
/// for the secret memory laid in a reservation, whose parts lend its bytes
/// (SC-18); the shared kind's memory, which another process may write at
/// any moment, is never lent as a slice or a reference of a plain type.
#[derive(Debug)]
pub struct Mapping {
    /// Where the kernel mapped it.
    address: *mut libc::c_void,
    /// How long it is, in bytes.
    length: usize,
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
    let address = match kind {
        Kind::Reserved => {
            // SAFETY: SC-20, the reserved kind -- integers and a null
            // address, which lets the kernel choose a place no other memory
            // of the process holds, so nothing of ours is replaced; no file,
            // and no memory of the process is read; what it maps can be
            // neither read, written nor run (`PROT_NONE`), and is owned by
            // the one `Mapping` made of it.
            unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    length,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            }
        }
        Kind::SecretOver {
            file,
            within,
            offset,
        } => {
            // Within the reservation, whole: a run that would reach past its
            // end is refused here, and the reservation goes with the kind.
            let end = offset.checked_add(length).ok_or(Errno::INVAL)?;
            if length == 0 || end > within.mapping.length {
                return Err(Errno::INVAL);
            }
            let at = within.mapping.address.wrapping_byte_add(offset);
            // SAFETY: SC-2 -- the descriptor is borrowed for the call;
            // SC-20, the secret kind -- `MAP_FIXED` replaces the pages from
            // `at` for `length` bytes, which lie inside the reservation
            // `within`, as checked above: a mapping of the reserved kind,
            // untouchable, that this call was given by value, so that
            // nothing else maps, reads or writes there, and no memory but
            // its own is replaced. The protection and the sharing are
            // constants, the one way secret memory is mapped. SC-17 -- the
            // file is secret memory because only Region makes a
            // `Reservation` (`Reservation::new` is this crate's, and Region
            // its one caller but the tests of this kind), and Region maps
            // over one only the
            // `memfd_secret(2)` file it made: the descriptor itself is not
            // checked here.
            let laid = unsafe {
                libc::mmap(
                    at,
                    length,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_FIXED,
                    file.as_raw_fd(),
                    0,
                )
            };
            if laid == libc::MAP_FAILED {
                let failed = Errno::last();
                // A `MAP_FIXED` of a file that fails may have cleared the
                // range first (Linux 6.12's `vms_abort_munmap_vmas` leaves
                // the gap), where another thread's mapping may land: the
                // reservation is laid whole again over the gap, where
                // nothing lies there, and dropped as it was made. Where
                // something lies there -- the reservation's own pages, left
                // as they were, or another's mapping in the gap -- it is
                // never unmapped: its untouchable address space is left
                // reserved, holding no memory, rather than another's memory
                // unmapped by its `Drop`.
                // SAFETY: SC-20, the secret kind's failure --
                // `MAP_FIXED_NOREPLACE` maps the range only where nothing
                // lies, and fails rather than replace anything, so no
                // memory is replaced; it is untouchable, private and
                // anonymous, with nothing set aside, as the reserved kind.
                let again = unsafe {
                    libc::mmap(
                        at,
                        length,
                        libc::PROT_NONE,
                        libc::MAP_PRIVATE
                            | libc::MAP_ANONYMOUS
                            | libc::MAP_NORESERVE
                            | libc::MAP_FIXED_NOREPLACE,
                        -1,
                        0,
                    )
                };
                if again != at {
                    std::mem::forget(within);
                }
                return Err(failed);
            }
            debug_assert_eq!(laid, at, "MAP_FIXED maps where it is told");
            // The reservation's own mapping, the secret memory over it: one
            // value, unmapped whole by its `Drop`.
            return Ok(within.mapping);
        }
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
            // SC-20, the shared kind -- a null address lets the kernel
            // choose a place no other memory of the process holds, so
            // nothing of ours is replaced; the mapping it returns is owned
            // by the one `Mapping` made of it, and its memory, which
            // another process may write at any moment, is never handed out
            // as a slice.
            unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    length,
                    protection,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    offset,
                )
            }
        }
    };
    if address == libc::MAP_FAILED {
        return Err(Errno::last());
    }
    Ok(Mapping { address, length })
}

/// Address space reserved by the one call as [`Kind::Reserved`] and owned
/// by this value alone: the one place a mapping is laid at an address of
/// the caller's ([`Kind::SecretOver`]), so that it replaces nothing but
/// pages of its own. Its mapping is private to this module, made only by
/// [`Reservation::new`] as the reserved kind: no other mapping can be
/// passed off as one. Made by this crate alone, for its secret memory.
#[derive(Debug)]
pub struct Reservation {
    /// The reservation's mapping, of the reserved kind; unmapped when it is
    /// dropped unused.
    mapping: Mapping,
}

impl Reservation {
    /// `length` bytes of address space reserved, untouchable.
    ///
    /// # Errors
    ///
    /// The kernel's.
    pub(crate) fn new(length: usize) -> Result<Self, Errno> {
        map(length, Kind::Reserved).map(|mapping| Self { mapping })
    }

    /// Where it lies, as a number: for a test to find it among the
    /// process's mappings.
    #[cfg(test)]
    pub(crate) fn at(&self) -> usize {
        self.mapping.at()
    }
}

impl Mapping {
    /// How many bytes it maps.
    #[must_use]
    pub const fn mapped(&self) -> usize {
        self.length
    }

    /// Where it lies, as a number: for a test to find it among the
    /// process's mappings, never to reach its memory.
    #[must_use]
    pub fn at(&self) -> usize {
        self.address.addr()
    }

    /// Where it starts, for this crate's secret memory alone, whose parts
    /// lend its bytes (SC-18): the shared kind's memory is never reached
    /// through it.
    pub(crate) fn start(&self) -> *mut u8 {
        self.address.cast()
    }

    /// `mlock(2)`: every page of it read in, where it was not, and kept in
    /// memory until it is unmapped.
    ///
    /// # Errors
    ///
    /// The kernel's: [`Errno::NOMEM`] or [`Errno::PERM`] past the bound
    /// the process may lock (`RLIMIT_MEMLOCK`).
    pub fn lock(&self) -> Result<(), Errno> {
        // SAFETY: SC-20 -- the mapping's own range, whole, as the kernel
        // made it for this value; locking reads nothing of it into ours.
        super::checked(unsafe { libc::mlock(self.address, self.length) }).map(drop)
    }

    /// `mincore(2)`: for each page of it, a byte whose lowest bit says
    /// whether the page is in memory, written into the first bytes of
    /// `pages`, which holds at least one byte for each of the smallest page
    /// Linux has ([`SMALLEST_PAGE`]) -- as many as the mapping's pages, or
    /// more, whatever the machine's page is (SC-3).
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where `pages` holds fewer; the kernel's.
    pub fn resident(&self, pages: &mut [u8]) -> Result<(), Errno> {
        if pages.len() < self.length.div_ceil(SMALLEST_PAGE) {
            return Err(Errno::INVAL);
        }
        // SAFETY: SC-20 -- the mapping's own range, whole; SC-3 -- the
        // kernel writes one byte for each page of that range, never more
        // than one for each `SMALLEST_PAGE` of it, which `pages` was
        // checked above to hold.
        super::checked(unsafe { libc::mincore(self.address, self.length, pages.as_mut_ptr()) })
            .map(drop)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: SC-20 -- the mapping is this value's own, made by `map`
        // with this address and length: for a reservation, with the secret
        // memory laid inside it, which goes with it, so no hole is left and
        // no other memory is unmapped. No reference into it outlives the
        // value: the parts lent of secret memory hold the value that owns
        // it (SC-18). An error is not possible for a mapping the kernel
        // made with these bounds, and none could be acted on at a drop.
        let _unmapped = unsafe { libc::munmap(self.address, self.length) };
    }
}
