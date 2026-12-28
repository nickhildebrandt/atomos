// SPDX-License-Identifier: Apache-2.0

//! Memory the kernel maps: the one `mmap(2)` of atomos ([`map`]), each use
//! of it a [`Kind`] of its own, owned by one [`Mapping`] and unmapped once,
//! when it is dropped (SC-20). A crate above lays its own type over a kind
//! -- atomos-syscall's `memory::Mapping`, a file's pages locked into memory
//! for the way to sleep and back (decision 0400) -- with what that use asks
//! of it checked there; what any mapping asks is checked here, beneath
//! every kind: each range handed to the kernel is the mapping's own, whole,
//! and each buffer it writes holds what it writes. This crate's secret
//! memory (`memory`) is two kinds of it: a [`Reservation`], and the secret
//! memory laid over its middle, which takes the reservation whole.

use std::os::fd::BorrowedFd;

use crate::Errno;

pub use crate::raw::mapping::{Mapping, map};

/// The smallest page Linux has on any machine, in bytes: a mapping has at
/// most one page for each of these ([`Mapping::resident`]).
pub const SMALLEST_PAGE: usize = 4096;

/// How [`map`] maps memory, with what each way takes: each a use of the
/// one call, one entry here and one arm of the call, with its own safety
/// sentence (SC-20). Only the kinds atomos uses are here; a use of another
/// adds its own, its arguments its own, and the call's signature stays.
#[derive(Debug)]
pub enum Kind<'a> {
    /// A run of `file` from `offset`, a multiple of the page's size, shared
    /// with the other processes that map it (`MAP_SHARED`), readable, and
    /// writable where `writable` says so. Read-only, it is the page cache's
    /// own pages of the file, which every reader of the file finds:
    /// atomos-resident locks them ([`Mapping::lock`]), so that the way to
    /// sleep and back reads none of its files from the disk (decision
    /// 0400). Never handed out as a slice: another process may write it at
    /// any moment.
    Shared {
        /// The file, borrowed for the call.
        file: BorrowedFd<'a>,
        /// Where the run begins in it.
        offset: u64,
        /// Whether it is mapped writable (`PROT_WRITE`) besides readable.
        writable: bool,
    },
    /// Address space and no memory: private, anonymous, with nothing set
    /// aside for it (`MAP_NORESERVE`), and untouchable (`PROT_NONE`) --
    /// what is read, written or run there faults -- where the kernel
    /// chooses. Laid to be mapped over, as a [`Reservation`].
    Reserved,
    /// Secret memory: `file`, a file of `memfd_secret(2)` this process made
    /// and gave the length mapped, mapped readable, writable and shared --
    /// the one kind secret memory takes -- `offset` bytes into `within`,
    /// over that reservation's own pages alone (`MAP_FIXED`), the call
    /// refused where they would reach past its end. The reservation is taken
    /// whole: what [`map`] answers is the reservation's own [`Mapping`], the
    /// secret memory now over its middle, unmapped with it, once, by its
    /// `Drop` -- never the secret memory alone, which would leave a hole in
    /// the reservation for another mapping to take. Where the call fails,
    /// the reservation is unmapped as it goes.
    SecretOver {
        /// The secret memory's file, borrowed for the call.
        file: BorrowedFd<'a>,
        /// The reservation it is laid in, taken.
        within: Reservation,
        /// Where in the reservation it starts, in bytes: a multiple of the
        /// page's size.
        offset: usize,
    },
}

/// Address space reserved by the one call as [`Kind::Reserved`] and owned
/// by this value alone: the one place a mapping is laid at an address of
/// the caller's ([`Kind::SecretOver`]), so that it replaces nothing but
/// pages of its own. Made by this crate alone, for its secret memory.
#[derive(Debug)]
pub struct Reservation {
    /// The reservation's mapping, unmapped when it is dropped unused.
    pub(crate) mapping: Mapping,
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
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    use super::{Kind, Reservation, SMALLEST_PAGE, map};
    use crate::Errno;

    /// A file of a test's directory holding `bytes` bytes.
    fn written(bytes: usize) -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("file");
        let mut file = std::fs::File::create(&path).expect("a file");
        file.write_all(&vec![7; bytes]).expect("written");
        file.sync_all().expect("synced");
        (directory, path)
    }

    /// Whether the process maps `length` bytes at `address`, its line in
    /// the kernel's list naming `what` -- a file's path, or the protection:
    /// the range and what it is, so that a mapping another test lays at the
    /// same address once this one is gone is not taken for it.
    fn mapped(address: usize, length: usize, what: &str) -> bool {
        let maps = std::fs::read_to_string("/proc/self/maps").expect("the maps");
        let range = format!("{address:x}-{:x} ", address + length);
        maps.lines()
            .any(|line| line.starts_with(&range) && line.contains(what))
    }

    /// A file mapped shared is locked whole, asked which of its pages are in
    /// memory into a buffer checked to hold them, and unmapped once, by its
    /// value's end.
    ///
    /// Verifies: SC-20
    #[test]
    fn a_file_mapped_shared_is_locked_asked_and_unmapped_with_its_value() {
        let (_directory, path) = written(3 * SMALLEST_PAGE + 1);
        let file = std::fs::File::open(&path).expect("opened");
        let mapping = map(
            3 * SMALLEST_PAGE + 1,
            Kind::Shared {
                file: file.as_fd(),
                offset: 0,
                writable: false,
            },
        )
        .expect("mapped");
        drop(file);
        assert_eq!(mapping.mapped(), 3 * SMALLEST_PAGE + 1);
        mapping.lock().expect("locked");
        // Locked, every page is in memory; a buffer of a byte for each of
        // the smallest pages holds what the kernel says, and more is taken.
        let mut pages = vec![0; 5];
        mapping.resident(&mut pages).expect("asked");
        assert!(pages[..4].iter().all(|page| page & 1 == 1), "{pages:?}");
        // One byte short is refused before the kernel is asked.
        assert_eq!(mapping.resident(&mut [0; 3]), Err(Errno::INVAL));
        // The kernel's list names a mapping's whole pages.
        let page = crate::memory::page_size().expect("a page size");
        let (address, pages) = (mapping.at(), mapping.mapped().next_multiple_of(page));
        let named = path.to_str().expect("a path of UTF-8");
        assert!(mapped(address, pages, named), "mapped at {address:x}");
        drop(mapping);
        assert!(!mapped(address, pages, named), "still mapped at {address:x}");
    }

    /// A writable mapping is refused a file open for reading alone, an
    /// offset past what a file can hold and a length of nought.
    ///
    /// Verifies: SC-20
    #[test]
    fn a_writable_mapping_needs_a_file_open_for_writing_and_an_offset_it_can_hold() {
        let (_directory, path) = written(SMALLEST_PAGE);
        let both = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("opened for both");
        let shared = |file, offset, writable| Kind::Shared {
            file,
            offset,
            writable,
        };
        let mapping = map(10, shared(both.as_fd(), 0, true)).expect("mapped");
        assert_eq!(mapping.mapped(), 10);
        let read = std::fs::File::open(&path).expect("opened");
        assert_eq!(
            map(10, shared(read.as_fd(), 0, true)).map(drop),
            Err(Errno::ACCESS)
        );
        assert_eq!(
            map(10, shared(read.as_fd(), u64::MAX, false)).map(drop),
            Err(Errno::INVAL)
        );
        assert_eq!(
            map(0, shared(read.as_fd(), 0, false)).map(drop),
            Err(Errno::INVAL)
        );
    }

    /// Secret memory is laid only inside the reservation it takes: a run
    /// that would reach past its end, or of no bytes, is refused before the
    /// kernel is asked, and the reservation goes with it; laid, the answer
    /// is the reservation's own mapping, unmapped whole by its end.
    ///
    /// Verifies: SC-20
    #[test]
    fn secret_memory_is_laid_only_inside_the_reservation_it_takes() {
        let page = crate::memory::page_size().expect("a page size");
        let (_directory, path) = written(page);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("opened for both");
        // Seven pages: a length no other test reserves, so that the kernel's
        // list tells this reservation apart.
        let reserved = 7 * page;
        let over = |length, offset| {
            let within = Reservation::new(reserved).expect("reserved");
            let at = within.mapping.at();
            let laid = map(
                length,
                Kind::SecretOver {
                    file: file.as_fd(),
                    within,
                    offset,
                },
            );
            (at, laid)
        };
        for (length, offset) in [
            (page, reserved),
            (2 * page, 6 * page),
            (0, page),
            (page, usize::MAX),
        ] {
            let (at, laid) = over(length, offset);
            assert_eq!(laid.map(drop), Err(Errno::INVAL), "{length} at {offset}");
            assert!(!mapped(at, reserved, "---p"), "the reservation at {at:x} kept");
        }
        // Laid a page in, the answer is the reservation's mapping, whole:
        // its first page still untouchable, the file over the second.
        let (at, laid) = over(page, page);
        let mapping = laid.expect("laid");
        assert_eq!((mapping.at(), mapping.mapped()), (at, reserved));
        let named = path.to_str().expect("a path of UTF-8");
        assert!(mapped(at, page, "---p"), "no guard page at {at:x}");
        assert!(mapped(at + page, page, named), "no file at {:x}", at + page);
        drop(mapping);
        assert!(!mapped(at, page, "---p"), "still reserved at {at:x}");
        assert!(!mapped(at + page, page, named), "still mapped at {:x}", at + page);
    }
}
