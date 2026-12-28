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

pub use crate::raw::mapping::{Mapping, Reservation, map};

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

    /// The kernel's list of the process's mappings, a line each.
    fn maps() -> String {
        std::fs::read_to_string("/proc/self/maps").expect("the maps")
    }

    /// Whether any mapping of the process is of the file at `path`: a path
    /// of the test's own, which no other test maps, so that what another
    /// test lays at a freed address is never taken for it.
    fn named(path: &std::path::Path) -> bool {
        let path = path.to_str().expect("a path of UTF-8");
        maps().lines().any(|line| line.ends_with(path))
    }

    /// The line of the mapping that holds `address`: its range, protection
    /// and what it maps -- found by the address it holds, as a neighbour
    /// of the same protection may have merged with it.
    fn holding(address: usize) -> Option<String> {
        maps()
            .lines()
            .find(|line| {
                let range = line.split_whitespace().next().unwrap_or_default();
                let (start, end) = range.split_once('-').unwrap_or_default();
                let bound = |word| usize::from_str_radix(word, 16).ok();
                bound(start).is_some_and(|start| start <= address)
                    && bound(end).is_some_and(|end| address < end)
            })
            .map(str::to_owned)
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
        let address = mapping.at();
        let line = holding(address).expect("a mapping there");
        assert!(line.ends_with(path.to_str().expect("UTF-8")), "{line}");
        drop(mapping);
        assert!(!named(&path), "still mapped:\n{}", maps());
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
    /// kernel is asked; laid, the answer is the reservation's own mapping,
    /// its pages before the file's still untouchable, and its end unmaps
    /// the file with it.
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
        let reserved = 3 * page;
        let over = |length, offset| {
            let within = Reservation::new(reserved).expect("reserved");
            let at = within.at();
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
            (2 * page, 2 * page),
            (0, page),
            (page, usize::MAX),
        ] {
            let (_, laid) = over(length, offset);
            assert_eq!(laid.map(drop), Err(Errno::INVAL), "{length} at {offset}");
        }
        assert!(!named(&path), "mapped by a refusal:\n{}", maps());
        // Laid a page in, the answer is the reservation's mapping, whole.
        let (at, laid) = over(page, page);
        let mapping = laid.expect("laid");
        assert_eq!((mapping.at(), mapping.mapped()), (at, reserved));
        let guard = holding(at).expect("the first page");
        assert!(guard.split_whitespace().nth(1) == Some("---p"), "{guard}");
        let laid = holding(at + page).expect("the file's page");
        assert!(laid.ends_with(path.to_str().expect("UTF-8")), "{laid}");
        drop(mapping);
        assert!(!named(&path), "still mapped:\n{}", maps());
    }
}
