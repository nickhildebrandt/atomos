// SPDX-License-Identifier: Apache-2.0

//! Memory the kernel maps: the one `mmap(2)` of atomos ([`map`]), each use
//! of it a [`Kind`] of its own, owned by one [`Mapping`] and unmapped once,
//! when it is dropped (SC-20). A crate above lays its own type over a kind
//! -- atomos-syscall's `memory::Mapping`, a file's pages locked into memory
//! for the way to sleep and back (decision 0400) -- with what that use asks
//! of it checked there; what any mapping asks is checked here, beneath
//! every kind: each range handed to the kernel is the mapping's own, whole,
//! and each buffer it writes holds what it writes.

use std::os::fd::BorrowedFd;

pub use crate::raw::mapping::{Mapping, map};

/// The smallest page Linux has on any machine, in bytes: a mapping has at
/// most one page for each of these ([`Mapping::resident`]).
pub const SMALLEST_PAGE: usize = 4096;

/// How [`map`] maps memory, with what each way takes: each a use of the
/// one call, one entry here and one arm of the call, with its own safety
/// sentence (SC-20). Only the kinds atomos uses are here; a use of another
/// adds its own, its arguments its own, and the call's signature stays.
#[derive(Debug, Clone, Copy)]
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
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    use super::{Kind, SMALLEST_PAGE, map};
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

    /// Whether the process has a mapping that begins at `address`.
    fn mapped_at(address: usize) -> bool {
        let maps = std::fs::read_to_string("/proc/self/maps").expect("the maps");
        let start = format!("{address:x}-");
        maps.lines().any(|line| line.starts_with(&start))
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
        assert!(mapped_at(address), "mapped at {address:x}");
        drop(mapping);
        assert!(!mapped_at(address), "still mapped at {address:x}");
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
}
