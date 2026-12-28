// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Memory the kernel maps: the one `mmap(2)` of atomos ([`map`]), each use
//! of it a [`Kind`] of its own, owned by one [`Mapping`] and unmapped once,
//! when it is dropped (SC-23). A crate above lays its own type over a kind
//! -- atomos-syscall's `SharedMapping`, the memory a PipeWire daemon shares
//! with its clients -- with what that kind's memory asks of it checked
//! there; what any mapping asks is checked here, beneath every kind: each
//! access lies within the mapping, and each atomic word is aligned to its
//! size and borrowed no longer than the mapping lives.

use std::os::fd::BorrowedFd;

pub use crate::raw::mapping::{Mapping, map};

/// How [`map`] maps memory, with what each way takes: each a use of the
/// one call, one entry here and one arm of the call, with its own safety
/// sentence (SC-23). Only the kinds atomos uses are here; a use of another
/// adds its own, its arguments its own, and the call's signature stays.
#[derive(Debug, Clone, Copy)]
pub enum Kind<'a> {
    /// A run of `file` from `offset`, a multiple of the page's size, shared
    /// with the other processes that map it (`MAP_SHARED`), readable, and
    /// writable where `writable` says so: the memory a PipeWire daemon and
    /// its clients exchange buffers and the graph's activation through
    /// (roadmap M22.81). Never handed out as a slice: another process may
    /// write it at any moment, so it is reached by [`Mapping::read`],
    /// [`Mapping::write`], [`Mapping::word`] and [`Mapping::long`] alone.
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
    use std::fs::File;
    use std::os::fd::AsFd as _;
    use std::sync::atomic::Ordering;

    use super::{Kind, map};
    use crate::Errno;

    /// A file of `length` bytes, all nought, in a directory of the test's
    /// own, opened for reading and writing.
    fn file(length: u64) -> (tempfile::TempDir, File) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("mapped"))
            .expect("made");
        file.set_len(length).expect("sized");
        (directory, file)
    }

    /// Verifies: SC-23. Technique: partition -- mapped writable and
    /// read-only. Oracle: observation -- what one shared mapping of a file
    /// writes, another of the same file reads, by copies and by atomic
    /// words, and one mapped read-only is never written.
    #[test]
    fn what_one_shared_mapping_writes_another_of_the_same_file_reads() {
        let (_directory, file) = file(8192);
        let shared = |writable| Kind::Shared {
            file: file.as_fd(),
            offset: 0,
            writable,
        };
        let one = map(8192, shared(true)).expect("mapped");
        let other = map(4096, shared(true)).expect("mapped");
        let read_only = map(4096, shared(false)).expect("mapped");
        assert_eq!((one.mapped(), read_only.mapped()), (8192, 4096));
        one.write(10, b"abc").expect("written");
        let mut read = [0; 3];
        read_only.read(10, &mut read).expect("read");
        assert_eq!(&read, b"abc");
        one.word(16).expect("a word").store(7, Ordering::SeqCst);
        assert_eq!(other.word(16).expect("a word").load(Ordering::SeqCst), 7);
        one.long(24)
            .expect("a long")
            .store(u64::MAX, Ordering::SeqCst);
        assert_eq!(
            other.long(24).expect("a long").load(Ordering::SeqCst),
            u64::MAX
        );
        // Mapped read-only, it is never written: no copy in, and no word,
        // which may be.
        assert_eq!(read_only.write(10, b"x"), Err(Errno::PERM));
        assert_eq!(read_only.word(16).err(), Some(Errno::PERM));
        assert_eq!(read_only.long(24).err(), Some(Errno::PERM));
    }

    /// Verifies: SC-23. Technique: boundary. Oracle: specification --
    /// nothing past a mapping nor a word out of line is reached, and an
    /// offset no file holds, or one the kernel refuses, maps nothing.
    #[test]
    fn nothing_past_a_mapping_nor_a_word_out_of_line_is_reached() {
        let (_directory, file) = file(4096);
        let shared = |offset| Kind::Shared {
            file: file.as_fd(),
            offset,
            writable: true,
        };
        let run = map(4096, shared(0)).expect("mapped");
        let mut byte = [0; 1];
        assert!(run.read(4095, &mut byte).is_ok());
        assert_eq!(run.read(4096, &mut byte), Err(Errno::INVAL));
        assert_eq!(run.read(usize::MAX, &mut byte), Err(Errno::INVAL));
        assert_eq!(run.write(4095, b"ab"), Err(Errno::INVAL));
        assert_eq!(run.word(4092).map(|_| ()), Ok(()));
        assert_eq!(run.word(2).err(), Some(Errno::INVAL));
        assert_eq!(run.word(4094).err(), Some(Errno::INVAL));
        assert_eq!(run.long(4).err(), Some(Errno::INVAL));
        assert_eq!(map(16, shared(u64::MAX)).err(), Some(Errno::INVAL));
        assert_eq!(map(16, shared(1)).err(), Some(Errno::INVAL));
    }
}
