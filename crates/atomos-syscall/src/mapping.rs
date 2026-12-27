// SPDX-License-Identifier: Apache-2.0

//! A file's pages mapped shared with the other processes that map them
//! (`mmap(2)`, `MAP_SHARED`): the memory a PipeWire daemon and its clients
//! exchange buffers, their positions and the graph's activation through.
//!
//! The memory is never handed out as a slice: another process may write it
//! at any moment, which no Rust reference to plain bytes allows. Runs of
//! bytes are copied in and out ([`SharedMapping::read`],
//! [`SharedMapping::write`]) of a region the protocol gives this process at
//! the time, and the words processes count on together are read and changed
//! atomically ([`SharedMapping::word`], [`SharedMapping::long`]), as the
//! others change them. Every access is checked to lie within the mapping
//! first; an offset into the file need not be a page's -- the pages it
//! lies on are mapped, and the mapping counts from the offset asked.
//!
//! **Only a file that cannot shrink is mapped, and only within its size**:
//! a page past a file's end faults (`SIGBUS`) as it is touched, which no
//! check of the mapping's own bounds can see, so a file is mapped only once
//! it is sealed against shrinking (`F_SEAL_SHRINK`) and holds the whole run
//! -- as PipeWire seals every memory it shares (`PW_MEMBLOCK_FLAG_SEAL`,
//! `mem.c`).
//!
//! The mapping itself is atomos-syscall-process's one `mmap`, of its
//! shared kind ([`Kind::Shared`], SC-20): what any mapping
//! asks -- each access within it, each word aligned and borrowed no longer
//! than it lives -- is checked there, and what shared memory asks of
//! another process's file here.

use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU32, AtomicU64};

use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{Kind, Mapping};

use crate::raw;

/// A run of a file mapped shared, from the offset it was asked at.
#[derive(Debug)]
pub struct SharedMapping {
    /// The pages the run lies on.
    pages: Mapping,
    /// Where the run begins within them.
    start: usize,
    /// How long the run is.
    length: usize,
}

impl SharedMapping {
    /// `length` bytes of `file` from `offset` mapped shared -- readable,
    /// and writable where `writable` says so.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for an empty run, one past what an offset counts or
    /// one past the file's end; [`Errno::PERM`] for a file not sealed
    /// against shrinking; and what `fcntl(2)`, `fstat(2)` and `mmap(2)`
    /// answered: [`Errno::INVAL`] for what is no file to seal,
    /// [`Errno::ACCESS`] for a file not opened for what is asked.
    pub fn new(file: impl AsFd, offset: u64, length: usize, writable: bool) -> Result<Self, Errno> {
        if !crate::fs::fcntl_get_seals(file.as_fd())?.contains(crate::fs::SealFlags::SHRINK) {
            return Err(Errno::PERM);
        }
        let size =
            u64::try_from(crate::fs::fstat(file.as_fd())?.st_size).map_err(|_| Errno::INVAL)?;
        let end = u64::try_from(length)
            .ok()
            .and_then(|length| offset.checked_add(length));
        if end.is_none_or(|end| end > size) {
            return Err(Errno::INVAL);
        }
        let page = u64::try_from(raw::system::page_size()?).map_err(|_| Errno::INVAL)?;
        let start = offset % page;
        let start_bytes = usize::try_from(start).map_err(|_| Errno::INVAL)?;
        let whole = length.checked_add(start_bytes).ok_or(Errno::INVAL)?;
        if length == 0 || isize::try_from(whole).is_err() {
            return Err(Errno::INVAL);
        }
        let kind = Kind::Shared {
            file: file.as_fd(),
            offset: offset - start,
            writable,
        };
        let pages = atomos_syscall_process::mapping::map(whole, kind)?;
        Ok(Self {
            pages,
            start: start_bytes,
            length,
        })
    }

    /// How long the run is, in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.length
    }

    /// Whether the run is empty: never, as an empty one is refused.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Where `at` lies within the pages, where `length` bytes from it lie
    /// within the run.
    fn within(&self, at: usize, length: usize) -> Result<usize, Errno> {
        match at.checked_add(length) {
            Some(end) if end <= self.length => Ok(self.start + at),
            _ => Err(Errno::INVAL),
        }
    }

    /// The bytes from `at` copied into `into`: of a region no other process
    /// writes while it is read. A word another process may write meanwhile
    /// is read as the atomic it is ([`SharedMapping::word`],
    /// [`SharedMapping::long`]).
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where they do not lie within the run.
    pub fn read(&self, at: usize, into: &mut [u8]) -> Result<(), Errno> {
        let at = self.within(at, into.len())?;
        self.pages.read(at, into)
    }

    /// `from` copied into the run at `at`.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where it does not lie within the run, and
    /// [`Errno::PERM`] where the run was mapped read-only.
    pub fn write(&self, at: usize, from: &[u8]) -> Result<(), Errno> {
        let at = self.within(at, from.len())?;
        self.pages.write(at, from)
    }

    /// The 32-bit word at `at`, read and changed atomically.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where it does not lie within the run, or does not
    /// lie at a multiple of its size in the pages, and [`Errno::PERM`]
    /// where the run was mapped read-only: an atomic word may be written.
    pub fn word(&self, at: usize) -> Result<&AtomicU32, Errno> {
        let at = self.within(at, size_of::<u32>())?;
        self.pages.word(at)
    }

    /// The 64-bit word at `at`, read and changed atomically.
    ///
    /// # Errors
    ///
    /// As [`SharedMapping::word`].
    pub fn long(&self, at: usize) -> Result<&AtomicU64, Errno> {
        let at = self.within(at, size_of::<u64>())?;
        self.pages.long(at)
    }

    /// How long the pages mapped are: the run and what lies before it on
    /// its first page.
    #[must_use]
    pub const fn mapped(&self) -> usize {
        self.pages.mapped()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use atomos_syscall_process::Errno;

    use super::SharedMapping;
    use crate::fs::{
        FallocateFlags, MemfdFlags, SealFlags, fallocate, fcntl_add_seals, memfd_create,
    };

    /// A memory file of `length` bytes, all nought, not sealed.
    fn unsealed(length: u64) -> std::os::fd::OwnedFd {
        let file = memfd_create(c"shared", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
            .expect("a memory file");
        fallocate(&file, FallocateFlags::empty(), 0, length).expect("its room");
        file
    }

    /// A memory file of `length` bytes, all nought, sealed as PipeWire
    /// seals what it shares.
    fn file(length: u64) -> std::os::fd::OwnedFd {
        let file = unsealed(length);
        fcntl_add_seals(&file, SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL)
            .expect("sealed");
        file
    }

    /// Verifies: REQ-SYSCALL-108. Technique: example. Oracle: observation.
    #[test]
    fn what_one_mapping_writes_another_of_the_same_file_reads() {
        // Two mappings of one file are two views of its one set of pages,
        // as another process's would be.
        let file = file(3 * 4096);
        let one = SharedMapping::new(&file, 100, 8000, true).expect("mapped");
        let other = SharedMapping::new(&file, 0, 3 * 4096, false).expect("mapped");
        assert_eq!(one.len(), 8000);
        assert!(!one.is_empty());
        // The offset need not be a page's: the page it lies on is mapped,
        // and the run counts from it.
        assert_eq!(one.mapped(), 8100);
        one.write(10, b"pixels").expect("written");
        let mut read = [0; 6];
        other.read(110, &mut read).expect("read");
        assert_eq!(&read, b"pixels");
        one.read(10, &mut read).expect("read");
        assert_eq!(&read, b"pixels");
    }

    /// Verifies: REQ-SYSCALL-108. Technique: example. Oracle: observation.
    #[test]
    fn a_word_counted_down_through_one_mapping_is_seen_through_another() {
        let file = file(4096);
        let one = SharedMapping::new(&file, 0, 4096, true).expect("mapped");
        let other = SharedMapping::new(&file, 0, 4096, true).expect("mapped");
        one.word(16).expect("a word").store(2, Ordering::SeqCst);
        assert_eq!(
            other
                .word(16)
                .expect("a word")
                .fetch_sub(1, Ordering::SeqCst),
            2
        );
        assert_eq!(one.word(16).expect("a word").load(Ordering::SeqCst), 1);
        one.long(24)
            .expect("a long")
            .store(u64::MAX - 1, Ordering::SeqCst);
        assert_eq!(
            other.long(24).expect("a long").load(Ordering::SeqCst),
            u64::MAX - 1
        );
    }

    /// Verifies: REQ-SYSCALL-108. Technique: boundary. Oracle: specification.
    #[test]
    fn nothing_past_the_run_nor_a_word_out_of_line_is_reached() {
        let file = file(4096);
        let run = SharedMapping::new(&file, 8, 64, true).expect("mapped");
        // The last byte, and one past it.
        run.write(63, b"x").expect("the last byte");
        assert_eq!(run.write(63, b"xy"), Err(Errno::INVAL));
        assert_eq!(run.read(usize::MAX, &mut [0; 2]), Err(Errno::INVAL));
        // The last word, one past it, and one out of line: the run begins
        // 8 bytes into its page, so its 4 is the page's 12.
        assert!(run.word(60).is_ok());
        assert_eq!(run.word(61).err(), Some(Errno::INVAL));
        assert_eq!(run.word(62).err(), Some(Errno::INVAL));
        assert!(run.long(56).is_ok());
        assert_eq!(run.long(60).err(), Some(Errno::INVAL));
        assert_eq!(run.long(4).err(), Some(Errno::INVAL));
        assert!(run.word(4).is_ok());
    }

    /// Verifies: REQ-SYSCALL-108. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_mapped_read_only_is_never_written() {
        let file = file(4096);
        let run = SharedMapping::new(&file, 0, 4096, false).expect("mapped");
        assert_eq!(run.write(0, b"x"), Err(Errno::PERM));
        assert_eq!(run.word(0).err(), Some(Errno::PERM));
        assert_eq!(run.long(0).err(), Some(Errno::PERM));
        run.read(0, &mut [0; 4]).expect("read");
    }

    /// Verifies: REQ-SYSCALL-108. Technique: partition. Oracle: specification.
    #[test]
    fn an_empty_run_and_a_file_that_cannot_be_mapped_are_refused() {
        let file = file(4096);
        assert_eq!(
            SharedMapping::new(&file, 0, 0, true).err(),
            Some(Errno::INVAL)
        );
        assert_eq!(
            SharedMapping::new(&file, 0, usize::MAX, true).err(),
            Some(Errno::INVAL)
        );
        // An offset past what the file's end, and the kernel's offset,
        // count.
        assert_eq!(
            SharedMapping::new(&file, u64::MAX - 4095, 16, true).err(),
            Some(Errno::INVAL)
        );
        // A directory is no file to seal.
        let directory = std::fs::File::open("/").expect("the root");
        assert_eq!(
            SharedMapping::new(&directory, 0, 16, false).err(),
            Some(Errno::INVAL)
        );
    }

    /// Verifies: REQ-SYSCALL-108. Technique: boundary. Oracle: specification -- a
    /// page past a file's end faults as it is touched, and a file that can
    /// shrink can come to end before the run does.
    #[test]
    fn a_file_that_can_shrink_or_ends_before_the_run_is_refused() {
        assert_eq!(
            SharedMapping::new(unsealed(4096), 0, 4096, true).err(),
            Some(Errno::PERM)
        );
        let file = file(4096);
        // To its last byte, and one past it.
        assert!(SharedMapping::new(&file, 4000, 96, true).is_ok());
        assert_eq!(
            SharedMapping::new(&file, 4000, 97, true).err(),
            Some(Errno::INVAL)
        );
        assert_eq!(
            SharedMapping::new(&file, 8192, 16, true).err(),
            Some(Errno::INVAL)
        );
    }

    /// Verifies: REQ-SYSCALL-108. Technique: partition. Oracle: specification
    /// (`mmap(2)`: a shared mapping asked writable of a file not opened for
    /// writing is refused `EACCES`).
    #[test]
    fn a_file_opened_only_for_reading_is_mapped_only_for_reading() {
        use std::os::fd::AsRawFd as _;

        let file = file(4096);
        // The same file, its seals with it, opened anew for reading alone.
        let read_only = crate::fs::open(
            format!("/proc/self/fd/{}", file.as_raw_fd()),
            crate::fs::OFlags::RDONLY | crate::fs::OFlags::CLOEXEC,
            crate::fs::Mode::empty(),
        )
        .expect("reopened");
        assert_eq!(
            SharedMapping::new(&read_only, 0, 4096, true).err(),
            Some(Errno::ACCESS)
        );
        assert!(SharedMapping::new(&read_only, 0, 4096, false).is_ok());
    }
}
