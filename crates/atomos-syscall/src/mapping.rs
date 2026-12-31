// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A file's pages mapped shared with the other processes that map them
//! (`mmap(2)`, `MAP_SHARED`): the memory a PipeWire daemon and its clients
//! exchange buffers, their positions and the graph's activation through.
//!
//! The memory is never handed out as a slice: another process may write it
//! at any moment, which no Rust reference to plain bytes allows. A run is
//! mapped laid out as its caller lays it out -- in the protocol's own
//! offsets, each part of it bytes, 32-bit words or 64-bit words -- and
//! split by that layout into atomos-syscall-process's disjoint areas
//! ([`split`]): runs of bytes are copied in and out of an area of bytes
//! ([`SharedMapping::read`], [`SharedMapping::write`]), and the words
//! processes count on together are read and changed atomically, in an area
//! of their size ([`SharedMapping::word`], [`SharedMapping::long`]), as the
//! others change them. So no byte of a run is reached in two sizes. Every
//! access is checked to lie within the run and within one area of its kind
//! first; an offset into the file need not be a page's -- the pages it
//! lies on are mapped, and the run counts from the offset asked.
//!
//! **Only a file that cannot shrink is mapped, and only within its size**:
//! a page past a file's end faults (`SIGBUS`) as it is touched, which no
//! check of the mapping's own bounds can see, so a file is mapped only once
//! it is sealed against shrinking (`F_SEAL_SHRINK`) and holds the whole run
//! -- as PipeWire seals every memory it shares (`PW_MEMBLOCK_FLAG_SEAL`,
//! `mem.c`).
//!
//! The mapping itself is atomos-syscall-process's one `mmap`, of its
//! shared kind ([`Kind::Shared`], SC-19): what any mapping asks -- each
//! area within it, each word aligned and borrowed no longer than it lives,
//! each byte in one area alone -- is checked there, and what shared memory
//! asks of another process's file here.
//!
//! [`split`]: atomos_syscall_process::mapping::Mapping::split

use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU32, AtomicU64};

use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{Area, AreaKind, Kind, Part};

/// A run of a file mapped shared, from the offset it was asked at, split
/// into the areas its layout names.
#[derive(Debug)]
pub struct SharedMapping {
    /// The areas, each with the part of the layout it is: where it lies,
    /// counted from the run's start.
    areas: Vec<(Part, Area)>,
    /// How long the run is.
    length: usize,
    /// How long the pages mapped are.
    mapped: usize,
}

impl SharedMapping {
    /// `length` bytes of `file` from `offset` mapped shared -- readable,
    /// and writable where `writable` says so -- and split as `layout` lays
    /// them out: each part from the run's start, bytes or words of a size,
    /// within the run's length rounded up to 8 bytes. What lies in no part
    /// is reached by nothing.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for an empty run, one past what an offset counts or
    /// one past the file's end, and for a layout whose part is empty, lies
    /// past the run, overlaps another or is not aligned to its size where
    /// the run lies in the file; [`Errno::PERM`] for a file not sealed
    /// against shrinking, and for a part of words of a run mapped read-only;
    /// and what `fcntl(2)`, `fstat(2)` and `mmap(2)` answered:
    /// [`Errno::INVAL`] for what is no file to seal, [`Errno::ACCESS`] for
    /// a file not opened for what is asked.
    pub fn new(
        file: impl AsFd,
        offset: u64,
        length: usize,
        writable: bool,
        layout: &[Part],
    ) -> Result<Self, Errno> {
        if !crate::fs::fcntl_get_seals(file.as_fd())?.contains(crate::fs::SealFlags::SHRINK) {
            return Err(Errno::PERM);
        }
        // The areas are cut on 8 bytes at most: a run of an odd length is
        // reached in whole granules, and the file is to hold them all.
        let reach = length.checked_next_multiple_of(8).ok_or(Errno::INVAL)?;
        if length == 0
            || layout.iter().any(|part| {
                part.offset
                    .checked_add(part.length)
                    .is_none_or(|end| end > reach)
            })
        {
            return Err(Errno::INVAL);
        }
        let size =
            u64::try_from(crate::fs::fstat(file.as_fd())?.st_size).map_err(|_| Errno::INVAL)?;
        let end = u64::try_from(reach)
            .ok()
            .and_then(|reach| offset.checked_add(reach));
        if end.is_none_or(|end| end > size) {
            return Err(Errno::INVAL);
        }
        let page = u64::try_from(atomos_syscall_process::memory::page_size()?)
            .map_err(|_| Errno::INVAL)?;
        let start = offset % page;
        let start_bytes = usize::try_from(start).map_err(|_| Errno::INVAL)?;
        let whole = reach.checked_add(start_bytes).ok_or(Errno::INVAL)?;
        if isize::try_from(whole).is_err() {
            return Err(Errno::INVAL);
        }
        let kind = Kind::Shared {
            file: file.as_fd(),
            offset: offset - start,
            writable,
        };
        let pages = atomos_syscall_process::mapping::map(whole, kind)?;
        let mapped = pages.mapped();
        // The parts as the pages count them: from the first page's start.
        let shifted = layout
            .iter()
            .map(|part| Part {
                offset: part.offset + start_bytes,
                ..*part
            })
            .collect::<Vec<_>>();
        let areas = pages.split(&shifted)?;
        Ok(Self {
            areas: layout.iter().copied().zip(areas).collect(),
            length,
            mapped,
        })
    }

    /// `length` bytes of `file` from `offset` mapped shared as one area of
    /// bytes: a run reached only by copies, as a buffer's metadata, chunks
    /// and pixels are.
    ///
    /// # Errors
    ///
    /// As [`SharedMapping::new`].
    pub fn bytes(
        file: impl AsFd,
        offset: u64,
        length: usize,
        writable: bool,
    ) -> Result<Self, Errno> {
        let whole = Part {
            offset: 0,
            length: length.checked_next_multiple_of(8).ok_or(Errno::INVAL)?,
            kind: AreaKind::Bytes,
        };
        Self::new(file, offset, length, writable, &[whole])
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

    /// The area `length` bytes from `at` lie in, within the run, and where
    /// `at` lies in it.
    fn within(&self, at: usize, length: usize) -> Result<(&Area, usize), Errno> {
        let end = at.checked_add(length).ok_or(Errno::INVAL)?;
        if end > self.length {
            return Err(Errno::INVAL);
        }
        self.areas
            .iter()
            .find(|(part, _)| part.offset <= at && end <= part.offset + part.length)
            .map(|(part, area)| (area, at - part.offset))
            .ok_or(Errno::INVAL)
    }

    /// The bytes from `at` copied into `into`: of an area of bytes, read a
    /// relaxed atomic at a time. A word another process counts on is read
    /// as the atomic it is ([`SharedMapping::word`],
    /// [`SharedMapping::long`]).
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where they do not lie within the run, in one area
    /// of bytes.
    pub fn read(&self, at: usize, into: &mut [u8]) -> Result<(), Errno> {
        match self.within(at, into.len())? {
            (Area::Bytes(bytes), at) => bytes.read(at, into),
            _ => Err(Errno::INVAL),
        }
    }

    /// `from` copied into the run at `at`.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where it does not lie within the run, in one area
    /// of bytes, and [`Errno::PERM`] where the run was mapped read-only.
    pub fn write(&self, at: usize, from: &[u8]) -> Result<(), Errno> {
        match self.within(at, from.len())? {
            (Area::Bytes(bytes), at) => bytes.write(at, from),
            _ => Err(Errno::INVAL),
        }
    }

    /// The 32-bit word at `at`, read and changed atomically.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] where it does not lie within the run, in an area of
    /// 32-bit words, at a multiple of its size.
    pub fn word(&self, at: usize) -> Result<&AtomicU32, Errno> {
        match self.within(at, size_of::<u32>())? {
            (Area::Words(words), at) => words.word(at),
            _ => Err(Errno::INVAL),
        }
    }

    /// The 64-bit word at `at`, read and changed atomically.
    ///
    /// # Errors
    ///
    /// As [`SharedMapping::word`], of an area of 64-bit words.
    pub fn long(&self, at: usize) -> Result<&AtomicU64, Errno> {
        match self.within(at, size_of::<u64>())? {
            (Area::Longs(longs), at) => longs.long(at),
            _ => Err(Errno::INVAL),
        }
    }

    /// How long the pages mapped are: the run, rounded up to 8 bytes, and
    /// what lies before it on its first page.
    #[must_use]
    pub const fn mapped(&self) -> usize {
        self.mapped
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use atomos_syscall_process::Errno;

    use super::{AreaKind, Part, SharedMapping};
    use crate::fs::{FallocateFlags, MemfdFlags, fallocate, memfd_create};

    /// A memory file of `length` bytes, all nought, not sealed.
    fn unsealed(length: u64) -> std::os::fd::OwnedFd {
        let file = memfd_create(c"shared", MemfdFlags::ALLOW_SEALING).expect("a memory file");
        fallocate(&file, FallocateFlags::empty(), 0, length).expect("its room");
        file
    }

    /// A memory file of `length` bytes, all nought, sealed as PipeWire
    /// seals what it shares.
    fn file(length: u64) -> std::os::fd::OwnedFd {
        crate::fs::sealed_as_pipewire_seals(length)
    }

    /// A part of `length` bytes from `offset`, reached as `kind`.
    const fn part(offset: usize, length: usize, kind: AreaKind) -> Part {
        Part {
            offset,
            length,
            kind,
        }
    }

    /// The layout of a run of 64 bytes the tests share: bytes, then 32-bit
    /// words, then 64-bit words.
    const LAID: [Part; 3] = [
        part(0, 48, AreaKind::Bytes),
        part(48, 8, AreaKind::Words),
        part(56, 8, AreaKind::Longs),
    ];

    /// Verifies: REQ-SYSCALL-108. Technique: example. Oracle: observation.
    #[test]
    fn what_one_mapping_writes_another_of_the_same_file_reads() {
        // Two mappings of one file are two views of its one set of pages,
        // as another process's would be.
        let file = file(3 * 4096);
        let one = SharedMapping::bytes(&file, 104, 8000, true).expect("mapped");
        let other = SharedMapping::bytes(&file, 0, 3 * 4096, false).expect("mapped");
        assert_eq!(one.len(), 8000);
        assert!(!one.is_empty());
        // The offset need not be a page's: the page it lies on is mapped,
        // and the run counts from it.
        assert_eq!(one.mapped(), 8104);
        one.write(10, b"pixels").expect("written");
        let mut read = [0; 6];
        other.read(114, &mut read).expect("read");
        assert_eq!(&read, b"pixels");
        one.read(10, &mut read).expect("read");
        assert_eq!(&read, b"pixels");
    }

    /// Verifies: REQ-SYSCALL-108. Technique: example. Oracle: observation.
    #[test]
    fn a_word_counted_down_through_one_mapping_is_seen_through_another() {
        let file = file(4096);
        let one = SharedMapping::new(&file, 0, 64, true, &LAID).expect("mapped");
        let other = SharedMapping::new(&file, 0, 64, true, &LAID).expect("mapped");
        one.word(52).expect("a word").store(2, Ordering::SeqCst);
        assert_eq!(
            other
                .word(52)
                .expect("a word")
                .fetch_sub(1, Ordering::SeqCst),
            2
        );
        assert_eq!(one.word(52).expect("a word").load(Ordering::SeqCst), 1);
        one.long(56)
            .expect("a long")
            .store(u64::MAX - 1, Ordering::SeqCst);
        assert_eq!(
            other.long(56).expect("a long").load(Ordering::SeqCst),
            u64::MAX - 1
        );
    }

    /// Verifies: REQ-SYSCALL-108. Technique: boundary. Oracle: specification.
    #[test]
    fn nothing_past_the_run_nor_a_word_out_of_line_is_reached() {
        let file = file(4096);
        let run = SharedMapping::new(&file, 8, 64, true, &LAID).expect("mapped");
        // The last byte of the bytes, and one past it, into the words.
        run.write(47, b"x").expect("the last byte");
        assert_eq!(run.write(47, b"xy"), Err(Errno::INVAL));
        assert_eq!(run.read(usize::MAX, &mut [0; 2]), Err(Errno::INVAL));
        assert_eq!(run.read(60, &mut [0; 8]), Err(Errno::INVAL));
        // The last word, one past it, and one out of line: the run begins
        // 8 bytes into its page, so its 52 is the page's 60.
        assert!(run.word(52).is_ok());
        assert_eq!(run.word(53).err(), Some(Errno::INVAL));
        assert_eq!(run.word(54).err(), Some(Errno::INVAL));
        assert!(run.long(56).is_ok());
        assert_eq!(run.long(60).err(), Some(Errno::INVAL));
        assert_eq!(run.long(64).err(), Some(Errno::INVAL));
    }

    /// Verifies: REQ-SYSCALL-108. Technique: partition. Oracle: specification
    /// -- each byte is reached in the one size its area has.
    #[test]
    fn a_byte_is_reached_only_as_its_area_reaches_it() {
        let file = file(4096);
        let run = SharedMapping::new(&file, 0, 64, true, &LAID).expect("mapped");
        assert_eq!(run.word(0).err(), Some(Errno::INVAL));
        assert_eq!(run.long(40).err(), Some(Errno::INVAL));
        assert_eq!(run.read(48, &mut [0; 4]), Err(Errno::INVAL));
        assert_eq!(run.write(56, &[0; 8]), Err(Errno::INVAL));
        assert_eq!(run.long(48).err(), Some(Errno::INVAL));
        assert_eq!(run.word(56).err(), Some(Errno::INVAL));
        // What lies in no part is reached by nothing.
        let sparse = [part(0, 8, AreaKind::Words)];
        let run = SharedMapping::new(&file, 0, 64, true, &sparse).expect("mapped");
        assert_eq!(run.word(8).err(), Some(Errno::INVAL));
        assert_eq!(run.read(16, &mut [0; 1]), Err(Errno::INVAL));
    }

    /// Verifies: REQ-SYSCALL-108. Technique: partition. Oracle: specification
    /// -- a layout is the run's, in one size per byte, aligned where the
    /// run lies in the file.
    #[test]
    fn a_layout_past_the_run_overlapping_or_out_of_line_is_refused() {
        let file = file(4096);
        let layout = |parts: &[Part]| SharedMapping::new(&file, 8, 64, true, parts).err();
        assert_eq!(layout(&[part(0, 72, AreaKind::Bytes)]), Some(Errno::INVAL));
        assert_eq!(
            layout(&[part(usize::MAX, 8, AreaKind::Bytes)]),
            Some(Errno::INVAL)
        );
        assert_eq!(
            layout(&[part(0, 16, AreaKind::Bytes), part(8, 8, AreaKind::Words)]),
            Some(Errno::INVAL)
        );
        assert_eq!(layout(&[part(0, 0, AreaKind::Words)]), Some(Errno::INVAL));
        // 64-bit words where the run lies 4 bytes into the page: out of line.
        assert_eq!(
            SharedMapping::new(&file, 4, 64, true, &[part(0, 8, AreaKind::Longs)]).err(),
            Some(Errno::INVAL)
        );
        assert!(SharedMapping::new(&file, 4, 64, true, &[part(0, 8, AreaKind::Words)]).is_ok());
    }

    /// Verifies: REQ-SYSCALL-108. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_mapped_read_only_is_never_written() {
        let file = file(4096);
        let run = SharedMapping::bytes(&file, 0, 4096, false).expect("mapped");
        assert_eq!(run.write(0, b"x"), Err(Errno::PERM));
        run.read(0, &mut [0; 4]).expect("read");
        // Words may be written, so none are laid in a run mapped read-only.
        assert_eq!(
            SharedMapping::new(&file, 0, 64, false, &LAID).err(),
            Some(Errno::PERM)
        );
    }

    /// Verifies: REQ-SYSCALL-108. Technique: partition. Oracle: specification.
    #[test]
    fn an_empty_run_and_a_file_that_cannot_be_mapped_are_refused() {
        let file = file(4096);
        assert_eq!(
            SharedMapping::bytes(&file, 0, 0, true).err(),
            Some(Errno::INVAL)
        );
        assert_eq!(
            SharedMapping::bytes(&file, 0, usize::MAX, true).err(),
            Some(Errno::INVAL)
        );
        assert_eq!(
            SharedMapping::new(&file, 0, usize::MAX - 3, true, &[]).err(),
            Some(Errno::INVAL)
        );
        // An offset past what the file's end, and the kernel's offset,
        // count.
        assert_eq!(
            SharedMapping::bytes(&file, u64::MAX - 4095, 16, true).err(),
            Some(Errno::INVAL)
        );
        // A directory is no file to seal.
        let directory = std::fs::File::open("/").expect("the root");
        assert_eq!(
            SharedMapping::bytes(&directory, 0, 16, false).err(),
            Some(Errno::INVAL)
        );
    }

    /// Verifies: REQ-SYSCALL-108. Technique: boundary. Oracle: specification -- a
    /// page past a file's end faults as it is touched, and a file that can
    /// shrink can come to end before the run does.
    #[test]
    fn a_file_that_can_shrink_or_ends_before_the_run_is_refused() {
        assert_eq!(
            SharedMapping::bytes(unsealed(4096), 0, 4096, true).err(),
            Some(Errno::PERM)
        );
        let file = file(4096);
        // To its last byte, and one past it; a run of an odd length is
        // mapped in whole granules of 8, which the file is to hold too.
        assert!(SharedMapping::bytes(&file, 4000, 96, true).is_ok());
        assert_eq!(
            SharedMapping::bytes(&file, 4000, 97, true).err(),
            Some(Errno::INVAL)
        );
        assert_eq!(
            SharedMapping::bytes(&file, 4088, 7, true).map(|run| run.len()),
            Ok(7)
        );
        assert_eq!(
            SharedMapping::bytes(&file, 8192, 16, true).err(),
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
            crate::fs::OFlags::RDONLY,
            crate::fs::Mode::empty(),
        )
        .expect("reopened");
        assert_eq!(
            SharedMapping::bytes(&read_only, 0, 4096, true).err(),
            Some(Errno::ACCESS)
        );
        assert!(SharedMapping::bytes(&read_only, 0, 4096, false).is_ok());
    }
}
