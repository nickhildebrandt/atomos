// SPDX-License-Identifier: Apache-2.0

//! I/O past the kernel's page cache (`O_DIRECT`), aligned as the kernel
//! says it must be for the file at hand -- never as a disk is assumed to be.
//!
//! A read or write past the page cache moves the bytes between the device
//! and the program's own memory, and the kernel takes it only where the
//! place on the disk, the length and the memory are aligned: the place and
//! the length to the device's logical block -- 512 bytes on most disks, the
//! 512e drives of 4096-byte physical sectors among them; 4096 on a disk of
//! native 4096-byte sectors (4Kn), as some drives are formatted, and on a
//! filesystem over one -- and the memory to what the device's DMA takes. One
//! that is not is refused (`EINVAL`). The kernel says both of a file opened so:
//! `statx(2)` with `STATX_DIOALIGN`, `stx_dio_offset_align` and
//! `stx_dio_mem_align`, which Linux reports for a block device since 6.1
//! (the logical block size, and the queue's DMA alignment) and for a file on
//! a filesystem that does -- ext4 and XFS since 6.1, not Btrfs or tmpfs in
//! 6.12, which take `O_DIRECT` all the same. For a block device of a kernel
//! before 6.1 the block layer's own rule stands in, from the logical block
//! size the kernel says (`BLKSSZGET`). Where nothing is said, nothing is
//! assumed: [`past_the_cache`] leaves the file read and written through the
//! cache, and [`device_past_the_cache`] refuses a device.
//!
//! **A disk read and written past the cache**, [`Direct`], is what an
//! installation beside another system reads and changes in place: the
//! partition table, the slots and the shared ESP. The kernel keeps a page
//! cache of its own for a whole disk's device and for each partition's. What
//! another system, or a mount of the ESP's partition, changed reaches the
//! disk and that partition's cache -- never the whole disk's, which a
//! mounted partition beside it keeps open, and so never thrown away: a file
//! deleted through the mount would be read back from it, and written back.
//! So a device is opened with `O_DIRECT`, and every read and write is of
//! whole aligned blocks from aligned memory, read whole first where a write
//! covers a block only in part. `atomos install` and `atomos installer write`
//! open a whole disk past the cache the same way, and write there with the
//! alignment found.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

use atomos_fat::medium::{Medium, Source};
use atomos_syscall::fs::{AtFlags, OFlags, StatxFlags};
use atomos_syscall_process::Errno;

/// Why a file was not opened past the page cache, or how it is aligned
/// is not known.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel refused a call, named, that says or changes how the file
    /// is read and written.
    #[error("{call}")]
    Refused {
        /// The call, and what it was for.
        call: &'static str,
        /// What the kernel said.
        #[source]
        source: Errno,
    },
    /// A device that could not be opened past the page cache.
    #[error(
        "cannot read or write {} past the page cache, and nothing has been read or written",
        at.display()
    )]
    Device {
        /// The device.
        at: std::path::PathBuf,
        /// Why.
        #[source]
        source: Box<Error>,
    },
    /// A device the kernel takes no I/O past its cache on.
    #[error(
        "the kernel takes no I/O past its page cache on {}, or says no alignment for it \
         (statx, STATX_DIOALIGN; ioctl, BLKSSZGET), and its cache may hold what is no longer \
         on it: nothing has been read or written",
        at.display()
    )]
    Uncached {
        /// The device.
        at: std::path::PathBuf,
    },
}

/// The call `call` refused, as [`Error::Refused`].
fn refused(call: &'static str) -> impl FnOnce(Errno) -> Error {
    move |source| Error::Refused { call, source }
}

/// The most it reads or writes at once, before it is rounded up to the
/// alignment.
const STRETCH: u64 = 4 << 20;

/// How I/O on a file must be aligned: the place on it and the length, and
/// the memory. Both are powers of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alignment {
    offset: u64,
    memory: usize,
}

impl Alignment {
    /// Through the page cache: any place, any length, any memory.
    pub const CACHED: Self = Self {
        offset: 1,
        memory: 1,
    };

    /// What the kernel says of I/O past its page cache on `file`: what
    /// `statx` says with `STATX_DIOALIGN`, and for a block device of a
    /// kernel that does not say it -- before Linux 6.1 -- the block
    /// layer's own rule ([`Self::of_a_block_device`]).
    fn said_for(file: &File) -> Result<Option<Self>, Error> {
        let found = atomos_syscall::fs::statx(
            file,
            "",
            AtFlags::EMPTY_PATH,
            StatxFlags::DIOALIGN | StatxFlags::TYPE,
        )
        .map_err(refused(
            "asking the kernel how I/O past its page cache is aligned (statx, STATX_DIOALIGN)",
        ))?;
        if let Some(said) = Self::reported(
            found.stx_mask,
            found.stx_dio_offset_align,
            found.stx_dio_mem_align,
        ) {
            return Ok(Some(said));
        }
        Self::of_a_block_device(found.stx_mode, || atomos_syscall::fs::ioctl_blksszget(file))
    }

    /// For a block device -- as `mode` says -- the rule the block layer
    /// holds I/O past its cache to, which `statx` says from Linux 6.1 on:
    /// the place and the length to the device's logical block, as the
    /// kernel says it (`block`, `BLKSSZGET`), and the memory to a page or
    /// to the logical block, the larger -- what kernels before 6.0 asked of
    /// memory, and above every DMA alignment a queue keeps. Nothing for any
    /// other file, of which nothing is assumed.
    fn of_a_block_device(
        mode: u16,
        block: impl FnOnce() -> Result<u32, Errno>,
    ) -> Result<Option<Self>, Error> {
        if atomos_syscall::fs::FileType::from_raw_mode(u32::from(mode))
            != atomos_syscall::fs::FileType::BlockDevice
        {
            return Ok(None);
        }
        let block = block().map_err(refused(
            "asking the kernel the device's logical block size (ioctl, BLKSSZGET)",
        ))?;
        let page = atomos_syscall::system::page_size().map_err(refused(
            "asking the C library the size of a page of memory (sysconf, _SC_PAGESIZE)",
        ))?;
        let page = u32::try_from(page).unwrap_or(u32::MAX);
        Ok(Self::reported(
            StatxFlags::DIOALIGN.bits(),
            block,
            page.max(block),
        ))
    }

    /// The alignment a `statx` answer with `mask` reports, `offset` and
    /// `memory`: nothing where it does not report one, or reports a zero --
    /// the kernel's word for a file that takes no I/O past the cache -- or a
    /// number no power of two, which no kernel says and no alignment is.
    #[must_use]
    pub fn reported(mask: u32, offset: u32, memory: u32) -> Option<Self> {
        if mask & StatxFlags::DIOALIGN.bits() == 0
            || !offset.is_power_of_two()
            || !memory.is_power_of_two()
        {
            return None;
        }
        Some(Self {
            offset: u64::from(offset),
            memory: usize::try_from(memory).ok()?,
        })
    }

    /// What the memory is aligned to.
    #[must_use]
    pub const fn memory(self) -> usize {
        self.memory
    }

    /// Whether `bytes`, at `at`, may be read or written so.
    #[must_use]
    pub fn admits(self, bytes: &[u8], at: u64) -> bool {
        at.is_multiple_of(self.offset)
            && (bytes.len() as u64).is_multiple_of(self.offset)
            && bytes.as_ptr().addr() & (self.memory - 1) == 0
    }
}

/// How `file` is opened, as the kernel says.
fn opened_as(file: &File) -> Result<OFlags, Error> {
    atomos_syscall::fs::fcntl_getfl(file).map_err(refused(
        "asking the kernel how the file is opened (fcntl, F_GETFL)",
    ))
}

/// `file` read and written past the page cache, where the kernel takes that
/// for it and says how it must be aligned: that alignment. Otherwise `file`
/// as it was, and nothing -- a filesystem that takes no `O_DIRECT`, or says
/// no alignment for it.
///
/// # Errors
///
/// Where the kernel refuses to say how `file` is opened or aligned, or to
/// change how it is opened: each named by its call.
pub fn past_the_cache(file: &File) -> Result<Option<Alignment>, Error> {
    let flags = opened_as(file)?;
    match atomos_syscall::fs::fcntl_setfl(file, flags | OFlags::DIRECT) {
        Err(atomos_syscall_process::Errno::INVAL) => return Ok(None),
        set => set.map_err(refused(
            "opening the file past the page cache (fcntl, F_SETFL, O_DIRECT)",
        ))?,
    }
    let alignment = Alignment::said_for(file);
    if !matches!(alignment, Ok(Some(_))) {
        atomos_syscall::fs::fcntl_setfl(file, flags).map_err(refused(
            "opening the file through the page cache again (fcntl, F_SETFL)",
        ))?;
    }
    alignment
}

/// `file`, the disk or partition at `at`, read and written past the page
/// cache where `device` says it is a block device, and how that is aligned
/// -- the one way `atomos install`, `atomos installer write` and `atomos
/// install --beside` open a device so. A device's own page cache is never trusted: a mounted
/// partition beside it keeps the whole disk's from ever being thrown away,
/// and the progress of a write through it is memory's. A file that stands
/// for a disk shares one cache with every reader of it, and is read and
/// written through it, aligned to nothing.
///
/// # Errors
///
/// Where the kernel refuses to say how the device is opened or aligned, or
/// takes no I/O past its cache on it -- refused rather than read or written
/// through it.
pub fn device_past_the_cache(file: &File, device: bool, at: &Path) -> Result<Alignment, Error> {
    if !device {
        return Ok(Alignment::CACHED);
    }
    past_the_cache(file)
        .map_err(|source| Error::Device {
            at: at.to_path_buf(),
            source: Box::new(source),
        })?
        .ok_or_else(|| Error::Uncached {
            at: at.to_path_buf(),
        })
}

/// Memory of `length` bytes aligned to `memory`, a power of two: the
/// storage, and where in it the aligned bytes start -- counted from the
/// address itself, which `align_offset` is allowed not to.
#[must_use]
pub fn aligned(length: usize, memory: usize) -> (Vec<u8>, usize) {
    let storage = vec![0u8; length + memory];
    let from = storage.as_ptr().addr().wrapping_neg() & (memory - 1);
    (storage, from)
}

/// What a disk is read and written through, at a place on it: a file -- and
/// in a test one that holds every request to its alignment, as the kernel
/// holds them past its cache.
pub trait Positioned {
    /// `bytes` read whole from `at`.
    ///
    /// # Errors
    ///
    /// Where the read fails or ends short.
    fn read_exact_at(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error>;

    /// `bytes` written whole at `at`.
    ///
    /// # Errors
    ///
    /// Where the write fails.
    fn write_all_at(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error>;

    /// What was written, on the disk.
    ///
    /// # Errors
    ///
    /// Where the disk does not take it.
    fn sync_data(&self) -> Result<(), std::io::Error>;
}

impl Positioned for File {
    fn read_exact_at(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        FileExt::read_exact_at(self, bytes, at)
    }

    fn write_all_at(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        FileExt::write_all_at(self, bytes, at)
    }

    fn sync_data(&self) -> Result<(), std::io::Error> {
        File::sync_data(self)
    }
}

/// The disk `file` is, read and written in whole blocks as its alignment
/// asks.
#[derive(Debug)]
pub struct Direct<'f, F: Positioned = File> {
    file: &'f F,
    alignment: Alignment,
}

impl<'f> Direct<'f> {
    /// Over `file`, aligned as [`device_past_the_cache`] found it.
    #[must_use]
    pub const fn new(file: &'f File, alignment: Alignment) -> Self {
        Self { file, alignment }
    }
}

/// The whole blocks of `offset` bytes that `length` bytes at `at` lie in --
/// none for no bytes -- in stretches of at most [`STRETCH`] rounded up to a
/// block: where each starts and how long it is.
fn spans(at: u64, length: usize, offset: u64) -> impl Iterator<Item = (u64, u64)> {
    let stretch = STRETCH.next_multiple_of(offset);
    let first = at / offset * offset;
    let end = if length == 0 {
        first
    } else {
        (at + length as u64).next_multiple_of(offset)
    };
    (0..(end - first).div_ceil(stretch)).map(move |index| {
        let from = first + index * stretch;
        (from, stretch.min(end - from))
    })
}

/// Where the bytes at `at` of `length` and a stretch of `stretch` bytes
/// from `from` overlap: where in the stretch, where in the bytes, and how
/// many.
fn overlap(at: u64, length: usize, (from, stretch): (u64, u64)) -> (usize, usize, usize) {
    let start = at.max(from);
    let end = (at + length as u64).min(from + stretch);
    let within = usize::try_from(start - from).unwrap_or(0);
    let offset = usize::try_from(start - at).unwrap_or(0);
    (within, offset, usize::try_from(end - start).unwrap_or(0))
}

impl<F: Positioned> Source for Direct<'_, F> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        for span in spans(at, bytes.len(), self.alignment.offset) {
            let length = usize::try_from(span.1).unwrap_or(usize::MAX);
            let (mut storage, start) = aligned(length, self.alignment.memory);
            let buffer = &mut storage[start..start + length];
            self.file.read_exact_at(buffer, span.0)?;
            let (within, offset, count) = overlap(at, bytes.len(), span);
            bytes[offset..offset + count].copy_from_slice(&buffer[within..within + count]);
        }
        Ok(())
    }
}

impl<F: Positioned> Medium for Direct<'_, F> {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        for span in spans(at, bytes.len(), self.alignment.offset) {
            let length = usize::try_from(span.1).unwrap_or(usize::MAX);
            let (mut storage, start) = aligned(length, self.alignment.memory);
            let buffer = &mut storage[start..start + length];
            let (within, offset, count) = overlap(at, bytes.len(), span);
            // A block the bytes cover only in part keeps the rest of it.
            if count < length {
                self.file.read_exact_at(buffer, span.0)?;
            }
            buffer[within..within + count].copy_from_slice(&bytes[offset..offset + count]);
            self.file.write_all_at(buffer, span.0)?;
        }
        Ok(())
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs::File;
    use std::path::{Path, PathBuf};

    use atomos_fat::medium::{Medium as _, Source as _};
    use atomos_syscall::fs::{OFlags, StatxFlags};

    use super::{
        Alignment, Direct, Positioned, STRETCH, aligned, device_past_the_cache, overlap,
        past_the_cache, spans,
    };

    /// A file read and written through the cache, every request held to an
    /// alignment as the kernel holds one past it -- refused, `EINVAL`, where
    /// it is out of line -- and counted.
    #[derive(Debug)]
    struct Held<'f> {
        file: &'f File,
        alignment: Alignment,
        reads: Cell<usize>,
        writes: Cell<usize>,
    }

    impl Held<'_> {
        fn admitted(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
            if self.alignment.admits(bytes, at) {
                return Ok(());
            }
            Err(std::io::Error::from_raw_os_error(
                atomos_syscall_process::Errno::INVAL.raw_os_error(),
            ))
        }
    }

    impl Positioned for Held<'_> {
        fn read_exact_at(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
            self.admitted(bytes, at)?;
            self.reads.set(self.reads.get() + 1);
            self.file.read_exact_at(bytes, at)
        }

        fn write_all_at(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
            self.admitted(bytes, at)?;
            self.writes.set(self.writes.get() + 1);
            self.file.write_all_at(bytes, at)
        }

        fn sync_data(&self) -> Result<(), std::io::Error> {
            self.file.sync_data()
        }
    }

    /// How long a disk of the tests is: past one stretch, and a whole
    /// number of blocks of every alignment a disk of 6.12 has.
    const LENGTH: usize = 4 << 20 | 8192;

    /// The disk's bytes as they were made: each its position's low byte.
    fn made() -> Vec<u8> {
        (0..LENGTH).map(|at| at.to_le_bytes()[0]).collect()
    }

    /// A disk made in `directory`, opened to be read and written.
    fn a_disk(directory: &Path) -> File {
        let path = directory.join("disk.raw");
        std::fs::write(&path, made()).expect("written");
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("opened")
    }

    /// A directory under the workspace's build directory: a filesystem of
    /// a disk, as the system's temporary one often is not -- tmpfs, which
    /// names no alignment, on Debian since 13.
    fn on_a_disk() -> tempfile::TempDir {
        let devices = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/devices");
        std::fs::create_dir_all(&devices).expect("made");
        tempfile::tempdir_in(devices).expect("a directory of the test's own")
    }

    fn direct(file: &File) -> bool {
        atomos_syscall::fs::fcntl_getfl(file)
            .expect("its flags")
            .contains(OFlags::DIRECT)
    }

    /// `disk` read and written where a request is aligned to nothing, to
    /// blocks of 512 and of 4096, and across stretches; every byte read back
    /// where it belongs, and a block written whole kept whole.
    fn read_and_written<F: Positioned>(disk: &Direct<'_, F>, file: &File) {
        let mut expected = made();
        let mut read = [0u8; 10];
        disk.load(&mut read, 1000).expect("read");
        assert_eq!(read, [232, 233, 234, 235, 236, 237, 238, 239, 240, 241]);
        // Across a block of 512 and one of 4096, near a stretch's end, and
        // over two stretches, a block met only in part at either end.
        let across = vec![0xDD; usize::try_from(STRETCH).expect("small") + 1000];
        for (at, bytes) in [
            (510, &b"abc"[..]),
            (4094, &b"defg"[..]),
            (STRETCH - 3, &[0xEE; 9][..]),
            (700, &across[..]),
        ] {
            disk.store(bytes, at).expect("written");
            let at = usize::try_from(at).expect("small");
            expected[at..at + bytes.len()].copy_from_slice(bytes);
        }
        // Nothing, nowhere.
        disk.store(&[], 1001).expect("nothing written");
        disk.load(&mut [], 1001).expect("nothing read");
        // A whole block, of the largest alignment a disk has.
        disk.store(&[7; 4096], 8192).expect("written");
        expected[8192..12288].fill(7);
        let mut whole = vec![0u8; LENGTH];
        disk.load(&mut whole, 0).expect("read");
        assert!(whole == expected, "every byte where it belongs");
        let (mut storage, start) = aligned(4096, 4096);
        file.read_exact_at(&mut storage[start..start + 4096], 8192)
            .expect("read");
        assert_eq!(&storage[start..start + 4096], &[7; 4096]);
        // Past the end, said -- and a block written only in part there, as
        // it is read whole first.
        assert!(disk.load(&mut [0u8; 4], LENGTH as u64 + 4096).is_err());
        if disk.alignment.offset > 4 {
            assert!(disk.store(&[1; 4], LENGTH as u64 + 4096).is_err());
        }
        disk.settled().expect("settled");
    }

    #[test]
    fn an_alignment_is_what_the_kernel_reports_and_nothing_it_does_not() {
        let reports = StatxFlags::DIOALIGN.bits();
        let reported = Alignment::reported(reports, 4096, 512).expect("reported");
        assert_eq!((reported.offset, reported.memory()), (4096, 512));
        let disk = Alignment::reported(reports | StatxFlags::TYPE.bits(), 512, 4);
        assert_eq!(
            disk.map(|found| (found.offset, found.memory())),
            Some((512, 4))
        );
        // Not asked for, or not known to the filesystem.
        assert_eq!(Alignment::reported(0, 4096, 512), None);
        // Zeroes: a file that takes no I/O past the cache.
        assert_eq!(Alignment::reported(reports, 0, 0), None);
        assert_eq!(Alignment::reported(reports, 512, 0), None);
        // No power of two, which no alignment is.
        assert_eq!(Alignment::reported(reports, 1536, 512), None);
        assert_eq!(Alignment::reported(reports, 4096, 24), None);
    }

    #[test]
    fn an_alignment_admits_a_request_aligned_in_place_length_and_memory() {
        let alignment = Alignment::reported(StatxFlags::DIOALIGN.bits(), 4096, 512).expect("one");
        let (storage, start) = aligned(8193, 512);
        let bytes = &storage[start..start + 8192];
        assert!(alignment.admits(bytes, 0));
        assert!(alignment.admits(bytes, 4096));
        // The place, the length and the memory, each alone out of line.
        assert!(!alignment.admits(bytes, 512));
        assert!(!alignment.admits(&bytes[..4095], 0));
        assert!(!alignment.admits(&storage[start + 1..=start + 4096], 0));
        // Through the cache, anything.
        assert!(Alignment::CACHED.admits(&storage[start + 1..start + 4], 3));
    }

    #[test]
    fn a_disk_is_read_and_written_in_whole_blocks_of_its_own_alignment() {
        // Each alignment a disk has, over a file read through the cache that
        // holds every request to it as the kernel would past the cache.
        let directory = tempfile::tempdir().expect("a directory");
        for (offset, memory) in [(1, 1), (512, 4), (512, 512), (4096, 512), (4096, 4096)] {
            let file = a_disk(directory.path());
            let alignment = Alignment { offset, memory };
            let held = Held {
                file: &file,
                alignment,
                reads: Cell::new(0),
                writes: Cell::new(0),
            };
            let disk = Direct {
                file: &held,
                alignment,
            };
            read_and_written(&disk, &file);
            assert!(format!("{disk:?}").starts_with("Direct"));
            // A whole block is written as it is, with nothing read first; a
            // block met in part is read whole first.
            let (reads, writes) = (held.reads.get(), held.writes.get());
            disk.store(&[9; 4096], 4096).expect("written");
            assert_eq!((held.reads.get(), held.writes.get()), (reads, writes + 1));
            disk.store(&[9; 3], 4097).expect("written");
            let partly = usize::from(offset > 1);
            assert_eq!(
                (held.reads.get(), held.writes.get()),
                (reads + partly, writes + 2)
            );
            // And a request the alignment does not admit is refused by it,
            // as the kernel refuses one.
            if offset > 1 {
                let refused = held.read_exact_at(&mut [0; 3], 1).expect_err("refused");
                assert_eq!(
                    refused.raw_os_error(),
                    Some(atomos_syscall_process::Errno::INVAL.raw_os_error())
                );
            }
        }
        assert_eq!(spans(510, 0, 512).count(), 0, "nothing, in no block");
    }

    #[test]
    fn a_file_opened_past_the_cache_is_aligned_as_its_filesystem_says_or_refused() {
        // The system's temporary directory and the build directory: on the
        // build machines tmpfs, which says no alignment, and XFS, which does
        // -- of 512-byte sectors on the gates' machines, of 4096 on the
        // release lane's, where the 512 of old was refused (EINVAL).
        let disk = on_a_disk();
        let temporary = tempfile::tempdir().expect("a directory");
        for directory in [disk.path(), temporary.path()] {
            let file = a_disk(directory);
            if let Some(alignment) = past_the_cache(&file).expect("asked") {
                assert!(direct(&file), "{}", directory.display());
                // Within the blocks the requests are laid out by.
                assert!(alignment.offset <= 4096 && alignment.memory() <= 4096);
                read_and_written(&Direct::new(&file, alignment), &file);
                assert_eq!(
                    device_past_the_cache(&file, true, directory).expect("past it already"),
                    alignment
                );
            } else {
                assert!(!direct(&file), "{}", directory.display());
                let refused = device_past_the_cache(&file, true, directory).expect_err("refused");
                let said = atomos_error::said(&refused);
                assert!(said.contains("says no alignment"), "{said}");
                assert!(!direct(&file));
            }
        }
    }

    #[test]
    fn a_file_read_through_the_cache_is_aligned_to_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = a_disk(directory.path());
        let alignment = device_past_the_cache(&file, false, directory.path()).expect("as it is");
        assert_eq!(alignment, Alignment::CACHED);
        assert!(!direct(&file));
        read_and_written(&Direct::new(&file, alignment), &file);
    }

    #[test]
    fn what_takes_no_direct_io_or_names_no_alignment_is_left_to_the_cache_or_refused() {
        // A pipe takes O_DIRECT, as packets, and says no alignment for it.
        let (_reading, writing) = std::io::pipe().expect("a pipe");
        let writing = File::from(std::os::fd::OwnedFd::from(writing));
        assert_eq!(past_the_cache(&writing).expect("asked"), None);
        assert!(!direct(&writing), "given back");
        let refused =
            device_past_the_cache(&writing, true, Path::new("/dev/pipe")).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains("says no alignment"), "{said}");
        assert!(said.contains("nothing has been read or written"), "{said}");
        assert!(said.contains("on /dev/pipe,"), "{said}");
        // A file of the kernel's own takes no O_DIRECT at all (EINVAL).
        let status = File::open("/proc/self/status").expect("opened");
        assert_eq!(past_the_cache(&status).expect("asked"), None);
        assert!(!direct(&status));
    }

    #[test]
    fn a_device_the_kernel_will_not_open_past_the_cache_is_said_by_its_call() {
        // A descriptor of a path alone (O_PATH): its flags are said, and
        // changing them is refused (EBADF) -- not EINVAL, a file that takes
        // no I/O past the cache.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("device");
        std::fs::write(&path, [0u8; 512]).expect("written");
        let only = atomos_syscall::fs::open(
            &path,
            OFlags::PATH | OFlags::CLOEXEC,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("a path");
        let refused = device_past_the_cache(&File::from(only), true, Path::new("/dev/sdx"))
            .expect_err("EBADF");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "cannot read or write /dev/sdx past the page cache, and nothing has been read or \
                 written: opening the file past the page cache (fcntl, F_SETFL, O_DIRECT): "
            ),
            "{said}"
        );
        let mut deepest: &dyn std::error::Error = &refused;
        while let Some(beneath) = deepest.source() {
            deepest = beneath;
        }
        assert_eq!(
            deepest
                .downcast_ref::<atomos_syscall_process::Errno>()
                .copied(),
            Some(atomos_syscall_process::Errno::BADF),
            "{said}"
        );
    }

    #[test]
    fn a_block_device_s_alignment_is_the_block_layer_s_where_statx_does_not_say_it() {
        let page = atomos_syscall::system::page_size().expect("a page size");
        let device =
            u16::try_from(atomos_syscall::fs::FileType::BlockDevice.as_raw_mode()).expect("a mode");
        let regular =
            u16::try_from(atomos_syscall::fs::FileType::RegularFile.as_raw_mode()).expect("a mode");
        // The place and the length to the logical block; the memory to a
        // page, or to a block larger than a page.
        for (block, memory) in [(512, page), (4096, page.max(4096)), (65536, 65536)] {
            let said = Alignment::of_a_block_device(device, || Ok(block))
                .expect("asked")
                .expect("a block device");
            assert_eq!((said.offset, said.memory()), (u64::from(block), memory));
        }
        // A block the kernel says is no power of two is none.
        assert_eq!(
            Alignment::of_a_block_device(device, || Ok(1536)).expect("asked"),
            None
        );
        // Any other file: nothing assumed, nor asked.
        assert_eq!(
            Alignment::of_a_block_device(regular, || panic!("not asked")).expect("asked"),
            None
        );
        // A device whose block the kernel does not say: said, by its call.
        let refused =
            Alignment::of_a_block_device(device, || Err(atomos_syscall_process::Errno::NOTTY))
                .expect_err("unsaid");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "asking the kernel the device's logical block size (ioctl, BLKSSZGET): "
            ),
            "{said}"
        );
    }

    #[test]
    fn memory_is_aligned_as_asked() {
        for memory in [1, 4, 512, 4096, 65536] {
            let (storage, from) = aligned(100, memory);
            assert_eq!(storage[from..].as_ptr().addr() % memory, 0);
            assert!(from < memory && storage.len() >= from + 100);
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_request_is_widened_to_whole_aligned_blocks_that_hold_it(
            shift in 0u32..25,
            at in 0u64..(64 << 20),
            length in 0usize..(9 << 20),
        ) {
            let offset = 1u64 << shift;
            let end = at + length as u64;
            let mut next = at / offset * offset;
            let mut covered = 0;
            for span in spans(at, length, offset) {
                // Whole blocks, one after another, none longer than a
                // stretch rounded up to a block.
                proptest::prop_assert_eq!(span.0, next);
                proptest::prop_assert!(span.0.is_multiple_of(offset));
                proptest::prop_assert!(span.1.is_multiple_of(offset) && span.1 > 0);
                proptest::prop_assert!(span.1 <= STRETCH.next_multiple_of(offset));
                next = span.0 + span.1;
                // And the bytes of the request in it, in order.
                let (within, from, count) = overlap(at, length, span);
                proptest::prop_assert_eq!(from, covered);
                proptest::prop_assert!(within as u64 + count as u64 <= span.1);
                proptest::prop_assert_eq!(span.0 + within as u64, at + from as u64);
                covered += count;
            }
            proptest::prop_assert_eq!(covered, length);
            // Nothing past the last block that holds the request.
            if length > 0 {
                proptest::prop_assert!(next >= end && next - end < offset);
            } else {
                proptest::prop_assert_eq!(next, at / offset * offset);
            }
        }
    }
}
