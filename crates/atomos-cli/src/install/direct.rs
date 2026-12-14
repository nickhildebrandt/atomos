// SPDX-License-Identifier: Apache-2.0

//! A disk read and written past the kernel's page cache, for what an
//! installation beside another system reads and changes in place: the
//! partition table, the slots and the shared ESP.
//!
//! The kernel keeps a page cache of its own for a whole disk's device and
//! for each partition's. What another system, or a mount of the ESP's
//! partition, changed reaches the disk and that partition's cache -- never
//! the whole disk's, which a mounted partition beside it keeps open, and so
//! never thrown away: a file deleted through the mount would be read back
//! from it, and written back. So a device is opened with `O_DIRECT`, and
//! every read and write is of whole sectors from memory aligned to a page,
//! read whole first where a write covers a sector only in part.

use std::fs::File;
use std::os::unix::fs::FileExt as _;

use anyhow::{Context as _, Result};
use atomos_init::esp::medium::Medium;

/// What a direct read or write is counted in: a sector, the disks this
/// writes having sectors of 512 bytes.
const SECTOR: u64 = 512;

/// What its memory is aligned to: a page, which every device takes.
const ALIGNED: usize = 4096;

/// The most it reads or writes at once.
const STRETCH: u64 = 4 << 20;

/// The disk `file` is, read and written in whole sectors.
#[derive(Debug)]
pub(super) struct Direct<'f> {
    file: &'f File,
}

impl<'f> Direct<'f> {
    /// Over `file`, opened with `O_DIRECT` where it is a device.
    pub(super) fn over(file: &'f File) -> Self {
        Self { file }
    }
}

/// `O_DIRECT` set on `file` where `device` says it is a block device; a file
/// that stands for a disk shares one cache with every reader of it, and is
/// read through it.
///
/// # Errors
///
/// Where the kernel refuses it.
pub(super) fn past_the_cache(file: &File, device: bool) -> Result<()> {
    use rustix::fs::OFlags;
    let flags = rustix::fs::fcntl_getfl(file).context("reading how the disk is opened")?;
    let wanted = if device {
        flags | OFlags::DIRECT
    } else {
        flags
    };
    rustix::fs::fcntl_setfl(file, wanted).context("opening the disk past the page cache")
}

/// Memory of `length` bytes aligned to [`ALIGNED`], as `O_DIRECT` asks: the
/// storage, and where in it the aligned bytes start.
fn aligned(length: usize) -> (Vec<u8>, usize) {
    let storage = vec![0u8; length + ALIGNED];
    let from = storage.as_ptr().align_offset(ALIGNED);
    (storage, from)
}

/// The whole sectors `length` bytes at `at` lie in, in stretches of at most
/// [`STRETCH`]: where each starts and how long it is.
fn sectors(at: u64, length: usize) -> impl Iterator<Item = (u64, u64)> {
    let first = at / SECTOR * SECTOR;
    let end = (at + length as u64).div_ceil(SECTOR) * SECTOR;
    (0..(end - first).div_ceil(STRETCH)).map(move |index| {
        let from = first + index * STRETCH;
        (from, STRETCH.min(end - from))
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

impl Medium for Direct<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
        for span in sectors(at, bytes.len()) {
            let length = usize::try_from(span.1).unwrap_or(usize::MAX);
            let (mut storage, start) = aligned(length);
            let buffer = &mut storage[start..start + length];
            self.file.read_exact_at(buffer, span.0)?;
            let (within, offset, count) = overlap(at, bytes.len(), span);
            bytes[offset..offset + count].copy_from_slice(&buffer[within..within + count]);
        }
        Ok(())
    }

    fn store(&self, bytes: &[u8], at: u64) -> std::io::Result<()> {
        for span in sectors(at, bytes.len()) {
            let length = usize::try_from(span.1).unwrap_or(usize::MAX);
            let (mut storage, start) = aligned(length);
            let buffer = &mut storage[start..start + length];
            let (within, offset, count) = overlap(at, bytes.len(), span);
            // A sector the bytes cover only in part keeps the rest of it.
            if count < length {
                self.file.read_exact_at(buffer, span.0)?;
            }
            buffer[within..within + count].copy_from_slice(&bytes[offset..offset + count]);
            self.file.write_all_at(buffer, span.0)?;
        }
        Ok(())
    }

    fn settled(&self) -> std::io::Result<()> {
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use atomos_init::esp::medium::Medium;

    use super::{Direct, STRETCH, aligned, past_the_cache};

    /// A file of `length` bytes, each its position's low byte, opened past
    /// the cache as a device is.
    fn a_disk(directory: &std::path::Path, length: usize) -> std::fs::File {
        let path = directory.join("disk.raw");
        let bytes: Vec<u8> = (0..length).map(|at| at.to_le_bytes()[0]).collect();
        std::fs::write(&path, bytes).expect("written");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("opened");
        past_the_cache(&file, true).expect("past the cache");
        file
    }

    #[test]
    fn a_device_is_read_and_written_in_whole_sectors_past_the_cache() {
        let directory = tempfile::tempdir().expect("a directory");
        let length = usize::try_from(STRETCH).expect("small") + 8192;
        let file = a_disk(directory.path(), length);
        let flags = rustix::fs::fcntl_getfl(&file).expect("its flags");
        assert!(flags.contains(rustix::fs::OFlags::DIRECT), "{flags:?}");
        let disk = Direct::over(&file);
        // Within one sector, across two, and across a stretch's end.
        let mut read = [0u8; 10];
        disk.load(&mut read, 1000).expect("read");
        assert_eq!(read, [232, 233, 234, 235, 236, 237, 238, 239, 240, 241]);
        disk.store(b"abc", 510).expect("written");
        let at = STRETCH - 3;
        disk.store(&[0xEE; 9], at).expect("written");
        let mut whole = vec![0u8; length];
        disk.load(&mut whole, 0).expect("read");
        assert_eq!(&whole[509..514], &[253, b'a', b'b', b'c', 1]);
        let at = usize::try_from(at).expect("small");
        assert_eq!(
            &whole[at - 1..at + 10],
            &[252, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 6]
        );
        // A whole sector written as it is, with nothing read first.
        disk.store(&[7; 512], 4096).expect("written");
        let mut sector = [0u8; 512];
        file.read_exact_at(&mut sector, 4096).expect("read");
        assert_eq!(sector, [7; 512]);
        // Past the end, said.
        assert!(disk.load(&mut [0u8; 4], length as u64 + 4096).is_err());
        assert!(disk.store(&[1; 4], length as u64 + 4096).is_err());
        assert!(format!("{disk:?}").starts_with("Direct"));
    }

    #[test]
    fn a_file_is_read_through_the_cache_it_shares_and_memory_is_aligned_to_a_page() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        std::fs::write(&path, [0u8; 4096]).expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        past_the_cache(&file, false).expect("as it is");
        let flags = rustix::fs::fcntl_getfl(&file).expect("its flags");
        assert!(!flags.contains(rustix::fs::OFlags::DIRECT), "{flags:?}");
        let (storage, from) = aligned(100);
        assert_eq!(storage[from..].as_ptr().align_offset(4096), 0);
        assert!(storage.len() >= from + 100);
    }
}
