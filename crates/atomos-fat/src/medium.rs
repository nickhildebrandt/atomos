// SPDX-License-Identifier: Apache-2.0

//! What a FAT volume is read from and written to: a disk, a partition, a
//! file, or a trial of one, by position.
//!
//! Two traits, so that what only reads takes only the half that reads: the
//! reader ([`crate::read`]) and the check ([`crate::check`]) take a
//! [`Source`], which has no way to write, and are read-only by their type;
//! the editor ([`crate::edit`]) takes a [`Medium`], a [`Source`] that is
//! written too. A file or a device is both, by its descriptor (`pread(2)`,
//! `pwrite(2)`, `fdatasync(2)`): what the installer's trials
//! (`atomos_image::medium`), atomos Setup's direct writer and PID 1 hand on.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt as _;

/// A disk read by position.
pub trait Source {
    /// `bytes` filled from what the disk holds at byte `at`.
    ///
    /// # Errors
    ///
    /// What the disk said.
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error>;
}

/// A disk read and written by position.
pub trait Medium: Source {
    /// `bytes` written onto the disk at byte `at`.
    ///
    /// # Errors
    ///
    /// What the disk said.
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error>;

    /// Everything stored so far on the disk itself, past every cache, before
    /// anything stored after: what puts one write before another where a
    /// power cut between them would otherwise leave the later one alone.
    ///
    /// # Errors
    ///
    /// What the disk said.
    fn settled(&self) -> Result<(), std::io::Error>;
}

impl Source for File {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.read_exact_at(bytes, at)
    }
}

impl Medium for File {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.write_all_at(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.sync_data()
    }
}

/// Bytes in memory read as a disk: a volume a writer laid out, or one a
/// test or a fuzz target made. A read past their end is the error a file
/// gives, `UnexpectedEof`.
impl Source for [u8] {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        let from = usize::try_from(at).ok().filter(|from| *from <= self.len());
        let Some(held) = from.and_then(|from| self.get(from..from.checked_add(bytes.len())?))
        else {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        };
        bytes.copy_from_slice(held);
        Ok(())
    }
}

impl Source for Vec<u8> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.as_slice().load(bytes, at)
    }
}

/// How many bytes a block of a [`Memory`] holds.
const MEMORY_BLOCK: usize = 4_096;

/// A disk in memory, of a size fixed when it is made: the blocks written to
/// it, and noughts everywhere else. What a fresh volume is assembled in
/// before a byte of it reaches its disk ([`crate::transaction::fresh`]), and
/// what a test or a fuzz target lays a volume in: an ESP of a gibibyte with
/// a few files on it is held in their bytes alone.
///
/// A read or a write past its end is refused, as a disk refuses one: the
/// error a file gives at its end, `UnexpectedEof`, and a full disk's,
/// `StorageFull`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memory {
    bytes: u64,
    blocks: RefCell<BTreeMap<u64, Vec<u8>>>,
}

impl Memory {
    /// A disk of `bytes` noughts.
    #[must_use]
    pub fn new(bytes: u64) -> Self {
        Self {
            bytes,
            blocks: RefCell::new(BTreeMap::new()),
        }
    }

    /// How many bytes it has.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Every block written to it, by where it starts, in order: each
    /// 4096 bytes but the last, which ends with the disk.
    #[must_use]
    pub fn blocks(&self) -> Vec<(u64, Vec<u8>)> {
        self.blocks
            .borrow()
            .iter()
            .map(|(at, block)| {
                let length = usize::try_from(self.bytes - at)
                    .unwrap_or(usize::MAX)
                    .min(block.len());
                (*at, block[..length].to_vec())
            })
            .collect()
    }

    /// The end of `length` bytes from `at`, where it is within the disk.
    fn end(&self, at: u64, length: usize) -> Option<u64> {
        at.checked_add(length as u64)
            .filter(|end| *end <= self.bytes)
    }
}

impl Source for Memory {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        let end = self
            .end(at, bytes.len())
            .ok_or(std::io::ErrorKind::UnexpectedEof)?;
        bytes.fill(0);
        let first = at - at % MEMORY_BLOCK as u64;
        for (start, block) in self.blocks.borrow().range(first..end) {
            let (from, to) = (at.max(*start), end.min(start + MEMORY_BLOCK as u64));
            let into = usize::try_from(from - at).unwrap_or(usize::MAX);
            let within = usize::try_from(from - start).unwrap_or(usize::MAX);
            let count = usize::try_from(to - from).unwrap_or(0);
            bytes[into..into + count].copy_from_slice(&block[within..within + count]);
        }
        Ok(())
    }
}

impl Medium for Memory {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        let end = self
            .end(at, bytes.len())
            .ok_or(std::io::ErrorKind::StorageFull)?;
        let mut blocks = self.blocks.borrow_mut();
        let mut from = at;
        while from < end {
            let start = from - from % MEMORY_BLOCK as u64;
            let to = end.min(start + MEMORY_BLOCK as u64);
            let block = blocks.entry(start).or_insert_with(|| vec![0; MEMORY_BLOCK]);
            let within = usize::try_from(from - start).unwrap_or(usize::MAX);
            let taken = usize::try_from(from - at).unwrap_or(usize::MAX);
            let count = usize::try_from(to - from).unwrap_or(0);
            block[within..within + count].copy_from_slice(&bytes[taken..taken + count]);
            from = to;
        }
        Ok(())
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Medium as _, Memory, Source};

    /// Verifies: REQ-BOOT-195. Technique: boundary. Oracle: specification.
    #[test]
    fn a_disk_in_memory_reads_what_was_written_noughts_elsewhere_and_nothing_past_its_end() {
        let disk = Memory::new(10_000);
        assert_eq!(disk.bytes(), 10_000);
        // Across a block's end, and at the disk's last byte.
        disk.store(b"across", 4_093).expect("within");
        disk.store(b"!", 9_999).expect("the last byte");
        let mut read = [0xFFu8; 12];
        disk.load(&mut read, 4_090).expect("within");
        assert_eq!(&read, b"\0\0\0across\0\0\0");
        let mut last = [0u8; 1];
        disk.load(&mut last, 9_999).expect("the last byte");
        assert_eq!(&last, b"!");
        // The blocks written: the two the first write crossed, and the last,
        // which ends with the disk.
        let blocks = disk.blocks();
        let starts: Vec<u64> = blocks.iter().map(|(at, _)| *at).collect();
        assert_eq!(starts, [0, 4_096, 8_192]);
        assert_eq!(blocks[2].1.len(), 10_000 - 8_192);
        assert_eq!(blocks[1].1[..3], *b"oss");
        // Past its end, neither read nor written.
        let refused = disk.load(&mut [0u8; 2], 9_999).expect_err("past the end");
        assert_eq!(refused.kind(), std::io::ErrorKind::UnexpectedEof);
        let refused = disk.store(&[0u8; 2], 9_999).expect_err("past the end");
        assert_eq!(refused.kind(), std::io::ErrorKind::StorageFull);
        assert!(disk.load(&mut [0u8; 1], u64::MAX).is_err());
        assert!(disk.settled().is_ok());
        // A copy is the same disk, and goes its own way after.
        let copy = disk.clone();
        assert_eq!(copy, disk);
        copy.store(b"x", 0).expect("within");
        assert_ne!(copy, disk);
    }

    /// Verifies: REQ-BOOT-242. Technique: boundary. Oracle: specification.
    #[test]
    fn bytes_are_read_where_they_are_and_never_past_their_end() {
        let held = vec![1u8, 2, 3, 4];
        let mut two = [0u8; 2];
        held.load(&mut two, 1).expect("within");
        assert_eq!(two, [2, 3]);
        let mut none = [0u8; 0];
        held.load(&mut none, 4).expect("an empty read at the end");
        for (at, length) in [(3, 2), (5, 0), (u64::MAX, 1)] {
            let mut into = vec![0u8; length];
            let refused = held.load(&mut into, at).expect_err("past the end");
            assert_eq!(refused.kind(), std::io::ErrorKind::UnexpectedEof, "{at}");
        }
    }

    /// Verifies: REQ-BOOT-87. Technique: scenario. Oracle: relation.
    #[test]
    fn a_file_is_read_and_written_by_position_and_settled() {
        let file = tempfile::tempfile().expect("a file");
        file.store(b"volume", 3).expect("written");
        file.settled().expect("settled");
        let mut read = [0u8; 9];
        file.load(&mut read, 0).expect("read");
        assert_eq!(&read, b"\0\0\0volume");
        let mut past = [0u8; 1];
        assert!(file.load(&mut past, 9).is_err());
    }
}
