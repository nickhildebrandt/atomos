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

#[cfg(test)]
mod tests {
    use super::{Medium as _, Source};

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
        let file = atomos_syscall_process::temporary::unnamed_file().expect("a file");
        file.store(b"volume", 3).expect("written");
        file.settled().expect("settled");
        let mut read = [0u8; 9];
        file.load(&mut read, 0).expect("read");
        assert_eq!(&read, b"\0\0\0volume");
        let mut past = [0u8; 1];
        assert!(file.load(&mut past, 9).is_err());
    }
}
