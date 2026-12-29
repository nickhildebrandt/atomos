// SPDX-License-Identifier: Apache-2.0

//! What a journal file is read from: a file journald writes, read where it
//! lies, or bytes a test or a fuzzer hands over -- one reader for both.

use std::io;
use std::os::unix::fs::FileExt;

/// Bytes read at an offset, and how many there are.
pub trait Source {
    /// How many bytes there are now.
    ///
    /// # Errors
    ///
    /// Where that cannot be asked.
    fn length(&self) -> Result<u64, io::Error>;

    /// Bytes at `offset` into `buffer`: how many were read, nought at the
    /// end.
    ///
    /// # Errors
    ///
    /// Where they cannot be read.
    fn read_at(&self, buffer: &mut [u8], offset: u64) -> Result<usize, io::Error>;
}

impl Source for std::fs::File {
    fn length(&self) -> Result<u64, io::Error> {
        Ok(self.metadata()?.len())
    }

    fn read_at(&self, buffer: &mut [u8], offset: u64) -> Result<usize, io::Error> {
        FileExt::read_at(self, buffer, offset)
    }
}

impl Source for &[u8] {
    fn length(&self) -> Result<u64, io::Error> {
        Ok(self.len() as u64)
    }

    fn read_at(&self, buffer: &mut [u8], offset: u64) -> Result<usize, io::Error> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.len());
        let held = buffer.len().min(self.len() - start);
        buffer[..held].copy_from_slice(&self[start..start + held]);
        Ok(held)
    }
}

#[cfg(test)]
mod tests {
    use super::Source;

    #[test]
    fn bytes_are_read_where_they_are_and_nought_past_their_end() {
        let bytes: &[u8] = b"journal";
        assert_eq!(Source::length(&bytes).expect("a length"), 7);
        let mut buffer = [0u8; 4];
        assert_eq!(Source::read_at(&bytes, &mut buffer, 2).expect("read"), 4);
        assert_eq!(&buffer, b"urna");
        // Fewer where the bytes end first, none at their end or beyond it,
        // however far.
        assert_eq!(Source::read_at(&bytes, &mut buffer, 5).expect("read"), 2);
        assert_eq!(&buffer[..2], b"al");
        for offset in [7, 8, u64::MAX] {
            assert_eq!(
                Source::read_at(&bytes, &mut buffer, offset).expect("read"),
                0
            );
        }
    }

    #[test]
    fn a_file_is_read_where_it_lies_and_says_its_length() {
        let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let path = directory.path().join("a.journal");
        std::fs::write(&path, b"journal").expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        assert_eq!(Source::length(&file).expect("a length"), 7);
        let mut buffer = [0u8; 3];
        assert_eq!(Source::read_at(&file, &mut buffer, 4).expect("read"), 3);
        assert_eq!(&buffer, b"nal");
        assert_eq!(Source::read_at(&file, &mut buffer, 7).expect("read"), 0);
    }
}
