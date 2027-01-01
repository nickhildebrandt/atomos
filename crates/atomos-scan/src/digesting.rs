// SPDX-License-Identifier: Apache-2.0

//! A running SHA-256 of bytes as they pass, bounded: of a publisher's
//! answer as it arrives, in the scan ([`crate::fetch`]), and of a kept
//! document as the feeds' reader reads it ([`crate::confined`]). Taking a
//! digest reads no byte for what it means.

use std::io::{Read, Write};

/// A running SHA-256 and count of what passed, refused past `most`.
pub(crate) struct Digesting {
    sha: atomos_cryptography::digest::Hashing,
    count: u64,
    most: u64,
}

impl Digesting {
    /// A digest of nothing yet, taking no more than `most` bytes.
    pub(crate) fn new(most: u64) -> Self {
        Self {
            sha: atomos_cryptography::digest::Hashing::content(),
            count: 0,
            most,
        }
    }

    /// What passed: its SHA-256 in lowercase hexadecimal, and how many
    /// bytes it was.
    pub(crate) fn finish(self) -> (String, u64) {
        (atomos_hexadecimal::encode(self.sha.finish()), self.count)
    }
}

impl Write for Digesting {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.count += bytes.len() as u64;
        if self.count > self.most {
            return Err(std::io::Error::other(format!(
                "it is larger than the {} bytes a feed may be",
                self.most
            )));
        }
        self.sha.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A reader that digests what it reads, bounded.
pub(crate) struct Hashing<R> {
    inner: R,
    digest: Digesting,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.digest.write_all(&buffer[..read])?;
        Ok(read)
    }
}

impl<R: Read> Hashing<R> {
    /// `inner`, digested as it is read, to `most` bytes at most.
    pub(crate) fn new(inner: R, most: u64) -> Self {
        Self {
            inner,
            digest: Digesting::new(most),
        }
    }

    /// The digest and the size of everything it reads, read to its end.
    pub(crate) fn finished(mut self) -> Result<(String, u64), std::io::Error> {
        std::io::copy(&mut self, &mut std::io::sink())?;
        Ok(self.digest.finish())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::{Digesting, Hashing};

    #[test]
    fn a_digest_is_of_what_passed_and_refuses_past_its_bound() {
        let mut digest = Digesting::new(3);
        digest.write_all(b"abc").expect("within");
        digest.flush().expect("flushed");
        assert_eq!(
            digest.finish(),
            (
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned(),
                3
            )
        );
        let refused = Digesting::new(2).write_all(b"abc").expect_err("past");
        assert_eq!(
            refused.to_string(),
            "it is larger than the 2 bytes a feed may be"
        );
    }

    #[test]
    fn a_reader_that_digests_refuses_past_its_bound() {
        let mut hashing = Hashing::new(&b"abcd"[..], 3);
        let mut read = Vec::new();
        let refused = hashing.read_to_end(&mut read).expect_err("past");
        assert!(refused.to_string().contains("larger than the 3 bytes"));
        assert!(Hashing::new(&b"abc"[..], 3).finished().is_ok());
    }
}
