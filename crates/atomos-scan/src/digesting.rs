// SPDX-License-Identifier: Apache-2.0

//! A running SHA-256 of bytes as they pass, bounded: of a publisher's
//! answer as it arrives and of what the scan packs of it into the store,
//! in the scan ([`crate::fetch`]), and of a kept document as the feeds'
//! reader reads it ([`crate::confined`]). Taking a digest reads no byte for
//! what it means.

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

/// A writer that digests what it writes on to the writer it wraps: the
/// bytes the scan packs into the store, hashed as they are written, so that
/// what is kept is held to the scan's own digest of it.
pub(crate) struct Passing<W> {
    inner: W,
    digest: Digesting,
}

impl<W: Write> Passing<W> {
    /// `inner`, with a digest of nothing written yet: unbounded, as what it
    /// is handed is bounded where it came from.
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            digest: Digesting::new(u64::MAX),
        }
    }

    /// The writer wrapped, and the digest and size of what was written on
    /// to it.
    pub(crate) fn finish(self) -> (W, (String, u64)) {
        (self.inner, self.digest.finish())
    }
}

impl<W: Write> Write for Passing<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.digest.write_all(&bytes[..written])?;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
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

    use super::{Digesting, Hashing, Passing};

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

    /// Verifies: M4.361. Technique: partition, fault-injection. Oracle: reference.
    ///
    /// What the scan packs into the store is hashed as far as the store
    /// took it: all of it, a part of a write, and a store with no room.
    #[test]
    fn a_writer_that_digests_is_of_what_it_wrote_on_as_far_as_it_was_taken() {
        let mut passing = Passing::new(Vec::new());
        passing.write_all(b"abc").expect("written");
        passing.flush().expect("flushed");
        let (written, digest) = passing.finish();
        assert_eq!(written, b"abc");
        assert_eq!(
            digest,
            (
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned(),
                3
            )
        );
        let mut taking = Passing::new(TakingOne(Vec::new()));
        assert_eq!(taking.write(b"abc").expect("one taken"), 1);
        let (TakingOne(taken), (_, size)) = taking.finish();
        assert_eq!((taken.as_slice(), size), (&b"a"[..], 1));
        let refused = Passing::new(Full).write_all(b"a").expect_err("full");
        assert_eq!(refused.kind(), std::io::ErrorKind::StorageFull);
        assert_eq!(
            Passing::new(Full).flush().map_err(|error| error.kind()),
            Err(std::io::ErrorKind::StorageFull)
        );
    }

    /// A writer that takes one byte of each write.
    struct TakingOne(Vec<u8>);

    impl std::io::Write for TakingOne {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let taken = bytes.len().min(1);
            self.0.extend_from_slice(&bytes[..taken]);
            Ok(taken)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A writer with no room.
    struct Full;

    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::StorageFull.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::StorageFull.into())
        }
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
