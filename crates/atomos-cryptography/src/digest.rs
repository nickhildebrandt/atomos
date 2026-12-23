// SPDX-License-Identifier: Apache-2.0

//! Digests: SHA-256, where a format fixes it -- dm-verity, OCI, Debian's
//! archive, the TPM's bank, UEFI, a GPT's GUIDs -- and for identifiers that
//! are no security boundary (the standard's EX-9 and section 3.1); and the
//! digest of the standard's a format names ([`of`]), as an XML signature's
//! reference does.
//! OpenSSL's, whose SHA-NI path is two and a half times SHA-512's on the
//! machines atomos targets.

use std::io;

/// How long a SHA-256 digest is, in bytes.
pub const SHA256: usize = 32;

/// The SHA-256 of `bytes`, at once.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; SHA256] {
    openssl::sha::sha256(bytes)
}

/// The digest `digest` of `bytes`, at once: for a format that names its
/// digest, as an XML signature's reference does.
///
/// # Errors
///
/// [`Refused`](crate::Refused), where OpenSSL could not compute it.
pub fn of(digest: crate::policy::Digest, bytes: &[u8]) -> Result<Vec<u8>, crate::Refused> {
    Ok(openssl::hash::hash(digest.message_digest(), bytes)?.to_vec())
}

/// A SHA-256 fed piece by piece, for what is not in memory at once: a file
/// read through it, a structure written field by field.
#[derive(Clone, Default)]
pub struct Sha256(openssl::sha::Sha256);

impl std::fmt::Debug for Sha256 {
    /// By its name alone: its state is no value to anyone reading.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Sha256")
    }
}

impl Sha256 {
    /// A digest of nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `bytes` fed in, after what was before.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// The digest of everything fed in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256] {
        self.0.finish()
    }
}

impl io::Write for Sha256 {
    /// Every byte taken: a digest is never full.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{Sha256, sha256};

    /// FIPS 180-2's examples, B.1 and B.2, and the empty input's.
    const KNOWN: [(&[u8], &str); 3] = [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];

    #[test]
    fn the_known_answers_come_out_at_once_and_piece_by_piece() {
        for (input, expected) in KNOWN {
            assert_eq!(hex::encode(sha256(input)), expected);
            let mut fed = Sha256::new();
            for piece in input.chunks(5) {
                fed.update(piece);
            }
            assert_eq!(hex::encode(fed.finish()), expected);
        }
    }

    #[test]
    fn a_digest_written_to_is_the_digest_of_what_was_written_and_a_copy_goes_on_alone() {
        let mut written = Sha256::new();
        std::io::copy(&mut &b"ab"[..], &mut written).expect("copied");
        let copy = written.clone();
        assert_eq!(written.write(b"c").expect("written"), 1);
        written.flush().expect("flushed");
        assert_eq!(hex::encode(written.finish()), KNOWN[1].1);
        assert_eq!(copy.finish(), sha256(b"ab"));
        assert_eq!(format!("{:?}", Sha256::new()), "Sha256");
    }
}
