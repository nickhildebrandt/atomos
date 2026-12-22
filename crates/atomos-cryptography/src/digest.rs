// SPDX-License-Identifier: Apache-2.0

//! Digests: SHA-256, where a format fixes it -- dm-verity, OCI, Debian's
//! archive, the TPM's bank, UEFI, a GPT's GUIDs -- and for identifiers that
//! are no security boundary (the standard's EX-9 and section 3.1).
//! OpenSSL's, whose SHA-NI path is two and a half times SHA-512's on the
//! machines atomos targets.
//!
//! SHA-384 and SHA-512 are here for the formats that name them -- an
//! OpenPGP signature packet ([`Sha2`]). Two digests are a format's names for
//! something and nothing verifies by them, so each is offered under a name
//! that says which: SHA-1 as an OpenPGP v4 key fingerprint
//! ([`sha1_fingerprint`]), MD5 as dpkg's `md5sums` lists a file
//! ([`md5_listed`]). [`Revoking`] names the two digests an OpenPGP
//! revocation alone is honoured over.

use std::io;

use atomos_openssl::hash::MessageDigest;

/// How long a SHA-256 digest is, in bytes.
pub const SHA256: usize = 32;

/// The SHA-256 of `bytes`, at once.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; SHA256] {
    atomos_openssl::sha::sha256(bytes)
}

/// A SHA-256 fed piece by piece, for what is not in memory at once: a file
/// read through it, a structure written field by field.
#[derive(Clone, Default)]
pub struct Sha256(atomos_openssl::sha::Sha256);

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

/// The SHA-2 digests a format names and a signature may be made over:
/// what an OpenPGP signature packet says it hashed (EX-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha2 {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl Sha2 {
    /// The digest of `bytes`.
    #[must_use]
    pub fn of(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha256(bytes).to_vec(),
            Self::Sha384 => sha384(bytes).to_vec(),
            Self::Sha512 => sha512(bytes).to_vec(),
        }
    }

    /// How long its digest is, in bytes.
    #[must_use]
    pub fn length(self) -> usize {
        match self {
            Self::Sha256 => SHA256,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// OpenSSL's name for it, for a verifier.
    pub(crate) fn message_digest(self) -> MessageDigest {
        match self {
            Self::Sha256 => MessageDigest::sha256(),
            Self::Sha384 => MessageDigest::sha384(),
            Self::Sha512 => MessageDigest::sha512(),
        }
    }
}

/// The digests an OpenPGP revocation is honoured over though no other
/// signature counts over them, SHA-1 and SHA-224 ([decision 0024],
/// *Later*; roadmap M4.35): honouring a revocation can only end a key, and
/// a key pinned for its material is one whose own revocation is as old as
/// it is. Verified, never signed with, and only ever to end trust: what
/// verifies over one of these refuses a key and admits nothing. MD5 is no
/// variant: RFC 9580 forbids making a signature with it.
///
/// [decision 0024]: ../../../docs/decisions/0024-a-verifier-of-our-own.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revoking {
    /// SHA-1.
    Sha1,
    /// SHA-224.
    Sha224,
}

impl Revoking {
    /// The digest of `bytes`: what the revocation's two left bytes are
    /// compared with, and an Ed25519 revocation signs.
    #[must_use]
    pub fn of(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => atomos_openssl::sha::sha1(bytes).to_vec(),
            Self::Sha224 => atomos_openssl::sha::sha224(bytes).to_vec(),
        }
    }

    /// OpenSSL's name for it, for a verifier.
    pub(crate) fn message_digest(self) -> MessageDigest {
        match self {
            Self::Sha1 => MessageDigest::sha1(),
            Self::Sha224 => MessageDigest::sha224(),
        }
    }
}

/// The SHA-384 of `bytes`.
#[must_use]
pub fn sha384(bytes: &[u8]) -> [u8; 48] {
    atomos_openssl::sha::sha384(bytes)
}

/// The SHA-512 of `bytes`.
#[must_use]
pub fn sha512(bytes: &[u8]) -> [u8; 64] {
    atomos_openssl::sha::sha512(bytes)
}

/// SHA-1 as a format's name for something, never as a signature's digest:
/// an OpenPGP v4 key fingerprint (RFC 9580, 5.5.4.2; EX-5). What atomos
/// trusts a key by is the SHA-256 of the same bytes.
#[must_use]
pub fn sha1_fingerprint(bytes: &[u8]) -> [u8; 20] {
    atomos_openssl::sha::sha1(bytes)
}

/// MD5 as dpkg's `md5sums` lists a file (phase 2, item 24): a list dpkg
/// writes and `dpkg --verify` reads, which nothing atomos verifies by.
///
/// # Errors
///
/// [`crate::Refused`] where OpenSSL would not compute MD5 -- a library
/// whose configuration forbids it.
pub fn md5_listed(bytes: &[u8]) -> Result<[u8; 16], crate::Refused> {
    let digest = atomos_openssl::hash::hash(MessageDigest::md5(), bytes)?;
    let mut listed = [0; 16];
    listed.copy_from_slice(&digest);
    Ok(listed)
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

    use super::{Revoking, Sha2, Sha256, md5_listed, sha1_fingerprint, sha256};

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

    /// FIPS 180-2's "abc" under each other digest here, and RFC 1321's.
    #[test]
    fn every_other_digest_gives_its_known_answer_for_abc() {
        for (digest, expected) in [
            (Sha2::Sha256, KNOWN[1].1),
            (
                Sha2::Sha384,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                 8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                Sha2::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
        ] {
            let computed = digest.of(b"abc");
            assert_eq!(hex::encode(&computed), expected, "{digest:?}");
            assert_eq!(computed.len(), digest.length(), "{digest:?}");
        }
        assert_eq!(
            hex::encode(super::sha384(b"abc")),
            hex::encode(Sha2::Sha384.of(b"abc"))
        );
        assert_eq!(
            hex::encode(super::sha512(b"abc")),
            hex::encode(Sha2::Sha512.of(b"abc"))
        );
        let fingerprint = "a9993e364706816aba3e25717850c26c9cd0d89d";
        assert_eq!(hex::encode(sha1_fingerprint(b"abc")), fingerprint);
        assert_eq!(hex::encode(Revoking::Sha1.of(b"abc")), fingerprint);
        assert_eq!(
            hex::encode(Revoking::Sha224.of(b"abc")),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            hex::encode(md5_listed(b"abc").expect("MD5")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
    }
}
