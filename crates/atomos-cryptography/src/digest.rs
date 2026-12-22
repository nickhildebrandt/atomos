// SPDX-License-Identifier: Apache-2.0

//! Digests: SHA-256, where a format fixes it -- dm-verity, OCI, Debian's
//! archive, the TPM's bank, UEFI, a GPT's GUIDs -- and for identifiers that
//! are no security boundary (the standard's EX-9 and section 3.1).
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

/// A SHA-256 over a domain and a list of fields, each framed by its
/// length: the one way atomos names a thing by what it is made of -- a
/// cache key, a kept entry, a state.
///
/// Each field, the domain first, goes in as its length in eight bytes,
/// least significant first, then its bytes. A list of fields framed so is
/// read back in one way only, so that two lists that differ never feed the
/// same bytes -- `["ab", "c"]` and `["a", "bc"]` are two inputs, not one
/// -- and the domain keeps two kinds of name apart that happen to have the
/// same fields: a step's key is never a kept block's. The idea is NIST SP
/// 800-185's `TupleHash`, its framing written as atomos's other formats
/// write a length.
#[derive(Debug, Clone)]
pub struct Framed(Sha256);

impl Framed {
    /// A digest of `domain`, what kind of name it is, and no field yet.
    #[must_use]
    pub fn new(domain: &str) -> Self {
        let mut framed = Self(Sha256::new());
        framed.field(domain.as_bytes());
        framed
    }

    /// `bytes` fed in as the next field.
    pub fn field(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(&(bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
        self
    }

    /// The digest of the domain and every field fed in.
    #[must_use]
    pub fn finish(self) -> [u8; SHA256] {
        self.0.finish()
    }
}

/// The [`Framed`] digest of `domain` and `fields`, at once.
#[must_use]
pub fn framed(domain: &str, fields: &[&[u8]]) -> [u8; SHA256] {
    let mut digest = Framed::new(domain);
    for field in fields {
        digest.field(field);
    }
    digest.finish()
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

    use proptest::prelude::{any, prop, prop_assert_eq, prop_assert_ne, proptest};

    use super::{Framed, Sha256, framed, sha256};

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

    #[test]
    fn a_framed_digest_is_the_sha256_of_each_field_after_its_length() {
        // Technique: known answer; oracle: the framing as specified --
        // every field, the domain first, as its length in eight bytes, least
        // significant first, then its bytes -- fed to FIPS 180-2's SHA-256.
        let mut written = Vec::new();
        for field in [&b"atomos test"[..], b"ab", b"", b"c"] {
            written.extend_from_slice(&(field.len() as u64).to_le_bytes());
            written.extend_from_slice(field);
        }
        assert_eq!(framed("atomos test", &[b"ab", b"", b"c"]), sha256(&written));
        let mut fed = Framed::new("atomos test");
        fed.field(b"ab").field(b"").field(b"c");
        assert_eq!(fed.clone().finish(), sha256(&written));
        assert_eq!(format!("{fed:?}"), "Framed(Sha256)");
        assert_eq!(
            hex::encode(framed("", &[])),
            "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"
        );
    }

    proptest! {
        #[test]
        fn two_lists_of_fields_that_differ_never_feed_the_same_bytes(
            one in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..6), 0..5),
            other in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..6), 0..5),
        ) {
            // Technique: property-based; oracle: injectivity of the framing
            // -- equal digests only for equal lists, and a field's bytes
            // moved into its neighbour are another list.
            let digest = |fields: &[Vec<u8>]| {
                let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
                framed("atomos property", &fields)
            };
            if one == other {
                prop_assert_eq!(digest(&one), digest(&other));
            } else {
                prop_assert_ne!(digest(&one), digest(&other));
            }
            let joined: Vec<u8> = one.concat();
            if one.len() != 1 {
                prop_assert_ne!(digest(&one), digest(&[joined]));
            }
        }

        #[test]
        fn the_domain_keeps_two_kinds_of_name_apart(field in prop::collection::vec(any::<u8>(), 0..8)) {
            // Technique: property-based; oracle: domain separation -- the
            // same field under two domains is two digests.
            prop_assert_ne!(framed("atomos one", &[&field]), framed("atomos two", &[&field]));
        }
    }
}
