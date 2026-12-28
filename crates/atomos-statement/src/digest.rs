// SPDX-License-Identifier: Apache-2.0

//! A statement's name, and the name of a body a statement points at: the
//! SHA-512 of its bytes framed under a domain, written `sha512:` and its
//! lower-case hexadecimal, the algorithm in every name (research
//! `project-store.md` §6.2, the lesson of Git's SHA-1).

use std::fmt;
use std::str::FromStr;

use atomos_cryptography::digest;

/// How long a digest is, in bytes.
const LENGTH: usize = 64;

/// What a name is written with before its digest.
const TAG: &str = "sha512:";

/// The SHA-512 that names a statement or a body.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; LENGTH]);

impl Digest {
    /// The name of `bytes` as a thing of `domain`: the SHA-512 of the
    /// domain and the bytes, each framed by its length, so that two kinds of
    /// thing with the same bytes have two names.
    #[must_use]
    pub fn of(domain: &str, bytes: &[u8]) -> Self {
        Self(digest::framed_sha512(domain, &[bytes]))
    }

    /// The digest `bytes` are.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; LENGTH]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; LENGTH] {
        &self.0
    }
}

impl fmt::Display for Digest {
    /// `sha512:` and the digest in lower-case hexadecimal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{TAG}{}", hex::encode(self.0))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

/// Text that names no digest.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{text:?} names no digest: `sha512:` and 128 lower-case hexadecimal digits")]
pub struct Unnamed {
    /// The text.
    pub text: String,
}

impl FromStr for Digest {
    type Err = Unnamed;

    /// The digest `text` writes, in the one way [`Digest`]'s `Display`
    /// writes it.
    fn from_str(text: &str) -> Result<Self, Unnamed> {
        let unnamed = || Unnamed {
            text: text.to_owned(),
        };
        let digits = text.strip_prefix(TAG).ok_or_else(unnamed)?;
        if digits.len() != 2 * LENGTH
            || !digits
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
        {
            return Err(unnamed());
        }
        let mut bytes = [0; LENGTH];
        hex::decode_to_slice(digits, &mut bytes).map_err(|_| unnamed())?;
        Ok(Self(bytes))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::Digest;

    #[test]
    fn a_digest_is_the_framed_sha512_of_its_domain_and_bytes() {
        // Technique: known answer; oracle: the framing of
        // `atomos_cryptography::digest::framed`, over FIPS 180-4's SHA-512:
        // the domain and the bytes, each after its length in eight bytes,
        // least significant first.
        let mut framed = Vec::new();
        for field in [&b"atomos-statement"[..], b"abc"] {
            framed.extend_from_slice(&(field.len() as u64).to_le_bytes());
            framed.extend_from_slice(field);
        }
        let digest = Digest::of("atomos-statement", b"abc");
        assert_eq!(
            digest.bytes(),
            &atomos_cryptography::digest::content_sha512(&framed)
        );
        assert_ne!(digest, Digest::of("atomos-store blob", b"abc"));
        let written = digest.to_string();
        assert!(written.starts_with("sha512:"), "{written}");
        assert_eq!(written.len(), 7 + 128);
        assert_eq!(format!("{digest:?}"), written);
    }

    #[test]
    fn a_digest_is_its_bytes() {
        // Technique: round trip; oracle: `from_bytes` and `bytes` are
        // inverse.
        let digest = Digest::of("atomos test", b"abc");
        assert_eq!(Digest::from_bytes(*digest.bytes()), digest);
    }

    #[test]
    fn a_name_reads_only_in_the_one_way_it_is_written() {
        // Technique: equivalence partitioning over the name's parts --
        // the tag, the length, the alphabet and its case; oracle: the
        // form `sha512:` and 128 lower-case hexadecimal digits.
        let written = Digest::of("atomos test", b"").to_string();
        assert_eq!(
            written.parse::<Digest>().expect("it reads").to_string(),
            written
        );
        for refused in [
            written.replacen("sha512:", "sha256:", 1),
            written.replacen("sha512:", "", 1),
            written[..written.len() - 1].to_owned(),
            format!("{written}0"),
            written.to_uppercase().replacen("SHA512:", "sha512:", 1),
            written.replacen("sha512:", "sha512:g", 1)[..written.len()].to_owned(),
            format!("sha512:{}", "+".repeat(128)),
        ] {
            let error = refused.parse::<Digest>().expect_err(&refused);
            assert_eq!(error.text, refused);
            assert!(
                atomos_error::said(&error).contains("128 lower-case hexadecimal digits"),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_digest_reads_back_as_it_was_written(bytes in any::<[u8; 32]>(), more in any::<[u8; 32]>()) {
            // Technique: property-based (round trip); oracle: `Display`
            // and `FromStr` are inverse over every 64-byte digest.
            let mut whole = [0; 64];
            whole[..32].copy_from_slice(&bytes);
            whole[32..].copy_from_slice(&more);
            let digest = Digest::from_bytes(whole);
            prop_assert_eq!(digest.to_string().parse::<Digest>().ok(), Some(digest));
        }
    }
}
