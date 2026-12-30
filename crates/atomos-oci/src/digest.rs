// SPDX-License-Identifier: Apache-2.0

//! Checking that a blob is the blob that was asked for.
//!
//! Every blob a registry serves is named by the digest of its contents, which
//! makes verification cheap and makes skipping it invisible. So it is not
//! optional here and there is no way to ask for a blob without it: the only
//! function that produces bytes is the one that has already checked them.
//!
//! This matters more than it looks. A registry is a third party, a mirror is
//! a fourth, and an image's layers are the programs a workload runs on the
//! machine. An unverified layer is arbitrary code on it, delivered over a
//! connection somebody else terminates.

/// A digest as registries write it: `sha256:` and sixty-four hexadecimal
/// characters -- the one [`Digest::read`] reads -- or, made of a lock's
/// hash, `sha512:` and a hundred and twenty-eight: the two algorithms the
/// OCI image specification registers (its "Digests" section), and the two
/// a project's lock pins a dependency by (npm's SHA-512 among them;
/// [decision 0326] point 21).
///
/// [decision 0326]: ../../../docs/decisions/0326-a-project-s-build-time-commands.md
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    rendered: String,
    hash: Hash,
}

/// The bytes of a digest, by the algorithm that made them.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Hash {
    Sha256([u8; 32]),
    /// A lock's pin, which the bytes fetched are compared with.
    Sha512(atomos_cryptography::digest::Pinned),
}

/// Why a digest or a blob was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A digest that is not one.
    #[error("{written:?} is not a digest: {why}")]
    NotADigest {
        /// What was written.
        written: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// A digest written with an upper-case digit, which the image
    /// specification does not allow (decision 0053): the refusal names it
    /// in lower case, the one way it is written. One field, the text
    /// read, so that every error holding this one stays small.
    #[error(
        "{written:?} is not a digest: the image specification writes a digest in lower case \
         alone, as {}",
        written.to_ascii_lowercase()
    )]
    UpperCase {
        /// What was written.
        written: String,
    },

    /// The bytes are not the bytes that were asked for.
    ///
    /// Deliberately says nothing about what they *are*: the useful fact is
    /// that they are not what was expected, and printing the digest of
    /// unverified bytes invites somebody to trust it.
    #[error(
        "the blob {expected} does not hash to its own name, so either the registry sent \
         something else or the download was corrupted. Nothing from it is used"
    )]
    Mismatch {
        /// What was asked for.
        expected: String,
    },
}

impl Digest {
    /// Whether `bytes` are the bytes this digest names: the one comparison
    /// [`verified`] and every reader of kept bytes make.
    #[must_use]
    pub fn names(&self, bytes: &[u8]) -> bool {
        match &self.hash {
            Hash::Sha256(hash) => {
                atomos_cryptography::digest::standard(
                    atomos_cryptography::digest::Standard::OciDescriptor,
                    bytes,
                ) == *hash
            }
            Hash::Sha512(pin) => pin.pins(bytes),
        }
    }

    /// The digest a SHA-256 is, where the hash is had as bytes -- a lock
    /// that pins by it.
    #[must_use]
    pub fn sha256(hash: [u8; 32]) -> Self {
        Self {
            rendered: format!("sha256:{}", atomos_hexadecimal::encode(hash)),
            hash: Hash::Sha256(hash),
        }
    }

    /// The digest a SHA-512 is, where the hash is had as bytes -- npm's
    /// lock pins every package by one.
    #[must_use]
    pub fn sha512(hash: [u8; 64]) -> Self {
        Self {
            rendered: format!("sha512:{}", atomos_hexadecimal::encode(hash)),
            hash: Hash::Sha512(atomos_cryptography::digest::Pinned::read(hash)),
        }
    }

    /// The digest's hexadecimal part, without the algorithm: what a store
    /// keeps the file under. The two algorithms' lengths differ, so one
    /// spelling names one file.
    #[must_use]
    pub fn encoded(&self) -> &str {
        self.rendered
            .split_once(':')
            .map_or(self.rendered.as_str(), |(_, encoded)| encoded)
    }

    /// Read a digest as a registry writes it.
    ///
    /// # Errors
    ///
    /// [`Error::NotADigest`].
    pub fn read(written: &str) -> Result<Self, Error> {
        let refuse = |why| {
            Err(Error::NotADigest {
                written: written.to_owned(),
                why,
            })
        };
        let Some(hex) = written.strip_prefix("sha256:") else {
            return refuse("atomos reads sha256 digests, and this does not begin with sha256:");
        };
        // The image specification's one spelling, `[a-f0-9]{64}`
        // (descriptor.md, "Registered algorithms"): one string a digest, so
        // a blob store cannot hold the same blob twice under two names. A
        // digest in upper case is no digest, and the refusal names the one
        // way it is written.
        let Ok(bytes) = atomos_hexadecimal::decode(hex) else {
            if atomos_hexadecimal::decode_either_case::<[u8; 32]>(hex).is_ok() {
                return Err(Error::UpperCase {
                    written: written.to_owned(),
                });
            }
            return refuse("a sha256 digest is sixty-four lower-case hexadecimal characters");
        };
        Ok(Self {
            rendered: written.to_owned(),
            hash: Hash::Sha256(bytes),
        })
    }
}

impl From<[u8; 32]> for Digest {
    /// The digest of the SHA-256 `bytes`: what a hash already held as its
    /// 32 bytes names, which no reading can refuse.
    fn from(bytes: [u8; 32]) -> Self {
        Self {
            rendered: format!("sha256:{}", atomos_hexadecimal::encode(bytes)),
            hash: Hash::Sha256(bytes),
        }
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.rendered)
    }
}

/// Hand back bytes only if they are the bytes that were asked for.
///
/// The only way to get a blob's contents, so that verifying cannot be
/// forgotten at one call site.
///
/// # Errors
///
/// [`Error::Mismatch`], which says nothing about what the bytes are — the
/// useful fact is that they are not what was expected.
pub fn verified(expected: &Digest, bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
    if expected.names(&bytes) {
        return Ok(bytes);
    }
    Err(Error::Mismatch {
        expected: expected.rendered.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::{Digest, Error, verified};

    const EMPTY: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn a_digest_of_known_bytes_is_the_one_everybody_else_computes() {
        // The empty string's SHA-256, which is the value to check an
        // implementation against.
        let digest = Digest::read(EMPTY).expect("a digest");
        assert_eq!(
            verified(&digest, Vec::new()).expect("the empty blob"),
            Vec::<u8>::new()
        );
    }

    /// Requirement: a SHA-256 held as its 32 bytes is the digest a
    /// registry writes of it -- one name, one spelling -- with nothing to
    /// refuse. Technique: example-based, the empty blob's. Oracle: the
    /// digest read from its written form, and the blob it names.
    #[test]
    fn a_digest_of_its_bytes_is_the_one_read_from_its_name() {
        let bytes = atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::OciDescriptor,
            b"",
        );
        let digest = Digest::from(bytes);
        assert_eq!(digest, Digest::read(EMPTY).expect("a digest"));
        assert_eq!(digest.to_string(), EMPTY);
        assert!(digest.names(b""));
    }

    #[test]
    fn a_digest_is_held_in_the_specification_s_one_spelling() {
        // Two spellings of one digest would let a blob store hold the same
        // blob twice, under two names: the image specification allows lower
        // case alone, and a digest is said as it was read.
        assert_eq!(Digest::read(EMPTY).expect("a digest").to_string(), EMPTY);
        // Upper case, all of it or one digit: no digest, and the refusal
        // names the digest as it is written.
        for written in [
            EMPTY.to_ascii_uppercase().replace("SHA256", "sha256"),
            EMPTY.replacen('e', "E", 1),
        ] {
            let refused = Digest::read(&written).expect_err(&written);
            assert!(
                matches!(&refused, Error::UpperCase { written: said } if *said == written),
                "{written}: {refused:?}"
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "{written:?} is not a digest: the image specification writes a digest in \
                     lower case alone, as {EMPTY}"
                )
            );
        }
        for written in [
            EMPTY[..EMPTY.len() - 2].to_owned(),
            format!("{EMPTY}55"),
            EMPTY.replace('e', "g"),
        ] {
            let Err(Error::NotADigest { why, .. }) = Digest::read(&written) else {
                panic!("{written} should be refused");
            };
            assert_eq!(
                why,
                "a sha256 digest is sixty-four lower-case hexadecimal characters"
            );
        }
    }

    #[test]
    fn bytes_that_are_not_what_was_asked_for_are_refused() {
        let digest = Digest::read(EMPTY).expect("a digest");
        let Err(error) = verified(&digest, b"not empty".to_vec()) else {
            panic!("the wrong bytes should be refused");
        };
        let Error::Mismatch { expected } = &error else {
            panic!("expected a mismatch, got {}", atomos_error::said(&error));
        };
        assert_eq!(expected, EMPTY);
        assert!(
            !error.to_string().contains("5a800fc6"),
            "and the digest of bytes nobody should trust is not printed: {}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().contains("Nothing from it is used"),
            "the message has to say what happened next: {}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn something_that_is_not_a_digest_says_which_part_is_wrong() {
        for (written, expected) in [
            ("e3b0c442", "begin with sha256:"),
            ("md5:e3b0c442", "begin with sha256:"),
            ("sha512:e3b0", "begin with sha256:"),
            ("sha256:e3b0", "sixty-four"),
            (
                "sha256:zzzzc44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "lower-case hexadecimal",
            ),
        ] {
            let Err(Error::NotADigest { why, .. }) = Digest::read(written) else {
                panic!("{written:?} should be refused");
            };
            assert!(why.contains(expected), "for {written:?}: {why}");
        }
    }

    #[test]
    fn a_digest_renders_back_as_it_came() {
        assert_eq!(Digest::read(EMPTY).expect("a digest").to_string(), EMPTY);
    }

    /// The empty string's SHA-512 (FIPS 180-4), which every implementation
    /// computes alike.
    const EMPTY_512: &str = "sha512:cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";

    /// The digest of [`EMPTY_512`], made of its bytes.
    fn empty_512() -> Digest {
        let sha512: [u8; 64] =
            atomos_hexadecimal::decode(&EMPTY_512["sha512:".len()..]).expect("hexadecimal");
        Digest::sha512(sha512)
    }

    #[test]
    fn a_digest_made_of_a_hash_s_bytes_is_the_one_read_from_its_spelling() {
        let sha256 = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(
            Digest::sha256(sha256),
            Digest::read(EMPTY).expect("a digest")
        );
        assert_eq!(empty_512().to_string(), EMPTY_512);
    }

    #[test]
    fn a_sha512_digest_names_its_bytes_and_no_others() {
        let digest = empty_512();
        assert!(digest.names(b""));
        assert!(!digest.names(b"not empty"));
        assert_eq!(digest.encoded().len(), 128);
        assert_eq!(digest.encoded(), &EMPTY_512["sha512:".len()..]);
        assert_eq!(
            verified(&digest, Vec::new()).expect("the empty blob"),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn a_digest_of_each_algorithm_differs_from_the_other() {
        let sha256 = Digest::read(EMPTY).expect("a digest");
        assert_ne!(
            empty_512(),
            sha256,
            "two algorithms' digests of one input are two names"
        );
        assert_eq!(sha256.encoded(), &EMPTY["sha256:".len()..]);
    }
}
