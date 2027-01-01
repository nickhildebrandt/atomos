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
/// characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    rendered: String,
    bytes: [u8; 32],
}

atomos_error::error! {
    /// Why a digest or a blob was refused.
    #[derive(Debug)]
    pub enum Error {
        /// A digest that is not one.
        #[error("{written:?} is not a digest: {why}")]
        NotADigest {
            /// What was written.
            written: String,
            /// What is wrong with it.
            why: &'static str,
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
}

impl Digest {
    /// Whether `bytes` are the bytes this digest names: the one comparison
    /// [`verified`] and every reader of kept bytes make.
    #[must_use]
    pub fn names(&self, bytes: &[u8]) -> bool {
        atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::OciDescriptor,
            bytes,
        ) == self.bytes
    }

    /// The digest's sixty-four hexadecimal characters, without the
    /// algorithm: what a store keeps the file under.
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
        if hex.len() != 64 {
            return refuse("a sha256 digest is sixty-four hexadecimal characters");
        }

        let Ok(bytes) = atomos_hexadecimal::decode_either_case(hex) else {
            return refuse("something that is not hexadecimal");
        };
        // Lowercase, so that two spellings of one digest are one string and a
        // blob store cannot end up holding the same blob twice.
        Ok(Self {
            rendered: format!("sha256:{}", hex.to_ascii_lowercase()),
            bytes,
        })
    }
}

impl From<[u8; 32]> for Digest {
    /// The digest of the SHA-256 `bytes`: what a hash already held as its
    /// 32 bytes names, which no reading can refuse.
    fn from(bytes: [u8; 32]) -> Self {
        Self {
            rendered: format!("sha256:{}", atomos_hexadecimal::encode(bytes)),
            bytes,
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
    fn a_digest_is_held_in_one_spelling() {
        // Two spellings of one digest would let a blob store hold the same
        // blob twice, under two names.
        let upper = Digest::read(&EMPTY.to_ascii_uppercase().replace("SHA256", "sha256"))
            .expect("a digest");
        assert_eq!(upper.to_string(), EMPTY);
        assert_eq!(upper, Digest::read(EMPTY).expect("a digest"));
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
                "not hexadecimal",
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

    #[test]
    fn a_digest_s_encoded_part_is_its_hexadecimal_alone() {
        assert_eq!(
            Digest::read(EMPTY).expect("a digest").encoded(),
            &EMPTY["sha256:".len()..]
        );
    }
}
