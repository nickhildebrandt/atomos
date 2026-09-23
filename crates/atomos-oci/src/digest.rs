// SPDX-License-Identifier: Apache-2.0

//! Checking that a blob is the blob that was asked for.
//!
//! Every blob a registry serves is named by the digest of its contents, which
//! makes verification cheap and makes skipping it invisible. So it is not
//! optional here and there is no way to ask for a blob without it: the only
//! function that produces bytes is the one that has already checked them.
//!
//! This matters more than it looks. A registry is a third party, a mirror is
//! a fourth, and the base image is the root of everything the build produces.
//! An unverified layer is arbitrary code in the image, delivered over a
//! connection somebody else terminates.

use std::fmt::Write as _;

use sha2::{Digest as _, Sha256};

/// A digest as registries write it: `sha256:` and sixty-four hexadecimal
/// characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    rendered: String,
    bytes: [u8; 32],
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

    /// The bytes are not the bytes that were asked for.
    ///
    /// Deliberately says nothing about what they *are*: the useful fact is
    /// that they are not what was expected, and printing the digest of
    /// unverified bytes invites somebody to trust it.
    #[error(
        "the blob {expected} does not hash to its own name. It was served as {actual}, \
         so either the registry sent something else or the download was corrupted. \
         Nothing from it is used"
    )]
    Mismatch {
        /// What was asked for.
        expected: String,
        /// What arrived.
        actual: String,
    },
}

impl Digest {
    /// Read a digest as a registry writes it.
    ///
    /// # Errors
    ///
    /// [`Error::NotADigest`].
    pub fn parse(written: &str) -> Result<Self, Error> {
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

        let mut bytes = [0u8; 32];
        for (index, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            // Read as nibbles rather than through a string: `from_str_radix`
            // would need the pair back as text, and the conversion that cannot
            // fail is an arm nothing can test.
            let (Some(high), Some(low)) = (nibble(pair[0]), nibble(pair[1])) else {
                return refuse("something that is not hexadecimal");
            };
            bytes[index] = (high << 4) | low;
        }
        // Lowercase, so that two spellings of one digest are one string and a
        // blob store cannot end up holding the same blob twice.
        Ok(Self {
            rendered: format!("sha256:{}", hex.to_ascii_lowercase()),
            bytes,
        })
    }

    /// The digest as a registry writes it.
    #[must_use]
    pub fn rendered(&self) -> &str {
        &self.rendered
    }
}

/// One hexadecimal character.
fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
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
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if actual == expected.bytes {
        return Ok(bytes);
    }
    let mut rendered = String::from("sha256:");
    for byte in actual {
        let _ = write!(rendered, "{byte:02x}");
    }
    Err(Error::Mismatch {
        expected: expected.rendered.clone(),
        actual: rendered,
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
        let digest = Digest::parse(EMPTY).expect("a digest");
        assert_eq!(
            verified(&digest, Vec::new()).expect("the empty blob"),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn a_digest_is_held_in_one_spelling() {
        // Two spellings of one digest would let a blob store hold the same
        // blob twice, under two names.
        let upper = Digest::parse(&EMPTY.to_ascii_uppercase().replace("SHA256", "sha256"))
            .expect("a digest");
        assert_eq!(upper.rendered(), EMPTY);
        assert_eq!(upper, Digest::parse(EMPTY).expect("a digest"));
    }

    #[test]
    fn bytes_that_are_not_what_was_asked_for_are_refused() {
        let digest = Digest::parse(EMPTY).expect("a digest");
        let Err(error) = verified(&digest, b"not empty".to_vec()) else {
            panic!("the wrong bytes should be refused");
        };
        let Error::Mismatch { expected, actual } = &error else {
            panic!("expected a mismatch, got {error:?}");
        };
        assert_eq!(expected, EMPTY);
        assert_ne!(actual, EMPTY);
        assert!(
            error.to_string().contains("Nothing from it is used"),
            "the message has to say what happened next: {error}"
        );
    }

    #[test]
    fn something_that_is_not_a_digest_says_which_part_is_wrong() {
        for (written, expected) in [
            ("e3b0c442", "begin with sha256:"),
            ("md5:e3b0c442", "begin with sha256:"),
            ("sha256:e3b0", "sixty-four"),
            (
                "sha256:zzzzc44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "not hexadecimal",
            ),
        ] {
            let Err(Error::NotADigest { why, .. }) = Digest::parse(written) else {
                panic!("{written:?} should be refused");
            };
            assert!(why.contains(expected), "for {written:?}: {why}");
        }
    }

    #[test]
    fn a_digest_renders_back_as_it_came() {
        assert_eq!(Digest::parse(EMPTY).expect("a digest").to_string(), EMPTY);
    }
}
