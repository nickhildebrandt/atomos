// SPDX-License-Identifier: Apache-2.0

//! The values the model carries and never opens: a node's sealed name,
//! its name's digest, a version's object, the name of Identity's statement
//! of a deletion and a signature. Each is made and
//! checked by the drive's keys and seals (40-drivecrypt): the model makes
//! no cryptography of its own, and compares these only for equality -- one
//! name per folder by its digest (drivestudy-report.md §4.3, §4.4).
//!
//! Each is written as lower-case hexadecimal, its length within what a
//! statement's field holds (decision 0349: 32,768 bytes,
//! `atomos_statement::LONGEST_VALUE`).

use std::fmt;
use std::str::FromStr;

use crate::identifier::Unread;

/// The most bytes a sealed name holds: a name of 255 bytes, as the file
/// systems take one, sealed with room to spare for its nonce, its tag and
/// its padding -- and written as hexadecimal, what one field of a
/// statement holds.
pub const MOST_SEALED: usize = 512;

/// The bytes of a digest or an object's name: 256 bits.
pub const DIGEST: usize = 32;

/// The bytes of a statement's name (decision 0349, `atomos_statement`'s
/// digest): 512 bits.
pub const STATEMENT: usize = 64;

/// `text` read as lower-case hexadecimal, the one way bytes are written.
fn bytes(text: &str, holds: &'static str) -> Result<Vec<u8>, Unread> {
    atomos_hexadecimal::decode(text).map_err(|_| Unread { holds })
}

/// `text` read as the `N` bytes of a digest, in lower-case hexadecimal.
fn digest<const N: usize>(text: &str, holds: &'static str) -> Result<[u8; N], Unread> {
    atomos_hexadecimal::decode(text).map_err(|_| Unread { holds })
}

/// A node's name as its author's device sealed it under the space's key of
/// its generation, bound to its space, node, parent and generation
/// (40-drivecrypt): one byte to [`MOST_SEALED`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SealedName(Vec<u8>);

impl SealedName {
    /// The sealed name `bytes` are, where they are one byte to
    /// [`MOST_SEALED`].
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Option<SealedName> {
        (1..=MOST_SEALED)
            .contains(&bytes.len())
            .then_some(SealedName(bytes))
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for SealedName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(&self.0))
    }
}

impl FromStr for SealedName {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        let holds = "sealed name";
        SealedName::new(bytes(text, holds)?).ok_or(Unread { holds })
    }
}

/// A name's digest under the space's digest key of its generation, over
/// the name in its normal form (40-drivecrypt): what the server keeps one
/// name per folder by, without reading a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameDigest(pub [u8; DIGEST]);

impl fmt::Display for NameDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

impl FromStr for NameDigest {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        digest(text, "name's digest").map(Self)
    }
}

/// A version's object: the name the sealed content is stored under
/// (40-driveserver2), opaque to the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Object(pub [u8; DIGEST]);

impl fmt::Display for Object {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

impl FromStr for Object {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        digest(text, "object").map(Self)
    }
}

/// Identity's verified statement that a person was deleted, by its name in
/// Identity's register (D-20261229-2306-2): what the rotation that excludes
/// her carries, so that whoever folds the log asks Identity
/// ([`crate::tree::Identity`]) rather than the server whether she left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Testimony(pub [u8; STATEMENT]);

impl fmt::Display for Testimony {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

impl FromStr for Testimony {
    type Err = Unread;

    fn from_str(text: &str) -> Result<Self, Unread> {
        digest(text, "statement's name").map(Self)
    }
}

/// A signature over a statement, as its signer's scheme makes it: the model
/// hands it to whoever checks it ([`crate::epoch::Vouching`]) and reads
/// nothing in it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature(pub Vec<u8>);

#[cfg(test)]
mod tests {
    use super::{MOST_SEALED, NameDigest, Object, SealedName, Testimony};
    use crate::identifier::Unread;

    /// Verifies: REQ-DRIVE-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_sealed_name_is_one_byte_to_its_most() {
        // Technique: boundary values of the length; oracle: what one field
        // of a statement holds (decision 0349).
        assert_eq!(SealedName::new(Vec::new()), None);
        let one = SealedName::new(vec![0xab]).expect("one byte");
        assert_eq!((one.bytes(), one.to_string().as_str()), (&[0xab][..], "ab"));
        let most = SealedName::new(vec![7; MOST_SEALED]).expect("the most");
        assert_eq!(most.to_string().len(), 1024);
        assert_eq!(most.to_string().parse(), Ok(most));
        assert_eq!(SealedName::new(vec![7; MOST_SEALED + 1]), None);
        let refused = Unread {
            holds: "sealed name",
        };
        for text in ["", "AB", "a", "zz", &"07".repeat(MOST_SEALED + 1)] {
            assert_eq!(text.parse::<SealedName>(), Err(refused.clone()));
        }
    }

    /// Verifies: REQ-DRIVE-1. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_digest_and_an_object_are_32_bytes_in_lower_case_digits() {
        // Technique: boundary values of the length, equivalence classes of
        // the case; oracle: one way of writing (decision 0349).
        let digest = NameDigest([0x5a; 32]);
        assert_eq!(digest.to_string(), "5a".repeat(32));
        assert_eq!(digest.to_string().parse(), Ok(digest));
        let object = Object([0x0f; 32]);
        assert_eq!(object.to_string().parse(), Ok(object));
        for text in ["5a".repeat(31), "5a".repeat(33), "5A".repeat(32)] {
            assert_eq!(
                text.parse::<NameDigest>(),
                Err(Unread {
                    holds: "name's digest"
                })
            );
            assert_eq!(text.parse::<Object>(), Err(Unread { holds: "object" }));
        }
    }

    /// Verifies: REQ-DRIVE-1, REQ-DRIVE-15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_testimony_is_a_statement_s_name_of_64_bytes() {
        // Technique: boundary values of the length; oracle: the name of a
        // statement of the one form (decision 0349), SHA-512.
        let testimony = Testimony([0x3c; 64]);
        assert_eq!(testimony.to_string(), "3c".repeat(64));
        assert_eq!(testimony.to_string().parse(), Ok(testimony));
        for text in ["3c".repeat(63), "3c".repeat(65), "3C".repeat(64)] {
            assert_eq!(
                text.parse::<Testimony>(),
                Err(Unread {
                    holds: "statement's name"
                })
            );
        }
    }
}
