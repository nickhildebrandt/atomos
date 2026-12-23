// SPDX-License-Identifier: Apache-2.0

//! The two forms a value is written in, and the order each puts a map's
//! keys in.

use std::cmp::Ordering;
use std::fmt;

/// A form of writing: the preferred serialisation, definite lengths, and
/// an order of a map's keys -- see the crate's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// RFC 8949 section 4.2.1's core deterministic encoding at the generic
    /// data model -- a tag's own preferred serialisation is the admitting
    /// caller's -- a map's keys in the bytewise lexicographic order of their
    /// encodings. atomos's own evidence is written in it.
    Deterministic,
    /// CTAP 2.1 section 8's canonical form: a map's keys by their major
    /// type, then the shorter encoding first, then bytewise; no tag. What
    /// an authenticator writes is written in it.
    Ctap2Canonical,
}

impl Form {
    /// How the key encoded as `left` stands to the key encoded as `right`
    /// in this form's order: the one comparison the writer sorts a map's
    /// keys by and the reader holds their order to.
    #[must_use]
    pub fn compare_keys(self, left: &[u8], right: &[u8]) -> Ordering {
        match self {
            Self::Deterministic => left.cmp(right),
            Self::Ctap2Canonical => major_type(left)
                .cmp(&major_type(right))
                .then(left.len().cmp(&right.len()))
                .then(left.cmp(right)),
        }
    }
}

/// The major type of the item encoded as `encoding`: its first byte's
/// three high bits.
fn major_type(encoding: &[u8]) -> Option<u8> {
    encoding.first().map(|initial| initial >> 5)
}

impl fmt::Display for Form {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Deterministic => "deterministic",
            Self::Ctap2Canonical => "CTAP2 canonical",
        })
    }
}
