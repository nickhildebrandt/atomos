// SPDX-License-Identifier: Apache-2.0

//! The transforms of the carried set (Suricata 8, "Transformations"):
//! each changes the buffer it follows before any content inspects it,
//! in the order the rule names them.

use std::fmt;

/// A transform of the carried set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transform {
    /// `dotprefix`: a dot before the buffer, so that a name and every
    /// name below it end the same.
    DotPrefix,
    /// `to_lowercase`: every letter in lower case.
    ToLowercase,
    /// `header_lowercase`: each header's name in lower case, its value
    /// as it was.
    HeaderLowercase,
    /// `strip_whitespace`: every space and tab taken out.
    StripWhitespace,
    /// `strip_pseudo_headers`: HTTP/2's pseudo headers taken out.
    StripPseudoHeaders,
    /// `url_decode`: percent escapes and `+` decoded.
    UrlDecode,
    /// `to_sha1`: the buffer's SHA-1 digest in its place.
    ToSha1,
}

/// Every transform, by its keyword.
const ALL: [(Transform, &str); 7] = [
    (Transform::DotPrefix, "dotprefix"),
    (Transform::ToLowercase, "to_lowercase"),
    (Transform::HeaderLowercase, "header_lowercase"),
    (Transform::StripWhitespace, "strip_whitespace"),
    (Transform::StripPseudoHeaders, "strip_pseudo_headers"),
    (Transform::UrlDecode, "url_decode"),
    (Transform::ToSha1, "to_sha1"),
];

impl Transform {
    /// The transform a keyword names (lower case).
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        ALL.iter()
            .find(|(_, known)| *known == name)
            .map(|(transform, _)| *transform)
    }

    /// The transform's keyword.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::DotPrefix => "dotprefix",
            Self::ToLowercase => "to_lowercase",
            Self::HeaderLowercase => "header_lowercase",
            Self::StripWhitespace => "strip_whitespace",
            Self::StripPseudoHeaders => "strip_pseudo_headers",
            Self::UrlDecode => "url_decode",
            Self::ToSha1 => "to_sha1",
        }
    }
}

impl fmt::Display for Transform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use super::{ALL, Transform};

    /// Verifies: REQ-IDS-4. Technique: exhaustive. Oracle: relation.
    /// Every transform of the carried set reads by its keyword and writes
    /// it back (Suricata 8, "Transformations").
    #[test]
    fn every_transform_reads_by_its_keyword() {
        for (transform, name) in ALL {
            assert_eq!(Transform::named(name), Some(transform));
            assert_eq!(transform.to_string(), name);
        }
        assert_eq!(Transform::named("from_base64"), None);
    }
}
