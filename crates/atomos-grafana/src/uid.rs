// SPDX-License-Identifier: Apache-2.0

//! The identifiers atomos gives what it provisions in Grafana (decision
//! 0278 section 2): a folder, a dashboard, a data source.
//!
//! Grafana takes a uid of at most [`LONGEST`] characters of
//! `[A-Za-z0-9_-]`. atomos's is the kind's letter, a hyphen and the first
//! 32 hexadecimal digits of the SHA-256 of the kind, the workload's name
//! and, for a person's dashboard, its path in the repository: 34
//! characters, stable for the same parts, apart for different ones, and
//! never taken from a file -- so that no file can take another's place by
//! writing its uid (the threat model's tampering row).

use std::fmt;

use serde::{Serialize, Serializer};

/// The most characters Grafana takes in a uid.
pub const LONGEST: usize = 40;

/// How many hexadecimal digits of the digest a uid keeps: 128 bits, far
/// past any collision a project's few hundred items could meet.
const DIGITS: usize = 32;

/// The domain of the digest a uid is taken from (§13: every digest that
/// names something says what kind of name it is).
const DOMAIN: &str = "atomos grafana uid";

/// What a uid names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A workload's folder.
    Folder,
    /// A dashboard: a workload's generated one, or a person's.
    Dashboard,
    /// A data source.
    DataSource,
}

impl Kind {
    /// The letter its uids begin with.
    #[must_use]
    pub fn letter(self) -> char {
        match self {
            Self::Folder => 'f',
            Self::Dashboard => 'd',
            Self::DataSource => 's',
        }
    }

    /// As the digest names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Folder => "folder",
            Self::Dashboard => "dashboard",
            Self::DataSource => "data source",
        }
    }
}

/// A uid atomos gives: made only by [`Uid::derived`], so that every uid
/// is one of atomos's own, within Grafana's bounds by construction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uid(String);

impl Uid {
    /// The uid of the item of `kind` that `parts` name -- the workload's
    /// name, then whatever tells two items of one kind of it apart (a
    /// data source's signal, a dashboard's path) -- each part a field of
    /// the framed digest, so that no two lists of parts meet.
    #[must_use]
    pub fn derived(kind: Kind, parts: &[&str]) -> Self {
        let mut fields: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
        fields.push(kind.word().as_bytes());
        fields.extend(parts.iter().map(|part| part.as_bytes()));
        let digest = atomos_cryptography::digest::framed(DOMAIN, &fields);
        let mut text = String::with_capacity(DIGITS + 2);
        text.push(kind.letter());
        text.push('-');
        text.push_str(&atomos_hexadecimal::encode(&digest[..DIGITS / 2]));
        Self(text)
    }

    /// Its text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Uid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for Uid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, LONGEST, Uid};

    /// Verifies: REQ-APPOBS-1. Technique: partition. Oracle: specification.
    /// One case per kind. Decision 0278 section 2's form, the kind's letter, a hyphen and 32
    /// lower-case hexadecimal digits, within Grafana's 40 characters of `[A-Za-z0-9_-]`.
    #[test]
    fn a_uid_is_its_kind_s_letter_a_hyphen_and_thirty_two_hexadecimal_digits() {
        for (kind, letter) in [
            (Kind::Folder, 'f'),
            (Kind::Dashboard, 'd'),
            (Kind::DataSource, 's'),
        ] {
            let uid = Uid::derived(kind, &["home"]);
            let text = uid.text();
            assert_eq!(text.len(), 34, "{text}");
            assert!(text.len() <= LONGEST);
            assert_eq!(text.chars().next(), Some(letter));
            assert_eq!(text.chars().nth(1), Some('-'));
            assert!(
                text[2..]
                    .chars()
                    .all(|digit| digit.is_ascii_digit() || ('a'..='f').contains(&digit)),
                "{text}"
            );
            assert_eq!(uid.to_string(), text);
        }
    }

    /// Verifies: REQ-APPOBS-1. Technique: partition. Oracle: specification.
    /// The same parts, parts moved between fields, another kind. A uid is stable for its parts and
    /// apart for any other list of them (the framing: `["ab", "c"]` is not `["a", "bc"]`).
    #[test]
    fn a_uid_is_the_same_for_its_parts_and_apart_for_any_other() {
        let one = Uid::derived(Kind::Dashboard, &["home", "dashboards/a.json"]);
        assert_eq!(
            one,
            Uid::derived(Kind::Dashboard, &["home", "dashboards/a.json"])
        );
        assert_ne!(
            Uid::derived(Kind::Dashboard, &["ab", "c"]),
            Uid::derived(Kind::Dashboard, &["a", "bc"])
        );
        assert_ne!(
            Uid::derived(Kind::Folder, &["home"]).text()[2..],
            Uid::derived(Kind::Dashboard, &["home"]).text()[2..]
        );
    }
}
