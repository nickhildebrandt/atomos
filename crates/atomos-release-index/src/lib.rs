// SPDX-License-Identifier: Apache-2.0

//! The release index: what a line of atomos holds at one version, signed
//! by the release signer, dated and expiring (decision 0300; roadmap
//! M24.7). It is TUF's split of two roles (TUF 1.0.37 §2.1, the snapshot
//! and the timestamp), each a C2SP signed note
//! (<https://c2sp.org/signed-note>) under RFC 10073's composite, each under
//! a namespace of its own, so that a signature over one is none over the
//! other:
//!
//! - **the index** ([`index`]): the line, a version that rises with every
//!   signing, an expiry, and each recipe of the line -- its upstream
//!   version, the moment its project signed that release, the key its build
//!   is kept under and its result's SHA-256. Its **date** is the newest of
//!   those moments: derived, never written, so that an index signed again
//!   for its expiry alone keeps its date, and the base built from it the
//!   same bytes on any day. The date is the `SOURCE_DATE_EPOCH` of a base
//!   built from the index (Q-277 as amended by decision 0300), as each
//!   recipe's own is its release's moment;
//! - **the timestamp** ([`timestamp`]): which index is the newest -- its
//!   version, size and SHA-512 -- and until when that is known. It expires
//!   within two days and is signed again every twelve hours; the index
//!   only when the line changes or its month runs out. The split is what Debian's
//!   archive lacked: its `InRelease` was signed again with a new date while
//!   naming every index as before (measured 2026-12-09, Q-277), so its date
//!   could not be an image's.
//!
//! The release signer signs a note of either kind only through a typed
//! request of [`sign`] -- [`sign::SignIndex`] or [`sign::SignTimestamp`] --
//! which checks the index's every condition itself from the state the
//! signer keeps of the line ([`sign::Kept`]): each version one above the
//! last it signed, each expiry its own lifetime from now, no release dated
//! after the signing, no date behind the last index's, and a timestamp
//! only over the newest index it signed, unexpired. A reader holds what it
//! fetched to the signer's key through [`verify`]: the newest index of the
//! line it follows only through a timestamp of that line that names its
//! bytes, both unexpired and neither below the highest versions it has
//! seen; a pinned index through its SHA-512 alone, since a pin is no claim
//! about freshness and an expired index never stops a build.
//!
//! The index names, beside its recipes, the **packs** the release publishes
//! of its components (decision 0306): each by the SHA-256 and the length of
//! its table of contents. Where a release lies -- `timestamp/<line>`,
//! `index/<line>/<version>` and `packs/<sha256>`, one directory form on a
//! server, a mirror and a release medium -- is [`layout`]'s, written
//! through atomos-ledger's write-once store, the timestamp alone replaced.
//!
//! What a build pinned is behind the newest when the newest is the same
//! line's at a higher version ([`index::Index::behind`]): the base line's
//! form of Q-372's warning that a lock list is behind.

#![forbid(unsafe_code)]

pub mod index;
pub mod layout;
pub mod sign;
pub mod timestamp;
pub mod verify;

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// The longest word of an index: a line's name, a recipe's name or its
/// upstream version.
pub const WORD: usize = 128;

/// A word of an index: a line's or a recipe's name, or an upstream
/// version -- ASCII letters, digits and `.`, `_`, `+`, `~`, `-`, beginning
/// with a letter or a digit, 1 to [`WORD`] bytes -- so that a line of the
/// index parts at its spaces alone, and no word is a path, a quote or a
/// variable of a shell, whoever joins it into something.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Word(String);

impl Word {
    /// `text` as a word, where it is one.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let fits = (1..=WORD).contains(&text.len())
            && text
                .bytes()
                .next()
                .is_some_and(|first| first.is_ascii_alphanumeric())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._+~-".contains(&byte));
        fits.then(|| Self(text.to_owned()))
    }

    /// The word's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Word {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// `moment` in seconds since 1970, as the notes write a moment; a clock
/// set before 1970 reads as 1970.
#[must_use]
pub fn seconds(moment: SystemTime) -> u64 {
    moment
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The `N` bytes `text` writes in lower-case hexadecimal, in that form and
/// no other.
fn digest<const N: usize>(text: &str) -> Option<[u8; N]> {
    let lower = text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    let mut bytes = [0; N];
    (lower && hex::decode_to_slice(text, &mut bytes).is_ok()).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{WORD, Word, digest, seconds};

    /// Requirement: a word parts a line at its spaces alone. Technique:
    /// boundary value analysis at its length and its bytes. Oracle: the
    /// rule of [`Word`].
    #[test]
    fn a_word_is_printable_ascii_without_a_space_up_to_its_length() {
        assert_eq!(Word::new("3.5.10").expect("a word").as_str(), "3.5.10");
        assert_eq!(
            Word::new(&"a".repeat(WORD)).map(|word| word.0.len()),
            Some(WORD)
        );
        assert!(Word::new("1.0+git~rc_2-x").is_some());
        for text in [
            "",
            "a b",
            "a\tb",
            "\u{e4}",
            "a\n",
            "a/b",
            "..",
            ".a",
            "-a",
            "a$b",
            "a\"b",
            &"a".repeat(WORD + 1),
        ] {
            assert_eq!(Word::new(text), None, "{text:?}");
        }
        assert_eq!(Word::new("base").expect("a word").to_string(), "base");
    }

    /// Requirement: a digest has one written form. Technique: error
    /// guessing. Oracle: lower-case hexadecimal of its length.
    #[test]
    fn a_digest_is_read_in_lower_case_hexadecimal_of_its_length_alone() {
        assert_eq!(digest::<2>("0aff"), Some([0x0a, 0xff]));
        for text in ["0AFF", "0af", "0aff00", "0ag0", " 0af"] {
            assert_eq!(digest::<2>(text), None, "{text:?}");
        }
    }

    /// Requirement: a moment is written in seconds since 1970. Technique:
    /// boundary value analysis at 1970. Oracle: the definition.
    #[test]
    fn a_moment_is_its_seconds_since_1970_and_none_before() {
        let after = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        let before = |seconds: u64| UNIX_EPOCH - Duration::from_secs(seconds);
        assert_eq!(seconds(after(1_796_135_136)), 1_796_135_136);
        assert_eq!(seconds(before(1)), 0);
    }
}
