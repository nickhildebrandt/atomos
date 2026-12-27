// SPDX-License-Identifier: Apache-2.0

//! The names a file takes in a trash.
//!
//! A trashed file has two names in its trash directory, `files/$name` and
//! `info/$name.trashinfo`, and both must fit in one directory entry. The first name tried is
//! the file's own; each later one puts a counter before the extension, as `notes (2).txt`, so
//! that a person who sees the name in Files still knows the file.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use crate::info::SUFFIX;

/// The longest name, in bytes, a Linux file system takes in a directory (`NAME_MAX`).
const NAME_MAX: usize = 255;

/// The longest name, in bytes, of a file in a trash's `files`: with [`SUFFIX`] appended, as the
/// name of its information file, it is still at most [`NAME_MAX`] bytes.
const LONGEST: usize = NAME_MAX - SUFFIX.len();

/// The longest extension, in bytes with its dot, kept at the end of every name tried; a longer
/// tail after the last dot is taken as part of the name, not as the file's type.
const EXTENSION_LONGEST: usize = 16;

/// The name tried at the `attempt`-th try for a file whose own name is `name`.
///
/// `name` is one name in a directory: not empty, no `/`, no NUL byte, not `.` or `..`.
/// Attempts count from 1 to [`crate::ATTEMPTS`]; an `attempt` of 0 is taken as 1. Attempt 1
/// gives the file's own name; each later attempt the name with ` (attempt)` put before its
/// extension, as `notes (2).txt`. Every name given is at most `LONGEST` (245) bytes, cut at
/// the end of its stem where it is longer, and never cut inside a character of a name that is
/// UTF-8 text. Different attempts for one name give different names; one attempt for one name
/// always gives the same.
#[must_use]
pub(crate) fn candidate(name: &OsStr, attempt: u64) -> OsString {
    let (stem, extension) = split(name.as_bytes());
    let own = [cut(stem, LONGEST - extension.len()), extension].concat();
    if attempt <= 1 {
        return OsString::from_vec(own);
    }
    let marker = format!(" ({attempt})");
    let tail = marker.len() + extension.len();
    // Where stem, marker and extension fit whole, the name is longer than the own name; where
    // they do not, it is cut to one byte less than the own name. It is never the own name.
    let room = if stem.len() + tail <= LONGEST {
        LONGEST
    } else {
        own.len().saturating_sub(1)
    };
    let stem = cut(stem, room.saturating_sub(tail));
    OsString::from_vec([stem, marker.as_bytes(), extension].concat())
}

/// Splits a name into its stem and its extension.
///
/// The extension runs from the last dot to the end, where that dot is not the name's first
/// byte (a hidden name such as `.profile` has none) and the extension is at most
/// [`EXTENSION_LONGEST`] bytes; otherwise the extension is empty and the stem is the whole name.
fn split(name: &[u8]) -> (&[u8], &[u8]) {
    match name.iter().rposition(|&byte| byte == b'.') {
        Some(dot) if dot > 0 && name.len() - dot <= EXTENSION_LONGEST => name.split_at(dot),
        _ => name.split_at(name.len()),
    }
}

/// The longest beginning of `bytes` that is at most `room` bytes long; where `bytes` are UTF-8
/// text, it ends at a character's boundary, so that it is text as well.
fn cut(bytes: &[u8], room: usize) -> &[u8] {
    if bytes.len() <= room {
        return bytes;
    }
    let end = match std::str::from_utf8(bytes) {
        Ok(text) => (0..=room)
            .rev()
            .find(|&end| text.is_char_boundary(end))
            .unwrap_or(0),
        Err(_) => room,
    };
    bytes.split_at(end).0
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    use proptest::prelude::*;

    use super::{LONGEST, NAME_MAX, candidate};
    use crate::ATTEMPTS;
    use crate::info::SUFFIX;

    /// Whether `tried` is one name in a directory and the name of its information file fits too.
    fn fits(tried: &OsStr) -> bool {
        let bytes = tried.as_bytes();
        !bytes.is_empty()
            && !bytes.contains(&b'/')
            && !bytes.contains(&0)
            && tried != "."
            && tried != ".."
            && bytes.len() + SUFFIX.len() <= NAME_MAX
    }

    /// Any name in a directory as bytes: 1 to 399 of them, no NUL, no `/`, not `.` or `..`.
    fn any_name() -> impl Strategy<Value = OsString> {
        proptest::collection::vec(1_u8..=255, 1..400)
            .prop_map(|bytes| {
                bytes
                    .into_iter()
                    .map(|byte| if byte == b'/' { b'.' } else { byte })
                    .collect::<Vec<u8>>()
            })
            .prop_filter("a name, not . or ..", |bytes| {
                bytes != b"." && bytes != b".."
            })
            .prop_map(OsString::from_vec)
    }

    /// Any name in a directory that is UTF-8 text, up to 300 characters and an extension.
    fn any_text_name() -> impl Strategy<Value = String> {
        "[^/\\x00]{1,300}(\\.[a-z0-9]{1,12})?".prop_filter("a name, not . or ..", |name| {
            !matches!(name.as_str(), "." | "..")
        })
    }

    /// Verifies: the first name tried is the file's own, as section 9 asks: "The names of the
    /// files/directories in $trash/info SHOULD be somehow related to original file names."
    /// Technique: equivalence partitioning. Oracle: the specification's sentence.
    #[test]
    fn the_first_name_tried_is_the_files_own() {
        assert_eq!(
            candidate(OsStr::new("notes.txt"), 1),
            OsString::from("notes.txt")
        );
        assert_eq!(
            candidate(OsStr::new(".profile"), 1),
            OsString::from(".profile")
        );
        assert_eq!(
            candidate(OsStr::new("notes.txt"), 0),
            OsString::from("notes.txt")
        );
    }

    /// Verifies: a later name keeps the original name readable with a counter before its
    /// extension, as section 9 asks: "The names of the files/directories in $trash/info SHOULD
    /// be somehow related to original file names." Technique: equivalence partitioning.
    /// Oracle: the specification's sentence.
    #[test]
    fn a_later_name_counts_before_the_extension() {
        assert_eq!(
            candidate(OsStr::new("notes.txt"), 2),
            OsString::from("notes (2).txt")
        );
        assert_eq!(
            candidate(OsStr::new("archive.tar.gz"), 3),
            OsString::from("archive.tar (3).gz")
        );
        assert_eq!(
            candidate(OsStr::new(".profile"), 2),
            OsString::from(".profile (2)")
        );
        assert_eq!(
            candidate(OsStr::new("notes"), ATTEMPTS),
            OsString::from("notes (10000)")
        );
    }

    /// Verifies: all names tried for one file differ, also for a name of exactly the longest
    /// length that already ends in a counter, as section 6 asks: "Even if a file with the same
    /// name and location gets trashed many times, each subsequent trashing must not overwrite a
    /// previous copy." Technique: boundary value analysis. Oracle: the specification's sentence.
    #[test]
    fn every_attempt_names_another_file() {
        let crafted = format!("{} (2).txt", "a".repeat(LONGEST - 8));
        let names = [
            String::from("notes.txt"),
            crafted,
            "b".repeat(300),
            "\u{e4}".repeat(200),
        ];
        for name in names {
            let tried: HashSet<OsString> = (1..=ATTEMPTS)
                .map(|attempt| candidate(OsStr::new(&name), attempt))
                .collect();
            assert_eq!(u64::try_from(tried.len()).ok(), Some(ATTEMPTS), "{name}");
        }
    }

    /// Verifies: a name that fits is kept whole and one byte more is shortened at its stem, the
    /// extension kept, so that section 6's two names fit: "This file MUST have exactly the same
    /// name as the file or directory in $trash/files, plus the extension '.trashinfo'".
    /// Technique: boundary value analysis. Oracle: the specification's sentence and `NAME_MAX`.
    #[test]
    fn a_name_longer_than_fits_is_shortened_at_its_stem() {
        let longest = "a".repeat(LONGEST);
        assert_eq!(candidate(OsStr::new(&longest), 1), OsString::from(&longest));
        let one_more = "a".repeat(LONGEST + 1);
        assert_eq!(
            candidate(OsStr::new(&one_more), 1),
            OsString::from(&longest)
        );
        let long = format!("{}.txt", "a".repeat(246));
        let shortened = format!("{}.txt", "a".repeat(LONGEST - 4));
        assert_eq!(candidate(OsStr::new(&long), 1), OsString::from(&shortened));
    }

    /// Verifies: a name that is text is shortened at a character's boundary, so that it stays
    /// text; section 6 asks the name be stored as "the sequence of bytes produced by the file
    /// system", and a cut character is no character. Technique: boundary value analysis.
    /// Oracle: the specification's sentence.
    #[test]
    fn text_is_never_cut_inside_a_character() {
        let umlauts = "\u{e4}".repeat(123);
        assert_eq!(
            candidate(OsStr::new(&umlauts), 1),
            OsString::from("\u{e4}".repeat(122))
        );
    }

    /// Verifies: a name of bytes that are no text is shortened by bytes and still fits, as
    /// section 6 stores names as "the sequence of bytes produced by the file system".
    /// Technique: error guessing. Oracle: the specification's sentence and `NAME_MAX`.
    #[test]
    fn a_name_of_other_bytes_is_cut_by_bytes() {
        let name = OsString::from_vec(vec![0xff; LONGEST + 5]);
        assert_eq!(candidate(&name, 1), OsString::from_vec(vec![0xff; LONGEST]));
        let second = candidate(&name, 2);
        assert!(second.as_bytes().ends_with(b" (2)"));
        assert!(fits(&second));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: two attempts for one name never give one name, as section 6 asks: "the
        /// only limitation is that they must be unique within the directory." Technique:
        /// property-based testing. Oracle: the specification's sentence.
        #[test]
        fn two_attempts_never_name_the_same_file(
            name in any_name(),
            first in 1..=ATTEMPTS,
            second in 1..=ATTEMPTS,
        ) {
            prop_assume!(first != second);
            prop_assert_ne!(candidate(&name, first), candidate(&name, second));
        }

        /// Verifies: every name tried is one name in a directory and its information file's
        /// name fits as well, as section 6 asks: "This file MUST have exactly the same name as
        /// the file or directory in $trash/files, plus the extension '.trashinfo'". Technique:
        /// property-based testing. Oracle: the specification's sentence and `NAME_MAX`.
        #[test]
        fn every_name_tried_fits_with_its_information_file(
            name in any_name(),
            attempt in 1..=ATTEMPTS,
        ) {
            prop_assert!(fits(&candidate(&name, attempt)));
        }

        /// Verifies: every name tried for a name that is text is text, as section 6 stores
        /// "the sequence of bytes produced by the file system" and a cut character is none.
        /// Technique: property-based testing. Oracle: the specification's sentence.
        #[test]
        fn every_name_tried_from_text_is_text(name in any_text_name(), attempt in 1..=ATTEMPTS) {
            let tried = candidate(OsStr::new(&name), attempt);
            prop_assert!(tried.to_str().is_some());
            prop_assert!(fits(&tried));
        }

        /// Verifies: one attempt for one name always gives one name, so that a name generated
        /// and refused is the same when generated again, as section 6 describes: "this is done
        /// by generating a filename, and then opening with `O_EXCL`." Technique: property-based
        /// testing. Oracle: the specification's sentence.
        #[test]
        fn one_attempt_always_gives_one_name(name in any_name(), attempt in 1..=ATTEMPTS) {
            prop_assert_eq!(candidate(&name, attempt), candidate(&name, attempt));
        }
    }
}
