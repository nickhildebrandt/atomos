// SPDX-License-Identifier: Apache-2.0

//! A builder's list of sums, `SHA256SUMS`: a line an artefact, its SHA-256
//! in lower-case hexadecimal, two spaces and its file's name, as GNU
//! `sha256sum` writes it in text mode -- the form a user checks a release
//! with (`sha256sum -c SHA256SUMS`, [the releases](../../../docs/releases.md)).
//!
//! The list is read in **one form only**: every name an artefact's file
//! name ([`valid_name`]), the lines in the byte order of their names with no
//! name twice, at least one line, each ended by a newline. A list in that
//! form is written back to the very bytes it was read from ([`Sums::bytes`]),
//! so that two lists are the same list exactly where they are the same
//! bytes: a comparison of two builds compares what it read, and what is
//! signed is the list that was checked.

use std::fmt;
use std::fs::File;
use std::io;
use std::path::Path;

use atomos_cryptography::digest::{self, Hashing};

/// The list's file name, in a build's directory and in a release.
pub const SUMS: &str = "SHA256SUMS";

/// The bytes of a SHA-256, as a list writes them: 64 lower-case
/// hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(String);

impl Digest {
    /// `text`, where it is a SHA-256 as a list writes one.
    #[must_use]
    pub fn of_text(text: &str) -> Option<Self> {
        (text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .then(|| Self(text.to_owned()))
    }

    /// The SHA-256 of `bytes`, one value's own, by atomos's one
    /// ([`atomos_cryptography::digest::content`]), written as a list writes
    /// it.
    #[must_use]
    pub fn of_content(bytes: &[u8]) -> Self {
        Self(atomos_hexadecimal::encode(digest::content(bytes)))
    }

    /// The SHA-256 of the file at `path`, as [`Self::of_content`] of its
    /// bytes, read a piece at a time ([`Hashing::update_from`]).
    ///
    /// # Errors
    ///
    /// The file could not be opened or read.
    pub fn of_file(path: &Path) -> Result<Self, io::Error> {
        let mut hashing = Hashing::content();
        hashing.update_from(&mut File::open(path)?)?;
        Ok(Self(atomos_hexadecimal::encode(hashing.finish())))
    }

    /// The digits.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// One artefact of a list: its file's name and its SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    /// The file's name, as [`valid_name`] has it.
    pub name: String,
    /// Its SHA-256.
    pub digest: Digest,
}

/// The longest name a file of a release has: a file name's longest on
/// Linux.
pub const LONGEST_NAME: usize = 255;

/// Whether `name` is an artefact's file name, as a list holds one: of
/// letters, digits and `.`, `_`, `-`, `+` and `~` -- a Debian package's
/// version holds the last two -- not beginning with a dot, so never `.` or
/// `..` or a hidden file, and at most [`LONGEST_NAME`] bytes. Such a name
/// is the name of a file in the list's own directory, needs no escape in
/// `sha256sum`'s form, and reads the same in every locale.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= LONGEST_NAME
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-+~".contains(&byte))
}

/// A list of sums in its one form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sums {
    entries: Vec<Entry>,
}

atomos_error::error! {
    /// Why bytes are not a list of sums.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Nothing in it.
        #[error("it lists no artefact")]
        Empty,
        /// Its last line has no newline.
        #[error("its last line is not ended by a newline")]
        Unended,
        /// A line not of the form.
        #[error(
            "line {line} is not a SHA-256 in lower-case hexadecimal, two spaces and an artefact's file name"
        )]
        Line {
            /// The line's number, from 1.
            line: usize,
        },
        /// A line out of the order of the names, or a name a second time.
        #[error("line {line} names {name}, which is not after the line before it in byte order")]
        Order {
            /// The line's number, from 1.
            line: usize,
            /// The name.
            name: String,
        },
    }
}

impl Sums {
    /// `bytes`, read as a list of sums in its one form.
    ///
    /// # Errors
    ///
    /// Where they are not one, the first line that is not named.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.is_empty() {
            return Err(Malformed::Empty);
        }
        let Some(body) = bytes.strip_suffix(b"\n") else {
            return Err(Malformed::Unended);
        };
        let mut entries: Vec<Entry> = Vec::new();
        for (index, line) in body.split(|byte| *byte == b'\n').enumerate() {
            let number = index + 1;
            let entry = std::str::from_utf8(line)
                .ok()
                .and_then(|line| line.split_once("  "))
                .and_then(|(digest, name)| {
                    Some(Entry {
                        digest: Digest::of_text(digest)?,
                        name: valid_name(name).then(|| name.to_owned())?,
                    })
                })
                .ok_or(Malformed::Line { line: number })?;
            if entries.last().is_some_and(|last| last.name >= entry.name) {
                return Err(Malformed::Order {
                    line: number,
                    name: entry.name,
                });
            }
            entries.push(entry);
        }
        Ok(Self { entries })
    }

    /// `entries`, listed in the order of their names; None where there is
    /// none, or a name is no artefact's ([`valid_name`]) or is there twice
    /// -- what no list in its one form holds.
    #[must_use]
    pub fn of(mut entries: Vec<Entry>) -> Option<Self> {
        entries.sort();
        let listed = !entries.is_empty()
            && entries.iter().all(|entry| valid_name(&entry.name))
            && entries
                .windows(2)
                .all(|pair| matches!(pair, [first, second] if first.name < second.name));
        listed.then_some(Self { entries })
    }

    /// Its artefacts, in the order of their names.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// It, written: the bytes it was read from.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut written = String::new();
        for entry in &self.entries {
            written.push_str(entry.digest.as_str());
            written.push_str("  ");
            written.push_str(&entry.name);
            written.push('\n');
        }
        written.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, Strategy, prop, prop_assert_eq, prop_oneof};
    use proptest::proptest;

    use super::{Digest, Entry, LONGEST_NAME, Malformed, Sums, valid_name};

    const A: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    const B: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    #[test]
    fn a_file_s_digest_is_its_bytes_digest_written_as_a_list_writes_it() {
        // Specification (sha256sum's text form, FIPS 180-4's SHA-256): the
        // digest of a file read a piece at a time is that of its bytes,
        // read back as the same digest; boundary, an empty file; error
        // guessing, a file that is not there.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        for bytes in [&b"abc"[..], &b""[..]] {
            let path = directory.path().join("file");
            std::fs::write(&path, bytes).expect("written");
            let digest = Digest::of_file(&path).expect("digested");
            assert_eq!(digest, Digest::of_content(bytes));
            assert_eq!(Digest::of_text(digest.as_str()), Some(digest.clone()));
        }
        assert_eq!(
            Digest::of_content(b"").as_str(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let gone = Digest::of_file(&directory.path().join("gone")).expect_err("not there");
        assert_eq!(gone.kind(), std::io::ErrorKind::NotFound);
    }

    fn entry(name: &str, digest: &str) -> Entry {
        Entry {
            name: name.to_owned(),
            digest: Digest::of_text(digest).expect("a digest"),
        }
    }

    /// An artefact's name: of the characters a name may hold.
    fn names() -> impl Strategy<Value = String> {
        "[A-Za-z0-9_+~][A-Za-z0-9._+~-]{0,20}"
    }

    /// A SHA-256 as a list writes it.
    fn digests() -> impl Strategy<Value = Digest> {
        "[0-9a-f]{64}".prop_map(|text| Digest::of_text(&text).expect("a digest"))
    }

    /// `entries` in a list's form, in the order they are given.
    fn written(entries: &[Entry]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|entry| [entry.digest.as_str(), "  ", &entry.name, "\n"])
            .collect::<String>()
            .into_bytes()
    }

    /// A list of sums, one to six artefacts.
    fn lists() -> impl Strategy<Value = Sums> {
        prop::collection::btree_map(names(), digests(), 1..6).prop_map(|map| {
            let entries: Vec<Entry> = map
                .into_iter()
                .map(|(name, digest)| Entry { name, digest })
                .collect();
            Sums::read(&written(&entries)).expect("a list")
        })
    }

    #[test]
    fn a_list_in_its_form_is_read_as_sha256sum_writes_it() {
        // Specification: GNU sha256sum's text mode, a line an artefact.
        let bytes = format!("{A}  CHECKS.txt\n{B}  atomos_0.1.0~nightly.20261222-1_amd64.deb\n");
        let read = Sums::read(bytes.as_bytes()).expect("a list");
        assert_eq!(
            read.entries(),
            [
                entry("CHECKS.txt", A),
                entry("atomos_0.1.0~nightly.20261222-1_amd64.deb", B)
            ]
        );
        assert_eq!(read.bytes(), bytes.as_bytes());
    }

    /// Verifies: REQ-SIGN-160. Technique: partition. Oracle: specification
    /// -- the one form, and FIPS 180-4's SHA-256.
    ///
    /// Entries out of order, none, a name that is no artefact's, a name
    /// twice: the list written is what reading its bytes gives, and FIPS
    /// 180-4's SHA-256 of "abc" (example B.1) is written as a list writes it.
    #[test]
    fn entries_taken_are_listed_in_the_order_of_their_names_or_refused() {
        let abc = Digest::of_content(b"abc");
        assert_eq!(
            abc.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let listed = Sums::of(vec![
            entry("b", A),
            Entry {
                name: "a".to_owned(),
                digest: abc.clone(),
            },
        ])
        .expect("a list");
        assert_eq!(listed.entries(), [entry("a", abc.as_str()), entry("b", A)]);
        assert_eq!(Sums::read(&listed.bytes()), Ok(listed));
        assert_eq!(Sums::of(Vec::new()), None);
        assert_eq!(Sums::of(vec![entry("a", A), entry(".hidden", B)]), None);
        assert_eq!(Sums::of(vec![entry("a", A), entry("a", B)]), None);
    }

    #[test]
    fn what_is_not_the_one_form_is_refused_at_its_first_wrong_line() {
        // Partition of the malformed: each way out of the form, alone.
        let refused = |text: &str| Sums::read(text.as_bytes()).err();
        assert_eq!(refused(""), Some(Malformed::Empty));
        assert_eq!(refused(&format!("{A}  a")), Some(Malformed::Unended));
        for line in [
            format!("{}  a", A.to_uppercase().replace('0', "F")),
            format!("{}  a", &A[1..]),
            format!("{A}0  a"),
            format!("{A} *a"),
            format!("{A}   a"),
            format!("{A}  "),
            format!("{A}  .hidden"),
            format!("{A}  sub/dir"),
            format!("{A}  with space"),
            format!("{A}  caf\u{e9}"),
            "\n".to_owned(),
        ] {
            assert_eq!(
                refused(&format!("{A}  a\n{line}\n")),
                Some(Malformed::Line { line: 2 }),
                "{line:?}"
            );
        }
        assert_eq!(
            Sums::read(b"\xff\n").err(),
            Some(Malformed::Line { line: 1 })
        );
        assert_eq!(
            refused(&format!("{A}  b\n{A}  a\n")),
            Some(Malformed::Order {
                line: 2,
                name: "a".to_owned()
            })
        );
        assert_eq!(
            refused(&format!("{A}  a\n{B}  a\n")),
            Some(Malformed::Order {
                line: 2,
                name: "a".to_owned()
            })
        );
    }

    #[test]
    fn an_artefact_s_name_is_a_file_name_of_its_directory_at_its_boundaries() {
        // Boundary values of the length, and the characters at the edges.
        assert!(valid_name(&"a".repeat(LONGEST_NAME)));
        assert!(!valid_name(&"a".repeat(LONGEST_NAME + 1)));
        assert!(!valid_name(""));
        for name in [".", "..", ".a", "a/b", "a b", "a\\b", "a*b", "a\nb"] {
            assert!(!valid_name(name), "{name:?}");
        }
        for name in ["a.", "a..b", "~a", "+a", "-a", "_a", "A9"] {
            assert!(valid_name(name), "{name:?}");
        }
        assert_eq!(
            Digest::of_text(A).map(|digest| digest.to_string()),
            Some(A.to_owned())
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_list_read_is_written_back_to_the_bytes_it_was_read_from(list in lists()) {
            // Invariant (round trip): one form, so the bytes are the list.
            let bytes = list.bytes();
            prop_assert_eq!(Sums::read(&bytes), Ok(list));
        }

        #[test]
        fn bytes_read_as_a_list_are_its_written_form(bytes in prop_oneof![
            lists().prop_map(|list| list.bytes()),
            prop::collection::vec(prop_oneof![Just(b'\n'), Just(b' '), Just(b'a'), Just(b'0'), Just(b'.')], 0..90),
        ]) {
            // Invariant: whatever is read is the canonical form of itself.
            if let Ok(list) = Sums::read(&bytes) {
                prop_assert_eq!(list.bytes(), bytes);
            }
        }
    }
}
