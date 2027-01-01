// SPDX-License-Identifier: Apache-2.0

//! A tree: the entries of a directory of a version (research
//! `project-store.md` §6.2, decision 0375). Each entry is a [`Name`], a
//! [`Mode`] -- a file, an executable file, a directory or a link inside the
//! project, exactly what the `files` module tells apart in a source
//! (`atomos_modulekit::sources`: Git's `0644` and `0755`, a directory, a
//! link copied as a link), so that nothing an image is built from changes --
//! and the [`Digest`] of the object it is: a blob for a file's bytes and for
//! a link's target, a tree for a directory.
//!
//! **A tree has one encoding**, and so one name. A line for each entry,
//! `<mode> <digest> <name>` and a line feed, the names in the order of their
//! bytes and each once; the empty tree is no bytes:
//!
//! ```text
//! directory sha512:9b71...e4 etc
//! executable sha512:3e1a...07 install
//! file sha512:0c5f...9d motd
//! link sha512:51d2...a8 shared
//! ```
//!
//! [`read`] takes that encoding and nothing else -- another order, a name
//! twice, a digest in capitals, a line not ended -- so that every tree it
//! reads is written again as the very bytes it was read from, and two
//! encodings of one tree cannot have two names. A name is UTF-8 as every
//! source's name is (the build's reader refuses another), of [`LONGEST`]
//! bytes at most, as a Linux file system's are, never `.` or `..`, and
//! without a `/` or a control character: one name, one entry, on one line.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use atomos_statement::Digest;

use crate::object::Kind;

/// The longest name an entry may have, in bytes: `NAME_MAX`, as every Linux
/// file system's.
pub const LONGEST: usize = 255;

/// What an entry of a tree is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    /// A file its owner may not execute: `0644` in an image.
    File,
    /// A file its owner may execute: `0755` in an image.
    Executable,
    /// A directory, its entries a tree.
    Directory,
    /// A link to a place inside the project, its target a blob.
    Link,
}

impl Mode {
    /// Every mode, in the order of their words.
    pub const EVERY: [Self; 4] = [Self::Directory, Self::Executable, Self::File, Self::Link];

    /// The word the mode is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Executable => "executable",
            Self::Directory => "directory",
            Self::Link => "link",
        }
    }

    /// The kind of object an entry of the mode names.
    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Self::Directory => Kind::Tree,
            Self::File | Self::Executable | Self::Link => Kind::Blob,
        }
    }
}

/// The name of an entry: UTF-8, [`LONGEST`] bytes at most, never `.` or
/// `..`, and without a `/` or a control character.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

atomos_error::error! {
    /// Text that is no name of an entry.
    #[error("{name:?} is no name of an entry of a tree: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Misnamed {
        /// The text.
        pub name: String,
        /// What it breaks.
        pub why: &'static str,
    }
}

impl FromStr for Name {
    type Err = Misnamed;

    fn from_str(name: &str) -> Result<Self, Misnamed> {
        let misnamed = |why| Misnamed {
            name: name.to_owned(),
            why,
        };
        if name.is_empty() || name == "." || name == ".." {
            return Err(misnamed("an entry is named, and never `.` or `..`"));
        }
        if name.len() > LONGEST {
            return Err(misnamed(
                "longer than the 255 bytes a Linux file system names a file with",
            ));
        }
        if name.contains('/') {
            return Err(misnamed("a `/` divides names, and is in none"));
        }
        if name.chars().any(char::is_control) {
            return Err(misnamed(
                "a control character, which no line of a tree may hold",
            ));
        }
        Ok(Self(name.to_owned()))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AsRef<str> for Name {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for Name {
    /// A name is ordered, compared and hashed as its text is.
    fn borrow(&self) -> &str {
        &self.0
    }
}

/// An entry of a tree, but for its name: what it is, and the object it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Entry {
    /// What it is.
    pub mode: Mode,
    /// The name of the object it is, of the kind its mode says.
    pub digest: Digest,
}

/// A directory of a version: its entries by their names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tree {
    entries: BTreeMap<Name, Entry>,
}

impl Tree {
    /// The empty tree.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// `entry` named `name`; the entry the name had before, if any.
    pub fn insert(&mut self, name: Name, entry: Entry) -> Option<Entry> {
        self.entries.insert(name, entry)
    }

    /// The entry named `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Entry> {
        self.entries.get(name)
    }

    /// Every entry, in the order of the names' bytes.
    pub fn entries(&self) -> impl Iterator<Item = (&Name, &Entry)> {
        self.entries.iter()
    }

    /// Whether it has no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Its one encoding.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut written = String::new();
        for (name, entry) in &self.entries {
            written.push_str(entry.mode.word());
            written.push(' ');
            written.push_str(&entry.digest.to_string());
            written.push(' ');
            written.push_str(&name.0);
            written.push('\n');
        }
        written.into_bytes()
    }

    /// Its name: the SHA-512 of its encoding, under the domain of trees.
    #[must_use]
    pub fn name(&self) -> Digest {
        Kind::Tree.name(&self.bytes())
    }
}

atomos_error::error! {
    /// Why bytes are no tree, by the line -- counted from one -- that is not
    /// what an encoding writes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line not of the form, or not ended by a line feed.
        #[error("line {line} is not `<mode> <digest> <name>` ended by a line feed")]
        Form {
            /// The line.
            line: usize,
        },
        /// A mode no entry has.
        #[error(
            "line {line} names the mode {word:?}, which is none of `file`, `executable`, `directory` \
             and `link`"
        )]
        Mode {
            /// The line.
            line: usize,
            /// The word it names.
            word: String,
        },
        /// A digest not written as a name is.
        #[error("line {line} names no digest")]
        Digest {
            /// The line.
            line: usize,
            /// Why.
            #[source]
            why: atomos_statement::Unnamed,
        },
        /// A name no entry may have.
        #[error("line {line} names no entry")]
        Name {
            /// The line.
            line: usize,
            /// Why.
            #[source]
            why: Misnamed,
        },
        /// A name not after the one on the line before.
        #[error(
            "line {line}'s name stands not after the one before it: a tree names each entry once, in \
             the order of the names' bytes"
        )]
        Order {
            /// The line.
            line: usize,
        },
    }
}

/// The tree `bytes` encode, in the one encoding a tree has.
///
/// # Errors
///
/// [`Error`], by the first line that is not what the encoding writes.
pub fn read(bytes: &[u8]) -> Result<Tree, Error> {
    let mut tree = Tree::new();
    let mut rest = bytes;
    let mut line = 0;
    while !rest.is_empty() {
        line += 1;
        let Some(end) = rest.iter().position(|byte| *byte == b'\n') else {
            return Err(Error::Form { line });
        };
        let text = std::str::from_utf8(&rest[..end]).map_err(|_| Error::Form { line })?;
        rest = &rest[end + 1..];
        let mut fields = text.splitn(3, ' ');
        let (Some(word), Some(digest), Some(name)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(Error::Form { line });
        };
        let mode = Mode::EVERY
            .into_iter()
            .find(|mode| mode.word() == word)
            .ok_or_else(|| Error::Mode {
                line,
                word: word.to_owned(),
            })?;
        let digest = digest
            .parse::<Digest>()
            .map_err(|why| Error::Digest { line, why })?;
        let name = name
            .parse::<Name>()
            .map_err(|why| Error::Name { line, why })?;
        if tree
            .entries
            .last_key_value()
            .is_some_and(|(last, _)| *last >= name)
        {
            return Err(Error::Order { line });
        }
        tree.entries.insert(name, Entry { mode, digest });
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use proptest::collection::btree_map;
    use proptest::prelude::{
        Just, Strategy, any, prop_assert_eq, prop_assert_ne, prop_oneof, proptest,
    };

    use super::{Entry, Error, LONGEST, Misnamed, Mode, Name, Tree, read};
    use crate::object::Kind;

    fn entry(mode: Mode, bytes: &[u8]) -> Entry {
        Entry {
            mode,
            digest: mode.kind().name(bytes),
        }
    }

    fn named(name: &str) -> Name {
        name.parse().expect("a name")
    }

    #[test]
    fn a_tree_is_written_a_line_an_entry_in_the_order_of_its_names() {
        // Technique: known answer; oracle: the encoding research
        // project-store.md §6.2 and decision 0375 state -- `<mode>
        // <digest> <name>` and a line feed, ordered by the names' bytes.
        let mut tree = Tree::new();
        let motd = entry(Mode::File, b"hello");
        let etc = entry(Mode::Directory, b"");
        assert_eq!(tree.insert(named("motd"), motd), None);
        assert_eq!(tree.insert(named("etc"), etc), None);
        assert_eq!(tree.insert(named("motd"), motd), Some(motd));
        let written = String::from_utf8(tree.bytes()).expect("text");
        assert_eq!(
            written,
            format!("directory {} etc\nfile {} motd\n", etc.digest, motd.digest)
        );
        assert_eq!(tree.name(), Kind::Tree.name(written.as_bytes()));
        assert_eq!(tree.get("motd"), Some(&motd));
        assert_eq!(tree.get("none"), None);
        assert_eq!(
            tree.entries()
                .map(|(name, _)| name.to_string())
                .collect::<Vec<_>>(),
            ["etc", "motd"]
        );
        assert!(!tree.is_empty());
        assert!(Tree::new().is_empty());
        assert_eq!(Tree::new().bytes(), b"");
        assert_eq!(read(b"").expect("the empty tree"), Tree::new());
    }

    #[test]
    fn every_mode_reads_as_the_word_it_is_written_with() {
        // Technique: equivalence partitioning over the four modes; oracle:
        // the words decision 0375 names, and the kind each entry names.
        let words: Vec<_> = Mode::EVERY.iter().map(|mode| mode.word()).collect();
        assert_eq!(words, ["directory", "executable", "file", "link"]);
        for mode in Mode::EVERY {
            let mut tree = Tree::new();
            tree.insert(named("x"), entry(mode, b"x"));
            assert_eq!(read(&tree.bytes()), Ok(tree));
            let kind = if mode == Mode::Directory {
                Kind::Tree
            } else {
                Kind::Blob
            };
            assert_eq!(mode.kind(), kind);
        }
    }

    #[test]
    fn a_name_is_one_entry_on_one_line_of_a_linux_file_system() {
        // Technique: boundary and equivalence partitioning over a name's
        // rules -- empty, `.` and `..`, the length at and past 255 bytes, a
        // `/`, a control character -- and names that pass: a space, a dot
        // in front, a letter of more than one byte at the limit; oracle:
        // NAME_MAX and the rules the module states.
        let at_the_limit = "a".repeat(LONGEST);
        let wide_at_the_limit = format!("{}\u{e9}", "a".repeat(LONGEST - 2));
        for good in [
            "motd",
            ".profile",
            "a b",
            "...",
            at_the_limit.as_str(),
            wide_at_the_limit.as_str(),
        ] {
            assert_eq!(named(good).as_ref(), good);
        }
        let past_the_limit = "a".repeat(LONGEST + 1);
        let wide_past_the_limit = format!("{}\u{e9}", "a".repeat(LONGEST - 1));
        for (bad, why) in [
            ("", "never `.` or `..`"),
            (".", "never `.` or `..`"),
            ("..", "never `.` or `..`"),
            (past_the_limit.as_str(), "255 bytes"),
            (wide_past_the_limit.as_str(), "255 bytes"),
            ("etc/motd", "a `/` divides names"),
            ("a\nb", "a control character"),
            ("a\u{7f}", "a control character"),
            ("a\u{85}", "a control character"),
        ] {
            let error: Misnamed = bad.parse::<Name>().expect_err(bad);
            assert_eq!(error.name, bad);
            let said = atomos_error::said(&error);
            assert!(said.contains(why), "{bad:?}: {said}");
        }
    }

    #[test]
    fn bytes_that_are_no_tree_are_refused_by_their_first_wrong_line() {
        // Technique: equivalence partitioning over the ways an encoding
        // can be broken; oracle: the one encoding -- each refusal names
        // the line it is on and what is wrong with it.
        let digest = Kind::Blob.name(b"x");
        let good = format!("file {digest} a\n");
        let cases: Vec<(String, Error)> = vec![
            (format!("file {digest} a"), Error::Form { line: 1 }),
            (format!("{good}file {digest}\n"), Error::Form { line: 2 }),
            ("\n".to_owned(), Error::Form { line: 1 }),
            (
                format!("socket {digest} a\n"),
                Error::Mode {
                    line: 1,
                    word: "socket".to_owned(),
                },
            ),
            (
                format!("File {digest} a\n"),
                Error::Mode {
                    line: 1,
                    word: "File".to_owned(),
                },
            ),
            (format!("{good}{good}"), Error::Order { line: 2 }),
            (
                format!("file {digest} b\nfile {digest} a\n"),
                Error::Order { line: 2 },
            ),
        ];
        for (bytes, expected) in cases {
            assert_eq!(read(bytes.as_bytes()), Err(expected), "{bytes:?}");
        }
        let upper = format!("file {} a\n", digest.to_string().to_uppercase())
            .replacen("SHA512:", "sha512:", 1);
        assert!(matches!(
            read(upper.as_bytes()),
            Err(Error::Digest { line: 1, .. })
        ));
        assert!(matches!(
            read(format!("file {digest} a/b\n").as_bytes()),
            Err(Error::Name { line: 1, .. })
        ));
        assert_eq!(read(b"file \xff a\n"), Err(Error::Form { line: 1 }));
        for (error, cause) in [
            (
                read(upper.as_bytes()).expect_err("capitals"),
                "128 lower-case hexadecimal digits",
            ),
            (
                read(format!("file {digest} .\n").as_bytes()).expect_err("dot"),
                "never `.` or `..`",
            ),
        ] {
            let said = atomos_error::said(&error);
            assert!(said.starts_with("line 1 names no "), "{said}");
            assert!(said.contains(cause), "the cause is said: {said}");
        }
    }

    fn names() -> impl Strategy<Value = Name> {
        // Printable text of up to 24 characters with spaces and letters of
        // more than one byte, never `/`, `.` or `..` alone: a name.
        "[a-z0-9 ._\u{e9}\u{4e2d}-]{1,24}"
            .prop_filter("a name", |name| name != "." && name != "..")
            .prop_map(|name| name.parse::<Name>().expect("a name by the pattern"))
    }

    fn entries() -> impl Strategy<Value = Entry> {
        (
            prop_oneof![
                Just(Mode::File),
                Just(Mode::Executable),
                Just(Mode::Directory),
                Just(Mode::Link)
            ],
            any::<[u8; 8]>(),
        )
            .prop_map(|(mode, bytes)| Entry {
                mode,
                digest: mode.kind().name(&bytes),
            })
    }

    fn trees() -> impl Strategy<Value = Tree> {
        btree_map(names(), entries(), 0..12).prop_map(|entries| Tree { entries })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn a_tree_reads_back_as_itself_and_is_written_as_it_was_read(tree in trees()) {
            // Technique: property-based (round trip both ways); oracle: the
            // one encoding -- `read` inverts `bytes`, and every encoding it
            // accepts is the one `bytes` writes.
            let bytes = tree.bytes();
            let again = read(&bytes).expect("a tree's encoding reads");
            prop_assert_eq!(&again, &tree);
            prop_assert_eq!(again.bytes(), bytes);
        }

        #[test]
        fn the_order_entries_are_put_in_changes_no_name(
            (tree, shuffled) in trees().prop_flat_map(|tree| {
                let entries: Vec<(Name, Entry)> =
                    tree.entries().map(|(name, entry)| (name.clone(), *entry)).collect();
                (Just(tree), Just(entries).prop_shuffle())
            })
        ) {
            // Technique: metamorphic -- the same entries inserted in any
            // order; oracle: one tree has one encoding and one name.
            let mut again = Tree::new();
            for (name, entry) in shuffled {
                again.insert(name, entry);
            }
            prop_assert_eq!(again.bytes(), tree.bytes());
            prop_assert_eq!(again.name(), tree.name());
        }

        #[test]
        fn a_blob_of_a_tree_s_encoding_is_another_object_than_the_tree(tree in trees()) {
            // Technique: property-based (domain separation); oracle:
            // research project-store.md §6.2 -- the kinds' domains name the
            // same bytes apart.
            prop_assert_ne!(Kind::Blob.name(&tree.bytes()), tree.name());
        }
    }
}
