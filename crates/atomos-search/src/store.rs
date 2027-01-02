// SPDX-License-Identifier: Apache-2.0

//! The names index kept between sessions: written to the person's own
//! cache, in their encrypted home, and read at the next session's start,
//! so that a search is answered at once while the home is walked again
//! (decision 0205).
//!
//! The file is the index's names, every directory before what it holds
//! and the names of a directory in their order ([`Names::in_order`]):
//!
//! ```text
//! file    = "atomos-search names\n" *record
//! record  = parent kind length name
//! parent  = 4 bytes, little-endian: the number of the record of the
//!           directory it is in, from 1; 0 for the home
//! kind    = 1 byte: 0 a file, 1 a directory, 2 a directory closed
//! length  = 1 byte: the name's length, 1 to 255
//! name    = the name's bytes
//! ```
//!
//! It carries no version (CONTRIBUTING §13a): before 1.0 a file of another
//! form is refused and the home walked, as it is walked at every start
//! anyway. The foldings are made again as the names are read, never taken
//! from the file. What a handle names is not kept: it is learnt again by
//! the walk.
//!
//! A file is refused whole where anything in it is not what this writes: a
//! record cut short, a directory that comes after what it holds or is no
//! directory whose contents are held, a kind or a name no index holds, a
//! name twice in one directory, more records than an index holds.

use std::io::Write as _;
use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::field::{Field, Personal};
use atomos_journal::message::search::SEARCH_KEPT_INDEX_UNREAD;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::follower::Say;
use crate::names::{Kind, Names, Node, ROOT, is_name};

/// What a file of the index starts with.
const MAGIC: &[u8] = b"atomos-search names\n";

/// The bytes of a record before its name.
const HEAD: usize = 6;

/// Why bytes are no index.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The bytes do not start as a file of the index does.
    #[error("the file does not start as the names index does")]
    Magic,
    /// A record is cut short.
    #[error("record {record} is cut short")]
    Cut {
        /// The record's number, from 1.
        record: usize,
    },
    /// A record names a directory that is not before it, is no directory
    /// whose contents are held, or holds the name already.
    #[error(
        "record {record} is in no directory held before it, or one that holds its name already"
    )]
    Parent {
        /// The record's number, from 1.
        record: usize,
    },
    /// A record's kind is none the index has.
    #[error("record {record} is of kind {kind}, which no name is")]
    Kind {
        /// The record's number, from 1.
        record: usize,
        /// The kind it says.
        kind: u8,
    },
    /// A record's name is none a directory holds.
    #[error("record {record} has a name no directory holds")]
    Name {
        /// The record's number, from 1.
        record: usize,
    },
    /// More records than an index holds.
    #[error("the file holds more names than an index holds")]
    Full,
}

/// The index's names, as the file holds them.
#[must_use]
pub fn written(names: &Names) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    // The record number each node is written as.
    let mut numbers: std::collections::BTreeMap<Node, u32> = std::collections::BTreeMap::new();
    numbers.insert(ROOT, 0);
    for (next, node) in (1_u32..).zip(names.in_order()) {
        // A directory is written before what it holds, so its number is
        // known.
        let parent = names.parent(node).unwrap_or(ROOT);
        let parent_number = numbers.get(&parent).copied().unwrap_or(0);
        let name = names.name(node);
        let kind = match names.kind(node) {
            Some(Kind::File) | None => 0,
            Some(Kind::Directory) => 1,
            Some(Kind::Closed) => 2,
        };
        bytes.extend_from_slice(&parent_number.to_le_bytes());
        bytes.push(kind);
        bytes.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        bytes.extend_from_slice(name);
        numbers.insert(node, next);
    }
    bytes
}

/// The index a file holds.
///
/// # Errors
///
/// [`Error`] for the first thing in it that is no index, as the module
/// says.
pub fn read(bytes: &[u8]) -> Result<Names, Error> {
    let mut rest = bytes.strip_prefix(MAGIC).ok_or(Error::Magic)?;
    let mut names = Names::new();
    // The node each record became, the home first.
    let mut nodes: Vec<Node> = vec![ROOT];
    while !rest.is_empty() {
        let record = nodes.len();
        let head = rest.get(..HEAD).ok_or(Error::Cut { record })?;
        let parent = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let kind = match head[4] {
            0 => Kind::File,
            1 => Kind::Directory,
            2 => Kind::Closed,
            other => {
                return Err(Error::Kind {
                    record,
                    kind: other,
                });
            }
        };
        let length = usize::from(head[5]);
        let name = rest.get(HEAD..HEAD + length).ok_or(Error::Cut { record })?;
        if !is_name(name) {
            return Err(Error::Name { record });
        }
        let parent = *nodes.get(parent).ok_or(Error::Parent { record })?;
        if names.kind(parent) != Some(Kind::Directory) || names.child(parent, name).is_some() {
            return Err(Error::Parent { record });
        }
        // Held where it is no name twice in a directory held, unless the
        // index is full.
        let node = names.insert(parent, name, kind).ok_or(Error::Full)?;
        nodes.push(node);
        rest = &rest[HEAD + length..];
    }
    Ok(names)
}

/// The index written to `path`, whole or not at all, and on the disk once
/// this returns ([`replace`]): the person's alone, as the names it holds
/// are.
///
/// # Errors
///
/// What the file system answered.
pub fn keep(names: &Names, path: &Path) -> Result<(), std::io::Error> {
    let bytes = written(names);
    replace(
        path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(&bytes),
    )
}

/// The names kept at `path` by the last session, as the service's start
/// reads them before it answers: none where there are none or they are
/// refused, which is said by `say`. It writes nothing: a start on a full
/// home reads what it kept there as on any other (REQ-FILE-13), and the
/// index is kept again only by the follower, after its first walk.
#[must_use]
pub fn kept(path: &Path, say: Say<'_>) -> Option<Names> {
    let refused = match std::fs::read(path) {
        Ok(bytes) => match read(&bytes) {
            Ok(names) => return Some(names),
            Err(error) => atomos_error::said(&error),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => atomos_error::said(&error),
    };
    say(
        Priority::Notice,
        &SEARCH_KEPT_INDEX_UNREAD,
        &format!(
            "the index kept by the last session is not read, and the home is walked before it \
             answers: {refused}"
        ),
        &[Field::new(crate::follower::PATH, &Personal(path))],
    );
    None
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{Error, HEAD, MAGIC, keep, read, written};
    use crate::names::{Kind, Names, ROOT};

    /// An index of a few names of each kind, a name the folding changes
    /// among them.
    fn sample() -> Names {
        let mut names = Names::new();
        let documents = names
            .insert(ROOT, b"Documents", Kind::Directory)
            .expect("held");
        names
            .insert(documents, b"Stra\xc3\x9fe.odt", Kind::File)
            .expect("held");
        names
            .insert(documents, b"notes.txt", Kind::File)
            .expect("held");
        names.insert(ROOT, b"target", Kind::Closed).expect("held");
        names
            .insert(ROOT, b"\xff-not-utf-8", Kind::File)
            .expect("held");
        names
    }

    /// Every path the index holds, with its kind, in order.
    fn paths(names: &Names) -> Vec<(Vec<u8>, Option<Kind>)> {
        names
            .in_order()
            .map(|node| (names.path(node), names.kind(node)))
            .collect()
    }

    /// A record as the file holds one.
    fn record(parent: u32, kind: u8, name: &[u8]) -> Vec<u8> {
        let mut record = parent.to_le_bytes().to_vec();
        record.push(kind);
        record.push(u8::try_from(name.len()).expect("short"));
        record.extend_from_slice(name);
        record
    }

    #[test]
    fn an_index_written_reads_back_as_it_was() {
        let names = sample();
        let bytes = written(&names);
        assert!(bytes.starts_with(MAGIC));
        let again = read(&bytes).expect("an index");
        assert_eq!(paths(&again), paths(&names));
        assert_eq!(again.len(), 5);
        assert_eq!(written(&again), bytes, "written again the same");
        assert_eq!(read(MAGIC).expect("empty").len(), 0);
    }

    #[test]
    fn bytes_that_are_no_index_are_refused_at_their_first_fault() {
        let start = |records: &[Vec<u8>]| [MAGIC.to_vec(), records.concat()].concat();
        let directory = record(0, 1, b"d");
        for (bytes, refused) in [
            (b"atomos-search names".to_vec(), Error::Magic),
            (
                start(&[record(0, 0, b"x")])[..MAGIC.len() + HEAD - 1].to_vec(),
                Error::Cut { record: 1 },
            ),
            (
                start(&[record(0, 0, b"xyz")])[..=MAGIC.len() + HEAD].to_vec(),
                Error::Cut { record: 1 },
            ),
            (start(&[record(1, 0, b"x")]), Error::Parent { record: 1 }),
            (
                start(&[record(0, 0, b"f"), record(1, 0, b"x")]),
                Error::Parent { record: 2 },
            ),
            (
                start(&[record(0, 2, b"c"), record(1, 0, b"x")]),
                Error::Parent { record: 2 },
            ),
            (
                start(&[directory.clone(), record(0, 0, b"d")]),
                Error::Parent { record: 2 },
            ),
            (
                start(&[record(u32::MAX, 0, b"x")]),
                Error::Parent { record: 1 },
            ),
            (
                start(&[record(0, 3, b"x")]),
                Error::Kind { record: 1, kind: 3 },
            ),
            (start(&[record(0, 0, b"")]), Error::Name { record: 1 }),
            (start(&[record(0, 0, b"..")]), Error::Name { record: 1 }),
            (start(&[record(0, 0, b"a/b")]), Error::Name { record: 1 }),
            (start(&[record(0, 0, b"a\0b")]), Error::Name { record: 1 }),
        ] {
            assert_eq!(
                read(&bytes).map(|names| names.len()),
                Err(refused.clone()),
                "{refused}"
            );
        }
        assert_eq!(
            Error::Full.to_string(),
            "the file holds more names than an index holds"
        );
    }

    #[test]
    fn an_index_kept_replaces_the_one_before_whole() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("names");
        keep(&Names::new(), &path).expect("kept");
        keep(&sample(), &path).expect("kept");
        let bytes = std::fs::read(&path).expect("read");
        assert_eq!(paths(&read(&bytes).expect("an index")), paths(&sample()));
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).expect("there").permissions(),
        );
        assert_eq!(mode & 0o7777, 0o600, "the person's alone");
        let beside: Vec<_> = std::fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(beside, ["names"], "nothing left beside it");
        let refused = keep(&sample(), &directory.path().join("missing").join("names"));
        assert!(refused.is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_after_the_magic_are_read_or_refused_without_a_panic(
            bytes in prop::collection::vec(prop::num::u8::ANY, 0..256)
        ) {
            let _ = read(&[MAGIC, &bytes].concat());
        }

        #[test]
        fn an_index_of_any_names_reads_back_as_it_was(
            tree in prop::collection::vec(
                (0_usize..8, prop::collection::vec(1_u8..=255, 1..12), 0_u8..3),
                0..40,
            )
        ) {
            let mut names = Names::new();
            let mut directories = vec![ROOT];
            for (parent, name, kind) in tree {
                let kind = [Kind::File, Kind::Directory, Kind::Closed][usize::from(kind)];
                let parent = directories[parent % directories.len()];
                if let Some(node) = names.insert(parent, &name, kind)
                    && kind == Kind::Directory
                {
                    directories.push(node);
                }
            }
            let read = read(&written(&names)).expect("an index");
            assert_eq!(paths(&read), paths(&names));
        }
    }
}
