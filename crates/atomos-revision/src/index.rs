// SPDX-License-Identifier: Apache-2.0

//! Git's index, `.git/index` (`gitformat-index(5)`), versions 2, 3 and 4:
//! every path the next commit would hold, with its mode and its blob -- and
//! the tree those make, named as `git write-tree` would name it.
//!
//! What a commit of the index would be is the tree [`Index::tree`] names:
//! where it is the commit's own tree, nothing is staged. An extension whose
//! name begins with a capital is one a reader may skip, as Git says; any
//! other changes what the entries mean, and an index with one is refused
//! rather than half read: `link`, a split index whose entries are partly in
//! another file, `sdir`, a sparse index whose entries are partly
//! directories, and any Git may add after them.

use crate::object::{self, Kind, NAME, Name};

/// What is wrong with an index, or what in it this does not read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No index of version 2, 3 or 4.
    #[error("the index is not one of version 2, 3 or 4")]
    Version,
    /// Shorter than what it holds, or out of order.
    #[error("the index is malformed: {0}")]
    Malformed(&'static str),
    /// Its checksum does not hold.
    #[error("the index does not hold to its checksum")]
    Checksum,
    /// A split index (`core.splitIndex`).
    #[error("the index is split (core.splitIndex), and its entries are partly in another file")]
    Split,
    /// A sparse index (`index.sparse`).
    #[error("the index is sparse (index.sparse), and some of its entries are directories")]
    Sparse,
    /// An extension a reader has to understand, and this does not.
    #[error("the index has the extension {0:?}, which a reader has to understand to read it")]
    Extension(String),
    /// A path longer than the kernel opens.
    #[error("an entry's path is longer than {PATH_MAX} bytes, which no working tree holds")]
    Long,
    /// An entry in conflict, which no tree can hold.
    #[error("{0} is in conflict, and no tree holds a path in conflict")]
    Conflict(String),
}

/// The modes a tree holds a path with.
pub mod mode {
    /// A file.
    pub const FILE: u32 = 0o100_644;
    /// A file that may be executed.
    pub const EXECUTABLE: u32 = 0o100_755;
    /// A symbolic link.
    pub const LINK: u32 = 0o120_000;
    /// Another repository's commit: a submodule.
    pub const COMMIT: u32 = 0o160_000;
    /// A directory: a tree, in a tree; a sparse index's directory, in an
    /// index.
    pub const DIRECTORY: u32 = 0o040_000;
}

/// One path of the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its path from the top of the tree, `/` between its parts.
    pub path: Vec<u8>,
    /// Its mode: one of [`mode`]'s.
    pub mode: u32,
    /// Its object: a blob, or a submodule's commit.
    pub id: Name,
    /// Its stage: nought, or one to three while it is in conflict.
    pub stage: u8,
    /// Staged as a path to be added, with nothing of it yet
    /// (`git add --intent-to-add`).
    pub intent_to_add: bool,
    /// Left out of the working tree by a sparse checkout.
    pub skip_worktree: bool,
}

/// An index, read: its entries in Git's order, by path and stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// The entries.
    entries: Vec<Entry>,
}

/// The fixed part of an entry: ten numbers of 32 bits, the name, the flags.
const FIXED: usize = 40 + NAME + 2;

/// Where the entries start: the signature, the version and the count.
const HEADER: usize = 12;

/// The longest path the kernel opens, its nought counted: a path longer is
/// none a working tree holds. It bounds what an index makes a reader keep
/// -- version 4 writes each path as what it adds to the one before -- and
/// how deep its tree's directories go.
const PATH_MAX: usize = 4096;

impl Index {
    /// An index of version 2, 3 or 4, its checksum held where Git wrote one
    /// (`index.skipHash` writes noughts).
    ///
    /// # Errors
    ///
    /// [`Error`]: another version or none, an index cut short, entries out
    /// of order or of a mode no tree has, a path longer than a working tree
    /// holds, a checksum that does not hold, a split or sparse index, or an
    /// extension a reader has to understand.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER || &bytes[..4] != b"DIRC" {
            return Err(Error::Version);
        }
        let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if !(2..=4).contains(&version) {
            return Err(Error::Version);
        }
        let end = bytes
            .len()
            .checked_sub(NAME)
            .filter(|end| *end >= HEADER)
            .ok_or(Error::Malformed("it is cut short"))?;
        let checksum = &bytes[end..];
        if checksum.iter().any(|byte| *byte != 0) && openssl::sha::sha1(&bytes[..end]) != checksum {
            return Err(Error::Checksum);
        }
        let count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let body = &bytes[..end];
        let mut at = HEADER;
        let mut entries: Vec<Entry> = Vec::new();
        for _ in 0..count {
            let entry = entry(body, &mut at, version, entries.last())?;
            if let Some(last) = entries.last()
                && (last.path.as_slice(), last.stage) >= (entry.path.as_slice(), entry.stage)
            {
                return Err(Error::Malformed("its entries are out of order"));
            }
            entries.push(entry);
        }
        while at < end {
            let (signature, size) = body
                .get(at..at + 8)
                .map(|head| {
                    (
                        [head[0], head[1], head[2], head[3]],
                        u32::from_be_bytes([head[4], head[5], head[6], head[7]]),
                    )
                })
                .ok_or(Error::Malformed("an extension is cut short"))?;
            match &signature {
                b"link" => return Err(Error::Split),
                b"sdir" => return Err(Error::Sparse),
                [b'A'..=b'Z', ..] => {}
                _ => {
                    return Err(Error::Extension(
                        String::from_utf8_lossy(&signature).into_owned(),
                    ));
                }
            }
            at = usize::try_from(size)
                .ok()
                .and_then(|size| (at + 8).checked_add(size))
                .filter(|after| *after <= end)
                .ok_or(Error::Malformed("an extension is cut short"))?;
        }
        Ok(Self { entries })
    }

    /// The entries, in Git's order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The name of the tree a commit of the index would hold, as `git
    /// write-tree` names it: a tree for every directory, its entries in the
    /// index's order -- which is a tree's, a directory's name compared as
    /// though `/` ended it.
    ///
    /// # Errors
    ///
    /// [`Error::Conflict`] for an entry in conflict.
    pub fn tree(&self) -> Result<Name, Error> {
        if let Some(conflict) = self.entries.iter().find(|entry| entry.stage != 0) {
            return Err(Error::Conflict(
                String::from_utf8_lossy(&conflict.path).into_owned(),
            ));
        }
        Ok(tree(&self.entries, 0))
    }
}

/// The tree of `entries`, all under one directory whose path, with its `/`,
/// is `under` bytes long.
fn tree(entries: &[Entry], under: usize) -> Name {
    let mut written = Vec::new();
    let mut at = 0;
    while at < entries.len() {
        let rest = &entries[at].path[under..];
        if let Some(slash) = rest.iter().position(|byte| *byte == b'/') {
            let directory = &rest[..=slash];
            let inside = entries[at..]
                .iter()
                .take_while(|entry| entry.path[under..].starts_with(directory))
                .count();
            let named = tree(&entries[at..at + inside], under + slash + 1);
            written.extend_from_slice(format!("{:o} ", mode::DIRECTORY).as_bytes());
            written.extend_from_slice(&directory[..slash]);
            written.push(0);
            written.extend_from_slice(&named);
            at += inside;
        } else {
            let entry = &entries[at];
            written.extend_from_slice(format!("{:o} ", entry.mode).as_bytes());
            written.extend_from_slice(rest);
            written.push(0);
            written.extend_from_slice(&entry.id);
            at += 1;
        }
    }
    object::id(Kind::Tree, &written)
}

/// The entry at `at`, which it moves past.
fn entry(body: &[u8], at: &mut usize, version: u32, last: Option<&Entry>) -> Result<Entry, Error> {
    let start = *at;
    let fixed = body
        .get(start..start + FIXED)
        .ok_or(Error::Malformed("an entry is cut short"))?;
    let number = |word: usize| {
        u32::from_be_bytes([
            fixed[4 * word],
            fixed[4 * word + 1],
            fixed[4 * word + 2],
            fixed[4 * word + 3],
        ])
    };
    let mode = number(6);
    if ![
        mode::FILE,
        mode::EXECUTABLE,
        mode::LINK,
        mode::COMMIT,
        mode::DIRECTORY,
    ]
    .contains(&mode)
    {
        return Err(Error::Malformed("an entry has a mode no tree holds"));
    }
    let mut id = [0u8; NAME];
    id.copy_from_slice(&fixed[40..40 + NAME]);
    let flags = u16::from_be_bytes([fixed[40 + NAME], fixed[41 + NAME]]);
    let mut after = start + FIXED;
    let (intent_to_add, skip_worktree) = if flags & 0x4000 == 0 {
        (false, false)
    } else {
        if version < 3 {
            return Err(Error::Malformed("an entry of version 2 has extended flags"));
        }
        let extended = body
            .get(after..after + 2)
            .map(|two| u16::from_be_bytes([two[0], two[1]]))
            .ok_or(Error::Malformed("an entry is cut short"))?;
        after += 2;
        (extended & 0x2000 != 0, extended & 0x4000 != 0)
    };
    let path = if version == 4 {
        let (strip, used) = varint(&body[after..])?;
        after += used;
        let previous = last.map_or(&[][..], |last| last.path.as_slice());
        let kept = usize::try_from(strip)
            .ok()
            .and_then(|strip| previous.len().checked_sub(strip))
            .ok_or(Error::Malformed(
                "an entry strips more than the path before it",
            ))?;
        let suffix = nul_ended(&body[after..])?;
        after += suffix.len() + 1;
        let mut path = previous[..kept].to_vec();
        path.extend_from_slice(suffix);
        path
    } else {
        let path = nul_ended(&body[after..])?.to_vec();
        // Padded with noughts to a multiple of eight, at least one.
        after = start + (after - start + path.len() + 8) / 8 * 8;
        if after > body.len() {
            return Err(Error::Malformed("an entry is cut short"));
        }
        path
    };
    if path.len() >= PATH_MAX {
        return Err(Error::Long);
    }
    // An entry without a path is one a split index's file replaces in the
    // shared one it links to (`gitformat-index(5)`): no other index has one.
    if path.is_empty() {
        return Err(Error::Split);
    }
    let length = usize::from(flags & 0x0fff);
    if (length < 0x0fff && length != path.len()) || (length == 0x0fff && path.len() < 0x0fff) {
        return Err(Error::Malformed("an entry's length is not its path's"));
    }
    let proper = !path.is_empty()
        && !path.starts_with(b"/")
        && !path.ends_with(b"/")
        && path
            .split(|byte| *byte == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b".." && part != b".git");
    if !proper {
        return Err(Error::Malformed("an entry's path is no path in a tree"));
    }
    *at = after;
    Ok(Entry {
        path,
        mode,
        id,
        stage: u8::try_from((flags >> 12) & 0x3).unwrap_or(0),
        intent_to_add,
        skip_worktree,
    })
}

/// The bytes up to the next nought.
fn nul_ended(bytes: &[u8]) -> Result<&[u8], Error> {
    bytes
        .iter()
        .position(|byte| *byte == 0)
        .map(|end| &bytes[..end])
        .ok_or(Error::Malformed("an entry's path does not end"))
}

/// A number written Git's own way, as version 4 writes how much of the
/// path before an entry's to strip: seven bits a byte, the most significant
/// first, one added for every byte after the first.
fn varint(bytes: &[u8]) -> Result<(u64, usize), Error> {
    let cut = Error::Malformed("an entry is cut short");
    let (&first, mut rest) = bytes.split_first().ok_or(cut)?;
    let mut value = u64::from(first & 0x7f);
    let mut more = first & 0x80 != 0;
    let mut used = 1;
    while more {
        let (&byte, after) = rest
            .split_first()
            .ok_or(Error::Malformed("an entry is cut short"))?;
        rest = after;
        used += 1;
        value = value
            .checked_add(1)
            .filter(|value| value.leading_zeros() >= 7)
            .ok_or(Error::Malformed(
                "an entry strips more than the path before it",
            ))?
            << 7
            | u64::from(byte & 0x7f);
        more = byte & 0x80 != 0;
    }
    Ok((value, used))
}

#[cfg(test)]
mod tests {
    use super::{Entry, Error, Index, mode, varint};
    use crate::object::{Kind, id};

    /// An entry of `path` and `mode`, staged as `bytes`.
    fn staged(path: &str, mode: u32, bytes: &[u8]) -> Entry {
        Entry {
            path: path.as_bytes().to_vec(),
            mode,
            id: id(Kind::Blob, bytes),
            stage: 0,
            intent_to_add: false,
            skip_worktree: false,
        }
    }

    /// An index of `version` holding `entries`, as Git writes one, with
    /// `extensions` after them.
    fn written(version: u32, entries: &[Entry], extensions: &[u8]) -> Vec<u8> {
        let mut bytes = b"DIRC".to_vec();
        bytes.extend_from_slice(&version.to_be_bytes());
        bytes.extend_from_slice(&u32::try_from(entries.len()).expect("few").to_be_bytes());
        let mut previous: &[u8] = &[];
        for entry in entries {
            let start = bytes.len();
            bytes.extend_from_slice(&[0; 24]);
            bytes.extend_from_slice(&entry.mode.to_be_bytes());
            bytes.extend_from_slice(&[0; 12]);
            bytes.extend_from_slice(&entry.id);
            let extended = entry.intent_to_add || entry.skip_worktree;
            let length = u16::try_from(entry.path.len().min(0xfff)).expect("short");
            let flags = length | u16::from(entry.stage) << 12 | if extended { 0x4000 } else { 0 };
            bytes.extend_from_slice(&flags.to_be_bytes());
            if extended {
                let more = if entry.intent_to_add { 0x2000u16 } else { 0 }
                    | if entry.skip_worktree { 0x4000 } else { 0 };
                bytes.extend_from_slice(&more.to_be_bytes());
            }
            if version == 4 {
                let common = previous
                    .iter()
                    .zip(&entry.path)
                    .take_while(|(a, b)| a == b)
                    .count();
                let strip = u8::try_from(previous.len() - common).expect("short");
                bytes.push(strip);
                bytes.extend_from_slice(&entry.path[common..]);
                bytes.push(0);
            } else {
                bytes.extend_from_slice(&entry.path);
                let padded = (bytes.len() - start + 8) / 8 * 8;
                bytes.resize(start + padded, 0);
            }
            previous = &entry.path;
        }
        bytes.extend_from_slice(extensions);
        let checksum = openssl::sha::sha1(&bytes);
        bytes.extend_from_slice(&checksum);
        bytes
    }

    fn tree_of(entries: &[Entry]) -> String {
        hex::encode(
            Index {
                entries: entries.to_vec(),
            }
            .tree()
            .expect("a tree"),
        )
    }

    #[test]
    fn an_index_of_every_version_reads_back_its_entries() {
        let entries = vec![
            staged("a.txt", mode::FILE, b"a\n"),
            staged("bin/run", mode::EXECUTABLE, b"#!/bin/sh\n"),
            Entry {
                intent_to_add: true,
                ..staged("bin/rundown", mode::FILE, b"")
            },
            Entry {
                skip_worktree: true,
                ..staged("link", mode::LINK, b"a.txt")
            },
        ];
        for version in [3, 4] {
            let read =
                Index::read(&written(version, &entries, b"TREE\0\0\0\x02xy")).expect("an index");
            assert_eq!(read.entries(), entries.as_slice(), "version {version}");
        }
        let plain: Vec<Entry> = entries
            .iter()
            .map(|entry| Entry {
                intent_to_add: false,
                skip_worktree: false,
                ..entry.clone()
            })
            .collect();
        let read = Index::read(&written(2, &plain, b"")).expect("an index");
        assert_eq!(read.entries(), plain.as_slice());
    }

    #[test]
    fn a_checksum_of_noughts_is_one_git_did_not_write() {
        let mut bytes = written(2, &[staged("a", mode::FILE, b"")], b"");
        let end = bytes.len() - 20;
        bytes[end..].fill(0);
        assert!(Index::read(&bytes).is_ok());
        bytes[end] = 1;
        assert_eq!(Index::read(&bytes), Err(Error::Checksum));
    }

    #[test]
    fn the_tree_of_an_index_is_named_as_git_names_it() {
        // `git write-tree` of an empty index, and of one file, `a`, holding
        // "a\n": 4b825dc6... and aaff7498... -- and of `a.txt`, `a/b` and `a0`
        // in Git's order, the tree Git writes for them.
        assert_eq!(tree_of(&[]), "4b825dc642cb6eb9a060e54bf8d69288fbee4904");
        assert_eq!(
            tree_of(&[staged("a", mode::FILE, b"a\n")]),
            "aaff74984cccd156a469afa7d9ab10e4777beb24"
        );
        let nested = [
            staged("a.txt", mode::FILE, b""),
            staged("a/b", mode::FILE, b""),
            staged("a0", mode::EXECUTABLE, b""),
        ];
        assert_eq!(tree_of(&nested), "4e5f3488f2ed8b4863b3235967f9ba859f576f50");
    }

    #[test]
    fn a_path_in_conflict_has_no_tree() {
        let conflict = Index {
            entries: vec![Entry {
                stage: 2,
                ..staged("a", mode::FILE, b"")
            }],
        };
        assert_eq!(conflict.tree(), Err(Error::Conflict("a".to_owned())));
    }

    #[test]
    fn a_split_or_sparse_index_is_refused_rather_than_half_read() {
        let one = [staged("a", mode::FILE, b"")];
        assert_eq!(
            Index::read(&written(2, &one, b"link\0\0\0\0")),
            Err(Error::Split)
        );
        assert_eq!(
            Index::read(&written(2, &one, b"sdir\0\0\0\0")),
            Err(Error::Sparse)
        );
        // A name in lower case is one a reader has to understand; one in
        // capitals, as `TREE` and `UNTR`, one it may skip.
        assert_eq!(
            Index::read(&written(2, &one, b"newx\0\0\0\0")),
            Err(Error::Extension("newx".to_owned()))
        );
        assert!(Index::read(&written(2, &one, b"NEWX\0\0\0\x01z")).is_ok());
        // An entry a split index replaces has no path, and comes before the
        // extension that says it is split.
        assert_eq!(
            Index::read(&written(2, &[staged("", mode::FILE, b"")], b"")),
            Err(Error::Split)
        );
    }

    #[test]
    fn a_long_path_is_counted_as_git_counts_it() {
        // The longest the kernel opens, 4095 bytes and a nought: its length
        // is past what the flags hold, which say 0xfff.
        let long = "d/".repeat(0x7ff) + "f";
        assert_eq!(long.len(), 4095);
        let entries = [staged(&long, mode::FILE, b"")];
        let read = Index::read(&written(2, &entries, b"")).expect("an index");
        assert_eq!(read.entries()[0].path.len(), long.len());
        assert_eq!(
            read.tree().map(|_| ()),
            Ok(()),
            "a tree 2048 directories deep"
        );
        for version in [2, 4] {
            let longer = [staged(&format!("{long}x"), mode::FILE, b"")];
            assert_eq!(
                Index::read(&written(version, &longer, b"")),
                Err(Error::Long)
            );
        }
    }

    #[test]
    fn an_index_cut_short_or_out_of_order_is_refused() {
        let one = written(2, &[staged("a", mode::FILE, b"")], b"");
        let malformed = |bytes: Vec<u8>| {
            let mut bytes = bytes;
            let end = bytes.len() - 20;
            let checksum = openssl::sha::sha1(&bytes[..end]);
            bytes[end..].copy_from_slice(&checksum);
            Index::read(&bytes)
        };
        assert_eq!(Index::read(b"DIRC"), Err(Error::Version));
        assert_eq!(Index::read(b"CRID\0\0\0\x02\0\0\0\0"), Err(Error::Version));
        let mut version = one.clone();
        version[7] = 5;
        assert_eq!(Index::read(&version), Err(Error::Version));
        assert_eq!(
            Index::read(b"DIRC\0\0\0\x02\0\0\0\0"),
            Err(Error::Malformed("it is cut short"))
        );
        let mut counted = one.clone();
        counted[11] = 2;
        assert_eq!(
            malformed(counted),
            Err(Error::Malformed("an entry is cut short"))
        );
        let mut moded = one.clone();
        moded[36..40].copy_from_slice(&0o100_600u32.to_be_bytes());
        assert_eq!(
            malformed(moded),
            Err(Error::Malformed("an entry has a mode no tree holds"))
        );
        let mut extended = one.clone();
        extended[12 + 60] |= 0x40;
        assert_eq!(
            malformed(extended),
            Err(Error::Malformed("an entry of version 2 has extended flags"))
        );
        let mut length = one.clone();
        length[12 + 61] = 2;
        assert_eq!(
            malformed(length),
            Err(Error::Malformed("an entry's length is not its path's"))
        );
        let twice = written(
            2,
            &[staged("b", mode::FILE, b""), staged("a", mode::FILE, b"")],
            b"",
        );
        assert_eq!(
            Index::read(&twice),
            Err(Error::Malformed("its entries are out of order"))
        );
        for path in [
            "/a",
            "a/",
            "a/\x2fb",
            "a/./b",
            "../a",
            ".git/config",
            "a/.git",
        ] {
            assert_eq!(
                Index::read(&written(2, &[staged(path, mode::FILE, b"")], b"")),
                Err(Error::Malformed("an entry's path is no path in a tree")),
                "{path}"
            );
        }
        let mut unpadded = written(2, &[staged("ab", mode::FILE, b"")], b"");
        unpadded.truncate(12 + 62 + 3);
        unpadded.extend_from_slice(&[0; 20]);
        assert_eq!(
            Index::read(&unpadded),
            Err(Error::Malformed("an entry is cut short"))
        );
        let mut endless = one[..one.len() - 20].to_vec();
        let path_at = 12 + 62;
        endless.truncate(path_at + 1);
        endless.extend_from_slice(&[0; 20]);
        assert_eq!(
            Index::read(&endless),
            Err(Error::Malformed("an entry's path does not end"))
        );
        let mut extension = one[..one.len() - 20].to_vec();
        extension.extend_from_slice(b"TREE\0\0\0\x09ab");
        assert_eq!(
            malformed([extension, vec![0; 20]].concat()),
            Err(Error::Malformed("an extension is cut short"))
        );
        let mut head = one[..one.len() - 20].to_vec();
        head.extend_from_slice(b"TRE");
        assert_eq!(
            malformed([head, vec![0; 20]].concat()),
            Err(Error::Malformed("an extension is cut short"))
        );
    }

    #[test]
    fn version_four_strips_what_the_path_before_says() {
        let entries = [
            staged("crates/a", mode::FILE, b""),
            staged("crates/b", mode::FILE, b""),
        ];
        let bytes = written(4, &entries, b"");
        assert_eq!(Index::read(&bytes).expect("an index").entries(), &entries);
        let mut greedy = bytes.clone();
        // The second entry's strip, after the first entry's 62 + 1 + 9 bytes.
        greedy[12 + 62 + 1 + 9 + 62] = 9;
        let end = greedy.len() - 20;
        let checksum = openssl::sha::sha1(&greedy[..end]);
        greedy[end..].copy_from_slice(&checksum);
        assert_eq!(
            Index::read(&greedy),
            Err(Error::Malformed(
                "an entry strips more than the path before it"
            ))
        );
    }

    #[test]
    fn a_strip_is_read_as_git_writes_it() {
        assert_eq!(varint(&[5]), Ok((5, 1)));
        assert_eq!(varint(&[0x80, 0x02]), Ok((130, 2)));
        assert_eq!(varint(&[]), Err(Error::Malformed("an entry is cut short")));
        assert_eq!(
            varint(&[0x80]),
            Err(Error::Malformed("an entry is cut short"))
        );
        assert_eq!(
            varint(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]),
            Err(Error::Malformed(
                "an entry strips more than the path before it"
            ))
        );
    }

    proptest::proptest! {
        #[test]
        fn an_index_of_any_paths_reads_back_in_every_version(
            paths in proptest::collection::btree_set("[a-z]{1,6}(/[a-z]{1,6}){0,2}", 1..12),
        ) {
            // A path that is another's directory cannot be a file beside it.
            let entries: Vec<Entry> = paths
                .iter()
                .filter(|path| !paths.iter().any(|other| other.starts_with(&format!("{path}/"))))
                .map(|path| staged(path, mode::FILE, path.as_bytes()))
                .collect();
            for version in [2, 3, 4] {
                let read = Index::read(&written(version, &entries, b"")).expect("an index");
                proptest::prop_assert_eq!(read.entries(), entries.as_slice());
            }
        }
    }
}
