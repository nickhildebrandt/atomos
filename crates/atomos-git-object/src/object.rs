// SPDX-License-Identifier: Apache-2.0

//! What a path is walked through (`gitformat-commit` and Git's tree
//! format): the tree a commit names on its first line, `tree <name>`, and a
//! tree's entries, each `<mode> <name>` in ASCII, a NUL, and its object's
//! name in its 20 bytes -- read here, and written: an object's name, and
//! the tree of a set of files, as Git names them. The one place Git's tree
//! format and its modes are written and read, an index's modes
//! ([`crate::index`]) among them.

use std::collections::BTreeMap;

use atomos_cryptography::digest::git_object_name;

use crate::{Error, Kind, ObjectName};

/// What an entry of a tree is, by its mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A directory: another tree (`40000`).
    Tree,
    /// A file (`100644`; `100664` in trees old Git wrote, which Git
    /// reads as a file still).
    File,
    /// A file that may be run (`100755`).
    Executable,
    /// A symbolic link, its target the blob (`120000`).
    Link,
    /// Another repository's commit (`160000`).
    Submodule,
}

impl Mode {
    /// Its mode as a tree's entry writes it, in octal: what Git writes
    /// today, `100644` for a file.
    #[must_use]
    pub const fn octal(self) -> &'static [u8] {
        match self {
            Self::Tree => b"40000",
            Self::File => b"100644",
            Self::Executable => b"100755",
            Self::Link => b"120000",
            Self::Submodule => b"160000",
        }
    }

    /// The mode an entry of an index records as the number `bits`
    /// (`gitformat-index(5)`): the same five, as Git writes them today --
    /// a directory only in a sparse index.
    pub(crate) const fn of_bits(bits: u32) -> Option<Self> {
        match bits {
            0o040_000 => Some(Self::Tree),
            0o100_644 => Some(Self::File),
            0o100_755 => Some(Self::Executable),
            0o120_000 => Some(Self::Link),
            0o160_000 => Some(Self::Submodule),
            _ => None,
        }
    }

    /// The mode a tree's entry writes as `octal`.
    fn of(octal: &[u8]) -> Option<Self> {
        match octal {
            b"40000" => Some(Self::Tree),
            b"100644" | b"100664" => Some(Self::File),
            b"100755" => Some(Self::Executable),
            b"120000" => Some(Self::Link),
            b"160000" => Some(Self::Submodule),
            _ => None,
        }
    }
}

/// The tree `commit`, a commit's content, names on its first line.
///
/// # Errors
///
/// [`Error::Commit`] where its first line is no `tree <name>`, and
/// [`Error::Name`] for a name that is none.
pub fn tree_of(commit: &[u8]) -> Result<ObjectName, Error> {
    let line = commit
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let name = line.strip_prefix(b"tree ").ok_or(Error::Commit)?;
    ObjectName::read(&String::from_utf8_lossy(name))
}

/// The entry of `tree`, a tree's content, whose name is `name`, compared
/// whole: its mode and its object -- none where the tree has no entry of
/// that name. Every entry is read, so that a tree that is none is refused
/// whatever it holds.
///
/// # Errors
///
/// [`Error::Tree`] for an entry that is no mode, name and object.
pub fn entry(tree: &[u8], name: &[u8]) -> Result<Option<(Mode, ObjectName)>, Error> {
    let mut found = None;
    let mut at = 0;
    while at < tree.len() {
        let refused = || Error::Tree { at };
        let rest = &tree[at..];
        let space = rest
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(refused)?;
        let mode = Mode::of(&rest[..space]).ok_or_else(refused)?;
        let named = &rest[space + 1..];
        let end = named
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(refused)?;
        let entry = &named[..end];
        let object: [u8; 20] = named
            .get(end + 1..end + 21)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(refused)?;
        if entry.is_empty() || entry.contains(&b'/') {
            return Err(refused());
        }
        if entry == name {
            found = Some((mode, ObjectName::new(object)));
        }
        at += space + 1 + end + 21;
    }
    Ok(found)
}

/// The name Git gives the object of `kind` that holds `content`: the SHA-1
/// of its header -- its kind's word, a space, its size in decimal and a
/// NUL -- and its content.
#[must_use]
pub fn named(kind: Kind, content: &[u8]) -> ObjectName {
    let mut object = format!("{} {}\0", kind.word(), content.len()).into_bytes();
    object.extend_from_slice(content);
    ObjectName::new(git_object_name(&object))
}

/// An entry of a tree as it is written: the name it is ordered by, its
/// mode, its name, and its object's name.
type Written<'a> = (Vec<u8>, Mode, &'a [u8], ObjectName);

/// The name of Git's tree of `files`, each its path -- its directories
/// apart by `/`, no two the same, none a directory of another -- its mode
/// and its object's name, with a tree of its own for each directory
/// between.
///
/// Each directory is named by a loop, never by a call for each level: a
/// path may lie deeper than a thread's stack holds a call for each. A
/// directory's path is ordered before every path below it, so the last
/// directory left is one with none left below it: it is named, and its
/// entry given to the directory it lies in, until the root's are all
/// there.
pub fn tree<'a>(files: impl IntoIterator<Item = (&'a [u8], Mode, ObjectName)>) -> ObjectName {
    let mut root: Vec<Written<'a>> = Vec::new();
    let mut directories: BTreeMap<&'a [u8], Vec<Written<'a>>> = BTreeMap::new();
    for (path, mode, object) in files {
        let (directory, name) = split(path);
        let entry = (name.to_vec(), mode, name, object);
        if directory.is_empty() {
            root.push(entry);
        } else {
            directories.entry(directory).or_default().push(entry);
        }
    }
    while let Some((path, entries)) = directories.pop_last() {
        let (directory, name) = split(path);
        let mut ordered = name.to_vec();
        ordered.push(b'/');
        let entry = (ordered, Mode::Tree, name, written(entries));
        if directory.is_empty() {
            root.push(entry);
        } else {
            directories.entry(directory).or_default().push(entry);
        }
    }
    written(root)
}

/// `path` split at its last `/`: the directory it lies in, empty for the
/// root, and its last component.
fn split(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|byte| *byte == b'/') {
        Some(at) => (&path[..at], &path[at + 1..]),
        None => (&path[..0], path),
    }
}

/// The name of the tree object of a directory of `entries`: its entries in
/// Git's order -- by name, a directory's as if a `/` followed it -- each
/// its mode, a space, its name, a NUL and its object's twenty bytes.
fn written(mut entries: Vec<Written<'_>>) -> ObjectName {
    entries.sort_by(|one, other| one.0.cmp(&other.0));
    let mut body = Vec::new();
    for (_, mode, name, object) in entries {
        body.extend_from_slice(mode.octal());
        body.push(b' ');
        body.extend_from_slice(name);
        body.push(0);
        body.extend_from_slice(object.bytes());
    }
    named(Kind::Tree, &body)
}
