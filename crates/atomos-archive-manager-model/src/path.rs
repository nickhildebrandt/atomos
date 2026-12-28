// SPDX-License-Identifier: GPL-3.0-or-later

//! An entry's name, made safe once, where it is read: a path relative to
//! the archive's root, of components that are never empty, `.` or `..`, and
//! hold neither `/` nor a zero byte.
//!
//! Every later step -- the listing, the folder view, extraction -- holds an
//! [`EntryPath`] and so cannot meet a name that climbs out of its
//! destination. Upstream left this to each back end: libarchive's
//! `ARCHIVE_EXTRACT_SECURE_NODOTDOT` for some, the command-line programs'
//! own rules for the others, and its own `_g_path_is_external_to_destination`
//! after the fact (CVE-2019-16680, CVE-2020-11736). A name is kept as bytes:
//! a tar archive's names are bytes, and a name that is not UTF-8 is written
//! back as it was read.

use std::fmt;

use crate::control::Limits;

/// Why a name read from an archive is not an entry's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// Nothing is left of it: `/`, `.`, an empty name.
    Empty,
    /// A component is `..`: the name climbs out of the archive's root.
    Parent,
    /// It holds a zero byte, which no file name can.
    Nul,
    /// It is longer than the limit.
    TooLong,
    /// It lies under more folders than the limit.
    TooDeep,
    /// A name given for one component holds a `/`.
    Separator,
    /// It is not UTF-8, which the names of a ZIP archive this program
    /// writes are said to be.
    Encoding,
}

/// A path inside an archive, relative to its root: components joined by
/// `/`, none of them empty, `.` or `..`. The root is the empty path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct EntryPath {
    /// The components joined by `/`.
    bytes: Vec<u8>,
}

impl EntryPath {
    /// The archive's root, the folder every entry lies under.
    #[must_use]
    pub fn root() -> Self {
        Self::default()
    }

    /// The entry path of a name read from an archive: a leading `/` and
    /// `./` dropped, as tar drops them, empty and `.` components dropped.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of a name that climbs out of the root, holds a zero
    /// byte, is empty, or exceeds `limits`.
    pub fn read(raw: &[u8], limits: &Limits) -> Result<Self, Refusal> {
        if raw.contains(&0) {
            return Err(Refusal::Nul);
        }
        if raw.len() > limits.name_bytes {
            return Err(Refusal::TooLong);
        }
        let mut bytes = Vec::with_capacity(raw.len());
        let mut depth = 0_usize;
        for component in raw.split(|byte| *byte == b'/') {
            match component {
                b"" | b"." => {}
                b".." => return Err(Refusal::Parent),
                _ => {
                    depth += 1;
                    if depth > limits.depth {
                        return Err(Refusal::TooDeep);
                    }
                    if !bytes.is_empty() {
                        bytes.push(b'/');
                    }
                    bytes.extend_from_slice(component);
                }
            }
        }
        if bytes.is_empty() {
            return Err(Refusal::Empty);
        }
        Ok(Self { bytes })
    }

    /// Whether this is the root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The components joined by `/`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The components, from the root down.
    pub fn components(&self) -> impl Iterator<Item = &[u8]> {
        self.bytes
            .split(|byte| *byte == b'/')
            .filter(|component| !component.is_empty())
    }

    /// How many components it has: the root has none.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.components().count()
    }

    /// The last component; nothing for the root.
    #[must_use]
    pub fn last(&self) -> &[u8] {
        self.bytes
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or_default()
    }

    /// The folder it lies in; the root for an entry at the top and for the
    /// root itself.
    #[must_use]
    pub fn parent(&self) -> Self {
        match self.bytes.iter().rposition(|byte| *byte == b'/') {
            Some(slash) => Self {
                bytes: self.bytes[..slash].to_vec(),
            },
            None => Self::root(),
        }
    }

    /// The path of `name` inside this folder.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of a name that is no single component: empty, `.`,
    /// `..`, or holding `/` or a zero byte.
    pub fn child(&self, name: &[u8]) -> Result<Self, Refusal> {
        match name {
            b"" | b"." => return Err(Refusal::Empty),
            b".." => return Err(Refusal::Parent),
            _ => {}
        }
        if name.contains(&0) {
            return Err(Refusal::Nul);
        }
        if name.contains(&b'/') {
            return Err(Refusal::Separator);
        }
        let mut bytes = self.bytes.clone();
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(name);
        Ok(Self { bytes })
    }

    /// Whether `folder` is this path or one of the folders it lies under.
    #[must_use]
    pub fn starts_with(&self, folder: &Self) -> bool {
        folder.is_root()
            || self.bytes == folder.bytes
            || (self.bytes.starts_with(&folder.bytes)
                && self.bytes.get(folder.bytes.len()) == Some(&b'/'))
    }

    /// The path below `folder`; nothing where it does not lie under it,
    /// and nothing for `folder` itself.
    #[must_use]
    pub fn below(&self, folder: &Self) -> Option<Self> {
        if folder.is_root() {
            return (!self.is_root()).then(|| self.clone());
        }
        if !self.starts_with(folder) || self.bytes.len() == folder.bytes.len() {
            return None;
        }
        Some(Self {
            bytes: self.bytes[folder.bytes.len() + 1..].to_vec(),
        })
    }

    /// The path with `folder`, which it lies under, replaced by `with`.
    #[must_use]
    pub(crate) fn moved(&self, folder: &Self, with: &Self) -> Self {
        match self.below(folder) {
            Some(below) if !with.is_root() => {
                let mut bytes = with.bytes.clone();
                bytes.push(b'/');
                bytes.extend_from_slice(&below.bytes);
                Self { bytes }
            }
            Some(below) => below,
            None if self == folder => with.clone(),
            None => self.clone(),
        }
    }

    /// The last component as a person reads it, a byte that is not UTF-8
    /// shown as the replacement character.
    #[must_use]
    pub fn file_name(&self) -> String {
        String::from_utf8_lossy(self.last()).into_owned()
    }
}

impl fmt::Display for Refusal {
    /// Why the name is none, in words; never the name, which is the
    /// person's.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "nothing is left of it",
            Self::Parent => "it climbs out of the archive's root",
            Self::Nul => "it holds a zero byte",
            Self::TooLong => "it is longer than the limit",
            Self::TooDeep => "it lies under more folders than the limit",
            Self::Separator => "it holds a /",
            Self::Encoding => "it is not UTF-8",
        })
    }
}

impl fmt::Display for EntryPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A byte that is not UTF-8 is shown as the replacement character.
        formatter.write_str(&String::from_utf8_lossy(&self.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::{EntryPath, Refusal};
    use crate::control::Limits;

    /// The entry path of `name`, which is one.
    fn path(name: &str) -> EntryPath {
        EntryPath::read(name.as_bytes(), &Limits::default())
            .unwrap_or_else(|refusal| panic!("{name}: {refusal:?}"))
    }

    /// Verifies: REQ-SEC-250. Technique: partition, every refusal.
    /// Oracle: specification (a refusal is said in words, never by the
    /// name of its variant nor by the name refused).
    #[test]
    fn a_refusal_is_said_in_words() {
        let said = [
            (Refusal::Empty, "nothing is left of it"),
            (Refusal::Parent, "it climbs out of the archive's root"),
            (Refusal::Nul, "it holds a zero byte"),
            (Refusal::TooLong, "it is longer than the limit"),
            (
                Refusal::TooDeep,
                "it lies under more folders than the limit",
            ),
            (Refusal::Separator, "it holds a /"),
            (Refusal::Encoding, "it is not UTF-8"),
        ];
        for (refusal, words) in said {
            assert_eq!(refusal.to_string(), words);
        }
    }

    #[test]
    fn a_name_beyond_the_limits_or_with_a_zero_byte_is_refused() {
        let tight = Limits {
            name_bytes: 5,
            depth: 2,
            ..Limits::default()
        };
        assert_eq!(EntryPath::read(b"abcdef", &tight), Err(Refusal::TooLong));
        assert_eq!(EntryPath::read(b"a/b/c", &tight), Err(Refusal::TooDeep));
        assert_eq!(EntryPath::read(b"a\0b", &tight), Err(Refusal::Nul));
        assert_eq!(EntryPath::read(b"//./", &tight), Err(Refusal::Empty));
        assert_eq!(
            EntryPath::read(b"./a//b/", &Limits::default()),
            Ok(path("a/b"))
        );
    }

    #[test]
    fn a_child_is_one_component() {
        let folder = path("docs");
        assert_eq!(folder.child(b"a.txt"), Ok(path("docs/a.txt")));
        assert_eq!(EntryPath::root().child(b"a.txt"), Ok(path("a.txt")));
        assert_eq!(folder.child(b""), Err(Refusal::Empty));
        assert_eq!(folder.child(b"."), Err(Refusal::Empty));
        assert_eq!(folder.child(b".."), Err(Refusal::Parent));
        assert_eq!(folder.child(b"a\0"), Err(Refusal::Nul));
        assert_eq!(folder.child(b"a/b"), Err(Refusal::Separator));
    }

    #[test]
    fn a_path_knows_its_folders_and_moves_with_one() {
        let deep = path("docs/deep/b.txt");
        assert_eq!(deep.depth(), 3);
        assert_eq!(deep.last(), b"b.txt");
        assert_eq!(deep.file_name(), "b.txt");
        assert_eq!(deep.parent(), path("docs/deep"));
        assert_eq!(path("top").parent(), EntryPath::root());
        assert!(EntryPath::root().parent().is_root());
        assert!(deep.starts_with(&path("docs")));
        assert!(deep.starts_with(&EntryPath::root()));
        assert!(deep.starts_with(&deep));
        assert!(!path("docsx/a").starts_with(&path("docs")));
        assert_eq!(deep.below(&path("docs")), Some(path("deep/b.txt")));
        assert_eq!(deep.below(&EntryPath::root()), Some(deep.clone()));
        assert_eq!(EntryPath::root().below(&EntryPath::root()), None);
        assert_eq!(deep.below(&deep), None);
        assert_eq!(deep.below(&path("other")), None);
        assert_eq!(
            deep.moved(&path("docs"), &path("papers")),
            path("papers/deep/b.txt")
        );
        assert_eq!(
            deep.moved(&path("docs"), &EntryPath::root()),
            path("deep/b.txt")
        );
        assert_eq!(
            path("docs").moved(&path("docs"), &path("papers")),
            path("papers")
        );
        assert_eq!(deep.moved(&path("other"), &path("papers")), deep);
        assert_eq!(path("a/\u{fc}").to_string(), "a/\u{fc}");
        assert_eq!(
            EntryPath::read(b"a/\xff", &Limits::default()).map(|path| path.to_string()),
            Ok("a/\u{fffd}".to_owned())
        );
    }
}
