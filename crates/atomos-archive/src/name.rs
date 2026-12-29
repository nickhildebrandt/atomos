// SPDX-License-Identifier: Apache-2.0

//! The name of an archive's member, checked once where it is read
//! ([decision 0135](../../../docs/decisions/0135-tar-and-zip-are-atomos-s-own.md)
//! §7 as amended 2026-12-27): a path relative to the archive's root, of
//! components joined by `/`, none of them empty, `.` or `..`, holding no
//! zero byte, within a bound of its bytes and of its depth.
//!
//! Every place where a member's name becomes a path -- the Archive
//! Manager's listing and extraction, an OCI layer applied, a release's
//! content pinned and the same release unpacked for its build, a
//! toolchain's tarball laid, a Debian package's files read and laid into
//! an image's root, a crate's `.crate` unpacked for a Cargo project's
//! build -- holds a [`Name`], and so cannot meet a name that
//! climbs out of where it is laid: the refusal of `..`, of an absolute
//! name and of a zero byte is this type's, written once, and a release is
//! verified and built from one reading of each name. Where a name is then
//! laid -- beneath a destination by `openat2`, past a link that leads out,
//! over a name laid before -- stays each caller's. Upstream left the name
//! to every extractor, and paid for it: file-roller's
//! `_g_path_is_external_to_destination` after the fact (CVE-2019-16680,
//! CVE-2020-11736).
//!
//! A name is read in one of two [`Form`]s: normalised, as tar extracts a
//! member and a layer is applied -- a leading `/` and empty and `.`
//! components dropped -- or canonical, as `git archive` writes one, where
//! any of them refuses it. It is kept as bytes: a tar archive's names are
//! bytes, and a name that is not UTF-8 is written back as it was read; a
//! caller that lays names as text asks for it ([`Name::text`]).

use std::collections::BTreeSet;
use std::fmt;

/// The most bytes a name or a link's target may have: Linux's `PATH_MAX`,
/// the longest path the kernel takes in one call. It is the one bound of
/// both sides -- every writer here refuses a name, or a link's target it
/// writes, longer than it, by its format's own error and before a byte of
/// the member or entry is written, and it is the bound
/// `atomos-archive-read`'s readers take by default -- so that what atomos
/// writes, atomos reads.
pub const NAME_BYTES: usize = 4096;

/// The most components a name may have: as many one-byte components as
/// [`NAME_BYTES`] holds with a `/` between each.
pub const DEPTH: usize = NAME_BYTES / 2;

/// How a name is read: where formats differ, the difference is this, never
/// a second reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// As GNU tar extracts a member and an OCI layer is applied: a leading
    /// `/`, and empty and `.` components, dropped; a `..` refused.
    Normalised,
    /// As `git archive` writes a member: a directory's one trailing `/`
    /// taken, and a leading `/`, an empty, `.` or `..` component refused.
    Canonical,
}

/// How long and how deep a name may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes it may have, as the archive writes it.
    pub bytes: usize,
    /// The most components it may have.
    pub depth: usize,
}

impl Default for Bounds {
    /// Names as long and as deep as Linux takes them: [`NAME_BYTES`] and
    /// [`DEPTH`].
    fn default() -> Self {
        Self {
            bytes: NAME_BYTES,
            depth: DEPTH,
        }
    }
}

/// Why bytes are no member's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Refusal {
    /// Nothing is left of it: an empty name, or one of slashes and `.`
    /// alone.
    #[error("it names nothing: no component is left of it")]
    Empty,
    /// A component is `..`: the name climbs out of the archive's root.
    #[error("a component is `..`, which climbs out of the archive's root")]
    Parent,
    /// It holds a zero byte, which no file name can.
    #[error("it holds a zero byte, which no file name can")]
    Nul,
    /// It has more bytes than its bound.
    #[error("it is longer than its bound")]
    TooLong,
    /// It has more components than its bound.
    #[error("it lies under more folders than its bound")]
    TooDeep,
    /// A name given for one component holds a `/`.
    #[error("a name given for one component holds a `/`")]
    Separator,
    /// Read canonical, it begins with `/`.
    #[error("it begins with `/`, an absolute name, which a canonical name never is")]
    Absolute,
    /// Read canonical, a component is empty or `.`.
    #[error("a component is empty or `.`, which a canonical name holds none of")]
    NonCanonical,
    /// It lies outside the archive's one top directory.
    #[error("it lies outside the archive's one top directory, which its first member named")]
    Outside,
}

/// A member's name: components joined by `/`, none of them empty, `.` or
/// `..`, and none holding a zero byte. The root is the empty name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Name {
    /// The components joined by `/`.
    bytes: Vec<u8>,
}

impl Name {
    /// The archive's root, the folder every member lies under.
    #[must_use]
    pub fn root() -> Self {
        Self::default()
    }

    /// The name of `raw`, as an archive wrote it, read in `form` within
    /// `bounds`. The first rule it breaks, from the left, says why it is
    /// none: a zero byte, then its length, then (read canonical) a leading
    /// `/`, then each component in turn.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of a name that holds a zero byte, exceeds `bounds`,
    /// climbs out of the root, is empty, or -- read [`Form::Canonical`] --
    /// is absolute or holds an empty or `.` component.
    pub fn read(raw: &[u8], form: Form, bounds: Bounds) -> Result<Self, Refusal> {
        if raw.contains(&0) {
            return Err(Refusal::Nul);
        }
        if raw.len() > bounds.bytes {
            return Err(Refusal::TooLong);
        }
        let raw = match form {
            Form::Normalised => raw,
            Form::Canonical if raw.starts_with(b"/") => return Err(Refusal::Absolute),
            // A directory's name ends in one `/`, as tar writes it.
            Form::Canonical => raw.strip_suffix(b"/").unwrap_or(raw),
        };
        let mut bytes = Vec::with_capacity(raw.len());
        let mut depth = 0_usize;
        for component in raw.split(|byte| *byte == b'/') {
            match component {
                b"" | b"." if form == Form::Normalised => {}
                b"" if raw.is_empty() => return Err(Refusal::Empty),
                b"" | b"." => return Err(Refusal::NonCanonical),
                b".." => return Err(Refusal::Parent),
                _ => {
                    depth += 1;
                    if depth > bounds.depth {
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

    /// Whether it is within `bounds`: a name made of components a person
    /// gave ([`Name::child`]) is held to them as a name read is.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooLong`] or [`Refusal::TooDeep`].
    pub fn within(&self, bounds: Bounds) -> Result<(), Refusal> {
        if self.bytes.len() > bounds.bytes {
            return Err(Refusal::TooLong);
        }
        if self.depth() > bounds.depth {
            return Err(Refusal::TooDeep);
        }
        Ok(())
    }

    /// `raw`, a member's name of a release's archive, read
    /// [`Form::Canonical`] within the default [`Bounds`], below the
    /// archive's one top directory, `top`: the first member read names it
    /// -- its first component -- and every other shares it, as a forge's
    /// archive holds a commit's tree, or the caller names it before (a
    /// toolchain's tarball's folder). The top directory itself is the root.
    /// The one way a release's member is named, by its content pin and by
    /// its unpacking alike.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of a name [`Name::read`] refuses, and
    /// [`Refusal::Outside`] for one that does not lie in `top`.
    pub fn read_below_top(raw: &[u8], top: &mut Option<Self>) -> Result<Self, Refusal> {
        let name = Self::read(raw, Form::Canonical, Bounds::default())?;
        // A name read has a first component: it is never the root.
        let top = top.get_or_insert_with(|| Self {
            bytes: name.components().next().unwrap_or_default().to_vec(),
        });
        if name == *top {
            return Ok(Self::root());
        }
        name.below(top).ok_or(Refusal::Outside)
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

    /// The name as text, where its bytes are UTF-8: for a caller that lays
    /// names as text, which refuses one that is not rather than change it.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.bytes).ok()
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

    /// The folder it lies in; the root for a member at the top and for the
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

    /// The name of `component` inside this folder: the one way a name is
    /// made of a component a person gives rather than read.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of a component that is no single one: empty, `.`,
    /// `..`, or holding a zero byte or `/`.
    pub fn child(&self, component: &[u8]) -> Result<Self, Refusal> {
        match component {
            b"" | b"." => return Err(Refusal::Empty),
            b".." => return Err(Refusal::Parent),
            _ => {}
        }
        if component.contains(&0) {
            return Err(Refusal::Nul);
        }
        if component.contains(&b'/') {
            return Err(Refusal::Separator);
        }
        let mut bytes = self.bytes.clone();
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(component);
        Ok(Self { bytes })
    }

    /// Whether `folder` is this name or one of the folders it lies under.
    #[must_use]
    pub fn starts_with(&self, folder: &Self) -> bool {
        folder.is_root()
            || self.bytes == folder.bytes
            || (self.bytes.starts_with(&folder.bytes)
                && self.bytes.get(folder.bytes.len()) == Some(&b'/'))
    }

    /// The name below `folder`; nothing where it does not lie under it,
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

    /// The name with `folder`, which it lies under, replaced by `with`.
    #[must_use]
    pub fn moved(&self, folder: &Self, with: &Self) -> Self {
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

/// The paths of an archive's members taken as one tree: a file's path
/// once, and no path both a file's and a folder's -- a directory member's,
/// or one a member lies below, `a` beside `a/b` or beside `a/b/`. Each is
/// a [`Name`], checked before it is taken. Every reader that takes an
/// archive's members as one tree -- a release's content pinned, an
/// upstream's archive the watch compares -- asks this one set, rather than
/// decide for itself which of two members a tree keeps
/// ([decision 0135](../../../docs/decisions/0135-tar-and-zip-are-atomos-s-own.md) §7).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Paths {
    /// Each file's path: a regular file's, a link's -- whatever is no
    /// folder.
    files: BTreeSet<Name>,
    /// Each directory member's path but the root's.
    folders: BTreeSet<Name>,
}

impl Paths {
    /// Takes `file`, the path of a member that is no folder. False where a
    /// file of that path was taken before: no tree holds a path twice.
    #[must_use]
    pub fn file(&mut self, file: Name) -> bool {
        self.files.insert(file)
    }

    /// Takes `folder`, a directory member's path; the root, every
    /// archive's folder, is none to take.
    pub fn folder(&mut self, folder: Name) {
        if !folder.is_root() {
            self.folders.insert(folder);
        }
    }

    /// The first file's path, in the order of its bytes, that is a
    /// folder's too, as no file can be: a directory member's, or one a
    /// file or a folder taken lies below.
    #[must_use]
    pub fn clash(&self) -> Option<&Name> {
        self.files.iter().find(|file| {
            let below = Name {
                bytes: [file.bytes.as_slice(), b"/"].concat(),
            };
            // Every path below `file` sorts from `below` on, one after
            // another: the first there is one, or none is.
            let under = |paths: &BTreeSet<Name>| {
                paths
                    .range(&below..)
                    .next()
                    .is_some_and(|next| next.bytes.starts_with(&below.bytes))
            };
            self.folders.contains(*file) || under(&self.files) || under(&self.folders)
        })
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A byte that is not UTF-8 is shown as the replacement character.
        formatter.write_str(&String::from_utf8_lossy(&self.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::{Bounds, DEPTH, Form, NAME_BYTES, Name, Paths, Refusal};

    /// The name of `name`, which is one in either form.
    fn name(name: &str) -> Name {
        Name::read(name.as_bytes(), Form::Canonical, Bounds::default())
            .unwrap_or_else(|refusal| panic!("{name}: {refusal:?}"))
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: partition. Oracle: specification.
    ///
    /// A member's name is one relative path of clean components, or refused
    /// as what it is (decision 0135 §7 as amended 2026-12-27): one class a
    /// row in each form, the expected values GNU tar's extraction for the
    /// normalised form and `git archive`'s output for the canonical one.
    #[test]
    fn a_name_is_read_in_its_form_or_refused_as_what_it_is() {
        /// What a name read is, as its bytes.
        type Read = Result<Vec<u8>, Refusal>;
        let read = |raw: &[u8], form| -> Read {
            Name::read(raw, form, Bounds::default()).map(|name| name.as_bytes().to_vec())
        };
        let rows: &[(&[u8], Read, Read)] = &[
            (b"a/b", Ok(b"a/b".to_vec()), Ok(b"a/b".to_vec())),
            (b"a/b/", Ok(b"a/b".to_vec()), Ok(b"a/b".to_vec())),
            (b"./a//b/", Ok(b"a/b".to_vec()), Err(Refusal::NonCanonical)),
            (
                b"/etc/passwd",
                Ok(b"etc/passwd".to_vec()),
                Err(Refusal::Absolute),
            ),
            (b"a/./b", Ok(b"a/b".to_vec()), Err(Refusal::NonCanonical)),
            (b"a//b", Ok(b"a/b".to_vec()), Err(Refusal::NonCanonical)),
            (b"a/b//", Ok(b"a/b".to_vec()), Err(Refusal::NonCanonical)),
            (b"a/../b", Err(Refusal::Parent), Err(Refusal::Parent)),
            (b"..", Err(Refusal::Parent), Err(Refusal::Parent)),
            (b"a\0b", Err(Refusal::Nul), Err(Refusal::Nul)),
            (b"/a\0", Err(Refusal::Nul), Err(Refusal::Nul)),
            (b"", Err(Refusal::Empty), Err(Refusal::Empty)),
            (b"/", Err(Refusal::Empty), Err(Refusal::Absolute)),
            (b".", Err(Refusal::Empty), Err(Refusal::NonCanonical)),
            (b"//./", Err(Refusal::Empty), Err(Refusal::Absolute)),
            (b"a/\xff", Ok(b"a/\xff".to_vec()), Ok(b"a/\xff".to_vec())),
        ];
        for (raw, normalised, canonical) in rows {
            assert_eq!(
                &read(raw, Form::Normalised),
                normalised,
                "{}",
                raw.escape_ascii()
            );
            assert_eq!(
                &read(raw, Form::Canonical),
                canonical,
                "{}",
                raw.escape_ascii()
            );
        }
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: boundary. Oracle: specification.
    ///
    /// A name is held to its bounds of bytes and depth, one short of each
    /// and at it taken and one past it refused, in either form (decision
    /// 0135 §6, one set of bounds).
    #[test]
    fn a_name_at_its_bounds_is_taken_and_one_past_them_refused() {
        let tight = Bounds { bytes: 5, depth: 2 };
        for form in [Form::Normalised, Form::Canonical] {
            assert_eq!(
                Name::read(b"abcd", form, tight).map(|name| name.depth()),
                Ok(1)
            );
            assert_eq!(
                Name::read(b"a", form, tight).map(|name| name.depth()),
                Ok(1)
            );
            assert_eq!(
                Name::read(b"abcde", form, tight).map(|name| name.depth()),
                Ok(1)
            );
            assert_eq!(Name::read(b"abcdef", form, tight), Err(Refusal::TooLong));
            assert_eq!(
                Name::read(b"a/b", form, tight).map(|name| name.depth()),
                Ok(2)
            );
            assert_eq!(Name::read(b"a/b/c", form, tight), Err(Refusal::TooDeep));
        }
        // A name's bytes are counted as the archive wrote it, before what
        // the normalised form drops.
        assert_eq!(
            Name::read(b"./a/b", Form::Normalised, tight),
            Ok(name("a/b"))
        );
        assert_eq!(
            Name::read(b"././a/b", Form::Normalised, tight),
            Err(Refusal::TooLong)
        );
        // The default: Linux's PATH_MAX and as many one-byte components as
        // it holds.
        assert_eq!(
            Bounds::default(),
            Bounds {
                bytes: 4096,
                depth: 2048
            }
        );
        let deepest = vec!["a"; DEPTH].join("/");
        assert_eq!(deepest.len(), NAME_BYTES - 1);
        assert_eq!(
            Name::read(deepest.as_bytes(), Form::Canonical, Bounds::default())
                .map(|name| name.depth()),
            Ok(DEPTH)
        );
        let shallower = vec!["a"; DEPTH - 1].join("/");
        assert_eq!(
            Name::read(shallower.as_bytes(), Form::Canonical, Bounds::default())
                .map(|name| name.depth()),
            Ok(DEPTH - 1)
        );
        let longest = "n".repeat(NAME_BYTES);
        let shorter = "n".repeat(NAME_BYTES - 1);
        assert!(Name::read(shorter.as_bytes(), Form::Canonical, Bounds::default()).is_ok());
        assert!(Name::read(longest.as_bytes(), Form::Canonical, Bounds::default()).is_ok());
        assert_eq!(
            Name::read(
                format!("{longest}n").as_bytes(),
                Form::Canonical,
                Bounds::default()
            ),
            Err(Refusal::TooLong)
        );
        assert_eq!(
            Name::read(
                format!("{deepest}/a").as_bytes(),
                Form::Normalised,
                Bounds {
                    bytes: usize::MAX,
                    depth: DEPTH
                }
            ),
            Err(Refusal::TooDeep)
        );
        // A name made of components is held to the same bounds.
        let made = name("a").child(b"b").and_then(|made| made.child(b"c"));
        assert_eq!(
            made.as_ref().map(|made| made.within(tight)),
            Ok(Err(Refusal::TooDeep))
        );
        assert_eq!(
            made.as_ref()
                .map(|made| made.within(Bounds { bytes: 4, depth: 3 })),
            Ok(Err(Refusal::TooLong))
        );
        assert_eq!(
            made.map(|made| made.within(Bounds { bytes: 5, depth: 3 })),
            Ok(Ok(()))
        );
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: partition. Oracle: specification.
    ///
    /// A release's members are named below its one top directory, which
    /// the first names and every other shares; the top directory itself is
    /// the root, as a forge's archive holds it; one breaker a refusal.
    #[test]
    fn a_member_is_named_below_the_one_top_directory_its_first_named() {
        let mut top = None;
        assert_eq!(
            Name::read_below_top(b"expat-2.11.0/", &mut top),
            Ok(Name::root())
        );
        assert_eq!(top, Some(name("expat-2.11.0")));
        assert_eq!(
            Name::read_below_top(b"expat-2.11.0/lib/xmlparse.c", &mut top),
            Ok(name("lib/xmlparse.c"))
        );
        for (raw, refusal) in [
            (&b"other/lib/x.c"[..], Refusal::Outside),
            (b"expat-2.11.0x/a", Refusal::Outside),
            (b"expat-2.11.0/../x", Refusal::Parent),
            (b"expat-2.11.0//x", Refusal::NonCanonical),
            (b"expat-2.11.0/./x", Refusal::NonCanonical),
            (b"/etc/passwd", Refusal::Absolute),
            (b"expat-2.11.0/a\0", Refusal::Nul),
            (b"", Refusal::Empty),
        ] {
            assert_eq!(
                Name::read_below_top(raw, &mut top),
                Err(refusal),
                "{}",
                raw.escape_ascii()
            );
        }
        assert_eq!(top, Some(name("expat-2.11.0")));
        // The first member names the top even where it is no directory, a
        // file below it the first a reader takes.
        let mut first = None;
        assert_eq!(
            Name::read_below_top(b"top/a/b", &mut first),
            Ok(name("a/b"))
        );
        assert_eq!(first, Some(name("top")));
        // A first member refused names no top.
        let mut none = None;
        assert_eq!(
            Name::read_below_top(b"../top/a", &mut none),
            Err(Refusal::Parent)
        );
        assert_eq!(none, None);
        // A top given before any member: a toolchain's tarball's folder.
        let mut given = Some(name("rust-std-1.101.0"));
        assert_eq!(
            Name::read_below_top(b"rust-std-1.101.0/lib", &mut given),
            Ok(name("lib"))
        );
        assert_eq!(
            Name::read_below_top(b"rust-std-1.100.0/lib", &mut given),
            Err(Refusal::Outside)
        );
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: partition. Oracle: specification.
    ///
    /// A caller that lays names as text has a name's text, or none where
    /// its bytes are not UTF-8 (UTF-8's definition), never a name changed.
    #[test]
    fn a_name_is_text_only_where_its_bytes_are_utf_8() {
        assert_eq!(name("a/\u{fc}").text(), Some("a/\u{fc}"));
        assert_eq!(
            Name::read(b"a/\xff", Form::Canonical, Bounds::default())
                .map(|name| name.text().is_none()),
            Ok(true)
        );
        assert_eq!(Name::root().text(), Some(""));
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: partition. Oracle: specification.
    ///
    /// A component a person gives is one component or refused as what it
    /// is.
    #[test]
    fn a_child_is_one_component() {
        let folder = name("docs");
        assert_eq!(folder.child(b"a.txt"), Ok(name("docs/a.txt")));
        assert_eq!(Name::root().child(b"a.txt"), Ok(name("a.txt")));
        assert_eq!(folder.child(b""), Err(Refusal::Empty));
        assert_eq!(folder.child(b"."), Err(Refusal::Empty));
        assert_eq!(folder.child(b".."), Err(Refusal::Parent));
        assert_eq!(folder.child(b"a\0"), Err(Refusal::Nul));
        assert_eq!(folder.child(b"a/b"), Err(Refusal::Separator));
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: partition. Oracle: specification.
    ///
    /// A name knows the folders it lies in and moves with one.
    #[test]
    fn a_name_knows_its_folders_and_moves_with_one() {
        let deep = name("docs/deep/b.txt");
        assert_eq!(deep.depth(), 3);
        assert_eq!(deep.last(), b"b.txt");
        assert_eq!(deep.file_name(), "b.txt");
        assert_eq!(deep.parent(), name("docs/deep"));
        assert_eq!(name("top").parent(), Name::root());
        assert!(Name::root().parent().is_root());
        assert!(deep.starts_with(&name("docs")));
        assert!(deep.starts_with(&Name::root()));
        assert!(deep.starts_with(&deep));
        assert!(!name("docsx/a").starts_with(&name("docs")));
        assert_eq!(deep.below(&name("docs")), Some(name("deep/b.txt")));
        assert_eq!(deep.below(&Name::root()), Some(deep.clone()));
        assert_eq!(Name::root().below(&Name::root()), None);
        assert_eq!(deep.below(&deep), None);
        assert_eq!(deep.below(&name("other")), None);
        assert_eq!(
            deep.moved(&name("docs"), &name("papers")),
            name("papers/deep/b.txt")
        );
        assert_eq!(deep.moved(&name("docs"), &Name::root()), name("deep/b.txt"));
        assert_eq!(
            name("docs").moved(&name("docs"), &name("papers")),
            name("papers")
        );
        assert_eq!(deep.moved(&name("other"), &name("papers")), deep);
        assert_eq!(name("a/\u{fc}").to_string(), "a/\u{fc}");
        assert_eq!(
            Name::read(b"a/\xff", Form::Normalised, Bounds::default()).map(|name| name.to_string()),
            Ok("a/\u{fffd}".to_owned())
        );
    }

    /// Verifies: M12.117, REQ-SIGN-201. Technique: partition. Oracle: specification.
    ///
    /// Each refusal says what it is, for the caller that names the member
    /// beside it (§5d rule 39); one row a refusal.
    #[test]
    fn each_refusal_says_what_it_is() {
        for (refusal, says) in [
            (Refusal::Empty, "it names nothing"),
            (Refusal::Parent, "`..`"),
            (Refusal::Nul, "zero byte"),
            (Refusal::TooLong, "longer than its bound"),
            (Refusal::TooDeep, "more folders than its bound"),
            (Refusal::Separator, "holds a `/`"),
            (Refusal::Absolute, "absolute"),
            (Refusal::NonCanonical, "empty or `.`"),
            (Refusal::Outside, "one top directory"),
        ] {
            assert!(refusal.to_string().contains(says), "{refusal:?}");
        }
    }

    /// Verifies: REQ-DEP-289, REQ-SIGN-201. Technique: decision-table. Oracle: specification.
    ///
    /// A tree holds a file's path once and no path as a file's and a
    /// folder's: each row the files and the folders taken, and the path a
    /// second file of it or the clash names -- a file beside a directory
    /// member of its path, beside a file or a folder below it, at any
    /// depth; a sibling whose name only begins as the file's (`a-b`,
    /// `a.b`, sorting before and after `a/`) and the root folder clash
    /// with nothing.
    #[test]
    fn a_tree_s_paths_hold_a_file_once_and_none_as_file_and_folder() {
        type Row<'a> = (
            &'a [&'a str],
            &'a [&'a str],
            Option<&'a str>,
            Option<&'a str>,
        );
        let rows: [Row<'_>; 9] = [
            (&["a", "b/c"], &["b"], None, None),
            (&["a", "a"], &[], Some("a"), None),
            (&["a"], &["a"], None, Some("a")),
            (&["a", "a/b"], &[], None, Some("a")),
            (&["a"], &["a/b/c"], None, Some("a")),
            (&["x/a", "x/a/b"], &["x"], None, Some("x/a")),
            (&["a", "a-b", "a.b", "a0"], &["a-c", "a1/c"], None, None),
            (&["a", "a-b", "a/b"], &[], None, Some("a")),
            (&["a"], &[""], None, None),
        ];
        // The root where a path is empty.
        let name_or_root = |path: &str| {
            if path.is_empty() {
                Name::root()
            } else {
                name(path)
            }
        };
        for (files, folders, twice, clash) in rows {
            let mut paths = Paths::default();
            let mut again = None;
            for file in files {
                if !paths.file(name_or_root(file)) {
                    again = Some(*file);
                }
            }
            for folder in folders {
                paths.folder(name_or_root(folder));
            }
            assert_eq!(again, twice, "{files:?} {folders:?}");
            let found = paths.clash().map(ToString::to_string);
            assert_eq!(found.as_deref(), clash, "{files:?} {folders:?}");
        }
    }
}
