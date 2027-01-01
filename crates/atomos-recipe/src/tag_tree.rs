// SPDX-License-Identifier: Apache-2.0

//! The tree a recipe's release is held to: its tag's (roadmap M24.86).
//!
//! A project's signature over its release tarball proves who made the
//! file, not that the file is the source its repository shows under the
//! tag. The two part where a tarball carries what the repository does not:
//! the build files `make dist` generates, the catalogues and pages it
//! compiles -- and, in XZ Utils 5.6.0 and 5.6.1, a backdoor that lived only
//! in the distributed tarballs ("That line is *not* in the upstream source
//! of build-to-host", Andres Freund, oss-security, 2024-03-29;
//! CVE-2024-3094). So every recipe whose source is a release's file, rather
//! than the forge's archive of a signed tag, names its tag's tree
//! ([`Pinned`]), and the one check of it (`atomos_engine::tagged::held`)
//! compares the two file by file: each file the release adds to the tree,
//! or holds otherwise -- other bytes, or another kind -- falls in one of the
//! classes the recipe states, or the recipe fails, naming the file:
//!
//! - **regenerated**: a file the build makes itself, from the tag's own
//!   sources, before it builds -- the autotools outputs. The plan removes
//!   each from the release before its bootstrap regenerates the build
//!   ([`crate::plan::Step::Remove`]), so nothing of the tarball's copy
//!   reaches the build; a recipe may name one only where its build
//!   regenerates ([`crate::Contradiction::Unregenerated`]).
//! - **trusted**: a generated file the build reads and atomos takes on
//!   trust until its row regenerates it -- a `configure`, an `aclocal.m4`, a
//!   parser Bison wrote -- each pinned by its own SHA-256, with why it is
//!   generated and the roadmap row that is to make it from the tag's
//!   sources instead ([`Trusted`]). A release whose file there holds other
//!   bytes is refused, naming it: a version's bump reopens each, so that a
//!   changed macro in an `aclocal.m4`, the shape of CVE-2024-3094, is read
//!   by a person before it is built.
//! - **removed**: a file the release adds that the build needs not, removed
//!   before the build begins ([`crate::plan::Step::Remove`]), so that it
//!   reaches neither the build nor the image.
//! - **an exception**: a file the build neither reads nor installs, taken
//!   as the release has it, with the reason it differs from the tag, said
//!   where many share it.
//!
//! The lists are exact: a path the release does not add or change is
//! refused as well, so that a list says what the release is, never what it
//! once was.
//!
//! What the release is compared with is its tag's export, what its forge's
//! archive holds -- `git archive <tag>`: the commit's tree as the project's
//! attributes export it, without what they mark `export-ignore`, with the
//! line ends they convert and the placeholders `export-subst` fills, and
//! without its submodules -- fetched from [`Pinned::url`] and held, as a
//! branch's commit is, to two names of its content: git's tree of the
//! export ([`Pinned::export_tree`], a name, never a protection: SHA-1
//! names, it does not vouch) and atomos's canonical SHA-256 of it
//! ([`Pinned::content`], what atomos trusts it by).
//!
//! Beside it the recipe names the tag: its object, the commit the object
//! names and the tree the commit names ([`Pinned::tree`]). That chain --
//! tag object to commit to tree, each by git's name of it -- is held where
//! the recipe is pinned ([`Pinned::linked`], over the objects as `git
//! cat-file` prints them), and its result is what the recipe says; that the
//! export is the tag's export is proven there too, in the project's
//! repository, never again at a build. Its Software Heritage identifiers are
//! the commit's tree's and the tag's ([`Pinned::directory_identifier`],
//! [`Pinned::release_identifier`]): the names under which the public archive
//! holds the tree where its forge is gone.
//!
//! A source that is itself the tag's archive -- a signed tag, a branch's
//! commit -- names no tag tree: its file is the tree.
//!
//! A project that keeps no repository at all has no tag to hold its
//! release to, and no one place may hand atomos changed bytes unseen (the
//! coordinator's ruling of 2026-12-31). Its recipe says so -- the page that
//! shows it and the day it was read ([`NoRepository`]) -- and names a
//! second, independent holder of the source: a distribution's signed
//! description of its own copy of a version as near as it has, and that
//! copy's archive ([`Holder`]). Every file the release and the holder's copy
//! differ in -- the holder's removals, its changes, what it has the release
//! has not -- is named, with both SHA-256s, in a file of the line's that a
//! measurement writes from the two archives and the build facility holds
//! to both at every build (`atomos_engine::holder`): what a person reads is
//! exactly the difference. A release with neither a tag's tree nor such a
//! holder is refused.

use serde::Deserialize;

use crate::reason::Row;
use crate::source::Key;
use crate::system::ReleasePath;
use crate::value::{Day, GitObject, Https, HttpsFile, Sha256, Word};

/// What a release's file is held to: its tag's tree, or why it has none.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawTagTree")]
pub enum TagTree {
    /// The tag's tree, pinned, and how the release differs from it.
    Pinned(Box<Pinned>),
    /// No archive of its tag can be fetched, or the project has no git
    /// tag: why.
    Absent {
        /// Why there is no tag's tree to hold the release to.
        reason: String,
    },
    /// The project keeps no repository: the release is held to the
    /// nearest second holder of its source.
    Held(Box<Holder>),
}

/// Where a project shows that it keeps no repository, and when that was
/// read.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoRepository {
    /// The project's page that shows it: its sources offered as archives
    /// alone, no repository named.
    pub page: Https,
    /// The day the page was read.
    pub read: Day,
}

/// A release whose project keeps no repository, held to a second,
/// independent holder of its source: a distribution's copy of a version as
/// near as it has, signed by the distribution's maintainer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// That the project keeps no repository, and where it shows it.
    pub no_repository: NoRepository,
    /// The holder's clear-signed description of its copy -- a Debian source
    /// package's `.dsc` -- which names its archive's SHA-256.
    pub description: HttpsFile,
    /// The key that signs the description: the line carries it.
    pub key: Key,
    /// The holder's archive of the source -- Debian's `.orig.tar.xz` -- that
    /// the description names.
    pub archive: HttpsFile,
    /// The archive's SHA-256, as the description names it.
    pub sha256: Sha256,
    /// The line's file that names every file the release and the archive
    /// differ in, with both SHA-256s: written by the measurement from the
    /// two, never by hand.
    pub differences: Word,
}

/// How the holder's side of a tag's tree is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHolder {
    description: Https,
    key: Key,
    archive: Https,
    sha256: Sha256,
    differences: Word,
}

/// A tag's tree, pinned, and every file the release adds to it or changes,
/// accounted for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// The tag's object in the project's repository -- for a lightweight
    /// tag, which has none, the commit it names.
    pub object: GitObject,
    /// The commit the tag names.
    pub commit: GitObject,
    /// The tree the commit names: the tag's tree in the project's
    /// repository, and in the public archive.
    pub tree: GitObject,
    /// git's tree of the tag's export, as [`Pinned::url`] holds it: the
    /// commit's tree as the project's attributes export it.
    pub export_tree: GitObject,
    /// Where the tag's export is fetched: its forge's archive of the tag.
    pub url: Https,
    /// atomos's SHA-256 of the export's content in canonical form
    /// (`atomos release content`): what atomos trusts it by.
    pub content: Sha256,
    /// The directory of the tree the release is made of, where it is not
    /// the whole tree (expat's tarball is its repository's `expat/`).
    pub directory: Option<ReleasePath>,
    /// The files the build regenerates before it builds, removed from the
    /// release first.
    pub regenerated: Vec<ReleasePath>,
    /// The generated files the build reads, taken on trust by their bytes
    /// until a row regenerates them.
    pub trusted: Vec<Trusted>,
    /// The files the release adds that the build needs not, removed before
    /// it begins, each with its reason.
    pub removed: Vec<Exception>,
    /// The files the build neither reads nor installs, taken as the release
    /// has them, each with its reason.
    pub exceptions: Vec<Exception>,
}

/// Generated files the build reads, taken on trust until a row of the
/// roadmap regenerates them: each pinned by its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trusted {
    /// Why they are generated: what made them, from what.
    pub why: String,
    /// The row that is to make them from the tag's sources instead.
    pub row: Row,
    /// The files, each with its SHA-256 in the release.
    pub files: Vec<TrustedFile>,
}

/// One generated file taken on trust, by its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedFile {
    /// Its path, relative to the release's top.
    pub path: ReleasePath,
    /// The SHA-256 of its bytes, or of a link's target, in the release.
    pub sha256: Sha256,
}

/// Files the release holds otherwise than its tag's tree, taken as the
/// release has them, and why.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// Why they differ: what made them, from what.
    pub reason: String,
    /// The files, relative to the release's top.
    pub files: Vec<ReleasePath>,
}

/// How a path the release adds or changes is accounted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accounting<'a> {
    /// The build regenerates it.
    Regenerated,
    /// It is taken on trust, by these bytes, for this reason.
    Trusted {
        /// Why it is generated.
        why: &'a str,
        /// The row that is to regenerate it.
        row: &'a Row,
        /// Its SHA-256 in the release.
        sha256: &'a Sha256,
    },
    /// The build needs it not: it is removed before the build, for this
    /// reason.
    Removed(&'a str),
    /// It is taken as the release has it, for this reason.
    Excepted(&'a str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTagTree {
    #[serde(default)]
    absent: Option<String>,
    #[serde(default)]
    no_repository: Option<NoRepository>,
    #[serde(default)]
    holder: Option<RawHolder>,
    #[serde(default)]
    object: Option<GitObject>,
    #[serde(default)]
    commit: Option<GitObject>,
    #[serde(default)]
    tree: Option<GitObject>,
    #[serde(default)]
    export_tree: Option<GitObject>,
    #[serde(default)]
    url: Option<Https>,
    #[serde(default)]
    content: Option<Sha256>,
    #[serde(default)]
    directory: Option<ReleasePath>,
    #[serde(default)]
    regenerated: Vec<ReleasePath>,
    #[serde(default)]
    trusted: Vec<Trusted>,
    #[serde(default)]
    removed: Vec<Exception>,
    #[serde(default)]
    exceptions: Vec<Exception>,
}

atomos_error::error! {
    /// Why a tag's tree as written is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unstated {
        /// Neither a pinned tree nor an absent one nor a holder, or more than
        /// one.
        #[error(
            "a tag's tree is either pinned -- object, commit, tree, export_tree, url and content -- \
             or absent with its reason, or, where the project keeps no repository, its \
             no_repository and its holder: exactly one of them"
        )]
        NotOneWay,
        /// A project that keeps no repository and names no second holder, or a
        /// holder named beside a project's repository.
        #[error(
            "a release whose project keeps no repository is held to a second holder of its source, \
             and only it: no_repository and holder come together, or the release is refused"
        )]
        NoHolder,
        /// A holder's description or archive whose address names no file.
        #[error("a holder's description and archive are files: each address names one")]
        Fileless,
        /// An absent tree, an exception, a removal or a trust that does not
        /// say why.
        #[error("a tag's tree that is absent, and every exception, removal and trust, says why")]
        Unexplained,
        /// An exception, a removal or a trust that names no file.
        #[error(
            "an exception, a removal and a trust name the files they are the reason for: one at least"
        )]
        Empty,
        /// A path accounted for twice.
        #[error(
            "{0} is accounted for twice: a file is regenerated, trusted, removed or one exception's, \
             once"
        )]
        Twice(String),
    }
}

atomos_error::error! {
    /// Why a tag's object and its commit are not the chain a recipe pins.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unlinked {
        /// An annotated tag whose object was not given, or a lightweight one
        /// given an object.
        #[error(
            "the tag {0} is {1}: its object is read where it is annotated, and none where it is \
             lightweight, named by its commit"
        )]
        Object(String, &'static str),
        /// The tag object read is another than the one pinned.
        #[error("the tag object read is {found}, and the recipe pins {pinned}")]
        TagName {
            /// git's name of the object read.
            found: String,
            /// The object the recipe pins.
            pinned: String,
        },
        /// The tag object names another commit, or no commit.
        #[error("the tag object names no commit {0}: its header says another, or none")]
        TagCommit(String),
        /// The commit read is another than the one pinned.
        #[error("the commit read is {found}, and the recipe pins {pinned}")]
        CommitName {
            /// git's name of the commit read.
            found: String,
            /// The commit the recipe pins.
            pinned: String,
        },
        /// The commit names another tree, or none.
        #[error("the commit names no tree {0}: its header says another, or none")]
        CommitTree(String),
    }
}

impl TryFrom<RawTagTree> for TagTree {
    type Error = Unstated;

    fn try_from(raw: RawTagTree) -> Result<Self, Unstated> {
        let named = (raw.object, raw.commit, raw.tree, raw.export_tree);
        let fetched = (raw.url, raw.content);
        let accounted = raw.directory.is_some()
            || !raw.regenerated.is_empty()
            || !raw.trusted.is_empty()
            || !raw.removed.is_empty()
            || !raw.exceptions.is_empty();
        match (raw.no_repository, raw.holder) {
            (None, None) => {}
            (Some(no_repository), Some(holder)) => {
                let alone = raw.absent.is_none()
                    && named == (None, None, None, None)
                    && fetched == (None, None)
                    && !accounted;
                if !alone {
                    return Err(Unstated::NotOneWay);
                }
                let file =
                    |address: Https| HttpsFile::try_from(address).map_err(|_| Unstated::Fileless);
                return Ok(Self::Held(Box::new(Holder {
                    no_repository,
                    description: file(holder.description)?,
                    key: holder.key,
                    archive: file(holder.archive)?,
                    sha256: holder.sha256,
                    differences: holder.differences,
                })));
            }
            (Some(_), None) | (None, Some(_)) => return Err(Unstated::NoHolder),
        }
        match (raw.absent, named, fetched) {
            (Some(reason), (None, None, None, None), (None, None)) if !accounted => {
                if reason.trim().is_empty() {
                    return Err(Unstated::Unexplained);
                }
                Ok(Self::Absent { reason })
            }
            (
                None,
                (Some(object), Some(commit), Some(tree), Some(export_tree)),
                (Some(url), Some(content)),
            ) => {
                let groups = raw
                    .exceptions
                    .iter()
                    .chain(&raw.removed)
                    .map(|group| (group.reason.as_str(), group.files.is_empty()))
                    .chain(
                        raw.trusted
                            .iter()
                            .map(|trusted| (trusted.why.as_str(), trusted.files.is_empty())),
                    );
                for (why, empty) in groups {
                    if why.trim().is_empty() {
                        return Err(Unstated::Unexplained);
                    }
                    if empty {
                        return Err(Unstated::Empty);
                    }
                }
                let mut seen = std::collections::BTreeSet::new();
                let every = raw
                    .regenerated
                    .iter()
                    .chain(
                        raw.trusted
                            .iter()
                            .flat_map(|trusted| trusted.files.iter().map(|file| &file.path)),
                    )
                    .chain(raw.removed.iter().flat_map(|group| &group.files))
                    .chain(raw.exceptions.iter().flat_map(|group| &group.files));
                for path in every {
                    if !seen.insert(path) {
                        return Err(Unstated::Twice(path.to_string()));
                    }
                }
                Ok(Self::Pinned(Box::new(Pinned {
                    object,
                    commit,
                    tree,
                    export_tree,
                    url,
                    content,
                    directory: raw.directory,
                    regenerated: raw.regenerated,
                    trusted: raw.trusted,
                    removed: raw.removed,
                    exceptions: raw.exceptions,
                })))
            }
            _ => Err(Unstated::NotOneWay),
        }
    }
}

impl TagTree {
    /// The pinned tree, if there is one.
    #[must_use]
    pub fn pinned(&self) -> Option<&Pinned> {
        match self {
            Self::Pinned(pinned) => Some(pinned.as_ref()),
            Self::Absent { .. } | Self::Held(_) => None,
        }
    }

    /// The second holder, where the project keeps no repository.
    #[must_use]
    pub fn holder(&self) -> Option<&Holder> {
        match self {
            Self::Held(holder) => Some(holder.as_ref()),
            Self::Absent { .. } | Self::Pinned(_) => None,
        }
    }
}

impl Pinned {
    /// How `path`, a file the release adds or changes, is accounted for --
    /// none where it is not.
    #[must_use]
    pub fn accounting(&self, path: &str) -> Option<Accounting<'_>> {
        if self.regenerated.iter().any(|file| file.as_str() == path) {
            return Some(Accounting::Regenerated);
        }
        for trusted in &self.trusted {
            if let Some(file) = trusted.files.iter().find(|file| file.path.as_str() == path) {
                return Some(Accounting::Trusted {
                    why: &trusted.why,
                    row: &trusted.row,
                    sha256: &file.sha256,
                });
            }
        }
        within(&self.removed, path)
            .map(Accounting::Removed)
            .or_else(|| within(&self.exceptions, path).map(Accounting::Excepted))
    }

    /// Every path accounted for, in whichever class, in the order of their
    /// bytes.
    #[must_use]
    pub fn accounted(&self) -> Vec<&str> {
        let mut every: Vec<&str> = self
            .regenerated
            .iter()
            .chain(
                self.trusted
                    .iter()
                    .flat_map(|trusted| trusted.files.iter().map(|file| &file.path)),
            )
            .chain(self.removed.iter().flat_map(|group| &group.files))
            .chain(self.exceptions.iter().flat_map(|group| &group.files))
            .map(ReleasePath::as_str)
            .collect();
        every.sort_unstable();
        every
    }

    /// Whether `tag` -- the tag's object as `git cat-file tag` prints it,
    /// none for a lightweight tag -- and `commit`, the commit's as `git
    /// cat-file commit` prints it, are the chain the recipe pins: the
    /// object git names [`Pinned::object`], naming the commit
    /// [`Pinned::commit`], which names the tree [`Pinned::tree`]. What the
    /// tool that pins a recipe holds before it writes them down.
    ///
    /// # Errors
    ///
    /// [`Unlinked`]: the first link that does not hold, said.
    pub fn linked(&self, tag: Option<&[u8]>, commit: &[u8]) -> Result<(), Unlinked> {
        let annotated = self.object != self.commit;
        match (annotated, tag) {
            (true, Some(tag)) => {
                let found = atomos_hexadecimal::encode(object_name("tag", tag));
                if found != self.object.to_string() {
                    return Err(Unlinked::TagName {
                        found,
                        pinned: self.object.to_string(),
                    });
                }
                let names = header(tag, "object") == Some(self.commit.to_string().as_bytes())
                    && header(tag, "type") == Some(&b"commit"[..]);
                if !names {
                    return Err(Unlinked::TagCommit(self.commit.to_string()));
                }
            }
            (false, None) => {}
            (true, None) => return Err(Unlinked::Object(self.object.to_string(), "annotated")),
            (false, Some(_)) => {
                return Err(Unlinked::Object(self.object.to_string(), "lightweight"));
            }
        }
        let found = atomos_hexadecimal::encode(object_name("commit", commit));
        if found != self.commit.to_string() {
            return Err(Unlinked::CommitName {
                found,
                pinned: self.commit.to_string(),
            });
        }
        if header(commit, "tree") != Some(self.tree.to_string().as_bytes()) {
            return Err(Unlinked::CommitTree(self.tree.to_string()));
        }
        Ok(())
    }

    /// The tree's Software Heritage identifier, `swh:1:dir:<tree>`, of the
    /// tree the tag's commit names: SWHID 1.2 computes a directory's
    /// identifier as git computes a tree's, so the archive holds the tag's
    /// tree by that name -- the commit's, which the archive keeps whole,
    /// not the export the project's attributes make of it.
    #[must_use]
    pub fn directory_identifier(&self) -> String {
        format!("swh:1:dir:{}", self.tree)
    }

    /// The release's Software Heritage identifier: `swh:1:rel:<object>`
    /// for an annotated tag, whose object SWHID 1.2 names as git does a
    /// tag's; `swh:1:rev:<commit>` for a lightweight one, which is the
    /// commit.
    #[must_use]
    pub fn release_identifier(&self) -> String {
        if self.object == self.commit {
            format!("swh:1:rev:{}", self.commit)
        } else {
            format!("swh:1:rel:{}", self.object)
        }
    }
}

/// The reason of the group of `groups` that names `path`, if one does.
fn within<'a>(groups: &'a [Exception], path: &str) -> Option<&'a str> {
    groups
        .iter()
        .find(|group| group.files.iter().any(|file| file.as_str() == path))
        .map(|group| group.reason.as_str())
}

/// git's name of the object of `kind` whose content is `content`: the
/// SHA-1 of its header and the content.
fn object_name(kind: &str, content: &[u8]) -> [u8; 20] {
    let mut object = format!("{kind} {}\0", content.len()).into_bytes();
    object.extend_from_slice(content);
    atomos_cryptography::digest::git_object_name(&object)
}

/// The value of the header line `field` of a git object -- the lines before
/// its first empty one -- where it has one.
fn header<'a>(object: &'a [u8], field: &str) -> Option<&'a [u8]> {
    object
        .split(|byte| *byte == b'\n')
        .take_while(|line| !line.is_empty())
        .find_map(|line| line.strip_prefix(field.as_bytes())?.strip_prefix(b" "))
}

#[cfg(test)]
mod tests {
    use super::{Accounting, TagTree, Unlinked, Unstated};

    /// The fields of a pinned tree, as a recipe writes them.
    fn pinned(object: &str) -> String {
        format!(
            "object: {object}\ncommit: {}\ntree: {}\nexport_tree: {}\nurl: \
             https://example.org/v1.tar.gz\ncontent: {}\n",
            "b".repeat(40),
            "c".repeat(40),
            "e".repeat(40),
            "d".repeat(64)
        )
    }

    /// Verifies: M24.86. Technique: partition. Oracle: specification.
    /// A tag's tree is pinned whole or absent with its reason, exactly one
    /// of them; every exception says why and names a file; no path is
    /// accounted for twice.
    #[test]
    fn a_tag_s_tree_is_pinned_or_absent_and_accounts_each_path_once() {
        let read = |text: &str| atomos_yaml::read::<TagTree>(text);
        let held = read(&format!(
            "{}regenerated: [configure]\ntrusted:\n  - why: made by aclocal\n    row: M24.87\n    \
             files:\n      - {{path: aclocal.m4, sha256: {}}}\nremoved:\n  - reason: needed \
             by nothing\n    files: [contrib/x.sh]\nexceptions:\n  - reason: made by make \
             dist\n    files: [ChangeLog, po/de.gmo]\n",
            pinned(&"a".repeat(40)),
            "f".repeat(64)
        ))
        .expect("pinned");
        let pinned_tree = held.pinned().expect("a pinned tree");
        assert_eq!(
            pinned_tree.accounting("configure"),
            Some(Accounting::Regenerated)
        );
        let Some(Accounting::Trusted { why, row, sha256 }) = pinned_tree.accounting("aclocal.m4")
        else {
            panic!("trusted");
        };
        assert_eq!(
            (why, row.as_str(), sha256.to_string()),
            ("made by aclocal", "M24.87", "f".repeat(64))
        );
        assert_eq!(
            pinned_tree.accounting("contrib/x.sh"),
            Some(Accounting::Removed("needed by nothing"))
        );
        assert_eq!(
            pinned_tree.accounting("po/de.gmo"),
            Some(Accounting::Excepted("made by make dist"))
        );
        assert_eq!(pinned_tree.accounting("README"), None);
        assert_eq!(
            pinned_tree.accounted(),
            [
                "ChangeLog",
                "aclocal.m4",
                "configure",
                "contrib/x.sh",
                "po/de.gmo"
            ]
        );
        let absent = read("absent: kept in Mercurial\n").expect("absent");
        assert_eq!(absent.pinned(), None);
        // A path that leaves the release, or names nothing, is no file of it.
        for path in ["../configure", "/configure", "a//b", "a/./b"] {
            assert!(
                read(&format!(
                    "{}regenerated: [\"{path}\"]\n",
                    pinned(&"a".repeat(40))
                ))
                .is_err(),
                "{path}"
            );
        }
    }

    /// Verifies: M24.86. Technique: partition. Oracle: specification.
    /// A tag's tree stated two ways or in part, a class without its reason
    /// or its files, and a path in two classes are each refused, saying
    /// which.
    #[test]
    fn a_tag_s_tree_stated_against_itself_is_refused_saying_how() {
        let read = |text: &str| atomos_yaml::read::<TagTree>(text);
        for (text, refused) in [
            (String::new(), Unstated::NotOneWay),
            (
                format!("absent: x\n{}", pinned(&"a".repeat(40))),
                Unstated::NotOneWay,
            ),
            (
                "absent: x\nregenerated: [configure]\n".to_owned(),
                Unstated::NotOneWay,
            ),
            // Pinned in part: its content left out.
            (
                pinned(&"a".repeat(40)).replace(&format!("content: {}\n", "d".repeat(64)), ""),
                Unstated::NotOneWay,
            ),
            ("absent: \" \"\n".to_owned(), Unstated::Unexplained),
            (
                format!(
                    "{}exceptions:\n  - reason: \" \"\n    files: [a]\n",
                    pinned(&"a".repeat(40))
                ),
                Unstated::Unexplained,
            ),
            (
                format!(
                    "{}exceptions:\n  - reason: x\n    files: []\n",
                    pinned(&"a".repeat(40))
                ),
                Unstated::Empty,
            ),
            (
                format!(
                    "{}regenerated: [configure]\nexceptions:\n  - reason: x\n    files: \
                     [configure]\n",
                    pinned(&"a".repeat(40))
                ),
                Unstated::Twice("configure".to_owned()),
            ),
            // Trusted and removed are classes as the others are: each says
            // why, names a file, and holds a path no other class holds.
            (
                format!(
                    "{}trusted:\n  - why: \" \"\n    row: M24.87\n    files:\n      - {{path: \
                     a, sha256: {}}}\n",
                    pinned(&"a".repeat(40)),
                    "f".repeat(64)
                ),
                Unstated::Unexplained,
            ),
            (
                format!(
                    "{}trusted:\n  - why: x\n    row: M24.87\n    files: []\n",
                    pinned(&"a".repeat(40))
                ),
                Unstated::Empty,
            ),
            (
                format!(
                    "{}removed:\n  - reason: x\n    files: [configure]\ntrusted:\n  - why: x\n    \
                     row: M24.87\n    files:\n      - {{path: configure, sha256: {}}}\n",
                    pinned(&"a".repeat(40)),
                    "f".repeat(64)
                ),
                Unstated::Twice("configure".to_owned()),
            ),
        ] {
            let error = read(&text).expect_err(&text);
            assert!(
                atomos_error::said(&error).contains(&refused.to_string()),
                "{text}: {}",
                atomos_error::said(&error)
            );
        }
    }

    /// A project's no repository and its second holder, as a recipe writes
    /// them.
    fn held() -> String {
        format!(
            "no_repository:\n  page: https://example.org/download.html\n  read: 2026-12-31\n\
             holder:\n  description: https://example.org/pool/x_1.0-1.dsc\n  key: {{file: \
             x.asc, sha256: {}}}\n  archive: https://example.org/pool/x_1.0.orig.tar.xz\n  \
             sha256: {}\n  differences: x.tsv\n",
            "a".repeat(64),
            "b".repeat(64)
        )
    }

    /// Verifies: M24.86. Technique: partition -- a tag's tree pinned, a
    /// project without a repository held to a second holder, one without a
    /// repository and without a holder, a holder beside a project's tree,
    /// and a holder whose day is no day. Oracle: specification (the
    /// coordinator's ruling of 2026-12-31: a source with neither a tag nor
    /// a second holder is refused).
    /// A release whose project keeps no repository is read as held to its
    /// second holder, and only with one.
    #[test]
    fn a_release_without_a_repository_is_held_to_a_second_holder_or_refused() {
        let read = |text: &str| atomos_yaml::read::<TagTree>(text);
        let tree = read(&held()).expect("held");
        let holder = tree.holder().expect("a holder");
        assert_eq!(tree.pinned(), None);
        assert_eq!(
            holder.no_repository.page.to_string(),
            "https://example.org/download.html"
        );
        assert_eq!(holder.no_repository.read.to_string(), "2026-12-31");
        assert_eq!(holder.differences.as_str(), "x.tsv");
        assert_eq!(holder.sha256.to_string(), "b".repeat(64));
        assert_eq!(
            read(&pinned(&"a".repeat(40))).expect("pinned").holder(),
            None
        );
        let alone = held()[..held().find("holder:").expect("its holder")].to_owned();
        let holder_alone = held()[held().find("holder:").expect("its holder")..].to_owned();
        for (text, refused) in [
            (alone, Unstated::NoHolder),
            (holder_alone, Unstated::NoHolder),
            (
                format!("{}{}", held(), pinned(&"a".repeat(40))),
                Unstated::NotOneWay,
            ),
            (format!("{}absent: x\n", held()), Unstated::NotOneWay),
            (
                format!("{}regenerated: [configure]\n", held()),
                Unstated::NotOneWay,
            ),
        ] {
            let error = read(&text).expect_err(&text);
            assert!(
                atomos_error::said(&error).contains(&refused.to_string()),
                "{text}: {}",
                atomos_error::said(&error)
            );
        }
        let undated = held().replace("2026-12-31", "31.12.2026");
        assert!(
            atomos_error::said(&read(&undated).expect_err("no day")).contains("is no day"),
            "{undated}"
        );
    }

    /// Verifies: M24.86. Technique: partition. Oracle: specification
    /// (SWHID 1.2, section 5: a directory's identifier is git's tree, a
    /// release's git's tag object, a revision's git's commit). A tree's
    /// identifiers in the public archive are its git names in the SWHID's
    /// form; a lightweight tag, which has no object of its own, is named
    /// by its commit, a revision.
    #[test]
    fn a_tree_and_its_release_are_named_as_software_heritage_names_them() {
        let read = |object: &str| {
            atomos_yaml::read::<TagTree>(&pinned(object))
                .expect("pinned")
                .pinned()
                .cloned()
                .expect("a pinned tree")
        };
        let annotated = read(&"a".repeat(40));
        // The commit's tree, not the export's.
        assert_eq!(
            annotated.directory_identifier(),
            format!("swh:1:dir:{}", "c".repeat(40))
        );
        assert_eq!(
            annotated.release_identifier(),
            format!("swh:1:rel:{}", "a".repeat(40))
        );
        let lightweight = read(&"b".repeat(40));
        assert_eq!(
            lightweight.release_identifier(),
            format!("swh:1:rev:{}", "b".repeat(40))
        );
    }

    /// A commit and the tag naming it, as `git cat-file` prints them, with
    /// git's names of them (`git hash-object -t commit` and `-t tag`).
    const COMMIT: &str = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A U Thor <> \
                          1700000000 +0000\ncommitter A U Thor <> 1700000000 +0000\n\nv1\n";
    const COMMIT_NAME: &str = "d4863e9e95b92c5c1c134e9cc737b06e70668e38";
    const TAG: &str = "object d4863e9e95b92c5c1c134e9cc737b06e70668e38\ntype commit\ntag \
                       v1\ntagger A U Thor <> 1700000000 +0000\n\nv1\n";
    const TAG_NAME: &str = "c6da664e6b1606cb836acc65bab342d79ea9659b";
    /// The empty tree, which the commit names.
    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

    /// Verifies: M24.86. Technique: partition, a breaker per link.
    /// Oracle: reference (Git: `git hash-object` named the fixtures). The
    /// tag's object names the commit pinned, which names the tree pinned,
    /// each by git's name of it -- a lightweight tag by its commit alone --
    /// and any link that does not hold is refused, said which.
    #[test]
    fn a_tag_s_object_names_its_commit_and_the_commit_its_tree_or_the_pin_is_refused() {
        let read = |object: &str, commit: &str, tree: &str| {
            atomos_yaml::read::<TagTree>(&format!(
                "object: {object}\ncommit: {commit}\ntree: {tree}\nexport_tree: {}\nurl: \
                 https://example.org/v1.tar.gz\ncontent: {}\n",
                "e".repeat(40),
                "d".repeat(64)
            ))
            .expect("pinned")
            .pinned()
            .cloned()
            .expect("a pinned tree")
        };
        let (tag, commit) = (TAG.as_bytes(), COMMIT.as_bytes());
        let annotated = read(TAG_NAME, COMMIT_NAME, EMPTY_TREE);
        assert_eq!(annotated.linked(Some(tag), commit), Ok(()));
        let lightweight = read(COMMIT_NAME, COMMIT_NAME, EMPTY_TREE);
        assert_eq!(lightweight.linked(None, commit), Ok(()));
        let other = "1".repeat(40);
        for (pin, tag, refused) in [
            (&annotated, None, "is annotated"),
            (&lightweight, Some(tag), "is lightweight"),
            (
                &read(&other, COMMIT_NAME, EMPTY_TREE),
                Some(tag),
                "the tag object read is c6da664e",
            ),
            (
                &read(TAG_NAME, &other, EMPTY_TREE),
                Some(tag),
                "the tag object names no commit 1111",
            ),
            (
                &read(TAG_NAME, COMMIT_NAME, &other),
                Some(tag),
                "the commit names no tree 1111",
            ),
        ] {
            let said = pin
                .linked(tag, commit)
                .map_err(|error| atomos_error::said(&error));
            assert!(
                said.as_ref().is_err_and(|said| said.contains(refused)),
                "{refused}: {said:?}"
            );
        }
        // A commit other than the one pinned, its tree line the same.
        let changed = COMMIT.replace("v1\n", "v2\n");
        assert!(matches!(
            lightweight.linked(None, changed.as_bytes()),
            Err(Unlinked::CommitName { .. })
        ));
    }
}
