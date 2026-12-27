// SPDX-License-Identifier: Apache-2.0

//! The workspace whose programs are built, and the revision it is, as the
//! tooling states it.
//!
//! What a build reads: the manifest and the lock file, `rust-toolchain.toml`
//! (the toolchain's release), `.cargo/config.toml` (what reaches the
//! compile, [`atomos_cargo::configuration`]) and every file below the
//! folders of the workspace's members, as its manifest names them
//! (`folders`) -- every crate of the workspace, and not only the
//! programs', since cargo reads every member of a workspace before it
//! builds one; `crates/` for atomos's.
//! Every other path the manifest names lies below one of those folders, or
//! the build is refused: cargo would read it, and the environment would not
//! hold it. Nothing else of the repository: not the documentation, not
//! `ci/`, not the fuzz targets, and no name below those folders that begins
//! with a dot. A link is refused rather than followed, since it could point
//! anywhere on the machine that builds.
//!
//! **The revision is stated, never read** ([decision 0068]). No crate reads
//! a Git repository: the tooling computes the revision with Git itself
//! (`ci/revision.py`) and states it -- the commit, `-dirty` after it where
//! the tree was not shown to be that commit, and the day it was committed.
//! The build takes the statement as it is given ([`Revision`]), passes it to
//! the compile, where `atomos-version`'s build script holds it to its form
//! and every program says it, and records it. A tree whose statement says
//! it is its commit holds nothing Git does not track that Git does not
//! ignore; a release builds from a checkout of the commit, which holds
//! neither. A build stated dirty, or stated nothing, is refused unless it
//! allows uncommitted changes ([`Uncommitted::Allowed`]).
//!
//! What is read is said by one digest, over every path, its mode and its
//! bytes in the order of their paths: what the build was made of, recorded
//! beside the revision.
//!
//! [decision 0068]: ../../../../docs/decisions/0068-every-program-names-its-commit.md

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_modulekit::rootfs::Entry;
use atomos_tree_digest::{Body, Entry as TreeEntry, Tree};

use super::Error;

/// What of the repository's top a build reads, besides its members'
/// folders ([`folders`]).
const TOP: [&str; 4] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
];

/// What of the top cargo is given in the environment, besides its members'
/// folders:
/// the toolchain is laid by the build, and what `.cargo/config.toml` may
/// say reaches cargo through its home ([`atomos_cargo::configuration`]).
const LAID: [&str; 2] = ["Cargo.toml", "Cargo.lock"];

/// The most the workspace may hold: it is a few dozen mebibytes.
const LARGEST: u64 = 1 << 30;

/// The marker after a stated commit whose tree was not shown to be it
/// (decision 0068).
const DIRTY: &str = "-dirty";

/// The revision a build is made from, as the tooling states it: what
/// `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE` say (decision 0068).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    /// The commit: forty hexadecimal digits, and `-dirty` after them where
    /// the tree was not shown to be it.
    pub commit: String,
    /// The day it was committed, `YYYY-MM-DD` at UTC.
    pub date: String,
}

impl Revision {
    /// Whether the statement says the tree is not its commit.
    #[must_use]
    pub fn dirty(&self) -> bool {
        self.commit.ends_with(DIRTY)
    }
}

/// Whether a build takes a tree that is not shown to be its commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uncommitted {
    /// Refused: what is built is a commit, stated clean. What a release
    /// builds.
    Refused,
    /// Built as the tree holds it, and recorded with the revision as it was
    /// stated, or none.
    Allowed,
}

/// Why a path of the workspace was not read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// It could not be read.
    #[error("{0}")]
    Unreadable(std::io::Error),
    /// Its name is not UTF-8.
    #[error("its name is not UTF-8")]
    NameNotText,
    /// It is no file or folder.
    #[error("it is no file: a link could point anywhere on this machine, and is refused")]
    NotAFile,
    /// The workspace is past its bound.
    #[error("the workspace is larger than {LARGEST} bytes")]
    Larger,
    /// No revision is stated for it, or one that says it is not its commit.
    #[error(
        "no revision is stated that says it is its commit ({0}): the programs are built from a \
         commit, as ci/revision.py states it, or with uncommitted changes allowed"
    )]
    Uncommitted(String),
    /// The manifest names a path below no folder of its members, or a
    /// member that is no relative path below a folder.
    #[error(
        "the manifest names {0:?}, below no folder of its members: a build lays those alone, and \
         cargo would read it from the machine that builds"
    )]
    Elsewhere(String),
}

/// The source a build is made of, as it records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The digest of every file read, in hexadecimal.
    pub digest: String,
    /// The revision, as it was stated; none where none was.
    pub revision: Option<Revision>,
}

/// The workspace as it was read: every file, by path, and the source it is.
#[derive(Debug, Clone)]
pub struct Workspace {
    /// Every file read, by its path below the workspace: its mode and its
    /// bytes.
    files: BTreeMap<String, (u32, Vec<u8>)>,
    /// The folders of its members ([`folders`]).
    folders: BTreeSet<String>,
    /// What it is.
    source: Source,
}

impl Workspace {
    /// The source it is.
    #[must_use]
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The text of `path`, one of its top's files.
    ///
    /// # Errors
    ///
    /// [`Error::Workspace`], where it is no UTF-8.
    pub fn text(&self, root: &Path, path: &str) -> Result<&str, Error> {
        let refused = |why: Unread| Error::Workspace {
            path: root.join(path),
            why,
        };
        let bytes = self.files.get(path).map_or(&[][..], |(_, bytes)| bytes);
        std::str::from_utf8(bytes).map_err(|_| {
            refused(Unread::Unreadable(std::io::Error::from(
                std::io::ErrorKind::InvalidData,
            )))
        })
    }

    /// What cargo is given of it, by path below the workspace's place in
    /// the environment.
    #[must_use]
    pub fn laid(self) -> BTreeMap<String, Entry> {
        self.files
            .into_iter()
            .filter(|(path, _)| {
                LAID.contains(&path.as_str())
                    || path
                        .split_once('/')
                        .is_some_and(|(folder, _)| self.folders.contains(folder))
            })
            .map(|(path, (mode, bytes))| (path, Entry::file(bytes, mode)))
            .collect()
    }
}

/// The workspace at `root`, whose revision the tooling stated as
/// `revision`, where `uncommitted` allows it.
///
/// # Errors
///
/// [`Error::Workspace`], naming the path: no statement of a clean revision
/// where one is required, a path that could not be read, a link, a name
/// that is not UTF-8, a manifest that names a path below no folder of its
/// members ([`folders`]), or a workspace larger than [`LARGEST`].
pub(super) fn of(
    root: &Path,
    revision: Option<&Revision>,
    uncommitted: Uncommitted,
) -> Result<Workspace, Error> {
    if uncommitted == Uncommitted::Refused {
        let said = match revision {
            None => "none is".to_owned(),
            Some(revision) if revision.dirty() => format!("{} is", revision.commit),
            Some(_) => String::new(),
        };
        if !said.is_empty() {
            return Err(Error::Workspace {
                path: root.to_owned(),
                why: Unread::Uncommitted(said),
            });
        }
    }
    let mut files = BTreeMap::new();
    let mut left = LARGEST;
    for top in TOP {
        if let Some((folder, _)) = top.split_once('/') {
            folder_at(&root.join(folder))?;
        }
        let path = root.join(top);
        files.insert(top.to_owned(), entry(&path, &metadata(&path)?, &mut left)?);
    }
    let manifest = root.join("Cargo.toml");
    let refused = |why: Unread| Error::Workspace {
        path: manifest.clone(),
        why,
    };
    let text = files.get("Cargo.toml").map_or(&[][..], |(_, bytes)| bytes);
    let text = std::str::from_utf8(text).map_err(|_| {
        refused(Unread::Unreadable(std::io::Error::from(
            std::io::ErrorKind::InvalidData,
        )))
    })?;
    let folders = folders(text).map_err(refused)?;
    for folder in &folders {
        folder_at(&root.join(folder))?;
        walked(root, folder, &mut files, &mut left)?;
    }
    let source = Source {
        digest: hex::encode(digest(&files)),
        revision: revision.cloned(),
    };
    Ok(Workspace {
        files,
        folders,
        source,
    })
}

/// The folders a build reads every file of, from `manifest`, the
/// workspace's `Cargo.toml`: the first folder of every member it names, as
/// `members = [...]` lists them on one line or one a line -- `crates` alone
/// for atomos's. Not a second list kept by hand: what the manifest says its
/// members are is what is laid.
///
/// # Errors
///
/// [`Unread::Elsewhere`], naming it: a member that is no relative path below
/// a folder, a line of the list that is no string, a path whose string is
/// not closed, or any other path the manifest names (`path = "..."`) below
/// no folder of its members.
pub(super) fn folders(manifest: &str) -> Result<BTreeSet<String>, Unread> {
    let elsewhere = |named: &str| Unread::Elsewhere(named.to_owned());
    let mut members: Vec<String> = Vec::new();
    let mut paths: Vec<&str> = Vec::new();
    let mut listing = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if listing {
            if line == "]" {
                listing = false;
            } else {
                let member = super::basic_string(line.trim_end_matches(','))
                    .ok_or_else(|| elsewhere(line))?;
                members.push(member.to_owned());
            }
            continue;
        }
        if let Some(value) = line.strip_prefix("members = ") {
            if value == "[" {
                listing = true;
            } else {
                members.extend(
                    atomos_cargo::configuration::strings(value).ok_or_else(|| elsewhere(line))?,
                );
            }
            continue;
        }
        let mut rest = line;
        while let Some((_, after)) = rest.split_once("path = \"") {
            let (path, beyond) = after.split_once('"').ok_or_else(|| elsewhere(after))?;
            paths.push(path);
            rest = beyond;
        }
    }
    let mut folders = BTreeSet::new();
    for member in &members {
        folders.insert(folder(member).ok_or_else(|| elsewhere(member))?.to_owned());
    }
    for path in paths {
        if !folder(path).is_some_and(|folder| folders.contains(folder)) {
            return Err(elsewhere(path));
        }
    }
    Ok(folders)
}

/// The folder `path` lies below: its first part, where it is a relative path
/// of two parts or more, none of them empty, `.` or `..`.
fn folder(path: &str) -> Option<&str> {
    let (first, _) = path.split_once('/')?;
    path.split('/')
        .all(|part| !["", ".", ".."].contains(&part))
        .then_some(first)
}

/// Every file below `root`'s `relative`, into `files`.
fn walked(
    root: &Path,
    relative: &str,
    files: &mut BTreeMap<String, (u32, Vec<u8>)>,
    left: &mut u64,
) -> Result<(), Error> {
    let at = root.join(relative);
    let listed = std::fs::read_dir(&at).and_then(|entries| {
        entries
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<Vec<_>, _>>()
    });
    let listed = listed.map_err(|why| Error::Workspace {
        path: at.clone(),
        why: Unread::Unreadable(why),
    })?;
    let mut names: Vec<String> = Vec::new();
    for name in listed {
        let name = name.into_string().map_err(|name| Error::Workspace {
            path: at.join(name),
            why: Unread::NameNotText,
        })?;
        if !name.starts_with('.') {
            names.push(name);
        }
    }
    names.sort();
    for name in names {
        let below = format!("{relative}/{name}");
        let path = root.join(&below);
        let metadata = metadata(&path)?;
        if metadata.is_dir() {
            walked(root, &below, files, left)?;
        } else {
            let entry = entry(&path, &metadata, left)?;
            files.insert(below, entry);
        }
    }
    Ok(())
}

/// Refused where `path` is no folder of its own: a link to one is not
/// followed, since it could point anywhere on the machine that builds.
fn folder_at(path: &Path) -> Result<(), Error> {
    if metadata(path)?.is_dir() {
        Ok(())
    } else {
        Err(Error::Workspace {
            path: path.to_owned(),
            why: Unread::NotAFile,
        })
    }
}

/// What `path` is, as the file system says it without following a link.
fn metadata(path: &Path) -> Result<std::fs::Metadata, Error> {
    std::fs::symlink_metadata(path).map_err(|why| Error::Workspace {
        path: path.to_owned(),
        why: Unread::Unreadable(why),
    })
}

/// The file at `path`, which `metadata` says, executable or not as it is on
/// disk -- its mode and its bytes -- taken from what `left` leaves.
fn entry(
    path: &Path,
    metadata: &std::fs::Metadata,
    left: &mut u64,
) -> Result<(u32, Vec<u8>), Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let refused = |why: Unread| Error::Workspace {
        path: path.to_owned(),
        why,
    };
    if !metadata.is_file() {
        return Err(refused(Unread::NotAFile));
    }
    *left = left
        .checked_sub(metadata.len())
        .ok_or_else(|| refused(Unread::Larger))?;
    let bytes = std::fs::read(path).map_err(|why| refused(Unread::Unreadable(why)))?;
    let mode = if metadata.permissions().mode() & 0o100 == 0 {
        0o644
    } else {
        0o755
    };
    Ok((mode, bytes))
}

/// The content digest of the workspace's files as a tree
/// ([`atomos_tree_digest`], roadmap M15.77): every file by its path, its
/// mode and its content, below a top no reader decides anything of.
fn digest(files: &BTreeMap<String, (u32, Vec<u8>)>) -> [u8; 32] {
    let mut tree = Tree::new(TreeEntry::new(Body::Directory, 0o755));
    for (path, (mode, bytes)) in files {
        tree.insert(path.as_bytes(), TreeEntry::new(Body::bytes(bytes), *mode));
    }
    tree.digest()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Revision, Uncommitted, Unread, Workspace, of};
    use crate::programs::Error;

    /// A clean revision, as the tooling states one.
    fn clean() -> Revision {
        Revision {
            commit: "7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf".to_owned(),
            date: "2026-12-13".to_owned(),
        }
    }

    /// A workspace in `at`: its top, and a crate with a program and a dot
    /// file.
    fn made(at: &std::path::Path) {
        for (path, bytes) in [
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/a\"]\n"),
            ("Cargo.lock", "version = 4\n"),
            ("rust-toolchain.toml", "[toolchain]\n"),
            (".cargo/config.toml", "[build]\n"),
            ("crates/a/Cargo.toml", "[package]\n"),
            ("crates/a/src/main.rs", "fn main() {}\n"),
            ("crates/a/.hidden", "left out\n"),
            ("crates/.git/HEAD", "left out\n"),
            ("crates/a/tests/run.sh", "#!/bin/sh\n"),
            ("tools/b/src/lib.rs", "left out: no member's folder\n"),
            ("docs/a.md", "left out\n"),
        ] {
            let path = at.join(path);
            std::fs::create_dir_all(path.parent().expect("a folder")).expect("its folder");
            std::fs::write(&path, bytes).expect("written");
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the fixture's script gets its mode right after it is written"
        )]
        std::fs::set_permissions(
            at.join("crates/a/tests/run.sh"),
            std::fs::Permissions::from_mode(0o750),
        )
        .expect("executable");
    }

    #[test]
    fn the_workspace_is_its_top_and_its_crates_and_nothing_hidden() {
        let directory = tempfile::TempDir::new().expect("a directory");
        made(directory.path());
        let workspace = of(directory.path(), Some(&clean()), Uncommitted::Refused).expect("read");
        assert_eq!(
            workspace
                .files
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                ".cargo/config.toml",
                "Cargo.lock",
                "Cargo.toml",
                "crates/a/Cargo.toml",
                "crates/a/src/main.rs",
                "crates/a/tests/run.sh",
                "rust-toolchain.toml",
            ]
        );
        assert_eq!(workspace.files["crates/a/tests/run.sh"].0, 0o755);
        assert_eq!(workspace.files["crates/a/src/main.rs"].0, 0o644);
        assert_eq!(workspace.source().revision, Some(clean()));
        let digest = workspace.source().digest.clone();
        assert_eq!(digest.len(), 64);
        assert_eq!(
            workspace
                .text(directory.path(), "Cargo.lock")
                .expect("text"),
            "version = 4\n"
        );
        assert_eq!(
            workspace
                .laid()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "Cargo.lock",
                "Cargo.toml",
                "crates/a/Cargo.toml",
                "crates/a/src/main.rs",
                "crates/a/tests/run.sh",
            ]
        );
        let again = of(directory.path(), None, Uncommitted::Allowed).expect("again");
        assert_eq!(again.source().digest, digest, "the same");
        assert_eq!(again.source().revision, None);
        std::fs::write(
            directory.path().join("crates/a/src/main.rs"),
            "fn main() {}\n\n",
        )
        .expect("changed");
        let changed = of(directory.path(), None, Uncommitted::Allowed).expect("changed");
        assert_ne!(changed.source().digest, digest);
        std::fs::write(directory.path().join("crates/a/.hidden"), "changed").expect("hidden");
        std::fs::write(directory.path().join("docs/a.md"), "changed").expect("elsewhere");
        let unseen = of(directory.path(), None, Uncommitted::Allowed).expect("the same");
        assert_eq!(unseen.source().digest, changed.source().digest);
    }

    #[test]
    fn every_member_and_every_path_the_manifest_names_is_below_a_folder_a_build_reads() {
        // The workspace's own: its members one a line, and every crate of it
        // named by a path below them.
        let manifest = include_str!("../../../../Cargo.toml");
        assert!(manifest.matches("path = \"crates/").count() > 60);
        assert_eq!(
            super::folders(manifest).map_err(|why| atomos_error::said(&why)),
            Ok(["crates".to_owned()].into())
        );
        // Members on one line, in two folders, and a path below each.
        assert_eq!(
            super::folders(
                "[workspace]\nmembers = [\"crates/a\", \"tools/t\"]\n\n[workspace.dependencies]\n\
                 a = { path = \"crates/a\" }\nt = { path = \"tools/t\" } # a tool\n"
            )
            .map_err(|why| atomos_error::said(&why)),
            Ok(["crates".to_owned(), "tools".to_owned()].into())
        );
        // What lies below no member's folder, or is no path below a folder,
        // is refused by name.
        for (manifest, named) in [
            (
                "[workspace]\nmembers = [\n    \"crates/a\",\n]\n[dependencies]\nb = { path = \"vendor/b\" }\n",
                "vendor/b",
            ),
            (
                "[workspace]\nmembers = [\"crates/a\"]\nb = { path = \"crates/../../b\" }\n",
                "crates/../../b",
            ),
            ("[workspace]\nmembers = [\"/srv/a\"]\n", "/srv/a"),
            ("[workspace]\nmembers = [\"a\"]\n", "a"),
            ("[workspace]\nmembers = [\n    crates/a,\n]\n", "crates/a,"),
            (
                "[workspace]\nmembers = [crates/a]\n",
                "members = [crates/a]",
            ),
            (
                "[workspace]\nmembers = [\"crates/a\"]\nb = { path = \"crates/b",
                "crates/b",
            ),
        ] {
            let Err(Unread::Elsewhere(said)) = super::folders(manifest) else {
                panic!("refused: {manifest}");
            };
            assert_eq!(said, named, "{manifest}");
            assert!(
                Unread::Elsewhere(said)
                    .to_string()
                    .contains("below no folder of its members"),
                "{manifest}"
            );
        }
    }

    #[test]
    fn a_build_with_no_clean_revision_stated_is_refused_unless_allowed() {
        let directory = tempfile::TempDir::new().expect("a directory");
        made(directory.path());
        let dirty = Revision {
            commit: format!("{}-dirty", clean().commit),
            ..clean()
        };
        assert!(dirty.dirty() && !clean().dirty());
        for (stated, said) in [
            (None, "(none is)".to_owned()),
            (Some(&dirty), format!("({} is)", dirty.commit)),
        ] {
            let Err(Error::Workspace { path, why }) =
                of(directory.path(), stated, Uncommitted::Refused)
            else {
                panic!("refused: {said}");
            };
            assert_eq!(path, directory.path());
            assert!(
                matches!(why, Unread::Uncommitted(_)),
                "{}",
                atomos_error::said(&why)
            );
            assert!(
                why.to_string().contains(&said),
                "{}",
                atomos_error::said(&why)
            );
            assert!(
                why.to_string().contains("ci/revision.py"),
                "{}",
                atomos_error::said(&why)
            );
        }
        let allowed = of(directory.path(), Some(&dirty), Uncommitted::Allowed).expect("allowed");
        assert_eq!(allowed.source().revision, Some(dirty));
    }

    #[test]
    fn a_link_or_a_missing_top_is_refused_naming_it() {
        let directory = tempfile::TempDir::new().expect("a directory");
        made(directory.path());
        let link = directory.path().join("crates/a/src/lib.rs");
        std::os::unix::fs::symlink("/etc/passwd", &link).expect("a link");
        let Err(Error::Workspace { path, why }) = of(directory.path(), None, Uncommitted::Allowed)
        else {
            panic!("a link is refused");
        };
        assert_eq!(path, link);
        assert!(
            matches!(why, Unread::NotAFile),
            "{}",
            atomos_error::said(&why)
        );
        std::fs::remove_file(&link).expect("gone");
        std::fs::remove_file(directory.path().join("Cargo.lock")).expect("gone");
        let Err(Error::Workspace { path, .. }) = of(directory.path(), None, Uncommitted::Allowed)
        else {
            panic!("no lock file is refused");
        };
        assert_eq!(path, directory.path().join("Cargo.lock"));
        std::fs::write(directory.path().join("Cargo.lock"), "version = 4\n").expect("again");
        std::fs::remove_dir_all(directory.path().join(".cargo")).expect("gone");
        let Err(Error::Workspace { path, .. }) = of(directory.path(), None, Uncommitted::Allowed)
        else {
            panic!("no .cargo folder is refused");
        };
        assert_eq!(path, directory.path().join(".cargo"));
    }

    #[test]
    fn a_folder_that_is_a_link_is_refused_and_not_followed() {
        for folder in ["crates", ".cargo"] {
            let directory = tempfile::TempDir::new().expect("a directory");
            made(directory.path());
            let elsewhere = tempfile::TempDir::new().expect("elsewhere");
            let at = directory.path().join(folder);
            moved(
                Name::path(&at),
                Name::path(&elsewhere.path().join(folder)),
                Existing::Refused,
            )
            .expect("moved away");
            std::os::unix::fs::symlink(elsewhere.path().join(folder), &at).expect("a link");
            let Err(Error::Workspace { path, why }) =
                of(directory.path(), None, Uncommitted::Allowed)
            else {
                panic!("a linked {folder} is refused");
            };
            assert_eq!(path, at);
            assert!(
                matches!(why, Unread::NotAFile),
                "{}",
                atomos_error::said(&why)
            );
        }
    }

    #[test]
    fn a_folder_or_a_file_that_cannot_be_read_is_refused_naming_it() {
        let directory = tempfile::TempDir::new().expect("a directory");
        made(directory.path());
        let closed = directory.path().join("crates/a/src");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes its own fixture folder to provoke a refusal"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let refused = of(directory.path(), None, Uncommitted::Allowed);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own fixture folder again for cleanup"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755))
            .expect("open again, to be removed");
        let Err(Error::Workspace { path, .. }) = refused else {
            panic!("an unreadable folder is refused");
        };
        assert_eq!(path, closed);
        let unreadable = directory.path().join("crates/a/Cargo.toml");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes its own fixture file to provoke a refusal"
        )]
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))
            .expect("closed");
        let refused = of(directory.path(), None, Uncommitted::Allowed);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own fixture file again for cleanup"
        )]
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o644))
            .expect("open again");
        let Err(Error::Workspace { path, .. }) = refused else {
            panic!("an unreadable file is refused");
        };
        assert_eq!(path, unreadable);
    }

    #[test]
    fn a_name_that_is_not_utf_8_is_refused_naming_where() {
        use std::os::unix::ffi::OsStrExt as _;
        let directory = tempfile::TempDir::new().expect("a directory");
        made(directory.path());
        let name = std::ffi::OsStr::from_bytes(b"\xff.rs");
        std::fs::write(directory.path().join("crates/a/src").join(name), "").expect("written");
        let Err(Error::Workspace { path, why }) = of(directory.path(), None, Uncommitted::Allowed)
        else {
            panic!("refused");
        };
        assert_eq!(path, directory.path().join("crates/a/src").join(name));
        assert!(
            matches!(why, Unread::NameNotText),
            "{}",
            atomos_error::said(&why)
        );
    }

    #[test]
    fn a_workspace_past_its_bound_or_a_top_that_is_no_text_is_refused() {
        let directory = tempfile::TempDir::new().expect("a directory");
        made(directory.path());
        let mut left = 3;
        let path = directory.path().join("Cargo.toml");
        let metadata = std::fs::metadata(&path).expect("there");
        let Err(Error::Workspace { why, .. }) = super::entry(&path, &metadata, &mut left) else {
            panic!("refused");
        };
        assert!(
            matches!(why, Unread::Larger),
            "{}",
            atomos_error::said(&why)
        );
        let toolchain = directory.path().join("rust-toolchain.toml");
        std::fs::write(&toolchain, [0xff]).expect("no text");
        let workspace = of(directory.path(), None, Uncommitted::Allowed).expect("read");
        let Err(Error::Workspace { path: named, .. }) =
            workspace.text(directory.path(), "rust-toolchain.toml")
        else {
            panic!("no text");
        };
        assert_eq!(named, toolchain);
        // A manifest that is no text names no member: refused as it is read.
        std::fs::write(&path, [0xff]).expect("no text");
        let Err(Error::Workspace { path: named, .. }) =
            of(directory.path(), None, Uncommitted::Allowed)
        else {
            panic!("a manifest that is no text is refused");
        };
        assert_eq!(named, path);
        // One whose members' folder is not there: refused naming it.
        std::fs::write(&path, "[workspace]\nmembers = [\"gone/a\"]\n").expect("written");
        let Err(Error::Workspace { path: named, .. }) =
            of(directory.path(), None, Uncommitted::Allowed)
        else {
            panic!("a member's folder that is not there is refused");
        };
        assert_eq!(named, directory.path().join("gone"));
        // And one that names a path below no member's folder.
        std::fs::write(
            &path,
            "[workspace]\nmembers = [\"crates/a\"]\nb = { path = \"tools/b\" }\n",
        )
        .expect("written");
        let Err(Error::Workspace { path: named, why }) =
            of(directory.path(), None, Uncommitted::Allowed)
        else {
            panic!("a path below no member's folder is refused");
        };
        assert_eq!(named, path);
        assert!(
            matches!(&why, Unread::Elsewhere(said) if said == "tools/b"),
            "{}",
            atomos_error::said(&why)
        );
        assert_eq!(
            workspace.text(directory.path(), "absent").expect("none"),
            "",
            "a path not read is no text"
        );
        let _: &Workspace = &workspace;
    }
}
