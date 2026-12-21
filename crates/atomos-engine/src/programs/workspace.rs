// SPDX-License-Identifier: Apache-2.0

//! The workspace whose programs are built, and the revision it is, as the
//! tooling states it.
//!
//! What a build reads: the manifest and the lock file, `rust-toolchain.toml`
//! (the toolchain's release), `.cargo/config.toml` (what reaches the
//! compile, [`super::cargo_config`]) and every file below `crates/` and
//! `forks/` -- every crate of the workspace, and not only the programs',
//! since cargo reads every member of a workspace before it builds one, and
//! every crate the manifest patches crates.io's with. Nothing else of the
//! repository: not the documentation, not `ci/`, not the fuzz targets, and
//! no name below those folders that begins with a dot. A folder the
//! workspace does not have holds nothing; a path the manifest names outside
//! them is a test's to catch, which reads the manifest. A link is refused
//! rather than followed, since it could point anywhere on the machine that
//! builds.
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

use std::collections::BTreeMap;
use std::path::Path;

use atomos_modulekit::rootfs::Entry;

use super::Error;

/// What of the repository's top a build reads, besides [`FOLDERS`].
const TOP: [&str; 4] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
];

/// What of the top cargo is given in the environment, besides [`FOLDERS`]:
/// the toolchain is laid by the build, and what `.cargo/config.toml` may
/// say reaches cargo through its home ([`super::cargo_config`]).
const LAID: [&str; 2] = ["Cargo.toml", "Cargo.lock"];

/// The folders a build reads every file of: the workspace's crates, and the
/// crates its manifest patches crates.io's with.
const FOLDERS: [&str; 2] = ["crates", "forks"];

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
                        .is_some_and(|(folder, _)| FOLDERS.contains(&folder))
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
/// that is not UTF-8, or a workspace larger than [`LARGEST`].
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
    for folder in FOLDERS {
        let at = root.join(folder);
        match std::fs::symlink_metadata(&at) {
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                folder_at(&at)?;
                walked(root, folder, &mut files, &mut left)?;
            }
        }
    }
    let source = Source {
        digest: hex::encode(digest(&files)),
        revision: revision.cloned(),
    };
    Ok(Workspace { files, source })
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

/// One digest over every file of `files`, in the order of their paths: its
/// path's length and bytes, its mode, and its bytes' length and bytes.
fn digest(files: &BTreeMap<String, (u32, Vec<u8>)>) -> [u8; 32] {
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    let mut field = |bytes: &[u8]| {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    for (path, (mode, bytes)) in files {
        field(path.as_bytes());
        field(&mode.to_le_bytes());
        field(bytes);
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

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
            ("Cargo.toml", "[workspace]\n"),
            ("Cargo.lock", "version = 4\n"),
            ("rust-toolchain.toml", "[toolchain]\n"),
            (".cargo/config.toml", "[build]\n"),
            ("crates/a/Cargo.toml", "[package]\n"),
            ("crates/a/src/main.rs", "fn main() {}\n"),
            ("crates/a/.hidden", "left out\n"),
            ("crates/.git/HEAD", "left out\n"),
            ("crates/a/tests/run.sh", "#!/bin/sh\n"),
            ("forks/b/src/lib.rs", "pub fn b() {}\n"),
            ("docs/a.md", "left out\n"),
        ] {
            let path = at.join(path);
            std::fs::create_dir_all(path.parent().expect("a folder")).expect("its folder");
            std::fs::write(&path, bytes).expect("written");
        }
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
                "forks/b/src/lib.rs",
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
                "forks/b/src/lib.rs",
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
        let manifest = include_str!("../../../../Cargo.toml");
        let mut named = Vec::new();
        let mut members = false;
        for line in manifest.lines().map(str::trim) {
            if line == "members = [" {
                members = true;
            } else if members && line == "]" {
                members = false;
            } else if members {
                named.push(line.trim_end_matches(',').trim_matches('"'));
            } else if let Some((_, after)) = line.split_once("path = \"") {
                named.push(after.split('"').next().unwrap_or_default());
            }
        }
        assert!(
            named.len() > 60,
            "the manifest's members and paths: {named:?}"
        );
        assert!(named.contains(&"forks/calloop"), "{named:?}");
        for path in named {
            let folder = path.split('/').next().unwrap_or_default();
            assert!(
                super::FOLDERS.contains(&folder),
                "{path} is below no folder a build of the programs reads: add it to FOLDERS"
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
                atomos_journal::said(&why)
            );
            assert!(
                why.to_string().contains(&said),
                "{}",
                atomos_journal::said(&why)
            );
            assert!(
                why.to_string().contains("ci/revision.py"),
                "{}",
                atomos_journal::said(&why)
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
            atomos_journal::said(&why)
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
        for folder in ["forks", ".cargo"] {
            let directory = tempfile::TempDir::new().expect("a directory");
            made(directory.path());
            let elsewhere = tempfile::TempDir::new().expect("elsewhere");
            let at = directory.path().join(folder);
            std::fs::rename(&at, elsewhere.path().join(folder)).expect("moved away");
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
                atomos_journal::said(&why)
            );
        }
    }

    #[test]
    fn a_folder_or_a_file_that_cannot_be_read_is_refused_naming_it() {
        let directory = tempfile::TempDir::new().expect("a directory");
        made(directory.path());
        let closed = directory.path().join("crates/a/src");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let refused = of(directory.path(), None, Uncommitted::Allowed);
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755))
            .expect("open again, to be removed");
        let Err(Error::Workspace { path, .. }) = refused else {
            panic!("an unreadable folder is refused");
        };
        assert_eq!(path, closed);
        let unreadable = directory.path().join("crates/a/Cargo.toml");
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))
            .expect("closed");
        let refused = of(directory.path(), None, Uncommitted::Allowed);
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
            atomos_journal::said(&why)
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
            atomos_journal::said(&why)
        );
        std::fs::write(&path, [0xff]).expect("no text");
        let workspace = of(directory.path(), None, Uncommitted::Allowed).expect("read");
        let Err(Error::Workspace { path: named, .. }) =
            workspace.text(directory.path(), "Cargo.toml")
        else {
            panic!("no text");
        };
        assert_eq!(named, path);
        assert_eq!(
            workspace.text(directory.path(), "absent").expect("none"),
            "",
            "a path not read is no text"
        );
        let _: &Workspace = &workspace;
    }
}
