// SPDX-License-Identifier: Apache-2.0

//! The revision a source tree is: the commit its Git repository has checked
//! out, the day it was committed, and whether the tree is still exactly that
//! commit -- read by gitoxide, without running Git (§3), for the build script
//! of `atomos-version`, which every atomos program says its version through
//! ([decision 0068](../../../docs/decisions/0068-every-program-names-its-commit.md)).
//!
//! ## What is read
//!
//! The `repository` module finds the repository from the crate's
//! directory, as Git finds it and only where this user owns it, opens it with
//! its own configuration alone, and follows `HEAD` to a commit; atomos-vault's
//! reader of a commit says its tree and its time. The `worktree` module holds
//! the index to that tree and the working tree to the index, every file by its
//! bytes, and walks the tree for what nothing ignores. [`directive`] says what
//! was found to Cargo, in lines no repository can break.
//!
//! ## No object taken on its word
//!
//! An object is named by the hash of its bytes, and a store need not check
//! it: gitoxide does not for a loose object, and an alternate store may be
//! another user's. So nothing here rests on an object that is not hashed
//! again: the commit `HEAD` names is read, hashed and held to its name; the
//! index is held to the commit's tree by hashing the tree it holds, as
//! `git write-tree` would write it, and comparing names, without reading a
//! tree; and the working tree is held to the index by hashing every file. An
//! object read as stored only ever words a reason, never decides one.
//!
//! ## When a tree is not its commit
//!
//! A tree is its commit -- *clean* -- when the index's tree is the
//! commit's tree, every path the index holds is in the working tree as
//! the index says -- its kind, its mode and its bytes as they are, whatever
//! the clone's configuration or attributes would have Git convert or pass
//! over -- and the working tree holds nothing else that the repository does
//! not ignore. Anything else is *dirty*: something staged,
//! something changed, something removed, a file added and not ignored, a
//! conflict -- and anything that cannot be shown, an index unreadable or
//! sparse, a submodule: the marker says the tree could not be shown to be
//! the commit, never more than that, so that a build nobody can vouch for
//! never passes as one somebody can.
//!
//! ## A commit stated
//!
//! A release states the commit it builds, `ATOMOS_COMMIT` and
//! `ATOMOS_COMMIT_DATE`. Stating it vouches for nothing: where a repository
//! holds the crate, it is read all the same, a commit stated that is not
//! its `HEAD` -- or a day that is not that commit's -- stops the build, and
//! a tree that is not the commit is dirty whatever was stated. A repository
//! that holds the crate and cannot be read -- another user's among them --
//! leaves the commit stated marked dirty. A repository holds the crate
//! where it is found from the crate's directory, unless it disowns the
//! crate's manifest: neither its index nor its commit has it, and it
//! ignores it. Only then -- a tree unpacked from an archive inside an
//! unrelated checkout that ignores it, or no repository at all -- is the
//! commit stated taken by the statement alone.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod directive;
mod repository;
mod worktree;

use std::path::{Path, PathBuf};

use atomos_vault::administrator::{Commit, Day};

use crate::repository::Unopened;

/// What a revision stated from outside is not.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A commit without its date, or a date without its commit.
    #[error("a commit is stated without its date, or a date without its commit")]
    Half,
    /// No commit's name.
    #[error(
        "{0:?} is no commit's name: forty hexadecimal digits in lower case, and `-dirty` after \
         them where the tree was not the commit"
    )]
    Commit(String),
    /// No date.
    #[error("{0:?} is no date: YYYY-MM-DD, a day the calendar has")]
    Date(String),
    /// A commit stated that is not the one the repository has checked out.
    #[error(
        "the commit stated, {stated}, is not the one the repository holding the crate has \
         checked out, {head}: a build names the commit it is made from, and no other"
    )]
    Contradicted {
        /// The commit stated.
        stated: String,
        /// The one `HEAD` names.
        head: String,
    },
    /// A day stated that is not the one the commit was committed on.
    #[error("the day stated, {stated}, is not the day {commit} was committed, {committed}, at UTC")]
    Misdated {
        /// The day stated.
        stated: Day,
        /// The commit.
        commit: String,
        /// The day it was committed.
        committed: Day,
    },
}

/// Every variable of the environment a reading depends on, which a build
/// script is to say it depends on (`cargo:rerun-if-env-changed`): the one
/// Git reads besides the repository, to know whose repository root may read
/// (the rule of ownership the crate's `repository` module states).
pub const ENVIRONMENT: &[&str] = &[repository::SUDO_UID];

/// How many bytes name a commit: SHA-1's twenty, the one hash a repository
/// atomos reads is written with.
const NAME: usize = 20;

/// A commit, the day it was committed, and whether the tree built was it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    /// The commit.
    commit: gix::ObjectId,
    /// Whether the tree could not be shown to be the commit.
    dirty: bool,
    /// The day it was committed, at UTC.
    committed: Day,
}

impl Revision {
    /// A revision as it is stated from outside -- a release, or a tree
    /// built from an archive without its repository: the commit, forty
    /// hexadecimal digits in lower case and `-dirty` where the tree was not
    /// it, and the day it was committed, `YYYY-MM-DD` at UTC.
    ///
    /// # Errors
    ///
    /// [`Error::Commit`] or [`Error::Date`] for either written otherwise.
    pub fn stated(commit: &str, date: &str) -> Result<Self, Error> {
        let (named, dirty) = commit
            .strip_suffix("-dirty")
            .map_or((commit, false), |named| (named, true));
        let lower = named
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        let name = gix::ObjectId::from_hex(named.as_bytes())
            .ok()
            .filter(|_| lower && named.len() == 2 * NAME)
            .ok_or_else(|| Error::Commit(commit.to_owned()))?;
        let committed = date
            .parse::<Day>()
            .map_err(|_| Error::Date(date.to_owned()))?;
        Ok(Self {
            commit: name,
            dirty,
            committed,
        })
    }

    /// The commit as a program says it: its name in hexadecimal, and
    /// `-dirty` after it where the tree was not it.
    #[must_use]
    pub fn commit(&self) -> String {
        let marker = if self.dirty { "-dirty" } else { "" };
        format!("{}{marker}", self.commit)
    }
}

impl std::fmt::Display for Revision {
    /// `<commit>[-dirty] <YYYY-MM-DD>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.commit(), self.committed)
    }
}

/// What a build is made from, as far as it can be known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuiltFrom {
    /// A revision: stated, or read from the repository.
    Revision(Revision),
    /// Neither stated nor readable.
    Unknown,
}

impl BuiltFrom {
    /// The commit as a program says it, where it is known.
    #[must_use]
    pub fn commit(&self) -> Option<String> {
        match self {
            Self::Revision(revision) => Some(revision.commit()),
            Self::Unknown => None,
        }
    }

    /// The day the commit was made, `YYYY-MM-DD` at UTC, where it is known:
    /// what a manual page made from the build is dated by.
    #[must_use]
    pub fn day(&self) -> Option<String> {
        match self {
            Self::Revision(revision) => Some(revision.committed.to_string()),
            Self::Unknown => None,
        }
    }
}

impl std::fmt::Display for BuiltFrom {
    /// The revision, or `unknown`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Revision(revision) => revision.fmt(formatter),
            Self::Unknown => formatter.write_str("unknown"),
        }
    }
}

/// What was found, and what a build script is to watch to find it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// What the build is made from.
    pub built_from: BuiltFrom,
    /// Every file a change to which changes the commit or the bytes built,
    /// as Cargo can watch one -- by its time, which it compares with the
    /// script's last run: the references read, the index, a linked
    /// worktree's `.git` file and `commondir`, and every regular file of the
    /// working tree that is tracked or counts. No directory of the working
    /// tree is among them: Cargo watches one with everything beneath it, the
    /// ignored files a build writes too.
    pub watched: Vec<PathBuf>,
    /// Why the commit is unknown, or why the tree is not it or could not be
    /// shown to be it; none for a clean commit.
    pub reason: Option<String>,
}

/// What the build of the crate whose manifest is `manifest` is made from:
/// the commit the repository holding the crate has checked out, read, and
/// held to the revision `stated` -- a commit and its date, both or neither
/// -- where one is; the revision stated where no repository holds the
/// crate; else unknown, and why.
///
/// # Errors
///
/// [`Error`] for a stated revision that is half of one, or written
/// otherwise than [`Revision::stated`] reads, or that is not the commit
/// the repository has checked out, or not its day.
pub fn found(stated: (Option<&str>, Option<&str>), manifest: &Path) -> Result<Found, Error> {
    let stated = match stated {
        (Some(commit), Some(date)) => Some(Revision::stated(commit, date)?),
        (None, None) => None,
        _ => return Err(Error::Half),
    };
    let unknown = |why: String, watched| Found {
        built_from: BuiltFrom::Unknown,
        watched,
        reason: Some(format!("the commit is not known: {why}")),
    };
    Ok(match (read(manifest), stated) {
        (Read::Unheld { why, watched } | Read::Unread { why, watched }, None) => {
            unknown(why, watched)
        }
        (
            Read::Commit {
                revision,
                watched,
                reason,
            },
            None,
        ) => Found {
            built_from: BuiltFrom::Revision(revision),
            watched,
            reason,
        },
        // A tree no repository holds: the statement is all there is.
        (Read::Unheld { watched, .. }, Some(stated)) => Found {
            built_from: BuiltFrom::Revision(stated),
            watched,
            reason: None,
        },
        (Read::Unread { why, watched }, Some(stated)) => Found {
            built_from: BuiltFrom::Revision(Revision {
                dirty: true,
                ..stated
            }),
            watched,
            reason: Some(format!(
                "the tree cannot be shown to be the commit stated: the repository holding the \
                 crate cannot be read: {why}"
            )),
        },
        (
            Read::Commit {
                revision,
                watched,
                reason,
            },
            Some(stated),
        ) => {
            if stated.commit != revision.commit {
                return Err(Error::Contradicted {
                    stated: stated.commit.to_string(),
                    head: revision.commit.to_string(),
                });
            }
            if stated.committed != revision.committed {
                return Err(Error::Misdated {
                    stated: stated.committed,
                    commit: revision.commit.to_string(),
                    committed: revision.committed,
                });
            }
            let reason = reason.or_else(|| {
                stated.dirty.then(|| {
                    "the tree is not its commit: the commit is stated with -dirty".to_owned()
                })
            });
            Found {
                built_from: BuiltFrom::Revision(Revision {
                    dirty: revision.dirty || stated.dirty,
                    ..revision
                }),
                watched,
                reason,
            }
        }
    })
}

/// What the repository holding a crate says of it.
enum Read {
    /// No repository holds it: none above it, a bare one, or one that
    /// disowns its manifest -- a tree unpacked from an archive inside an
    /// unrelated checkout.
    Unheld {
        /// Why.
        why: String,
        /// What was read on the way.
        watched: Vec<PathBuf>,
    },
    /// A repository holds it, and the commit it has checked out cannot be
    /// read.
    Unread {
        /// Why.
        why: String,
        /// What was read on the way.
        watched: Vec<PathBuf>,
    },
    /// The commit, and whether the tree is it.
    Commit {
        /// The commit, its day, and whether the tree could not be shown
        /// to be it.
        revision: Revision,
        /// What to watch.
        watched: Vec<PathBuf>,
        /// Why the tree is not the commit, or could not be shown to be it.
        reason: Option<String>,
    },
}

/// The commit the repository holding `manifest` has checked out.
fn read(manifest: &Path) -> Read {
    let directory = manifest.parent().unwrap_or(manifest);
    let repository = match repository::open(directory) {
        Ok(repository) => repository,
        Err(error @ Unopened::Absent { .. }) => {
            return Read::Unheld {
                why: error.to_string(),
                watched: Vec::new(),
            };
        }
        Err(error @ (Unopened::Untrusted(_) | Unopened::Unopenable(..))) => {
            return Read::Unread {
                why: atomos_journal::said(&error),
                watched: Vec::new(),
            };
        }
    };
    let mut watched = Vec::new();
    repository::tied(&repository, &mut watched);
    let git = repository.git_dir().display().to_string();
    let Some(root) = repository.workdir().map(Path::to_path_buf) else {
        let why =
            format!("the repository at {git} is bare, and holds no working tree to build from");
        // A checkout's own `.git` configured bare (`core.bare`) is no
        // archive's place: the repository holds the crate, and shows nothing
        // of it. A bare repository's own directory, with a crate unpacked
        // inside, holds none.
        return if repository.git_dir().ends_with(".git") {
            Read::Unread { why, watched }
        } else {
            Read::Unheld { why, watched }
        };
    };
    let Ok(relative) = manifest.strip_prefix(&root) else {
        return Read::Unread {
            why: format!(
                "the repository at {git} holds {}, and its working tree is elsewhere, at {}",
                manifest.display(),
                root.display()
            ),
            watched,
        };
    };
    let head = match repository::head(&repository, &mut watched) {
        Ok(head) => head,
        Err(error) => {
            return Read::Unread {
                why: atomos_journal::said(&error),
                watched,
            };
        }
    };
    let (tree, committed) = match committed(&repository, head) {
        Ok(read) => read,
        Err(error) => {
            return Read::Unread {
                why: atomos_journal::said(&error),
                watched,
            };
        }
    };
    // The index itself is never watched: `git status` writes it again,
    // meaning the same, wherever it finds an entry racily clean -- after a
    // checkout among others -- and a watch on it would build every program
    // again. The files it and the commit name are watched instead.
    let revision = |dirty| Revision {
        commit: head,
        dirty,
        committed,
    };
    let index = match repository.open_index() {
        Ok(index) => index,
        Err(error) => {
            // What the commit holds, then: the next change to any of its
            // files runs the script again.
            let _ = worktree::watch(&root, &worktree::committed(&repository, tree), &mut watched);
            return Read::Commit {
                revision: revision(true),
                watched,
                reason: Some(format!(
                    "the tree cannot be shown to be its commit: {}",
                    atomos_journal::said(&error)
                )),
            };
        }
    };
    if let Err(held) = held(&repository, &index, tree, relative) {
        return held.read(&root, manifest, watched);
    }
    let reason = worktree::judged(&repository, &root, index, tree, &mut watched);
    Read::Commit {
        revision: revision(reason.is_some()),
        watched,
        reason,
    }
}

/// What a repository found from a crate's directory and not tracking the
/// crate's manifest is to it.
enum Held {
    /// Neither its index nor its commit has the manifest, and it ignores
    /// it: the crate is no part of it.
    Disowned,
    /// Neither has it, and it does not ignore it, or what it holds cannot
    /// be read: the crate is in its working tree, and nothing shows it is
    /// the one it is built from.
    Doubted(String),
}

impl Held {
    /// What is read of the crate whose manifest is `manifest`, in the
    /// working tree at `root`, with `watched` watched.
    fn read(self, root: &Path, manifest: &Path, watched: Vec<PathBuf>) -> Read {
        match self {
            Self::Disowned => Read::Unheld {
                why: format!(
                    "the repository at {} neither tracks {} nor has it in its commit, and ignores \
                     it: it is not the one the crate is built from",
                    root.display(),
                    manifest.display()
                ),
                watched,
            },
            Self::Doubted(why) => Read::Unread {
                why: format!(
                    "the repository at {} holds {} in its working tree, and {why}",
                    root.display(),
                    manifest.display()
                ),
                watched,
            },
        }
    }
}

/// Whether `repository`, whose index is `index` and whose commit's tree is
/// `tree`, tracks the manifest at `relative`, from the top of its working
/// tree: its index or its commit has it, and the crate is its own, whatever
/// its working tree now is -- and otherwise, what it is to it.
fn held(
    repository: &gix::Repository,
    index: &gix::index::File,
    tree: gix::ObjectId,
    relative: &Path,
) -> Result<(), Held> {
    use std::os::unix::ffi::OsStrExt as _;

    use gix::bstr::ByteSlice as _;

    let path = relative.as_os_str().as_bytes().as_bstr();
    if index.entry_by_path(path).is_some() {
        return Ok(());
    }
    match committed_holds(repository, tree, path) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(error) => {
            return Err(Held::Doubted(format!(
                "its commit's trees cannot be read: {}",
                atomos_journal::said(&error)
            )));
        }
    }
    match ignored(repository, index, relative) {
        Ok(true) => Err(Held::Disowned),
        Ok(false) => Err(Held::Doubted(
            "neither tracks it, nor has it in its commit, nor ignores it".to_owned(),
        )),
        Err(error) => Err(Held::Doubted(format!(
            "whether it ignores it cannot be read: {}",
            atomos_journal::said(&error)
        ))),
    }
}

/// Whether the tree `tree` holds a file at `path`, from its top: each tree
/// on the way read, and held to its name.
fn committed_holds(
    repository: &gix::Repository,
    tree: gix::ObjectId,
    path: &gix::bstr::BStr,
) -> Result<bool, Unread> {
    use gix::bstr::ByteSlice as _;
    let data = verified(repository, tree, gix::object::Kind::Tree)?;
    let read = gix::objs::TreeRef::from_bytes(&data, gix::hash::Kind::Sha1)
        .map_err(|_| Unread::Malformed(tree.to_string()))?;
    let (name, rest) = match path.find_byte(b'/') {
        Some(at) => (&path[..at], Some(&path[at + 1..])),
        None => (path, None),
    };
    let entry = read.entries.iter().find(|entry| entry.filename == name);
    Ok(match (entry, rest) {
        (Some(entry), None) => !entry.mode.is_tree(),
        (Some(entry), Some(rest)) if entry.mode.is_tree() => {
            return committed_holds(repository, entry.oid.to_owned(), rest);
        }
        // Not there, or a file where a directory is on the way.
        (None, _) | (Some(_), Some(_)) => false,
    })
}

/// Whether `repository` ignores `relative`, a file, as Git does: where a
/// directory above it is ignored, or it is itself.
fn ignored(
    repository: &gix::Repository,
    index: &gix::index::File,
    relative: &Path,
) -> Result<bool, gix::Error> {
    use gix::index::entry::Mode;
    let mut excludes = repository.excludes(
        index,
        None,
        gix::worktree::stack::state::ignore::Source::WorktreeThenIdMappingIfNotSkipped,
    )?;
    let mut directories: Vec<&Path> = relative.ancestors().skip(1).collect();
    directories.retain(|directory| !directory.as_os_str().is_empty());
    for directory in directories.into_iter().rev() {
        if excludes.at_path(directory, Some(Mode::DIR))?.is_excluded() {
            return Ok(true);
        }
    }
    Ok(excludes.at_path(relative, Some(Mode::FILE))?.is_excluded())
}

/// Why the commit `HEAD` names cannot be read.
#[derive(Debug, thiserror::Error)]
enum Unread {
    /// The object cannot be found or read.
    #[error("the object {0} cannot be read")]
    Unfound(String, #[source] gix::Error),
    /// A name that names an object of another kind.
    #[error("the object {0} is a {1}, where a {2} is read")]
    Kind(String, gix::object::Kind, gix::object::Kind),
    /// An object whose bytes are not those its name is the hash of.
    #[error(
        "the object stored as {0} is not the one that name is the hash of, and is not read: an \
         object store holds what it was not given"
    )]
    Forged(String),
    /// An object that is not written as one of its kind is.
    #[error("the object {0} is not written as one of its kind is")]
    Malformed(String),
    /// The commit is malformed.
    #[error("the commit {0}")]
    Commit(String, #[source] atomos_vault::administrator::Error),
    /// The commit names no tree.
    #[error("the commit {0} names no tree")]
    Treeless(String),
}

/// The bytes of the object `name`, of `kind`, held to its name.
fn verified(
    repository: &gix::Repository,
    name: gix::ObjectId,
    kind: gix::object::Kind,
) -> Result<Vec<u8>, Unread> {
    let hexadecimal = name.to_string();
    let object = repository
        .find_object(name)
        .map_err(|error| Unread::Unfound(hexadecimal.clone(), error))?;
    if object.kind != kind {
        return Err(Unread::Kind(hexadecimal, object.kind, kind));
    }
    // A hash that detects a collision attack is no name of the bytes either.
    let hashed = gix::objs::compute_hash(gix::hash::Kind::Sha1, kind, &object.data);
    if !hashed.is_ok_and(|hashed| hashed == name) {
        return Err(Unread::Forged(hexadecimal));
    }
    Ok(object.detach().data)
}

/// The tree the commit `name` holds, and the day it was committed.
fn committed(
    repository: &gix::Repository,
    name: gix::ObjectId,
) -> Result<(gix::ObjectId, Day), Unread> {
    let hexadecimal = name.to_string();
    let data = verified(repository, name, gix::object::Kind::Commit)?;
    let commit = Commit::read(&data).map_err(|error| Unread::Commit(hexadecimal.clone(), error))?;
    let tree = commit
        .tree()
        .filter(|written| {
            written.len() == 2 * NAME
                && written
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .and_then(|written| gix::ObjectId::from_hex(written.as_bytes()).ok())
        .ok_or(Unread::Treeless(hexadecimal))?;
    Ok((tree, Day::at(commit.committed())))
}
