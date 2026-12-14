// SPDX-License-Identifier: Apache-2.0

//! The revision a source tree is: the commit its Git repository has checked
//! out, the day it was committed, and whether the tree is still exactly that
//! commit -- read from the repository's own files, without running Git
//! (§3), for the build script of `atomos-version`, which every atomos
//! program says its version through ([decision
//! 0068](../../../docs/decisions/0068-every-program-names-its-commit.md)).
//!
//! ## What is read
//!
//! [`repository`] finds the repository from the crate's directory --
//! `.git`, or a linked worktree's `.git` file and the common directory it
//! leads to -- and follows `HEAD` through [`refs`] to a commit. [`store`]
//! reads that commit where Git keeps it, loose or in a [`pack`], made from
//! its base where it is a [`delta`]; atomos-vault's reader of a commit
//! says its tree and its time. [`index`] reads what is staged, and names
//! the tree a commit of it would hold; [`checkout`] holds every file of the
//! working tree to the index, by its bytes.
//!
//! ## When a tree is not its commit
//!
//! A tree is its commit -- *clean* -- when the index's tree is the
//! commit's tree, every path the index holds is in the working tree as
//! the index says, and the working tree holds nothing else that the
//! repository does not ignore ([`worktree`]). Anything else is *dirty*:
//! something staged, something changed, something removed, a file added
//! and not ignored, a conflict -- and anything that cannot be shown, an
//! index split or sparse or unreadable, a submodule: the marker says the
//! tree could not be shown to be the commit, never more than that, so that
//! a build nobody can vouch for never passes as one somebody can.
//!
//! ## A commit stated
//!
//! A release states the commit it builds, `ATOMOS_COMMIT` and
//! `ATOMOS_COMMIT_DATE`. Stating it vouches for nothing: where a repository
//! holds the crate, it is read all the same, a commit stated that is not
//! its `HEAD` -- or a day that is not that commit's -- stops the build, and
//! a tree that is not the commit is dirty whatever was stated. Only a tree
//! no repository holds -- one unpacked from an archive -- is the commit
//! stated by the statement alone.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod checkout;
pub mod delta;
pub mod ignore;
pub mod index;
pub mod object;
pub mod pack;
pub mod refs;
pub mod repository;
pub mod store;
pub mod worktree;

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_vault::administrator::{Commit, Day};

use crate::object::{Kind, NAME, Name};
use crate::repository::Repository;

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

/// A commit, the day it was committed, and whether the tree built was it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    /// The commit.
    commit: Name,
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
        let mut name = [0u8; NAME];
        if !lower || hex::decode_to_slice(named, &mut name).is_err() {
            return Err(Error::Commit(commit.to_owned()));
        }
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
        format!("{}{marker}", hex::encode(self.commit))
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
    /// Every file and directory a change to which may change it: the
    /// references read, the index, the repository's exclude file, and the
    /// working tree as [`worktree`] watches it.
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
                    stated: hex::encode(stated.commit),
                    head: hex::encode(revision.commit),
                });
            }
            if stated.committed != revision.committed {
                return Err(Error::Misdated {
                    stated: stated.committed,
                    commit: hex::encode(revision.commit),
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
    /// No repository holds it: none above it, or one that does not track
    /// its manifest -- a tree unpacked from an archive inside another
    /// checkout.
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
    let repository = match Repository::find(directory) {
        Ok(Some(repository)) => repository,
        Ok(None) => {
            return Read::Unheld {
                why: format!("no Git repository holds {}", directory.display()),
                watched: Vec::new(),
            };
        }
        Err(error) => {
            return Read::Unread {
                why: atomos_journal::said(&error),
                watched: Vec::new(),
            };
        }
    };
    let mut watched = Vec::new();
    let head = match repository.head(&mut watched) {
        Ok(head) => head,
        Err(error) => {
            return Read::Unread {
                why: atomos_journal::said(&error),
                watched,
            };
        }
    };
    let (tree, committed) = match committed(&repository, &head) {
        Ok(read) => read,
        Err(error) => {
            return Read::Unread {
                why: atomos_journal::said(&error),
                watched,
            };
        }
    };
    let index_path = repository.index();
    let index = std::fs::read(&index_path)
        .map_err(|error| format!("{} cannot be read: {error}", index_path.display()))
        .and_then(|bytes| {
            index::Index::read(&bytes).map_err(|error| format!("{}: {error}", index_path.display()))
        });
    if index_path.exists() {
        watched.push(index_path);
    }
    let revision = |dirty| Revision {
        commit: head,
        dirty,
        committed,
    };
    let index = match index {
        Ok(index) => index,
        Err(why) => {
            return Read::Commit {
                revision: revision(true),
                watched,
                reason: Some(format!("the tree cannot be shown to be its commit: {why}")),
            };
        }
    };
    let root = repository.root();
    let tracked = manifest.strip_prefix(root).is_ok_and(|relative| {
        let relative = relative.as_os_str().as_bytes();
        index.entries().iter().any(|entry| entry.path == relative)
    });
    if !tracked {
        return Read::Unheld {
            why: format!(
                "the repository at {} does not hold {}, and is not the one it is built from",
                root.display(),
                manifest.display()
            ),
            watched,
        };
    }
    let reason = judged(&repository, &index, &tree, &mut watched);
    Read::Commit {
        revision: revision(reason.is_some()),
        watched,
        reason,
    }
}

/// Why the tree under `repository`'s root, whose index is `index`, is not
/// the commit whose tree is `tree`, or cannot be shown to be it -- none
/// where it is that commit -- with what to watch to see that change added
/// to `watched`.
fn judged(
    repository: &Repository,
    index: &index::Index,
    tree: &Name,
    watched: &mut Vec<PathBuf>,
) -> Option<String> {
    let root = repository.root();
    let (exclude, exclude_watched) = repository.exclude();
    watched.extend(exclude_watched);
    let survey = worktree::survey(root, index, &exclude);
    // A path Cargo's `rerun-if-changed` cannot say: one that is not UTF-8,
    // or that holds a line's end.
    let mut unwatchable = None;
    for path in survey.watched {
        if path.to_str().is_none_or(|text| text.contains('\n')) {
            unwatchable.get_or_insert_with(|| path.to_string_lossy().into_owned());
        } else {
            watched.push(path);
        }
    }
    let differs = match index.tree() {
        Err(error) => Some(error.to_string()),
        Ok(staged) if staged != *tree => Some("what is staged is not the commit's tree".to_owned()),
        Ok(_) => checkout::difference(root, index)
            .map(|difference| difference.to_string())
            .or(survey.untracked),
    };
    differs
        .map(|why| format!("the tree is not its commit: {why}"))
        .or_else(|| {
            unwatchable.map(|path| {
                format!(
                    "the tree cannot be shown to be its commit: {path} is a path a build script \
                     cannot watch"
                )
            })
        })
}

/// Why the commit `HEAD` names cannot be read.
#[derive(Debug, thiserror::Error)]
enum Unread {
    /// The store, or the object in it.
    #[error(transparent)]
    Store(#[from] store::Error),
    /// HEAD names an object of another kind.
    #[error("HEAD names {0}, which is no commit")]
    Kind(String),
    /// The commit is malformed.
    #[error("the commit {0}")]
    Malformed(String, #[source] atomos_vault::administrator::Error),
    /// The commit names no tree.
    #[error("the commit {0} names no tree")]
    Treeless(String),
}

/// The tree the commit `name` holds, and the day it was committed.
fn committed(repository: &Repository, name: &Name) -> Result<(Name, Day), Unread> {
    let hexadecimal = hex::encode(name);
    let (kind, bytes) = repository.store()?.read(name)?;
    if kind != Kind::Commit {
        return Err(Unread::Kind(hexadecimal));
    }
    let commit =
        Commit::read(&bytes).map_err(|error| Unread::Malformed(hexadecimal.clone(), error))?;
    let mut tree = [0u8; NAME];
    let named = commit.tree().is_some_and(|written| {
        written.len() == 2 * NAME
            && written
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && hex::decode_to_slice(written, &mut tree).is_ok()
    });
    if !named {
        return Err(Unread::Treeless(hexadecimal));
    }
    Ok((tree, Day::at(commit.committed())))
}
