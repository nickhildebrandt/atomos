// SPDX-License-Identifier: Apache-2.0

//! The store: an app's drafts in its own directory of the person's state,
//! `$XDG_STATE_HOME/atomos/<app>/drafts`, each draft a directory of its
//! own.
//!
//! ```text
//! drafts/
//!   .lock                 the store's lock
//!   .locks/
//!     notes               the draft's lock
//!   notes/                a draft, by its app's name for it
//!     index               its parts, by label and number: the version
//!     4                   a part, its bytes as its app gave them
//!     5
//! ```
//!
//! **A version is written whole** ([`Store::write`]). Each new part is
//! written into a file no name reaches, under a number the draft never
//! gave before -- so no part an index names is written over -- put on the
//! disk by its own `fsync(2)`, given its name, and its directory synced
//! (the replacement module's synced durability); the new index likewise,
//! last, over the one before. A part the old index named and the new one
//! does not is removed only after that. So a crash or a power cut at any
//! point leaves the old index with all its parts whole, or the new one
//! with all of its: a reader never meets a version in part (the
//! replacement module's guarantee, REQ-FILE-1 and REQ-FILE-2, kept across
//! the files of one version). Each step is on the disk before the next
//! begins, so the states the store's own crash test stops a write in --
//! before each step -- are every state a power cut leaves, whatever order
//! a file system writes a directory's names in.
//!
//! No write syncs more than its own files and its draft's directory, so
//! that no autosave asks the file system to write what else the person's
//! home holds unwritten, a film being copied among it. The `syncfs(2)` of
//! the whole file system the store took before held no more than this;
//! a draft is kept as fast either way, quiet and beside a large copy
//! (measurement 0494).
//!
//! **A draft is kept until its app ends it** ([`Store::end`]): because a
//! newer version holds its work, which the app names
//! ([`Ending::Superseded`] and its [`Newer`]: the file the work is in now,
//! or the person's emptying of it), or because the person was asked, in
//! words that said what is lost, and agreed ([`Ending::Confirmed`] and its
//! [`Confirmation`]). No draft goes by its age: nothing a person typed is
//! lost to a rule of the store's (D-20261224-1434-7, "every app keeps
//! unsaved work").
//!
//! **What no draft is goes at the app's start** ([`Store::swept`]): what a
//! write that was stopped left -- a part no index names, a file under the
//! store's own [`STAGING`] name, a draft's directory whose first index was
//! never named -- and what an ending that was stopped left aside. That is
//! the store's one rule of retention. A draft the sweep cannot read or
//! clear is passed over, kept as it is and said ([`Swept::unswept`]); the
//! sweep goes on to the drafts after it.
//!
//! **An app with no place for its drafts starts all the same.** Where the
//! person has no state directory -- no absolute home and no absolute
//! `XDG_STATE_HOME` -- an app takes the store of no place
//! ([`Store::nowhere`], any store whose directory is not absolute): it
//! keeps nothing, refuses each write with [`Error::Unplaced`], which the
//! app's window says, so that the person knows that unsaved work is not
//! kept and why, and finds nothing to read, list, end or sweep. One rule
//! for every app, in the store (the coordinator's ruling of 2026-12-28);
//! a program asked only `--version` or `--help` asks no store at all.
//!
//! **One writer of a draft at a time.** Each draft has a lock of its own,
//! `.locks/<draft>`: a write and an ending hold it alone and a read holds
//! it with the other readers, so a reader in another process -- the
//! operations service exporting what a draft holds -- meets one version
//! whole. Every write, read and ending holds the store's lock with the
//! others, so that the writes of two drafts never wait for each other;
//! the sweep alone holds it alone, so that two processes of one app never
//! sweep what the other is writing. The sweep takes away the lock of a
//! draft the store no longer holds: holding the store's lock alone, it
//! meets no one who holds or waits for a draft's.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_directories::{Base, Directories};
use atomos_syscall::fs::{self as fs_call, Mode, OFlags};
use atomos_syscall_process::locked::{self, Locked};
use atomos_syscall_process::replacement::{Attributes, Existing, Replacement, Uncommitted};

use crate::index::{self, Index, LONGEST_INDEX, MOST_PARTS};
use crate::names::{App, DraftName, Label, Part};

/// The index's name in a draft's directory.
pub const INDEX: &str = "index";

/// The store's lock, in its directory.
const LOCK: &str = ".lock";

/// The directory of the drafts' locks, in the store's: each draft's by its
/// name.
const LOCKS: &str = ".locks";

/// How a name begins that a file of a write takes before its own, where
/// the file system has no file without a name: this, and 64 random bits.
pub const STAGING: &str = ".writing-";

/// The mode of every file of the store: the person's alone.
const PRIVATE: u32 = 0o600;

/// The mode of every directory the store makes: the person's alone.
const PRIVATE_DIRECTORY: u32 = 0o700;

/// The bits of a mode by which a directory's group or others may write in
/// it: a directory of the store that has either is refused.
const WRITTEN_BY_OTHERS: u32 = 0o022;

atomos_error::error! {
    /// Why the store did not do what it was asked.
    #[derive(Debug)]
    pub enum Error {
        /// A name its caller made is refused.
        #[error("a name is refused")]
        Name(#[from] crate::names::Unnamed),
        /// The store's directory, or its lock, could not be made or opened.
        #[error("the drafts' directory {} could not be made or locked", path.display())]
        Place {
            /// The path.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The store's directory could not be listed.
        #[error("the drafts' directory {} could not be listed", path.display())]
        Listing {
            /// The directory.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// A version of the draft could not be written: a read gives the
        /// version before it, or this one whole when only the sync after its
        /// index was named failed. Either is whole; neither is mixed.
        #[error("the draft {draft} could not be written")]
        Write {
            /// The draft.
            draft: DraftName,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The draft could not be read.
        #[error("the draft {draft} could not be read")]
        Read {
            /// The draft.
            draft: DraftName,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The draft's index is no index, or a version would make none.
        #[error("the index of the draft {draft} is refused")]
        Index {
            /// The draft.
            draft: DraftName,
            /// Why.
            #[source]
            source: index::Error,
        },
        /// A version keeps a part its draft's index does not name.
        #[error("the draft {draft} has no part {part} to keep")]
        NotKept {
            /// The draft.
            draft: DraftName,
            /// The part.
            part: Part,
        },
        /// A version holds more parts than a draft holds.
        #[error("a version of {count} parts is more than the {MOST_PARTS} a draft holds")]
        TooManyParts {
            /// How many it holds.
            count: usize,
        },
        /// A part is longer than its reader takes.
        #[error("part {part} of the draft {draft} is longer than the {largest} bytes it may be")]
        TooLong {
            /// The draft.
            draft: DraftName,
            /// The part.
            part: Part,
            /// The most bytes its reader takes.
            largest: u64,
        },
        /// The draft has given every number a part can have.
        #[error("the draft {draft} has no number left to give a part")]
        Numbers {
            /// The draft.
            draft: DraftName,
        },
        /// What an ending that was stopped set aside could not be taken away.
        #[error("what an ending set aside could not be taken away")]
        Aside(#[source] atomos_removal::Error),
        /// A file no draft needs could not be removed.
        #[error("{} could not be removed", path.display())]
        Unremoved {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The store has no place: the person has no state directory.
        #[error(
            "there is no state directory to keep drafts in (no absolute XDG_STATE_HOME and no \
             absolute home)"
        )]
        Unplaced,
        /// A draft is ended as superseded by a file of no address.
        #[error("the draft {draft} is not ended: the file that supersedes it has no address")]
        Unaddressed {
            /// The draft.
            draft: DraftName,
        },
        /// The draft could not be taken away: it is kept, whole or set aside.
        #[error("the draft {draft} could not be taken away")]
        Removal {
            /// The draft.
            draft: DraftName,
            /// Why.
            #[source]
            source: atomos_removal::Error,
        },
    }
}

/// What a part of a new version holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content<'a> {
    /// These bytes: written as a new part.
    New(&'a [u8]),
    /// The part of the version before, as it is: never written again.
    Kept(Part),
}

/// A version of a draft: its parts in its app's order, each by its label.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Version<'a> {
    /// The parts.
    parts: Vec<(Label, Content<'a>)>,
}

impl<'a> Version<'a> {
    /// A version of no parts.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The version with `content` added after its parts, under `label`.
    #[must_use]
    pub fn with(mut self, label: Label, content: Content<'a>) -> Self {
        self.push(label, content);
        self
    }

    /// Adds `content` after the version's parts, under `label`.
    pub fn push(&mut self, label: Label, content: Content<'a>) {
        self.parts.push((label, content));
    }
}

/// A version written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// Its parts' numbers, in the version's order: what a later version
    /// keeps them by.
    pub parts: Vec<Part>,
    /// How many files no index names could not be removed after it: each
    /// is tried again by the next write and by the next sweep.
    pub left: usize,
}

/// A part of a draft read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// Its label.
    pub label: Label,
    /// Its number.
    pub part: Part,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// A draft read: the version its index names, whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Its parts, in the version's order.
    pub parts: Vec<Held>,
    /// When the version was written: its index's modification time.
    pub changed: SystemTime,
}

impl Kept {
    /// The bytes of the first part labelled `label`.
    #[must_use]
    pub fn first(&self, label: &Label) -> Option<&[u8]> {
        self.parts
            .iter()
            .find(|held| held.label == *label)
            .map(|held| held.bytes.as_slice())
    }
}

/// A draft the store holds, as its listing finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its name.
    pub draft: DraftName,
    /// When its version was written.
    pub changed: SystemTime,
}

/// Why a draft is ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Ending {
    /// Nothing of it is lost: the newer version it names holds its work.
    Superseded(Newer),
    /// What it holds is lost, and the person was asked and agreed.
    Confirmed(Confirmation),
}

/// The newer version a draft is superseded by: what holds its work now,
/// so that no caller ends a draft by naming nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Newer {
    /// The file the work is in now -- saved there, read again from it, or
    /// the work undone to it -- by its address as its app names it, a path
    /// or a URI; never an empty one ([`Error::Unaddressed`]).
    File(String),
    /// The person emptied the work: the newer version holds nothing, and
    /// nothing is lost with the draft.
    Emptied,
}

/// The person's answer to a question that said what a draft's ending
/// loses -- "Delete “notes”? Its text is lost." -- given where they
/// agreed: what [`Ending::Confirmed`] takes.
///
/// It is the caller's statement that the person was asked and agreed, not
/// a guarantee the store can check: any caller can make one. The kit's
/// one question (03-kitone) is to be the only maker once it lands (roadmap
/// M22.718); until then each app makes it only where its own question was
/// answered so.
#[derive(Debug, PartialEq, Eq)]
pub struct Confirmation(());

impl Confirmation {
    /// The caller's statement that the person agreed to lose a draft.
    #[must_use]
    pub const fn given() -> Self {
        Self(())
    }
}

/// What a sweep removed, and what it passed over.
#[derive(Debug, Default)]
pub struct Swept {
    /// The drafts whose first version was never named, each taken away.
    pub unbegun: Vec<DraftName>,
    /// The files no index names, in drafts that are kept: parts a stopped
    /// write left, and files under [`STAGING`].
    pub files: usize,
    /// What endings that were stopped left aside, taken away.
    pub aside: usize,
    /// What the sweep could not read or clear, each kept as it is and
    /// passed over: a draft whose index is no regular file or cannot be
    /// read, a file no index names that cannot be removed, a draft never
    /// begun or a set-aside ending that cannot be taken away. Its app says
    /// each one.
    pub unswept: Vec<Error>,
}

/// A step of a write, before which a test stops it as a crash would;
/// each is on the disk before the next begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The `n`th new part is synced, takes its name, and its directory is
    /// synced.
    Part(usize),
    /// The index is synced, takes its name, and its directory is synced.
    Index,
    /// What no index names is removed.
    Unnamed,
}

/// An app's drafts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    /// The directory the drafts lie in.
    directory: PathBuf,
}

impl Store {
    /// The store of `app` in the person's state directory:
    /// `$XDG_STATE_HOME/atomos/<app>/drafts`.
    ///
    /// # Errors
    ///
    /// Where `directories` know no state directory: no home and no
    /// absolute `XDG_STATE_HOME`.
    pub fn of(app: &App, directories: &Directories) -> Result<Self, atomos_directories::Error> {
        Ok(Self::in_directory(
            directories
                .base(Base::State)?
                .join("atomos")
                .join(app.word())
                .join("drafts"),
        ))
    }

    /// The store whose drafts lie in `directory`: a store of no place
    /// where it is not absolute ([`Store::nowhere`]).
    #[must_use]
    pub const fn in_directory(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// The store of an app whose person has no state directory: it keeps
    /// nothing, as the module says.
    #[must_use]
    pub const fn nowhere() -> Self {
        Self::in_directory(PathBuf::new())
    }

    /// Whether the store has a place to keep drafts in.
    ///
    /// # Errors
    ///
    /// [`Error::Unplaced`] where its directory is not absolute: what an
    /// app's window says, that its unsaved work is not kept, and why.
    pub fn placed(&self) -> Result<(), Error> {
        if self.directory.is_absolute() {
            Ok(())
        } else {
            Err(Error::Unplaced)
        }
    }

    /// The directory the drafts lie in.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Writes `version` as `draft`'s: whole, as the module says, or not at
    /// all.
    ///
    /// # Errors
    ///
    /// [`Error::TooManyParts`] past [`MOST_PARTS`]; [`Error::NotKept`]
    /// where a kept part is not in the draft's index; [`Error::Index`]
    /// where the version keeps one part twice; [`Error::Place`] and
    /// [`Error::Write`] where the system refused, the draft as it was.
    pub fn write(&self, draft: &DraftName, version: &Version<'_>) -> Result<Written, Error> {
        self.written(draft, version, &mut |_| Ok(()))
    }

    /// [`write`](Self::write), `before` told of each step and stopping the
    /// write where it answers with an error.
    fn written(
        &self,
        draft: &DraftName,
        version: &Version<'_>,
        before: &mut dyn FnMut(Step) -> Result<(), io::Error>,
    ) -> Result<Written, Error> {
        if version.parts.len() > MOST_PARTS {
            return Err(Error::TooManyParts {
                count: version.parts.len(),
            });
        }
        let _store = self.locked(Hold::Shared)?;
        let _draft = self.draft_lock(draft, Hold::Alone)?;
        let failed = |source| unwritten(draft, source);
        let path = self.directory.join(draft.word());
        made(&path).map_err(failed)?;
        let directory = opened_directory(&path).map_err(failed)?;
        let names = listed(&path).map_err(failed)?;
        let before_now = match bounded(&path.join(INDEX), LONGEST_INDEX) {
            // A refused index names nothing a version keeps; the version
            // written replaces it, and its parts go as no index's.
            Ok((bytes, _)) => index::read(&bytes).unwrap_or_default(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Index::default(),
            Err(error) => return Err(failed(error)),
        };
        // Above every number given: the index's, and any a stopped write
        // left a file under.
        let highest = names
            .iter()
            .filter_map(|name| name.to_str()?.parse::<Part>().ok())
            .map(Part::number)
            .chain([before_now.given()])
            .max()
            .unwrap_or(0);
        let mut next = highest.checked_add(1).and_then(Part::numbered);
        let mut staged: Vec<(Part, Replacement)> = Vec::new();
        let mut parts = Vec::with_capacity(version.parts.len());
        for (label, content) in &version.parts {
            let part = match content {
                Content::Kept(part) if before_now.names(*part) => *part,
                Content::Kept(part) => {
                    return Err(Error::NotKept {
                        draft: draft.clone(),
                        part: *part,
                    });
                }
                Content::New(bytes) => {
                    let part = next.ok_or_else(|| Error::Numbers {
                        draft: draft.clone(),
                    })?;
                    next = part.next();
                    let replacement = staged_in(&directory, &part.to_string(), Existing::Refused)
                        .map_err(failed)?;
                    replacement.file().write_all(bytes).map_err(failed)?;
                    staged.push((part, replacement));
                    part
                }
            };
            parts.push((label.clone(), part));
        }
        let given = staged.last().map_or(highest, |(part, _)| part.number());
        let index = Index::of(parts, given).map_err(|source| refused(draft, source))?;
        let bytes = index.bytes().map_err(io::Error::other).map_err(failed)?;
        let index_file = staged_in(&directory, INDEX, Existing::Replaced).map_err(failed)?;
        index_file.file().write_all(&bytes).map_err(failed)?;
        for (place, (part, replacement)) in staged.into_iter().enumerate() {
            before(Step::Part(place)).map_err(failed)?;
            replacement
                .commit_as(OsStr::new(&part.to_string()))
                .map_err(uncommitted)
                .map_err(failed)?;
        }
        before(Step::Index).map_err(failed)?;
        index_file
            .commit_as(OsStr::new(INDEX))
            .map_err(uncommitted)
            .map_err(failed)?;
        before(Step::Unnamed).map_err(failed)?;
        let left = unnamed(&names, &index)
            .filter(|name| fs::remove_file(path.join(name)).is_err())
            .count();
        Ok(Written {
            parts: index.parts().iter().map(|(_, part)| *part).collect(),
            left,
        })
    }

    /// The version `draft`'s index names, every part read whole, none
    /// longer than `largest` bytes; none where the store holds no such
    /// draft, or its first version was never named.
    ///
    /// # Errors
    ///
    /// [`Error::Index`] where its index is refused, [`Error::TooLong`]
    /// where a part is longer than `largest`, [`Error::Read`] and
    /// [`Error::Place`] where the system refused.
    pub fn read(&self, draft: &DraftName, largest: u64) -> Result<Option<Kept>, Error> {
        let Some(_store) = self.locked_where_made(Hold::Shared)? else {
            return Ok(None);
        };
        let _draft = self.draft_lock(draft, Hold::Shared)?;
        let failed = |source| unread(draft, source);
        let path = self.directory.join(draft.word());
        let (bytes, changed) = match bounded(&path.join(INDEX), LONGEST_INDEX) {
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failed(error)),
        };
        let index = index::read(&bytes).map_err(|source| refused(draft, source))?;
        let largest_bytes = usize::try_from(largest).unwrap_or(usize::MAX);
        let parts = index
            .parts()
            .iter()
            .map(|(label, part)| {
                let (bytes, _) =
                    bounded(&path.join(part.to_string()), largest_bytes).map_err(|error| {
                        match error.kind() {
                            io::ErrorKind::FileTooLarge => Error::TooLong {
                                draft: draft.clone(),
                                part: *part,
                                largest,
                            },
                            _ => failed(error),
                        }
                    })?;
                Ok(Held {
                    label: label.clone(),
                    part: *part,
                    bytes,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Some(Kept { parts, changed }))
    }

    /// Whether the store holds `draft`: whether a version of it was named,
    /// as [`read`](Self::read) would find, without reading it.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] and [`Error::Place`] where the system refused.
    pub fn holds(&self, draft: &DraftName) -> Result<bool, Error> {
        let Some(_lock) = self.locked_where_made(Hold::Shared)? else {
            return Ok(false);
        };
        match fs::symlink_metadata(self.directory.join(draft.word()).join(INDEX)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(unread(draft, error)),
        }
    }

    /// The drafts the store holds, each with an index, in the order of
    /// their names: whatever else is in the directory is no draft.
    ///
    /// # Errors
    ///
    /// [`Error::Listing`] and [`Error::Place`] where the system refused.
    pub fn listed(&self) -> Result<Vec<Listed>, Error> {
        let Some(_lock) = self.locked_where_made(Hold::Shared)? else {
            return Ok(Vec::new());
        };
        let names = listed(&self.directory).map_err(|source| unlisted(&self.directory, source))?;
        Ok(atomos_removal::sorted_out(names)
            .rest
            .iter()
            .filter_map(|name| name.to_str()?.parse::<DraftName>().ok())
            .filter_map(|draft| {
                let index = self.directory.join(draft.word()).join(INDEX);
                let changed = fs::symlink_metadata(index).ok()?.modified().ok()?;
                Some(Listed { draft, changed })
            })
            .collect())
    }

    /// Ends `draft` for `ending`: its directory taken away whole (§5d rule
    /// 41). A draft the store does not hold is ended already.
    ///
    /// # Errors
    ///
    /// [`Error::Unaddressed`] where it is superseded by a file of no address,
    /// the draft kept; [`Error::Removal`] where it could not be taken away,
    /// and [`Error::Place`]: the draft is kept, whole or set aside, and the
    /// next sweep takes away what was set aside.
    pub fn end(&self, draft: &DraftName, ending: Ending) -> Result<(), Error> {
        match ending {
            Ending::Superseded(Newer::File(address)) if address.is_empty() => {
                return Err(Error::Unaddressed {
                    draft: draft.clone(),
                });
            }
            Ending::Superseded(_) | Ending::Confirmed(_) => {}
        }
        let Some(_store) = self.locked_where_made(Hold::Shared)? else {
            return Ok(());
        };
        let _draft = self.draft_lock(draft, Hold::Alone)?;
        atomos_removal::taken_away(&self.directory.join(draft.word()))
            .map_err(|source| unremoved(draft, source))
    }

    /// Removes what no draft is (the module's one rule of retention): what
    /// a stopped write or ending left. A draft whose index is refused is
    /// kept as it is, for its reader to say why; one the sweep cannot read
    /// or clear is kept as it is, passed over and named in
    /// [`Swept::unswept`], and the sweep goes on to the next.
    ///
    /// # Errors
    ///
    /// [`Error::Listing`] and [`Error::Place`] where the system refused the
    /// store's own directory or lock: nothing is swept.
    pub fn swept(&self) -> Result<Swept, Error> {
        let mut swept = Swept::default();
        let Some(_lock) = self.locked_where_made(Hold::Alone)? else {
            return Ok(swept);
        };
        let names = listed(&self.directory).map_err(|source| unlisted(&self.directory, source))?;
        let listing = atomos_removal::sorted_out(names);
        for left in &listing.left {
            match atomos_removal::absent(&self.directory.join(left)) {
                Ok(()) => swept.aside += 1,
                Err(error) => swept.unswept.push(Error::Aside(error)),
            }
        }
        for draft in listing
            .rest
            .iter()
            .filter_map(|name| name.to_str()?.parse::<DraftName>().ok())
        {
            let path = self.directory.join(draft.word());
            if fs::symlink_metadata(&path).is_ok_and(|found| found.is_dir())
                && let Err(error) = Self::draft_swept(&draft, &path, &mut swept)
            {
                swept.unswept.push(error);
            }
        }
        self.locks_swept(&mut swept);
        Ok(swept)
    }

    /// The lock of each draft the store no longer holds taken away, and
    /// what is no draft's lock: what the sweep alone may take away, as no
    /// one holds or waits for a draft's lock while it holds the store's
    /// alone. What cannot be listed or removed is put in `swept`.
    fn locks_swept(&self, swept: &mut Swept) {
        let locks = self.directory.join(LOCKS);
        let names = match listed(&locks) {
            Ok(names) => names,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(source) => {
                swept.unswept.push(unlisted(&locks, source));
                return;
            }
        };
        for name in names {
            let held = name
                .to_str()
                .and_then(|word| word.parse::<DraftName>().ok())
                .is_some_and(|draft| self.directory.join(draft.word()).exists());
            if !held {
                let lock = locks.join(name);
                if let Err(source) = fs::remove_file(&lock) {
                    swept.unswept.push(Error::Unremoved { path: lock, source });
                }
            }
        }
    }

    /// What no version of `draft`, at `path`, needs, taken away into
    /// `swept`: the draft whole where its first index was never named, else
    /// each file its index does not name; nothing where its index is
    /// refused.
    fn draft_swept(draft: &DraftName, path: &Path, swept: &mut Swept) -> Result<(), Error> {
        let index = match bounded(&path.join(INDEX), LONGEST_INDEX) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                atomos_removal::taken_away(path).map_err(|source| unremoved(draft, source))?;
                swept.unbegun.push(draft.clone());
                return Ok(());
            }
            Err(source) => return Err(unread(draft, source)),
            Ok((bytes, _)) => index::read(&bytes),
        };
        let Ok(index) = index else {
            return Ok(());
        };
        let names = listed(path).map_err(|source| unlisted(path, source))?;
        for name in unnamed(&names, &index) {
            let file = path.join(name);
            match fs::remove_file(&file) {
                Ok(()) => swept.files += 1,
                Err(source) => swept.unswept.push(Error::Unremoved { path: file, source }),
            }
        }
        Ok(())
    }

    /// The store's directory made, and its lock held as `hold` asks.
    fn locked(&self, hold: Hold) -> Result<Locked, Error> {
        self.placed()?;
        made(&self.directory).map_err(|source| Error::Place {
            path: self.directory.clone(),
            source,
        })?;
        self.lock(hold)
    }

    /// The store's lock held as `hold` asks, where its directory is there;
    /// none where it is not, or where the store has no place, and so holds
    /// no draft.
    fn locked_where_made(&self, hold: Hold) -> Result<Option<Locked>, Error> {
        if self.placed().is_err() {
            return Ok(None);
        }
        match fs::symlink_metadata(&self.directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            _ => self.lock(hold).map(Some),
        }
    }

    /// The store's lock, in its directory, held as `hold` asks: a store
    /// whose directory is not the person's alone to write in is neither
    /// read nor written ([`private`]).
    fn lock(&self, hold: Hold) -> Result<Locked, Error> {
        let place = |source| Error::Place {
            path: self.directory.clone(),
            source,
        };
        private(
            &fs::symlink_metadata(&self.directory).map_err(place)?,
            &self.directory,
        )
        .map_err(place)?;
        held(&self.directory.join(LOCK), hold)
    }

    /// The lock of `draft`, held as `hold` asks, its directory made: taken
    /// only while the store's lock is held with the others, so that the
    /// sweep never takes it away while it is held or waited for.
    fn draft_lock(&self, draft: &DraftName, hold: Hold) -> Result<Locked, Error> {
        let locks = self.directory.join(LOCKS);
        made(&locks).map_err(|source| Error::Place {
            path: locks.clone(),
            source,
        })?;
        held(&locks.join(draft.word()), hold)
    }
}

/// The lock at `path`, made where it is not there, held as `hold` asks.
fn held(path: &Path, hold: Hold) -> Result<Locked, Error> {
    let place = |source| Error::Place {
        path: path.to_owned(),
        source,
    };
    let file = locked::opened(path, true).map_err(place)?;
    match hold {
        Hold::Alone => Locked::exclusive(file),
        Hold::Shared => Locked::shared(file),
    }
    .map_err(place)
}

/// [`Error::Write`] of `draft`.
fn unwritten(draft: &DraftName, source: io::Error) -> Error {
    Error::Write {
        draft: draft.clone(),
        source,
    }
}

/// [`Error::Read`] of `draft`.
fn unread(draft: &DraftName, source: io::Error) -> Error {
    Error::Read {
        draft: draft.clone(),
        source,
    }
}

/// [`Error::Index`] of `draft`.
fn refused(draft: &DraftName, source: index::Error) -> Error {
    Error::Index {
        draft: draft.clone(),
        source,
    }
}

/// [`Error::Removal`] of `draft`.
fn unremoved(draft: &DraftName, source: atomos_removal::Error) -> Error {
    Error::Removal {
        draft: draft.clone(),
        source,
    }
}

/// [`Error::Listing`] of the directory at `path`.
fn unlisted(path: &Path, source: io::Error) -> Error {
    Error::Listing {
        path: path.to_owned(),
        source,
    }
}

/// How a lock is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// By one holder alone.
    Alone,
    /// With every other who holds it so.
    Shared,
}

/// The directory at `path` made, and every one above it that is not
/// there, each the person's alone; the directory itself, made now or there
/// before, held to what a directory of the store is ([`private`]).
fn made(path: &Path) -> Result<(), io::Error> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIRECTORY)
        .create(path)?;
    private(&fs::symlink_metadata(path)?, path)
}

/// The directory at `path`, opened to name files in, and held, as it was
/// opened, to what a directory of the store is ([`private`]): the files
/// of a write are named in the directory opened, whatever took its path
/// since.
fn opened_directory(path: &Path) -> Result<File, io::Error> {
    let directory = File::open(path)?;
    private(&directory.metadata()?, path)?;
    Ok(directory)
}

/// `found`, the status of the directory at `path`, held to what a
/// directory the store keeps drafts and locks in is: a directory, no link
/// to one, the person's own, and one nobody else may write in -- neither
/// its group nor others. Another who may write there could take a draft's
/// parts away, or name files of their own where the store reads its own.
/// One that others may read is taken: every file the store writes is the
/// person's alone ([`PRIVATE`]), so a reader there meets names, not text.
fn private(found: &fs::Metadata, path: &Path) -> Result<(), io::Error> {
    if !found.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is no directory", path.display()),
        ));
    }
    if found.uid() != atomos_syscall::process::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not the person's own", path.display()),
        ));
    }
    if found.mode() & WRITTEN_BY_OTHERS != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} may be written in by others (its mode is {:o})",
                path.display(),
                found.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

/// The names in the directory at `path`.
fn listed(path: &Path) -> Result<Vec<OsString>, io::Error> {
    fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect()
}

/// The names among `names` of files no draft needs beside `index`: a part
/// it does not name, and a file under [`STAGING`].
fn unnamed<'a>(names: &'a [OsString], index: &'a Index) -> impl Iterator<Item = &'a OsString> {
    names.iter().filter(|name| {
        let text = name.to_string_lossy();
        text.starts_with(STAGING) || text.parse::<Part>().is_ok_and(|part| !index.names(part))
    })
}

/// A new file of `directory`, to take `name` as `existing` says: synced
/// before it is named, and the directory after.
fn staged_in(directory: &File, name: &str, existing: Existing) -> Result<Replacement, io::Error> {
    Replacement::in_directory(
        directory.as_fd(),
        OsStr::new(name),
        (Attributes::mode(PRIVATE), existing),
        STAGING,
    )
}

/// A replacement not put in place, as the error it failed with: a name
/// taken is one no index named, which no write of the store gives twice.
fn uncommitted(uncommitted: Uncommitted) -> io::Error {
    match uncommitted {
        Uncommitted::Taken(_) => io::ErrorKind::AlreadyExists.into(),
        Uncommitted::Failed(error) => error,
    }
}

/// The bytes of the file at `path`, read through the one bounded read
/// (`atomos_syscall_process::bounded`), and its modification time;
/// `FileTooLarge` where it is longer than `largest`. Only a regular file is
/// read, opened through no symbolic link and without waiting: a FIFO put
/// in the store by another program would else hold the read, and with it
/// the store's lock, for good. Anything else is `InvalidData`.
fn bounded(path: &Path, largest: usize) -> Result<(Vec<u8>, SystemTime), io::Error> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY;
    let file = File::from(fs_call::open(path, flags, Mode::empty()).map_err(io::Error::from)?);
    let found = file.metadata()?;
    if !found.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "it is no regular file",
        ));
    }
    let changed = found.modified()?;
    let most = u64::try_from(largest).unwrap_or(u64::MAX);
    let bytes = match atomos_syscall_process::bounded::read(file, most) {
        Err(atomos_syscall_process::bounded::Error::Longer { .. }) => {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        read => read?,
    };
    Ok((bytes, changed))
}

#[cfg(test)]
mod tests;
