// SPDX-License-Identifier: GPL-3.0-or-later

//! The undo and redo of what Files did (`src/nautilus-file-undo-operations.c`,
//! `src/nautilus-file-undo-manager.c`).
//!
//! What each operation did is a [`Record`], and its inverse upstream's:
//!
//! - a copy or a duplicate is undone by deleting the copies for good, the
//!   last first -- upstream asks the person first ("Permanently Delete
//!   ...?"), which the program asks -- and redone by copying the sources
//!   into the same folders again;
//! - a move is undone by moving each file back to the folder it came from,
//!   under the name it had there where that is free, and redone by moving
//!   it to where it went: upstream moves everything back to the first
//!   file's folder under its new name (GNOME issue 828);
//! - a rename is undone by renaming back, and redone by renaming again;
//! - a file put in the trash is undone by restoring that very entry of the
//!   trash, never over what is at its place, and redone by putting it in
//!   the trash again: upstream looks the trash through for an entry of the
//!   path deleted within two seconds of the time it noted (GNOME issue
//!   3086);
//! - an earlier version restored in a file's place (decision 0362 point 4,
//!   as amended 2026-12-28) is undone in one step: what is at the place
//!   now goes to the trash, then the file that was there comes back from
//!   it -- in this order, so that a stop between the halves leaves both in
//!   the trash, never neither --; redone by the same swap the other way.
//!   The version's copy is never deleted for good: what was changed in it
//!   since stays in the trash, so nothing is asked;
//! - a new folder is undone by deleting it for good, and redone by making
//!   it again: unasked only while it is empty, removed as the empty folder
//!   it is in one step that refuses a folder holding something
//!   ([`Cause::NotEmpty`]), so that a file saved into it since is never
//!   deleted unasked; once the person agreed, with everything in it.
//!
//! Undoing hands back the record that redoes it, and redoing the record
//! that undoes it, each a new record of where things are now.
//!
//! **A bounded stack.** Upstream keeps one operation to undo or redo
//! (GNOME issue 2005 asks for more); [`History`] keeps the last [`DEPTH`],
//! a new record clearing what could be redone. An undo or redo that stops
//! part way hands back the record that reverses what it did
//! ([`Stopped::done`]), which [`History::stopped`] keeps on the other
//! side: what an undo did can be redone, what a redo did undone. What it
//! did not reach is kept where it was taken from only where the person
//! cancelled ([`Cause::Cancelled`]); where the system refused
//! ([`Cause::Failed`]) it is dropped, as upstream drops an undo whose
//! application failed: tried again it would fail again, and keep every
//! older record out of reach. The labels are upstream's, counted as
//! upstream counts them ([`label`]).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_gettext::Message;
use atomos_syscall::fs::AtFlags;
use atomos_trash::Trash;
use atomos_trash::directory::Trashed;
use jiff::civil::DateTime;

use crate::conflict::Appendix;
use crate::messages::Text;
use crate::operation::{self, Bounds, Item, Operation, Placed, Progress, Subject};
use crate::trash;

/// How many operations [`History`] keeps to undo.
pub const DEPTH: usize = 32;

/// The undo label of one copy.
pub const UNDO_COPY: Message = Message::new("_Undo Copy");
/// The redo label of one copy.
pub const REDO_COPY: Message = Message::new("_Redo Copy");
/// The undo label of a copy of several, `%d` their count.
pub const UNDO_COPY_ITEMS: Message = Message::counted("_Undo Copy %d item", "_Undo Copy %d items");
/// The redo label of a copy of several, `%d` their count.
pub const REDO_COPY_ITEMS: Message = Message::counted("_Redo Copy %d item", "_Redo Copy %d items");
/// The undo label of one duplicate.
pub const UNDO_DUPLICATE: Message = Message::new("_Undo Duplicate");
/// The redo label of one duplicate.
pub const REDO_DUPLICATE: Message = Message::new("_Redo Duplicate");
/// The undo label of several duplicates, `%d` their count.
pub const UNDO_DUPLICATE_ITEMS: Message =
    Message::counted("_Undo Duplicate %d item", "_Undo Duplicate %d items");
/// The redo label of several duplicates, `%d` their count.
pub const REDO_DUPLICATE_ITEMS: Message =
    Message::counted("_Redo Duplicate %d item", "_Redo Duplicate %d items");
/// The undo label of one move.
pub const UNDO_MOVE: Message = Message::new("_Undo Move");
/// The redo label of one move.
pub const REDO_MOVE: Message = Message::new("_Redo Move");
/// The undo label of a move of several, `%d` their count.
pub const UNDO_MOVE_ITEMS: Message = Message::counted("_Undo Move %d item", "_Undo Move %d items");
/// The redo label of a move of several, `%d` their count.
pub const REDO_MOVE_ITEMS: Message = Message::counted("_Redo Move %d item", "_Redo Move %d items");
/// The undo label of a rename.
pub const UNDO_RENAME: Message = Message::new("_Undo Rename");
/// The redo label of a rename.
pub const REDO_RENAME: Message = Message::new("_Redo Rename");
/// The undo label of putting in the trash.
pub const UNDO_TRASH: Message = Message::new("_Undo Trash");
/// The redo label of putting in the trash.
pub const REDO_TRASH: Message = Message::new("_Redo Trash");
/// The undo label of an earlier version restored in a file's place.
pub const UNDO_RESTORE: Message = Message::new("_Undo Restore");
/// The redo label of an earlier version restored in a file's place.
pub const REDO_RESTORE: Message = Message::new("_Redo Restore");
/// The undo label of a new folder.
pub const UNDO_CREATE_FOLDER: Message = Message::new("_Undo Create Folder");
/// The redo label of a new folder.
pub const REDO_CREATE_FOLDER: Message = Message::new("_Redo Create Folder");

/// What an operation did, to undo or redo it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Files copied, each from its source to its copy; a duplicate where
    /// every copy is in its source's folder.
    Copied(Vec<Placed>),
    /// Files moved, each from where it was to where it is.
    Moved(Vec<Placed>),
    /// A file renamed, from its old path to its new one.
    Renamed(Placed),
    /// Files put in the trash.
    Trashed(Vec<Trashed>),
    /// A folder made.
    CreatedFolder(PathBuf),
    /// An earlier version restored in a file's place: what is at `place`
    /// went there in place of `back`, which lies in the trash.
    Restored {
        /// The file's place.
        place: PathBuf,
        /// What was at the place before, in the trash; boxed, so that a
        /// record, and a stop that carries one, stays small.
        back: Box<Trashed>,
    },
}

impl Record {
    /// How many files it names: upstream's item count.
    #[must_use]
    pub fn count(&self) -> usize {
        match self {
            Self::Copied(placed) | Self::Moved(placed) => placed.len(),
            Self::Trashed(trashed) => trashed.len(),
            Self::Renamed(_) | Self::CreatedFolder(_) | Self::Restored { .. } => 1,
        }
    }

    /// The files it moved or renamed, each from where it was to where it
    /// went: of a [`Record::Moved`] or a [`Record::Renamed`], nothing of
    /// another. Where `back`, the other way, as its undo moves them.
    #[must_use]
    pub fn moves(&self, back: bool) -> Vec<Placed> {
        let placed = match self {
            Self::Moved(placed) => placed.clone(),
            Self::Renamed(renamed) => vec![renamed.clone()],
            Self::Copied(_) | Self::Trashed(_) | Self::CreatedFolder(_) | Self::Restored { .. } => {
                Vec::new()
            }
        };
        if back { swapped(placed) } else { placed }
    }

    /// Whether every copy it names is in its source's folder: a duplicate.
    fn duplicate(placed: &[Placed]) -> bool {
        placed
            .iter()
            .all(|placed| placed.from.parent() == placed.to.parent())
    }
}

/// Which way a record taken from the history goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// Undone.
    Undo,
    /// Redone.
    Redo,
}

/// What can be undone and redone, the last first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct History {
    /// What can be undone, the last on top.
    undo: Vec<Record>,
    /// What can be redone, the last undone on top.
    redo: Vec<Record>,
    /// How many records were made: a record made while one taken is
    /// under way wins over what that one hands back, as upstream's.
    generation: u64,
    /// The side the record under way was taken from, and when.
    taken: Option<(Side, u64)>,
}

impl History {
    /// An empty history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records what an operation did, to be undone first, and forgets what
    /// could be redone; a record that names nothing changes nothing.
    pub fn record(&mut self, record: Record) {
        if record.count() == 0 {
            return;
        }
        self.generation += 1;
        self.redo.clear();
        self.push_undo(record);
    }

    /// What would be undone next.
    #[must_use]
    pub fn undoable(&self) -> Option<&Record> {
        self.undo.last()
    }

    /// What would be redone next.
    #[must_use]
    pub fn redoable(&self) -> Option<&Record> {
        self.redo.last()
    }

    /// Takes what would be undone next, to [`undo`] it; it is given back
    /// by [`History::undone`] or [`History::stopped`].
    pub fn take_undo(&mut self) -> Option<Record> {
        let record = self.undo.pop()?;
        self.taken = Some((Side::Undo, self.generation));
        Some(record)
    }

    /// Takes what would be redone next, to [`redo`] it; it is given back
    /// by [`History::redone`] or [`History::stopped`].
    pub fn take_redo(&mut self) -> Option<Record> {
        let record = self.redo.pop()?;
        self.taken = Some((Side::Redo, self.generation));
        Some(record)
    }

    /// Keeps `redo`, what [`undo`] handed back, to be redone next; unless
    /// an operation was recorded meanwhile.
    pub fn undone(&mut self, redo: Record) {
        if self.ended() == Some(Side::Undo) {
            self.redo.push(redo);
        }
    }

    /// Keeps `undo`, what [`redo`] handed back, to be undone next; unless
    /// an operation was recorded meanwhile.
    pub fn redone(&mut self, undo: Record) {
        if self.ended() == Some(Side::Redo) {
            self.push_undo(undo);
        }
    }

    /// Keeps what an undo or redo that stopped part way leaves ([`Kept`]),
    /// unless an operation was recorded meanwhile: the record that
    /// reverses what it did on the other side, an undo's to be redone and
    /// a redo's to be undone; and what a cancel left, where it was taken
    /// from, to be tried again.
    pub fn stopped(&mut self, kept: Kept) {
        let Kept { done, remaining } = kept;
        let (to_undo, to_redo) = match self.ended() {
            Some(Side::Undo) => (remaining, done),
            Some(Side::Redo) => (done, remaining),
            None => return,
        };
        if let Some(record) = to_undo {
            self.push_undo(record);
        }
        self.redo.extend(to_redo);
    }

    /// Forgets the undo of what was put in the trash, now that the trash
    /// is empty, as upstream does; and every restore of a version, undone
    /// or redone, whose file to give back was in it.
    pub fn trash_emptied(&mut self) {
        self.undo
            .retain(|record| !matches!(record, Record::Trashed(_) | Record::Restored { .. }));
        self.redo
            .retain(|record| !matches!(record, Record::Restored { .. }));
    }

    /// The side of the record taken, where no record was made since.
    fn ended(&mut self) -> Option<Side> {
        let (side, generation) = self.taken.take()?;
        (generation == self.generation).then_some(side)
    }

    /// Puts `record` on top of what can be undone, the oldest forgotten
    /// past [`DEPTH`].
    fn push_undo(&mut self, record: Record) {
        self.undo.push(record);
        if self.undo.len() > DEPTH {
            self.undo.remove(0);
        }
    }
}

/// Why an undo or redo failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A copy, move, rename, new folder or deletion failed.
    #[error("a file could not be copied, moved, renamed, made or deleted")]
    Operation {
        /// Which.
        operation: Operation,
        /// The display name of the file it was done to.
        name: String,
        /// Why; boxed, so that a stop stays small to return.
        #[source]
        source: Box<operation::Error>,
    },
    /// The trash could not put a file in or give it back.
    #[error("a file could not be put in the trash or restored from it")]
    Trash {
        /// Why; boxed, so that a stop stays small to return.
        #[source]
        source: Box<atomos_trash::Error>,
    },
}

impl Error {
    /// What a person reads of this error: upstream's heading of the
    /// operation that failed, or the trash's sentence.
    #[must_use]
    pub fn text(&self) -> Text {
        match self {
            Self::Operation {
                operation,
                name,
                source,
            } => {
                let subject = Subject {
                    item: name,
                    name,
                    folder: "",
                };
                source.texts(*operation, &subject).0
            }
            Self::Trash { source } => trash::text(source),
        }
    }
}

/// An undo or redo that stopped part way.
#[derive(Debug, thiserror::Error)]
#[error("undoing or redoing stopped part way")]
pub struct Stopped {
    /// The record that reverses what it did before it stopped -- an
    /// undo's redoes it, a redo's undoes it --: nothing where it did
    /// nothing.
    pub done: Option<Record>,
    /// Why it stopped, and with it what it did not reach where that is
    /// kept.
    #[source]
    pub cause: Cause,
}

impl Stopped {
    /// What the history keeps of it ([`History::stopped`]), and the error
    /// a person is told of where the system refused.
    #[must_use]
    pub fn kept(self) -> (Kept, Option<Error>) {
        match self.cause {
            Cause::Cancelled { remaining } => (
                Kept {
                    done: self.done,
                    remaining,
                },
                None,
            ),
            Cause::NotEmpty { folder } => (
                Kept {
                    done: self.done,
                    remaining: Some(Record::CreatedFolder(folder)),
                },
                None,
            ),
            Cause::Failed(error) => (
                Kept {
                    done: self.done,
                    remaining: None,
                },
                Some(error),
            ),
        }
    }
}

/// Why an undo or redo stopped part way.
#[derive(Debug, thiserror::Error)]
pub enum Cause {
    /// The person cancelled it: what it did not reach is kept where it
    /// was taken from, to be tried again.
    #[error("the person cancelled it")]
    Cancelled {
        /// What it did not reach: nothing where it reached everything.
        remaining: Option<Record>,
    },
    /// The folder made, undone unasked, holds something now: it stays,
    /// to be undone again once the person agreed to delete it for good
    /// with everything in it.
    #[error("the folder made holds something now")]
    NotEmpty {
        /// The folder.
        folder: PathBuf,
    },
    /// The system refused: what it did not reach is dropped, as upstream
    /// drops an undo whose application failed.
    #[error("the system refused it")]
    Failed(#[source] Error),
}

/// What the history keeps of an undo or redo that stopped part way.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept {
    /// The record that reverses what it did, for the other side: nothing
    /// where it did nothing.
    pub done: Option<Record>,
    /// What it did not reach, where the person cancelled it: to be tried
    /// again from where it was taken.
    pub remaining: Option<Record>,
}

/// The record that reverses what an undo or redo that `ended` did, whole
/// or before it stopped: nothing where it did nothing.
#[must_use]
pub fn done(ended: &Result<Record, Stopped>) -> Option<&Record> {
    match ended {
        Ok(record) => Some(record),
        Err(stopped) => stopped.done.as_ref(),
    }
}

/// The label of the menu item that undoes `record`, or redoes it where
/// `redo`: upstream's, counted where the record names more than one file
/// (`%d` its [`Record::count`]).
#[must_use]
pub fn label(record: &Record, redo: bool) -> Message {
    let labels = match record {
        Record::Copied(placed) if Record::duplicate(placed) => [
            UNDO_DUPLICATE,
            UNDO_DUPLICATE_ITEMS,
            REDO_DUPLICATE,
            REDO_DUPLICATE_ITEMS,
        ],
        Record::Copied(_) => [UNDO_COPY, UNDO_COPY_ITEMS, REDO_COPY, REDO_COPY_ITEMS],
        Record::Moved(_) => [UNDO_MOVE, UNDO_MOVE_ITEMS, REDO_MOVE, REDO_MOVE_ITEMS],
        Record::Renamed(_) => [UNDO_RENAME, UNDO_RENAME, REDO_RENAME, REDO_RENAME],
        Record::Trashed(_) => [UNDO_TRASH, UNDO_TRASH, REDO_TRASH, REDO_TRASH],
        Record::CreatedFolder(_) => [
            UNDO_CREATE_FOLDER,
            UNDO_CREATE_FOLDER,
            REDO_CREATE_FOLDER,
            REDO_CREATE_FOLDER,
        ],
        Record::Restored { .. } => [UNDO_RESTORE, UNDO_RESTORE, REDO_RESTORE, REDO_RESTORE],
    };
    labels[usize::from(redo) * 2 + usize::from(record.count() > 1)]
}

/// Undoes `record` (the module's words), restoring each file from the
/// trash it is in and putting in the person's `trash` with the local time
/// `now`: the record that redoes it. A folder made is deleted with
/// everything in it only where the person `agreed`; otherwise only where
/// it is empty. The copies of a copy are deleted for good either way: the
/// program asks first.
///
/// # Errors
///
/// [`Stopped`] with the record that redoes what it did before: once
/// `cancel` is set, between files, with what it did not reach;
/// [`Cause::NotEmpty`] for a folder made that holds something, unless the
/// person agreed; and with what the system said.
pub fn undo(
    record: &Record,
    trash: &Trash,
    now: &DateTime,
    agreed: bool,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&Progress),
) -> Result<Record, Stopped> {
    match record {
        Record::Restored { place, back } => swapped_back(record, place, back, trash, now, cancel),
        Record::Copied(placed) => {
            let total = placed.len();
            for (index, copy) in placed.iter().enumerate().rev() {
                operation::delete(std::slice::from_ref(&copy.to), &Bounds::DEFAULT, cancel)
                    .map_err(|error| {
                        // The copies after it are deleted, and are copied
                        // again by a redo.
                        stopped_by(
                            error,
                            some(Record::Copied(placed[index + 1..].to_vec())),
                            Record::Copied(placed[..=index].to_vec()),
                            Operation::Delete,
                            &copy.to,
                        )
                    })?;
                progress(&counted(total - index, total));
            }
            Ok(record.clone())
        }
        Record::Moved(placed) => {
            let items: Vec<Item> = placed
                .iter()
                .map(|moved| item(&moved.to, &moved.from))
                .collect();
            // Each moved back is where it came from, and goes back to where
            // it was by a redo.
            moved(&items, placed, cancel, progress, swapped)
        }
        Record::Renamed(renamed) => renamed_record(
            operation::renamed_as(&renamed.to, name(&renamed.from)),
            record,
            |back| Placed {
                from: back,
                to: renamed.to.clone(),
            },
            &renamed.to,
        ),
        Record::Trashed(trashed) => {
            let total = trashed.len();
            for (index, entry) in trashed.iter().enumerate().rev() {
                // The entries after it are restored, and are put in the
                // trash again by a redo.
                let restored = || some(Record::Trashed(trashed[index + 1..].to_vec()));
                operation::cancelled(cancel).map_err(|error| {
                    stopped_by(
                        error,
                        restored(),
                        Record::Trashed(trashed[..=index].to_vec()),
                        Operation::Move,
                        &entry.original,
                    )
                })?;
                entry
                    .directory
                    .restore(entry)
                    .map_err(|error| trash_stopped_by(error, restored()))?;
                progress(&counted(total - index, total));
            }
            Ok(record.clone())
        }
        Record::CreatedFolder(path) if agreed => {
            operation::delete(std::slice::from_ref(path), &Bounds::DEFAULT, cancel).map_err(
                |error| stopped_by(error, None, record.clone(), Operation::Delete, path),
            )?;
            Ok(record.clone())
        }
        Record::CreatedFolder(path) => {
            removed_empty(path)?;
            Ok(record.clone())
        }
    }
}

/// Puts what is at `place` in `trash`, deleted at `now`, then gives `back`
/// back from the trash it is in, in its place, the undo and the redo of `record`, a
/// [`Record::Restored`]: one step, never cancelled between its halves,
/// which go in this order so that a stop between them leaves both in the
/// trash, never neither. The record that reverses it: the same swap of
/// what went to the trash.
///
/// # Errors
///
/// [`Stopped`] that did nothing where `cancel` is set before it begins,
/// keeping `record`; and the trash's refusal, the first half's leaving
/// everything as it was, the second's both files in the trash.
fn swapped_back(
    record: &Record,
    place: &Path,
    back: &Trashed,
    trash: &Trash,
    now: &DateTime,
    cancel: &AtomicBool,
) -> Result<Record, Stopped> {
    operation::cancelled(cancel)
        .map_err(|error| stopped_by(error, None, record.clone(), Operation::Move, place))?;
    let away = trash
        .put(place, now)
        .map_err(|error| trash_stopped_by(error, None))?;
    back.directory
        .restore(back)
        .map_err(|error| trash_stopped_by(error, None))?;
    Ok(Record::Restored {
        place: place.to_owned(),
        back: Box::new(away),
    })
}

/// Removes the folder made at `path`, undone unasked, where it is empty,
/// reached through no link, in the one step the system takes (`unlinkat`
/// with `AT_REMOVEDIR`): nothing saved into it meanwhile goes with it.
///
/// # Errors
///
/// [`Cause::NotEmpty`] where it holds something -- `ENOTEMPTY`, or
/// `EEXIST`, which POSIX allows a file system to say instead --, and what
/// the system said.
fn removed_empty(path: &Path) -> Result<(), Stopped> {
    let failed = |error| {
        stopped_by(
            error,
            None,
            Record::CreatedFolder(path.to_owned()),
            Operation::Delete,
            path,
        )
    };
    let (parent, name) = operation::parent_of(path).map_err(failed)?;
    match atomos_syscall::fs::unlinkat(&parent, &name, AtFlags::REMOVEDIR) {
        Ok(()) => Ok(()),
        Err(error) if error.is_directory_not_empty() => Err(Stopped {
            done: None,
            cause: Cause::NotEmpty {
                folder: path.to_owned(),
            },
        }),
        Err(error) => Err(failed(operation::removing(path)(error))),
    }
}

/// Redoes `record` (the module's words), putting in `trash` with the local
/// time `now` and naming duplicates in the words of `appendix`: the record
/// that undoes it.
///
/// # Errors
///
/// [`Stopped`] with the record that undoes what it did before, as
/// [`undo`] says.
pub fn redo(
    record: &Record,
    trash: &Trash,
    now: &DateTime,
    appendix: &Appendix<'_>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&Progress),
) -> Result<Record, Stopped> {
    match record {
        Record::Restored { place, back } => swapped_back(record, place, back, trash, now, cancel),
        Record::Copied(placed) => {
            let items: Vec<Item> = placed
                .iter()
                .map(|copied| Item {
                    source: copied.from.clone(),
                    folder: parent(&copied.to),
                    wanted: name(&copied.from).to_owned(),
                })
                .collect();
            match operation::copied_items(&items, appendix, &Bounds::DEFAULT, cancel, progress) {
                Ok(outcome) => Ok(Record::Copied(outcome.placed)),
                Err(stopped) => {
                    let remaining = left(placed, &stopped.outcome.placed, |copied| &copied.from);
                    let first = remaining
                        .first()
                        .map_or_default(|copied| copied.from.clone());
                    // The copies made are deleted again by an undo.
                    Err(stopped_by(
                        stopped.error,
                        some(Record::Copied(stopped.outcome.placed)),
                        Record::Copied(remaining),
                        Operation::Copy,
                        &first,
                    ))
                }
            }
        }
        Record::Moved(placed) => {
            let items: Vec<Item> = placed
                .iter()
                .map(|moved| item(&moved.from, &moved.to))
                .collect();
            moved(&items, placed, cancel, progress, std::convert::identity)
        }
        Record::Renamed(renamed) => renamed_record(
            operation::renamed_as(&renamed.from, name(&renamed.to)),
            record,
            |again| Placed {
                from: renamed.from.clone(),
                to: again,
            },
            &renamed.from,
        ),
        Record::Trashed(trashed) => {
            let mut again = Vec::with_capacity(trashed.len());
            for (index, entry) in trashed.iter().enumerate() {
                // What is put in the trash again is restored by an undo.
                operation::cancelled(cancel).map_err(|error| {
                    stopped_by(
                        error,
                        some(Record::Trashed(again.clone())),
                        Record::Trashed(trashed[index..].to_vec()),
                        Operation::Move,
                        &entry.original,
                    )
                })?;
                let put = trash.put(&entry.original, now).map_err(|error| {
                    trash_stopped_by(error, some(Record::Trashed(again.clone())))
                })?;
                again.push(put);
                progress(&counted(index + 1, trashed.len()));
            }
            Ok(Record::Trashed(again))
        }
        Record::CreatedFolder(path) => {
            let made = operation::created_folder(&parent(path), name(path)).map_err(|error| {
                stopped_by(error, None, record.clone(), Operation::CreateFolder, path)
            })?;
            Ok(Record::CreatedFolder(made))
        }
    }
}

/// Moves each item, the move of each of `placed`: the record of where
/// each went from where it was, each placement as `recorded` turns it.
/// Where it stopped, that of the items it moved, and which of `placed`
/// it did not reach.
fn moved(
    items: &[Item],
    placed: &[Placed],
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&Progress),
    recorded: fn(Vec<Placed>) -> Vec<Placed>,
) -> Result<Record, Stopped> {
    match operation::moved_items(items, &Bounds::DEFAULT, cancel, progress) {
        Ok(outcome) => Ok(Record::Moved(recorded(outcome.placed))),
        Err(stopped) => {
            let sources: Vec<PathBuf> = items.iter().map(|item| item.source.clone()).collect();
            let reached: Vec<&PathBuf> = stopped
                .outcome
                .placed
                .iter()
                .map(|done| &done.from)
                .collect();
            let remaining: Vec<Placed> = placed
                .iter()
                .zip(&sources)
                .filter(|(_, source)| !reached.contains(source))
                .map(|(moved, _)| moved.clone())
                .collect();
            let first = remaining.first().map_or_default(|moved| moved.to.clone());
            Err(stopped_by(
                stopped.error,
                some(Record::Moved(recorded(stopped.outcome.placed))),
                Record::Moved(remaining),
                Operation::Move,
                &first,
            ))
        }
    }
}

/// Each of `placed` the other way: from where it is to where it was.
fn swapped(placed: Vec<Placed>) -> Vec<Placed> {
    placed
        .into_iter()
        .map(|placed| Placed {
            from: placed.to,
            to: placed.from,
        })
        .collect()
}

/// An item that moves `source` into the folder of `like`, under `like`'s
/// name.
fn item(source: &Path, like: &Path) -> Item {
    Item {
        source: source.to_owned(),
        folder: parent(like),
        wanted: name(like).to_owned(),
    }
}

/// The folder `path` is in.
fn parent(path: &Path) -> PathBuf {
    path.parent().map_or_default(Path::to_path_buf)
}

/// The name of `path`.
fn name(path: &Path) -> &OsStr {
    path.file_name().unwrap_or_default()
}

/// What of `all` the done ones do not name, each by what `key` says of it.
fn left(all: &[Placed], done: &[Placed], key: impl Fn(&Placed) -> &PathBuf) -> Vec<Placed> {
    all.iter()
        .filter(|one| !done.iter().any(|done| key(done) == key(one)))
        .cloned()
        .collect()
}

/// `record`, where it names something.
fn some(record: Record) -> Option<Record> {
    (record.count() > 0).then_some(record)
}

/// The progress of `done` of `total` files.
fn counted(done: usize, total: usize) -> Progress {
    Progress {
        items: done,
        total_items: total,
        ..Progress::default()
    }
}

/// What the rename of `record`'s undo or redo, done to `path`, answered
/// (`given`): the record that reverses it, its placement as `placed` makes
/// it of the name given -- also where a sync after the name failed (a FAT
/// stick that answers `EIO`): the name stands, so that record is kept with
/// the failure, for what was renamed to be put back.
fn renamed_record(
    given: Result<operation::Given, operation::Error>,
    record: &Record,
    placed: impl FnOnce(PathBuf) -> Placed,
    path: &Path,
) -> Result<Record, Stopped> {
    let given =
        given.map_err(|error| stopped_by(error, None, record.clone(), Operation::Rename, path))?;
    let done = Record::Renamed(placed(given.path));
    match given.unsynced {
        None => Ok(done),
        Some(error) => Err(stopped_by(
            error,
            Some(done),
            record.clone(),
            Operation::Rename,
            path,
        )),
    }
}

/// The stop by `error` of `operation`, done to `path`, after what `done`
/// reverses: a cancel keeps `remaining`, which it did not reach; a
/// failure drops it.
fn stopped_by(
    error: operation::Error,
    done: Option<Record>,
    remaining: Record,
    operation: Operation,
    path: &Path,
) -> Stopped {
    let cause = match error {
        operation::Error::Cancelled => Cause::Cancelled {
            remaining: some(remaining),
        },
        source => Cause::Failed(Error::Operation {
            operation,
            name: name(path).to_string_lossy().into_owned(),
            source: Box::new(source),
        }),
    };
    Stopped { done, cause }
}

/// The stop by the trash's `error`, after what `done` reverses: the trash
/// is never cancelled, so what was not reached is dropped.
fn trash_stopped_by(error: atomos_trash::Error, done: Option<Record>) -> Stopped {
    Stopped {
        done,
        cause: Cause::Failed(Error::Trash {
            source: Box::new(error),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_syscall_process::Errno;

    use super::{Cause, Error, Record, renamed_record};
    use crate::operation::{self, Placed};

    /// Verifies: REQ-FILE-10. Technique: fault injection -- the rename of
    /// an undo whose sync after the name failed (a FAT stick that answers
    /// `EIO`), beside one that went well and one refused. Oracle:
    /// specification -- the name given is kept in the record that reverses
    /// it, with its failure said; a name not given keeps nothing.
    #[test]
    fn an_undone_rename_whose_sync_failed_is_kept_to_be_put_back() {
        let (photos, pictures) = (
            PathBuf::from("/media/stick/Photos"),
            PathBuf::from("/media/stick/Pictures"),
        );
        let record = Record::Renamed(Placed {
            from: photos.clone(),
            to: pictures.clone(),
        });
        let undone = |answered| {
            renamed_record(
                answered,
                &record,
                |back| Placed {
                    from: back,
                    to: pictures.clone(),
                },
                Path::new(&pictures),
            )
        };
        let given = |unsynced| {
            Ok(operation::Given {
                path: photos.clone(),
                unsynced,
            })
        };
        let failed = |path: &Path| operation::Error::Write {
            path: path.to_owned(),
            source: Errno::IO.into(),
        };
        assert_eq!(undone(given(None)).ok(), Some(record.clone()));
        let stopped = undone(given(Some(failed(&photos)))).expect_err("its failure said");
        assert_eq!(stopped.done, Some(record.clone()));
        let cause = format!("{:?}", stopped.cause);
        assert!(
            matches!(&stopped.cause, Cause::Failed(Error::Operation { .. })),
            "{cause}"
        );
        let refused = undone(Err(failed(&photos))).expect_err("refused");
        assert_eq!(refused.done, None);
    }
}
