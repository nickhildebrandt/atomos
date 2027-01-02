// SPDX-License-Identifier: GPL-3.0-or-later

//! Files' part of the trash. The trash itself -- the home trash and each
//! other file system's, a file put in, listed and restored as the
//! freedesktop.org Trash Specification 1.0 lays them out -- is
//! [`atomos_trash`]'s, the one way atomos keeps it; Files says what failed
//! in upstream's sentences ([`text`]) and a trash listed in part in its
//! own ([`more_trashed`]), and deletes what a trash holds for good
//! ([`delete`], [`empty`]).
//!
//! Deleting is the one bounded removal through no link of
//! `operation`'s `removed` (decision 0296): each name in a trash's `files`
//! is reached from its folder's descriptor, a folder emptied name by name
//! through no link (`CVE-2026-111802`, where emptying a crafted trash
//! deleted files elsewhere), and its information file taken away after
//! it ([`atomos_trash::directory::Directory::forget`]). Emptying deletes
//! each file in `files` with its own information file and no other: an
//! information file without its file may be another program's put under
//! way, which writes the information first and renames the file in after
//! it.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_gettext::Message;
use atomos_trash::directory::{Directory, Entry, Opened};
use atomos_trash::{Step, Trash};

use crate::messages::{self, Text};
use crate::operation::{self, Bounds};

/// The heading when a file could not be put in the trash (51.2's, the
/// rulebook, R9.5).
pub const ERROR_WHILE_TRASHING: Message = Message::new("Error while moving files to trash.");

/// Why a file could not be restored from the trash.
pub const CANNOT_BE_RESTORED: Message = Message::new("The item cannot be restored from trash");

/// An entry whose information does not say where it was, `%s` its name;
/// upstream's message ends with a blank.
pub const COULD_NOT_DETERMINE_ORIGINAL: Message =
    Message::new("Could not determine original location of \u{201c}%s\u{201d} ");

/// A trash listed in part, `%d` the most it lists (new in the port, where
/// GNOME Files lists the trash whole: assurance round 16, finding 4).
pub const MORE_TRASHED: Message = Message::counted(
    "The trash holds more than the %d item listed: the one first in your home's trash by the bytes of its name.",
    "The trash holds more than the %d items listed: your home's trash first, then each disk's, each by the bytes of their names.",
);

/// What a person reads of the trash listed `bound` things at most
/// ([`atomos_trash::Trash::list`]) that held more
/// ([`atomos_trash::Contents::truncated`]): how many it lists, and which.
#[must_use]
pub fn more_trashed(bound: usize) -> Text {
    Text::counted(MORE_TRASHED, u64::try_from(bound).unwrap_or(u64::MAX), &[])
}

atomos_error::error! {
    /// Why what a trash holds could not be deleted.
    #[derive(Debug)]
    pub enum Error {
        /// The person cancelled it.
        #[error("emptying the trash was cancelled")]
        Cancelled,
        /// The trash refused it.
        #[error(transparent)]
        Trash(#[from] atomos_trash::Error),
        /// A file in a trash could not be deleted.
        #[error("could not delete {} from the trash", path.display())]
        Remove {
            /// The file in the trash's `files`.
            path: PathBuf,
            /// Why.
            #[source]
            source: operation::Error,
        },
    }
}

impl Error {
    /// What a person reads of this error: upstream's sentence for what
    /// failed.
    #[must_use]
    pub fn text(&self) -> Text {
        match self {
            Self::Cancelled | Self::Remove { .. } => Text::of(operation::ERROR_WHILE_DELETING),
            Self::Trash(error) => text(error),
        }
    }
}

/// What a person reads of the trash's `error`: upstream's sentence for
/// what failed, [`COULD_NOT_DETERMINE_ORIGINAL`]'s `%s` the entry's name.
#[must_use]
pub fn text(error: &atomos_trash::Error) -> Text {
    use atomos_trash::Error as Refused;
    match error {
        Refused::NoInfo { path } => Text::with(
            COULD_NOT_DETERMINE_ORIGINAL,
            &[&path.file_name().unwrap_or_default().to_string_lossy()],
        ),
        Refused::Relative { .. }
        | Refused::Unnamed { .. }
        | Refused::NoTrash { .. }
        | Refused::OtherFileSystem { .. }
        | Refused::NoFreeName { .. } => Text::of(ERROR_WHILE_TRASHING),
        Refused::Occupied { .. } | Refused::NotInTrash { .. } | Refused::Replaced { .. } => {
            Text::of(CANNOT_BE_RESTORED)
        }
        Refused::Unusable { step, .. }
        | Refused::TooMany { step, .. }
        | Refused::Io { step, .. } => Text::of(failure(*step)),
    }
}

/// Upstream's sentence for a failure of `step`.
fn failure(step: Step) -> Message {
    match step {
        Step::Put => ERROR_WHILE_TRASHING,
        Step::Restore => CANNOT_BE_RESTORED,
        Step::List => messages::TROUBLE,
        Step::Delete => operation::ERROR_WHILE_DELETING,
    }
}

/// Deletes `entry` from its trash for good, a folder with everything in
/// it, each name reached from the trash's folders through no link, and its
/// information file.
///
/// # Errors
///
/// [`atomos_trash::Error::NotInTrash`] where `entry` names no file of its
/// trash's, or its trash is not there, and what the system said.
pub fn delete(entry: &Entry) -> Result<(), Error> {
    let opened = entry
        .directory
        .existing(Step::Delete)?
        .ok_or_else(|| atomos_trash::Error::NotInTrash { path: entry.file() })?;
    removed(
        &entry.directory,
        &opened,
        &entry.name,
        &AtomicBool::new(false),
    )
}

/// Deletes everything in the `files` of each of the person's trash
/// directories for good, each with its own information file (the words of
/// [`delete`]): how many things they held. An information file whose file
/// is not in `files` is left. Nothing where no trash is there. A trash
/// that fails is passed over for the others, and its failure said at the
/// end, so that one broken disk keeps no other trash full.
///
/// # Errors
///
/// [`Error::Cancelled`] once `cancel` is set, what was deleted before
/// gone, and the first failure of a trash.
pub fn empty(trash: &Trash, cancel: &AtomicBool) -> Result<usize, Error> {
    let mut count = 0;
    let mut first = None;
    for directory in trash.directories() {
        match emptied(&directory, cancel) {
            Ok(held) => count += held,
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            Err(error) => {
                first.get_or_insert(error);
            }
        }
    }
    first.map_or(Ok(count), Err)
}

/// Deletes everything in the `files` of `directory` (the words of
/// [`empty`]): how many things it held.
fn emptied(directory: &Directory, cancel: &AtomicBool) -> Result<usize, Error> {
    let Some(opened) = directory.existing(Step::Delete)? else {
        return Ok(0);
    };
    let names = directory.names(&opened, Step::Delete)?;
    for name in &names {
        removed(directory, &opened, name, cancel)?;
    }
    Ok(names.len())
}

/// Deletes `name` from the `files` of `directory`, open as `opened`, and
/// its information file.
fn removed(
    directory: &Directory,
    opened: &Opened,
    name: &OsStr,
    cancel: &AtomicBool,
) -> Result<(), Error> {
    let path = directory.files().join(name);
    if Path::new(name).file_name() != Some(name) {
        return Err(atomos_trash::Error::NotInTrash { path }.into());
    }
    operation::removed(&opened.files, name, &path, &Bounds::DEFAULT, cancel, true).map_err(
        |source| match source {
            operation::Error::Cancelled => Error::Cancelled,
            source => Error::Remove { path, source },
        },
    )?;
    directory.forget(opened, name)?;
    Ok(())
}
