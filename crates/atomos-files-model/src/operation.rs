// SPDX-License-Identifier: GPL-3.0-or-later

//! What Files does to files: copies and moves them, renames them, makes a
//! folder and deletes (`src/nautilus-file-operations.c`), never replacing
//! anything.
//!
//! **Nothing is replaced.** A name taken where a file goes is kept free
//! ([`conflict::keep_both`]): upstream asks in its conflict dialog, whose
//! Rename suggests that very name, and the dialog is a later row of the
//! port. A file copied into its own folder is a duplicate
//! ([`conflict::duplicate`]), as upstream turns such a copy into one. A
//! name is given by `renameat2(2)` with `RENAME_NOREPLACE`, or `mkdirat(2)`
//! and `O_EXCL`, so that what appears at a name meanwhile is never
//! replaced either.
//!
//! **A copy is whole or absent.** Each file or folder named in a copy is
//! written under a hidden name in the folder it goes to
//! (`.atomos-files-<token>-<n>.partial`) and given its own name only once
//! it is whole -- a folder with everything in it -- after one `syncfs(2)`
//! of a batch of them has put their data on the disk (each file's own
//! `fsync(2)` on FUSE, whose `syncfs` may do nothing), and the folder's
//! names are synced after: a copy cancelled, failed or cut off by a power
//! loss never leaves half a file under a name that looks complete.
//! Upstream shows a folder fill while it copies; here it appears whole. A
//! cancel or an error removes the hidden copies it leaves; a crash leaves
//! them hidden, for a later sweep. The data is copied by
//! `copy_file_range(2)`, which shares the blocks where the file system can
//! (btrfs, XFS) and copies in the kernel otherwise, in chunks of
//! [`CHUNK`], the cancel flag read between them and the progress said
//! after each; where the kernel cannot, by reading and writing.
//!
//! **What a copy keeps.** Folders are copied with everything in them,
//! symbolic links as links, each with its permission bits and its times
//! of access and modification to the nanosecond, as GIO copies a local
//! file; the set-user-ID, set-group-ID and sticky bits are not kept, and
//! neither are owners and extended attributes. A device, a pipe or a
//! socket is skipped and said ([`Outcome::skipped`]). Nothing is followed:
//! every name is reached from its folder's open descriptor through no link,
//! so a link swapped in meanwhile is copied as a link, never what it names.
//!
//! **A move renames first.** A file or folder moved within its file system
//! is renamed, whole and at once; across file systems it is copied as
//! above, and only once the copy has its name and that name is on the
//! disk is what was copied removed from the source: each file and link
//! whose name still holds the very file copied, its size and time of
//! modification unchanged, and each folder once that has left it empty,
//! never with what is in it. What no copy took stays where it was and is
//! said ([`Outcome::skipped`]): a device, a pipe or a socket, a file
//! changed or a folder replaced since it was copied, and what came into a
//! folder after it was read, as a browser saving into it while the batch
//! fills. Upstream likewise deletes each file after its copy and a source
//! folder only where none of it was skipped. A name is looked at and then
//! removed, two calls: what is swapped in between is removed, the one
//! race left, as the system removes no name by the file it holds. A
//! folder is never copied or moved into itself or a folder inside it.
//!
//! **Bounded.** [`Bounds`] caps how deep a copy reaches and how many
//! things it copies, counted before anything is written; the cancel flag
//! is read between files and between chunks, and the progress said after
//! each.

use std::ffi::{OsStr, OsString};
use std::fs::{File, FileTimes, Metadata, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use atomos_gettext::Message;
use atomos_syscall::fs::{AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, Stat, Timestamps};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::conflict::{self, Appendix};
use crate::messages::Text;

/// How many bytes are copied between two looks at the cancel flag.
pub const CHUNK: usize = 8 << 20;

/// What the hidden name of a copy being written begins with.
pub const TEMPORARY_PREFIX: &str = ".atomos-files-";

/// What the hidden name of a copy being written ends with.
pub const TEMPORARY_SUFFIX: &str = ".partial";

/// How many copies a batch holds before they are given their names.
const BATCH_ITEMS: usize = 256;

/// How many bytes a batch holds before its copies are given their names:
/// what one sync waits for at most, beyond one file larger.
const BATCH_BYTES: u64 = 256 << 20;

/// The magic number of a FUSE file system (statfs(2)), whose `syncfs(2)`
/// does nothing unless its server says it can.
const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

/// How many folders above a destination are looked at for a source folder
/// it would be inside.
const ANCESTORS: usize = 4096;

/// The permission bits a copy keeps: no set-user-ID, set-group-ID or
/// sticky bit.
const PERMISSIONS: u32 = 0o777;

/// The heading when a copy failed: upstream's identifier of the latest
/// stable release, 51.2, whose text fits the place (the rulebook, R9.5).
pub const ERROR_WHILE_COPYING: Message = Message::new("Error while copying.");

/// The heading when a move failed (51.2's, R9.5).
pub const ERROR_WHILE_MOVING: Message = Message::new("Error while moving.");

/// The heading when a folder would be copied into itself (51.2's, R9.5).
pub const CANNOT_COPY_INTO_ITSELF: Message = Message::new("You cannot copy a folder into itself.");

/// The heading when a folder would be moved into itself (51.2's, R9.5).
pub const CANNOT_MOVE_INTO_ITSELF: Message = Message::new("You cannot move a folder into itself.");

/// Why a folder cannot be copied or moved into itself.
pub const DESTINATION_INSIDE_SOURCE: Message =
    Message::new("The destination folder is inside the source folder.");

/// Why a copy failed, `%s` the destination folder.
pub const ERROR_COPYING_INTO: Message =
    Message::new("There was an error copying the file into %s.");

/// Why a move failed, `%s` the destination folder.
pub const ERROR_MOVING_INTO: Message = Message::new("There was an error moving the file into %s.");

/// The heading when a deletion failed (51.2's, R9.5).
pub const ERROR_WHILE_DELETING: Message = Message::new("Error while deleting.");

/// What the system said, in its own words, where upstream has no message
/// of its own: upstream shows them as they are.
pub const SYSTEM_WORDS: Message = Message::new("%s");

/// The heading when a rename failed.
pub const ITEM_COULD_NOT_BE_RENAMED: Message = Message::new("The item could not be renamed.");

/// Why a rename failed: the new name, `%s`, is taken.
pub const NAME_ALREADY_USED: Message = Message::new(
    "The name \u{201c}%s\u{201d} is already used in this location. Please use a different name.",
);

/// Why a rename failed: the item, `%s`, is gone.
pub const NO_SUCH_ITEM: Message = Message::new(
    "There is no \u{201c}%s\u{201d} in this location. Perhaps it was just moved or deleted?",
);

/// Why a rename failed: the item, `%s`, may not be renamed.
pub const NO_PERMISSION_TO_RENAME: Message =
    Message::new("You do not have the permissions necessary to rename \u{201c}%s\u{201d}.");

/// Why a rename failed: the new name, `%s`, is no name.
pub const NAME_NOT_VALID: Message =
    Message::new("The name \u{201c}%s\u{201d} is not valid. Please use a different name.");

/// Why a rename failed: the new name, `%s`, is too long.
pub const NAME_TOO_LONG: Message =
    Message::new("The name \u{201c}%s\u{201d} is too long. Please use a different name.");

/// Why a rename failed: the item, `%s`, is in use.
pub const RENAME_BUSY: Message = Message::new(
    "Could not rename \u{201c}%s\u{201d} because a process is using it. If it's open in another \
     application, close it before renaming it.",
);

/// Why a rename failed otherwise: the item, the new name and what the
/// system said.
pub const COULD_NOT_RENAME: Message =
    Message::new("Sorry, could not rename \u{201c}%s\u{201d} to \u{201c}%s\u{201d}: %s");

/// The heading when a new folder, `%s`, could not be made (51.2's, R9.5).
pub const ERROR_WHILE_CREATING_DIRECTORY: Message =
    Message::new("Error while creating directory \u{201c}%s\u{201d}.");

/// Why a new folder could not be made, `%s` the folder it was to be in.
pub const ERROR_CREATING_DIRECTORY: Message =
    Message::new("There was an error creating the directory in %s.");

/// How far a copy, move or deletion reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// How many folders deep below a named file or folder.
    pub depth: usize,
    /// How many files, folders and links in all.
    pub items: usize,
}

impl Bounds {
    /// What a person's files need: 256 folders deep, a million items.
    pub const DEFAULT: Self = Self {
        depth: 256,
        items: 1_000_000,
    };
}

/// How far an operation has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Progress {
    /// The bytes copied so far.
    pub bytes: u64,
    /// The bytes to copy, as far as they are known.
    pub total_bytes: u64,
    /// The files, folders and links done so far.
    pub items: usize,
    /// The files, folders and links to do, as far as they are known.
    pub total_items: usize,
}

/// A file or folder put in a new place: where it was, and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// Its path before: the source of a copy or a move, the old name of a
    /// rename.
    pub from: PathBuf,
    /// Its path now.
    pub to: PathBuf,
}

/// What a copy or move did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Each file or folder named that is in its new place, in the order
    /// they were named.
    pub placed: Vec<Placed>,
    /// What was left where it was: a device, a pipe or a socket, which no
    /// copy takes, and a source moved to the folder it is in; of a move
    /// across file systems also a file changed or a folder replaced since
    /// it was copied, and what came into a moved folder after it was read,
    /// each of which keeps the folders above it in the source.
    pub skipped: Vec<PathBuf>,
}

/// The operation an error is said of, for its heading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// A copy.
    Copy,
    /// A move.
    Move,
    /// A rename.
    Rename,
    /// A new folder.
    CreateFolder,
    /// A deletion for good.
    Delete,
}

/// What an error is said of, in the words a person reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subject<'a> {
    /// The display name of the file acted on.
    pub item: &'a str,
    /// The new name of a rename or a new folder.
    pub name: &'a str,
    /// The display name of the destination folder, or of the folder a new
    /// folder was to be in.
    pub folder: &'a str,
}

/// Why an operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The person cancelled it.
    #[error("the operation was cancelled")]
    Cancelled,
    /// A folder would go into itself or a folder inside it.
    #[error("the folder {} cannot go into itself or a folder inside it", path.display())]
    IntoItself {
        /// The folder.
        path: PathBuf,
    },
    /// A folder lies deeper than the bounds reach.
    #[error("{} lies more than {limit} folders deep", path.display())]
    TooDeep {
        /// The first path too deep.
        path: PathBuf,
        /// How deep the bounds reach.
        limit: usize,
    },
    /// More things than the bounds take.
    #[error("more than {limit} items are named or below {}", path.display())]
    TooMany {
        /// Where the count passed the bound.
        path: PathBuf,
        /// How many the bounds take.
        limit: usize,
    },
    /// No free name was found for a copy.
    #[error("no free name was found for {} in {}", Path::new(name).display(), folder.display())]
    NoFreeName {
        /// The folder it was to go in.
        folder: PathBuf,
        /// The name it was to keep.
        name: OsString,
    },
    /// A name that names no one file: empty, `.` or `..`, with a slash or
    /// a nought, or longer than `NAME_MAX`.
    #[error("{name:?} is no name of one file")]
    Name {
        /// The name.
        name: String,
    },
    /// A path that names no file in a folder: the root, or one ending in
    /// `..`.
    #[error("{} names no file in a folder", path.display())]
    Unnamed {
        /// The path.
        path: PathBuf,
    },
    /// Something could not be read.
    #[error("could not read {}", path.display())]
    Read {
        /// What.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// Something could not be written or named.
    #[error("could not write {}", path.display())]
    Write {
        /// What.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// Something could not be removed.
    #[error("could not remove {}", path.display())]
    Remove {
        /// What.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: io::Error,
    },
}

impl Error {
    /// The heading upstream shows over this error of `operation`:
    /// [`ERROR_WHILE_CREATING_DIRECTORY`]'s `%s` the new folder's name.
    #[must_use]
    pub fn heading(&self, operation: Operation) -> Message {
        match (operation, self) {
            (Operation::Copy, Self::IntoItself { .. }) => CANNOT_COPY_INTO_ITSELF,
            (Operation::Move, Self::IntoItself { .. }) => CANNOT_MOVE_INTO_ITSELF,
            (Operation::Copy, _) => ERROR_WHILE_COPYING,
            (Operation::Move, _) => ERROR_WHILE_MOVING,
            (Operation::Rename, _) => ITEM_COULD_NOT_BE_RENAMED,
            (Operation::CreateFolder, _) => ERROR_WHILE_CREATING_DIRECTORY,
            (Operation::Delete, _) => ERROR_WHILE_DELETING,
        }
    }

    /// The heading and the detail a person reads of this error of
    /// `operation` ([`Error::heading`], [`Error::detail`]), filled with
    /// what `subject` says: the detail the system's own words where
    /// upstream has none and the system said something, nothing where
    /// neither.
    #[must_use]
    pub fn texts(&self, operation: Operation, subject: &Subject<'_>) -> (Text, Option<Text>) {
        let heading = self.heading(operation);
        let heading = if heading == ERROR_WHILE_CREATING_DIRECTORY {
            Text::with(heading, &[subject.name])
        } else {
            Text::of(heading)
        };
        let system = self.system().map(ToString::to_string);
        let detail = match self.detail(operation) {
            Some(COULD_NOT_RENAME) => Some(Text::with(
                COULD_NOT_RENAME,
                &[
                    subject.item,
                    subject.name,
                    system.as_deref().unwrap_or_default(),
                ],
            )),
            Some(message @ (NAME_ALREADY_USED | NAME_NOT_VALID | NAME_TOO_LONG)) => {
                Some(Text::with(message, &[subject.name]))
            }
            Some(message @ (NO_SUCH_ITEM | NO_PERMISSION_TO_RENAME | RENAME_BUSY)) => {
                Some(Text::with(message, &[subject.item]))
            }
            Some(DESTINATION_INSIDE_SOURCE) => Some(Text::of(DESTINATION_INSIDE_SOURCE)),
            Some(message) => Some(Text::with(message, &[subject.folder])),
            None => system.map(|words| Text::with(SYSTEM_WORDS, &[&words])),
        };
        (heading, detail)
    }

    /// What the system said, where it said something.
    // SEAM: atomos_error::said -- the system's words are said whole once
    // atomos-journal is a dependency of the model; an error of std::io's
    // has no cause under it meanwhile.
    fn system(&self) -> Option<&io::Error> {
        match self {
            Self::Read { source, .. }
            | Self::Write { source, .. }
            | Self::Remove { source, .. } => Some(source),
            _ => None,
        }
    }

    /// What upstream says under the heading, where it says more than what
    /// the system said: a copy's or move's `%s` the destination folder, a
    /// rename's the new name or the item as each message's documentation
    /// says, a new folder's the folder it was to be in.
    #[must_use]
    pub fn detail(&self, operation: Operation) -> Option<Message> {
        match (operation, self) {
            (Operation::Copy | Operation::Move, Self::IntoItself { .. }) => {
                Some(DESTINATION_INSIDE_SOURCE)
            }
            (Operation::Copy, Self::Read { .. } | Self::Write { .. } | Self::Remove { .. }) => {
                Some(ERROR_COPYING_INTO)
            }
            (Operation::Move, Self::Read { .. } | Self::Write { .. } | Self::Remove { .. }) => {
                Some(ERROR_MOVING_INTO)
            }
            (Operation::Rename, Self::Name { .. }) => Some(NAME_NOT_VALID),
            (Operation::Rename, Self::Read { source, .. } | Self::Write { source, .. }) => {
                Some(renaming(source))
            }
            (Operation::CreateFolder, Self::Write { .. }) => Some(ERROR_CREATING_DIRECTORY),
            _ => None,
        }
    }
}

/// What upstream says of a rename the system refused so
/// (`nautilus_report_error_renaming_file`).
fn renaming(source: &io::Error) -> Message {
    match source.raw_os_error().map(Errno::from_raw_os_error) {
        Some(Errno::EXIST | Errno::NOTEMPTY) => NAME_ALREADY_USED,
        Some(Errno::NOENT) => NO_SUCH_ITEM,
        Some(Errno::ACCESS | Errno::PERM) => NO_PERMISSION_TO_RENAME,
        Some(Errno::INVAL) => NAME_NOT_VALID,
        Some(Errno::NAMETOOLONG) => NAME_TOO_LONG,
        Some(Errno::BUSY) => RENAME_BUSY,
        _ => COULD_NOT_RENAME,
    }
}

/// An operation that stopped part way: what it had done, and why it
/// stopped.
#[derive(Debug, thiserror::Error)]
#[error("the operation stopped after it placed {} of what it was given", outcome.placed.len())]
pub struct Stopped {
    /// What it did before it stopped: what it placed is in its new place
    /// and may be undone.
    pub outcome: Outcome,
    /// Why it stopped.
    #[source]
    pub error: Error,
}

/// Copies each of `sources` into the folder `destination` (the module's
/// words): under its own name where that is free, a free one otherwise,
/// and as a duplicate in the words of `appendix` where it is in
/// `destination` already.
///
/// # Errors
///
/// [`Stopped`] with what was placed before: [`Error::Cancelled`] once
/// `cancel` is set; [`Error::IntoItself`], [`Error::TooDeep`] and
/// [`Error::TooMany`] before anything is written; and what the system
/// said.
pub fn copy(
    sources: &[PathBuf],
    destination: &Path,
    appendix: &Appendix<'_>,
    bounds: &Bounds,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&Progress),
) -> Result<Outcome, Stopped> {
    copied_items(
        &items_into(sources, destination),
        appendix,
        bounds,
        cancel,
        progress,
    )
}

/// Moves each of `sources` into the folder `destination` (the module's
/// words), under its own name where that is free and a free one otherwise;
/// a source in `destination` already stays where it is.
///
/// # Errors
///
/// [`Stopped`] with what was placed before, as [`copy`] says.
pub fn move_to(
    sources: &[PathBuf],
    destination: &Path,
    bounds: &Bounds,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&Progress),
) -> Result<Outcome, Stopped> {
    moved_items(&items_into(sources, destination), bounds, cancel, progress)
}

/// Renames `path` to `name` in its folder, never over what is there
/// (`RENAME_NOREPLACE`): the path it has now. A name it has already is no
/// change.
///
/// # Errors
///
/// [`Error::Name`] for a name that names no one file, [`Error::Unnamed`]
/// for a path that names no file in a folder, and what the system said,
/// [`Error::Write`] with `EEXIST` where the name is taken.
pub fn rename(path: &Path, name: &str) -> Result<PathBuf, Error> {
    renamed_as(path, OsStr::new(name))
}

/// [`rename`], to a name that may be no UTF-8.
pub(crate) fn renamed_as(path: &Path, name: &OsStr) -> Result<PathBuf, Error> {
    let name = single(name)?;
    let (folder, old) = parent_of(path)?;
    let to = path.with_file_name(name);
    if old == name {
        return Ok(to);
    }
    renamed_without_replacing(&folder, &old, &folder, name).map_err(writing(&to))?;
    synced(&folder).map_err(writing(&to))?;
    Ok(to)
}

/// Makes the folder `name` in `parent`, never over what is there, with
/// every permission bit the umask leaves, as upstream makes one: its path.
///
/// # Errors
///
/// [`Error::Name`] for a name that names no one file, and what the system
/// said, [`Error::Write`] with `EEXIST` where the name is taken.
pub fn create_folder(parent: &Path, name: &str) -> Result<PathBuf, Error> {
    created_folder(parent, OsStr::new(name))
}

/// [`create_folder`], named by a name that may be no UTF-8.
pub(crate) fn created_folder(parent: &Path, name: &OsStr) -> Result<PathBuf, Error> {
    let name = single(name)?;
    let folder = folder_at(parent).map_err(reading(parent))?;
    let path = parent.join(name);
    atomos_syscall::fs::mkdirat(&folder, name, Mode::from_raw_mode(0o777))
        .map_err(writing(&path))?;
    synced(&folder).map_err(writing(&path))?;
    Ok(path)
}

/// Deletes each of `paths` for good, a folder with everything in it, in
/// their order, reaching each name through no link (upstream's
/// `nautilus_file_operations_delete_async`, which asks the person first:
/// the program asks).
///
/// # Errors
///
/// [`Error::Cancelled`] once `cancel` is set, what was deleted before
/// gone; [`Error::TooDeep`] and [`Error::TooMany`] past `bounds`; and
/// what the system said.
pub fn delete(paths: &[PathBuf], bounds: &Bounds, cancel: &AtomicBool) -> Result<(), Error> {
    for path in paths {
        cancelled(cancel)?;
        let (folder, name) = parent_of(path)?;
        removed(&folder, &name, path, bounds, cancel, false)?;
    }
    Ok(())
}

/// A file or folder to copy or move, the folder it goes to, and the name
/// it is to keep there where that is free.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    /// The file or folder.
    pub(crate) source: PathBuf,
    /// The folder it goes to.
    pub(crate) folder: PathBuf,
    /// The name it keeps where that is free.
    pub(crate) wanted: OsString,
}

/// Each of `sources`, into `destination` under its own name.
fn items_into(sources: &[PathBuf], destination: &Path) -> Vec<Item> {
    sources
        .iter()
        .map(|source| Item {
            source: source.clone(),
            folder: destination.to_owned(),
            wanted: source.file_name().unwrap_or_default().to_owned(),
        })
        .collect()
}

/// Copies each item's source into its folder (the module's words), a
/// duplicate where it is there already.
pub(crate) fn copied_items(
    items: &[Item],
    appendix: &Appendix<'_>,
    bounds: &Bounds,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&Progress),
) -> Result<Outcome, Stopped> {
    Run::new(bounds, cancel, progress).ended(|run| run.copy(items, appendix))
}

/// Moves each item's source into its folder under the name it wants where
/// that is free (the module's words).
pub(crate) fn moved_items(
    items: &[Item],
    bounds: &Bounds,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&Progress),
) -> Result<Outcome, Stopped> {
    Run::new(bounds, cancel, progress).ended(|run| run.relocate(items))
}

/// A name in an open folder, and its path for what is said of it.
#[derive(Debug, Clone, Copy)]
struct Place<'a> {
    /// The folder.
    folder: &'a OwnedFd,
    /// The name in it.
    name: &'a OsStr,
    /// Its path.
    path: &'a Path,
}

/// How a staged copy finds its name, and what becomes of its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Naming {
    /// Its own name where free, a conflict's otherwise.
    KeepBoth,
    /// A duplicate's.
    Duplicate,
    /// A move's: as [`Naming::KeepBoth`], what was copied of the source
    /// removed once the copy has its name.
    Move,
}

/// Which file a name held when it was copied, and the size and the time
/// of modification it had then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Version {
    /// Its type.
    kind: FileType,
    /// The device it is on.
    device: u64,
    /// Its inode number.
    inode: u64,
    /// Its size in bytes.
    size: i64,
    /// Its time of modification, seconds and nanoseconds.
    modified: (i64, i64),
}

impl Version {
    /// What `status` says of a file.
    fn of(status: &Stat) -> Self {
        Self {
            kind: FileType::from_raw_mode(status.st_mode),
            device: status.st_dev,
            inode: status.st_ino,
            size: status.st_size,
            modified: (status.st_mtime, status.st_mtime_nsec),
        }
    }

    /// Whether `status` says of the same file, whatever it holds now: of
    /// a folder, whose time of modification its own removals change.
    fn same_file(&self, status: &Stat) -> bool {
        let now = Self::of(status);
        (now.kind, now.device, now.inode) == (self.kind, self.device, self.inode)
    }
}

/// What a copy took of a file, a link or a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    /// A file or a link, as it was when it was copied.
    Data(Version),
    /// A folder, as it was when it was read, and what was taken of each
    /// name in it then, in their order: kept for a move only, empty for a
    /// copy.
    Folder(Version, Vec<Taken>),
    /// A device, a pipe or a socket, which no copy takes.
    Skipped,
}

/// One name in a folder a move copied, and what the copy took of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Taken {
    /// The name.
    name: OsString,
    /// What the copy took of it.
    held: Held,
}

/// A copy written whole under a hidden name, waiting for its own.
#[derive(Debug)]
struct Staged {
    /// The folder it is in.
    folder: OwnedFd,
    /// The folder's path.
    folder_path: PathBuf,
    /// Its hidden name.
    temporary: OsString,
    /// The name it keeps where that is free.
    wanted: OsString,
    /// How it finds its name.
    naming: Naming,
    /// Whether it is a folder, whose name has no extension.
    is_folder: bool,
    /// What it is a copy of.
    from: PathBuf,
    /// A move's: what the copy took of its source, which is removed once
    /// the copy has its name.
    moved: Option<Held>,
}

impl Staged {
    /// Gives the copy its name, one `taken` does not hold, never over what
    /// appeared there meanwhile: its path.
    fn named(
        &self,
        appendix: &Appendix<'_>,
        taken: &dyn Fn(&OsStr) -> bool,
    ) -> Result<PathBuf, Error> {
        loop {
            let chosen = match self.naming {
                Naming::KeepBoth | Naming::Move => {
                    conflict::keep_both(&self.wanted, self.is_folder, taken)
                }
                Naming::Duplicate => {
                    conflict::duplicate(&self.wanted, self.is_folder, appendix, taken)
                }
            };
            let Some(chosen) = chosen else {
                return Err(Error::NoFreeName {
                    folder: self.folder_path.clone(),
                    name: self.wanted.clone(),
                });
            };
            let to = self.folder_path.join(&chosen);
            match renamed_without_replacing(&self.folder, &self.temporary, &self.folder, &chosen) {
                Ok(()) => return Ok(to),
                // Taken meanwhile: another name.
                Err(Errno::EXIST) => {}
                Err(error) => return Err(writing(&to)(error)),
            }
        }
    }
}

/// Copies written whole under hidden names, given their names together
/// once there are enough of them: one `syncfs(2)` for all of them rather
/// than an `fsync(2)` each. Dropped, it removes those it holds.
#[derive(Debug)]
struct Batch {
    /// The copies, in their order.
    staged: Vec<Staged>,
    /// The bytes they hold.
    bytes: u64,
    /// How far a removal reaches.
    bounds: Bounds,
}

impl Batch {
    /// An empty batch.
    fn new(bounds: &Bounds) -> Self {
        Self {
            staged: Vec::new(),
            bytes: 0,
            bounds: *bounds,
        }
    }

    /// Whether it holds enough to give its copies their names.
    fn full(&self) -> bool {
        self.staged.len() >= BATCH_ITEMS || self.bytes >= BATCH_BYTES
    }

    /// Gives every copy its name (the type's words), what a move copied of
    /// its source removed once its copy's name is on the disk.
    fn publish(&mut self, run: &mut Run<'_>, appendix: &Appendix<'_>) -> Result<(), Error> {
        let mut devices = Vec::new();
        for staged in &self.staged {
            let device = atomos_syscall::fs::fstat(&staged.folder)
                .map_err(writing(&staged.folder_path))?
                .st_dev;
            if !devices.contains(&device) {
                atomos_syscall::fs::syncfs(&staged.folder).map_err(writing(&staged.folder_path))?;
                devices.push(device);
            }
        }
        let mut folders: Vec<(PathBuf, OwnedFd)> = Vec::new();
        while let Some(first) = self.staged.first() {
            let to = first.named(appendix, &taken_in(&first.folder))?;
            let staged = self.staged.remove(0);
            run.outcome.placed.push(Placed {
                from: staged.from.clone(),
                to,
            });
            if let Some(held) = &staged.moved {
                // The copy's name on the disk before its source goes.
                synced(&staged.folder).map_err(writing(&staged.folder_path))?;
                let (folder, name) = parent_of(&staged.from)?;
                let from = Place {
                    folder: &folder,
                    name: &name,
                    path: &staged.from,
                };
                removed_moved(&from, held, run.bounds, &mut run.outcome.skipped)?;
            }
            if folders.iter().all(|(path, _)| *path != staged.folder_path) {
                folders.push((staged.folder_path, staged.folder));
            }
        }
        for (path, folder) in &folders {
            synced(folder).map_err(writing(path))?;
        }
        self.bytes = 0;
        Ok(())
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        for staged in &self.staged {
            let path = staged.folder_path.join(&staged.temporary);
            // Nobody is left to tell where the hidden copy cannot be
            // removed: it stays hidden.
            let _ = removed(
                &staged.folder,
                &staged.temporary,
                &path,
                &self.bounds,
                &AtomicBool::new(false),
                true,
            );
        }
    }
}

/// One copy or move under way.
struct Run<'a> {
    /// How far it reaches.
    bounds: &'a Bounds,
    /// Set when the person cancels.
    cancel: &'a AtomicBool,
    /// Told how far it has come.
    progress: &'a mut dyn FnMut(&Progress),
    /// How far it has come.
    state: Progress,
    /// What it did.
    outcome: Outcome,
    /// Whether each file's data is synced on its own: on FUSE.
    sync_each: bool,
    /// Whether what is copied is moved, so that what a copy takes of a
    /// folder is kept for the removal of its source.
    moving: bool,
}

impl<'a> Run<'a> {
    /// A run that has done nothing yet.
    fn new(
        bounds: &'a Bounds,
        cancel: &'a AtomicBool,
        progress: &'a mut dyn FnMut(&Progress),
    ) -> Self {
        Self {
            bounds,
            cancel,
            progress,
            state: Progress::default(),
            outcome: Outcome::default(),
            sync_each: false,
            moving: false,
        }
    }

    /// What `work` did with the run, and why it stopped where it did.
    fn ended(
        mut self,
        work: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<Outcome, Stopped> {
        let result = work(&mut self);
        let outcome = std::mem::take(&mut self.outcome);
        match result {
            Ok(()) => Ok(outcome),
            Err(error) => Err(Stopped { outcome, error }),
        }
    }

    /// Tells how far it has come.
    fn report(&mut self) {
        (self.progress)(&self.state);
    }

    /// Fails once the person has cancelled.
    fn cancelled(&self) -> Result<(), Error> {
        cancelled(self.cancel)
    }

    /// Checks every item before any is copied: no folder that would go
    /// into itself, and no more items than the bounds take. Nothing stays
    /// open: an item's folders are opened again as it is worked on
    /// ([`opened`]), so that a copy of many files holds the descriptors of
    /// one at a time, far below the limit a session gives a process
    /// (`RLIMIT_NOFILE`, 1024 by systemd's default).
    fn checked(&self, items: &[Item]) -> Result<(), Error> {
        if let Some(first) = items.first() {
            within(items.len(), self.bounds.items, || Error::TooMany {
                path: first.folder.clone(),
                limit: self.bounds.items,
            })?;
        }
        for item in items {
            let (parent, name, folder) = opened(item)?;
            let status = status_in(&parent, &name).map_err(reading(&item.source))?;
            if FileType::from_raw_mode(status.st_mode) == FileType::Directory
                && inside(&status, &folder, &item.folder)?
            {
                return Err(Error::IntoItself {
                    path: item.source.clone(),
                });
            }
        }
        Ok(())
    }

    /// Copies the items (the module's words).
    fn copy(&mut self, items: &[Item], appendix: &Appendix<'_>) -> Result<(), Error> {
        self.checked(items)?;
        for item in items {
            let (parent, name) = parent_of(&item.source)?;
            self.counted(
                &Place {
                    folder: &parent,
                    name: &name,
                    path: &item.source,
                },
                0,
            )?;
        }
        self.report();
        let mut batch = Batch::new(self.bounds);
        for item in items {
            let (parent, name, folder) = opened(item)?;
            let naming = if same_file(&parent, &folder, &item.folder)? {
                Naming::Duplicate
            } else {
                Naming::KeepBoth
            };
            let from = Place {
                folder: &parent,
                name: &name,
                path: &item.source,
            };
            self.stage(&mut batch, &from, folder, item, naming, appendix)?;
        }
        batch.publish(self, appendix)
    }

    /// Moves the items (the module's words): each renamed where it can be,
    /// those on another file system copied and their sources removed.
    fn relocate(&mut self, items: &[Item]) -> Result<(), Error> {
        self.checked(items)?;
        self.state.total_items = items.len();
        self.report();
        let mut across = Vec::new();
        for item in items {
            let (parent, name, folder) = opened(item)?;
            self.cancelled()?;
            if name == item.wanted && same_file(&parent, &folder, &item.folder)? {
                self.outcome.skipped.push(item.source.clone());
            } else {
                let status = status_in(&parent, &name).map_err(reading(&item.source))?;
                let is_folder = FileType::from_raw_mode(status.st_mode) == FileType::Directory;
                let from = Place {
                    folder: &parent,
                    name: &name,
                    path: &item.source,
                };
                let renamed = renamed_into(&from, &folder, item, is_folder, &taken_in(&folder))?;
                if let Some(to) = renamed {
                    self.outcome.placed.push(Placed {
                        from: item.source.clone(),
                        to,
                    });
                } else {
                    across.push(item);
                    continue;
                }
            }
            self.state.items += 1;
            self.report();
        }
        for item in &across {
            let (parent, name) = parent_of(&item.source)?;
            self.counted(
                &Place {
                    folder: &parent,
                    name: &name,
                    path: &item.source,
                },
                0,
            )?;
            // Counted once already, as one of the items.
            self.state.total_items -= 1;
        }
        self.report();
        let mut batch = Batch::new(self.bounds);
        for item in across {
            let (parent, name, folder) = opened(item)?;
            let from = Place {
                folder: &parent,
                name: &name,
                path: &item.source,
            };
            self.stage(
                &mut batch,
                &from,
                folder,
                item,
                Naming::Move,
                &Appendix::ENGLISH,
            )?;
        }
        batch.publish(self, &Appendix::ENGLISH)
    }

    /// Copies `from` under a hidden name into `folder`, the item's
    /// destination, and adds it to `batch`, which gives it its name.
    fn stage(
        &mut self,
        batch: &mut Batch,
        from: &Place<'_>,
        folder: OwnedFd,
        item: &Item,
        naming: Naming,
        appendix: &Appendix<'_>,
    ) -> Result<(), Error> {
        self.sync_each = fuse(&folder);
        self.moving = naming == Naming::Move;
        let temporary = temporary_name();
        let path = item.folder.join(&temporary);
        let bytes = self.state.bytes;
        batch.staged.push(Staged {
            folder,
            folder_path: item.folder.clone(),
            temporary,
            wanted: item.wanted.clone(),
            naming,
            is_folder: false,
            from: item.source.clone(),
            moved: None,
        });
        let last = batch.staged.len() - 1;
        let to = Place {
            folder: &batch.staged[last].folder,
            name: &batch.staged[last].temporary,
            path: &path,
        };
        match self.copied(from, &to, 0)? {
            Held::Skipped => drop(batch.staged.pop()),
            held => {
                let staged = &mut batch.staged[last];
                staged.is_folder = matches!(held, Held::Folder(..));
                staged.moved = self.moving.then_some(held);
                batch.bytes += self.state.bytes - bytes;
                if batch.full() {
                    batch.publish(self, appendix)?;
                }
            }
        }
        Ok(())
    }

    /// Counts what `place` holds into the totals, `depth` folders below
    /// what was named.
    fn counted(&mut self, place: &Place<'_>, depth: usize) -> Result<(), Error> {
        self.cancelled()?;
        self.deep_enough(depth, place.path)?;
        self.state.total_items += 1;
        within(self.state.total_items, self.bounds.items, || {
            Error::TooMany {
                path: place.path.to_owned(),
                limit: self.bounds.items,
            }
        })?;
        let status = status_in(place.folder, place.name).map_err(reading(place.path))?;
        let kind = FileType::from_raw_mode(status.st_mode);
        if kind == FileType::RegularFile {
            self.state.total_bytes += u64::try_from(status.st_size).unwrap_or(0);
        }
        if kind == FileType::Directory {
            let inner = folder_in(place.folder, place.name).map_err(reading(place.path))?;
            for name in names_in(&inner, place.path, self.bounds)? {
                let path = place.path.join(&name);
                self.counted(
                    &Place {
                        folder: &inner,
                        name: &name,
                        path: &path,
                    },
                    depth + 1,
                )?;
            }
        }
        Ok(())
    }

    /// Fails where `depth` is deeper than the bounds reach.
    fn deep_enough(&self, depth: usize, path: &Path) -> Result<(), Error> {
        within(depth, self.bounds.depth, || Error::TooDeep {
            path: path.to_owned(),
            limit: self.bounds.depth,
        })
    }

    /// Copies `from` to `to`, `depth` folders below what was named: what
    /// the copy took of it, as it was before it was read.
    fn copied(&mut self, from: &Place<'_>, to: &Place<'_>, depth: usize) -> Result<Held, Error> {
        self.cancelled()?;
        self.deep_enough(depth, from.path)?;
        let status = status_in(from.folder, from.name).map_err(reading(from.path))?;
        let version = Version::of(&status);
        let made = match version.kind {
            FileType::RegularFile => {
                self.copy_file(from, to)?;
                Held::Data(version)
            }
            FileType::Directory => Held::Folder(version, self.copy_folder(from, to, depth)?),
            FileType::Symlink => {
                copy_link(from, to, &status)?;
                Held::Data(version)
            }
            _ => {
                self.outcome.skipped.push(from.path.to_owned());
                Held::Skipped
            }
        };
        self.state.items += 1;
        within(self.state.items, self.bounds.items, || Error::TooMany {
            path: from.path.to_owned(),
            limit: self.bounds.items,
        })?;
        self.report();
        Ok(made)
    }

    /// Copies the regular file `from` to the new file `to`, its permission
    /// bits and times kept.
    fn copy_file(&mut self, from: &Place<'_>, to: &Place<'_>) -> Result<(), Error> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let source = atomos_syscall::fs::openat(from.folder, from.name, flags, Mode::empty())
            .map_err(reading(from.path))?;
        let source = File::from(source);
        let metadata = source.metadata().map_err(reading(from.path))?;
        if !metadata.is_file() {
            // Swapped for something else since it was looked at.
            return Err(reading(from.path)(io::Error::from(
                io::ErrorKind::InvalidInput,
            )));
        }
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let target = atomos_syscall::fs::openat(to.folder, to.name, flags, Mode::RUSR | Mode::WUSR)
            .map_err(writing(to.path))?;
        let target = File::from(target);
        self.copy_data(&source, &target, from.path, to.path)?;
        kept(&target, &metadata).map_err(writing(to.path))?;
        if self.sync_each {
            target.sync_all().map_err(writing(to.path))?;
        }
        Ok(())
    }

    /// Copies what `source` holds into `target`, in chunks.
    fn copy_data(
        &mut self,
        source: &File,
        target: &File,
        from: &Path,
        to: &Path,
    ) -> Result<(), Error> {
        let (mut read_at, mut written_at) = (0, 0);
        loop {
            self.cancelled()?;
            let copied = atomos_syscall::fs::copy_file_range(
                source,
                &mut read_at,
                target,
                &mut written_at,
                CHUNK,
            );
            match copied {
                Ok(0) => return Ok(()),
                Ok(copied) => self.advanced(copied),
                Err(Errno::XDEV | Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS)
                    if written_at == 0 =>
                {
                    return self.copy_by_reading(source, target, from, to);
                }
                Err(error) => return Err(writing(to)(error)),
            }
        }
    }

    /// Copies what `source` holds into `target` by reading and writing, in
    /// chunks: where the kernel cannot copy between the two.
    fn copy_by_reading(
        &mut self,
        mut source: &File,
        mut target: &File,
        from: &Path,
        to: &Path,
    ) -> Result<(), Error> {
        let mut buffer = vec![0_u8; CHUNK];
        loop {
            self.cancelled()?;
            let read = source.read(&mut buffer).map_err(reading(from))?;
            if read == 0 {
                return Ok(());
            }
            target.write_all(&buffer[..read]).map_err(writing(to))?;
            self.advanced(read);
        }
    }

    /// Counts `bytes` more copied and tells it.
    fn advanced(&mut self, bytes: usize) {
        self.state.bytes += u64::try_from(bytes).unwrap_or(u64::MAX);
        self.report();
    }

    /// Copies the folder `from` to the new folder `to` with everything in
    /// it, its permission bits and times kept once it is full: what was
    /// taken of each name in it, of a move.
    fn copy_folder(
        &mut self,
        from: &Place<'_>,
        to: &Place<'_>,
        depth: usize,
    ) -> Result<Vec<Taken>, Error> {
        let source = folder_in(from.folder, from.name).map_err(reading(from.path))?;
        let metadata = File::from(atomos_syscall::io::dup(&source).map_err(reading(from.path))?)
            .metadata()
            .map_err(reading(from.path))?;
        atomos_syscall::fs::mkdirat(to.folder, to.name, Mode::from_raw_mode(0o700))
            .map_err(writing(to.path))?;
        let target = folder_in(to.folder, to.name).map_err(writing(to.path))?;
        let mut taken = Vec::new();
        for name in names_in(&source, from.path, self.bounds)? {
            let (from_path, to_path) = (from.path.join(&name), to.path.join(&name));
            let held = self.copied(
                &Place {
                    folder: &source,
                    name: &name,
                    path: &from_path,
                },
                &Place {
                    folder: &target,
                    name: &name,
                    path: &to_path,
                },
                depth + 1,
            )?;
            if self.moving {
                taken.push(Taken { name, held });
            }
        }
        kept(&File::from(target), &metadata).map_err(writing(to.path))?;
        Ok(taken)
    }
}

/// Copies the symbolic link `from` to `to`, its target as written and its
/// times kept.
fn copy_link(from: &Place<'_>, to: &Place<'_>, status: &Stat) -> Result<(), Error> {
    let target =
        atomos_syscall::fs::readlinkat(from.folder, from.name).map_err(reading(from.path))?;
    atomos_syscall::fs::symlinkat(&target, to.folder, to.name).map_err(writing(to.path))?;
    let times = Timestamps {
        last_access: Timespec {
            tv_sec: status.st_atime,
            tv_nsec: status.st_atime_nsec,
        },
        last_modification: Timespec {
            tv_sec: status.st_mtime,
            tv_nsec: status.st_mtime_nsec,
        },
    };
    atomos_syscall::fs::utimensat(to.folder, to.name, &times, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(writing(to.path))
}

/// Gives `target` the permission bits and times `metadata` says.
#[expect(
    clippy::disallowed_methods,
    reason = "a copy keeps its source's permission bits, as a file manager's copy does: the \
              person's own file"
)]
fn kept(target: &File, metadata: &Metadata) -> Result<(), io::Error> {
    target.set_permissions(Permissions::from_mode(metadata.mode() & PERMISSIONS))?;
    let times = FileTimes::new()
        .set_accessed(metadata.accessed()?)
        .set_modified(metadata.modified()?);
    target.set_times(times)
}

/// Renames `from` into `folder` under the item's wanted name, or one
/// `taken` does not hold: its path, nothing where the two are on different
/// file systems.
fn renamed_into(
    from: &Place<'_>,
    folder: &OwnedFd,
    item: &Item,
    is_folder: bool,
    taken: &dyn Fn(&OsStr) -> bool,
) -> Result<Option<PathBuf>, Error> {
    loop {
        let Some(chosen) = conflict::keep_both(&item.wanted, is_folder, taken) else {
            return Err(Error::NoFreeName {
                folder: item.folder.clone(),
                name: item.wanted.clone(),
            });
        };
        let to = item.folder.join(&chosen);
        match renamed_without_replacing(from.folder, from.name, folder, &chosen) {
            Ok(()) => return Ok(Some(to)),
            // Taken meanwhile: another name.
            Err(Errno::EXIST) => {}
            Err(Errno::XDEV) => return Ok(None),
            Err(error) => return Err(writing(&to)(error)),
        }
    }
}

/// Fails with what `error` makes where `value` passes `limit`.
fn within(value: usize, limit: usize, error: impl FnOnce() -> Error) -> Result<(), Error> {
    if value > limit { Err(error()) } else { Ok(()) }
}

/// Fails once `cancel` is set.
pub(crate) fn cancelled(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

/// `name`, where it names one file in a folder.
fn single(name: &OsStr) -> Result<&OsStr, Error> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
        || bytes.len() > conflict::NAME_MAX
    {
        return Err(Error::Name {
            name: name.to_string_lossy().into_owned(),
        });
    }
    Ok(name)
}

/// A new hidden name for a copy being written: the process's token, drawn
/// once, and a count.
fn temporary_name() -> OsString {
    static TOKEN: OnceLock<u64> = OnceLock::new();
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let token = *TOKEN.get_or_init(|| {
        let mut bytes = [0_u8; 8];
        atomos_syscall::random::fill(&mut bytes).map_or(u64::from(std::process::id()), |()| {
            u64::from_ne_bytes(bytes)
        })
    });
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    OsString::from(format!(
        "{TEMPORARY_PREFIX}{token:016x}-{count}{TEMPORARY_SUFFIX}"
    ))
}

/// Whether the file system `folder` is on is FUSE.
fn fuse(folder: &OwnedFd) -> bool {
    atomos_syscall::fs::fstatfs(folder).is_ok_and(|status| status.f_type == FUSE_SUPER_MAGIC)
}

/// Whether the folders `one` and `other` are the same, `other` at `path`.
fn same_file(one: &OwnedFd, other: &OwnedFd, path: &Path) -> Result<bool, Error> {
    let one = atomos_syscall::fs::fstat(one).map_err(reading(path))?;
    let other = atomos_syscall::fs::fstat(other).map_err(reading(path))?;
    Ok((one.st_dev, one.st_ino) == (other.st_dev, other.st_ino))
}

/// Whether the folder `status` says of is `folder`, at `path`, or one of
/// the folders above it.
fn inside(status: &Stat, folder: &OwnedFd, path: &Path) -> Result<bool, Error> {
    let mut current = atomos_syscall::io::dup(folder).map_err(reading(path))?;
    let mut steps = 0;
    loop {
        let here = atomos_syscall::fs::fstat(&current).map_err(reading(path))?;
        if (here.st_dev, here.st_ino) == (status.st_dev, status.st_ino) {
            return Ok(true);
        }
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let above = atomos_syscall::fs::openat(&current, "..", flags, Mode::empty())
            .map_err(reading(path))?;
        let up = atomos_syscall::fs::fstat(&above).map_err(reading(path))?;
        if (up.st_dev, up.st_ino) == (here.st_dev, here.st_ino) || steps == ANCESTORS {
            return Ok(false);
        }
        steps += 1;
        current = above;
    }
}

/// A name in `folder` that something has: anything but a name the system
/// says is free.
pub(crate) fn taken_in(folder: &OwnedFd) -> impl Fn(&OsStr) -> bool + '_ {
    move |name| !matches!(status_in(folder, name), Err(Errno::NOENT))
}

/// The folder at `path`, open.
pub(crate) fn folder_at(path: &Path) -> Result<OwnedFd, Errno> {
    let flags = OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC;
    atomos_syscall::fs::open(path, flags, Mode::empty())
}

/// The folder `name` in `folder`, open, reached through no link.
pub(crate) fn folder_in(folder: &OwnedFd, name: &OsStr) -> Result<OwnedFd, Errno> {
    let flags = OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    atomos_syscall::fs::openat(folder, name, flags, Mode::empty())
}

/// What `name` in `folder` is, a link itself.
pub(crate) fn status_in(folder: &OwnedFd, name: &OsStr) -> Result<Stat, Errno> {
    atomos_syscall::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)
}

/// The folder `item`'s source is in, its name there, and the folder it
/// goes to, opened.
fn opened(item: &Item) -> Result<(OwnedFd, OsString, OwnedFd), Error> {
    let (parent, name) = parent_of(&item.source)?;
    let folder = folder_at(&item.folder).map_err(reading(&item.folder))?;
    Ok((parent, name, folder))
}

/// The folder `path` is in, open, and its name there.
///
/// # Errors
///
/// [`Error::Unnamed`] where `path` names no file in a folder, and what the
/// system said of the folder.
pub(crate) fn parent_of(path: &Path) -> Result<(OwnedFd, OsString), Error> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Error::Unnamed {
            path: path.to_owned(),
        });
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let folder = folder_at(parent).map_err(reading(parent))?;
    Ok((folder, name.to_owned()))
}

/// The names in `folder`, at `path`, but `.` and `..`, in their order.
///
/// # Errors
///
/// [`Error::TooMany`] for more than `bounds` take, and what the system
/// said.
pub(crate) fn names_in(
    folder: &OwnedFd,
    path: &Path,
    bounds: &Bounds,
) -> Result<Vec<OsString>, Error> {
    let mut names = Vec::new();
    for entry in Dir::read_from(folder).map_err(reading(path))? {
        let entry = entry.map_err(reading(path))?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name != "." && name != ".." {
            names.push(name.to_owned());
            within(names.len(), bounds.items, || Error::TooMany {
                path: path.to_owned(),
                limit: bounds.items,
            })?;
        }
    }
    names.sort();
    Ok(names)
}

/// Removes `name` in `folder`, at `path`, a folder with everything in it,
/// each name reached through no link; `own` where it is a copy of this
/// process's, whose folders are made writable for their owner first, as a
/// copy of a read-only folder is.
///
/// # Errors
///
/// [`Error::Cancelled`] once `cancel` is set, [`Error::TooDeep`] and
/// [`Error::TooMany`] past `bounds`, and what the system said.
pub(crate) fn removed(
    folder: &OwnedFd,
    name: &OsStr,
    path: &Path,
    bounds: &Bounds,
    cancel: &AtomicBool,
    own: bool,
) -> Result<(), Error> {
    removed_below(&Place { folder, name, path }, bounds, cancel, own, 0)
}

/// [`removed`], `depth` folders below what was named.
fn removed_below(
    place: &Place<'_>,
    bounds: &Bounds,
    cancel: &AtomicBool,
    own: bool,
    depth: usize,
) -> Result<(), Error> {
    cancelled(cancel)?;
    within(depth, bounds.depth, || Error::TooDeep {
        path: place.path.to_owned(),
        limit: bounds.depth,
    })?;
    let status = status_in(place.folder, place.name).map_err(removing(place.path))?;
    let mut flags = AtFlags::empty();
    if FileType::from_raw_mode(status.st_mode) == FileType::Directory {
        let inner = folder_in(place.folder, place.name).map_err(removing(place.path))?;
        if own {
            #[expect(
                clippy::disallowed_methods,
                reason = "a folder of the person's own is made writable at 0700, so that what is \
                          in it can be removed"
            )]
            let writable = Permissions::from_mode(0o700);
            File::from(atomos_syscall::io::dup(&inner).map_err(removing(place.path))?)
                .set_permissions(writable)
                .map_err(removing(place.path))?;
        }
        for name in names_in(&inner, place.path, bounds)? {
            let path = place.path.join(&name);
            removed_below(
                &Place {
                    folder: &inner,
                    name: &name,
                    path: &path,
                },
                bounds,
                cancel,
                own,
                depth + 1,
            )?;
        }
        flags = AtFlags::REMOVEDIR;
    }
    atomos_syscall::fs::unlinkat(place.folder, place.name, flags).map_err(removing(place.path))
}

/// Removes from the source of a move what its copy took of `place`, as
/// `held` says (the module's words): a file or a link where its name still
/// holds it unchanged, a folder once what was taken of it is gone and
/// nothing else is in it, each name reached through no link. What stays is
/// added to `left`: a file or a link changed and a folder replaced since,
/// and what came into a folder after it was read; a device, a pipe or a
/// socket was said when it was skipped.
///
/// # Errors
///
/// [`Error::TooMany`] for a folder holding more than `bounds` take, and
/// what the system said.
fn removed_moved(
    place: &Place<'_>,
    held: &Held,
    bounds: &Bounds,
    left: &mut Vec<PathBuf>,
) -> Result<(), Error> {
    let (version, taken) = match held {
        Held::Data(version) => (version, None),
        Held::Folder(version, taken) => (version, Some(taken)),
        Held::Skipped => return Ok(()),
    };
    let status = status_in(place.folder, place.name).map_err(removing(place.path))?;
    let Some(taken) = taken else {
        if Version::of(&status) == *version {
            return atomos_syscall::fs::unlinkat(place.folder, place.name, AtFlags::empty())
                .map_err(removing(place.path));
        }
        left.push(place.path.to_owned());
        return Ok(());
    };
    if !version.same_file(&status) {
        left.push(place.path.to_owned());
        return Ok(());
    }
    let inner = folder_in(place.folder, place.name).map_err(removing(place.path))?;
    for each in taken {
        let path = place.path.join(&each.name);
        let child = Place {
            folder: &inner,
            name: &each.name,
            path: &path,
        };
        removed_moved(&child, &each.held, bounds, left)?;
    }
    match atomos_syscall::fs::unlinkat(place.folder, place.name, AtFlags::REMOVEDIR) {
        Ok(()) => Ok(()),
        // Holding what was left or came in after it was read, it stays.
        Err(Errno::NOTEMPTY | Errno::EXIST) => {
            for name in names_in(&inner, place.path, bounds)? {
                if taken.binary_search_by(|each| each.name.cmp(&name)).is_err() {
                    left.push(place.path.join(name));
                }
            }
            Ok(())
        }
        Err(error) => Err(removing(place.path)(error)),
    }
}

/// Renames `from` in `from_folder` to `to` in `to_folder`, never over what
/// is at `to`.
///
/// A file system that knows no `RENAME_NOREPLACE` -- NFS, a FUSE file
/// system without `rename2` -- refuses the flag with `EINVAL`: it is asked
/// whether the name is free, then renamed to it, what appears at the name
/// between the two replaced, the one race left where the file system offers
/// no means to close it.
///
/// # Errors
///
/// What the system said: [`Errno::EXIST`] where `to` is taken.
pub(crate) fn renamed_without_replacing(
    from_folder: &OwnedFd,
    from: &OsStr,
    to_folder: &OwnedFd,
    to: &OsStr,
) -> Result<(), Errno> {
    without_replacing(
        |flags| atomos_syscall::fs::renameat_with(from_folder, from, to_folder, to, flags),
        || matches!(status_in(to_folder, to), Err(Errno::NOENT)),
    )
}

/// [`renamed_without_replacing`], renamed by `rename`, the name's being
/// free asked of `free`.
fn without_replacing(
    rename: impl Fn(RenameFlags) -> Result<(), Errno>,
    free: impl FnOnce() -> bool,
) -> Result<(), Errno> {
    match rename(RenameFlags::NOREPLACE) {
        Err(Errno::INVAL) if free() => rename(RenameFlags::empty()),
        Err(Errno::INVAL) => Err(Errno::EXIST),
        renamed => renamed,
    }
}

/// Has `folder` write its entries to the disk: what a rename or a new name
/// in it changed.
pub(crate) fn synced(folder: &OwnedFd) -> Result<(), io::Error> {
    File::from(atomos_syscall::io::dup(folder)?).sync_all()
}

/// What failed to be read at `path`.
pub(crate) fn reading<E: Into<io::Error>>(path: &Path) -> impl FnOnce(E) -> Error + '_ {
    move |source| Error::Read {
        path: path.to_owned(),
        source: source.into(),
    }
}

/// What failed to be written at `path`.
pub(crate) fn writing<E: Into<io::Error>>(path: &Path) -> impl FnOnce(E) -> Error + '_ {
    move |source| Error::Write {
        path: path.to_owned(),
        source: source.into(),
    }
}

/// What failed to be removed at `path`.
pub(crate) fn removing<E: Into<io::Error>>(path: &Path) -> impl FnOnce(E) -> Error + '_ {
    move |source| Error::Remove {
        path: path.to_owned(),
        source: source.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;

    use atomos_syscall::fs::RenameFlags;
    use atomos_syscall_process::Errno;

    use super::{
        Bounds, Error, Item, Naming, Place, Run, Staged, folder_at, renamed_into,
        renamed_without_replacing, without_replacing,
    };
    use crate::conflict::Appendix;

    /// A folder of the test's own holding a file of each name in `names`,
    /// its content its name, and the folder open.
    fn folder_of(names: &[&str]) -> (tempfile::TempDir, OwnedFd) {
        // The system's temporary folder: cargo sets CARGO_TARGET_TMPDIR for
        // integration tests only, and these trees hold a few bytes.
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for name in names {
            std::fs::write(folder.path().join(name), name)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let opened = folder_at(folder.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&std::io::Error::from(error))));
        (folder, opened)
    }

    /// A `taken` that says every name is free the first time it is asked,
    /// and tells the truth after: a name taken between the look and the
    /// rename.
    fn racing(folder: &Path) -> impl Fn(&OsStr) -> bool + '_ {
        let asked = Cell::new(false);
        move |name| asked.replace(true) && folder.join(name).exists()
    }

    #[test]
    fn a_name_taken_meanwhile_is_passed_for_the_next_free_one() {
        let (folder, opened) = folder_of(&["hidden", "a"]);
        let staged = Staged {
            folder: opened,
            folder_path: folder.path().to_owned(),
            temporary: OsString::from("hidden"),
            wanted: OsString::from("a"),
            naming: Naming::KeepBoth,
            is_folder: false,
            from: folder.path().join("from"),
            moved: None,
        };
        let named = staged
            .named(&Appendix::ENGLISH, &racing(folder.path()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(named, folder.path().join("a (2)"));
        assert_eq!(
            std::fs::read(folder.path().join("a")).ok(),
            Some(b"a".to_vec())
        );
        // Its hidden copy gone, the rename's own failure is said.
        let gone = staged.named(&Appendix::ENGLISH, &|_| false);
        assert!(matches!(gone, Err(Error::Write { .. })), "{gone:?}");
    }

    #[test]
    fn a_move_s_name_taken_meanwhile_is_passed_for_the_next_free_one() {
        let (folder, opened) = folder_of(&["source", "a"]);
        let item = Item {
            source: folder.path().join("source"),
            folder: folder.path().to_owned(),
            wanted: OsString::from("a"),
        };
        let from = Place {
            folder: &opened,
            name: OsStr::new("source"),
            path: &item.source,
        };
        let renamed = renamed_into(&from, &opened, &item, false, &racing(folder.path()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(renamed, Some(folder.path().join("a (2)")));
    }

    #[test]
    fn a_file_system_without_rename_noreplace_is_asked_whether_the_name_is_free() {
        let asked = Cell::new(Vec::new());
        let refusing = |flags: RenameFlags| {
            let mut seen = asked.take();
            seen.push(flags);
            asked.set(seen);
            if flags == RenameFlags::NOREPLACE {
                Err(Errno::INVAL)
            } else {
                Ok(())
            }
        };
        assert_eq!(without_replacing(refusing, || true), Ok(()));
        assert_eq!(
            asked.take(),
            vec![RenameFlags::NOREPLACE, RenameFlags::empty()]
        );
        assert_eq!(without_replacing(refusing, || false), Err(Errno::EXIST));
        assert_eq!(asked.take(), vec![RenameFlags::NOREPLACE]);
        // The kernel's own refusal runs the whole way down: a folder into
        // itself is EINVAL to the flag and to the plain rename alike.
        let (folder, opened) = folder_of(&[]);
        std::fs::create_dir(folder.path().join("d"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let inside = folder_at(&folder.path().join("d"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&std::io::Error::from(error))));
        let refused = renamed_without_replacing(&opened, OsStr::new("d"), &inside, OsStr::new("x"));
        assert_eq!(refused, Err(Errno::INVAL));
    }

    #[test]
    fn a_copy_checks_its_bounds_and_what_it_opened_as_it_goes() {
        let (folder, opened) = folder_of(&["a"]);
        std::fs::create_dir(folder.path().join("d"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let cancel = AtomicBool::new(false);
        let mut progress = |_: &super::Progress| {};
        let none = Bounds {
            depth: 10,
            items: 0,
        };
        let mut run = Run::new(&none, &cancel, &mut progress);
        let from_path = folder.path().join("a");
        let from = Place {
            folder: &opened,
            name: OsStr::new("a"),
            path: &from_path,
        };
        let to_path = folder.path().join("b");
        let to = Place {
            folder: &opened,
            name: OsStr::new("b"),
            path: &to_path,
        };
        // Grown past the bounds since it was counted.
        assert!(matches!(
            run.copied(&from, &to, 0),
            Err(Error::TooMany { limit: 0, .. })
        ));
        // Swapped for a folder since it was looked at.
        let bounds = Bounds::DEFAULT;
        let mut run = Run::new(&bounds, &cancel, &mut progress);
        let swapped_path = folder.path().join("d");
        let swapped = Place {
            folder: &opened,
            name: OsStr::new("d"),
            path: &swapped_path,
        };
        let other_path = folder.path().join("c");
        let other = Place {
            folder: &opened,
            name: OsStr::new("c"),
            path: &other_path,
        };
        let refused = run.copy_file(&swapped, &other);
        assert!(
            matches!(&refused, Err(Error::Read { source, .. }) if source.kind() == std::io::ErrorKind::InvalidInput)
        );
        // Each file's data synced on its own, as on FUSE.
        run.sync_each = true;
        let fresh_path = folder.path().join("e");
        let fresh = Place {
            folder: &opened,
            name: OsStr::new("e"),
            path: &fresh_path,
        };
        run.copy_file(&from, &fresh)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(std::fs::read(&fresh_path).ok(), Some(b"a".to_vec()));
    }

    #[test]
    fn data_is_copied_by_reading_where_the_kernel_cannot_copy_it() {
        let (folder, _) = folder_of(&["target"]);
        let cancel = AtomicBool::new(false);
        let mut progress = |_: &super::Progress| {};
        let bounds = Bounds::DEFAULT;
        let mut run = Run::new(&bounds, &cancel, &mut progress);
        // A pipe, which copy_file_range(2) refuses.
        let (reader, mut writer) =
            std::io::pipe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        writer
            .write_all(b"piped")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(writer);
        let source = File::from(OwnedFd::from(reader));
        let target = File::create(folder.path().join("target"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        run.copy_data(
            &source,
            &target,
            Path::new("pipe"),
            &folder.path().join("target"),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            std::fs::read(folder.path().join("target")).ok(),
            Some(b"piped".to_vec())
        );
        // A target open only for reading refuses the copy, and says so.
        let source = File::open(folder.path().join("target"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let read_only = File::open(folder.path().join("target"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = run.copy_data(&source, &read_only, Path::new("from"), Path::new("to"));
        assert!(matches!(refused, Err(Error::Write { .. })), "{refused:?}");
    }
}
