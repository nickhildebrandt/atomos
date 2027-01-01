// SPDX-License-Identifier: Apache-2.0

//! The freedesktop.org Trash Specification 1.0, the one way atomos puts a
//! file in the trash, lists the trash, and restores from it: Files, the
//! Trash portal and the Image Viewer's Save call it, without a toolkit.
//!
//! A person's trash ([`Trash`]) is the home trash, `$XDG_DATA_HOME/Trash`,
//! and a trash at the top directory of each other file system that keeps
//! one ([`directory::Directory`]): a file goes into the trash of its own
//! file system, as the specification's trash directories in top
//! directories keep it, so that no file is copied between disks -- the
//! home trash where the file is on the data directory's file
//! system; else the top directory's, found by walking up from the file
//! while the device stays the same, `$topdir/.Trash/$uid` or
//! `$topdir/.Trash-$uid` ([`directory::Directory::top`]); none on a file
//! system that is no person's disk ([`mounts::may_keep_trash`]), where a
//! file can only be deleted for good. One rule for every file system: a
//! removable disk, a second disk, a dataset of the home's. A listing shows
//! every trash it finds, as the specification asks.
//!
//! The information file is [`info::Info`]; a trash directory's work -- the
//! order of a put, the checks of a top directory's trash, the restore that
//! never replaces -- is [`directory`]'s. Deleting what a trash holds for
//! good is the caller's work on the file (Files' bounded removal through
//! no link), which ends with [`directory::Directory::forget`]: this crate
//! removes no tree.
//!
//! ## Example
//!
//! A file put in the person's trash, found in a listing, and restored to
//! its place:
//!
//! ```
//! use atomos_trash::Trash;
//!
//! let place = tempfile::tempdir()?;
//! let notes = place.path().join("notes.txt");
//! std::fs::write(&notes, "notes")?;
//! let table = std::path::Path::new(atomos_mounts::MOUNTINFO);
//! let trash = Trash::of_this_process(&place.path().join("data"), table);
//!
//! let deleted: jiff::civil::DateTime = "2026-12-27T12:00:00".parse()?;
//! let trashed = trash.put(&notes, &deleted)?;
//! assert!(!notes.exists());
//! let listed = trash.list(10)?;
//! assert_eq!(listed.entries[0].original.as_deref(), Some(notes.as_path()));
//!
//! assert_eq!(trashed.directory.restore(&trashed)?, notes);
//! assert_eq!(std::fs::read_to_string(&notes)?, "notes");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Why it is a crate of its own
//!
//! Three writers of the trash grew in three lanes -- Files' model, the
//! portal and the Image Viewer's Save plan -- with three rules for a file
//! on another file system (archreview-r45 F2-3). A leaf on the kernel's
//! interface alone, Apache-2.0, is what all three can link: the portal is
//! atomos's own and no GPL crate may be beneath it (CONTRIBUTING §11).

#![forbid(unsafe_code)]

pub mod directory;
pub mod info;
pub mod mounts;
mod names;

use std::os::fd::AsFd as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use atomos_mounts::Mount;
use atomos_syscall::fs::{AtFlags, CWD};
use jiff::civil::DateTime;

use crate::directory::{Directory, Entry, Kind, Making, Trashed};

/// The most names one trash directory's `files` is read for.
pub const MOST_ENTRIES: usize = 1_000_000;

/// The most names tried for one file in a trash before no free name is
/// found ([`Error::NoFreeName`]).
pub const ATTEMPTS: u64 = 10_000;

atomos_error::error! {
    /// Why the trash could not do what it was asked. What it says names the
    /// step and never a path: a path is a person's file, and the journal a
    /// caller says an error in keeps no person's file name (§12d); a caller
    /// that needs the path has it as the variant's field.
    #[derive(Debug)]
    pub enum Error {
        /// A path that is not absolute: where it was could not be said.
        #[error("a path that is not absolute")]
        Relative {
            /// The path.
            path: PathBuf,
        },
        /// A path that names no file in a folder.
        #[error("a path that names no file in a folder")]
        Unnamed {
            /// The path.
            path: PathBuf,
        },
        /// The file's file system keeps no trash: one of the system's own, or
        /// one whose top directory has no trash the person may have.
        #[error("the file's file system keeps no trash")]
        NoTrash {
            /// The file.
            path: PathBuf,
        },
        /// The file is on another file system than the trash it was to go in.
        #[error("the file is on another file system than the trash")]
        OtherFileSystem {
            /// The file.
            path: PathBuf,
        },
        /// A trash directory that fails the specification's checks: a link, no
        /// directory, a shared `.Trash` without its sticky bit, or a top
        /// directory's trash of another's; or a folder on a top directory's
        /// way to a place restored that is a link or no folder.
        #[error(
            "could not {step}: a folder on its way is a link, no folder, or no trash the person may use"
        )]
        Unusable {
            /// What the trash was to do.
            step: Step,
            /// The directory.
            path: PathBuf,
        },
        /// Something is at the place a file would be restored to.
        #[error("something is at the place a file is restored to, and nothing is restored over it")]
        Occupied {
            /// The place.
            path: PathBuf,
        },
        /// A name that is no name in the trash.
        #[error("a name that is not in the trash")]
        NotInTrash {
            /// The path.
            path: PathBuf,
        },
        /// An entry whose information does not say where it was.
        #[error("an entry of the trash has no information that says where it was")]
        NoInfo {
            /// The entry's path in the trash.
            path: PathBuf,
        },
        /// What is in the trash under a record's name is no longer what the
        /// record put there: its information is gone, does not read, or says
        /// another place or deletion date.
        #[error(
            "an entry of the trash is no longer what was put there: its information is gone or says another place or time"
        )]
        Replaced {
            /// The entry's path in the trash.
            path: PathBuf,
        },
        /// No free name was found in the trash.
        #[error("no free name was found in the trash")]
        NoFreeName {
            /// The file.
            path: PathBuf,
        },
        /// A trash's `files` holds more than [`MOST_ENTRIES`] names.
        #[error("a trash holds more than {MOST_ENTRIES} names")]
        TooMany {
            /// What the trash was to do.
            step: Step,
            /// The trash's `files`.
            path: PathBuf,
        },
        /// The system refused what the trash did.
        #[error("could not {step}")]
        Io {
            /// What the trash did.
            step: Step,
            /// Where.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
    }
}

/// What the trash did when it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Put a file in.
    Put,
    /// Restored a file.
    Restore,
    /// Listed what it holds.
    List,
    /// Deleted from it for good.
    Delete,
}

impl std::fmt::Display for Step {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Put => "put in the trash",
            Self::Restore => "restore from the trash",
            Self::List => "list the trash",
            Self::Delete => "delete from the trash",
        })
    }
}

/// What a person's trash holds, in the order of its directories -- the
/// home trash first -- and of the names in each.
#[derive(Debug, Default)]
pub struct Contents {
    /// The first entries, as many as were asked for.
    pub entries: Vec<Entry>,
    /// Whether there are more.
    pub truncated: bool,
    /// Why the trash of another file system could not be listed: each is
    /// passed over, and the rest listed, for the caller to say.
    pub unlisted: Vec<Error>,
}

/// A person's trash: the home trash and the top directories' of the other
/// file systems mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trash {
    /// The home trash.
    home: Directory,
    /// The person's user ID.
    uid: u32,
    /// The mount table read for the file systems mounted.
    table: PathBuf,
}

impl Trash {
    /// The trash of the person this process runs as, `data_home` their data
    /// directory, the file systems mounted read from the mount table at
    /// `table` -- the process's own, `/proc/self/mountinfo`, but in a test.
    #[must_use]
    pub fn of_this_process(data_home: &Path, table: &Path) -> Self {
        Self::new(data_home, atomos_syscall::process::getuid().as_raw(), table)
    }

    /// The trash of the person `uid`, `data_home` their data directory, the
    /// file systems mounted read from the mount table at `table`.
    #[must_use]
    pub fn new(data_home: &Path, uid: u32, table: &Path) -> Self {
        Self {
            home: Directory::home(data_home, uid),
            uid,
            table: table.to_owned(),
        }
    }

    /// The home trash.
    #[must_use]
    pub fn home(&self) -> &Directory {
        &self.home
    }

    /// The trash a file at the absolute `path`, on the device `device`,
    /// goes into: the home trash where the data directory is on that
    /// device, else its top directory's, made where it is not there.
    ///
    /// # Errors
    ///
    /// [`Error::NoTrash`] where its file system keeps none, and what the
    /// system said of the data directory or of the file's folder.
    pub fn for_file(&self, path: &Path, device: u64) -> Result<Directory, Error> {
        let data_home = self.home.top_directory();
        let home = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(directory::PRIVATE)
            .create(data_home)
            .and_then(|()| std::fs::metadata(data_home))
            .map_err(|source| Error::Io {
                step: Step::Put,
                path: data_home.to_owned(),
                source,
            })?;
        if home.dev() == device {
            return Ok(self.home.clone());
        }
        let top = top_directory(path, device)?;
        let no_trash = || Error::NoTrash {
            path: path.to_owned(),
        };
        if !self.keeps_trash(&top) {
            return Err(no_trash());
        }
        Directory::top(&top, self.uid, Making::Made).ok_or_else(no_trash)
    }

    /// Whether the trash takes the file at the absolute `path`, a link not
    /// followed, as far as [`Trash::put`] tells it without making
    /// anything: whether it lies on the data directory's file system --
    /// asked of the nearest folder there is where the data directory is
    /// not made yet -- or on one whose top directory keeps a trash. A path
    /// that is not absolute or cannot be read is not taken.
    #[must_use]
    pub fn takes(&self, path: &Path) -> bool {
        let Some(status) = path
            .is_absolute()
            .then(|| std::fs::symlink_metadata(path).ok())
            .flatten()
        else {
            return false;
        };
        let home = self
            .home
            .top_directory()
            .ancestors()
            .find_map(|folder| std::fs::metadata(folder).ok());
        home.is_some_and(|home| home.dev() == status.dev())
            || top_directory(path, status.dev()).is_ok_and(|top| self.keeps_trash(&top))
    }

    /// Puts the file at the absolute `path` in the trash of its own file
    /// system, `deleted` the local time its information says.
    ///
    /// # Errors
    ///
    /// [`Error::Relative`], [`Error::Unnamed`], [`Error::NoTrash`],
    /// [`Error::NoFreeName`], and what the system said.
    pub fn put(&self, path: &Path, deleted: &DateTime) -> Result<Trashed, Error> {
        let (path, folder, name) = directory::open_containing_folder(path, Step::Put)?;
        let status = atomos_syscall::fs::statat(&folder, &name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| Error::Io {
                step: Step::Put,
                path: path.clone(),
                source: errno.into(),
            })?;
        let directory = self.for_file(&path, status.st_dev)?;
        directory.put_at(folder.as_fd(), &name, &path, deleted)
    }

    /// The trash directories there are: the home trash, and every trash of
    /// each other file system mounted that keeps one -- `.Trash/$uid` and
    /// `.Trash-$uid` both, where both are there -- none made. A place
    /// mounted over is the mount on top's; a mount table that cannot be
    /// read lists the home trash alone.
    #[must_use]
    pub fn directories(&self) -> Vec<Directory> {
        let mut directories = vec![self.home.clone()];
        let mounts = atomos_mounts::table_at(&self.table).unwrap_or_default();
        let mut seen: Vec<&Mount> = Vec::new();
        for mount in mounts.iter().rev() {
            if seen.iter().all(|top| top.point != mount.point) {
                seen.push(mount);
            }
        }
        seen.reverse();
        for mount in seen {
            if mounts::may_keep_trash(mount) {
                directories.extend(Directory::found(&mount.point, self.uid));
            }
        }
        directories
    }

    /// Whether the file system mounted at `top` keeps a trash: the last
    /// mount there in the mount table, which is on top, by
    /// [`mounts::may_keep_trash`]; none where the table cannot be read.
    fn keeps_trash(&self, top: &Path) -> bool {
        atomos_mounts::table_at(&self.table)
            .ok()
            .and_then(|mounts| mounts.into_iter().rev().find(|mount| mount.point == top))
            .is_some_and(|mount| mounts::may_keep_trash(&mount))
    }

    /// The first `bounds` things in the person's trash: the home trash's
    /// by their names, then each top directory's. A top directory's trash
    /// that cannot be listed is passed over and said in
    /// [`Contents::unlisted`].
    ///
    /// # Errors
    ///
    /// What [`Directory::list`] says of the home trash.
    pub fn list(&self, bounds: usize) -> Result<Contents, Error> {
        let mut contents = Contents::default();
        for directory in self.directories() {
            let room = bounds - contents.entries.len();
            let (entries, truncated) = match directory.list(room) {
                Ok(listed) => listed,
                Err(error) if directory.kind() != Kind::Home => {
                    contents.unlisted.push(error);
                    continue;
                }
                Err(error) => return Err(error),
            };
            contents.entries.extend(entries);
            if truncated {
                contents.truncated = true;
                break;
            }
        }
        Ok(contents)
    }
}

/// The top directory of the file at `path` on `device` -- the
/// specification's "directory where a file system is mounted" -- the
/// highest folder above it on the same device, walked up to from the
/// folder's path with its links resolved; a folder whose parent cannot be
/// looked at ends the walk, a top directory as far as can be told.
///
/// # Errors
///
/// What the system said of the file's folder.
fn top_directory(path: &Path, device: u64) -> Result<PathBuf, Error> {
    // The folder's own path, its links resolved: a folder of the home that
    // is a link to another disk is that disk's.
    let folder = path.parent().unwrap_or(path);
    let mut top = std::fs::canonicalize(folder).map_err(|source| Error::Io {
        step: Step::Put,
        path: folder.to_owned(),
        source,
    })?;
    while let Some(above) = top.parent() {
        match atomos_syscall::fs::statat(CWD, above, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(status) if status.st_dev == device => top = above.to_owned(),
            _ => break,
        }
    }
    Ok(top)
}
