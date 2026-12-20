// SPDX-License-Identifier: GPL-3.0-or-later

//! The folder an archive is extracted into, written only beneath itself.
//!
//! Every file, folder and link is made by a system call on one name inside
//! a folder already open: the folder is reached from the destination one
//! component at a time with `openat2(2)` under `RESOLVE_BENEATH`,
//! `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_MAGICLINKS`, and the name is made
//! there with `mkdirat`, `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`,
//! `symlinkat` or `linkat`. A symbolic link in the destination -- one the
//! archive made a moment ago, or one that was there before -- is therefore
//! never followed, and no name can reach a file outside.
//!
//! Upstream checked names against links it had made in the same run
//! (`src/fr-archive-libarchive.c`, `_g_file_is_symlink_to_external`), and so
//! followed a link that was already in the destination (GNOME issue 326,
//! CVE-2020-11736 and CVE-2020-36314 are the same family). A file is made
//! with the archive's permission bits under the person's umask, never with
//! set-user-ID, set-group-ID or sticky bits, and always readable and
//! writable by its owner.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, Timestamps};
use atomos_syscall::time::Timespec;

use crate::error::Error;
use crate::path::EntryPath;

/// How every folder on the way to a name is opened: beneath the
/// destination, through no link.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// The permission bits an extracted file may have: no set-user-ID,
/// set-group-ID or sticky bit.
const PERMISSIONS: u32 = 0o777;

/// What every extracted file keeps whatever its archive says: its owner may
/// read and write it.
const OWNER_FILE: u32 = 0o600;

/// What is at a name in the destination already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Existing {
    /// Whether it is a folder.
    pub folder: bool,
    /// When it was modified, in seconds since the epoch.
    pub modified: i64,
}

/// What a name beneath the destination is, found through no link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file: the one kind another program may be handed.
    File,
    /// A folder.
    Folder,
    /// A symbolic link, itself, whatever it names.
    Link,
    /// A device, a pipe or a socket.
    Special,
}

/// The folder an archive is extracted into, open.
#[derive(Debug)]
pub struct Destination {
    /// The folder.
    root: OwnedFd,
    /// Its path, for what is said of it.
    path: PathBuf,
}

impl Destination {
    /// Opens the folder at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::Open`] where it cannot be opened as a folder.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let root = atomos_syscall::fs::open(
            path,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| Error::Open {
            path: path.to_owned(),
            source: error.into(),
        })?;
        Ok(Self {
            root,
            path: path.to_owned(),
        })
    }

    /// The path a name in the destination has, for what is said of it.
    #[must_use]
    pub fn path_of(&self, name: &EntryPath) -> PathBuf {
        self.path.join(OsStr::from_bytes(name.as_bytes()))
    }

    /// The bytes free for the person in the destination's file system;
    /// nothing where it does not say.
    #[must_use]
    pub fn available(&self) -> Option<u64> {
        atomos_syscall::fs::fstatvfs(&self.root)
            .ok()
            .map(|statistics| statistics.f_bavail.saturating_mul(statistics.f_frsize))
    }

    /// The folder `path` lies in, open: each component reached beneath the
    /// destination and through no link, and made where it is missing and
    /// `make` says so.
    fn folder_of(&self, path: &EntryPath, make: bool) -> io::Result<OwnedFd> {
        let mut folder = atomos_syscall::io::dup(&self.root)?;
        let parent = path.parent();
        for component in parent.components() {
            folder = match open_folder(&folder, component) {
                Err(error) if make && error == atomos_syscall::Errno::NOENT => {
                    match atomos_syscall::fs::mkdirat(
                        &folder,
                        component,
                        Mode::from_raw_mode(0o777),
                    ) {
                        Ok(()) | Err(atomos_syscall::Errno::EXIST) => {}
                        Err(error) => return Err(error.into()),
                    }
                    open_folder(&folder, component)?
                }
                opened => opened?,
            };
        }
        Ok(folder)
    }

    /// What is at `path` already, through no link; nothing where nothing
    /// is, or where a folder on the way is not.
    ///
    /// # Errors
    ///
    /// What the system says where it cannot look.
    pub fn existing(&self, path: &EntryPath) -> io::Result<Option<Existing>> {
        let folder = match self.folder_of(path, false) {
            Ok(folder) => folder,
            Err(error) if missing(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        match atomos_syscall::fs::statat(&folder, path.last(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(status) => Ok(Some(Existing {
                folder: FileType::from_raw_mode(status.st_mode) == FileType::Directory,
                modified: status.st_mtime,
            })),
            Err(atomos_syscall::Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Makes the folder `path` and the folders on the way, where they are
    /// missing, each as mkdir(1) makes one: every permission bit the umask
    /// leaves, whatever the archive says of the folder.
    ///
    /// # Errors
    ///
    /// What the system says, `NotADirectory` among it where a file or a
    /// link is in the way.
    pub fn folder(&self, path: &EntryPath) -> io::Result<()> {
        let folder = self.folder_of(path, true)?;
        let mode = Mode::from_raw_mode(PERMISSIONS);
        match atomos_syscall::fs::mkdirat(&folder, path.last(), mode) {
            Ok(()) => Ok(()),
            Err(atomos_syscall::Errno::EXIST) => open_folder(&folder, path.last())
                .map(drop)
                .map_err(Into::into),
            Err(error) => Err(error.into()),
        }
    }

    /// Makes the file `path`, with the permission bits `mode` under the
    /// umask, and opens it for writing; where `replace`, what was there
    /// first is removed, a folder never.
    ///
    /// # Errors
    ///
    /// What the system says, `AlreadyExists` among it where something is
    /// there and `replace` is false.
    pub fn file(&self, path: &EntryPath, mode: u32, replace: bool) -> io::Result<File> {
        let folder = self.folder_of(path, true)?;
        if replace {
            removed(&folder, path.last())?;
        }
        let mode = Mode::from_raw_mode((mode & PERMISSIONS) | OWNER_FILE);
        let file = atomos_syscall::fs::openat(
            &folder,
            path.last(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )?;
        Ok(File::from(file))
    }

    /// Makes `path` a symbolic link to `target`, written as the archive
    /// wrote it: it is never followed here.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn link(&self, path: &EntryPath, target: &[u8], replace: bool) -> io::Result<()> {
        let folder = self.folder_of(path, true)?;
        if replace {
            removed(&folder, path.last())?;
        }
        atomos_syscall::fs::symlinkat(target, &folder, path.last())?;
        Ok(())
    }

    /// Makes `path` a hard link to `existing`, a file already extracted:
    /// both reached beneath the destination, and `existing` never through a
    /// link.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn hard_link(
        &self,
        path: &EntryPath,
        existing: &EntryPath,
        replace: bool,
    ) -> io::Result<()> {
        let from = self.folder_of(existing, false)?;
        let status = atomos_syscall::fs::statat(&from, existing.last(), AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let folder = self.folder_of(path, true)?;
        if replace {
            removed(&folder, path.last())?;
        }
        atomos_syscall::fs::linkat(
            &from,
            existing.last(),
            &folder,
            path.last(),
            AtFlags::empty(),
        )?;
        Ok(())
    }

    /// What is at `path`, found through no link: every folder on the way
    /// opened beneath the destination under `RESOLVE_NO_SYMLINKS`, the name
    /// itself opened with `O_PATH | O_NOFOLLOW` -- so that a link is opened
    /// as the link, never as what it names -- and told by that descriptor's
    /// own status. What is handed to another program is held to
    /// [`Kind::File`] this way first: a member that is a link to a file
    /// outside the archive is never opened in its place.
    ///
    /// # Errors
    ///
    /// What the system says: `NotFound` where nothing is at `path`, a
    /// folder on the way missing, a link or no folder among them.
    pub fn kind(&self, path: &EntryPath) -> io::Result<Kind> {
        let folder = self.folder_of(path, false)?;
        let opened = atomos_syscall::fs::openat2(
            &folder,
            path.last(),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )?;
        let status = atomos_syscall::fs::fstat(&opened)?;
        Ok(match FileType::from_raw_mode(status.st_mode) {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Folder,
            FileType::Symlink => Kind::Link,
            _ => Kind::Special,
        })
    }

    /// Removes the file `path`, which extraction left half-written.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn remove(&self, path: &EntryPath) -> io::Result<()> {
        let folder = self.folder_of(path, false)?;
        removed(&folder, path.last())
    }

    /// Sets when `path` was modified, a link's own time where it is one.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn touch(&self, path: &EntryPath, modified: i64) -> io::Result<()> {
        let folder = self.folder_of(path, false)?;
        let time = Timespec {
            tv_sec: modified,
            tv_nsec: 0,
        };
        let times = Timestamps {
            last_access: time,
            last_modification: time,
        };
        atomos_syscall::fs::utimensat(&folder, path.last(), &times, AtFlags::SYMLINK_NOFOLLOW)?;
        Ok(())
    }
}

/// The folder `name` in `folder`, open, reached through no link.
fn open_folder(folder: &OwnedFd, name: &[u8]) -> Result<OwnedFd, atomos_syscall::Errno> {
    atomos_syscall::fs::openat2(
        folder,
        name,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE,
    )
}

/// Removes what is at `name` in `folder` unless it is a folder; nothing
/// where nothing is.
fn removed(folder: &OwnedFd, name: &[u8]) -> io::Result<()> {
    match atomos_syscall::fs::unlinkat(folder, name, AtFlags::empty()) {
        Ok(()) | Err(atomos_syscall::Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Whether an error says that a name, or a folder on its way, is missing
/// or is no folder.
fn missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    ) || error.raw_os_error() == Some(atomos_syscall::Errno::LOOP.raw_os_error())
}
