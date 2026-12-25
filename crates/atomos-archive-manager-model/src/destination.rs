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
//!
//! A file is written under a hidden name in the folder it goes to
//! (`.atomos-extract-<token>-<n>.partial`, its folder recorded in the
//! control's [`Register`] before) and takes its own name by a rename only
//! once it is whole ([`Staged`], [`Batch`]): an extraction stopped, failed,
//! killed or cut off by a full disk never leaves a truncated file under a
//! name that looks complete, and a file it replaces stays until the new
//! one takes its place -- the new file's data on the disk first, the
//! folder's record of the rename after -- so that no moment holds neither,
//! a power loss included. A link that replaces something is made the same
//! way. The hidden name is in the file's own folder, not in a folder of its
//! own, so that the rename never crosses into another file system.

use std::collections::{HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags, Timestamps};
use atomos_syscall::time::Timespec;

use crate::error::Error;
use crate::path::EntryPath;
use crate::register::{self, Partial, Register};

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

/// How many hidden names a file is tried under before the extraction
/// gives up: each is the process's and new, so a second is already rare.
const TRIES: u32 = 16;

/// How many files a [`Batch`] holds before it gives them their names.
const BATCH_FILES: usize = 256;

/// How many bytes a [`Batch`] holds before it gives its files their names:
/// what one sync waits for at most, beyond one file larger.
const BATCH_BYTES: u64 = 256 << 20;

/// The magic number of a FUSE file system (statfs(2)), whose `syncfs(2)`
/// does nothing unless its server says it can (`FUSE_SYNCFS`, virtiofs
/// alone so far): each file's data is synced on its own there.
const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

/// A file being extracted under a hidden name in its folder: once whole,
/// it is [added](Batch::add) to a batch, which gives it its own name;
/// dropped before, it is removed.
#[derive(Debug)]
pub struct Staged<'a> {
    /// The file, open for writing.
    file: File,
    /// The folder it is in, opened before the file was made.
    folder: OwnedFd,
    /// Its hidden name.
    hidden: Vec<u8>,
    /// Where it goes.
    path: EntryPath,
    /// Whether it replaces what is at its name.
    replace: bool,
    /// Whether a batch has it.
    handed: bool,
    /// The register its folder is recorded in.
    register: Option<&'a Register>,
}

impl Staged<'_> {
    /// The file, to write.
    pub fn file(&mut self) -> &mut File {
        &mut self.file
    }
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if !self.handed && removed(&self.folder, &self.hidden).is_err() {
            kept(self.register);
        }
    }
}

/// Keeps the mark of `register` for the next start to sweep: a hidden file
/// it names could not be removed.
fn kept(register: Option<&Register>) {
    if let Some(register) = register {
        register.keep();
    }
}

/// Why the files of a batch did not all take their names: the file it
/// stopped at, and what the system said.
#[derive(Debug)]
pub struct Unpublished {
    /// The file.
    pub path: EntryPath,
    /// What the system said.
    pub source: io::Error,
}

/// Files written whole under hidden names, and links made under hidden
/// names to replace something, waiting to take their own names. One
/// `syncfs(2)` a file system the batch is on puts every file's data on the
/// disk; then each is renamed in the order it was added -- one that
/// replaces nothing by a rename that never replaces what appeared at its
/// name meanwhile -- and each folder's names synced once after. A sync a
/// file would wait for the disk once a file: 5,000 files of 2 KiB took 76
/// seconds so on the btrfs this was measured on, 1.9 in batches of 256,
/// 0.27 with no sync at all. Dropped, it removes the hidden files of those
/// that did not take their names.
#[derive(Debug)]
pub struct Batch<'a> {
    /// The destination its files go to.
    destination: &'a Destination,
    /// The register their folders are recorded in.
    register: Option<&'a Register>,
    /// Its files, in the order they were added.
    waiting: VecDeque<Waiting>,
    /// The bytes they hold.
    bytes: u64,
    /// The file systems its files were written on.
    devices: Vec<Device>,
}

/// A file system a batch's files were written on.
#[derive(Debug)]
struct Device {
    /// Its number.
    id: u64,
    /// A folder on it, opened before the first file on it was made:
    /// `syncfs(2)` says the errors of writing back since its descriptor was
    /// opened, and those of no time before.
    folder: OwnedFd,
    /// Whether it is FUSE.
    fuse: bool,
}

/// A file or a link of a batch, whole under its hidden name.
#[derive(Debug)]
struct Waiting {
    /// Where it goes.
    path: EntryPath,
    /// Its hidden name.
    hidden: Vec<u8>,
    /// Whether it replaces what is at its name.
    replace: bool,
}

impl Batch<'_> {
    /// Adds `staged`, written whole, and gives every file its name once the
    /// batch is full.
    ///
    /// # Errors
    ///
    /// [`Unpublished`] where its file system could not be told or its data
    /// synced, or where the batch was full and a file could not take its
    /// name; the hidden files of those that did not are removed when the
    /// batch is dropped.
    pub fn add(&mut self, mut staged: Staged<'_>) -> Result<(), Unpublished> {
        let failed = unpublished(&staged.path);
        if self.device(&staged.folder).map_err(&failed)? {
            staged.file.sync_data().map_err(&failed)?;
        }
        let size = staged.file.metadata().map_err(&failed)?.len();
        staged.handed = true;
        let hidden = std::mem::take(&mut staged.hidden);
        self.queued(staged.path.clone(), hidden, staged.replace, size)
    }

    /// Makes `path` a symbolic link to `target`, written as the archive
    /// wrote it: it is never followed here. One that replaces something is
    /// made under a hidden name, its folder recorded in the register first,
    /// and takes its name with the batch.
    ///
    /// # Errors
    ///
    /// [`Unpublished`] with what the system says.
    pub fn link(
        &mut self,
        path: &EntryPath,
        target: &[u8],
        replace: bool,
    ) -> Result<(), Unpublished> {
        let failed = unpublished(path);
        let folder = self.destination.folder_of(path, true).map_err(&failed)?;
        if !replace {
            return atomos_syscall::fs::symlinkat(target, &folder, path.last())
                .map_err(io::Error::from)
                .map_err(&failed);
        }
        let token = self.destination.token(path, self.register);
        let (hidden, ()) = hidden(&token, |name| {
            atomos_syscall::fs::symlinkat(target, &folder, name)
        })
        .map_err(&failed)?;
        self.queued(path.clone(), hidden, true, 0)
    }

    /// Makes `path` a hard link to `existing`, a file already extracted and
    /// named: both reached beneath the destination, and `existing` never
    /// through a link. One that replaces something is made under a hidden
    /// name, its folder recorded in the register first, and takes its name
    /// with the batch.
    ///
    /// # Errors
    ///
    /// [`Unpublished`] with what the system says: `InvalidInput` where
    /// `existing` is no regular file.
    pub fn hard_link(
        &mut self,
        path: &EntryPath,
        existing: &EntryPath,
        replace: bool,
    ) -> Result<(), Unpublished> {
        let failed = unpublished(path);
        let from = self
            .destination
            .folder_of(existing, false)
            .map_err(&failed)?;
        let status = atomos_syscall::fs::statat(&from, existing.last(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(io::Error::from)
            .map_err(&failed)?;
        if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
            return Err(failed(io::ErrorKind::InvalidInput.into()));
        }
        let folder = self.destination.folder_of(path, true).map_err(&failed)?;
        if !replace {
            return atomos_syscall::fs::linkat(
                &from,
                existing.last(),
                &folder,
                path.last(),
                AtFlags::empty(),
            )
            .map_err(io::Error::from)
            .map_err(&failed);
        }
        let token = self.destination.token(path, self.register);
        let (hidden, ()) = hidden(&token, |name| {
            atomos_syscall::fs::linkat(&from, existing.last(), &folder, name, AtFlags::empty())
        })
        .map_err(&failed)?;
        self.queued(path.clone(), hidden, true, 0)
    }

    /// Gives every file of the batch its name (the type's words).
    ///
    /// # Errors
    ///
    /// [`Unpublished`] where a file could not take its name, or the data
    /// or a folder could not be synced.
    pub fn publish(&mut self) -> Result<(), Unpublished> {
        let Some(first) = self.waiting.front().map(|waiting| waiting.path.clone()) else {
            return Ok(());
        };
        for device in &self.devices {
            atomos_syscall::fs::syncfs(&device.folder)
                .map_err(io::Error::from)
                .map_err(unpublished(&first))?;
        }
        let destination = self.destination;
        let mut parents = HashSet::new();
        let mut folders = Vec::new();
        let mut current: Option<(EntryPath, OwnedFd)> = None;
        while let Some(waiting) = self.waiting.front() {
            let parent = waiting.path.parent();
            let folder = match current.take() {
                Some((at, folder)) if at == parent => folder,
                _ => destination
                    .folder_of(&waiting.path, false)
                    .map_err(unpublished(&waiting.path))?,
            };
            named(
                &folder,
                &waiting.hidden,
                waiting.path.last(),
                waiting.replace,
            )
            .map_err(unpublished(&waiting.path))?;
            if parents.insert(parent.clone()) {
                folders.push(waiting.path.clone());
            }
            current = Some((parent, folder));
            self.waiting.pop_front();
        }
        for path in &folders {
            destination
                .folder_of(path, false)
                .and_then(|folder| synced(&folder))
                .map_err(unpublished(path))?;
        }
        self.bytes = 0;
        Ok(())
    }

    /// Whether the file system `folder` is on is FUSE: told, and a
    /// descriptor of `folder` kept to sync it, the first time a file of the
    /// batch is on it.
    fn device(&mut self, folder: &OwnedFd) -> Result<bool, io::Error> {
        let id = atomos_syscall::fs::fstat(folder)?.st_dev;
        if let Some(device) = self.devices.iter().find(|device| device.id == id) {
            return Ok(device.fuse);
        }
        let fuse = atomos_syscall::fs::fstatfs(folder)?.f_type == FUSE_SUPER_MAGIC;
        self.devices.push(Device {
            id,
            folder: atomos_syscall::io::dup(folder)?,
            fuse,
        });
        Ok(fuse)
    }

    /// Queues the file or link of `bytes` whole under `hidden`, to go to
    /// `path`, and gives every one its name once the batch is full.
    fn queued(
        &mut self,
        path: EntryPath,
        hidden: Vec<u8>,
        replace: bool,
        bytes: u64,
    ) -> Result<(), Unpublished> {
        self.waiting.push_back(Waiting {
            path,
            hidden,
            replace,
        });
        self.bytes = self.bytes.saturating_add(bytes);
        if self.waiting.len() >= BATCH_FILES || self.bytes >= BATCH_BYTES {
            self.publish()
        } else {
            Ok(())
        }
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        for waiting in &self.waiting {
            let gone = self
                .destination
                .folder_of(&waiting.path, false)
                .and_then(|folder| removed(&folder, &waiting.hidden));
            if gone.is_err() {
                kept(self.register);
            }
        }
    }
}

/// What the system said of the file at `path`, as a batch says it.
fn unpublished(path: &EntryPath) -> impl Fn(io::Error) -> Unpublished + '_ {
    move |source| Unpublished {
        path: path.clone(),
        source,
    }
}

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
    fn folder_of(&self, path: &EntryPath, make: bool) -> Result<OwnedFd, io::Error> {
        let mut folder = atomos_syscall::io::dup(&self.root)?;
        let parent = path.parent();
        for component in parent.components() {
            folder = match open_folder(&folder, component) {
                Err(error) if make && error == atomos_syscall_process::Errno::NOENT => {
                    match atomos_syscall::fs::mkdirat(
                        &folder,
                        component,
                        Mode::from_raw_mode(0o777),
                    ) {
                        Ok(()) | Err(atomos_syscall_process::Errno::EXIST) => {}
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
    pub fn existing(&self, path: &EntryPath) -> Result<Option<Existing>, io::Error> {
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
            Err(atomos_syscall_process::Errno::NOENT) => Ok(None),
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
    pub fn folder(&self, path: &EntryPath) -> Result<(), io::Error> {
        let folder = self.folder_of(path, true)?;
        let mode = Mode::from_raw_mode(PERMISSIONS);
        match atomos_syscall::fs::mkdirat(&folder, path.last(), mode) {
            Ok(()) => Ok(()),
            Err(atomos_syscall_process::Errno::EXIST) => open_folder(&folder, path.last())
                .map(drop)
                .map_err(Into::into),
            Err(error) => Err(error.into()),
        }
    }

    /// A batch of files to give their names (the type's words), their
    /// folders recorded in `register`.
    #[must_use]
    pub fn batch<'a>(&'a self, register: Option<&'a Register>) -> Batch<'a> {
        Batch {
            destination: self,
            register,
            waiting: VecDeque::new(),
            bytes: 0,
            devices: Vec::new(),
        }
    }

    /// Makes the file `path` under a hidden name in its folder, with the
    /// permission bits `mode` under the umask, its folder recorded in
    /// `register` first, and opens it for writing: it takes its own name in a
    /// [`Batch`] -- where `replace`, in place of what is there, a folder
    /// never -- and is removed otherwise.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn file<'a>(
        &self,
        path: &EntryPath,
        mode: u32,
        replace: bool,
        register: Option<&'a Register>,
    ) -> Result<Staged<'a>, io::Error> {
        let folder = self.folder_of(path, true)?;
        let token = self.token(path, register);
        let mode = Mode::from_raw_mode((mode & PERMISSIONS) | OWNER_FILE);
        let (hidden, file) = hidden(&token, |name| {
            atomos_syscall::fs::openat(
                &folder,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                mode,
            )
        })?;
        Ok(Staged {
            file: File::from(file),
            folder,
            hidden,
            path: path.clone(),
            replace,
            handed: false,
            register,
        })
    }

    /// The token of the hidden names made beside `path`: the register's,
    /// `path`'s folder recorded in it first; one no sweep takes where there
    /// is no register, or it cannot be written.
    fn token(&self, path: &EntryPath, register: Option<&Register>) -> String {
        register
            .and_then(|register| register.marked(&self.path_of(&path.parent())).ok())
            .unwrap_or_else(register::unrecorded)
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
    pub fn kind(&self, path: &EntryPath) -> Result<Kind, io::Error> {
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

    /// Sets when `path` was modified, a link's own time where it is one.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn touch(&self, path: &EntryPath, modified: i64) -> Result<(), io::Error> {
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
fn open_folder(folder: &OwnedFd, name: &[u8]) -> Result<OwnedFd, atomos_syscall_process::Errno> {
    atomos_syscall::fs::openat2(
        folder,
        name,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE,
    )
}

/// A new hidden name of `token`'s, made by `make`, which refuses a name
/// that is taken: tried again under another where one is.
fn hidden<T>(
    token: &str,
    make: impl Fn(&[u8]) -> Result<T, atomos_syscall_process::Errno>,
) -> Result<(Vec<u8>, T), io::Error> {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tries = 0;
    loop {
        // Ordering: Relaxed -- enough for a sequence that makes hidden names unique: the
        // read-modify-write gives each call its own value, and no other data is published
        // through it.
        let name = format!(
            "{}{}{}",
            Partial::Extracted.prefix(token),
            COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            register::SUFFIX
        )
        .into_bytes();
        match make(&name) {
            Ok(result) => return Ok((name, result)),
            Err(atomos_syscall_process::Errno::EXIST) if tries + 1 < TRIES => tries += 1,
            Err(error) => return Err(error.into()),
        }
    }
}

/// Renames `hidden` to `name` in `folder`: over what is there where
/// `replace`, and otherwise never over what appeared there meanwhile.
fn named(folder: &OwnedFd, hidden: &[u8], name: &[u8], replace: bool) -> Result<(), io::Error> {
    let rename = |flags| atomos_syscall::fs::renameat_with(folder, hidden, folder, name, flags);
    let link = || atomos_syscall::fs::linkat(folder, hidden, folder, name, AtFlags::empty());
    named_by(rename, link, folder, hidden, name, replace)
}

/// [`named`], renamed by `rename` and linked by `link`.
///
/// Where `replace`, a rename over what is there, and the hidden name
/// removed after it: where both are links to one file -- a hard link made
/// over its own file -- rename(2) does nothing and leaves both.
///
/// A file system that knows no `RENAME_NOREPLACE` -- NFS, a FUSE file
/// system without `rename2` -- refuses the flag with `EINVAL`: a second
/// name made with `linkat(2)`, which refuses a name that is taken as the
/// flag does, and the hidden one removed, give the same. One that knows no
/// hard links either (a FUSE file system such as gvfs, rclone, s3fs) is
/// asked whether the name is free, then renamed to it: something made at
/// the name between the two is replaced, the one race left where the file
/// system offers no means to close it.
fn named_by(
    rename: impl Fn(RenameFlags) -> Result<(), atomos_syscall_process::Errno>,
    link: impl FnOnce() -> Result<(), atomos_syscall_process::Errno>,
    folder: &OwnedFd,
    hidden: &[u8],
    name: &[u8],
    replace: bool,
) -> Result<(), io::Error> {
    if replace {
        rename(RenameFlags::empty())?;
        return removed(folder, hidden);
    }
    match rename(RenameFlags::NOREPLACE) {
        Err(atomos_syscall_process::Errno::INVAL) => match link() {
            Ok(()) => removed(folder, hidden),
            Err(
                atomos_syscall_process::Errno::PERM
                | atomos_syscall_process::Errno::NOSYS
                | atomos_syscall_process::Errno::OPNOTSUPP,
            ) => {
                if atomos_syscall::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                rename(RenameFlags::empty()).map_err(Into::into)
            }
            Err(error) => Err(error.into()),
        },
        renamed => renamed.map_err(Into::into),
    }
}

/// Has `folder` write its entries to the disk: what a rename in it
/// changed.
fn synced(folder: &OwnedFd) -> Result<(), io::Error> {
    File::from(atomos_syscall::io::dup(folder)?).sync_all()
}

/// Removes what is at `name` in `folder` unless it is a folder; nothing
/// where nothing is.
fn removed(folder: &OwnedFd, name: &[u8]) -> Result<(), io::Error> {
    match atomos_syscall::fs::unlinkat(folder, name, AtFlags::empty()) {
        Ok(()) | Err(atomos_syscall_process::Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Whether an error says that a name, or a folder on its way, is missing
/// or is no folder.
fn missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    ) || error.raw_os_error() == Some(atomos_syscall_process::Errno::LOOP.raw_os_error())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::fd::OwnedFd;

    use atomos_syscall::fs::{AtFlags, Mode, OFlags, RenameFlags};

    use super::{TRIES, hidden, named, named_by, removed};

    #[test]
    fn a_hidden_name_that_is_taken_is_tried_again_under_another() {
        let calls = Cell::new(0);
        let (name, ()) = hidden("7", |_| {
            calls.set(calls.get() + 1);
            if calls.get() < 3 {
                Err(atomos_syscall_process::Errno::EXIST)
            } else {
                Ok(())
            }
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(calls.get(), 3);
        let name = String::from_utf8(name).unwrap_or_default();
        assert!(
            name.starts_with(".atomos-extract-7-") && name.ends_with(".partial"),
            "{name}"
        );
        // One taken under every try, or refused, is said.
        calls.set(0);
        let taken = hidden("7", |_| -> Result<(), _> {
            calls.set(calls.get() + 1);
            Err(atomos_syscall_process::Errno::EXIST)
        });
        assert_eq!(
            taken.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::AlreadyExists)
        );
        assert_eq!(calls.get(), TRIES);
        let refused = hidden("7", |_| -> Result<(), _> {
            Err(atomos_syscall_process::Errno::ACCESS)
        });
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn a_name_is_removed_unless_it_is_a_folder() {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::create_dir(folder.path().join("inner"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(folder.path().join("file"), "x")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let opened = atomos_syscall::fs::open(
            folder.path(),
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        removed(&opened, b"file").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(!folder.path().join("file").exists());
        removed(&opened, b"absent")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            removed(&opened, b"inner").map_err(|error| error.kind()),
            Err(std::io::ErrorKind::IsADirectory)
        );
        assert!(folder.path().join("inner").is_dir());
    }

    /// A folder of the test's own holding a file of each name in `names`,
    /// its content its name, and the folder open.
    fn folder_of(names: &[&str]) -> (tempfile::TempDir, OwnedFd) {
        let folder =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for name in names {
            std::fs::write(folder.path().join(name), name)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let opened = atomos_syscall::fs::open(
            folder.path(),
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (folder, opened)
    }

    /// The content of `name` in `folder`, if it is there.
    fn read(folder: &tempfile::TempDir, name: &str) -> Option<Vec<u8>> {
        std::fs::read(folder.path().join(name)).ok()
    }

    #[test]
    fn a_file_system_without_rename_noreplace_names_a_file_by_a_link() {
        let (folder, opened) = folder_of(&["hidden", "other", "taken"]);
        let real = |hidden: &'static [u8], name: &'static [u8]| {
            let opened = &opened;
            move || atomos_syscall::fs::linkat(opened, hidden, opened, name, AtFlags::empty())
        };
        // What NFS answers to the flag.
        let refused = |flags: RenameFlags| {
            assert_eq!(flags, RenameFlags::NOREPLACE);
            Err(atomos_syscall_process::Errno::INVAL)
        };
        named_by(
            refused,
            real(b"hidden", b"new"),
            &opened,
            b"hidden",
            b"new",
            false,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read(&folder, "new"), Some(b"hidden".to_vec()));
        assert_eq!(read(&folder, "hidden"), None);
        // A name taken is refused, as the flag refuses it, and the hidden
        // file is left for its owner to remove.
        let taken = named_by(
            refused,
            real(b"other", b"taken"),
            &opened,
            b"other",
            b"taken",
            false,
        );
        assert_eq!(
            taken.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::AlreadyExists)
        );
        assert_eq!(read(&folder, "taken"), Some(b"taken".to_vec()));
        assert_eq!(read(&folder, "other"), Some(b"other".to_vec()));
        // Any other answer is said as it is.
        let failed = |_| Err(atomos_syscall_process::Errno::ACCESS);
        let unlinked = || -> Result<(), atomos_syscall_process::Errno> {
            Err(atomos_syscall_process::Errno::IO)
        };
        assert_eq!(
            named_by(failed, unlinked, &opened, b"other", b"new", false)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(
            named_by(refused, unlinked, &opened, b"other", b"fresh", false)
                .map_err(|error| error.raw_os_error()),
            Err(Some(atomos_syscall_process::Errno::IO.raw_os_error()))
        );
    }

    #[test]
    fn a_file_system_without_hard_links_either_is_asked_whether_the_name_is_free() {
        let (folder, opened) = folder_of(&["hidden", "taken"]);
        // A FUSE file system that knows neither the flag nor links: a
        // rename that refuses the flag and does the plain one.
        let rename = |flags: RenameFlags| {
            if flags == RenameFlags::NOREPLACE {
                return Err(atomos_syscall_process::Errno::INVAL);
            }
            atomos_syscall::fs::renameat_with(&opened, &b"hidden"[..], &opened, &b"new"[..], flags)
        };
        for refusal in [
            atomos_syscall_process::Errno::PERM,
            atomos_syscall_process::Errno::NOSYS,
            atomos_syscall_process::Errno::OPNOTSUPP,
        ] {
            assert_eq!(
                named_by(rename, || Err(refusal), &opened, b"hidden", b"taken", false)
                    .map_err(|error| error.kind()),
                Err(std::io::ErrorKind::AlreadyExists)
            );
        }
        assert_eq!(read(&folder, "taken"), Some(b"taken".to_vec()));
        named_by(
            rename,
            || Err(atomos_syscall_process::Errno::PERM),
            &opened,
            b"hidden",
            b"new",
            false,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read(&folder, "new"), Some(b"hidden".to_vec()));
        assert_eq!(read(&folder, "hidden"), None);
    }

    #[test]
    fn a_file_on_fuse_has_its_data_synced_on_its_own() {
        let (folder, opened) = folder_of(&[]);
        let destination = super::Destination::open(folder.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut batch = destination.batch(None);
        // The folder's file system, told as FUSE, as a test cannot mount.
        let id = atomos_syscall::fs::fstat(&opened)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .st_dev;
        batch.devices.push(super::Device {
            id,
            folder: opened,
            fuse: true,
        });
        let path = crate::path::EntryPath::read(b"a.txt", &crate::control::Limits::default())
            .unwrap_or_else(|refusal| panic!("{refusal:?}"));
        let mut staged = destination
            .file(&path, 0o644, false, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::io::Write::write_all(staged.file(), b"data")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        batch
            .add(staged)
            .and_then(|()| batch.publish())
            .unwrap_or_else(|unpublished| panic!("{}", atomos_error::said(&unpublished.source)));
        assert_eq!(read(&folder, "a.txt"), Some(b"data".to_vec()));
        assert_eq!(batch.devices.len(), 1);
    }

    #[test]
    fn the_kernel_s_own_refusals_run_the_whole_way_down() {
        // A folder renamed into itself is what the kernel refuses with
        // EINVAL, and a folder takes no hard link (EPERM): each step of the
        // way a file system without the flag takes, on real calls, to the
        // plain rename, refused in its turn.
        let (folder, opened) = folder_of(&[]);
        std::fs::create_dir(folder.path().join("d"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            named(&opened, b"d", b"d/x", false).map_err(|error| error.raw_os_error()),
            Err(Some(atomos_syscall_process::Errno::INVAL.raw_os_error()))
        );
        assert!(folder.path().join("d").is_dir());
    }
}
