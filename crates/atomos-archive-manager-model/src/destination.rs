// SPDX-License-Identifier: GPL-3.0-or-later

//! The folder an archive is extracted into, written only beneath itself.
//!
//! Every file, folder and link is made by a system call on one name inside
//! a folder already open: the folder is reached from the destination one
//! component at a time by atomos's opener beneath a folder
//! ([`open_beneath`]: `O_NOFOLLOW`, `..` refused), and the name is made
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
//! A file is written by atomos's one replacement
//! ([`atomos_syscall_process::replacement`]) in the folder it goes to --
//! unnamed where the file system has unnamed files, else under a hidden
//! name of its own (`.atomos-extract-<token>-` and 16 hexadecimal digits,
//! its folder recorded in the control's [`Register`] before) -- and takes its
//! own name only once it is whole ([`Staged`], [`Batch`]): an extraction
//! stopped, failed, killed or cut off by a full disk never leaves a
//! truncated file under a name that looks complete, and a file it replaces
//! stays until the new one takes its place -- the new file's data on the
//! disk first, the folder's record of the name after -- so that no moment
//! holds neither, a power loss included. A link that replaces something is
//! made under a hidden name of the same form and moved over the name by the
//! one move ([`moved`]). The new file is in the file's own folder, not in a
//! folder of its own, so that its naming never crosses into another file
//! system.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt as _};
use std::path::{Path, PathBuf};

use atomos_archive::name::Name;
use atomos_syscall::fs::{AtFlags, Dir, FileType, Mode, OFlags, Timestamps, open_beneath};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::replacement::{
    self, Attributes, Replacement, Synced, Uncommitted, moved,
};

use crate::error::Error;
use crate::register::{self, Partial, Register};

/// The permission bits an extracted file may have: no set-user-ID,
/// set-group-ID or sticky bit.
const PERMISSIONS: u32 = 0o777;

/// What every extracted file keeps whatever its archive says: its owner may
/// read and write it.
const OWNER_FILE: u32 = 0o600;

/// How many files a [`Batch`] holds before it gives them their names: each
/// holds two descriptors until then, its file's and its folder's, so that a
/// batch holds a quarter of the 1024 a session gives a process
/// (`RLIMIT_NOFILE`, systemd's default) at most.
const BATCH_FILES: usize = 128;

/// How many bytes a [`Batch`] holds before it gives its files their names:
/// what one sync waits for at most, beyond one file larger.
const BATCH_BYTES: u64 = 256 << 20;

/// A file being extracted into its folder, unnamed or under a hidden name
/// there: once whole, it is [added](Batch::add) to a batch, which gives it
/// its own name; dropped before, it goes.
#[derive(Debug)]
pub struct Staged<'a> {
    /// The new file, before it takes its name.
    replacement: Replacement,
    /// Its descriptor, open for writing.
    file: File,
    /// Where it goes.
    path: Name,
    /// Its folder, looked at for what the file left once the file is gone:
    /// last, so that it is dropped after the file.
    leftovers: Leftovers<'a>,
}

impl Staged<'_> {
    /// The file, to write.
    pub fn file(&mut self) -> &mut File {
        &mut self.file
    }
}

/// A folder hidden names of a holder's are made in, and the register that
/// records it: where one of those names stays once it should be gone -- one
/// the file system would not remove -- the register's mark is kept for the
/// next start to sweep.
#[derive(Debug)]
struct Leftovers<'a> {
    /// The folder, opened before the file was made.
    folder: OwnedFd,
    /// How the hidden names begin.
    prefix: String,
    /// The register; none once a batch looks at the folder instead.
    register: Option<&'a Register>,
}

impl Drop for Leftovers<'_> {
    fn drop(&mut self) {
        kept_where_left(Ok(&self.folder), &self.prefix, self.register);
    }
}

/// Keeps the mark of `register` for the next start to sweep where `folder`
/// holds a hidden name beginning `prefix` -- one that could not be removed
/// -- or cannot be opened or read to tell.
fn kept_where_left(
    folder: Result<&OwnedFd, &io::Error>,
    prefix: &str,
    register: Option<&Register>,
) {
    if let Some(register) = register
        && folder.map_or(true, |folder| holds_name_of(folder, prefix))
    {
        register.keep();
    }
}

/// Whether `folder` holds a name beginning `prefix`, or cannot be read to
/// tell.
fn holds_name_of(folder: &OwnedFd, prefix: &str) -> bool {
    Dir::read_from(folder).map_or(true, |entries| {
        entries
            .flatten()
            .any(|entry| entry.file_name().to_bytes().starts_with(prefix.as_bytes()))
    })
}

/// Why the files of a batch did not all take their names: the file it
/// stopped at, and what the system said.
#[derive(Debug)]
pub struct Unpublished {
    /// The file.
    pub path: Name,
    /// What the system said.
    pub source: io::Error,
}

/// Files written whole, and links made under hidden names to replace
/// something, waiting to take their own names: its files a batch of the
/// one replacement's ([`replacement::Batch`], its durability batched). One
/// `syncfs(2)` of each file system the batch wrote on -- each file's own
/// sync on FUSE, whose `syncfs` may do nothing -- puts every file's data on
/// the disk; then each takes its name in the order it was added -- one that
/// replaces nothing by a call that never replaces what appeared at its name
/// meanwhile, and is refused then -- and each folder named in is synced
/// once after. A sync a file would wait for the disk once a file: 5,000
/// files of 2 KiB took 76 seconds so on the btrfs this was measured on, 1.9
/// in batches of 256, 0.27 with no sync at all. Dropped, or stopped by
/// one that cannot take its name, it removes the files and links that did
/// not take theirs.
#[derive(Debug)]
pub struct Batch<'a> {
    /// The destination its files go to.
    destination: &'a Destination,
    /// The register their folders are recorded in.
    register: Option<&'a Register>,
    /// The one replacement's batch, which syncs the file systems its files
    /// were written on.
    files: replacement::Batch,
    /// Its files and links, in the order they were added.
    waiting: VecDeque<Waiting>,
    /// Each folder named in since the batch last gave its names, by its
    /// path: a name in it, and how the hidden names there begin.
    folders: BTreeMap<Name, (Name, String)>,
    /// The bytes its files hold.
    bytes: u64,
}

/// A file or a link of a batch, whole, waiting for its name.
#[derive(Debug)]
struct Waiting {
    /// Where it goes.
    path: Name,
    /// The file or the link.
    made: Made,
}

/// What waits for its name in a batch.
#[derive(Debug)]
enum Made {
    /// A file, unnamed or under a hidden name of its own.
    File(Box<Replacement>),
    /// A link under a hidden name, to replace what is at its own.
    Link(Hidden),
}

impl Made {
    /// Gives it `name` in its folder, once `synced` proves the batch's data
    /// on the disk.
    fn named(self, name: &[u8], synced: &Synced<'_>) -> Result<(), io::Error> {
        let name = OsStr::from_bytes(name);
        match self {
            Self::File(file) => match Replacement::commit_in(*file, synced, name) {
                Ok(()) => Ok(()),
                // It replaces nothing, and the name was taken since the
                // extraction looked: refused, as a name taken refuses a new
                // file, and the file goes.
                Err(Uncommitted::Taken(_)) => Err(io::ErrorKind::AlreadyExists.into()),
                Err(Uncommitted::Failed(error)) => Err(error),
            },
            // Over what is there; the hidden name goes with the link after:
            // where both are links to one file -- a hard link made over its
            // own file -- rename(2) does nothing and leaves both.
            Self::Link(hidden) => moved(
                replacement::Name::in_directory(
                    hidden.folder.as_fd(),
                    OsStr::from_bytes(&hidden.name),
                ),
                replacement::Name::in_directory(hidden.folder.as_fd(), name),
                replacement::Existing::Replaced,
            ),
        }
    }
}

/// A link under a hidden name in its folder, the name removed when it goes.
#[derive(Debug)]
struct Hidden {
    /// The folder, opened before the link was made.
    folder: OwnedFd,
    /// Its hidden name.
    name: Vec<u8>,
}

impl Drop for Hidden {
    fn drop(&mut self) {
        // Gone already where the link took its name; one that cannot be
        // removed is found by its batch, which keeps the register's mark.
        let _ = removed(&self.folder, &self.name);
    }
}

impl Batch<'_> {
    /// Adds `staged`, written whole, and gives every file its name once the
    /// batch is full.
    ///
    /// # Errors
    ///
    /// [`Unpublished`] where its file system could not be told, or where the
    /// batch was full and a file could not take its name; the files of
    /// those that did not go when the batch is dropped.
    pub fn add(&mut self, staged: Staged<'_>) -> Result<(), Unpublished> {
        let size = {
            let failed = unpublished(&staged.path);
            // The folder opened before the file was made: the batch's sync
            // of its file system says the errors of writing back since then.
            self.files
                .holds(staged.leftovers.folder.as_fd())
                .map_err(&failed)?;
            staged.file.metadata().map_err(&failed)?.len()
        };
        let Staged {
            replacement,
            path,
            mut leftovers,
            ..
        } = staged;
        // The batch looks at the folder from here.
        leftovers.register = None;
        let prefix = std::mem::take(&mut leftovers.prefix);
        self.queued(path, prefix, Made::File(Box::new(replacement)), size)
    }

    /// Makes `path` a symbolic link to `target`, written as the archive
    /// wrote it: it is never followed here. One that replaces something is
    /// made under a hidden name, its folder recorded in the register first,
    /// and takes its name with the batch.
    ///
    /// # Errors
    ///
    /// [`Unpublished`] with what the system says.
    pub fn link(&mut self, path: &Name, target: &[u8], replace: bool) -> Result<(), Unpublished> {
        let failed = unpublished(path);
        let folder = self.destination.folder_of(path, true).map_err(&failed)?;
        if !replace {
            return atomos_syscall::fs::symlinkat(target, &folder, path.last())
                .map_err(io::Error::from)
                .map_err(&failed);
        }
        let prefix = self.destination.prefix(path, self.register);
        let name = hidden_name(&prefix).map_err(&failed)?;
        atomos_syscall::fs::symlinkat(target, &folder, name.as_slice())
            .map_err(io::Error::from)
            .map_err(&failed)?;
        self.queued(path.clone(), prefix, Made::Link(Hidden { folder, name }), 0)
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
    #[expect(
        clippy::disallowed_methods,
        reason = "an extracted archive's hard link laid as data, as the archive holds it (§5d rule 52)"
    )]
    pub fn hard_link(
        &mut self,
        path: &Name,
        existing: &Name,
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
        let prefix = self.destination.prefix(path, self.register);
        let name = hidden_name(&prefix).map_err(&failed)?;
        atomos_syscall::fs::linkat(
            &from,
            existing.last(),
            &folder,
            name.as_slice(),
            AtFlags::empty(),
        )
        .map_err(io::Error::from)
        .map_err(&failed)?;
        self.queued(path.clone(), prefix, Made::Link(Hidden { folder, name }), 0)
    }

    /// Gives every file and link of the batch its name (the type's words).
    ///
    /// # Errors
    ///
    /// [`Unpublished`] where one could not take its name -- those after it
    /// then go, never named -- or the data or a folder could not be synced.
    pub fn publish(&mut self) -> Result<(), Unpublished> {
        let Some(first) = self.waiting.front().map(|waiting| waiting.path.clone()) else {
            return Ok(());
        };
        let synced = match self.files.synced() {
            Ok(synced) => synced,
            Err(source) => {
                // Final for the batch: a sync that answers none after it
                // proves nothing of the data it lost, so what waits goes,
                // never named (assurance-r6-1).
                self.waiting.clear();
                return Err(Unpublished {
                    path: first,
                    source,
                });
            }
        };
        while let Some(Waiting { path, made }) = self.waiting.pop_front() {
            if let Err(source) = made.named(path.last(), &synced) {
                // The batch stops at the first that cannot take its name:
                // what waits after it goes, never named, also where the
                // batch is named again.
                self.waiting.clear();
                return Err(Unpublished { path, source });
            }
        }
        for (path, _) in self.folders.values() {
            self.destination
                .folder_of(path, false)
                .and_then(|folder| {
                    replacement::directory_synced(replacement::Name::directory(folder.as_fd()))
                })
                .map_err(unpublished(path))?;
        }
        self.folders.clear();
        self.bytes = 0;
        Ok(())
    }

    /// Queues `made`, of `bytes`, to go to `path`, the hidden names in its
    /// folder beginning `prefix`, and gives every one its name once the
    /// batch is full.
    fn queued(
        &mut self,
        path: Name,
        prefix: String,
        made: Made,
        bytes: u64,
    ) -> Result<(), Unpublished> {
        self.folders
            .entry(path.parent())
            .or_insert_with(|| (path.clone(), prefix));
        self.waiting.push_back(Waiting { path, made });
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
        // Each file and link that did not take its name goes with what
        // waits; the mark is kept where a folder still holds a hidden name.
        self.waiting.clear();
        for (path, prefix) in self.folders.values() {
            kept_where_left(
                self.destination.folder_of(path, false).as_ref(),
                prefix,
                self.register,
            );
        }
    }
}

/// What the system said of the file at `path`, as a batch says it.
fn unpublished(path: &Name) -> impl Fn(io::Error) -> Unpublished + '_ {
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
        let root =
            atomos_syscall::fs::open(path, OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty())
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
    pub(crate) fn path_of(&self, name: &Name) -> PathBuf {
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
    fn folder_of(&self, path: &Name, make: bool) -> Result<OwnedFd, io::Error> {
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
    pub fn existing(&self, path: &Name) -> Result<Option<Existing>, io::Error> {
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
    pub fn folder(&self, path: &Name) -> Result<(), io::Error> {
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
            files: replacement::Batch::new(),
            waiting: VecDeque::new(),
            folders: BTreeMap::new(),
            bytes: 0,
        }
    }

    /// Makes the file `path` in its folder, unnamed or under a hidden name
    /// there, with the permission bits `mode` under the umask, its folder
    /// recorded in `register` first, and opens it for writing: it takes its
    /// own name in a [`Batch`] -- where `replace`, in place of what is
    /// there, a folder never -- and goes otherwise.
    ///
    /// # Errors
    ///
    /// What the system says.
    pub fn file<'a>(
        &self,
        path: &Name,
        mode: u32,
        replace: bool,
        register: Option<&'a Register>,
    ) -> Result<Staged<'a>, io::Error> {
        let folder = self.folder_of(path, true)?;
        let prefix = self.prefix(path, register);
        let existing = if replace {
            replacement::Existing::Replaced
        } else {
            replacement::Existing::Refused
        };
        let attributes = Attributes::masked((mode & PERMISSIONS) | OWNER_FILE);
        let new = Replacement::in_directory(
            folder.as_fd(),
            OsStr::from_bytes(path.last()),
            (attributes, existing),
            &prefix,
        )?;
        let file = new.file().try_clone()?;
        Ok(Staged {
            replacement: new,
            file,
            path: path.clone(),
            leftovers: Leftovers {
                folder,
                prefix,
                register,
            },
        })
    }

    /// How the hidden names made beside `path` begin: with the register's
    /// token, `path`'s folder recorded in it first; with one no sweep takes
    /// where there is no register, or it cannot be written.
    fn prefix(&self, path: &Name, register: Option<&Register>) -> String {
        let token = register
            .and_then(|register| register.marked(&self.path_of(&path.parent())).ok())
            .unwrap_or_else(register::unrecorded);
        Partial::Extracted.prefix(&token)
    }

    /// What is at `path`, found through no link: every folder on the way
    /// opened beneath the destination with `O_NOFOLLOW`, the name itself
    /// opened with `O_PATH | O_NOFOLLOW` -- so that a link is opened as the
    /// link, never as what it names -- and told by that descriptor's own
    /// status. What is handed to another program is held to [`Kind::File`]
    /// this way first: a member that is a link to a file outside the
    /// archive is never opened in its place.
    ///
    /// # Errors
    ///
    /// What the system says: `NotFound` where nothing is at `path`, a
    /// folder on the way missing, a link or no folder among them.
    pub fn kind(&self, path: &Name) -> Result<Kind, io::Error> {
        let folder = self.folder_of(path, false)?;
        let opened = open_beneath(&folder, path.last(), OFlags::PATH, Mode::empty())?;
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
    pub fn touch(&self, path: &Name, modified: i64) -> Result<(), io::Error> {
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
    open_beneath(
        folder,
        name,
        OFlags::DIRECTORY | OFlags::RDONLY,
        Mode::empty(),
    )
}

/// A new hidden name beginning `prefix`, ended by 64 bits of the kernel's
/// randomness in 16 lowercase hexadecimal digits as a replacement's own
/// name is: no other writer meets on it, and a sweep knows its form.
fn hidden_name(prefix: &str) -> Result<Vec<u8>, io::Error> {
    Ok(atomos_syscall_process::temporary::random_name(prefix)?.into_vec())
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
    use std::fs;
    use std::io::{self, Write as _};
    use std::path::{Path, PathBuf};

    use atomos_archive::name::{Bounds, Form, Name};
    use atomos_syscall::fs::{Mode, OFlags};

    use super::{Destination, Staged, hidden_name, removed};
    use crate::register::{Partial, Register};

    /// The member's name `name`, read normalised within the default bounds.
    fn member_name(name: &str) -> Name {
        Name::read(name.as_bytes(), Form::Normalised, Bounds::default())
            .unwrap_or_else(|refusal| panic!("{refusal:?}"))
    }

    /// A folder of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The names in `folder`, sorted.
    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The marks in the register folder `folder`; none where it is not there.
    fn marks(folder: &Path) -> Vec<String> {
        let mut marks: Vec<String> = fs::read_dir(folder)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        marks.sort();
        marks
    }

    /// Whether `name` is a hidden name of the form `prefix` and 16
    /// lowercase hexadecimal digits.
    fn hidden_of(name: &str, prefix: &str) -> bool {
        name.strip_prefix(prefix).is_some_and(|digits| {
            digits.len() == 16
                && digits
                    .bytes()
                    .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
        })
    }

    /// The file `name` of `destination` staged with `data` written.
    fn staged<'a>(
        destination: &Destination,
        name: &str,
        replace: bool,
        register: Option<&'a Register>,
        data: &[u8],
    ) -> Staged<'a> {
        let mut staged = destination
            .file(&member_name(name), 0o644, replace, register)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        staged
            .file()
            .write_all(data)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        staged
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-2. Technique: state transition -- a
    /// new file and one that replaces another, written whole, added to a
    /// batch, then the batch named. Oracle: specification -- before the
    /// batch is named neither file has its name and the replaced one holds
    /// its old content, and nothing else in the folder but a hidden name of
    /// the register's form; after, each holds its new content, whole, and the
    /// folder its names alone.
    #[test]
    fn a_member_appears_whole_only_once_its_batch_is_named() {
        let root = scratch();
        let out = root.path().join("out");
        fs::create_dir_all(out.join("in"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        fs::write(out.join("in/kept.txt"), b"old")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let register = Register::at(root.path().join("register"));
        let destination = Destination::open(&out)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let whole = b"the whole member".repeat(4096);
        let mut batch = destination.batch(Some(&register));
        for (name, replace) in [("in/new.txt", false), ("in/kept.txt", true)] {
            batch
                .add(staged(&destination, name, replace, Some(&register), &whole))
                .unwrap_or_else(|unpublished| {
                    panic!("{}", atomos_error::said(&unpublished.source))
                });
        }
        let prefix = destination.prefix(&member_name("in/new.txt"), Some(&register));
        assert!(!out.join("in/new.txt").exists());
        assert_eq!(
            fs::read(out.join("in/kept.txt")).ok(),
            Some(b"old".to_vec())
        );
        for name in names(&out.join("in")) {
            assert!(name == "kept.txt" || hidden_of(&name, &prefix), "{name}");
        }
        batch
            .publish()
            .unwrap_or_else(|unpublished| panic!("{}", atomos_error::said(&unpublished.source)));
        assert_eq!(fs::read(out.join("in/new.txt")).ok(), Some(whole.clone()));
        assert_eq!(fs::read(out.join("in/kept.txt")).ok(), Some(whole));
        assert_eq!(names(&out.join("in")), ["kept.txt", "new.txt"]);
        // A batch named again with nothing waiting does nothing.
        batch
            .publish()
            .unwrap_or_else(|unpublished| panic!("{}", atomos_error::said(&unpublished.source)));
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: fault injection -- the
    /// batch's `syncfs(2)` failing once, through the replacement's failing
    /// syncs, then the batch named again. Oracle: specification
    /// (assurance-r6-1) -- the failure said, nothing named then or after,
    /// the destination as it was, and nothing hidden left once dropped.
    #[test]
    fn a_batch_whose_sync_failed_names_nothing_then_or_after() {
        use atomos_syscall_process::replacement::injected;
        let root = scratch();
        let out = root.path().join("out");
        fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let destination = Destination::open(&out)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut batch = destination.batch(None);
        for name in ["one.txt", "two.txt"] {
            batch
                .add(staged(&destination, name, false, None, b"data"))
                .unwrap_or_else(|unpublished| {
                    panic!("{}", atomos_error::said(&unpublished.source))
                });
        }
        let failing = injected::syncs_failing(0, 1);
        let failed = batch.publish().map_err(|unpublished| unpublished.source);
        drop(failing);
        assert_eq!(
            failed.map_err(|error| error.raw_os_error()),
            Err(std::io::Error::from(atomos_syscall_process::Errno::IO).raw_os_error())
        );
        batch
            .publish()
            .unwrap_or_else(|unpublished| panic!("{}", atomos_error::said(&unpublished.source)));
        drop(batch);
        assert_eq!(names(&out), Vec::<String>::new());
    }

    /// Verifies: REQ-FILE-3, REQ-FILE-6. Technique: fault injection --
    /// another writer takes each name between the batch's staging and its
    /// naming: a file that replaces what is there, a link that does, and a
    /// file that replaces nothing. Oracle: specification -- the extraction's
    /// conflict policy: what replaces takes the name over the other
    /// writer's file; what replaces nothing is refused (`AlreadyExists`),
    /// the other writer's file left whole, the batch stopped there -- named
    /// again, it names nothing more -- and nothing of what it did not name
    /// left behind.
    #[test]
    fn a_name_taken_between_staging_and_naming_is_answered_by_the_conflict_policy() {
        let root = scratch();
        let destination = Destination::open(root.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut batch = destination.batch(None);
        let added = |batch: &mut super::Batch<'_>, name, replace| {
            batch
                .add(staged(&destination, name, replace, None, b"ours"))
                .unwrap_or_else(|unpublished| {
                    panic!("{}", atomos_error::said(&unpublished.source))
                });
        };
        added(&mut batch, "over.txt", true);
        batch
            .link(&member_name("pointer"), b"over.txt", true)
            .unwrap_or_else(|unpublished| panic!("{}", atomos_error::said(&unpublished.source)));
        added(&mut batch, "taken.txt", false);
        added(&mut batch, "after.txt", false);
        for name in ["over.txt", "pointer", "taken.txt"] {
            fs::write(root.path().join(name), b"theirs")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let stopped = batch
            .publish()
            .err()
            .unwrap_or_else(|| panic!("a taken name replaced"));
        assert_eq!(stopped.path, member_name("taken.txt"));
        assert_eq!(stopped.source.kind(), std::io::ErrorKind::AlreadyExists);
        // Named again, it names nothing of what waited after.
        batch
            .publish()
            .unwrap_or_else(|unpublished| panic!("{}", atomos_error::said(&unpublished.source)));
        assert!(!root.path().join("after.txt").exists());
        drop(batch);
        assert_eq!(
            fs::read(root.path().join("over.txt")).ok(),
            Some(b"ours".to_vec())
        );
        assert_eq!(
            fs::read_link(root.path().join("pointer")).ok(),
            Some(Path::new("over.txt").to_path_buf())
        );
        assert_eq!(
            fs::read(root.path().join("taken.txt")).ok(),
            Some(b"theirs".to_vec())
        );
        assert_eq!(names(root.path()), ["over.txt", "pointer", "taken.txt"]);
    }

    /// Verifies: REQ-FILE-4. Technique: state transition -- a hidden name
    /// a killed extraction left: a file staged, the folder holding a file
    /// of the hidden name's form beside it, the staged file dropped, its
    /// holder ended; and a staged file dropped with nothing left. Oracle:
    /// specification -- a hidden name is the register's prefix and 16
    /// lowercase hexadecimal digits; the mark is kept exactly where such a
    /// name stays, and the next start's sweep removes it and the mark.
    #[test]
    fn a_hidden_name_a_killed_extraction_left_is_swept_by_the_next_start() {
        let root = scratch();
        let out = root.path().join("out");
        fs::create_dir_all(&out).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let marks_folder = root.path().join("register");
        let destination = Destination::open(&out)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Dropped with nothing left, the mark goes with its holder.
        let register = Register::at(&marks_folder);
        drop(staged(
            &destination,
            "a.txt",
            false,
            Some(&register),
            b"half",
        ));
        assert_eq!(names(&out), Vec::<String>::new());
        drop(register);
        assert_eq!(marks(&marks_folder), Vec::<String>::new());
        // What a writer killed between a file's two names leaves.
        let register = Register::at(&marks_folder);
        let half = staged(&destination, "a.txt", false, Some(&register), b"half");
        let prefix = destination.prefix(&member_name("a.txt"), Some(&register));
        let token = marks(&marks_folder).pop().unwrap_or_default();
        assert_eq!(prefix, Partial::Extracted.prefix(&token));
        let hidden = String::from_utf8(
            hidden_name(&prefix).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
        .unwrap_or_default();
        assert!(hidden_of(&hidden, &prefix), "{hidden}");
        fs::write(out.join(&hidden), b"half")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(half);
        drop(register);
        assert_eq!(marks(&marks_folder), [token]);
        assert_eq!(
            Register::at(&marks_folder).swept().ok(),
            Some(vec![out.join(&hidden)])
        );
        assert_eq!(names(&out), Vec::<String>::new());
        assert_eq!(marks(&marks_folder), Vec::<String>::new());
    }

    /// Verifies: REQ-FILE-4. Technique: equivalence partitioning -- a
    /// file, a name not there, a folder. Oracle: specification -- the file
    /// removed, nothing answered for the name not there, and the folder
    /// refused and left.
    #[test]
    fn a_name_is_removed_unless_it_is_a_folder() {
        let folder = scratch();
        fs::create_dir(folder.path().join("inner"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        fs::write(folder.path().join("file"), "x")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let opened = atomos_syscall::fs::open(
            folder.path(),
            OFlags::DIRECTORY | OFlags::RDONLY,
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

    /// Verifies: REQ-FORMAT-314. Technique: boundary values of the depth a
    /// link is planted at in the destination -- each folder of `a/b/c` in
    /// turn taken away and a link to a copy outside put at its name, the
    /// file at its end a link too at the last depth. Oracle: open(2): every
    /// folder on the way is opened with `O_NOFOLLOW | O_DIRECTORY`, which a
    /// link answers `ENOTDIR`, and the name itself with `O_PATH |
    /// O_NOFOLLOW`, which opens the link itself; nothing is made in the copy.
    #[test]
    fn a_link_planted_at_any_depth_of_the_destination_is_never_followed() {
        let scratch = scratch();
        let out = scratch.path().join("out");
        let copy = scratch.path().join("copy");
        let made = |result: Result<(), io::Error>| {
            result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        };
        for depth in 0..4 {
            made(fs::create_dir_all(out.join("a/b/c")));
            made(fs::create_dir_all(copy.join("a/b/c")));
            made(fs::write(out.join("a/b/c/file"), "inside"));
            made(fs::write(copy.join("a/b/c/file"), "outside"));
            let planted: PathBuf = ["a", "b", "c", "file"][..=depth].iter().collect();
            if depth == 3 {
                made(fs::remove_file(out.join(&planted)));
            } else {
                made(fs::remove_dir_all(out.join(&planted)));
            }
            made(std::os::unix::fs::symlink(
                copy.join(&planted),
                out.join(&planted),
            ));
            let destination = Destination::open(&out)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let kind = destination.kind(&member_name("a/b/c/file"));
            if depth == 3 {
                assert_eq!(kind.ok(), Some(super::Kind::Link), "the link itself");
            } else {
                assert_eq!(
                    kind.map_err(|error| error.raw_os_error()).err(),
                    Some(Some(atomos_syscall_process::Errno::NOTDIR.raw_os_error())),
                    "depth {depth}"
                );
                assert!(
                    destination
                        .file(&member_name("a/b/c/new"), 0o644, false, None)
                        .is_err(),
                    "depth {depth}"
                );
                assert!(!copy.join("a/b/c/new").exists(), "depth {depth}");
            }
            made(fs::remove_dir_all(&out));
            made(fs::remove_dir_all(&copy));
        }
    }
}
