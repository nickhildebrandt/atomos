// SPDX-License-Identifier: Apache-2.0

//! The documents and who may reach them (decision 0334): each document one
//! name in one directory of the person's, and for each app the permissions
//! it was granted on it.
//!
//! **A document is a name in a directory held open.** The directory is held
//! by a descriptor opened when the document was made, with no link followed
//! on the way (each name opened `O_NOFOLLOW`): a directory renamed or moved
//! since takes the document with it, and a link planted where it was sends
//! nothing elsewhere. The name is a name in that directory and never a
//! path: whatever is reached through the document is that name's regular
//! file at the moment it is reached, opened with no link followed
//! ([`Document::opened`]). A file saved by being written anew and renamed
//! over the name -- as editors save -- is the document still; a link, a
//! directory or a device put there is no document's.
//!
//! **Made from a descriptor, never a path the caller says.** The caller
//! hands over a descriptor of the file (`Add`), or of the directory and a
//! name in it (`AddNamed`). The store asks the kernel where the descriptor
//! is (`/proc/self/fd`) and holds the name to the same file, by device and
//! inode, as the portal's Trash does (decision 0227): a name that is
//! another file by then is refused, never taken.
//!
//! **A confined app names only a new file** (the coordinator's ruling of
//! 2026-12-31 on `AddNamed`). A directory's descriptor proves nothing of
//! the files already in it, so for a confined app's `AddNamed`:
//!
//! - the name is looked up beneath the directory's own descriptor, with
//!   no link followed ([`Target::beneath`]); the path the kernel says the
//!   directory has names the document (`Info`, `Lookup`), never reaches it;
//! - a name that is there already -- a file, a link, anything -- is
//!   refused ([`Error::Exists`]): an app hands over the file's own
//!   descriptor (`Add`), and is granted no more than that descriptor
//!   proves;
//! - a name not there yet is granted as a new file in that directory
//!   alone ([`Fresh`]): the store makes it, exclusively, when the app
//!   first makes it through its view, and holds the document to the file
//!   it made, by device and inode, the file held open so that no other
//!   is given its number; gone from the name, the name awaits the app's
//!   making again. A file at the name that the store did
//!   not make -- somebody else's, made before the app's or put there
//!   since -- voids the document: it reaches nothing from then on.
//!
//! The host's `AddNamed` is as it was: it speaks for the person, the file
//! chooser among it.
//!
//! **What a caller may.** The host -- every process of the person's outside
//! an app's unit -- may do all the person may: make documents, grant and
//! take back any permission, delete, look up and list. A confined app
//! reaches only what it was given, and passes on only what it holds:
//!
//! - a document it makes is granted to it with what its own descriptor
//!   proves it may -- read through a descriptor opened to read, write
//!   through one opened to read and write, nothing through a path
//!   descriptor, which is refused ([`proven`], [`Error::PathAlone`]) --
//!   and `grant-permissions` beside them, and `delete` where it is its own
//!   alone rather than one reused, as xdg-document-portal grants them;
//! - a new name in a directory it holds for reading alone is granted
//!   reading alone: an app that writes a new file makes it itself and
//!   hands over that file's own descriptor, opened for reading and
//!   writing, with `Add` (the coordinator's word of 2026-12-31);
//! - on a document it reuses, `grant-permissions` only where it held it
//!   already (the coordinator's ruling of 2026-12-31), so that a reused
//!   document stays its first holders' to share; xdg-document-portal
//!   grants it there too;
//! - a name it gives in a directory is a new file's alone, never one
//!   there already;
//! - it grants to another app only what it holds itself, and only on a
//!   document where it holds `grant-permissions`;
//! - it takes back its own permissions always (xdg-document-portal asks
//!   `grant-permissions` for that too), and another's only where it holds
//!   `grant-permissions`;
//! - it deletes a document only where it holds `delete`;
//! - it may not look a document up by its path, ask where one is, or list
//!   an app's: those tell of files outside it.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_app_id::AppId;
use atomos_peer::unit::Principal;
use atomos_syscall::fs::{
    Access, AtFlags, CWD, Mode, OFlags, Stat, accessat, fcntl_getfl, fstat, open_absolute,
    open_beneath, openat, readlinkat, statat,
};
use atomos_syscall_process::Errno;
use bitflags::bitflags;

/// The most documents the store holds at once; the documents of one
/// directory share one descriptor of it.
pub const LIMIT: usize = 16_384;

/// The most documents a confined app holds anything on when it makes one
/// more itself: no app takes the store's whole [`LIMIT`] from the others.
pub const PER_APP: usize = 1_024;

/// The most apps one document is granted to.
pub const GRANTS: usize = 64;

/// The bit of a file's mode that says it is a regular file, `S_IFREG`,
/// and the mask of its type, `S_IFMT`.
const REGULAR: u32 = 0o100_000;
/// `S_IFMT`.
const TYPE: u32 = 0o170_000;

bitflags! {
    /// What an app may do with a document, as the Documents portal names
    /// each: `read`, `write`, `grant-permissions` and `delete`; none by
    /// default.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct Permissions: u8 {
        /// `read`: its file read.
        const READ = 1;
        /// `write`: its file written, truncated and, where it is not there,
        /// made.
        const WRITE = 1 << 1;
        /// `grant-permissions`: what it holds granted to another app.
        const GRANT_PERMISSIONS = 1 << 2;
        /// `delete`: the document deleted -- the document, never its file.
        const DELETE = 1 << 3;
    }
}

/// Each permission and its word, in the portal's order.
const WORDS: [(Permissions, &str); 4] = [
    (Permissions::READ, "read"),
    (Permissions::WRITE, "write"),
    (Permissions::GRANT_PERMISSIONS, "grant-permissions"),
    (Permissions::DELETE, "delete"),
];

impl Permissions {
    /// The permissions `words` name.
    ///
    /// # Errors
    ///
    /// [`Error::Permission`] for a word the portal does not define.
    pub fn read<S: AsRef<str>>(words: &[S]) -> Result<Self, Error> {
        words.iter().try_fold(Self::empty(), |held, word| {
            let word = word.as_ref();
            WORDS
                .iter()
                .find(|(_, known)| *known == word)
                .map(|(permission, _)| held | *permission)
                .ok_or_else(|| Error::Permission(word.to_owned()))
        })
    }

    /// The words of these permissions, in the portal's order.
    #[must_use]
    pub fn words(self) -> Vec<&'static str> {
        WORDS
            .iter()
            .filter(|(permission, _)| self.contains(*permission))
            .map(|(_, word)| *word)
            .collect()
    }
}

/// Why the store refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A permission's word the portal does not define.
    #[error(
        "{0:?} is no permission: the permissions are read, write, grant-permissions and delete"
    )]
    Permission(String),
    /// No document has this id.
    #[error("there is no document {0}")]
    Unknown(String),
    /// The caller may not do this.
    #[error("{caller} may not {what}")]
    Refused {
        /// Who asked.
        caller: Principal,
        /// What it may not do.
        what: String,
    },
    /// A descriptor opened for writing alone: nothing a document can be
    /// read through.
    #[error("the descriptor is opened for writing alone")]
    Unreadable,
    /// A confined app's descriptor opened as a path alone (`O_PATH`): it
    /// proves nothing the app may do with the file.
    #[error(
        "the descriptor is opened as a path alone, which proves nothing an app may do: hand over one opened for reading, or for reading and writing; an app that writes a new file makes it itself and hands over that file's own descriptor, opened for reading and writing, with Add"
    )]
    PathAlone,
    /// The kernel did not say what the descriptor is, or where.
    #[error("what the descriptor is, or where, cannot be told")]
    Unresolved(#[source] Errno),
    /// The name, or its directory, could not be reached.
    #[error("{path} cannot be reached")]
    Unreached {
        /// The name's path.
        path: PathBuf,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
    /// The name is another file than the descriptor by now.
    #[error("{0} is not the file the descriptor names any more")]
    Moved(PathBuf),
    /// A confined app named, in a directory, a name that is there already:
    /// it hands over the file's own descriptor instead.
    #[error(
        "{0} is there already: an app names a new file alone, and hands over the descriptor of one that is there"
    )]
    Exists(PathBuf),
    /// The descriptor names no regular file: a document is one file.
    #[error("{0} is not a regular file")]
    NoFile(PathBuf),
    /// A name that is no single component of a directory.
    #[error("{0:?} is no name in a directory")]
    Name(OsString),
    /// An app id that is no D-Bus name, as an app's unit names its app.
    #[error("{0:?} is no app's id")]
    App(String),
    /// The store holds [`LIMIT`] documents.
    #[error("the store holds {LIMIT} documents, as many as it keeps")]
    Full,
    /// The app holds [`PER_APP`] documents and asked for one more.
    #[error("app {0} holds {PER_APP} documents, as many as an app makes itself")]
    AppFull(String),
    /// The document is granted to [`GRANTS`] apps, and another was asked.
    #[error("document {0} is granted to {GRANTS} apps, as many as one document is")]
    Crowded(String),
    /// The kernel gave no random number for a new document's id.
    #[error("the kernel gave no random number for a document's id")]
    Random(#[source] Errno),
}

/// What became of a name a confined app gave in a directory, not there
/// when it gave it ([`Target::beneath`]): the store makes the file for the
/// app, and the document reaches that file alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fresh {
    /// No file made yet, or the one made gone from the name: the name
    /// reaches nothing until the store makes it again.
    Awaited,
    /// The file the store made at the name, by its device and inode; the
    /// store holds it open meanwhile, so that no other file is given its
    /// number.
    Made(u64, u64),
    /// A file the store did not make was found at the name: the document
    /// reaches nothing, for good.
    Void,
}

/// One document.
#[derive(Debug)]
pub struct Document {
    serial: u64,
    directory: Arc<OwnedFd>,
    path: PathBuf,
    name: OsString,
    directory_key: (u64, u64),
    /// Whether its directory's path led, when it was made, to the
    /// directory it holds: a path looked up by ([`Documents::lookup`]).
    located: bool,
    grants: BTreeMap<String, Permissions>,
    /// Where it is a new name a confined app gave: what became of it. Set
    /// as its file is reached, on the store's one thread.
    fresh: Option<Cell<Fresh>>,
    /// The file the store made for it, held open while the name is it.
    pinned: RefCell<Option<OwnedFd>>,
}

impl Document {
    /// Its serial: given once, never again while the store runs, the
    /// number its nodes in a view are made of.
    #[must_use]
    pub const fn serial(&self) -> u64 {
        self.serial
    }

    /// Its name in its directory.
    #[must_use]
    pub fn name(&self) -> &OsStr {
        &self.name
    }

    /// Its path: the directory's as it was when the document was made, and
    /// the name.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.path.join(&self.name)
    }

    /// What `app` may do with it.
    pub fn granted(&self, app: &str) -> Permissions {
        self.grants
            .get(app)
            .copied()
            .unwrap_or_else(Permissions::empty)
    }

    /// Every app granted anything, and what.
    #[must_use]
    pub const fn grants(&self) -> &BTreeMap<String, Permissions> {
        &self.grants
    }

    /// What became of it, where it is a new name a confined app gave
    /// ([`Fresh`]); none for any other document.
    #[must_use]
    pub fn fresh(&self) -> Option<Fresh> {
        self.fresh.as_ref().map(Cell::get)
    }

    /// [`Errno::ACCESS`] where it is void: a new name a confined app gave
    /// where a file the store did not make was found.
    fn live(&self) -> Result<(), Errno> {
        if self.fresh() == Some(Fresh::Void) {
            Err(Errno::ACCESS)
        } else {
            Ok(())
        }
    }

    /// Whether the file now at its name, of device and inode `key`, is one
    /// it may reach: any, but for a new name a confined app gave, which
    /// reaches the file the store made there alone -- any other voids it
    /// ([`Errno::ACCESS`], now and from then on).
    fn reaches(&self, key: (u64, u64)) -> Result<(), Errno> {
        let Some(fresh) = &self.fresh else {
            return Ok(());
        };
        if fresh.get() == Fresh::Made(key.0, key.1) {
            return Ok(());
        }
        fresh.set(Fresh::Void);
        Err(Errno::ACCESS)
    }

    /// `errno`, the answer at its name; where nothing is there, a new name
    /// whose file the store made awaits the app's making again, and the
    /// file is let go -- whatever comes to the name next is not taken for
    /// it by its number.
    fn gone(&self, errno: Errno) -> Errno {
        if errno == Errno::NOENT
            && let Some(fresh) = &self.fresh
            && matches!(fresh.get(), Fresh::Made(..))
        {
            fresh.set(Fresh::Awaited);
            drop(self.pinned.take());
        }
        errno
    }

    /// Its file's status as the name is now, with no link followed:
    /// [`Errno::NOENT`] where nothing is there, [`Errno::ACCESS`] where it
    /// is anything but a regular file, or a file it may not reach
    /// ([`Fresh`]).
    ///
    /// # Errors
    ///
    /// As said, and what the kernel answered.
    pub fn status(&self) -> Result<Stat, Errno> {
        self.live()?;
        let status = statat(&self.directory, &*self.name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| self.gone(errno))?;
        self.reaches((status.st_dev, status.st_ino))?;
        if status.st_mode & TYPE == REGULAR {
            Ok(status)
        } else {
            Err(Errno::ACCESS)
        }
    }

    /// Its file opened with `flags` (`O_RDONLY`, `O_RDWR`, `O_TRUNC`,
    /// `O_CREAT`), with no link followed anywhere and nothing reached
    /// outside its directory; refused with [`Errno::ACCESS`] where the name
    /// is anything but a regular file, or a file it may not reach
    /// ([`Fresh`]). A name that is a device or a pipe is never opened as
    /// one: the name is first opened as a path alone, its type checked, and
    /// only that file opened again with `flags`. A file made here
    /// (`O_CREAT`) is, for a new name a confined app gave, the one file the
    /// document reaches from then on; a name somebody else made before it
    /// voids the document.
    ///
    /// # Errors
    ///
    /// As said, and what the kernel answered.
    pub fn opened(&self, flags: OFlags, mode: Mode) -> Result<OwnedFd, Errno> {
        self.live()?;
        let name = self.name.as_bytes();
        if flags.contains(OFlags::CREATE) {
            // Made here, never opened as it is: the kernel asks to make a
            // name only where it found none, and whatever came there since
            // -- a device among them -- is refused rather than opened.
            let created = open_beneath(&self.directory, name, flags | OFlags::EXCL, mode);
            let file = match created {
                Ok(file) => regular(file)?,
                Err(Errno::EXIST) => {
                    // Somebody else made the name before the app did.
                    if let Some(fresh) = &self.fresh
                        && fresh.get() == Fresh::Awaited
                    {
                        fresh.set(Fresh::Void);
                    }
                    return Err(Errno::EXIST);
                }
                Err(errno) => return Err(errno),
            };
            if let Some(fresh) = &self.fresh {
                let status = fstat(&file)?;
                fresh.set(Fresh::Made(status.st_dev, status.st_ino));
                // Held open, its number is no other file's while the name
                // is it; where no descriptor is left for that, its device
                // and inode alone tell it.
                drop(self.pinned.replace(file.try_clone().ok()));
            }
            return Ok(file);
        }
        let path = open_beneath(&self.directory, name, OFlags::PATH, Mode::empty())
            .map_err(|errno| self.gone(errno))?;
        let status = fstat(&path)?;
        self.reaches((status.st_dev, status.st_ino))?;
        if status.st_mode & TYPE != REGULAR {
            return Err(Errno::ACCESS);
        }
        // The file the path descriptor holds, opened again through the
        // kernel's own link to it: the same inode, whatever the name is by
        // now.
        let again = format!("/proc/self/fd/{}", path.as_raw_fd());
        atomos_syscall::fs::open(again.as_str(), flags, mode)
    }

    /// Its directory's file system's status.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn file_system(&self) -> Result<atomos_syscall::fs::StatVfs, Errno> {
        atomos_syscall::fs::fstatvfs(&self.directory)
    }
}

/// `file` where it is a regular file; [`Errno::ACCESS`] otherwise.
fn regular(file: OwnedFd) -> Result<OwnedFd, Errno> {
    if fstat(&file)?.st_mode & TYPE == REGULAR {
        Ok(file)
    } else {
        Err(Errno::ACCESS)
    }
}

/// A file a caller hands the store, before it is a document: its
/// directory, held open, and its name there.
#[derive(Debug)]
pub struct Target {
    directory: OwnedFd,
    path: PathBuf,
    name: OsString,
    directory_key: (u64, u64),
    /// Whether `path` led, when it was told, to the directory held.
    located: bool,
    /// A new name a confined app gave ([`Target::beneath`]).
    fresh: bool,
}

impl Target {
    /// The file `file` names: its directory opened with no link followed,
    /// and the name there held to the same file, by device and inode.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] for a descriptor opened for writing alone,
    /// [`Error::Unresolved`] where the kernel does not say what or where it
    /// is, [`Error::NoFile`] for anything but a regular file -- a link held
    /// by its path among them -- [`Error::Unreached`] where its name
    /// cannot be reached, and [`Error::Moved`] where the name is another
    /// file by now.
    pub fn of_file(file: &OwnedFd) -> Result<Self, Error> {
        let flags = fcntl_getfl(file).map_err(Error::Unresolved)?;
        if !flags.contains(OFlags::PATH) && flags.contains(OFlags::WRONLY) {
            return Err(Error::Unreadable);
        }
        let status = fstat(file).map_err(Error::Unresolved)?;
        let path = located(file)?;
        let named = (status.st_mode & TYPE == REGULAR)
            .then(|| path.parent().zip(path.file_name()))
            .flatten();
        let Some((directory, name)) = named else {
            return Err(Error::NoFile(path));
        };
        let target = Self::of_name(directory, name)?;
        let named =
            statat(&target.directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|source| {
                Error::Unreached {
                    path: path.clone(),
                    source,
                }
            })?;
        if (named.st_dev, named.st_ino) != (status.st_dev, status.st_ino) {
            return Err(Error::Moved(path));
        }
        Ok(target)
    }

    /// The name `name` in the directory `directory` names: the directory
    /// held to the descriptor's, by device and inode.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name that is no single component,
    /// [`Error::Unresolved`] where the kernel does not say where the
    /// directory is, [`Error::Unreached`] where its path cannot be reached,
    /// and [`Error::Moved`] where its path is another directory by now.
    pub fn of_directory(directory: &OwnedFd, name: &OsStr) -> Result<Self, Error> {
        let status = fstat(directory).map_err(Error::Unresolved)?;
        let path = located(directory)?;
        let target = Self::of_name(&path, name)?;
        if target.directory_key != (status.st_dev, status.st_ino) {
            return Err(Error::Moved(path));
        }
        Ok(target)
    }

    /// The name `name` a confined app gives in the directory `directory`,
    /// which must not be there yet: the directory opened again beneath its
    /// own descriptor -- never by a path -- and the name looked up there
    /// with no link followed. Where the kernel says the directory is names
    /// the document ([`path`](Self::path)) and reaches nothing. Its
    /// document reaches the file the store makes at the name alone
    /// ([`Fresh`]).
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name that is no single component,
    /// [`Error::Unresolved`] where the kernel does not say what or where the
    /// directory is, [`Error::Unreached`] where it is no directory or the
    /// name cannot be looked up, and [`Error::Exists`] where anything is at
    /// the name.
    pub fn beneath(directory: &OwnedFd, name: &OsStr) -> Result<Self, Error> {
        component(name)?;
        let path = located(directory)?;
        Self::beneath_named(directory, path, name)
    }

    /// [`beneath`](Self::beneath), the directory named `path`: a name for
    /// the document alone, whatever it leads to.
    fn beneath_named(directory: &OwnedFd, path: PathBuf, name: &OsStr) -> Result<Self, Error> {
        // The directory itself, opened anew: `.` is no link.
        let opened = openat(
            directory,
            c".",
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|source| Error::Unreached {
            path: path.clone(),
            source,
        })?;
        match statat(&opened, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err(Error::Exists(path.join(name))),
            Err(Errno::NOENT) => {}
            Err(source) => {
                return Err(Error::Unreached {
                    path: path.join(name),
                    source,
                });
            }
        }
        let status = fstat(&opened).map_err(Error::Unresolved)?;
        let directory_key = (status.st_dev, status.st_ino);
        // The path names the document; whether it leads, in the store's
        // namespace, to the directory held is asked of it, never to reach
        // the file: a document whose path leads elsewhere is not found by
        // it.
        let located = open_absolute(
            path.as_os_str().as_bytes(),
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .and_then(fstat)
        .is_ok_and(|status| (status.st_dev, status.st_ino) == directory_key);
        Ok(Self {
            directory: opened,
            path,
            name: name.to_owned(),
            directory_key,
            located,
            fresh: true,
        })
    }

    /// `name` in the directory at `directory`, opened with no link
    /// followed on the way.
    fn of_name(directory: &Path, name: &OsStr) -> Result<Self, Error> {
        component(name)?;
        let opened = open_absolute(
            directory.as_os_str().as_bytes(),
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|source| Error::Unreached {
            path: directory.to_owned(),
            source,
        })?;
        let status = fstat(&opened).map_err(Error::Unresolved)?;
        Ok(Self {
            directory: opened,
            path: directory.to_owned(),
            name: name.to_owned(),
            directory_key: (status.st_dev, status.st_ino),
            located: true,
            fresh: false,
        })
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.path.join(&self.name)
    }

    /// Whether it is a new name a confined app gave ([`beneath`](Self::beneath)):
    /// a document of its own alone, never one reused.
    #[must_use]
    pub const fn fresh(&self) -> bool {
        self.fresh
    }
}

/// [`Error::Name`] for a name that is no single component of a directory.
fn component(name: &OsStr) -> Result<(), Error> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        Err(Error::Name(name.to_owned()))
    } else {
        Ok(())
    }
}

/// Where the kernel says `descriptor` is: an absolute path. A pipe, a
/// socket or an anonymous file has none ([`Error::NoFile`]); a file
/// deleted since is named by no path it has ([`Error::Unreached`] later).
fn located(descriptor: &OwnedFd) -> Result<PathBuf, Error> {
    let link = format!("/proc/self/fd/{}", descriptor.as_raw_fd());
    let path = readlinkat(CWD, link.as_str()).map_err(Error::Unresolved)?;
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(Error::NoFile(path))
    }
}

/// What `caller` proves it may do with a file by the descriptor it hands
/// over: read through one opened for reading, write through one opened
/// for reading and writing. A path descriptor (`O_PATH`) proves nothing
/// for a confined app (the coordinator's ruling of 2026-12-31): the kernel
/// would answer what the store may through it, never what the app's own
/// confinement lets it -- Landlock does not restrict opening as a path.
/// The host's path descriptor proves what the kernel lets the person do
/// through it, as the portal's Trash judges one (decision 0227).
#[must_use]
pub fn proven(file: &OwnedFd, caller: &Principal) -> Permissions {
    // A descriptor whose flags cannot be read proves nothing.
    let flags = fcntl_getfl(file).unwrap_or(OFlags::WRONLY);
    let through = |access| accessat(file, "", access, AtFlags::EMPTY_PATH).is_ok();
    let (read, write) = match (flags.contains(OFlags::PATH), caller) {
        (true, Principal::App(_)) => (false, false),
        (true, Principal::Host) => (through(Access::READ_OK), through(Access::WRITE_OK)),
        (false, _) => (
            !flags.contains(OFlags::WRONLY),
            flags.contains(OFlags::RDWR),
        ),
    };
    let mut proven = Permissions::empty();
    proven.set(Permissions::READ, read);
    proven.set(Permissions::WRITE, read && write);
    proven
}

/// What `own` holds on the document `id`: a document a confined app
/// holds nothing on is, to it, one that does not exist.
fn held_by(document: &Document, own: &str, id: &str) -> Result<Permissions, Error> {
    let held = document.granted(own);
    if held.is_empty() {
        return Err(Error::Unknown(id.to_owned()));
    }
    Ok(held)
}

/// What one call changed in the table, for [`Documents::undo`]: the
/// documents it made, and what each document it changed granted before.
#[derive(Debug, Default)]
pub struct Changes {
    made: Vec<String>,
    kept: Vec<(String, BTreeMap<String, Permissions>)>,
}

/// Every document the store holds, by id.
#[derive(Debug, Default)]
pub struct Documents {
    by_id: BTreeMap<String, Document>,
    serials: BTreeMap<u64, String>,
    next: u64,
}

impl Documents {
    /// No document.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The document `id`.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Document> {
        self.by_id.get(id)
    }

    /// The document of serial `serial`, and its id.
    #[must_use]
    pub fn by_serial(&self, serial: u64) -> Option<(&str, &Document)> {
        let id = self.serials.get(&serial)?;
        self.by_id.get(id).map(|document| (id.as_str(), document))
    }

    /// Every document `app` is granted anything on, in the order of their
    /// ids.
    pub fn of_app<'a>(&'a self, app: &'a str) -> impl Iterator<Item = (&'a str, &'a Document)> {
        self.by_id
            .iter()
            .filter(move |(_, document)| !document.granted(app).is_empty())
            .map(|(id, document)| (id.as_str(), document))
    }

    /// The document of `target`, made for `caller` -- the one already
    /// there for its directory and name where `reuse` says so -- with
    /// `grants` granted, a grant of no permission left out. A confined
    /// caller grants itself first -- what its descriptor proves, the
    /// service bounds by [`proven`] -- and another app only what it grants
    /// itself, and only with `grant-permissions`, as
    /// [`grant`](Self::grant) holds it. A new name a confined app gave
    /// ([`Target::fresh`]) is always a document of its own, and no other
    /// call reuses it. Its id, eight hexadecimal digits of `random`, where
    /// it is new.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a confined caller that grants another app
    /// more, [`Error::App`] for an app's id that is none, [`Error::Full`]
    /// at [`LIMIT`], [`Error::AppFull`] for a confined caller at
    /// [`PER_APP`], [`Error::Crowded`] for more than [`GRANTS`] apps, and
    /// [`Error::Random`] where `random` fails.
    ///
    /// What it changes is written into `changes`, which
    /// [`undo`](Self::undo) takes back.
    pub fn add(
        &mut self,
        target: Target,
        reuse: bool,
        caller: &Principal,
        grants: &[(String, Permissions)],
        random: &mut dyn FnMut() -> Result<u32, Errno>,
        changes: &mut Changes,
    ) -> Result<String, Error> {
        let grants: Vec<&(String, Permissions)> = grants
            .iter()
            .filter(|(_, permissions)| !permissions.is_empty())
            .collect();
        for (app, _) in &grants {
            if app.parse::<AppId>().is_err() {
                return Err(Error::App(app.clone()));
            }
        }
        if let Principal::App(own) = caller {
            let itself = grants
                .iter()
                .filter(|(app, _)| app == own)
                .fold(Permissions::empty(), |held, (_, granted)| held | *granted);
            for (app, permissions) in &grants {
                if app != own
                    && (!itself.contains(Permissions::GRANT_PERMISSIONS)
                        || !itself.contains(*permissions))
                {
                    return Err(refused(
                        caller,
                        format_args!("grant app {app} {:?} on a document", permissions.words()),
                    ));
                }
            }
        }
        // A new name a confined app gave is a document of its own: none
        // reused for it, nor it for another -- each reaches the file the
        // store makes for it alone.
        let existing = (reuse && !target.fresh)
            .then(|| {
                self.by_id.iter().find(|(_, document)| {
                    document.fresh.is_none()
                        && document.directory_key == target.directory_key
                        && document.name == target.name
                })
            })
            .flatten();
        if let Some((id, document)) = existing {
            let grants = reused(document, id, caller, &grants)?;
            let grants: Vec<&(String, Permissions)> = grants.iter().collect();
            crowded(id, document, grants.iter().map(|(app, _)| app.as_str()))?;
            let id = id.clone();
            self.keep(&id, changes);
            self.by_id
                .entry(id.clone())
                .and_modify(|document| granted(&mut document.grants, &grants));
            return Ok(id);
        }
        if self.by_id.len() >= LIMIT {
            return Err(Error::Full);
        }
        if let Principal::App(own) = caller
            && self.of_app(own).count() >= PER_APP
        {
            return Err(Error::AppFull(own.clone()));
        }
        let id = loop {
            let id = format!("{:08x}", random().map_err(Error::Random)?);
            if !self.by_id.contains_key(&id) {
                break id;
            }
        };
        if grants.len() > GRANTS {
            return Err(Error::Crowded(id));
        }
        let serial = self.next;
        self.next += 1;
        // Documents of one directory hold one descriptor of it; a new name
        // a confined app gave holds the one opened beneath its own
        // descriptor, on the app's mount of the directory, and lends it to
        // none.
        let directory = self
            .by_id
            .values()
            .find(|document| {
                !target.fresh
                    && document.fresh.is_none()
                    && document.directory_key == target.directory_key
            })
            .map_or_else(
                || Arc::new(target.directory),
                |document| Arc::clone(&document.directory),
            );
        let mut document = Document {
            serial,
            directory,
            path: target.path,
            name: target.name,
            directory_key: target.directory_key,
            located: target.located,
            grants: BTreeMap::new(),
            fresh: target.fresh.then_some(Cell::new(Fresh::Awaited)),
            pinned: RefCell::new(None),
        };
        granted(&mut document.grants, &grants);
        self.serials.insert(serial, id.clone());
        self.by_id.insert(id.clone(), document);
        changes.made.push(id.clone());
        Ok(id)
    }

    /// What `id` grants now kept in `changes`, once -- before a change of
    /// a call [`undo`](Self::undo) may take back.
    pub fn keep(&self, id: &str, changes: &mut Changes) {
        if let Some(document) = self.by_id.get(id)
            && !changes.kept.iter().any(|(kept, _)| kept == id)
        {
            changes.kept.push((id.to_owned(), document.grants.clone()));
        }
    }

    /// Everything `changes` holds taken back: what the documents kept
    /// granted before granted again, and the documents made deleted --
    /// a call refused whole leaves the table as it was.
    pub fn undo(&mut self, changes: Changes) {
        for (id, grants) in changes.kept {
            self.by_id
                .entry(id)
                .and_modify(|document| document.grants = grants);
        }
        for id in changes.made {
            let _ = self.delete(&id, &Principal::Host);
        }
    }

    /// `permissions` on `id` granted to `app` by `caller`.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] for no such document or one a confined caller
    /// holds not, [`Error::App`] for an id that is none,
    /// [`Error::Refused`] for a confined caller without
    /// `grant-permissions` on it, or granting what it holds not, and
    /// [`Error::Crowded`] for an app past the document's [`GRANTS`].
    pub fn grant(
        &mut self,
        id: &str,
        app: &str,
        permissions: Permissions,
        caller: &Principal,
    ) -> Result<(), Error> {
        if app.parse::<AppId>().is_err() {
            return Err(Error::App(app.to_owned()));
        }
        let document = self
            .by_id
            .get_mut(id)
            .ok_or_else(|| Error::Unknown(id.to_owned()))?;
        if let Principal::App(own) = caller {
            let held = held_by(document, own, id)?;
            if !held.contains(Permissions::GRANT_PERMISSIONS) || !held.contains(permissions) {
                return Err(refused(
                    caller,
                    format_args!("grant {:?} on document {id}", permissions.words()),
                ));
            }
        }
        if permissions.is_empty() {
            return Ok(());
        }
        crowded(id, document, [app])?;
        *document.grants.entry(app.to_owned()).or_default() |= permissions;
        Ok(())
    }

    /// `permissions` on `id` taken back from `app` by `caller`; an app
    /// left with none is no longer granted the document.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] for no such document or one a confined caller
    /// holds not, and [`Error::Refused`] for a confined caller without
    /// `grant-permissions` on it taking back another's. An app always gives
    /// up its own (the coordinator's ruling of 2026-12-31), where the
    /// portal's `RevokePermissions` asks `grant-permissions` for that too.
    pub fn revoke(
        &mut self,
        id: &str,
        app: &str,
        permissions: Permissions,
        caller: &Principal,
    ) -> Result<(), Error> {
        let document = self
            .by_id
            .get_mut(id)
            .ok_or_else(|| Error::Unknown(id.to_owned()))?;
        if let Principal::App(own) = caller
            && !held_by(document, own, id)?.contains(Permissions::GRANT_PERMISSIONS)
            && app != own
        {
            return Err(refused(
                caller,
                format_args!("take back app {app}'s permissions on document {id}"),
            ));
        }
        if let Some(held) = document.grants.get_mut(app) {
            held.remove(permissions);
            if held.is_empty() {
                document.grants.remove(app);
            }
        }
        Ok(())
    }

    /// The document `id` deleted by `caller` -- the document, never its
    /// file.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] for no such document, and [`Error::Refused`] for
    /// a confined caller without `delete` on it.
    pub fn delete(&mut self, id: &str, caller: &Principal) -> Result<Document, Error> {
        let Entry::Occupied(entry) = self.by_id.entry(id.to_owned()) else {
            return Err(Error::Unknown(id.to_owned()));
        };
        if let Principal::App(own) = caller
            && !entry.get().granted(own).contains(Permissions::DELETE)
        {
            return Err(refused(caller, format_args!("delete document {id}")));
        }
        let document = entry.remove();
        self.serials.remove(&document.serial);
        Ok(document)
    }

    /// How many documents it holds.
    #[must_use]
    pub fn count(&self) -> usize {
        self.by_id.len()
    }

    /// The id of the document whose path is `path`: none where no
    /// document's is, nor where a new name an app gave was named by a path
    /// that led elsewhere ([`Target::beneath`]). The host's alone.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a confined caller.
    pub fn lookup(&self, path: &Path, caller: &Principal) -> Result<Option<&str>, Error> {
        host_only(caller, "look a document up by its path")?;
        Ok(self
            .by_id
            .iter()
            .find(|(_, document)| document.located && document.path() == path)
            .map(|(id, _)| id.as_str()))
    }

    /// The document `id`. The host's alone.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a confined caller, and [`Error::Unknown`]
    /// for no such document.
    pub fn info(&self, id: &str, caller: &Principal) -> Result<&Document, Error> {
        host_only(caller, "ask where a document is")?;
        self.get(id).ok_or_else(|| Error::Unknown(id.to_owned()))
    }

    /// Every document `app` is granted anything on, and its path. The
    /// host's alone.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a confined caller.
    pub fn list(&self, app: &str, caller: &Principal) -> Result<Vec<(String, PathBuf)>, Error> {
        host_only(caller, "list an app's documents")?;
        Ok(self
            .of_app(app)
            .map(|(id, document)| (id.to_owned(), document.path()))
            .collect())
    }
}

/// What `grants` of `caller` come to on the document `id` it reuses: a
/// confined caller is granted no `grant-permissions` it did not hold on it
/// already, and so passes nothing on to another app unless it did (the
/// coordinator's ruling of 2026-12-31). xdg-document-portal grants a
/// caller `grant-permissions` on a document it reuses as on one it makes;
/// here a reused document stays its first holders' to share.
///
/// # Errors
///
/// [`Error::Refused`] for a confined caller without `grant-permissions` on
/// the document that grants another app on it.
fn reused(
    document: &Document,
    id: &str,
    caller: &Principal,
    grants: &[&(String, Permissions)],
) -> Result<Vec<(String, Permissions)>, Error> {
    let Principal::App(own) = caller else {
        return Ok(grants.iter().map(|grant| (*grant).clone()).collect());
    };
    let holds = document
        .granted(own)
        .contains(Permissions::GRANT_PERMISSIONS);
    if !holds && let Some((app, _)) = grants.iter().find(|(app, _)| app != own) {
        return Err(refused(
            caller,
            format_args!(
                "grant app {app} on document {id}, which it reuses without grant-permissions"
            ),
        ));
    }
    Ok(grants
        .iter()
        .map(|(app, permissions)| {
            let mut permissions = *permissions;
            if !holds {
                permissions.remove(Permissions::GRANT_PERMISSIONS);
            }
            (app.clone(), permissions)
        })
        .filter(|(_, permissions)| !permissions.is_empty())
        .collect())
}

/// `grants` added to what `held` grants each app.
fn granted(held: &mut BTreeMap<String, Permissions>, grants: &[&(String, Permissions)]) {
    for (app, permissions) in grants {
        *held.entry(app.clone()).or_default() |= *permissions;
    }
}

/// [`Error::Crowded`] where granting `apps` would grant the document `id`
/// to more than [`GRANTS`] apps.
fn crowded<'a>(
    id: &str,
    document: &'a Document,
    apps: impl IntoIterator<Item = &'a str>,
) -> Result<(), Error> {
    let mut granted: std::collections::BTreeSet<&str> =
        document.grants.keys().map(String::as_str).collect();
    granted.extend(apps);
    if granted.len() > GRANTS {
        Err(Error::Crowded(id.to_owned()))
    } else {
        Ok(())
    }
}

/// Refused for a confined caller.
fn host_only(caller: &Principal, what: &str) -> Result<(), Error> {
    match caller {
        Principal::Host => Ok(()),
        Principal::App(_) => Err(refused(caller, what)),
    }
}

/// `caller` refused `what`.
fn refused(caller: &Principal, what: impl std::fmt::Display) -> Error {
    Error::Refused {
        caller: caller.clone(),
        what: what.to_string(),
    }
}

#[cfg(test)]
mod tests {
    //! Technique: partition by caller kind and permission, boundary
    //! (names, ids, the limit), state transition (granted, taken back,
    //! deleted). Oracle: decision 0334's rules and the Documents portal's
    //! words.

    use std::ffi::OsStr;
    use std::fs::{self, File, OpenOptions};
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt as _;

    use atomos_peer::unit::Principal;
    use atomos_syscall::fs::{Mode, OFlags};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::replacement::{self, Existing, Name};

    use super::{
        Changes, Documents, Error, Fresh, GRANTS, LIMIT, PER_APP, Permissions, Target, proven,
    };

    /// An app.
    const EDITOR: &str = "org.example.Editor";
    /// Another.
    const VIEWER: &str = "org.example.Viewer";

    /// Ids counted up from `start`.
    fn counter(start: u32) -> impl FnMut() -> Result<u32, Errno> {
        let mut next = start;
        move || {
            next += 1;
            Ok(next)
        }
    }

    /// A file `name` holding `contents` under `directory`, opened as
    /// `options` say.
    fn opened(directory: &std::path::Path, name: &str, options: &OpenOptions) -> OwnedFd {
        let path = directory.join(name);
        if !path.exists() {
            fs::write(&path, b"contents").expect("written");
        }
        options.open(path).expect("opened").into()
    }

    /// A read-only descriptor of a file `name` under `directory`.
    fn readable(directory: &std::path::Path, name: &str) -> OwnedFd {
        opened(directory, name, OpenOptions::new().read(true))
    }

    /// Verifies: REQ-DOC-4. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_call_s_changes_taken_back_leave_the_table_as_it_was() {
        let directory = tempfile::tempdir().expect("a directory");
        let target = |name| Target::of_file(&readable(directory.path(), name)).expect("a target");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let viewer = vec![(VIEWER.to_owned(), Permissions::READ)];
        let existing = documents
            .add(
                target("a"),
                false,
                &Principal::Host,
                &viewer,
                &mut random,
                &mut Changes::default(),
            )
            .expect("made");
        let before = documents.get(&existing).expect("there").grants().clone();
        let mut changes = Changes::default();
        documents.keep(&existing, &mut changes);
        documents
            .grant(&existing, EDITOR, Permissions::WRITE, &Principal::Host)
            .expect("granted");
        // Kept once: what it granted before the call's first change.
        documents.keep(&existing, &mut changes);
        documents.keep("nothing", &mut changes);
        let editor = vec![(EDITOR.to_owned(), Permissions::READ)];
        let reused = documents
            .add(
                target("a"),
                true,
                &Principal::Host,
                &editor,
                &mut random,
                &mut changes,
            )
            .expect("reused");
        assert_eq!(reused, existing);
        let made = documents
            .add(
                target("b"),
                false,
                &Principal::Host,
                &editor,
                &mut random,
                &mut changes,
            )
            .expect("made");
        documents.undo(changes);
        assert_eq!(documents.count(), 1);
        assert!(documents.get(&made).is_none());
        assert_eq!(documents.get(&existing).expect("there").grants(), &before);
    }

    /// Verifies: REQ-DOC-1. Technique: partition. Oracle: relation.
    #[test]
    fn every_set_of_permissions_is_its_words_and_back() {
        for bits in 0..16_u8 {
            let permissions = Permissions::from_bits_truncate(bits);
            let words = permissions.words();
            assert_eq!(Permissions::read(&words), Ok(permissions));
        }
        assert_eq!(
            Permissions::all().words(),
            ["read", "write", "grant-permissions", "delete"]
        );
        assert_eq!(
            Permissions::read(&["read", "execute"]),
            Err(Error::Permission("execute".to_owned()))
        );
    }

    /// Verifies: REQ-DOC-3. Technique: partition. Oracle: observation.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_descriptor_proves_what_it_was_opened_for() {
        let home = tempfile::tempdir().expect("a directory");
        let read = Permissions::READ;
        let both = Permissions::READ | Permissions::WRITE;
        let host = Principal::Host;
        let editor = Principal::App(EDITOR.to_owned());
        for caller in [&host, &editor] {
            assert_eq!(proven(&readable(home.path(), "a"), caller), read);
            let read_write = OpenOptions::new().read(true).write(true).clone();
            assert_eq!(proven(&opened(home.path(), "a", &read_write), caller), both);
            let write_only = OpenOptions::new().write(true).clone();
            assert_eq!(
                proven(&opened(home.path(), "a", &write_only), caller),
                Permissions::empty()
            );
        }
        // The host's path descriptor proves what the kernel lets the person
        // do through it.
        let path = atomos_syscall::fs::open(home.path().join("a"), OFlags::PATH, Mode::empty())
            .expect("opened");
        assert_eq!(proven(&path, &host), both);
        fs::set_permissions(
            home.path().join("a"),
            std::os::unix::fs::PermissionsExt::from_mode(0o400),
        )
        .expect("set");
        assert_eq!(proven(&path, &host), read);
        // Another file put at its name after the open: the answer is
        // still the opened file's, the name is never judged again.
        let other = home.path().join("other");
        fs::write(&other, b"other").expect("written");
        replacement::moved(
            Name::path(&other),
            Name::path(&home.path().join("a")),
            Existing::Replaced,
        )
        .expect("renamed over it");
        let read_write = OpenOptions::new().read(true).write(true).clone();
        assert_eq!(
            proven(&opened(home.path(), "a", &read_write), &host),
            both,
            "the name is now a file the person may write"
        );
        assert_eq!(proven(&path, &host), read);
    }

    /// Verifies: REQ-DOC-14, REQ-DOC-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_app_s_path_descriptor_proves_nothing() {
        let home = tempfile::tempdir().expect("a directory");
        fs::write(home.path().join("a"), b"contents").expect("written");
        let editor = Principal::App(EDITOR.to_owned());
        // Where the kernel lets the person -- and so the store -- read and
        // write, an app's path descriptor proves neither: its own
        // confinement, which never restricts opening as a path, is not
        // what the kernel answers. Of a file, and of a directory.
        for (path, flags) in [
            (home.path().join("a"), OFlags::PATH),
            (home.path().to_owned(), OFlags::PATH | OFlags::DIRECTORY),
        ] {
            let held = atomos_syscall::fs::open(&path, flags, Mode::empty()).expect("opened");
            assert_eq!(
                proven(&held, &Principal::Host),
                Permissions::READ | Permissions::WRITE
            );
            assert_eq!(proven(&held, &editor), Permissions::empty(), "{path:?}");
        }
        // A directory opened to read proves read alone.
        let folder: OwnedFd = File::open(home.path()).expect("opened").into();
        assert_eq!(proven(&folder, &editor), Permissions::READ);
    }

    /// Verifies: REQ-DOC-4. Technique: partition. Oracle: observation.
    #[test]
    fn a_target_is_the_name_its_descriptor_still_is() {
        let home = tempfile::tempdir().expect("a directory");
        let file = readable(home.path(), "a.txt");
        let target = Target::of_file(&file).expect("a target");
        assert_eq!(target.path(), home.path().join("a.txt"));
        // Renamed away and another put in its place: no longer the file.
        replacement::moved(
            Name::path(&home.path().join("a.txt")),
            Name::path(&home.path().join("b.txt")),
            Existing::Replaced,
        )
        .expect("renamed");
        fs::write(home.path().join("a.txt"), b"other").expect("written");
        let file_b = file;
        assert!(
            matches!(Target::of_file(&file_b), Ok(target) if target.path() == home.path().join("b.txt"))
        );
        // Deleted: nothing names it.
        let gone = readable(home.path(), "gone.txt");
        fs::remove_file(home.path().join("gone.txt")).expect("removed");
        assert!(matches!(
            Target::of_file(&gone),
            Err(Error::Unreached {
                source: Errno::NOENT,
                ..
            })
        ));
        // Written alone: nothing to read.
        let write_only = opened(home.path(), "a.txt", OpenOptions::new().write(true));
        assert_eq!(Target::of_file(&write_only).err(), Some(Error::Unreadable));
        // A file held by its path with no link followed is the file; a link
        // held so is no file.
        let path_only = |name: &str| {
            atomos_syscall::fs::open(
                home.path().join(name),
                OFlags::PATH | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .expect("opened")
        };
        assert!(
            matches!(Target::of_file(&path_only("a.txt")), Ok(target) if target.path() == home.path().join("a.txt"))
        );
        std::os::unix::fs::symlink("a.txt", home.path().join("link")).expect("linked");
        assert_eq!(
            Target::of_file(&path_only("link")).err(),
            Some(Error::NoFile(home.path().join("link")))
        );
        // A directory, or a pipe, is no file.
        let directory: OwnedFd = File::open(home.path()).expect("opened").into();
        assert!(matches!(Target::of_file(&directory), Err(Error::NoFile(_))));
        let (pipe, _writer) = std::io::pipe().expect("a pipe");
        let pipe = OwnedFd::from(pipe);
        assert!(
            matches!(Target::of_file(&pipe), Err(Error::NoFile(ref path)) if path.is_relative())
        );
    }

    /// Verifies: REQ-DOC-4, REQ-DOC-7. Technique: partition, boundary. Oracle: observation.
    #[test]
    fn a_name_in_a_directory_is_one_component_of_the_directory_still_there() {
        let home = tempfile::tempdir().expect("a directory");
        fs::create_dir(home.path().join("folder")).expect("made");
        let folder: OwnedFd = File::open(home.path().join("folder"))
            .expect("opened")
            .into();
        let target = Target::of_directory(&folder, OsStr::new("new.txt")).expect("a target");
        assert_eq!(target.path(), home.path().join("folder/new.txt"));
        for name in [&b""[..], b".", b"..", b"a/b"] {
            assert_eq!(
                Target::of_directory(&folder, OsStr::from_bytes(name)).err(),
                Some(Error::Name(OsStr::from_bytes(name).to_owned()))
            );
        }
        // Moved, the name is in it where it is now.
        replacement::moved(
            Name::path(&home.path().join("folder")),
            Name::path(&home.path().join("moved")),
            Existing::Replaced,
        )
        .expect("moved");
        let target = Target::of_directory(&folder, OsStr::new("x")).expect("followed");
        assert_eq!(target.path(), home.path().join("moved/x"));
        // Removed, it is nowhere.
        fs::remove_dir(home.path().join("moved")).expect("removed");
        assert!(matches!(
            Target::of_directory(&folder, OsStr::new("x")),
            Err(Error::Unreached {
                source: Errno::NOENT,
                ..
            })
        ));
    }

    /// Verifies: REQ-DOC-3. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_host_grants_any_app_and_an_app_passes_on_only_what_it_holds() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let target = Target::of_file(&readable(home.path(), "a")).expect("a target");
        let id = documents
            .add(
                target,
                false,
                &Principal::Host,
                &[(
                    EDITOR.to_owned(),
                    Permissions::READ | Permissions::GRANT_PERMISSIONS,
                )],
                &mut random,
                &mut Changes::default(),
            )
            .expect("added");
        assert_eq!(id, "00000001");
        let editor = Principal::App(EDITOR.to_owned());
        // It grants what it holds, never more, and only with
        // grant-permissions.
        assert!(matches!(
            documents.grant(&id, VIEWER, Permissions::WRITE, &editor),
            Err(Error::Refused { .. })
        ));
        documents
            .grant(&id, VIEWER, Permissions::READ, &editor)
            .expect("granted");
        let viewer = Principal::App(VIEWER.to_owned());
        assert!(matches!(
            documents.grant(&id, "org.example.Third", Permissions::READ, &viewer),
            Err(Error::Refused { .. })
        ));
        // It takes back its own, and another's only with
        // grant-permissions.
        assert!(matches!(
            documents.revoke(&id, EDITOR, Permissions::READ, &viewer),
            Err(Error::Refused { .. })
        ));
        documents
            .revoke(&id, VIEWER, Permissions::READ, &editor)
            .expect("taken back");
        assert_eq!(
            documents.get(&id).expect("there").granted(VIEWER),
            Permissions::empty()
        );
        assert!(
            !documents
                .get(&id)
                .expect("there")
                .grants()
                .contains_key(VIEWER)
        );
        documents
            .revoke(&id, EDITOR, Permissions::GRANT_PERMISSIONS, &editor)
            .expect("its own");
        // Taken back from an app that holds nothing: nothing to take.
        documents
            .revoke(
                &id,
                "org.example.Third",
                Permissions::READ,
                &Principal::Host,
            )
            .expect("nothing to take");
        assert!(
            !documents
                .get(&id)
                .expect("there")
                .grants()
                .contains_key("org.example.Third")
        );
        // An unknown document, an app's id that is none.
        assert_eq!(
            documents.grant("ffffffff", VIEWER, Permissions::READ, &Principal::Host),
            Err(Error::Unknown("ffffffff".to_owned()))
        );
        assert_eq!(
            documents.revoke("ffffffff", VIEWER, Permissions::READ, &Principal::Host),
            Err(Error::Unknown("ffffffff".to_owned()))
        );
        assert_eq!(
            documents.grant(&id, "no app", Permissions::READ, &Principal::Host),
            Err(Error::App("no app".to_owned()))
        );
        let target = Target::of_file(&readable(home.path(), "b")).expect("a target");
        assert_eq!(
            documents.add(
                target,
                false,
                &Principal::Host,
                &[("x".to_owned(), Permissions::READ)],
                &mut random,
                &mut Changes::default()
            ),
            Err(Error::App("x".to_owned()))
        );
    }

    /// Verifies: REQ-DOC-3. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_app_takes_back_only_where_it_may_grant_and_sees_no_document_it_holds_not() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let mut added = |name: &str, grants: &[(String, Permissions)]| {
            let target = Target::of_file(&readable(home.path(), name)).expect("a target");
            documents
                .add(
                    target,
                    false,
                    &Principal::Host,
                    grants,
                    &mut random,
                    &mut Changes::default(),
                )
                .expect("added")
        };
        let both = Permissions::READ | Permissions::GRANT_PERMISSIONS;
        let first = added(
            "a",
            &[
                (EDITOR.to_owned(), both),
                (VIEWER.to_owned(), Permissions::READ),
            ],
        );
        let second = added(
            "b",
            &[
                (EDITOR.to_owned(), Permissions::READ),
                (VIEWER.to_owned(), Permissions::READ),
            ],
        );
        let third = added("c", &[(VIEWER.to_owned(), both)]);
        let editor = Principal::App(EDITOR.to_owned());
        let viewer = Principal::App(VIEWER.to_owned());
        // Without grant-permissions: not another's.
        assert!(matches!(
            documents.revoke(&first, EDITOR, Permissions::READ, &viewer),
            Err(Error::Refused { .. })
        ));
        // Grant-permissions on the first document is none on the second.
        assert!(matches!(
            documents.revoke(&second, VIEWER, Permissions::READ, &editor),
            Err(Error::Refused { .. })
        ));
        assert!(matches!(
            documents.grant(&second, VIEWER, Permissions::READ, &editor),
            Err(Error::Refused { .. })
        ));
        // A document it holds nothing on is, to it, none at all.
        assert_eq!(
            documents.revoke(&third, VIEWER, Permissions::READ, &editor),
            Err(Error::Unknown(third.clone()))
        );
        assert_eq!(
            documents.grant(&third, EDITOR, Permissions::READ, &editor),
            Err(Error::Unknown(third.clone()))
        );
        // Nothing of it changed a grant.
        assert_eq!(
            documents.get(&first).expect("there").granted(VIEWER),
            Permissions::READ
        );
        assert_eq!(
            documents.get(&second).expect("there").granted(VIEWER),
            Permissions::READ
        );
        assert_eq!(documents.get(&third).expect("there").granted(VIEWER), both);
        // Where it holds grant-permissions it takes back.
        documents
            .revoke(&first, VIEWER, Permissions::READ, &editor)
            .expect("taken back");
        assert_eq!(
            documents.get(&first).expect("there").granted(VIEWER),
            Permissions::empty()
        );
    }

    /// Verifies: REQ-DOC-3. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_app_grants_another_on_a_document_it_makes_what_it_grants_itself() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let editor = Principal::App(EDITOR.to_owned());
        // A confined caller grants another app, on a document it makes,
        // what it grants itself and no more, and only with
        // grant-permissions; a grant of nothing is none.
        let make = |documents: &mut Documents,
                    grants: &[(&str, Permissions)],
                    random: &mut dyn FnMut() -> Result<u32, Errno>| {
            let target = Target::of_file(&readable(home.path(), "b")).expect("a target");
            let grants: Vec<(String, Permissions)> = grants
                .iter()
                .map(|(app, permissions)| ((*app).to_owned(), *permissions))
                .collect();
            documents.add(
                target,
                false,
                &editor,
                &grants,
                random,
                &mut Changes::default(),
            )
        };
        let passing = Permissions::READ | Permissions::GRANT_PERMISSIONS;
        for grants in [
            &[(VIEWER, Permissions::READ)][..],
            &[(EDITOR, Permissions::READ), (VIEWER, Permissions::READ)],
            &[(EDITOR, passing), (VIEWER, Permissions::WRITE)],
        ] {
            assert!(
                matches!(
                    make(&mut documents, grants, &mut random),
                    Err(Error::Refused { .. })
                ),
                "{grants:?}"
            );
        }
        let passed = make(
            &mut documents,
            &[
                (EDITOR, passing),
                (VIEWER, Permissions::READ),
                ("org.example.Third", Permissions::empty()),
            ],
            &mut random,
        )
        .expect("made");
        let grants = documents.get(&passed).expect("there").grants();
        assert_eq!(grants.keys().collect::<Vec<_>>(), [EDITOR, VIEWER]);
    }

    /// Verifies: REQ-DOC-4. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_document_is_reused_by_its_directory_and_name_and_its_id_never_twice() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        // The same id offered twice: the second is drawn again.
        let mut drawn = [7_u32, 7, 9].into_iter();
        let mut random = move || drawn.next().ok_or(Errno::IO);
        let add =
            |documents: &mut Documents, reuse, random: &mut dyn FnMut() -> Result<u32, Errno>| {
                let target = Target::of_file(&readable(home.path(), "a")).expect("a target");
                documents.add(
                    target,
                    reuse,
                    &Principal::Host,
                    &[],
                    random,
                    &mut Changes::default(),
                )
            };
        let first = add(&mut documents, false, &mut random).expect("added");
        assert_eq!(first, "00000007");
        assert_eq!(add(&mut documents, true, &mut random), Ok(first.clone()));
        let second = add(&mut documents, false, &mut random).expect("added");
        assert_eq!(second, "00000009");
        // No random number: no document.
        assert!(matches!(
            add(&mut documents, false, &mut random),
            Err(Error::Random(Errno::IO))
        ));
        let (_, by_serial) = documents
            .by_serial(documents.get(&second).expect("there").serial())
            .expect("by its serial");
        assert_eq!(by_serial.path(), home.path().join("a"));
        assert_eq!(by_serial.name(), "a");
    }

    /// Verifies: REQ-DOC-10. Technique: boundary. Oracle: specification.
    #[test]
    fn the_store_holds_no_more_than_its_limit() {
        let home = tempfile::tempdir().expect("a directory");
        let folder: OwnedFd = File::open(home.path()).expect("opened").into();
        let mut documents = Documents::new();
        let mut random = counter(0);
        for index in 0..LIMIT {
            let target =
                Target::of_directory(&folder, OsStr::new(&format!("{index}"))).expect("a name");
            documents
                .add(
                    target,
                    false,
                    &Principal::Host,
                    &[],
                    &mut random,
                    &mut Changes::default(),
                )
                .expect("added");
        }
        let target = Target::of_directory(&folder, OsStr::new("one more")).expect("a name");
        assert_eq!(
            documents.add(
                target,
                false,
                &Principal::Host,
                &[],
                &mut random,
                &mut Changes::default()
            ),
            Err(Error::Full)
        );
    }

    /// Verifies: REQ-DOC-10. Technique: boundary. Oracle: specification.
    #[test]
    fn an_app_makes_at_most_its_share_and_a_document_reaches_at_most_its_apps() {
        let home = tempfile::tempdir().expect("a directory");
        let folder: OwnedFd = File::open(home.path()).expect("opened").into();
        let mut documents = Documents::new();
        let mut random = counter(0);
        let editor = Principal::App(EDITOR.to_owned());
        let own = [(EDITOR.to_owned(), Permissions::READ)];
        let named = |name: &str| Target::of_directory(&folder, OsStr::new(name)).expect("a name");
        for index in 0..PER_APP {
            documents
                .add(
                    named(&format!("{index}")),
                    false,
                    &editor,
                    &own,
                    &mut random,
                    &mut Changes::default(),
                )
                .expect("added");
        }
        assert_eq!(
            documents.add(
                named("one more"),
                false,
                &editor,
                &own,
                &mut random,
                &mut Changes::default()
            ),
            Err(Error::AppFull(EDITOR.to_owned()))
        );
        // Its share bounds what it makes itself, not what the host gives it.
        assert!(
            documents
                .add(
                    named("given"),
                    false,
                    &Principal::Host,
                    &own,
                    &mut random,
                    &mut Changes::default()
                )
                .is_ok()
        );
        // A document is granted to at most GRANTS apps, however it is asked.
        let apps: Vec<(String, Permissions)> = (0..=GRANTS)
            .map(|index| (format!("org.example.App{index}"), Permissions::READ))
            .collect();
        let before = documents.by_id.len();
        assert!(matches!(
            documents.add(
                named("crowded"),
                false,
                &Principal::Host,
                &apps,
                &mut random,
                &mut Changes::default()
            ),
            Err(Error::Crowded(_))
        ));
        assert_eq!(documents.by_id.len(), before);
        let id = documents
            .add(
                named("shared"),
                false,
                &Principal::Host,
                &apps[..GRANTS],
                &mut random,
                &mut Changes::default(),
            )
            .expect("added");
        let last = &apps[GRANTS].0;
        assert_eq!(
            documents.grant(&id, last, Permissions::READ, &Principal::Host),
            Err(Error::Crowded(id.clone()))
        );
        assert_eq!(
            documents.add(
                named("shared"),
                true,
                &Principal::Host,
                &apps[GRANTS..],
                &mut random,
                &mut Changes::default()
            ),
            Err(Error::Crowded(id.clone()))
        );
        // An app granted already is granted more; nothing granted is no grant.
        documents
            .grant(&id, &apps[0].0, Permissions::WRITE, &Principal::Host)
            .expect("granted");
        documents
            .grant(&id, last, Permissions::empty(), &Principal::Host)
            .expect("nothing to grant");
        assert_eq!(documents.get(&id).expect("there").grants().len(), GRANTS);
    }

    /// Verifies: REQ-DOC-3. Technique: decision-table. Oracle: specification.
    #[test]
    fn deleting_looking_up_and_listing_are_as_each_caller_may() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let editor = Principal::App(EDITOR.to_owned());
        let mut add = |permissions| {
            let target = Target::of_file(&readable(home.path(), "a")).expect("a target");
            documents
                .add(
                    target,
                    false,
                    &Principal::Host,
                    &[(EDITOR.to_owned(), permissions)],
                    &mut random,
                    &mut Changes::default(),
                )
                .expect("added")
        };
        let kept = add(Permissions::READ);
        let deletable = add(Permissions::READ | Permissions::DELETE);
        let path = home.path().join("a");
        assert!(matches!(
            documents.delete(&kept, &editor),
            Err(Error::Refused { .. })
        ));
        assert!(documents.delete(&deletable, &editor).is_ok());
        assert_eq!(
            documents.delete(&deletable, &Principal::Host).err(),
            Some(Error::Unknown(deletable.clone()))
        );
        assert!(documents.by_serial(1).is_none());
        // The host alone looks up, asks and lists.
        assert_eq!(
            documents.lookup(&path, &Principal::Host),
            Ok(Some(kept.as_str()))
        );
        assert_eq!(
            documents.lookup(&home.path().join("b"), &Principal::Host),
            Ok(None)
        );
        assert_eq!(
            documents
                .info(&kept, &Principal::Host)
                .map(super::Document::path),
            Ok(path.clone())
        );
        assert_eq!(
            documents.info("ffffffff", &Principal::Host).err(),
            Some(Error::Unknown("ffffffff".to_owned()))
        );
        assert_eq!(
            documents.list(EDITOR, &Principal::Host),
            Ok(vec![(kept.clone(), path.clone())])
        );
        for refused in [
            documents.lookup(&path, &editor).err(),
            documents.info(&kept, &editor).map(|_| ()).err(),
            documents.list(EDITOR, &editor).map(|_| ()).err(),
        ] {
            assert!(
                matches!(refused, Some(Error::Refused { ref caller, .. }) if *caller == editor),
                "{refused:?}"
            );
        }
        assert_eq!(editor.to_string(), "app org.example.Editor");
        assert_eq!(Principal::Host.to_string(), "the host");
        assert_eq!(
            documents
                .delete(&kept, &Principal::Host)
                .map(|document| document.path()),
            Ok(path)
        );
    }

    /// Verifies: REQ-DOC-7. Technique: partition. Oracle: observation.
    #[test]
    fn a_document_s_file_is_opened_only_where_its_name_is_a_regular_file() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let target = Target::of_file(&readable(home.path(), "a")).expect("a target");
        let id = documents
            .add(
                target,
                false,
                &Principal::Host,
                &[],
                &mut random,
                &mut Changes::default(),
            )
            .expect("added");
        let document = documents.get(&id).expect("there");
        assert!(document.opened(OFlags::RDONLY, Mode::empty()).is_ok());
        assert!(document.status().is_ok());
        assert!(
            document
                .file_system()
                .is_ok_and(|status| status.f_blocks > 0)
        );
        // Made only where it is not there.
        assert_eq!(
            document
                .opened(OFlags::RDWR | OFlags::CREATE, Mode::from_raw_mode(0o600))
                .err(),
            Some(Errno::EXIST)
        );
        fs::remove_file(home.path().join("a")).expect("removed");
        assert_eq!(document.status().err(), Some(Errno::NOENT));
        assert_eq!(
            document.opened(OFlags::RDONLY, Mode::empty()).err(),
            Some(Errno::NOENT)
        );
        fs::create_dir(home.path().join("a")).expect("made");
        assert_eq!(document.status().err(), Some(Errno::ACCESS));
        assert_eq!(
            document.opened(OFlags::RDONLY, Mode::empty()).err(),
            Some(Errno::ACCESS)
        );
        fs::remove_dir(home.path().join("a")).expect("removed");
        std::os::unix::fs::symlink("/etc/hostname", home.path().join("a")).expect("linked");
        assert_eq!(
            document.opened(OFlags::RDONLY, Mode::empty()).err(),
            Some(Errno::ACCESS)
        );
        fs::remove_file(home.path().join("a")).expect("removed");
        let made = document
            .opened(OFlags::RDWR | OFlags::CREATE, Mode::from_raw_mode(0o600))
            .expect("made");
        assert!(atomos_syscall::fs::fstat(&made).is_ok());
    }

    /// What the file of `document` holds, read through it; or what the
    /// kernel answered.
    fn contents(document: &super::Document) -> Result<Vec<u8>, Errno> {
        let file = document.opened(OFlags::RDONLY, Mode::empty())?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut File::from(file), &mut bytes).expect("read");
        Ok(bytes)
    }

    /// The new file of `document`, made through it, holding `contents`.
    fn made(document: &super::Document, contents: &[u8]) -> Result<(), Errno> {
        let file = document.opened(OFlags::RDWR | OFlags::CREATE, Mode::from_raw_mode(0o600))?;
        std::io::Write::write_all(&mut File::from(file), contents).expect("written");
        Ok(())
    }

    /// Verifies: REQ-DOC-3. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_document_another_app_reuses_gives_it_nothing_to_pass_on_or_take_back() {
        /// A third app.
        const THIRD: &str = "org.example.Third";
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let (editor, viewer) = (
            Principal::App(EDITOR.to_owned()),
            Principal::App(VIEWER.to_owned()),
        );
        let passing = Permissions::READ | Permissions::GRANT_PERMISSIONS;
        let target = || Target::of_file(&readable(home.path(), "a")).expect("a target");
        let id = documents
            .add(
                target(),
                false,
                &Principal::Host,
                &[(EDITOR.to_owned(), passing)],
                &mut random,
                &mut Changes::default(),
            )
            .expect("made");
        // The viewer reuses it, asking what an app is granted on a
        // document it makes: read, and no grant-permissions.
        let mut reuse =
            |documents: &mut Documents, caller: &Principal, grants: &[(&str, Permissions)]| {
                let grants: Vec<(String, Permissions)> = grants
                    .iter()
                    .map(|(app, permissions)| ((*app).to_owned(), *permissions))
                    .collect();
                documents.add(
                    target(),
                    true,
                    caller,
                    &grants,
                    &mut random,
                    &mut Changes::default(),
                )
            };
        assert_eq!(
            reuse(&mut documents, &viewer, &[(VIEWER, passing)]),
            Ok(id.clone())
        );
        let granted = |documents: &Documents, app| documents.get(&id).expect("there").granted(app);
        assert_eq!(granted(&documents, VIEWER), Permissions::READ);
        // So it neither takes back the first app's permission nor grants a
        // third, by a grant or by reusing the document again.
        assert!(matches!(
            documents.revoke(&id, EDITOR, Permissions::READ, &viewer),
            Err(Error::Refused { .. })
        ));
        assert!(matches!(
            documents.grant(&id, THIRD, Permissions::READ, &viewer),
            Err(Error::Refused { .. })
        ));
        assert!(matches!(
            reuse(
                &mut documents,
                &viewer,
                &[(VIEWER, passing), (THIRD, Permissions::READ)]
            ),
            Err(Error::Refused { .. })
        ));
        assert_eq!(granted(&documents, EDITOR), passing);
        assert_eq!(granted(&documents, THIRD), Permissions::empty());
        // An app that held grant-permissions keeps it, and passes on.
        assert_eq!(
            reuse(
                &mut documents,
                &editor,
                &[(EDITOR, passing), (THIRD, Permissions::READ)]
            ),
            Ok(id.clone())
        );
        assert_eq!(granted(&documents, EDITOR), passing);
        assert_eq!(granted(&documents, THIRD), Permissions::READ);
        // And an app always gives up its own entry.
        documents
            .revoke(&id, VIEWER, Permissions::READ, &viewer)
            .expect("its own");
        assert_eq!(granted(&documents, VIEWER), Permissions::empty());
        // One it holds nothing on stays, to it, none at all.
        assert_eq!(
            documents.revoke(&id, VIEWER, Permissions::READ, &viewer),
            Err(Error::Unknown(id.clone()))
        );
    }

    /// Verifies: REQ-DOC-14. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_name_an_app_gives_is_looked_up_beneath_the_directory_it_handed_over() {
        let home = tempfile::tempdir().expect("a directory");
        let (handed, elsewhere) = (home.path().join("handed"), home.path().join("elsewhere"));
        fs::create_dir(&handed).expect("made");
        fs::create_dir(&elsewhere).expect("made");
        fs::write(elsewhere.join("taken.txt"), b"elsewhere's").expect("written");
        fs::write(handed.join("kept.txt"), b"kept").expect("written");
        let folder: OwnedFd = File::open(&handed).expect("opened").into();
        // The directory's path, as the store reads it, leads elsewhere: the
        // name is looked up beneath the descriptor all the same, and the
        // path names the document alone.
        let target = Target::beneath_named(&folder, elsewhere.clone(), OsStr::new("taken.txt"))
            .expect("not there beneath the descriptor");
        assert_eq!(target.path(), elsewhere.join("taken.txt"));
        assert!(target.fresh());
        assert_eq!(
            Target::beneath_named(&folder, elsewhere.clone(), OsStr::new("kept.txt")).err(),
            Some(Error::Exists(elsewhere.join("kept.txt")))
        );
        let mut documents = Documents::new();
        let editor = Principal::App(EDITOR.to_owned());
        let id = documents
            .add(
                target,
                false,
                &editor,
                &[(EDITOR.to_owned(), Permissions::READ | Permissions::WRITE)],
                &mut counter(0),
                &mut Changes::default(),
            )
            .expect("added");
        made(documents.get(&id).expect("there"), b"made").expect("made");
        assert_eq!(fs::read(handed.join("taken.txt")).expect("read"), b"made");
        // Named by a path that leads elsewhere, it is not found by it.
        assert_eq!(
            documents.lookup(&elsewhere.join("taken.txt"), &Principal::Host),
            Ok(None)
        );
        assert_eq!(
            fs::read(elsewhere.join("taken.txt")).expect("read"),
            b"elsewhere's"
        );
        // Moved, and a link to the other planted where it was: the name is
        // still looked up where the directory is now.
        let moved = home.path().join("moved");
        replacement::moved(Name::path(&handed), Name::path(&moved), Existing::Replaced)
            .expect("moved");
        std::os::unix::fs::symlink(&elsewhere, &handed).expect("linked");
        let target = Target::beneath(&folder, OsStr::new("new.txt")).expect("a target");
        assert_eq!(target.path(), moved.join("new.txt"));
        let id = documents
            .add(
                target,
                false,
                &editor,
                &[(EDITOR.to_owned(), Permissions::READ)],
                &mut counter(10),
                &mut Changes::default(),
            )
            .expect("added");
        assert_eq!(
            documents.lookup(&moved.join("new.txt"), &Principal::Host),
            Ok(Some(id.as_str()))
        );
        assert_eq!(
            Target::beneath(&folder, OsStr::new("kept.txt")).err(),
            Some(Error::Exists(moved.join("kept.txt")))
        );
        for name in [&b""[..], b".", b"..", b"a/b"] {
            assert_eq!(
                Target::beneath(&folder, OsStr::from_bytes(name)).err(),
                Some(Error::Name(OsStr::from_bytes(name).to_owned()))
            );
        }
        // A name the kernel will not look up is refused as unreached, never
        // taken for one not there.
        let long = "x".repeat(300);
        assert!(matches!(
            Target::beneath(&folder, OsStr::new(&long)),
            Err(Error::Unreached {
                source: Errno::NAMETOOLONG,
                ..
            })
        ));
        // A file's descriptor is no directory to look a name up in.
        let file: OwnedFd = File::open(moved.join("kept.txt")).expect("opened").into();
        assert!(matches!(
            Target::beneath(&file, OsStr::new("x")),
            Err(Error::Unreached {
                source: Errno::NOTDIR,
                ..
            })
        ));
    }

    /// Verifies: REQ-DOC-14. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_app_names_no_file_there_already_and_proves_one_by_its_own_descriptor() {
        let home = tempfile::tempdir().expect("a directory");
        fs::write(home.path().join("there.txt"), b"the person's").expect("written");
        std::os::unix::fs::symlink("there.txt", home.path().join("link")).expect("linked");
        fs::create_dir(home.path().join("folder")).expect("made");
        let directory: OwnedFd = File::open(home.path()).expect("opened").into();
        for name in ["there.txt", "link", "folder"] {
            // Anything at the name is refused to an app ...
            assert_eq!(
                Target::beneath(&directory, OsStr::new(name)).err(),
                Some(Error::Exists(home.path().join(name)))
            );
            // ... and the host names it as before.
            assert_eq!(
                Target::of_directory(&directory, OsStr::new(name)).map(|target| target.path()),
                Ok(home.path().join(name))
            );
        }
        // The file's own descriptor, opened to read, proves read alone.
        let read_only = readable(home.path(), "there.txt");
        let editor = Principal::App(EDITOR.to_owned());
        assert_eq!(proven(&read_only, &editor), Permissions::READ);
        assert!(!Target::of_file(&read_only).expect("a target").fresh());
    }

    /// Verifies: REQ-DOC-14, REQ-DOC-7. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_new_name_an_app_gives_reaches_the_file_the_store_made_alone() {
        let home = tempfile::tempdir().expect("a directory");
        let folder: OwnedFd = File::open(home.path()).expect("opened").into();
        let mut documents = Documents::new();
        let mut random = counter(0);
        let editor = Principal::App(EDITOR.to_owned());
        let both = [(EDITOR.to_owned(), Permissions::READ | Permissions::WRITE)];
        // Asked to reuse, as an app may ask: a new name is its own alone.
        let mut fresh = |documents: &mut Documents, name: &str| {
            let target = Target::beneath(&folder, OsStr::new(name)).expect("not there");
            documents
                .add(
                    target,
                    true,
                    &editor,
                    &both,
                    &mut random,
                    &mut Changes::default(),
                )
                .expect("added")
        };
        let path = |name: &str| home.path().join(name);
        // Somebody else makes the name before the app does: the document
        // reaches nothing there, and nothing more for good.
        let early = fresh(&mut documents, "early.txt");
        let document = documents.get(&early).expect("there");
        assert_eq!(document.fresh(), Some(Fresh::Awaited));
        assert_eq!(document.status().err(), Some(Errno::NOENT));
        fs::write(path("early.txt"), b"somebody else's").expect("written");
        assert_eq!(contents(document).err(), Some(Errno::ACCESS));
        assert_eq!(document.fresh(), Some(Fresh::Void));
        assert_eq!(document.status().err(), Some(Errno::ACCESS));
        fs::remove_file(path("early.txt")).expect("removed");
        assert_eq!(made(document, b"x").err(), Some(Errno::ACCESS));
        assert!(!path("early.txt").exists());
        // Somebody else makes it just before the app's own making: refused
        // as there, and void.
        let raced = fresh(&mut documents, "raced.txt");
        let document = documents.get(&raced).expect("there");
        fs::write(path("raced.txt"), b"somebody else's").expect("written");
        assert_eq!(made(document, b"x").err(), Some(Errno::EXIST));
        assert_eq!(document.fresh(), Some(Fresh::Void));
        assert_eq!(document.status().err(), Some(Errno::ACCESS));
        assert_eq!(
            fs::read(path("raced.txt")).expect("read"),
            b"somebody else's"
        );
        // The app's own: made by the store, and reached.
        let own = fresh(&mut documents, "own.txt");
        let document = documents.get(&own).expect("there");
        made(document, b"mine").expect("made");
        let status = document.status().expect("its own");
        assert_eq!(
            document.fresh(),
            Some(Fresh::Made(status.st_dev, status.st_ino))
        );
        assert_eq!(contents(document), Ok(b"mine".to_vec()));
        // Gone, it awaits the app's making again, and made again by the
        // app is its own still.
        fs::remove_file(path("own.txt")).expect("removed");
        assert_eq!(document.status().err(), Some(Errno::NOENT));
        assert_eq!(document.fresh(), Some(Fresh::Awaited));
        made(document, b"mine again").expect("made");
        assert_eq!(contents(document), Ok(b"mine again".to_vec()));
        // Another file renamed over it: void.
        fs::write(path("other"), b"somebody else's").expect("written");
        replacement::moved(
            Name::path(&path("other")),
            Name::path(&path("own.txt")),
            Existing::Replaced,
        )
        .expect("renamed over it");
        assert_eq!(contents(document).err(), Some(Errno::ACCESS));
        assert_eq!(document.fresh(), Some(Fresh::Void));
        // Gone and somebody else's put there before the store looked
        // again: void -- the made file, held open, gave nobody its number.
        let held = fresh(&mut documents, "held.txt");
        let document = documents.get(&held).expect("there");
        made(document, b"mine").expect("made");
        fs::remove_file(path("held.txt")).expect("removed");
        fs::write(path("held.txt"), b"somebody else's").expect("written");
        assert_eq!(contents(document).err(), Some(Errno::ACCESS));
        assert_eq!(document.fresh(), Some(Fresh::Void));
        // Neither reused nor reusing: the app's document of a name and the
        // host's, each asked to reuse, are two.
        let apps = fresh(&mut documents, "shared.txt");
        let target = Target::of_directory(&folder, OsStr::new("shared.txt")).expect("a target");
        let hosts = documents
            .add(
                target,
                true,
                &Principal::Host,
                &[],
                &mut counter(100),
                &mut Changes::default(),
            )
            .expect("added");
        assert_ne!(hosts, apps);
        assert_eq!(documents.get(&hosts).expect("there").fresh(), None);
        let again = fresh(&mut documents, "shared.txt");
        assert!(again != apps && again != hosts);
    }

    /// Verifies: REQ-PERM-299. Technique: boundary values of the depth a
    /// link is planted at on a document's directory's path -- each folder
    /// of `a/b/c` in turn taken away and a link to a copy elsewhere put at
    /// its name. Oracle: open(2): the path is opened from the root name by
    /// name with `O_NOFOLLOW | O_DIRECTORY`, which a link answers
    /// `ENOTDIR`, so the copy's document is never reached.
    #[test]
    fn a_link_planted_at_any_depth_of_a_directory_s_path_reaches_nothing() {
        let home = tempfile::tempdir().expect("a home");
        let home = fs::canonicalize(home.path()).expect("its path through no link");
        let (inside, copy) = (home.join("inside"), home.join("copy"));
        let names = ["a", "b", "c"];
        let deep: std::path::PathBuf = names.iter().collect();
        for depth in 0..names.len() {
            fs::create_dir_all(inside.join(&deep)).expect("made");
            fs::create_dir_all(copy.join(&deep)).expect("made");
            fs::write(copy.join(&deep).join("doc.txt"), b"elsewhere's").expect("written");
            let planted: std::path::PathBuf = names[..=depth].iter().collect();
            fs::remove_dir_all(inside.join(&planted)).expect("taken away");
            std::os::unix::fs::symlink(copy.join(&planted), inside.join(&planted)).expect("linked");
            assert!(
                matches!(
                    Target::of_name(&inside.join(&deep), OsStr::new("doc.txt")),
                    Err(Error::Unreached {
                        source: Errno::NOTDIR,
                        ..
                    })
                ),
                "depth {depth}"
            );
            fs::remove_dir_all(&inside).expect("taken away");
            fs::remove_dir_all(&copy).expect("taken away");
        }
    }
}
