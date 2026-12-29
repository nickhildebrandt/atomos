// SPDX-License-Identifier: Apache-2.0

//! The documents and who may reach them (decision 0334): each document one
//! name in one directory of the person's, and for each app the permissions
//! it was granted on it.
//!
//! **A document is a name in a directory held open.** The directory is
//! held by a descriptor opened when the document was made, with no link
//! followed on the way (`RESOLVE_NO_SYMLINKS`): a directory renamed or
//! moved since takes the document with it, and a link planted where it
//! was sends nothing elsewhere. The name is a name in that directory and
//! never a path: whatever is reached through the document is that name's
//! regular file at the moment it is reached, opened with no link followed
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
//! **What a caller may.** The host -- every process of the person's outside
//! an app's unit -- may do all the person may: make documents, grant and
//! take back any permission, delete, look up and list. A confined app
//! reaches only what it was given, and passes on only what it holds:
//!
//! - a document it makes is granted to it with what its own descriptor
//!   proves it may -- read through a descriptor that reads, write through
//!   one that reads and writes ([`proven`]) -- and `grant-permissions`
//!   and `delete` beside them where it is its own alone; a document it
//!   reuses -- which may be another's, given by the person -- with what
//!   its descriptor proves alone, and `grant-permissions` or `delete` only
//!   where it held them already, so that no app passes on, or takes from
//!   another app, what the person gave (decision 0334, amended
//!   2026-12-24);
//! - it grants to another app only what it holds itself, and only on a
//!   document where it holds `grant-permissions`;
//! - it takes back its own permissions always, and another's only where it
//!   holds `grant-permissions`;
//! - it deletes a document only where it holds `delete`;
//! - it may not look a document up by its path, ask where one is, or list
//!   an app's: those tell of files outside it.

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
    Access, AtFlags, CWD, Mode, OFlags, ResolveFlags, Stat, accessat, fcntl_getfl, fstat, openat2,
    readlinkat, statat,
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
    /// A descriptor opened for writing alone, or in the access mode `3`:
    /// nothing a document can be read through.
    #[error(
        "the descriptor cannot be read through: it is opened for writing alone, or for neither"
    )]
    Unreadable,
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

/// One document.
#[derive(Debug)]
pub struct Document {
    serial: u64,
    directory: Arc<OwnedFd>,
    path: PathBuf,
    name: OsString,
    directory_key: (u64, u64),
    grants: BTreeMap<String, Permissions>,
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

    /// Its file's status as the name is now, with no link followed:
    /// [`Errno::NOENT`] where nothing is there, [`Errno::ACCESS`] where it
    /// is anything but a regular file.
    ///
    /// # Errors
    ///
    /// As said, and what the kernel answered.
    pub fn status(&self) -> Result<Stat, Errno> {
        let status = statat(&self.directory, &*self.name, AtFlags::SYMLINK_NOFOLLOW)?;
        if status.st_mode & TYPE == REGULAR {
            Ok(status)
        } else {
            Err(Errno::ACCESS)
        }
    }

    /// Its file opened with `flags` (`O_RDONLY`, `O_RDWR`, `O_TRUNC`,
    /// `O_CREAT`), with no link followed anywhere and nothing reached
    /// outside its directory; refused with [`Errno::ACCESS`] where the name
    /// is anything but a regular file. A name that is a device or a pipe is
    /// never opened as one: the name is first opened as a path alone, its
    /// type checked, and only that file opened again with `flags`.
    ///
    /// # Errors
    ///
    /// As said, and what the kernel answered.
    pub fn opened(&self, flags: OFlags, mode: Mode) -> Result<OwnedFd, Errno> {
        let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH;
        let base = OFlags::NOFOLLOW;
        if flags.contains(OFlags::CREATE) {
            // Made here, never opened as it is: the kernel asks to make a
            // name only where it found none, and whatever came there since
            // -- a device among them -- is refused rather than opened.
            let file = openat2(
                &self.directory,
                &*self.name,
                flags | base | OFlags::EXCL,
                mode,
                resolve,
            )?;
            return regular(file);
        }
        let path = openat2(
            &self.directory,
            &*self.name,
            OFlags::PATH | base,
            Mode::empty(),
            resolve,
        )?;
        let path = regular(path)?;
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
}

impl Target {
    /// The file `file` names: its directory opened with no link followed,
    /// and the name there held to the same file, by device and inode.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] for a descriptor that cannot read -- opened
    /// for writing alone, or in the access mode that reads nothing --,
    /// [`Error::Unresolved`] where the kernel does not say what or where it
    /// is, [`Error::NoFile`] for anything but a regular file -- a link held
    /// by its path among them -- [`Error::Unreached`] where its name
    /// cannot be reached, and [`Error::Moved`] where the name is another
    /// file by now.
    pub fn of_file(file: &OwnedFd) -> Result<Self, Error> {
        let flags = fcntl_getfl(file).map_err(Error::Unresolved)?;
        // Its access mode read whole, by the one reader.
        if !flags.contains(OFlags::PATH) && atomos_syscall::io::Access::of(flags).is_none() {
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

    /// `name` in the directory at `directory`, opened with no link
    /// followed on the way.
    fn of_name(directory: &Path, name: &OsStr) -> Result<Self, Error> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
            return Err(Error::Name(name.to_owned()));
        }
        let opened = openat2(
            CWD,
            directory,
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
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
        })
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.path.join(&self.name)
    }

    /// What a descriptor of its directory that proves `directory`
    /// ([`proven`]) proves of the name: all of it where the name is not
    /// there yet -- `write` then makes the file --, and where a file is
    /// there, no more than the person may do with that file, asked of the
    /// kernel on the very file the name holds; nothing where the name
    /// holds anything but a regular file, or cannot be looked at. A file
    /// read-only to the person in a directory they may write never
    /// becomes writable through its document (decision 0334, amended
    /// 2026-12-24).
    #[must_use]
    pub fn named_proof(&self, directory: Permissions) -> Permissions {
        let opened = openat2(
            &self.directory,
            &*self.name,
            OFlags::PATH | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
        );
        match opened.and_then(regular) {
            Ok(file) => directory & proven(&file),
            Err(Errno::NOENT) => directory,
            Err(_) => Permissions::empty(),
        }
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

/// What a confined app proves it may do with a file by the descriptor it
/// hands over: read through any that reads -- a path descriptor where the
/// kernel lets the person read through it -- and write through one opened
/// for reading and writing, or a path descriptor the kernel lets the
/// person write through, as the portal's Trash judges a descriptor
/// (decision 0227).
#[must_use]
pub fn proven(file: &OwnedFd) -> Permissions {
    // A descriptor whose flags cannot be read proves nothing.
    let flags = fcntl_getfl(file).unwrap_or(OFlags::WRONLY);
    let through = |access| accessat(file, "", access, AtFlags::EMPTY_PATH).is_ok();
    let (read, write) = if flags.contains(OFlags::PATH) {
        (through(Access::READ_OK), through(Access::WRITE_OK))
    } else {
        // Its access mode read whole: writing alone, and the mode that
        // reads and writes nothing, read nothing.
        let opened = atomos_syscall::io::Access::of(flags);
        (
            opened.is_some(),
            opened == Some(atomos_syscall::io::Access::ReadWrite),
        )
    };
    let mut proven = Permissions::empty();
    proven.set(Permissions::READ, read);
    proven.set(Permissions::WRITE, read && write);
    proven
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
    /// [`grant`](Self::grant) holds it. On a document it reuses it is
    /// granted `grant-permissions` and `delete` only where it holds them
    /// already: the document may be another's, given to it by the person,
    /// and reusing it passes on nothing the person did not grant. Its id, eight hexadecimal digits of
    /// `random`, where it is new.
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
        let mut grants: Vec<(String, Permissions)> = grants
            .iter()
            .filter(|(_, permissions)| !permissions.is_empty())
            .cloned()
            .collect();
        for (app, _) in &grants {
            if app.parse::<AppId>().is_err() {
                return Err(Error::App(app.clone()));
            }
        }
        let existing = reuse
            .then(|| {
                self.by_id.iter().find(|(_, document)| {
                    document.directory_key == target.directory_key && document.name == target.name
                })
            })
            .flatten();
        if let Principal::App(own) = caller {
            let mut itself = grants
                .iter()
                .filter(|(app, _)| app == own)
                .fold(Permissions::empty(), |held, (_, granted)| held | *granted);
            // A document reused is another's as well: what its descriptor
            // proves -- read, write -- is the caller's, and passing it on
            // or deleting it only where it holds that already, which the
            // person granted it (decision 0334, amended 2026-12-24).
            if let Some((_, document)) = existing {
                let passing = Permissions::GRANT_PERMISSIONS | Permissions::DELETE;
                itself = itself.difference(passing) | (itself & document.granted(own));
                for (app, granted) in &mut grants {
                    if app == own {
                        *granted = itself;
                    }
                }
            }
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
        let grants: Vec<&(String, Permissions)> = grants.iter().collect();
        if let Some((id, document)) = existing {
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
        // Documents of one directory hold one descriptor of it.
        let directory = self
            .by_id
            .values()
            .find(|document| document.directory_key == target.directory_key)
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
            grants: BTreeMap::new(),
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
    /// [`Error::Unknown`] for no such document, [`Error::App`] for an id
    /// that is none, [`Error::Refused`] for a confined caller without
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
            let held = document.granted(own);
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
    /// [`Error::Unknown`] for no such document, and [`Error::Refused`] for
    /// a confined caller that takes another's without `grant-permissions`.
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
            && own != app
            && !document
                .granted(own)
                .contains(Permissions::GRANT_PERMISSIONS)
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
    /// document's is. The host's alone.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for a confined caller.
    pub fn lookup(&self, path: &Path, caller: &Principal) -> Result<Option<&str>, Error> {
        host_only(caller, "look a document up by its path")?;
        Ok(self
            .by_id
            .iter()
            .find(|(_, document)| document.path() == path)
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

    use super::{Changes, Documents, Error, GRANTS, LIMIT, PER_APP, Permissions, Target, proven};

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
    fn a_descriptor_proves_what_it_was_opened_for() {
        let home = tempfile::tempdir().expect("a directory");
        let read = Permissions::READ;
        let both = Permissions::READ | Permissions::WRITE;
        assert_eq!(proven(&readable(home.path(), "a")), read);
        let read_write = OpenOptions::new().read(true).write(true).clone();
        assert_eq!(proven(&opened(home.path(), "a", &read_write)), both);
        let write_only = OpenOptions::new().write(true).clone();
        assert_eq!(
            proven(&opened(home.path(), "a", &write_only)),
            Permissions::empty()
        );
        // The access mode 3, judged as reading and writing at the open,
        // reads and writes nothing through the descriptor: it proves
        // nothing (as before `Access::of`, by `read && write`: a
        // regression test of the one reader, not of a gap).
        let neither = atomos_syscall::fs::open(
            home.path().join("a"),
            OFlags::WRONLY | OFlags::RDWR,
            Mode::empty(),
        )
        .expect("opened");
        assert_eq!(proven(&neither), Permissions::empty());
        // A path descriptor proves what the kernel lets the person do
        // through it.
        let path = atomos_syscall::fs::open(home.path().join("a"), OFlags::PATH, Mode::empty())
            .expect("opened");
        assert_eq!(proven(&path), both);
        atomos_testkit::mode::set(home.path().join("a"), 0o400).expect("set");
        assert_eq!(proven(&path), read);
    }

    /// Verifies: REQ-DOC-3. Technique: attack (a file read-only to the
    /// person in a directory they may write, named through a path
    /// descriptor of the directory), partition of what the name holds.
    /// Oracle: specification (decision 0334, amended 2026-12-24) and the
    /// kernel's own answer for the file.
    #[test]
    fn a_name_in_a_directory_proves_no_more_than_the_file_there_allows() {
        let home = tempfile::tempdir().expect("a directory");
        let both = Permissions::READ | Permissions::WRITE;
        let mode = |name: &str, mode: u32| {
            atomos_testkit::mode::set(home.path().join(name), mode).expect("set");
        };
        for (name, file_mode) in [("read-only", 0o444), ("own", 0o600), ("closed", 0o000)] {
            fs::write(home.path().join(name), b"kept").expect("written");
            mode(name, file_mode);
        }
        std::os::unix::fs::symlink(home.path().join("own"), home.path().join("link"))
            .expect("linked");
        fs::create_dir(home.path().join("folder")).expect("made");
        let directory =
            atomos_syscall::fs::open(home.path(), OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
                .expect("opened");
        let listed: OwnedFd = File::open(home.path()).expect("opened").into();
        let named = |folder: &OwnedFd, name: &str| {
            let target = Target::of_directory(folder, OsStr::new(name)).expect("a target");
            target.named_proof(proven(folder))
        };
        assert_eq!(
            proven(&directory),
            both,
            "the directory is the person's to write"
        );
        assert_eq!(named(&directory, "read-only"), Permissions::READ);
        assert_eq!(named(&directory, "own"), both);
        assert_eq!(named(&directory, "not-yet"), both, "write makes the file");
        for nothing in ["closed", "link", "folder"] {
            assert_eq!(
                named(&directory, nothing),
                Permissions::empty(),
                "{nothing}"
            );
        }
        // A directory opened to list proves reading alone, whatever the
        // file allows.
        assert_eq!(named(&listed, "own"), Permissions::READ);
        assert_eq!(named(&listed, "not-yet"), Permissions::READ);
    }

    /// Verifies: REQ-DOC-4. Technique: partition. Oracle: observation.
    #[test]
    fn a_target_is_the_name_its_descriptor_still_is() {
        let home = tempfile::tempdir().expect("a directory");
        let file = readable(home.path(), "a.txt");
        let target = Target::of_file(&file).expect("a target");
        assert_eq!(target.path(), home.path().join("a.txt"));
        // Renamed away and another put in its place: no longer the file.
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&home.path().join("a.txt")),
            atomos_syscall_process::replacement::Name::path(&home.path().join("b.txt")),
            atomos_syscall_process::replacement::Existing::Replaced,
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
        // The access mode 3, which reads and writes nothing.
        let neither = atomos_syscall::fs::open(
            home.path().join("a.txt"),
            OFlags::WRONLY | OFlags::RDWR,
            Mode::empty(),
        )
        .expect("opened");
        assert_eq!(Target::of_file(&neither).err(), Some(Error::Unreadable));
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
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&home.path().join("folder")),
            atomos_syscall_process::replacement::Name::path(&home.path().join("moved")),
            atomos_syscall_process::replacement::Existing::Replaced,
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

    /// Verifies: REQ-DOC-3. Technique: attack (an app that reaches a file
    /// asks to reuse the document the person gave another app of it, to
    /// take that grant back or pass the document on), decision table.
    /// Oracle: specification (decision 0334, amended 2026-12-24: passing a
    /// document on is the person's grant alone).
    #[test]
    fn reusing_a_document_passes_on_nothing_the_person_did_not_grant() {
        let home = tempfile::tempdir().expect("a directory");
        let target = || Target::of_file(&readable(home.path(), "shared")).expect("a target");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let editor = Principal::App(EDITOR.to_owned());
        let held = |documents: &Documents, id: &str, app: &str| {
            documents.get(id).expect("there").granted(app)
        };
        // The person gives the viewer the document, to read alone.
        let given = documents
            .add(
                target(),
                false,
                &Principal::Host,
                &[(VIEWER.to_owned(), Permissions::READ)],
                &mut random,
                &mut Changes::default(),
            )
            .expect("made");
        // The editor reaches the file itself and reuses the document,
        // asking what an app's own document grants it, and to pass it on.
        let all = Permissions::all();
        let asked = |app: &str, permissions| vec![(app.to_owned(), permissions)];
        let reused = documents
            .add(
                target(),
                true,
                &editor,
                &asked(EDITOR, all.difference(Permissions::WRITE)),
                &mut random,
                &mut Changes::default(),
            )
            .expect("reused");
        assert_eq!(reused, given);
        assert_eq!(held(&documents, &given, EDITOR), Permissions::READ);
        assert!(matches!(
            documents.revoke(&given, VIEWER, Permissions::READ, &editor),
            Err(Error::Refused { .. })
        ));
        assert!(matches!(
            documents.grant(&given, "org.example.Third", Permissions::READ, &editor),
            Err(Error::Refused { .. })
        ));
        assert!(matches!(
            documents.delete(&given, &editor),
            Err(Error::Refused { .. })
        ));
        // Nor does a reuse that names another app at once pass it on.
        let mut passing = asked(EDITOR, Permissions::READ | Permissions::GRANT_PERMISSIONS);
        passing.push(("org.example.Third".to_owned(), Permissions::READ));
        assert!(matches!(
            documents.add(
                target(),
                true,
                &editor,
                &passing,
                &mut random,
                &mut Changes::default()
            ),
            Err(Error::Refused { .. })
        ));
        assert_eq!(held(&documents, &given, VIEWER), Permissions::READ);
        assert!(held(&documents, &given, "org.example.Third").is_empty());
    }

    /// Verifies: REQ-DOC-3. Technique: decision table (a reuse by an app
    /// the person let pass the document on, a document of the app's own).
    /// Oracle: specification (decision 0334, amended 2026-12-24: what the
    /// person granted stays, and an app's own document is its to pass on).
    #[test]
    fn what_the_person_let_an_app_pass_on_stays_through_a_reuse() {
        let home = tempfile::tempdir().expect("a directory");
        let target = || Target::of_file(&readable(home.path(), "shared")).expect("a target");
        let mut documents = Documents::new();
        let mut random = counter(0);
        let (editor, viewer) = (
            Principal::App(EDITOR.to_owned()),
            Principal::App(VIEWER.to_owned()),
        );
        let held = |documents: &Documents, id: &str, app: &str| {
            documents.get(id).expect("there").granted(app)
        };
        let all = Permissions::all();
        let given = documents
            .add(
                target(),
                false,
                &Principal::Host,
                &[(VIEWER.to_owned(), Permissions::READ)],
                &mut random,
                &mut Changes::default(),
            )
            .expect("made");
        // What the person granted stays: an app holding grant-permissions
        // keeps it when it reuses, and passes on what it holds.
        documents
            .grant(
                &given,
                VIEWER,
                Permissions::GRANT_PERMISSIONS,
                &Principal::Host,
            )
            .expect("granted");
        documents
            .add(
                target(),
                true,
                &viewer,
                &[
                    (
                        VIEWER.to_owned(),
                        Permissions::READ | Permissions::GRANT_PERMISSIONS,
                    ),
                    ("org.example.Third".to_owned(), Permissions::READ),
                ],
                &mut random,
                &mut Changes::default(),
            )
            .expect("passed on");
        assert_eq!(
            held(&documents, &given, VIEWER),
            Permissions::READ | Permissions::GRANT_PERMISSIONS
        );
        assert_eq!(
            held(&documents, &given, "org.example.Third"),
            Permissions::READ
        );
        // A document of the editor's own, not reused, is its to pass on.
        let own = documents
            .add(
                target(),
                false,
                &editor,
                &[(EDITOR.to_owned(), all.difference(Permissions::WRITE))],
                &mut random,
                &mut Changes::default(),
            )
            .expect("made");
        assert_ne!(own, given);
        assert_eq!(
            held(&documents, &own, EDITOR),
            all.difference(Permissions::WRITE)
        );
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

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DOC-3. Technique: property (any holding of the
        /// caller's on a document it reuses, any grants it asks).
        /// Oracle: invariant -- what a confined caller holds after a call
        /// is what it held, and what its descriptor proved, no more; and
        /// another app is granted only what the caller holds with
        /// `grant-permissions`.
        #[test]
        fn a_reuse_grants_a_confined_caller_no_more_than_it_held_and_proved(
            before in 0_u8..16,
            asked_self in 0_u8..16,
            asked_other in 0_u8..16,
            proven in 0_u8..4,
        ) {
            let home = tempfile::tempdir().expect("a directory");
            let target = || Target::of_file(&readable(home.path(), "a")).expect("a target");
            let mut documents = Documents::new();
            let mut random = counter(0);
            let editor = Principal::App(EDITOR.to_owned());
            let before = Permissions::from_bits_truncate(before);
            let id = documents
                .add(
                    target(),
                    false,
                    &Principal::Host,
                    &[(VIEWER.to_owned(), Permissions::READ), (EDITOR.to_owned(), before)],
                    &mut random,
                    &mut Changes::default(),
                )
                .expect("made");
            // The service grants a caller what its descriptor proves and
            // grant-permissions beside them (`service::grants`).
            let proven = Permissions::from_bits_truncate(proven);
            let asked_self = Permissions::from_bits_truncate(asked_self)
                & (proven | Permissions::GRANT_PERMISSIONS);
            let asked_other = Permissions::from_bits_truncate(asked_other);
            let viewer_before = documents.get(&id).expect("there").granted(VIEWER);
            let added = documents.add(
                target(),
                true,
                &editor,
                &[(EDITOR.to_owned(), asked_self), (VIEWER.to_owned(), asked_other)],
                &mut random,
                &mut Changes::default(),
            );
            let document = documents.get(&id).expect("there");
            let (editor_after, viewer_after) = (document.granted(EDITOR), document.granted(VIEWER));
            proptest::prop_assert!(editor_after.difference(before).difference(proven).is_empty());
            if let Ok(reused) = added {
                proptest::prop_assert_eq!(reused, id);
                let given = viewer_after.difference(viewer_before);
                proptest::prop_assert!(
                    asked_other.is_empty()
                        || (editor_after.contains(Permissions::GRANT_PERMISSIONS)
                            && editor_after.contains(given))
                );
            } else {
                proptest::prop_assert_eq!(editor_after, before);
                proptest::prop_assert_eq!(viewer_after, viewer_before);
            }
        }
    }
}
