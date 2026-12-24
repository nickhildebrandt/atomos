// SPDX-License-Identifier: Apache-2.0

//! Several files replaced together, or none: what a change that touches a
//! project's file and its vault, or a machine's file and the project's,
//! writes (the explicit-choices design §2.1, "every write is checked
//! whole").
//!
//! First a write of several files records them in a journal beside the
//! first (the module `journal`). Then every file's new text is written
//! beside it under a name of its own, given the file's own mode, owner and
//! group -- a new file the caller's mode -- and synced. A file that is a
//! symbolic link, one that is not what it was when it was read, or one that
//! cannot be written beside itself refuses all of it there, and nothing has
//! changed. Then the journal is renamed into place -- from there the write
//! is the whole of it -- each file renamed over its own, in order, and
//! every directory synced; the journal is taken away last.
//!
//! Against an error it is all or nothing: a rename that fails puts back
//! every file renamed before it, the last first, as it was. Against a
//! crash between two files it is all, a step later: the journal is left,
//! and the next atomos command that reads a configuration of that directory
//! or writes there finishes the write ([`super::recovered`]) -- unless a
//! person changed one of its files in between, which refuses it, named. A
//! write of one file is one rename, and needs no journal.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::locked::Locked;

use super::Error;
use super::journal::{self, Journal, PREFIX, Recorded};
use super::key::{JournalKey, Keyring};

/// One file a write replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    /// The file.
    pub path: PathBuf,
    /// What it held when it was read -- none where it was not there -- which
    /// it must hold still when it is replaced.
    pub before: Option<String>,
    /// What it is to hold: none takes it away.
    pub after: Option<String>,
    /// The mode a new file is written at: `0o644` for a file anyone may
    /// read, `0o600` for one its owner alone reads. A file that is there
    /// keeps its own permissions, its owner and its group -- but one its
    /// owner alone is to read, a mode with no bit for its group or others,
    /// loses any such bit it had, and is refused where another user owns
    /// it. Set on the file written, whatever the process's umask.
    pub mode: u32,
}

impl Replacement {
    /// The file at `path`, as it is now, to hold `after` at `mode`.
    ///
    /// # Errors
    ///
    /// A file that is there and cannot be read.
    pub fn of(path: &Path, after: Option<String>, mode: u32) -> Result<Self, Error> {
        Ok(Self {
            path: path.to_owned(),
            before: holding(path)?,
            after,
            mode,
        })
    }
}

/// What the file at `path` holds; none where it is not there.
fn holding(path: &Path) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Unwritten {
            path: path.display().to_string(),
            source: error,
        }),
    }
}

/// Every one of `replacements` made, together: each file written beside
/// itself and synced, each held to what it was, then each renamed over its
/// file and its directory synced -- or, where one fails, every file as it
/// was. A write of several files cut short by a crash is finished by the
/// next.
///
/// # Errors
///
/// A file that is a symbolic link, one not what it was when it was read,
/// one that cannot be written beside itself, a write cut short before that
/// cannot be finished -- each with nothing changed -- one that cannot be
/// put in place, every file put in place before it put back or said where
/// it could not be, or a directory that could not be synced after every
/// file was put in place.
pub fn replaced(replacements: &[Replacement]) -> Result<(), Error> {
    replaced_on(&System, &Keyring::of_user(), replacements)
}

/// The mode and the owner a file written beside its place is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Access {
    /// Its permissions.
    pub(super) mode: u32,
    /// The owner and group it is given, where they are not the writer's.
    pub(super) owner: Option<(u32, u32)>,
}

/// What a file written beside its place could not be given.
#[derive(Debug, thiserror::Error)]
#[error(
    "the file belongs to user {uid} and group {gid}, and what is written in its place could not \
     be given to them"
)]
struct Unowned {
    /// The owner.
    uid: u32,
    /// The group.
    gid: u32,
    /// Why not.
    #[source]
    source: std::io::Error,
}

/// What a write asks of the file system: the seam a test fails at will.
pub(super) trait Disk {
    /// `contents` written to `path`, a new file, at `access`, synced, and
    /// locked for as long as the answer is held, let go by name as it is
    /// dropped (§5d rule 42).
    fn written(
        &self,
        path: &Path,
        contents: &[u8],
        access: Access,
    ) -> Result<Locked, std::io::Error>;
    /// `from` renamed to `to`.
    fn rename(&self, from: &Path, to: &Path) -> Result<(), std::io::Error>;
    /// `from` renamed to `to` where nothing is there (`RENAME_NOREPLACE`):
    /// whether it was. A name that is there is never replaced, and `from`
    /// is then left where it was.
    fn placed(&self, from: &Path, to: &Path) -> Result<bool, std::io::Error>;
    /// `path` taken away; nothing where it is not there.
    fn remove(&self, path: &Path) -> Result<(), std::io::Error>;
    /// The directory `path` synced.
    fn sync(&self, path: &Path) -> Result<(), std::io::Error>;
}

/// The file system itself.
pub(super) struct System;

impl Disk for System {
    fn written(
        &self,
        path: &Path,
        contents: &[u8],
        access: Access,
    ) -> Result<Locked, std::io::Error> {
        // Made new, never opened where something is: a link there would be
        // followed. Its owner alone may read it until it has its mode.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        // Nobody else can hold a file made new; one that cannot be locked
        // is refused as the kernel said.
        let made = Locked::try_exclusive(file)
            .map_err(std::io::Error::from)
            .and_then(|held| {
                let mut file = held.file();
                file.write_all(contents)?;
                if let Some((uid, gid)) = access.owner {
                    let own = file.metadata()?;
                    if (own.uid(), own.gid()) != (uid, gid) {
                        std::os::unix::fs::fchown(file, Some(uid), Some(gid)).map_err(|error| {
                            std::io::Error::new(
                                error.kind(),
                                Unowned {
                                    uid,
                                    gid,
                                    source: error,
                                },
                            )
                        })?;
                    }
                }
                // After the owner: a change of owner may clear bits of the mode.
                file.set_permissions(std::fs::Permissions::from_mode(access.mode))?;
                file.sync_all()?;
                Ok(held)
            });
        match made {
            Ok(held) => Ok(held),
            Err(error) => {
                let _ = std::fs::remove_file(path);
                Err(error)
            }
        }
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), std::io::Error> {
        std::fs::rename(from, to)
    }

    fn placed(&self, from: &Path, to: &Path) -> Result<bool, std::io::Error> {
        use atomos_syscall::fs::{CWD, RenameFlags, renameat_with};
        placing(
            renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE),
            from,
            to,
        )
    }

    fn remove(&self, path: &Path) -> Result<(), std::io::Error> {
        match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    fn sync(&self, path: &Path) -> Result<(), std::io::Error> {
        File::open(path)?.sync_all()
    }
}

/// What `renameat2(2)` without replacing answered for `from` and `to`,
/// as whether `from` was put in place. A file system that does not know the
/// flag -- NFS, 9p, many a FUSE one answer `EINVAL` -- places it by a link,
/// which never replaces either, and `from`'s name taken away after: once
/// the link is made the file is in place, whole, so a name that cannot be
/// taken away is left to the next write's recovery, which takes away what
/// a write left beside a file, and the file is said placed.
fn placing(
    renamed: Result<(), atomos_syscall_process::Errno>,
    from: &Path,
    to: &Path,
) -> Result<bool, std::io::Error> {
    match renamed {
        Ok(()) => Ok(true),
        Err(atomos_syscall_process::Errno::EXIST) => Ok(false),
        Err(atomos_syscall_process::Errno::INVAL) => match std::fs::hard_link(from, to) {
            Ok(()) => {
                let _ = std::fs::remove_file(from);
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error),
        },
        Err(errno) => Err(errno.into()),
    }
}

/// A new file made whole at `path` where nothing is there: `contents`
/// written beside it under a name of the write's own, at `mode` whatever
/// the umask, synced, and renamed into place without replacing anything
/// (`RENAME_NOREPLACE`), then its directory synced -- whether it was made.
///
/// Where something is there already -- a file another command made first,
/// a link -- nothing changes, what was written beside it is taken away, and
/// the answer is that it was not made: two commands at once make one file,
/// and the second reads the first's. Nobody reads a file half written, and
/// a crash leaves it whole or not there, never empty; what a crash left
/// beside it the next write in the directory takes away, as [`replaced`]'s.
///
/// # Errors
///
/// The file cannot be written beside its place, or put in place -- nothing
/// changed -- or its directory could not be synced once it was.
pub fn created(path: &Path, contents: &[u8], mode: u32) -> Result<bool, Error> {
    created_on(&System, &Keyring::of_user(), path, contents, mode)
}

/// [`created`] on `disk`, its name beside the file one of a write under
/// the key `keyring` holds.
pub(super) fn created_on(
    disk: &impl Disk,
    keyring: &Keyring,
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<bool, Error> {
    let at = directory(path);
    journal::recovered_on(disk, keyring, at)?;
    let id = keyring.made()?.identity()?;
    let access = Access {
        mode: mode & 0o777,
        owner: None,
    };
    let placed =
        placed_on(disk, &beside(path, &id, false), path, contents, access).map_err(|source| {
            Error::Unwritten {
                path: path.display().to_string(),
                source,
            }
        })?;
    if placed {
        disk.sync(at).map_err(|source| Error::Undurable {
            path: at.display().to_string(),
            source,
        })?;
    }
    Ok(placed)
}

/// `contents` made the file `path` where nothing is there: written to
/// `staged`, a name of the writer's own beside it, at `access`, synced and
/// held, then renamed into place without replacing anything. Whether it was
/// put there; `staged` is taken away where it was not. The directory is the
/// caller's to sync.
pub(super) fn placed_on(
    disk: &impl Disk,
    staged: &Path,
    path: &Path,
    contents: &[u8],
    access: Access,
) -> Result<bool, std::io::Error> {
    let file = disk.written(staged, contents, access)?;
    let placed = disk.placed(staged, path);
    drop(file);
    if !matches!(placed, Ok(true)) {
        let _ = disk.remove(staged);
    }
    placed
}

/// The file `path`, which another program writes as well, replaced by that
/// program's own lock-file protocol, as Git writes its configuration through
/// `config.lock`: the new text `after` written into `lock` -- made new, so
/// that a lock there, the other program's while it writes or one a crash
/// left, refuses the write, named, and is never waited for nor taken away
/// -- at the file's own access (or `mode` where it is new, as [`Replacement`]
/// says), synced; the file then held to `before`, what it said when it was
/// read, and the lock renamed over it, and its directory synced.
///
/// Against an error, the file is as it was and the lock is taken away.
/// Against a crash, the file holds its old text or its new one, never a
/// mix, and a lock left is the other program's to refuse as its own.
///
/// # Errors
///
/// [`Error::Locked`] where the lock is there; a symbolic link at `path`,
/// a private file another user owns, a file not `before` any more, a lock
/// that cannot be written or renamed -- each with nothing changed -- or a
/// directory that could not be synced after the file was put in place.
pub fn replaced_under_lock(
    path: &Path,
    lock: &Path,
    before: Option<&str>,
    after: &str,
    mode: u32,
) -> Result<(), Error> {
    replaced_under_lock_on(&System, path, lock, (before, after), mode)
}

/// [`replaced_under_lock`] on `disk`.
pub(super) fn replaced_under_lock_on(
    disk: &impl Disk,
    path: &Path,
    lock: &Path,
    (before, after): (Option<&str>, &str),
    mode: u32,
) -> Result<(), Error> {
    let named = || path.display().to_string();
    let access = access(path, mode)?;
    let held = disk
        .written(lock, after.as_bytes(), access)
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::AlreadyExists {
                Error::Locked {
                    path: named(),
                    lock: lock.display().to_string(),
                }
            } else {
                Error::Unwritten {
                    path: lock.display().to_string(),
                    source,
                }
            }
        })?;
    let put = if holding(path).is_ok_and(|now| now.as_deref() == before) {
        disk.rename(lock, path).map_err(|source| Error::Unwritten {
            path: named(),
            source,
        })
    } else {
        Err(Error::Changed { path: named() })
    };
    drop(held);
    if let Err(error) = put {
        let _ = disk.remove(lock);
        return Err(error);
    }
    let at = directory(path);
    disk.sync(at).map_err(|source| Error::Undurable {
        path: at.display().to_string(),
        source,
    })
}

/// The directory `path` is in: the working directory for a bare name.
fn directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// The access a file that is there keeps when `writer` replaces it at
/// `mode`: its own permissions, owner and group -- a private one losing any
/// bit for its group or others.
///
/// # Errors
///
/// A private file -- `mode` gives no bit to its group or others -- that
/// another user owns: what the writer puts in it is the writer's to read
/// alone, and handing it to that user would disclose it, so it is never
/// written.
fn kept(
    path: &Path,
    mode: u32,
    held: u32,
    owner: (u32, u32),
    writer: u32,
) -> Result<Access, Error> {
    let private = matches!(mode & 0o077, 0);
    if private && owner.0 != writer {
        return Err(Error::Foreign {
            path: path.display().to_string(),
            uid: owner.0,
        });
    }
    let held = held & 0o777;
    Ok(Access {
        mode: if private { held & !0o077 } else { held },
        owner: Some(owner),
    })
}

/// The access what is written in place of `path` takes, at `mode` where it
/// is new.
///
/// # Errors
///
/// A symbolic link at `path`, or one whose metadata cannot be read.
fn access(path: &Path, mode: u32) -> Result<Access, Error> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(Error::Linked {
            path: path.display().to_string(),
        }),
        Ok(metadata) => kept(
            path,
            mode,
            metadata.mode(),
            (metadata.uid(), metadata.gid()),
            atomos_syscall::process::geteuid().as_raw(),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Access {
            mode: mode & 0o777,
            owner: None,
        }),
        Err(error) => Err(Error::Unwritten {
            path: path.display().to_string(),
            source: error,
        }),
    }
}

/// The name beside `path` a write called `id` writes its new text under:
/// `joined` where it writes other files with it, under a journal.
fn beside(path: &Path, id: &str, joined: bool) -> PathBuf {
    let mut name = OsString::from(format!(
        "{PREFIX}{id}.{}.",
        if joined { "joined" } else { "staged" }
    ));
    name.push(path.file_name().unwrap_or_default());
    path.with_file_name(name)
}

/// The file `path`, by its absolute path: what a journal names.
fn absolute(path: &Path) -> Result<PathBuf, Error> {
    let directory = std::fs::canonicalize(directory(path)).map_err(|source| Error::Unwritten {
        path: path.display().to_string(),
        source,
    })?;
    Ok(directory.join(path.file_name().unwrap_or_default()))
}

/// A journal written and held, while the write it records runs.
struct Held {
    /// Where it is, until its write begins.
    partial: PathBuf,
    /// Where it is once its write has begun.
    path: PathBuf,
    /// The lock that says its writer runs.
    _file: Locked,
}

/// The journal of `replacements`, whose new texts are written under
/// `staged` by the write `id`, sealed under `key`, written beside the first
/// under its partial name and synced.
fn journaled(
    disk: &impl Disk,
    key: &JournalKey,
    replacements: &[Replacement],
    (staged, id): (&[Option<PathBuf>], &str),
) -> Result<Held, Error> {
    // Each held, and so locked, until the write is done.
    let mut files = Vec::with_capacity(replacements.len());
    for (replacement, staged) in replacements.iter().zip(staged) {
        files.push(Recorded::of(
            absolute(&replacement.path)?,
            staged
                .as_ref()
                .and_then(|staged| staged.file_name().map(ToOwned::to_owned)),
            (replacement.before.as_deref(), replacement.after.as_deref()),
        ));
    }
    let at = directory(&replacements[0].path);
    let path = at.join(format!("{PREFIX}{id}.journal"));
    let partial = at.join(format!("{PREFIX}{id}.journal.partial"));
    let access = Access {
        mode: 0o600,
        owner: None,
    };
    // Sealed to the directory as recovery names it: the canonical one its
    // first file's absolute path is in.
    let canonical = files[0].path.parent().unwrap_or(at).to_owned();
    let journal = Journal::of(files).sealed(key, &canonical, id)?;
    let file = disk
        .written(&partial, journal.as_bytes(), access)
        .map_err(|source| Error::Unwritten {
            path: partial.display().to_string(),
            source,
        })?;
    Ok(Held {
        partial,
        path,
        _file: file,
    })
}

/// Each directory of `replacements`, once, in order.
fn directories(replacements: &[Replacement]) -> Vec<&Path> {
    let mut directories: Vec<&Path> = replacements
        .iter()
        .map(|replacement| directory(&replacement.path))
        .collect();
    directories.sort();
    directories.dedup();
    directories
}

/// [`replaced`] on `disk`, under the key `keyring` holds -- made where it
/// is not there yet.
pub(super) fn replaced_on(
    disk: &impl Disk,
    keyring: &Keyring,
    replacements: &[Replacement],
) -> Result<(), Error> {
    let Some(first) = replacements.first() else {
        return Ok(());
    };
    let directories = directories(replacements);
    // What is foreign there is left, and never in the way: no name this
    // write gives a file can be one somebody else foresaw.
    for directory in &directories {
        journal::recovered_on(disk, keyring, directory)?;
    }
    let mut accesses = Vec::with_capacity(replacements.len());
    for replacement in replacements {
        accesses.push(access(&replacement.path, replacement.mode)?);
    }
    let key = keyring.made()?;
    let id = key.identity()?;
    let joined = replacements.len() > 1;
    let staged: Vec<Option<PathBuf>> = replacements
        .iter()
        .map(|replacement| {
            replacement
                .after
                .as_ref()
                .map(|_| beside(&replacement.path, &id, joined))
        })
        .collect();
    // The journal before anything it names: a file beside its place whose
    // journal never began its write is a crash's to take away.
    let held = if joined {
        Some(journaled(disk, &key, replacements, (&staged, &id))?)
    } else {
        None
    };
    let forget = |upto: usize| {
        for path in staged[..upto].iter().flatten() {
            let _ = disk.remove(path);
        }
        if let Some(held) = &held {
            let _ = disk.remove(&held.partial);
            let _ = disk.remove(&held.path);
        }
    };
    // Every new text beside its file: a full disk, a directory that cannot
    // be written to, refuses all of it before any file changes.
    // Each held, and so locked, until the write is done.
    let mut files = Vec::with_capacity(replacements.len());
    for (number, ((replacement, access), staged)) in
        replacements.iter().zip(&accesses).zip(&staged).enumerate()
    {
        if let (Some(contents), Some(staged)) = (&replacement.after, staged) {
            match disk.written(staged, contents.as_bytes(), *access) {
                Ok(file) => files.push(file),
                Err(error) => {
                    forget(number);
                    return Err(Error::Unwritten {
                        path: replacement.path.display().to_string(),
                        source: error,
                    });
                }
            }
        }
    }
    for replacement in replacements {
        let now = holding(&replacement.path);
        if !now.as_ref().is_ok_and(|now| *now == replacement.before) {
            forget(replacements.len());
            return Err(Error::Changed {
                path: replacement.path.display().to_string(),
            });
        }
    }
    if let Some(held) = &held {
        let begun = directories
            .iter()
            .try_for_each(|directory| disk.sync(directory))
            .and_then(|()| disk.rename(&held.partial, &held.path))
            .and_then(|()| disk.sync(directory(&first.path)));
        if let Err(source) = begun {
            forget(replacements.len());
            return Err(Error::Unwritten {
                path: held.path.display().to_string(),
                source,
            });
        }
    }
    let done = put_in_place(disk, replacements, (&staged, held.as_ref()), &id);
    drop(files);
    done
}

/// Each of `replacements` renamed over its file from where it was written,
/// `staged` -- or taken away -- in order, under the journal `held` of the
/// write `id`, and every directory synced: where a rename fails, every file
/// before it put back.
fn put_in_place(
    disk: &impl Disk,
    replacements: &[Replacement],
    (staged, held): (&[Option<PathBuf>], Option<&Held>),
    id: &str,
) -> Result<(), Error> {
    let directories = directories(replacements);
    for (done, (replacement, put)) in replacements.iter().zip(staged).enumerate() {
        let put = match put {
            Some(staged) => disk.rename(staged, &replacement.path),
            None => disk.remove(&replacement.path),
        };
        if let Err(error) = put {
            for path in staged[done..].iter().flatten() {
                let _ = disk.remove(path);
            }
            let error = restored(disk, &replacements[..done], (&replacement.path, error), id);
            if let Some(held) = held {
                let _ = disk.remove(&held.path);
            }
            for directory in &directories {
                let _ = disk.sync(directory);
            }
            return Err(error);
        }
    }
    // A journal is left where a directory is not synced: should the renames
    // not survive a crash, it finishes them; should they, the next run takes
    // it away.
    for directory in &directories {
        disk.sync(directory).map_err(|source| Error::Undurable {
            path: directory.display().to_string(),
            source,
        })?;
    }
    if let Some(held) = held {
        // One left by a failure here records a write that is done, which
        // the next run takes away.
        let _ = disk.remove(&held.path);
        let _ = disk.sync(directory(&replacements[0].path));
    }
    Ok(())
}

/// Every one of `done` put back as it was, the last first, after `path`
/// failed for `error`: each written beside its place under the name the
/// write `id` gives a file written alone -- free again, its own text renamed
/// away -- then renamed over it.
fn restored(
    disk: &impl Disk,
    done: &[Replacement],
    (path, error): (&Path, std::io::Error),
    id: &str,
) -> Error {
    let mut left = Vec::new();
    for replacement in done.iter().rev() {
        let back = match &replacement.before {
            Some(before) => {
                let staged = beside(&replacement.path, id, false);
                // What is there is what was written in its place, with the
                // access the file had.
                let access = access(&replacement.path, replacement.mode).unwrap_or(Access {
                    mode: replacement.mode & 0o777,
                    owner: None,
                });
                disk.written(&staged, before.as_bytes(), access)
                    .and_then(|file| {
                        let renamed = disk.rename(&staged, &replacement.path);
                        drop(file);
                        renamed
                    })
                    .inspect_err(|_| {
                        let _ = disk.remove(&staged);
                    })
            }
            None => disk.remove(&replacement.path),
        };
        if let Err(failed) = back {
            left.push(format!(
                "{}: {}",
                replacement.path.display(),
                atomos_error::said(&failed)
            ));
        }
    }
    let path = path.display().to_string();
    if left.is_empty() {
        Error::Restored {
            path,
            source: error,
        }
    } else {
        Error::Unrestored {
            path,
            why: left.join("; "),
            source: error,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};

    use atomos_syscall_process::locked::Locked;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Access, Disk, Replacement, System, created_on, directory, kept, placing, replaced,
        replaced_on, replaced_under_lock, replaced_under_lock_on,
    };
    use crate::edit::journal::{Recovered, recovered_on};
    use crate::edit::key::Keyring;
    use crate::edit::{Error, recovered};

    /// A directory of the test's own.
    fn directory_of_its_own() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-edit-replaced-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A user's journal key, in a state directory of the test's own.
    struct User {
        /// The state directory.
        _state: tempfile::TempDir,
        /// Where the key is.
        keyring: Keyring,
    }

    impl User {
        /// A user of the test's own.
        fn new() -> Self {
            let state = directory_of_its_own();
            let keyring = Keyring::at(state.path().join("atomos/journal.key"));
            Self {
                _state: state,
                keyring,
            }
        }

        /// What recovery does in `directory` for them.
        fn recovered(&self, directory: &Path) -> Result<Recovered, Error> {
            recovered_on(&System, &self.keyring, directory)
        }
    }

    /// What is in `directory`, by name, in order.
    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .expect("read")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The permissions of the file at `path`.
    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("there").permissions().mode() & 0o777
    }

    #[test]
    fn every_file_is_replaced_together_keeping_its_mode_or_at_the_one_given() {
        let at = directory_of_its_own();
        let (project, vault, widened, gone) = (
            at.path().join("atomos.project.yaml"),
            at.path().join("atomos.project.vault"),
            at.path().join("widened.vault"),
            at.path().join("old"),
        );
        std::fs::write(&project, "name: office\n").expect("written");
        std::fs::set_permissions(&project, std::fs::Permissions::from_mode(0o640)).expect("mode");
        std::fs::write(&widened, "sealed").expect("written");
        std::fs::set_permissions(&widened, std::fs::Permissions::from_mode(0o664)).expect("mode");
        std::fs::write(&gone, "x").expect("written");
        replaced(&[
            Replacement::of(
                &project,
                Some("name: office\nsites: []\n".to_owned()),
                0o644,
            )
            .expect("read"),
            Replacement::of(&vault, Some("sealed".to_owned()), 0o600).expect("read"),
            Replacement::of(&widened, Some("sealed anew".to_owned()), 0o600).expect("read"),
            Replacement::of(&gone, None, 0o600).expect("read"),
        ])
        .expect("replaced");
        assert_eq!(
            std::fs::read_to_string(&project).expect("read"),
            "name: office\nsites: []\n"
        );
        // Kept, never widened to the mode given; a new file at the mode
        // given; a file its owner alone is to read narrowed to them.
        assert_eq!(mode(&project), 0o640);
        assert_eq!(mode(&vault), 0o600);
        assert_eq!(mode(&widened), 0o600);
        assert_eq!(
            names(at.path()),
            [
                "atomos.project.vault",
                "atomos.project.yaml",
                "widened.vault"
            ]
        );
        // One file alone needs no journal; nothing to write writes nothing.
        replaced(&[
            Replacement::of(&project, Some("name: alone\n".to_owned()), 0o644).expect("read"),
        ])
        .expect("replaced");
        assert_eq!(
            std::fs::read_to_string(&project).expect("read"),
            "name: alone\n"
        );
        replaced(&[]).expect("nothing");
        let error = replaced_on(
            &Failing::new([0, 1, 0, 0]),
            &User::new().keyring,
            &[Replacement::of(&project, Some("name: not\n".to_owned()), 0o644).expect("read")],
        )
        .expect_err("refused");
        assert!(
            matches!(error, Error::Restored { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            std::fs::read_to_string(&project).expect("read"),
            "name: alone\n"
        );
    }

    #[test]
    fn a_symbolic_link_is_refused_and_never_written_through() {
        let at = directory_of_its_own();
        let (target, link) = (at.path().join("target"), at.path().join("link"));
        std::fs::write(&target, "a: 1\n").expect("written");
        std::os::unix::fs::symlink(&target, &link).expect("linked");
        let error =
            replaced(&[Replacement::of(&link, Some("a: 2\n".to_owned()), 0o644).expect("read")])
                .expect_err("refused");
        assert!(
            matches!(&error, Error::Linked { path } if path.ends_with("/link")),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(std::fs::read_to_string(&target).expect("read"), "a: 1\n");
        assert!(
            std::fs::symlink_metadata(&link)
                .expect("there")
                .file_type()
                .is_symlink()
        );
        assert_eq!(names(at.path()), ["link", "target"]);
    }

    #[test]
    fn a_file_is_given_to_its_owner_or_not_written() {
        let at = directory_of_its_own();
        let own = std::fs::metadata(at.path()).expect("there");
        let written = |name: &str, owner| {
            System.written(
                &at.path().join(name),
                b"x",
                Access {
                    mode: 0o640,
                    owner: Some(owner),
                },
            )
        };
        written("own", (own.uid(), own.gid())).expect("the writer's own");
        assert_eq!(mode(&at.path().join("own")), 0o640);
        // Root gives it to anyone; anybody else is refused, nothing left.
        let refused = written("root's", (0, 0)).err();
        assert_eq!(refused.is_some(), own.uid() != 0);
        assert!(
            refused.as_ref().is_none_or(
                |error| atomos_error::said(error).contains("belongs to user 0 and group 0")
            ),
            "{:?}",
            refused.as_ref().map(|error| atomos_error::said(error))
        );
        assert_eq!(names(at.path()).len(), 1 + usize::from(own.uid() == 0));
        let metadata = std::fs::metadata(at.path().join("own")).expect("there");
        assert_eq!((metadata.uid(), metadata.gid()), (own.uid(), own.gid()));
    }

    #[test]
    fn a_private_file_another_user_owns_is_never_written_and_a_public_one_keeps_its_owner() {
        let path = Path::new("/project/vault.yaml");
        // Even root does not hand what is private to another user.
        let error = kept(path, 0o600, 0o100_600, (1000, 1000), 0).expect_err("refused");
        assert!(
            matches!(&error, Error::Foreign { uid: 1000, .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(atomos_error::said(&error).contains("belongs to user 1000"));
        // The writer's own private file loses its group's and others' bits.
        let own = kept(path, 0o600, 0o100_640, (1000, 1000), 1000).expect("own");
        assert_eq!((own.mode, own.owner), (0o600, Some((1000, 1000))));
        // A public file keeps its mode and its owner, whoever writes it.
        let public = kept(path, 0o644, 0o100_664, (1000, 100), 0).expect("public");
        assert_eq!((public.mode, public.owner), (0o664, Some((1000, 100))));
    }

    #[test]
    fn a_file_changed_since_it_was_read_refuses_every_one() {
        let at = directory_of_its_own();
        let (first, second) = (at.path().join("a"), at.path().join("b"));
        std::fs::write(&second, "before").expect("written");
        let replacements = [
            Replacement::of(&first, Some("new".to_owned()), 0o644).expect("read"),
            Replacement::of(&second, Some("new".to_owned()), 0o644).expect("read"),
        ];
        std::fs::write(&second, "meanwhile").expect("written");
        let error = replaced(&replacements).expect_err("refused");
        assert!(
            matches!(&error, Error::Changed { path } if path.ends_with("/b")),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(names(at.path()), ["b"]);
        assert_eq!(std::fs::read_to_string(&second).expect("read"), "meanwhile");
    }

    #[test]
    fn a_file_that_cannot_be_written_beside_itself_changes_nothing() {
        let at = directory_of_its_own();
        let first = at.path().join("a");
        let missing = at.path().join("no/such/directory/b");
        // Alone, and with another: the journal, then, is where the first is.
        for replacements in [
            vec![Replacement::of(&missing, Some("new".to_owned()), 0o644).expect("read")],
            vec![
                Replacement::of(&first, Some("new".to_owned()), 0o644).expect("read"),
                Replacement::of(&missing, Some("new".to_owned()), 0o644).expect("read"),
            ],
        ] {
            let error = replaced(&replacements).expect_err("refused");
            assert!(
                matches!(error, Error::Unwritten { .. }),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(names(at.path()), Vec::<String>::new());
        }
        let unreadable = Replacement::of(at.path(), None, 0o644).expect_err("a directory");
        assert!(
            matches!(unreadable, Error::Unwritten { .. }),
            "{}",
            atomos_error::said(&unreadable)
        );
    }

    /// A disk that fails its `failing`th call of each kind.
    struct Failing {
        /// Calls so far, of each kind: written, rename, remove, sync.
        calls: Cell<[usize; 4]>,
        /// The call of each kind that fails, counting from 1; 0 for none.
        failing: [usize; 4],
    }

    impl Failing {
        /// A disk whose `failing`th call of each kind fails.
        fn new(failing: [usize; 4]) -> Self {
            Self {
                calls: Cell::new([0; 4]),
                failing,
            }
        }

        /// Whether this call of kind `kind` fails.
        fn fails(&self, kind: usize) -> std::io::Result<()> {
            let mut calls = self.calls.get();
            calls[kind] += 1;
            self.calls.set(calls);
            if calls[kind] == self.failing[kind] {
                return Err(std::io::Error::other(format!("call {} fails", calls[kind])));
            }
            Ok(())
        }
    }

    impl Disk for Failing {
        fn written(&self, path: &Path, contents: &[u8], access: Access) -> std::io::Result<Locked> {
            self.fails(0)?;
            System.written(path, contents, access)
        }

        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.fails(1)?;
            System.rename(from, to)
        }

        fn placed(&self, from: &Path, to: &Path) -> std::io::Result<bool> {
            // Counted with the renames: it is one.
            self.fails(1)?;
            System.placed(from, to)
        }

        fn remove(&self, path: &Path) -> std::io::Result<()> {
            self.fails(2)?;
            System.remove(path)
        }

        fn sync(&self, path: &Path) -> std::io::Result<()> {
            self.fails(3)?;
            System.sync(path)
        }
    }

    /// Three files: `a`, there, `m` and `c`, new.
    fn three(at: &Path) -> [Replacement; 3] {
        std::fs::write(at.join("a"), "before").expect("written");
        [
            Replacement::of(&at.join("a"), Some("after".to_owned()), 0o644).expect("read"),
            Replacement::of(&at.join("m"), Some("new".to_owned()), 0o644).expect("read"),
            Replacement::of(&at.join("c"), Some("new".to_owned()), 0o644).expect("read"),
        ]
    }

    #[test]
    fn a_file_that_cannot_be_put_in_place_puts_back_those_before_it() {
        let at = directory_of_its_own();
        // The journal's rename is the first; the third file's the fourth.
        let error = replaced_on(
            &Failing::new([0, 4, 0, 0]),
            &User::new().keyring,
            &three(at.path()),
        )
        .expect_err("refused");
        assert!(
            matches!(&error, Error::Restored { path, .. } if path.ends_with("/c")),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            std::fs::read_to_string(at.path().join("a")).expect("read"),
            "before"
        );
        assert_eq!(names(at.path()), ["a"]);
        // A journal that cannot begin its write: nothing changed.
        let error = replaced_on(
            &Failing::new([0, 1, 0, 0]),
            &User::new().keyring,
            &three(at.path()),
        )
        .expect_err("refused");
        assert!(
            matches!(&error, Error::Unwritten { path, .. } if path.ends_with(".journal")),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(names(at.path()), ["a"]);
        // Nor a journal that cannot be written.
        let error = replaced_on(
            &Failing::new([1, 0, 0, 0]),
            &User::new().keyring,
            &three(at.path()),
        )
        .expect_err("refused");
        assert!(
            matches!(&error, Error::Unwritten { path, .. } if path.ends_with(".journal.partial")),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(names(at.path()), ["a"]);
    }

    #[test]
    fn a_file_that_cannot_be_put_back_is_said_with_why() {
        let at = directory_of_its_own();
        // The third rename fails; putting back the first -- written beside
        // it again, the fifth write after the journal and three files --
        // fails too, and the second, which was not there, is taken away.
        let error = replaced_on(
            &Failing::new([5, 4, 0, 0]),
            &User::new().keyring,
            &three(at.path()),
        )
        .expect_err("refused");
        assert!(
            matches!(&error, Error::Unrestored { path, why, .. }
                if path.ends_with("/c") && why.contains("/a: call 5 fails")),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            std::fs::read_to_string(at.path().join("a")).expect("read"),
            "after"
        );
        assert_eq!(names(at.path()), ["a"]);
        // A file taken away that cannot be put back: removing the new one
        // fails -- the second removal, the first being the third file's
        // text beside it, forgotten.
        let error = replaced_on(
            &Failing::new([0, 4, 2, 0]),
            &User::new().keyring,
            &three(at.path()),
        )
        .expect_err("refused");
        assert!(
            matches!(error, Error::Unrestored { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_file_taken_away_is_put_back_and_a_directory_unsynced_is_said_done() {
        let at = directory_of_its_own();
        let (first, second) = (at.path().join("a"), at.path().join("b"));
        std::fs::write(&first, "before").expect("written");
        let replacements = [
            Replacement::of(&first, None, 0o644).expect("read"),
            Replacement::of(&second, Some("new".to_owned()), 0o644).expect("read"),
        ];
        let user = User::new();
        let error = replaced_on(&Failing::new([0, 2, 0, 0]), &user.keyring, &replacements)
            .expect_err("refused");
        assert!(
            matches!(error, Error::Restored { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(std::fs::read_to_string(&first).expect("read"), "before");
        assert_eq!(names(at.path()), ["a"]);
        // Two syncs begin the write; the third, after every rename, fails:
        // done, and said so -- its journal left for the next run.
        let error = replaced_on(&Failing::new([0, 0, 0, 3]), &user.keyring, &replacements)
            .expect_err("unsynced");
        assert!(
            matches!(error, Error::Undurable { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let left = names(at.path());
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(left[0].ends_with(".journal") && left[1] == "b", "{left:?}");
        assert_eq!(
            user.recovered(at.path()).expect("taken away"),
            Recovered::default()
        );
        assert_eq!(names(at.path()), ["b"]);
        assert_eq!(directory(Path::new("bare")), Path::new("."));
        // A file already gone is removed; a directory is no file to remove.
        System
            .remove(&at.path().join("gone"))
            .expect("nothing to remove");
        System.remove(at.path()).expect_err("a directory");
    }

    #[test]
    fn a_write_cut_short_that_cannot_be_finished_refuses_the_next() {
        let (at, user) = (directory_of_its_own(), User::new());
        let key = user.keyring.made().expect("a key");
        let id = key.identity().expect("a write's name");
        let directory = std::fs::canonicalize(at.path()).expect("a directory");
        let name = format!(".atomos-edit.{id}.journal");
        std::fs::write(
            directory.join(&name),
            crate::edit::journal::sealed_text(&key, (&directory, &id), "no journal\n".to_owned())
                .expect("sealed"),
        )
        .expect("written");
        let error = replaced_on(
            &System,
            &user.keyring,
            &[Replacement::of(&at.path().join("a"), Some("new".to_owned()), 0o644).expect("read")],
        )
        .expect_err("refused");
        assert!(
            matches!(error, Error::Journal { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(names(at.path()), [name]);
    }

    #[test]
    fn what_is_planted_under_the_editor_s_names_is_never_in_a_write_s_way() {
        let (at, user) = (directory_of_its_own(), User::new());
        // A journal that is no journal, and new texts under every name a
        // writer of the same process could think of next: none is the one
        // this write gives, which carries a seal nobody foresees.
        let mut planted = vec![".atomos-edit.1-1.journal".to_owned()];
        for number in 0..4 {
            planted.push(format!(
                ".atomos-edit.{}-{number}.staged.a",
                std::process::id()
            ));
        }
        for name in &planted {
            std::fs::write(at.path().join(name), "planted").expect("written");
        }
        replaced_on(
            &System,
            &user.keyring,
            &[
                Replacement::of(&at.path().join("a"), Some("new a".to_owned()), 0o644)
                    .expect("read"),
                Replacement::of(&at.path().join("b"), Some("new b".to_owned()), 0o644)
                    .expect("read"),
            ],
        )
        .expect("written");
        assert_eq!(
            std::fs::read_to_string(at.path().join("a")).expect("read"),
            "new a"
        );
        let mut left = planted.clone();
        left.extend(["a".to_owned(), "b".to_owned()]);
        left.sort();
        assert_eq!(names(at.path()), left);
        for name in &planted {
            assert_eq!(
                std::fs::read_to_string(at.path().join(name)).expect("read"),
                "planted"
            );
        }
    }

    #[test]
    fn the_public_writer_and_recovery_take_the_user_s_own_key() {
        // The user's key, as `Keyring::of_user` finds it: made where it is
        // not there yet, and read again by recovery.
        let at = directory_of_its_own();
        let file = at.path().join("a");
        replaced(&[Replacement::of(&file, Some("new".to_owned()), 0o644).expect("read")])
            .expect("written");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "new");
        assert!(Keyring::of_user().read().expect("read").is_some());
        assert_eq!(recovered(at.path()).expect("nothing"), Recovered::default());
    }

    #[test]
    fn a_write_cut_short_that_fails_as_it_is_finished_is_said_and_finished_again() {
        use crate::edit::journal::{Journal, Recorded};

        let (at, user) = (directory_of_its_own(), User::new());
        let key = user.keyring.made().expect("a key");
        // The journal's write first among the names, the file a crash left
        // after it.
        let mut ids = [
            key.identity().expect("a write's name"),
            key.identity().expect("a write's name"),
        ];
        ids.sort();
        let [id, other] = ids;
        let directory = std::fs::canonicalize(at.path()).expect("a directory");
        std::fs::write(directory.join("a"), "old a").expect("written");
        std::fs::write(directory.join("gone"), "old").expect("written");
        // `d` given its new text before the crash, its new text beside it
        // still.
        std::fs::write(directory.join("d"), "new d").expect("written");
        let journal = Journal::of(vec![
            Recorded::of(
                directory.join("a"),
                Some(format!(".atomos-edit.{id}.joined.a").into()),
                (Some("old a"), Some("new a")),
            ),
            Recorded::of(directory.join("gone"), None, (Some("old"), None)),
            Recorded::of(
                directory.join("d"),
                Some(format!(".atomos-edit.{id}.joined.d").into()),
                (Some("old d"), Some("new d")),
            ),
        ]);
        let path = directory.join(format!(".atomos-edit.{id}.journal"));
        std::fs::write(
            &path,
            journal.sealed(&key, &directory, &id).expect("sealed"),
        )
        .expect("written");
        std::fs::write(
            directory.join(format!(".atomos-edit.{id}.joined.a")),
            "new a",
        )
        .expect("written");
        std::fs::write(
            directory.join(format!(".atomos-edit.{id}.joined.d")),
            "new d",
        )
        .expect("written");
        std::fs::write(
            directory.join(format!(".atomos-edit.{other}.staged.b")),
            "x",
        )
        .expect("written");
        // Each step that can fail, each run going on where the one before
        // stopped: the rename, the removal of the file taken away, taking
        // away the new text of a file given it, a directory's sync, taking
        // the journal away, its directory's sync -- and then a file a crash
        // left.
        for failing in [
            [0, 1, 0, 0],
            [0, 0, 1, 0],
            [0, 0, 2, 0],
            [0, 0, 0, 1],
            [0, 0, 1, 0],
            [0, 0, 0, 2],
            [0, 0, 1, 0],
        ] {
            let error = recovered_on(&Failing::new(failing), &user.keyring, at.path())
                .expect_err(&format!("{failing:?} failed"));
            assert!(
                matches!(error, Error::Unrecovered { .. }),
                "{failing:?}: {}",
                atomos_error::said(&error)
            );
        }
        user.recovered(at.path()).expect("finished");
        assert_eq!(names(at.path()), ["a", "d"]);
        assert_eq!(
            std::fs::read_to_string(directory.join("a")).expect("read"),
            "new a"
        );
    }

    #[test]
    fn a_file_whose_directory_cannot_be_searched_is_refused_unchanged() {
        let at = directory_of_its_own();
        let closed = at.path().join("closed");
        std::fs::create_dir(&closed).expect("made");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o600)).expect("closed");
        let replacement = Replacement {
            path: closed.join("a"),
            before: None,
            after: Some("new".to_owned()),
            mode: 0o644,
        };
        let refused = replaced(&[replacement]);
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).expect("opened");
        // Root searches it all the same.
        let root = std::fs::metadata(at.path()).expect("there").uid() == 0;
        assert_eq!(refused.is_ok(), root);
        assert!(
            refused.as_ref().is_ok() || matches!(refused, Err(Error::Unwritten { .. })),
            "{:?}",
            refused
                .as_ref()
                .err()
                .map(|error| atomos_error::said(error))
        );
        assert_eq!(names(&closed), Vec::<String>::new());
    }

    /// The variable that names the directory the writer a test kills writes
    /// in: set, the test below is that writer.
    const KILLED: &str = "ATOMOS_EDIT_KILLED_WRITER";

    /// A disk that stops for good at its `stopping`th rename, once it said
    /// so in the file `stopped`.
    struct Stopping {
        /// Renames so far.
        renames: Cell<usize>,
        /// The rename it stops at.
        at: usize,
        /// The file it says so in.
        stopped: PathBuf,
    }

    impl Disk for Stopping {
        fn written(&self, path: &Path, contents: &[u8], access: Access) -> std::io::Result<Locked> {
            System.written(path, contents, access)
        }

        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.renames.set(self.renames.get() + 1);
            if self.renames.get() == self.at {
                std::fs::write(&self.stopped, "")?;
                loop {
                    std::thread::park();
                }
            }
            System.rename(from, to)
        }

        fn placed(&self, from: &Path, to: &Path) -> std::io::Result<bool> {
            System.placed(from, to)
        }

        fn remove(&self, path: &Path) -> std::io::Result<()> {
            System.remove(path)
        }

        fn sync(&self, path: &Path) -> std::io::Result<()> {
            System.sync(path)
        }
    }

    /// The write a test stops between its two files, where `at` names a
    /// directory: `files/a` and `files/b` there given their new text, on a
    /// disk that says it stopped in `stopped` there and waits for good.
    fn stopped_write(at: Option<PathBuf>) {
        let Some(at) = at else {
            return;
        };
        let files = at.join("files");
        // The journal's rename, the first file's, and here the second's.
        let disk = Stopping {
            renames: Cell::new(0),
            at: 3,
            stopped: at.join("stopped"),
        };
        let replacements = [
            Replacement::of(&files.join("a"), Some("new a".to_owned()), 0o644).expect("read"),
            Replacement::of(&files.join("b"), Some("new b".to_owned()), 0o600).expect("read"),
        ];
        let _ = replaced_on(&disk, &stopped_keyring(&at), &replacements);
    }

    /// The key of the user the write a test stops at `at` writes as.
    fn stopped_keyring(at: &Path) -> Keyring {
        Keyring::at(at.join("state/journal.key"))
    }

    #[test]
    fn the_writer_a_test_kills_runs_only_where_it_is_asked_to() {
        stopped_write(std::env::var_os(KILLED).map(PathBuf::from));
    }

    /// A directory whose `files` hold `a` and `b` as they were.
    fn two_files() -> tempfile::TempDir {
        let at = directory_of_its_own();
        let files = at.path().join("files");
        std::fs::create_dir(&files).expect("made");
        std::fs::write(files.join("a"), "old a").expect("written");
        std::fs::write(files.join("b"), "old b").expect("written");
        at
    }

    /// Waited for until the writer at `at` says it stopped, while `ended`
    /// says it has not ended: the file it says so in is the one file
    /// written in `at`, and the kernel says when it is closed -- watched
    /// before it is looked for, so that one written before is found and one
    /// written after is heard.
    fn stopped(at: &Path, mut ended: impl FnMut() -> bool) {
        use atomos_syscall::fs::inotify::WatchFlags;
        use atomos_testkit::watched::until;
        let stopped = until(
            at,
            WatchFlags::CLOSE_WRITE,
            Timeout::Start.duration(),
            || {
                at.join("stopped").exists() || {
                    assert!(!ended(), "the writer ended unstopped");
                    false
                }
            },
        );
        // A writer that ended unstopped writes nothing here: said first.
        assert!(stopped || !ended(), "the writer ended unstopped");
        assert!(stopped, "the writer never stopped");
    }

    /// The half a write stopped between its two files leaves in `files`:
    /// the first new, the second as it was, the journal and the second's
    /// new text beside it -- each under a name of the write's, which the
    /// key `keyring` holds seals.
    fn half_written(files: &Path, keyring: &Keyring) {
        assert_eq!(
            std::fs::read_to_string(files.join("a")).expect("read"),
            "new a"
        );
        assert_eq!(
            std::fs::read_to_string(files.join("b")).expect("read"),
            "old b"
        );
        let left = names(files);
        assert_eq!(left.len(), 4, "{left:?}");
        assert!(
            left[0].ends_with(".joined.b") && left[1].ends_with(".journal"),
            "{left:?}"
        );
        let key = keyring.read().expect("read").expect("made");
        for name in &left[..2] {
            let (id, _) = crate::edit::journal::kind(std::ffi::OsStr::new(name)).expect("a name");
            assert!(key.owns(id), "{name}");
        }
    }

    #[test]
    fn a_writer_killed_between_two_files_is_finished_by_the_next_run() {
        let at = two_files();
        let files = at.path().join("files");
        let mut writer = atomos_testkit::run::command(std::env::current_exe().expect("a test"))
            .args([
                "--exact",
                "edit::replace::tests::the_writer_a_test_kills_runs_only_where_it_is_asked_to",
                "--test-threads=1",
            ])
            .env(KILLED, at.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("the writer");
        stopped(at.path(), || writer.try_wait().expect("asked").is_some());
        writer.kill().expect("killed");
        writer.wait().expect("ended");
        let keyring = stopped_keyring(at.path());
        half_written(&files, &keyring);
        let finished = recovered_on(&System, &keyring, &files).expect("finished");
        assert_eq!(
            finished.finished,
            [std::fs::canonicalize(&files).expect("there").join("b")]
        );
        assert_eq!(
            std::fs::read_to_string(files.join("b")).expect("read"),
            "new b"
        );
        assert_eq!(mode(&files.join("b")), 0o600);
        assert_eq!(names(&files), ["a", "b"]);
    }

    #[test]
    fn a_writer_stopped_between_two_files_and_running_still_is_left_to_it() {
        let at = two_files();
        let files = at.path().join("files");
        let path = at.path().to_owned();
        // Stopped for good: it holds its locks until the tests end.
        let writer = std::thread::spawn(move || stopped_write(Some(path)));
        stopped(at.path(), || writer.is_finished());
        let keyring = stopped_keyring(at.path());
        half_written(&files, &keyring);
        assert_eq!(
            recovered_on(&System, &keyring, &files).expect("left"),
            Recovered::default()
        );
        half_written(&files, &keyring);
        let disk = Stopping {
            renames: Cell::new(0),
            at: 0,
            stopped: at.path().join("never"),
        };
        disk.remove(&files.join("never")).expect("nothing there");
    }

    // --- one file made, and one replaced through another program's lock ---

    #[test]
    fn a_file_is_made_whole_where_none_is_and_never_over_one() {
        // Requirement: a file atomos makes for a person -- a key -- is made
        // whole or not at all, at the mode asked whatever the umask, and
        // never over one that is there (two builds at once keep one key).
        // Technique: state transition (absent, made, there). Oracle: the
        // file's bytes and mode, and the directory's names.
        let at = directory_of_its_own();
        let user = User::new();
        let key = at.path().join("id");
        assert!(created_on(&System, &user.keyring, &key, b"first\n", 0o600).expect("made"));
        assert_eq!(std::fs::read_to_string(&key).expect("read"), "first\n");
        assert_eq!(mode(&key), 0o600);
        assert!(!created_on(&System, &user.keyring, &key, b"second\n", 0o644).expect("there"));
        assert_eq!(std::fs::read_to_string(&key).expect("read"), "first\n");
        assert_eq!(mode(&key), 0o600);
        // A link where it belongs is something there: never followed.
        let link = at.path().join("link");
        std::os::unix::fs::symlink(at.path().join("elsewhere"), &link).expect("linked");
        assert!(!created_on(&System, &user.keyring, &link, b"x", 0o600).expect("there"));
        assert!(!at.path().join("elsewhere").exists());
        assert_eq!(names(at.path()), ["id", "link"]);
    }

    #[test]
    fn a_file_that_cannot_be_made_is_said_and_leaves_nothing_beside_it() {
        // Requirement: a failure leaves nothing of the writing behind and
        // says which file. Technique: fault injection at each step of the
        // making. Oracle: the error's kind and path, and the names left.
        let at = directory_of_its_own();
        let user = User::new();
        let key = at.path().join("id");
        // Written beside it: the first write fails.
        let error = created_on(
            &Failing::new([1, 0, 0, 0]),
            &user.keyring,
            &key,
            b"k",
            0o600,
        )
        .expect_err("unwritten");
        assert!(
            matches!(&error, Error::Unwritten { path, .. } if path.ends_with("/id")),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(names(at.path()), Vec::<String>::new());
        // Put in place: the rename fails.
        let error = created_on(
            &Failing::new([0, 1, 0, 0]),
            &user.keyring,
            &key,
            b"k",
            0o600,
        )
        .expect_err("unplaced");
        assert!(
            matches!(&error, Error::Unwritten { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(names(at.path()), Vec::<String>::new());
        // In place, its directory unsynced: said, and the file is there.
        let error = created_on(
            &Failing::new([0, 0, 0, 1]),
            &user.keyring,
            &key,
            b"k",
            0o600,
        )
        .expect_err("undurable");
        assert!(
            matches!(&error, Error::Undurable { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(std::fs::read_to_string(&key).expect("read"), "k");
        assert_eq!(names(at.path()), ["id"]);
    }

    #[test]
    fn the_public_maker_takes_the_user_s_own_key() {
        // Requirement: `created` is `created_on` the file system under the
        // running user's key. Oracle: the file made, then not again.
        let at = directory_of_its_own();
        let key = at.path().join("id");
        assert!(super::created(&key, b"k", 0o600).expect("made"));
        assert!(!super::created(&key, b"other", 0o600).expect("there"));
        assert_eq!(std::fs::read_to_string(&key).expect("read"), "k");
        assert_eq!(names(at.path()), ["id"]);
    }

    #[test]
    fn a_file_system_without_renames_that_never_replace_places_by_a_link() {
        // Requirement: a file is made where none is on NFS and 9p too, whose
        // kernels answer EINVAL to RENAME_NOREPLACE. Technique: partition
        // over the kernel's answers (done, taken, unknown flag, other).
        // Oracle: the names in the directory and what the file holds.
        use atomos_syscall_process::Errno;
        let at = directory_of_its_own();
        let (staged, file) = (at.path().join("staged"), at.path().join("file"));
        std::fs::write(&staged, "new").expect("written");
        assert!(placing(Err(Errno::INVAL), &staged, &file).expect("linked"));
        assert_eq!(names(at.path()), ["file"]);
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "new");
        std::fs::write(&staged, "second").expect("written");
        assert!(!placing(Err(Errno::INVAL), &staged, &file).expect("there"));
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "new");
        assert!(!placing(Err(Errno::EXIST), &staged, &file).expect("there"));
        assert!(placing(Ok(()), &staged, &file).expect("renamed"));
        // Linked into place, its staged name kept where the directory it is
        // in refuses its removal: the file is placed all the same.
        let (held, into) = (at.path().join("held"), at.path().join("into"));
        std::fs::create_dir(&held).expect("made");
        std::fs::create_dir(&into).expect("made");
        std::fs::write(held.join("staged"), "kept").expect("written");
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500)).expect("mode");
        let placed = placing(Err(Errno::INVAL), &held.join("staged"), &into.join("file"));
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).expect("mode");
        assert!(placed.expect("placed"));
        assert_eq!(
            std::fs::read_to_string(into.join("file")).expect("read"),
            "kept"
        );
        assert_eq!(names(&held), ["staged"]);
        let error = placing(
            Err(Errno::INVAL),
            &at.path().join("gone"),
            &at.path().join("x"),
        )
        .expect_err("nothing to link");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        let error = placing(Err(Errno::ACCESS), &staged, &file).expect_err("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_file_another_program_writes_is_replaced_through_its_lock() {
        // Requirement: a file Git writes too is replaced by Git's own
        // protocol -- the lock made new, written, renamed over the file --
        // keeping the file's mode, and a new one made at the mode given.
        // Technique: state transition. Oracle: bytes, mode, names.
        let at = directory_of_its_own();
        let (config, lock) = (at.path().join("config"), at.path().join("config.lock"));
        std::fs::write(&config, "[core]\n").expect("written");
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o640)).expect("mode");
        replaced_under_lock(&config, &lock, Some("[core]\n"), "[core]\n[user]\n", 0o644)
            .expect("replaced");
        assert_eq!(
            std::fs::read_to_string(&config).expect("read"),
            "[core]\n[user]\n"
        );
        assert_eq!(mode(&config), 0o640);
        assert_eq!(names(at.path()), ["config"]);
        let new = at.path().join("new");
        replaced_under_lock(&new, &at.path().join("new.lock"), None, "x", 0o644).expect("made");
        assert_eq!(mode(&new), 0o644);
        assert_eq!(names(at.path()), ["config", "new"]);
    }

    #[test]
    fn a_held_lock_refuses_the_write_and_leaves_both_files_as_they_are() {
        // Requirement: a lock there -- Git's while it writes, or one a crash
        // left -- refuses the write, named, never waited for nor taken
        // away, and the file stays byte for byte. Technique: state (lock
        // held). Oracle: the error names both, both files' bytes.
        let at = directory_of_its_own();
        let (config, lock) = (at.path().join("config"), at.path().join("config.lock"));
        std::fs::write(&config, "[core]\n\tbare = false\n").expect("written");
        std::fs::write(&lock, "git's\n").expect("held");
        let error =
            replaced_under_lock(&config, &lock, Some("[core]\n\tbare = false\n"), "x", 0o644)
                .expect_err("locked");
        assert!(
            matches!(&error, Error::Locked { path, lock: held }
                if *path == config.display().to_string() && *held == lock.display().to_string()),
            "{}",
            atomos_error::said(&error)
        );
        let said = error.to_string();
        assert!(
            said.contains("config.lock is there") && said.contains("remove"),
            "{said}"
        );
        assert_eq!(
            std::fs::read(&config).expect("read"),
            b"[core]\n\tbare = false\n"
        );
        assert_eq!(std::fs::read(&lock).expect("read"), b"git's\n");
    }

    #[test]
    fn a_file_changed_or_unwritable_under_its_lock_is_left_and_the_lock_taken_away() {
        // Requirement: under the lock the file is held to what was read; a
        // change, a lock that cannot be written or renamed changes nothing
        // and takes the lock away; a link is never written through.
        // Technique: fault injection per step. Oracle: the error, the file's
        // bytes, the names left.
        let at = directory_of_its_own();
        let (config, lock) = (at.path().join("config"), at.path().join("config.lock"));
        std::fs::write(&config, "now\n").expect("written");
        let error = replaced_under_lock(&config, &lock, Some("then\n"), "new\n", 0o644)
            .expect_err("changed");
        assert!(
            matches!(&error, Error::Changed { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(names(at.path()), ["config"]);
        let error = replaced_under_lock_on(
            &Failing::new([1, 0, 0, 0]),
            &config,
            &lock,
            (Some("now\n"), "new\n"),
            0o644,
        )
        .expect_err("unwritten");
        assert!(
            matches!(&error, Error::Unwritten { path, .. } if path.ends_with("config.lock")),
            "{}",
            atomos_error::said(&error)
        );
        let error = replaced_under_lock_on(
            &Failing::new([0, 1, 0, 0]),
            &config,
            &lock,
            (Some("now\n"), "new\n"),
            0o644,
        )
        .expect_err("unrenamed");
        assert!(
            matches!(&error, Error::Unwritten { path, .. } if path.ends_with("/config")),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(std::fs::read_to_string(&config).expect("read"), "now\n");
        assert_eq!(names(at.path()), ["config"]);
        let error = replaced_under_lock_on(
            &Failing::new([0, 0, 0, 1]),
            &config,
            &lock,
            (Some("now\n"), "new\n"),
            0o644,
        )
        .expect_err("undurable");
        assert!(
            matches!(&error, Error::Undurable { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(std::fs::read_to_string(&config).expect("read"), "new\n");
        let link = at.path().join("link");
        std::os::unix::fs::symlink(&config, &link).expect("linked");
        let error = replaced_under_lock(
            &link,
            &at.path().join("link.lock"),
            Some("new\n"),
            "x",
            0o644,
        )
        .expect_err("a link");
        assert!(
            matches!(&error, Error::Linked { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(names(at.path()), ["config", "link"]);
    }

    // --- crash points ---------------------------------------------------

    /// What a crash at a disk's `at`th call leaves: that call does nothing
    /// -- a write leaves the first half of what it was to write, a torn
    /// file -- and no call after it reaches the disk, cleaning up least of
    /// all. Every call before it is on the disk whole (the model of a power
    /// loss after each completed, synced step).
    struct Crashing {
        /// Calls so far.
        calls: Cell<usize>,
        /// The call it crashes at, counting from 1.
        at: usize,
    }

    impl Crashing {
        /// A disk that crashes at its `at`th call.
        fn at(at: usize) -> Self {
            Self {
                calls: Cell::new(0),
                at,
            }
        }

        /// Whether this call reaches the disk.
        fn reaches(&self) -> std::io::Result<()> {
            self.calls.set(self.calls.get() + 1);
            if self.calls.get() >= self.at {
                return Err(std::io::Error::other("crashed"));
            }
            Ok(())
        }
    }

    impl Disk for Crashing {
        fn written(&self, path: &Path, contents: &[u8], access: Access) -> std::io::Result<Locked> {
            if self.calls.get() + 1 == self.at {
                use std::io::Write as _;
                // Torn: half of it, made new as the writer makes it.
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .and_then(|mut file| file.write_all(&contents[..contents.len() / 2]));
            }
            self.reaches()?;
            System.written(path, contents, access)
        }

        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.reaches()?;
            System.rename(from, to)
        }

        fn placed(&self, from: &Path, to: &Path) -> std::io::Result<bool> {
            self.reaches()?;
            System.placed(from, to)
        }

        fn remove(&self, path: &Path) -> std::io::Result<()> {
            self.reaches()?;
            System.remove(path)
        }

        fn sync(&self, path: &Path) -> std::io::Result<()> {
            self.reaches()?;
            System.sync(path)
        }
    }

    /// `write` run on a disk that crashes at each of its calls in turn, and
    /// once on one that never does, in a directory `before` lays out anew
    /// each time; after each, `held` judges what the crash left, recovered
    /// by the next run as the next command would.
    fn at_every_crash_point(
        before: impl Fn(&Path),
        write: impl Fn(&Crashing, &User, &Path),
        held: impl Fn(&Path, usize),
    ) {
        let counted = {
            let at = directory_of_its_own();
            before(at.path());
            let disk = Crashing::at(usize::MAX);
            write(&disk, &User::new(), at.path());
            disk.calls.get()
        };
        assert!(counted > 2, "{counted} calls");
        for crash in 1..=counted + 1 {
            let at = directory_of_its_own();
            before(at.path());
            let user = User::new();
            write(&Crashing::at(crash), &user, at.path());
            user.recovered(at.path()).expect("recovered");
            held(at.path(), crash);
        }
    }

    #[test]
    fn a_crash_at_any_point_of_a_replacement_leaves_the_old_text_or_the_new() {
        // Requirement: the atomic replacement -- a file holds its old text or
        // its new one after a crash at any point, never a mix, and nothing
        // of the writing is left once the next command has run. Technique:
        // fault injection at every crash point (exhaustive over the write's
        // disk calls). Oracle: the invariant "old or new, whole".
        at_every_crash_point(
            |at| std::fs::write(at.join("a"), "the old text\n").expect("written"),
            |disk, user, at| {
                let replacement = Replacement::of(
                    &at.join("a"),
                    Some("the new text, longer\n".to_owned()),
                    0o644,
                )
                .expect("read");
                let _ = replaced_on(disk, &user.keyring, &[replacement]);
            },
            |at, crash| {
                let now = std::fs::read_to_string(at.join("a")).expect("read");
                assert!(
                    now == "the old text\n" || now == "the new text, longer\n",
                    "crash at call {crash}: {now:?}"
                );
                assert_eq!(names(at), ["a"], "crash at call {crash}");
            },
        );
    }

    #[test]
    fn a_crash_at_any_point_of_a_write_of_several_files_leaves_all_old_or_all_new() {
        // Requirement: several files replaced together, or none, against a
        // crash at any point -- the next command finishing or forgetting
        // the write. Technique: fault injection at every crash point.
        // Oracle: every file old, or every file new.
        at_every_crash_point(
            |at| {
                std::fs::write(at.join("a"), "before").expect("written");
            },
            |disk, user, at| {
                let _ = replaced_on(disk, &user.keyring, &three(at));
            },
            |at, crash| {
                let read = |name: &str| std::fs::read_to_string(at.join(name)).ok();
                let all = (read("a"), read("m"), read("c"));
                let old = (Some("before".to_owned()), None, None);
                let new = (
                    Some("after".to_owned()),
                    Some("new".to_owned()),
                    Some("new".to_owned()),
                );
                assert!(all == old || all == new, "crash at call {crash}: {all:?}");
            },
        );
    }

    #[test]
    fn a_crash_at_any_point_of_making_a_file_leaves_it_whole_or_not_there() {
        // Requirement: a file made is whole or not there after a crash at
        // any point, never torn or empty. Technique: fault injection at
        // every crash point. Oracle: absent, or exactly its contents.
        at_every_crash_point(
            |_| {},
            |disk, user, at| {
                let _ = created_on(disk, &user.keyring, &at.join("id"), b"a whole key\n", 0o600);
            },
            |at, crash| {
                match std::fs::read_to_string(at.join("id")) {
                    Ok(made) => assert_eq!(made, "a whole key\n", "crash at call {crash}"),
                    Err(error) => assert_eq!(
                        error.kind(),
                        std::io::ErrorKind::NotFound,
                        "crash at call {crash}"
                    ),
                }
                let left = names(at);
                assert!(
                    left.is_empty() || left == ["id"],
                    "crash at call {crash}: {left:?}"
                );
            },
        );
    }

    #[test]
    fn a_crash_at_any_point_of_a_write_through_a_lock_leaves_the_old_text_or_the_new() {
        // Requirement: Git's lock-file protocol keeps the file whole against
        // a crash: old or new, never a mix; a lock it leaves is the lock a
        // crashed Git leaves, refused by the next writer. Technique: fault
        // injection at every crash point. Oracle: "old or new, whole".
        at_every_crash_point(
            |at| std::fs::write(at.join("config"), "[core]\n").expect("written"),
            |disk, _, at| {
                let _ = replaced_under_lock_on(
                    disk,
                    &at.join("config"),
                    &at.join("config.lock"),
                    (Some("[core]\n"), "[core]\n[user]\n\tsigningKey = \"/k\"\n"),
                    0o644,
                );
            },
            |at, crash| {
                let now = std::fs::read_to_string(at.join("config")).expect("read");
                assert!(
                    now == "[core]\n" || now == "[core]\n[user]\n\tsigningKey = \"/k\"\n",
                    "crash at call {crash}: {now:?}"
                );
                // Left, the lock is the one a crashed Git leaves: the next
                // writer refuses it, named, and changes nothing.
                let left = names(at);
                if left == ["config", "config.lock"] {
                    let next = replaced_under_lock(
                        &at.join("config"),
                        &at.join("config.lock"),
                        Some(&now),
                        "next",
                        0o644,
                    );
                    assert!(
                        matches!(next, Err(Error::Locked { .. })),
                        "crash at call {crash}: {}",
                        next.as_ref().map_or_else(
                            |error| atomos_error::said(error),
                            |()| "written".to_owned()
                        )
                    );
                    assert_eq!(
                        std::fs::read_to_string(at.join("config")).expect("read"),
                        now
                    );
                } else {
                    assert_eq!(left, ["config"], "crash at call {crash}");
                }
            },
        );
    }
}
