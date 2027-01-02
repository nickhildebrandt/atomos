// SPDX-License-Identifier: Apache-2.0

//! Where a log keeps its tiles, its bundles and its head.
//!
//! A [`Store`] knows two kinds of key. **Write-once keys** -- a tile's or a
//! bundle's path, which names one content for ever ([`crate::tile`]) --
//! are created and never changed: [`Store::create`] writes what is not
//! there, finds the same bytes there as written, and hands back other bytes
//! it finds rather than writing over them. **The head** -- the signed
//! checkpoint -- is the one key that changes, and only by compare and
//! swap: [`Store::swap`] moves it from the head its caller read to the one
//! it signed, and from nothing else. So a writer that lost its place -- a
//! second writer, a former leader -- fails, and never forks the log
//! (ms-refinement §1.4).
//!
//! What lies beyond the head is no part of the log: a writer cut off
//! between its tiles and its swap leaves tiles the head does not cover,
//! which the next writer finds and replaces ([`crate::log`]).
//!
//! A store has **one writer at a time**: a writer replaces what lies beyond
//! the head it read only after finding that head still the store's, and
//! trusts that no other writer covers those keys meanwhile. [`Directory`]
//! holds that by its lock; a store no lock guards must hold it otherwise.
//!
//! [`Directory`] is the store on a local file system: every key a file
//! below one directory, written whole by the one replacement
//! (CONTRIBUTING.md §5d rule 52) -- beside its name, under the store's
//! own prefix where it is staged under a name, synced, named where nothing
//! is, the directory synced, and every directory above it synced in its
//! own once while the store is open -- so that a power cut leaves the file
//! there whole or not at all; the head replaced the same way, and the
//! directory held under an exclusive lock for as long as the store is
//! open, so that one writer swaps it. A reader -- a verifier,
//! a readout -- opens it to read alone ([`Directory::read_only`]): no lock,
//! nothing made, and every write refused. The commit with a backup target --
//! the hub's S3 subset, which refuses to overwrite a log's key -- is a
//! second store, roadmap M9.33's remaining part.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use atomos_syscall_process::locked::Locked;
use atomos_syscall_process::replacement::{
    Attributes, Batch, Existing, Name, Replacement, Unflushed, directory_of, directory_synced,
};
use atomos_syscall_process::{Errno, kept};

/// What [`Store::create`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Created {
    /// Nothing was there; the bytes are now.
    Written,
    /// The same bytes were there already.
    Present,
    /// Other bytes are there, these, and stay.
    Collided(Vec<u8>),
}

/// What [`Store::swap`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Swapped {
    /// The head was the one expected, and is the new one now.
    Moved,
    /// The head was another -- this, or none -- and is unchanged.
    Stale(Option<Vec<u8>>),
}

/// A log's store.
pub trait Store {
    /// The bytes at `key`, none where nothing is there.
    ///
    /// # Errors
    ///
    /// The store's, where it cannot read.
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, io::Error>;

    /// `bytes` written at `key` where nothing is there, durably before it
    /// returns.
    ///
    /// # Errors
    ///
    /// The store's, where it cannot write.
    fn create(&self, key: &str, bytes: &[u8]) -> Result<Created, io::Error>;

    /// Each of `files`, a key and its bytes, written as
    /// [`create`](Self::create) writes one, and all of them durably before
    /// it returns: what each found, in their order. One at a time where the
    /// store has no batch of its own; [`Directory`] writes them as one
    /// batch, their data on the disk at once before the first is named.
    ///
    /// # Errors
    ///
    /// The store's, where it cannot write: those written before stay.
    fn create_all(&self, files: &[(String, Vec<u8>)]) -> Result<Vec<Created>, io::Error> {
        files
            .iter()
            .map(|(key, bytes)| self.create(key, bytes))
            .collect()
    }

    /// `key` taken away, durably; nothing where it is not there. A key
    /// beyond the head, or one pruned below the log's minimum, alone.
    ///
    /// # Errors
    ///
    /// The store's, where it cannot remove.
    fn remove(&self, key: &str) -> Result<(), io::Error>;

    /// The names directly below the key `prefix`, in order; none where
    /// nothing is.
    ///
    /// # Errors
    ///
    /// The store's, where it cannot list.
    fn list(&self, prefix: &str) -> Result<Vec<String>, io::Error>;

    /// The head, none where none was ever swapped in.
    ///
    /// # Errors
    ///
    /// The store's, where it cannot read.
    fn head(&self) -> Result<Option<Vec<u8>>, io::Error>;

    /// The head moved from `expected` -- none for a log with no head yet --
    /// to `head`, durably, where it is still `expected`.
    ///
    /// # Errors
    ///
    /// The store's, where it cannot read or write.
    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> Result<Swapped, io::Error>;
}

/// The head's name in a directory, as tlog-tiles serves it.
pub const HEAD: &str = "checkpoint";

/// The prefix of the name a key's file is written under beside it, where
/// the file system has no unnamed file -- the ESP's FAT -- before it takes
/// the key's: the one every writer of the ESP stages under, which the
/// store's opening sweeps beside its own files and, on FAT, PID 1 forgets
/// before the volume is mounted (`atomos_init::esp::STAGED_IN`, the brake's
/// ledger's tree beneath atomos's own directory).
const STAGING: &str = kept::ESP_STAGING;

/// What a key's file is given: the mode a new file of the writer's is made
/// with, the umask taken off, as before the one replacement wrote it -- the
/// ESP's FAT, where the velocity brake keeps its log, keeps no mode of its
/// own and refuses one set that it cannot show.
const ATTRIBUTES: Attributes = Attributes::masked(0o666);

/// The lock a writer holds on a directory.
const LOCK: &str = ".lock";

/// A log's store in a directory of a local file system, held by one writer
/// or opened to read.
#[derive(Debug)]
pub struct Directory {
    root: PathBuf,
    /// The directories whose names are durable in the one above them.
    durable: Mutex<BTreeSet<PathBuf>>,
    /// The writer's lock; none where the store is open to read.
    lock: Option<Locked>,
    /// What a write or a sync of it answered where it may have lost a
    /// write-back ([`unsynced`]): final for the store while it is open, as
    /// the kernel says a write-back's error once and a later sync that
    /// answers none proves nothing of what it lost (assurance-r6-1).
    failed: Mutex<Option<(ErrorKind, Option<i32>)>>,
}

impl Directory {
    /// The store in `root`, made where it is not there, its lock taken --
    /// waiting for a writer that holds it -- and whatever a writer cut off
    /// left staged taken away.
    ///
    /// # Errors
    ///
    /// Where the directory or its lock cannot be made or taken.
    pub fn open(root: &Path) -> Result<Self, io::Error> {
        fs::create_dir_all(root)?;
        Self::held(root)
    }

    /// The store in `root` held by its writer as [`Directory::open`] holds
    /// it, where a log was begun there -- it holds a head; none where `root`
    /// is not there or holds no head, and then nothing made, neither the
    /// directory nor its lock: what a writer opens that knows a log was
    /// begun there, so that it never makes anything where one was lost.
    ///
    /// # Errors
    ///
    /// Where `root` or its head cannot be read, or its lock cannot be made
    /// or taken.
    pub fn begun(root: &Path) -> Result<Option<Self>, io::Error> {
        let read = match Self::read_only(root) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            read => read?,
        };
        if read.head()?.is_none() {
            return Ok(None);
        }
        Self::held(root).map(Some)
    }

    /// The store in the directory `root`, which is there, its lock taken --
    /// waiting for a writer that holds it -- and whatever a writer cut off
    /// left staged taken away: nothing written where nothing was.
    ///
    /// # Errors
    ///
    /// Where its lock cannot be made or taken, or what a writer left staged
    /// not taken away.
    fn held(root: &Path) -> Result<Self, io::Error> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join(LOCK))?;
        let lock = Locked::exclusive(lock)?;
        // What a writer cut off left staged is taken away, and only then a
        // directory written: a writer that opened the store and changed
        // nothing -- the brake's keeper every hour -- writes nothing
        // (REQ-UPDATE-281, measurement 0577).
        unstaged(&kept::Directory::handed(root)?)?;
        directory_synced(Name::path(root))?;
        Ok(Self {
            root: root.to_owned(),
            durable: Mutex::new(BTreeSet::new()),
            lock: Some(lock),
            failed: Mutex::new(None),
        })
    }

    /// The store in `root` opened to read, beside its writer: no lock
    /// taken, nothing made, and every write refused.
    ///
    /// # Errors
    ///
    /// Where `root` is no directory that can be read.
    pub fn read_only(root: &Path) -> Result<Self, io::Error> {
        fs::read_dir(root)?;
        Ok(Self {
            root: root.to_owned(),
            durable: Mutex::new(BTreeSet::new()),
            lock: None,
            failed: Mutex::new(None),
        })
    }

    /// Whether the store is open to write; refused where it is open to read.
    fn writable(&self) -> Result<(), io::Error> {
        if let Some((kind, raw)) = *self.failed.lock().unwrap_or_else(PoisonError::into_inner) {
            return Err(raw.map_or_else(
                || io::Error::new(kind, "an earlier write of the log's store failed"),
                io::Error::from_raw_os_error,
            ));
        }
        if self.lock.is_some() {
            Ok(())
        } else {
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "the log's store is open to read, and is not written",
            ))
        }
    }

    /// `result`, of a write or a sync, kept where its failure may say a
    /// write-back lost ([`unsynced`]): every later write of the store is
    /// refused with it.
    fn kept_failure<T>(&self, result: Result<T, io::Error>) -> Result<T, io::Error> {
        if let Err(error) = &result
            && unsynced(error)
        {
            *self.failed.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((error.kind(), error.raw_os_error()));
        }
        result
    }

    /// The path of `key`, which is relative and names no `.` or `..`.
    fn path(&self, key: &str) -> Result<PathBuf, io::Error> {
        let relative = Path::new(key);
        let plain = !key.is_empty()
            && !key.starts_with('.')
            && relative
                .components()
                .all(|component| matches!(component, Component::Normal(_)));
        if plain {
            Ok(self.root.join(relative))
        } else {
            Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("{key:?} is no key of a log's store"),
            ))
        }
    }

    /// The directories of `path` below the root made where they are not,
    /// and each one's name durable in the one above it: synced there once
    /// while the store is open -- the directory made now, or one a writer
    /// cut off made and may not have synced.
    fn made(&self, path: &Path) -> Result<(), io::Error> {
        let mut durable = self.durable.lock().unwrap_or_else(PoisonError::into_inner);
        let directories: Vec<&Path> = path
            .ancestors()
            .skip(1)
            .take_while(|directory| *directory != self.root)
            .collect();
        for directory in directories.into_iter().rev() {
            if durable.contains(directory) {
                continue;
            }
            match fs::create_dir(directory) {
                Err(error) if error.kind() != ErrorKind::AlreadyExists => return Err(error),
                _ => {}
            }
            self.kept_failure(directory_synced(Name::path(
                directory.parent().unwrap_or(&self.root),
            )))?;
            durable.insert(directory.to_owned());
        }
        Ok(())
    }

    /// The file at `path`, found holding `bytes`, proven on the disk: a name
    /// found is no proof that its data or its name was synced -- a writer
    /// cut off, or one whose sync failed earlier in this boot, may have
    /// named it and the cache dropped what the disk never had -- so the
    /// same bytes are written over it whole, by the one replacement,
    /// synced with its directory (assurance-r6-1).
    fn proven(&self, path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
        self.kept_failure(written(path, bytes, Existing::Replaced))
    }
}

/// Whether `error` may say that a write-back was lost: what `fsync(2)` and
/// `syncfs(2)` answer for one (`EIO`, `ENOSPC`, `EDQUOT`), or a name given
/// whose directory's sync failed after ([`Unflushed`]). Any other answer --
/// a name taken, a file where a directory goes -- leaves nothing written
/// that a sync did not take, and the store goes on. A full place alone is
/// no such answer: the sync of a clean file, of a clean directory and of
/// one a name was taken from answers 0 on OpenZFS at its quota, on ext4 and
/// on FAT with no block left (measurement 0595), so an `ENOSPC` from a sync
/// is a write before it that did not reach the disk, and an open of a store on a full
/// place -- its lock there, nothing staged, the root synced ([`Store::held`])
/// -- starts.
fn unsynced(error: &io::Error) -> bool {
    Unflushed::is(error)
        || Errno::from_io_error(error)
            .is_some_and(|errno| [Errno::IO, Errno::NOSPC, Errno::DQUOT].contains(&errno))
}

/// The most files one batch of [`Store::create_all`] holds open at once:
/// an append of a log's whole width names hundreds of tiles, and a service
/// starts with 1024 descriptors (systemd's `DefaultLimitNOFILE`); a batch
/// this large already takes one `syncfs(2)` for what would be 128 syncs.
const BATCH: usize = 128;

/// `bytes` written whole at `path` by the one replacement (CONTRIBUTING.md
/// §5d rule 52), staged under the store's own prefix where it is staged
/// under a name, and put in place as `existing` says, its directory synced.
fn written(path: &Path, bytes: &[u8], existing: Existing) -> Result<(), io::Error> {
    let replacement = Replacement::beside_with_prefix(path, ATTRIBUTES, existing, STAGING)?;
    replacement.file().write_all(bytes)?;
    replacement.commit()
}

/// What a writer cut off left staged in `directory` and every directory
/// below it -- a name of the store's own prefix -- taken away through each
/// one's kept place's handle, the store's lock held, so that no writer
/// stages one now. On FAT nothing is taken away here: a rename a cut
/// stopped leaves the staged name on the clusters of the name it was given,
/// which a removal through the kernel's driver would give back (decision
/// 0067); PID 1 forgets it before the volume is mounted, with atomos's own
/// FAT code, which keeps those clusters.
fn unstaged(directory: &kept::Directory) -> Result<(), io::Error> {
    match directory.swept(STAGING) {
        Err(error) if error.kind() == ErrorKind::Unsupported => return Ok(()),
        swept => swept?,
    };
    for name in directory.names()? {
        match directory.directory(&name) {
            Ok(below) => unstaged(&below)?,
            Err(error) if error.kind() == ErrorKind::NotADirectory => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

impl Store for Directory {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, io::Error> {
        match fs::read(self.path(key)?) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn create(&self, key: &str, bytes: &[u8]) -> Result<Created, io::Error> {
        self.writable()?;
        let path = self.path(key)?;
        self.made(&path)?;
        // Named where nothing is, by the way the file system has: the
        // ESP's FAT, where the velocity brake keeps its log, has no link.
        match self.kept_failure(written(&path, bytes, Existing::Refused)) {
            Ok(()) => Ok(Created::Written),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let found = fs::read(&path)?;
                if found != bytes {
                    return Ok(Created::Collided(found));
                }
                self.proven(&path, bytes)?;
                Ok(Created::Present)
            }
            Err(error) => Err(error),
        }
    }

    /// The files of one append -- its tiles -- written in batches
    /// (CONTRIBUTING.md §5d rule 52, `Batch`): each staged beside its key,
    /// one `syncfs(2)` putting a batch's data on the disk, each named where
    /// nothing is, and each directory they were named in synced once after
    /// the last batch -- where one at a time syncs each file and its
    /// directory in turn. A batch holds at most `BATCH`, 128, files open.
    fn create_all(&self, files: &[(String, Vec<u8>)]) -> Result<Vec<Created>, io::Error> {
        self.writable()?;
        let mut created = Vec::with_capacity(files.len());
        let mut named: BTreeMap<PathBuf, kept::Directory> = BTreeMap::new();
        let mut present = Vec::new();
        for files in files.chunks(BATCH) {
            let mut batch = Batch::new();
            let mut staged = Vec::with_capacity(files.len());
            for (key, bytes) in files {
                let path = self.path(key)?;
                self.made(&path)?;
                let parent = directory_of(&path);
                let directory = match named.entry(parent.to_owned()) {
                    Entry::Occupied(found) => found.into_mut(),
                    Entry::Vacant(place) => place.insert(kept::Directory::handed(parent)?),
                };
                let name = path.file_name().unwrap_or_default().to_owned();
                let file = directory.batched(
                    &mut batch,
                    &name,
                    (ATTRIBUTES, Existing::Refused),
                    STAGING,
                )?;
                file.content().write_all(bytes)?;
                staged.push((path, name, file, bytes));
            }
            let synced = self.kept_failure(batch.synced())?;
            for (path, name, file, bytes) in staged {
                created.push(match self.kept_failure(file.commit_in(&synced, &name)) {
                    Ok(()) => Created::Written,
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                        let found = fs::read(&path)?;
                        if found == *bytes {
                            present.push((path, bytes));
                            Created::Present
                        } else {
                            Created::Collided(found)
                        }
                    }
                    Err(error) => return Err(error),
                });
            }
        }
        // Synced once each, after the batches' names.
        for directory in named.values() {
            self.kept_failure(directory.synced())?;
        }
        for (path, bytes) in present {
            self.proven(&path, bytes)?;
        }
        Ok(created)
    }

    fn remove(&self, key: &str) -> Result<(), io::Error> {
        self.writable()?;
        let path = self.path(key)?;
        let removed = if path.is_dir() {
            self.durable
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&path);
            fs::remove_dir(&path)
        } else {
            fs::remove_file(&path)
        };
        match removed {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
            Ok(()) => self.kept_failure(directory_synced(Name::path(
                path.parent().unwrap_or(&self.root),
            ))),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, io::Error> {
        let entries = match fs::read_dir(self.path(prefix)?) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut names = Vec::new();
        for entry in entries {
            let name = entry?.file_name().into_string().map_err(|name| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    format!("{} in the log's store names no key", name.display()),
                )
            })?;
            names.push(name);
        }
        names.sort();
        Ok(names)
    }

    fn head(&self) -> Result<Option<Vec<u8>>, io::Error> {
        self.read(HEAD)
    }

    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> Result<Swapped, io::Error> {
        self.writable()?;
        let found = self.head()?;
        if found.as_deref() != expected {
            return Ok(Swapped::Stale(found));
        }
        self.kept_failure(written(&self.root.join(HEAD), head, Existing::Replaced))?;
        Ok(Swapped::Moved)
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    use atomos_syscall_process::replacement::{Step, injected};

    use super::{BATCH, Created, Directory, HEAD, STAGING, Store, Swapped, Unflushed};

    fn opened() -> (tempfile::TempDir, Directory) {
        let directory = tempfile::tempdir().expect("a directory");
        let store = Directory::open(&directory.path().join("log")).expect("a store");
        (directory, store)
    }

    /// The files below `directory` under the store's own staging prefix.
    fn left(directory: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(directory).expect("listed") {
            let entry = entry.expect("an entry");
            if entry.file_type().expect("its type").is_dir() {
                found.extend(left(&entry.path()));
            } else if entry.file_name().as_bytes().starts_with(STAGING.as_bytes()) {
                found.push(entry.path());
            }
        }
        found
    }

    /// How many files lie staged in the store below `directory`.
    fn staged(directory: &tempfile::TempDir) -> usize {
        left(&directory.path().join("log")).len()
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-2. Technique: equivalence
    /// partitioning -- a batch of keys new, present, colliding, refused,
    /// cut before its first name, and asked of a store open to read.
    /// Oracle: specification -- each found as [`Store::create`] finds it,
    /// the data synced once before the names.
    #[test]
    fn a_batch_of_keys_is_written_as_one_and_each_found_as_create_finds_it() {
        let (directory, store) = opened();
        store.create("tile/0/000", b"one").expect("written");
        let files = |pairs: &[(&str, &[u8])]| -> Vec<(String, Vec<u8>)> {
            pairs
                .iter()
                .map(|(key, bytes)| ((*key).to_owned(), bytes.to_vec()))
                .collect()
        };
        assert_eq!(
            store
                .create_all(&files(&[
                    ("tile/0/000", b"one"),
                    ("tile/0/001", b"two"),
                    ("tile/1/000", b"three"),
                    ("tile/0/000.p/1", b"o"),
                ]))
                .expect("written"),
            [
                Created::Present,
                Created::Written,
                Created::Written,
                Created::Written
            ]
        );
        assert_eq!(
            store
                .create_all(&files(&[("tile/0/001", b"other")]))
                .expect("found"),
            [Created::Collided(b"two".to_vec())]
        );
        assert_eq!(
            store.read("tile/1/000").expect("read"),
            Some(b"three".to_vec())
        );
        assert_eq!(staged(&directory), 0);
        // A key the batch cannot name: the store's error, and nothing left.
        assert_eq!(
            store
                .create_all(&files(&[("tile/0/000/1", b"y")]))
                .expect_err("below a file")
                .kind(),
            ErrorKind::NotADirectory
        );
        assert_eq!(
            store
                .create_all(&files(&[("../outside", b"y")]))
                .expect_err("no key")
                .kind(),
            ErrorKind::InvalidInput
        );
        // A named one the directory refuses once its data is synced.
        let blocked = directory.path().join("log/tile/2");
        std::fs::create_dir_all(&blocked).expect("made");
        let staging = atomos_syscall_process::replacement::injected::unnamed_files_refused();
        let crash = atomos_syscall_process::replacement::injected::crash_before(
            atomos_syscall_process::replacement::Step::Place,
        );
        let cut = store
            .create_all(&files(&[("tile/2/000", b"cut")]))
            .expect_err("cut");
        drop((crash, staging));
        assert_eq!(cut.kind(), ErrorKind::Other);
        assert_eq!(store.read("tile/2/000").expect("read"), None);
        // Read alone, nothing is written.
        let reader = Directory::read_only(&directory.path().join("log")).expect("a reader");
        assert_eq!(
            reader
                .create_all(&files(&[("tile/3/000", b"x")]))
                .expect_err("read alone")
                .kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn a_key_is_written_once_and_its_bytes_stay_whatever_is_written_after() {
        let (directory, store) = opened();
        assert_eq!(store.read("tile/0/x001/000").expect("read"), None);
        assert_eq!(
            store.create("tile/0/x001/000", b"one").expect("written"),
            Created::Written
        );
        assert_eq!(
            store.create("tile/0/x001/000", b"one").expect("found"),
            Created::Present
        );
        assert_eq!(
            store.create("tile/0/x001/000", b"two").expect("found"),
            Created::Collided(b"one".to_vec())
        );
        assert_eq!(
            store.read("tile/0/x001/000").expect("read"),
            Some(b"one".to_vec())
        );
        // Nothing staged is left behind.
        assert_eq!(staged(&directory), 0);
    }

    #[test]
    fn a_key_is_listed_and_removed_and_a_removed_one_is_nothing() {
        let (_directory, store) = opened();
        for key in ["tile/0/000.p/2", "tile/0/000.p/1", "tile/0/000.p/10"] {
            store.create(key, b"x").expect("written");
        }
        assert_eq!(
            store.list("tile/0/000.p").expect("listed"),
            ["1", "10", "2"]
        );
        assert_eq!(store.list("tile/9").expect("listed"), Vec::<String>::new());
        store.remove("tile/0/000.p/1").expect("removed");
        store.remove("tile/0/000.p/1").expect("nothing to remove");
        store.remove("tile/0/000.p/2").expect("removed");
        store.remove("tile/0/000.p/10").expect("removed");
        store
            .remove("tile/0/000.p")
            .expect("an empty directory removed");
        assert_eq!(store.list("tile/0").expect("listed"), Vec::<String>::new());
    }

    #[test]
    fn the_head_moves_only_from_the_head_its_caller_read() {
        let (directory, store) = opened();
        assert_eq!(store.head().expect("read"), None);
        assert_eq!(
            store.swap(Some(b"a"), b"b").expect("compared"),
            Swapped::Stale(None)
        );
        assert_eq!(store.swap(None, b"a").expect("swapped"), Swapped::Moved);
        assert_eq!(
            store.swap(None, b"b").expect("compared"),
            Swapped::Stale(Some(b"a".to_vec()))
        );
        assert_eq!(
            store.swap(Some(b"a"), b"b").expect("swapped"),
            Swapped::Moved
        );
        assert_eq!(store.head().expect("read"), Some(b"b".to_vec()));
        assert_eq!(store.read(HEAD).expect("read"), Some(b"b".to_vec()));
        assert_eq!(staged(&directory), 0);
    }

    #[test]
    fn a_key_that_leaves_the_store_or_names_its_own_files_is_refused() {
        let (_directory, store) = opened();
        for key in [
            "",
            "/etc/passwd",
            "../outside",
            "tile/../../outside",
            ".lock",
            ".staging-0",
        ] {
            let refused = store.read(key).expect_err(key);
            assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{key}");
            assert!(
                refused.to_string().contains("no key of a log's store"),
                "{key}"
            );
        }
    }

    #[test]
    fn a_store_opened_to_read_takes_no_lock_reads_and_refuses_every_write() {
        let (directory, writer) = opened();
        writer.create("tile/0/000.p/1", b"x").expect("written");
        assert_eq!(writer.swap(None, b"a").expect("swapped"), Swapped::Moved);
        let root = directory.path().join("log");
        let reader = Directory::read_only(&root).expect("opened to read");
        assert_eq!(reader.head().expect("read"), Some(b"a".to_vec()));
        assert_eq!(
            reader.read("tile/0/000.p/1").expect("read"),
            Some(b"x".to_vec())
        );
        assert_eq!(reader.list("tile/0/000.p").expect("listed"), ["1"]);
        for refused in [
            reader.create("tile/0/001", b"y").map(|_| ()),
            reader.remove("tile/0/000.p/1"),
            reader.swap(Some(b"a"), b"b").map(|_| ()),
        ] {
            let refused = refused.expect_err("a write");
            assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
            assert_eq!(
                refused.to_string(),
                "the log's store is open to read, and is not written"
            );
        }
        assert_eq!(writer.head().expect("read"), Some(b"a".to_vec()));
        assert_eq!(
            Directory::read_only(&directory.path().join("none"))
                .expect_err("no directory")
                .kind(),
            ErrorKind::NotFound
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
    /// specification.
    ///
    /// A store opened where a log was begun: none, and nothing made --
    /// neither the directory nor its lock -- where
    /// the directory is not there or holds no head; held by its writer
    /// where it holds one, a second writer waiting for it; a head that
    /// cannot be read is no head that is not there.
    #[test]
    fn a_store_is_held_where_a_log_was_begun_and_nothing_is_made_where_none_was() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        assert!(Directory::begun(&root).expect("looked for").is_none());
        assert!(!root.exists());
        std::fs::create_dir(&root).expect("made");
        assert!(Directory::begun(&root).expect("looked for").is_none());
        assert_eq!(std::fs::read_dir(&root).expect("listed").count(), 0);

        std::fs::create_dir(root.join(HEAD)).expect("in the way");
        assert!(Directory::begun(&root).is_err());
        std::fs::remove_dir(root.join(HEAD)).expect("out of the way");

        let writer = Directory::open(&root).expect("a store");
        assert_eq!(writer.swap(None, b"a").expect("swapped"), Swapped::Moved);
        drop(writer);
        let held = Directory::begun(&root)
            .expect("opened")
            .expect("a log begun");
        assert_eq!(held.head().expect("read"), Some(b"a".to_vec()));
        assert_eq!(
            held.swap(Some(b"a"), b"b").expect("swapped"),
            Swapped::Moved
        );
        // Nothing staged left beside the head it swapped in.
        assert!(std::fs::read_dir(&root).expect("listed").all(|entry| {
            !entry
                .expect("an entry")
                .file_name()
                .as_bytes()
                .starts_with(STAGING.as_bytes())
        }));
        // Its lock is the writer's: another opening it fails to take it
        // at once.
        let lock = std::fs::File::open(root.join(super::LOCK)).expect("the lock");
        assert!(matches!(
            atomos_syscall_process::locked::Locked::try_exclusive(lock),
            Err(atomos_syscall_process::locked::Untaken::Held(_))
        ));
    }

    #[test]
    fn what_the_file_system_refuses_is_handed_on_as_it_said() {
        let (directory, store) = opened();
        let root = directory.path().join("log");
        store.create("tile/0/000", b"x").expect("written");
        // A directory read, a key below a file, a full directory removed,
        // a file listed.
        assert_eq!(
            store.read("tile/0").expect_err("a directory").kind(),
            ErrorKind::IsADirectory
        );
        assert_eq!(
            store
                .create("tile/0/000/1", b"y")
                .expect_err("below a file")
                .kind(),
            ErrorKind::NotADirectory
        );
        // The file staged for it, never named, is taken away all the same.
        assert_eq!(staged(&directory), 0);
        // Not empty, by either number a file system answers.
        let full = store.remove("tile/0").expect_err("not empty");
        assert!(
            atomos_syscall_process::Errno::says_directory_not_empty(&full),
            "{}",
            atomos_error::said(&full)
        );
        assert_eq!(
            store.list("tile/0/000").expect_err("a file").kind(),
            ErrorKind::NotADirectory
        );
        // A name that is no text names no key.
        let name = std::ffi::OsStr::from_bytes(b"\xff");
        std::fs::write(root.join("tile/0").join(name), b"z").expect("a file");
        let refused = store.list("tile/0").expect_err("no text");
        assert_eq!(refused.kind(), ErrorKind::InvalidData);
        assert_eq!(
            refused.to_string(),
            "\u{fffd} in the log's store names no key"
        );
    }

    #[test]
    fn a_second_writer_waits_for_the_lock_and_what_the_first_left_staged_is_gone() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        let first = Directory::open(&root).expect("a store");
        first.create("tile/0/000", b"x").expect("written");
        for staged in [root.clone(), root.join("tile/0")] {
            std::fs::write(staged.join(format!("{STAGING}left")), b"cut off")
                .expect("a staged file");
        }
        let held = root.join(".lock");
        // The lock is held: a second exclusive lock is refused at once.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&held)
            .expect("the lock file");
        assert!(atomos_syscall_process::locked::Locked::try_exclusive(file).is_err());
        drop(first);
        let second = Directory::open(&root).expect("the store again");
        assert_eq!(staged(&directory), 0);
        assert_eq!(
            second.read("tile/0/000").expect("read"),
            Some(b"x".to_vec())
        );
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: fault injection -- a
    /// crash before each step of a key's write, both stagings, through the
    /// replacement's `fault-injection`. Oracle: specification -- the key
    /// holds nothing or its whole bytes, a file left beside it holds them
    /// whole under the store's own prefix, and the store opened again
    /// sweeps it and writes or finds the key whole.
    #[test]
    fn a_power_cut_at_any_step_of_a_key_s_write_leaves_no_key_or_the_whole_one() {
        for unnamed_refused in [false, true] {
            for step in Step::ALL {
                let (directory, store) = opened();
                let staging = unnamed_refused.then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let first = store.create("tile/0/000", b"whole");
                drop((crash, staging));
                let case =
                    format!("a crash before {step:?}, unnamed files refused: {unnamed_refused}");
                let laid = store.read("tile/0/000").expect("read");
                match (&first, &laid) {
                    (Err(_), None) => {}
                    (_, Some(laid)) => assert_eq!(laid, b"whole", "{case}"),
                    (Ok(_), None) => panic!("{case}: a key written and not laid"),
                }
                for file in left(&directory.path().join("log")) {
                    assert_eq!(std::fs::read(&file).expect("read"), b"whole", "{case}");
                }
                drop(store);
                let store = Directory::open(&directory.path().join("log")).expect("the store");
                assert_eq!(staged(&directory), 0, "{case}");
                let next = store
                    .create("tile/0/000", b"whole")
                    .expect("the next write");
                assert_eq!(
                    next,
                    if laid.is_some() {
                        Created::Present
                    } else {
                        Created::Written
                    },
                    "{case}"
                );
                assert_eq!(
                    store.read("tile/0/000").expect("read"),
                    Some(b"whole".to_vec()),
                    "{case}"
                );
            }
        }
    }

    /// Verifies: REQ-FILE-1, REQ-FILE-4. Technique: fault injection -- a
    /// crash before each step of a swap's write of the head, both stagings,
    /// through the replacement's `fault-injection`. Oracle: specification
    /// -- the head is the old one or the whole new one, and the store opened
    /// again sweeps what was left staged and swaps from the head it finds.
    #[test]
    fn a_power_cut_at_any_step_of_a_swap_leaves_the_old_head_or_the_whole_new_one() {
        for unnamed_refused in [false, true] {
            for step in Step::ALL {
                let (directory, store) = opened();
                assert_eq!(store.swap(None, b"old").expect("swapped"), Swapped::Moved);
                let staging = unnamed_refused.then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let first = store.swap(Some(b"old"), b"new");
                drop((crash, staging));
                let case =
                    format!("a crash before {step:?}, unnamed files refused: {unnamed_refused}");
                let head = store.head().expect("read").expect("a head");
                if first.is_ok() {
                    assert_eq!(head, b"new", "{case}");
                } else {
                    assert!(head == b"old" || head == b"new", "{case}: {head:?}");
                }
                drop(store);
                let store = Directory::open(&directory.path().join("log")).expect("the store");
                assert_eq!(staged(&directory), 0, "{case}");
                assert_eq!(
                    store.swap(Some(head.as_slice()), b"next").expect("swapped"),
                    Swapped::Moved,
                    "{case}"
                );
            }
        }
    }

    /// The error a failed sync answers, as the replacement's seam hands it.
    fn eio() -> i32 {
        atomos_syscall_process::Errno::IO.raw_os_error()
    }

    /// Verifies: REQ-FILE-2. Technique: fault injection -- the first sync
    /// of a key's write answers `EIO` through the replacement's seam, those
    /// after it succeed. Oracle: specification (assurance-r6-1) -- the
    /// error is handed on, every later write, remove and swap of the open
    /// store is refused with it though its syncs would succeed, reads go
    /// on, and the store opened again writes.
    #[test]
    fn a_failed_sync_refuses_every_later_write_of_the_open_store() {
        let (directory, store) = opened();
        store.create("tile/0/000", b"one").expect("written");
        let failing = injected::syncs_failing(0, 1);
        let failed = store.create("tile/0/001", b"two").expect_err("unsynced");
        assert_eq!(failed.raw_os_error(), Some(eio()));
        drop(failing);
        let later = [
            store.create("tile/0/002", b"three").map(drop),
            store.create("tile/0/000", b"one").map(drop),
            store.remove("tile/0/000"),
            store.swap(None, b"head").map(drop),
        ];
        for refused in later {
            assert_eq!(refused.expect_err("refused").raw_os_error(), Some(eio()));
        }
        assert_eq!(
            store.read("tile/0/000").expect("read"),
            Some(b"one".to_vec())
        );
        drop(store);
        let store = Directory::open(&directory.path().join("log")).expect("the store");
        assert_eq!(
            store.create("tile/0/002", b"three").expect("written"),
            Created::Written
        );
    }

    /// Verifies: REQ-FILE-2. Technique: fault injection -- the sync of a
    /// new directory's name fails once, the next succeeds. Oracle:
    /// specification (assurance-r6-1) -- the directory is not held durable
    /// after the failure, and the later write into it is refused rather
    /// than answered written on a name the failed sync may have lost.
    #[test]
    fn a_directory_whose_sync_failed_is_never_held_durable() {
        let (directory, store) = opened();
        let failing = injected::syncs_failing(0, 1);
        let failed = store.create("tile/1/000", b"one").expect_err("unsynced");
        drop(failing);
        assert_eq!(failed.raw_os_error(), Some(eio()));
        let tile = directory.path().join("log/tile/1");
        assert!(
            !store
                .durable
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&tile)
        );
        let later = store.create("tile/1/000", b"one").expect_err("refused");
        assert_eq!(later.raw_os_error(), Some(eio()));
    }

    /// Verifies: REQ-FILE-2, REQ-FILE-4. Technique: fault injection and
    /// counting -- a key found holding the bytes asked, its rewrite's syncs
    /// counted, then failed, through the replacement's seam. Oracle:
    /// specification (assurance-r6-1) -- a name found is no proof of its
    /// sync: it is written over whole and synced with its directory before
    /// it is answered present, and where that sync fails it is not.
    #[test]
    fn a_key_found_present_is_proven_by_a_fresh_write_before_it_is_answered() {
        let (_directory, store) = opened();
        store.create("tile/0/000", b"one").expect("written");
        let counted = injected::syncs_counted();
        assert_eq!(
            store.create("tile/0/000", b"one").expect("found"),
            Created::Present
        );
        assert_eq!(
            counted.taken(),
            3,
            "the refused write's data, then the rewrite's and its directory's"
        );
        assert_eq!(
            store
                .create_all(&[("tile/0/000".to_owned(), b"one".to_vec())])
                .expect("found"),
            vec![Created::Present]
        );
        assert_eq!(
            counted.taken(),
            4,
            "the batch's, its directory's, then the rewrite's and its directory's"
        );
        drop(counted);
        // The rewrite's directory sync failed: in place, its name unproven.
        let failing = injected::syncs_failing(2, 1);
        let failed = store.create("tile/0/000", b"one").expect_err("unproven");
        drop(failing);
        assert!(Unflushed::is(&failed), "{}", atomos_error::said(&failed));
        assert_eq!(
            store.read("tile/0/000").expect("read"),
            Some(b"one".to_vec())
        );
        store
            .create("tile/0/001", b"two")
            .expect_err("refused after");
    }

    /// Verifies: REQ-FILE-2. Technique: boundary value -- a batch of one
    /// file more than two bounded batches hold, counted through the
    /// replacement's seam. Oracle: specification -- each file written and
    /// read back whole, one `syncfs(2)` per [`BATCH`] files begun and one
    /// sync of their directory after the last.
    #[test]
    fn a_batch_larger_than_its_bound_is_written_in_bounded_batches() {
        let (_directory, store) = opened();
        store.create("tile/0/first", b"made").expect("written");
        let files: Vec<(String, Vec<u8>)> = (0..=2 * BATCH)
            .map(|n| (format!("tile/0/{n:03}"), n.to_le_bytes().to_vec()))
            .collect();
        let counted = injected::syncs_counted();
        let created = store.create_all(&files).expect("written");
        assert_eq!(counted.taken(), 3 + 1, "three batches, one directory");
        drop(counted);
        assert_eq!(created, vec![Created::Written; files.len()]);
        for (key, bytes) in &files {
            assert_eq!(
                store.read(key).expect("read").as_ref(),
                Some(bytes),
                "{key}"
            );
        }
    }

    /// The modification times of `paths`, each set to the epoch first: a
    /// directory made, written or taken away in one of them, or one made anew
    /// in its place, moves it.
    fn aged(paths: &[&std::path::Path]) -> Vec<std::time::SystemTime> {
        paths
            .iter()
            .map(|path| {
                std::fs::File::open(path)
                    .and_then(|file| file.set_modified(std::time::UNIX_EPOCH))
                    .expect("its time set");
                std::fs::metadata(path)
                    .and_then(|metadata| metadata.modified())
                    .expect("its time")
            })
            .collect()
    }

    /// Verifies: REQ-UPDATE-281. Technique: state-transition -- a store
    /// opened by its writer with nothing staged, and with something staged
    /// in it and in a directory below. Oracle: the modification times of
    /// those directories.
    #[test]
    fn a_writer_that_finds_nothing_staged_writes_nothing_and_what_it_finds_is_taken_away_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("log");
        let store = Directory::open(&root).expect("a store");
        store.create("tile/0/000", b"x").expect("written");
        drop(store);
        let below = root.join("tile/0");
        let places = [root.as_path(), below.as_path()];
        let times = || -> Vec<std::time::SystemTime> {
            places
                .iter()
                .map(|path| {
                    std::fs::metadata(path)
                        .and_then(|metadata| metadata.modified())
                        .expect("its time")
                })
                .collect()
        };
        let before = aged(&places);
        drop(Directory::open(&root).expect("the store again"));
        assert_eq!(times(), before, "nothing staged: nothing written");
        // Something staged: taken away as the store is opened, once.
        for staged in places {
            std::fs::write(staged.join(format!("{STAGING}left")), b"cut off")
                .expect("a staged file");
        }
        let before = aged(&places);
        drop(Directory::open(&root).expect("the store again"));
        assert_eq!(staged(&directory), 0);
        assert_ne!(times(), before, "what was staged is taken away");
        let before = aged(&places);
        drop(Directory::open(&root).expect("the store again"));
        assert_eq!(times(), before, "and nothing after");
    }
}
