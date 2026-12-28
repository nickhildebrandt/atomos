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
//! below one directory, written whole -- to a staging file, synced,
//! renamed into place where nothing is (`RENAME_NOREPLACE`, which the
//! ESP's FAT knows too, where a link it does not), the directory synced,
//! and every directory above it synced in its own once while the store is
//! open -- so that a power cut leaves
//! the file there whole or not at all; the head renamed into place the
//! same way, and the directory held under an exclusive lock for as long as
//! the store is open, so that one writer swaps it. A reader -- a verifier,
//! a readout -- opens it to read alone ([`Directory::read_only`]): no lock,
//! nothing made, and every write refused. The commit with a backup target --
//! the hub's S3 subset, which refuses to overwrite a log's key -- is a
//! second store, roadmap M9.33's remaining part.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use atomos_syscall_process::locked::Locked;
use atomos_syscall_process::replacement::{Existing, Name, moved};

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

/// Where a directory's files are written before they are renamed into
/// place.
const STAGING: &str = ".staging";

/// The lock a writer holds on a directory.
const LOCK: &str = ".lock";

/// A log's store in a directory of a local file system, held by one writer
/// or opened to read.
#[derive(Debug)]
pub struct Directory {
    root: PathBuf,
    staged: AtomicU64,
    /// The directories whose names are durable in the one above them.
    durable: Mutex<HashSet<PathBuf>>,
    /// The writer's lock; none where the store is open to read.
    lock: Option<Locked>,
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
    /// left staged taken away.
    ///
    /// # Errors
    ///
    /// Where its lock cannot be made or taken, or its staging directory
    /// made.
    fn held(root: &Path) -> Result<Self, io::Error> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join(LOCK))?;
        let lock = Locked::exclusive(lock)?;
        let staging = root.join(STAGING);
        match fs::remove_dir_all(&staging) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        fs::create_dir(&staging)?;
        synced(root)?;
        Ok(Self {
            root: root.to_owned(),
            staged: AtomicU64::new(0),
            durable: Mutex::new(HashSet::new()),
            lock: Some(lock),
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
            staged: AtomicU64::new(0),
            durable: Mutex::new(HashSet::new()),
            lock: None,
        })
    }

    /// Whether the store is open to write; refused where it is open to read.
    fn writable(&self) -> Result<(), io::Error> {
        if self.lock.is_some() {
            Ok(())
        } else {
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "the log's store is open to read, and is not written",
            ))
        }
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

    /// `bytes` in a staging file of its own, synced.
    fn staged(&self, bytes: &[u8]) -> Result<PathBuf, io::Error> {
        // Ordering: Relaxed -- the counter only makes each staging file's name unique,
        // which the atomic read-modify-write gives in any ordering; no other data is published
        // through it, and the file's bytes reach a reader through the file system alone.
        let number = self.staged.fetch_add(1, Ordering::Relaxed);
        let path = self.root.join(STAGING).join(number.to_string());
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(path)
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
            synced(directory.parent().unwrap_or(&self.root))?;
            durable.insert(directory.to_owned());
        }
        Ok(())
    }
}

/// `directory` synced, so that what was renamed or removed in it
/// stays.
fn synced(directory: &Path) -> Result<(), io::Error> {
    File::open(directory)?.sync_all()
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
        let staged = self.staged(bytes)?;
        // Named by a rename that replaces nothing, never by a link: the
        // ESP's FAT, where the velocity brake keeps its log, has none.
        let named = moved(Name::path(&staged), Name::path(&path), Existing::Refused);
        if named.is_err() {
            fs::remove_file(&staged)?;
        }
        let parent = path.parent().unwrap_or(&self.root);
        match named {
            Ok(()) => {
                synced(parent)?;
                Ok(Created::Written)
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let found = fs::read(&path)?;
                if found != bytes {
                    return Ok(Created::Collided(found));
                }
                // A writer cut off may have named it and not synced.
                synced(parent)?;
                Ok(Created::Present)
            }
            Err(error) => Err(error),
        }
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
            Ok(()) => synced(path.parent().unwrap_or(&self.root)),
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
        let staged = self.staged(head)?;
        moved(
            Name::path(&staged),
            Name::path(&self.root.join(HEAD)),
            Existing::Replaced,
        )?;
        synced(&self.root)?;
        Ok(Swapped::Moved)
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::ffi::OsStrExt as _;

    use super::{Created, Directory, HEAD, STAGING, Store, Swapped};

    fn opened() -> (tempfile::TempDir, Directory) {
        let directory = tempfile::tempdir().expect("a directory");
        let store = Directory::open(&directory.path().join("log")).expect("a store");
        (directory, store)
    }

    /// How many files lie staged in the store below `directory`.
    fn staged(directory: &tempfile::TempDir) -> usize {
        std::fs::read_dir(directory.path().join("log").join(STAGING))
            .expect("the staging directory")
            .count()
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
            ".staging/0",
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
    /// neither the directory, nor its lock or staging directory -- where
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
        assert!(root.join(STAGING).is_dir());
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
        std::fs::write(root.join(STAGING).join("left"), b"cut off").expect("a staged file");
        let held = root.join(".lock");
        // The lock is held: a second exclusive lock is refused at once.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&held)
            .expect("the lock file");
        assert!(atomos_syscall_process::locked::Locked::try_exclusive(file).is_err());
        drop(first);
        let _second = Directory::open(&root).expect("the store again");
        assert_eq!(staged(&directory), 0);
    }
}
