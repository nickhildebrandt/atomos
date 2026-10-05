// SPDX-License-Identifier: Apache-2.0

//! What a build has already done, kept so it does not have to do it again.
//!
//! A store of bytes under keys, and deliberately nothing more: it does not
//! know what a step is, what an image is, or what the bytes mean. The engine
//! knows all three and hands over a key and a payload. That split is what lets
//! this crate depend on nothing (§5) and what makes its rules about atomicity,
//! naming and trust easy to state on their own.
//!
//! ## A cache never fails a build
//!
//! Every way of not having something is the same answer: **a miss**. A key
//! that is not there, an entry a crash left half-written, one from a format
//! this version does not read — all of them mean "do the work", because doing
//! the work is always correct and serving the wrong bytes never is.
//!
//! The one thing that is *not* a miss is an entry that cannot be written. That
//! is reported, because a build that silently caches nothing looks exactly like
//! a build that caches everything and is slow for a reason nobody can see.
//!
//! ## It does not grow without bound
//!
//! The store keeps what it can and throws away what has gone longest unused
//! (§13). The ceiling is a number here rather than a field in a file, because
//! it is a property of the tool rather than of a system somebody is
//! describing — and because a cache with a setting is a cache somebody sets
//! too high once and never looks at again.
//!
//! ## What is in a key
//!
//! Nothing this crate decides. The engine derives it over the parent key, the
//! module's epoch, the step's inputs and what the step read — so an entry is
//! only ever served to a step that would have produced it (§13). Here a key is
//! a name, and the only thing checked is that it is a name and not a path: a
//! key with a slash in it would be a key that can leave the directory.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// What the file starts with, so that a file that is not one of ours — or is
/// one from a later version — is a miss rather than a payload.
const MAGIC: &[u8; 8] = b"atomosC1";

/// How long the header is: the magic, then the payload's length.
const HEADER: usize = MAGIC.len() + 8;

/// How old a half-written file has to be before it is taken for one a crash
/// left: far longer than any write, short enough that the leftovers of a
/// crash do not outlive a day.
const ABANDONED: std::time::Duration = std::time::Duration::from_hours(24);

/// How much the store may keep.
///
/// A package step's layer is tens of megabytes and every other step's is a
/// couple of kilobytes ([measurement 0006]), so this is a few hundred package
/// steps — more than a build machine produces between the times somebody looks
/// at it, and less than a disk notices.
///
/// [measurement 0006]: ../../../docs/measurements/0006-the-package-step.md
pub const CEILING: u64 = 8 << 30;

/// Something that went wrong with the store itself.
///
/// Not "the entry is not there" — that is not an error, it is the normal
/// answer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The cache directory cannot be used.
    #[error("the cache at {path}")]
    Unusable {
        /// Where it is.
        path: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },

    /// A key that is not a name.
    #[error("{key:?} is not a usable cache key: {why}")]
    BadKey {
        /// The key as it was given.
        key: String,
        /// What is wrong with it.
        why: &'static str,
    },
}

/// A cache on a directory.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    /// How much it may keep. Past it, what has gone longest unused goes first.
    ceiling: u64,
}

/// Temporary names only have to be unique, not unpredictable: they live for
/// the length of one write and are renamed into place. Unique within this
/// process by the sequence; across processes by being created only where
/// nothing is -- two builds in two containers sharing one cache can both be
/// process 1.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl Store {
    /// Open, or create, a cache at a directory.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the directory cannot be made or written to. A
    /// cache that cannot be written is reported rather than ignored: a build
    /// that silently caches nothing looks like one that is slow for no reason.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, Error> {
        Self::with_ceiling(root, CEILING)
    }

    /// The same, told how much it may keep.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn with_ceiling(root: impl Into<PathBuf>, ceiling: u64) -> Result<Self, Error> {
        let root = root.into();
        let store = Self { root, ceiling };
        std::fs::create_dir_all(store.staging()).map_err(|source| store.unusable(source))?;
        Ok(store)
    }

    /// Where the cache is, for a message that has to say.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// What is stored under a key, if anything this version can read is.
    ///
    /// # Errors
    ///
    /// [`Error::BadKey`] for a key that is not a name. Everything else
    /// is a miss.
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        let (_, path) = self.entry(key)?;
        let Ok(file) = std::fs::File::open(&path) else {
            return Ok(None);
        };
        let payload = payload_of(&file);
        if payload.is_some() {
            // Used now, so it is the last to go: what is thrown away is what
            // has gone longest unused, and "used" means read as well as
            // written. A file's own timestamp says so without a second index
            // to keep in step.
            let _ = file.set_modified(std::time::SystemTime::now());
        }
        Ok(payload)
    }

    /// Store a payload under a key.
    ///
    /// Written to a temporary file and renamed into place, so that a crash
    /// halfway leaves nothing rather than half an entry — a rename is atomic
    /// on every filesystem this runs on, and a half-written entry that looked
    /// whole would be the one failure mode a cache must not have.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the cache and what the system said.
    pub fn put(&self, key: &str, payload: &[u8]) -> Result<(), Error> {
        self.write(key, payload, true)?;
        // After the write rather than before it, so that an entry is never
        // refused for being the one that would not fit: what is kept is
        // decided by what has been used, not by what happens to arrive last.
        self.tidy();
        Ok(())
    }

    /// Store one of many payloads, quickly, and leave tidying to the caller.
    ///
    /// For thousands of small entries at once — every compressed block of an
    /// image — where [`Self::put`] would sync each one to the disk and walk the
    /// whole store after each: thousands of waits for the disk, and a walk per
    /// entry. Two things make leaving both out safe, and the caller has to
    /// provide both: **whoever reads these entries checks each one** against a
    /// hash, so an entry a crash left half-written is a miss rather than wrong
    /// bytes; and **the caller calls [`Self::tidy`] once** when it is done.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the cache and what the system said.
    pub fn put_unsynced(&self, key: &str, payload: &[u8]) -> Result<(), Error> {
        self.write(key, payload, false)
    }

    /// Write one entry, synced to the disk or not.
    fn write(&self, key: &str, payload: &[u8], synced: bool) -> Result<(), Error> {
        let (directory, path) = self.entry(key)?;
        // Keys are spread by their first two characters, because a cache with
        // one directory and a hundred thousand files in it is slow on every
        // filesystem in a different way.
        std::fs::create_dir_all(&directory).map_err(|source| self.unusable(source))?;

        let (temporary, mut file) = self.temporary().map_err(|source| self.unusable(source))?;

        let mut write = || -> std::io::Result<()> {
            file.write_all(MAGIC)?;
            file.write_all(&(payload.len() as u64).to_le_bytes())?;
            file.write_all(payload)?;
            // Flushed before the rename, so that what the rename makes visible
            // is the whole of it.
            if synced {
                file.sync_all()?;
            }
            std::fs::rename(&temporary, &path)
        };

        write().map_err(|source| {
            let _ = std::fs::remove_file(&temporary);
            self.unusable(source)
        })
    }

    /// A file of its own in the staging directory, made where no other is:
    /// a name already taken -- by another process with the same number, in
    /// another container -- is passed over rather than written into.
    fn temporary(&self) -> std::io::Result<(PathBuf, std::fs::File)> {
        loop {
            let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let temporary = self
                .staging()
                .join(format!("{}-{sequence}", std::process::id()));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
            {
                Ok(file) => return Ok((temporary, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Throw away what has gone longest unused, until what is left fits.
    ///
    /// Quiet, and deliberately so: a cache that could not tidy itself is a
    /// cache that is too large, which is worth nobody's build failing over.
    pub fn tidy(&self) {
        self.abandoned();
        let mut kept: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
        let mut total = 0u64;

        let mut pending = vec![self.root.clone()];
        while let Some(directory) = pending.pop() {
            // Anything that cannot be looked at is not counted and not thrown
            // away: this is housekeeping, and housekeeping that fails is not
            // something a build should hear about.
            let children = std::fs::read_dir(&directory)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|child| Some((child.path(), child.metadata().ok()?)));

            for (path, metadata) in children {
                if metadata.is_dir() {
                    // Half-written entries are not entries, and a directory
                    // that is not part of the store is not its business.
                    if path != self.staging() {
                        pending.push(path);
                    }
                    continue;
                }
                let used = metadata.modified().unwrap_or(std::time::UNIX_EPOCH);
                total += metadata.len();
                kept.push((used, metadata.len(), path));
            }
        }

        if total <= self.ceiling {
            return;
        }
        // Oldest first, and only as many as it takes.
        kept.sort_by_key(|(used, _, _)| *used);
        for (_, size, path) in kept {
            if total <= self.ceiling {
                return;
            }
            if std::fs::remove_file(&path).is_ok() {
                total -= size;
            }
        }
    }

    /// Take away what a write left half-done long ago.
    ///
    /// A write lasts seconds and renames its file away when it is done, so a
    /// file in the staging directory a day old is one a crash or a killed
    /// build left -- never an entry, never read, and without this never
    /// counted against the ceiling or removed.
    fn abandoned(&self) {
        let day_ago = std::time::SystemTime::now() - ABANDONED;
        // What cannot be looked at is left alone, as in `tidy`.
        for child in std::fs::read_dir(self.staging())
            .into_iter()
            .flatten()
            .flatten()
        {
            let old = child
                .metadata()
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|modified| modified < day_ago);
            if old {
                let _ = std::fs::remove_file(child.path());
            }
        }
    }

    /// The directory a key lands in, and the file inside it.
    fn entry(&self, key: &str) -> Result<(PathBuf, PathBuf), Error> {
        let refuse = |why| {
            Err(Error::BadKey {
                key: key.to_owned(),
                why,
            })
        };
        // A key is a name. Anything else is a key that can leave the
        // directory, and this is the only place that could stop it.
        if key.len() < 4 {
            return refuse("a key is at least four characters");
        }
        if !key.chars().all(|c| c.is_ascii_hexdigit()) {
            return refuse("a key is hexadecimal; anything else could name a path");
        }
        let (head, rest) = key.split_at(2);
        let directory = self.root.join(head);
        let path = directory.join(rest);
        Ok((directory, path))
    }

    /// Where half-written entries live until they are whole.
    fn staging(&self) -> PathBuf {
        self.root.join("staging")
    }

    fn unusable(&self, source: std::io::Error) -> Error {
        Error::Unusable {
            path: self.root.display().to_string(),
            source,
        }
    }
}

/// The payload inside a stored file, if this version can read it.
///
/// Read from behind the header, into one allocation of the right size: an
/// entry can be a whole folded root filesystem, and reading it whole to move
/// it down by sixteen bytes is time spent on nothing. A length field that
/// claims more than the file holds is a miss, however large it is — nothing
/// is allocated from it.
fn payload_of(mut file: &std::fs::File) -> Option<Vec<u8>> {
    let mut header = [0u8; HEADER];
    file.read_exact(&mut header).ok()?;
    let (magic, length) = header.split_at(MAGIC.len());
    if magic != MAGIC {
        return None;
    }
    let length = u64::from_le_bytes(length.try_into().ok()?);
    let held = file.metadata().ok()?.len().saturating_sub(HEADER as u64);
    if length > held {
        return None;
    }
    let mut payload = Vec::with_capacity(usize::try_from(length).ok()?);
    file.take(length).read_to_end(&mut payload).ok()?;
    // A file cut short since it was measured is as short as one cut before.
    (payload.len() as u64 == length).then_some(payload)
}
