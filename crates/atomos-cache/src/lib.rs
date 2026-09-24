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
//! ## What is in a key
//!
//! Nothing this crate decides. The engine derives it over the parent key, the
//! module's epoch, the step's inputs and what the step read — so an entry is
//! only ever served to a step that would have produced it (§13). Here a key is
//! a name, and the only thing checked is that it is a name and not a path: a
//! key with a slash in it would be a key that can leave the directory.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// What the file starts with, so that a file that is not one of ours — or is
/// one from a later version — is a miss rather than a payload.
const MAGIC: &[u8; 8] = b"atomosC1";

/// How long the header is: the magic, then the payload's length.
const HEADER: usize = MAGIC.len() + 8;

/// The largest entry this will read back.
///
/// A whole root filesystem is a few hundred megabytes and an entry holding one
/// is normal. What this stops is a file whose length field says something
/// absurd turning into an allocation that ends the build.
const LIMIT: u64 = 8 << 30;

/// Something that went wrong with the store itself.
///
/// Not "the entry is not there" — that is not an error, it is the normal
/// answer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The cache directory cannot be used.
    #[error("the cache at {path}: {source}")]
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
#[derive(Debug)]
pub struct Store {
    root: PathBuf,
}

/// Temporary names only have to be unique, not unpredictable: they live for
/// the length of one write and are renamed into place.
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
        let root = root.into();
        let store = Self { root };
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
        let Ok(bytes) = std::fs::read(&path) else {
            return Ok(None);
        };
        Ok(payload_of(&bytes))
    }

    /// Whether a key is there and readable.
    ///
    /// # Errors
    ///
    /// As [`Self::get`].
    pub fn contains(&self, key: &str) -> Result<bool, Error> {
        Ok(self.get(key)?.is_some())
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
        let (directory, path) = self.entry(key)?;
        // Keys are spread by their first two characters, because a cache with
        // one directory and a hundred thousand files in it is slow on every
        // filesystem in a different way.
        std::fs::create_dir_all(&directory).map_err(|source| self.unusable(source))?;

        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = self
            .staging()
            .join(format!("{}-{sequence}", std::process::id()));

        let write = || -> std::io::Result<()> {
            let mut file = std::fs::File::create(&temporary)?;
            file.write_all(MAGIC)?;
            file.write_all(&(payload.len() as u64).to_le_bytes())?;
            file.write_all(payload)?;
            // Flushed before the rename, so that what the rename makes visible
            // is the whole of it.
            file.sync_all()?;
            std::fs::rename(&temporary, &path)
        };

        write().map_err(|source| {
            let _ = std::fs::remove_file(&temporary);
            self.unusable(source)
        })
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
fn payload_of(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < HEADER || &bytes[..MAGIC.len()] != MAGIC {
        return None;
    }
    let length = u64::from_le_bytes(bytes[MAGIC.len()..HEADER].try_into().ok()?);
    if length > LIMIT {
        return None;
    }
    let payload = bytes.get(HEADER..HEADER + usize::try_from(length).ok()?)?;
    Some(payload.to_vec())
}
