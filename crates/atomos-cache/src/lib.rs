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
//! the work is always correct and serving the wrong bytes never is. A
//! half-written entry is caught here when it is short; one that is long enough
//! and wrong is caught by its reader, which checks every entry against a hash
//! of its own — the reason this store need not sync each write.
//!
//! The one thing that is *not* a miss is an entry that cannot be written. That
//! is reported, because a build that silently caches nothing looks exactly like
//! a build that caches everything and is slow for a reason nobody can see.
//!
//! ## It does not grow without bound
//!
//! The store keeps what it can and throws away what has gone longest unused
//! (§13), under a [`Ceiling`] it may share with other places -- the engine's
//! stores and the Debian packages beside them, one number for all of a build
//! machine's cache (Q-213). The number is the tool's, [`CEILING`], and a build
//! machine's operator may give another: its disk is theirs to know, and the
//! owner decided it may be set (Q-213). It is never a field of a
//! configuration, which describes a machine rather than where it is built.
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

/// How much a build's cache may keep, all of it together, where nothing says
/// otherwise: fifty gibibytes (Q-213, the owner's fifty gigabytes in the unit
/// atomos writes every size in).
///
/// A package step's layer is tens of megabytes and every other step's is a
/// couple of kilobytes ([measurement 0006]), a base image or a runtime a few
/// hundred megabytes: this is a few months of a build machine's work, which
/// an app's builds and its runtimes fill faster than images alone did.
///
/// [measurement 0006]: ../../../docs/measurements/0006-the-package-step.md
pub const CEILING: u64 = 50 << 30;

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
    /// How much it may keep, with everything else under the same ceiling.
    /// Past it, what has gone longest unused goes first.
    ceiling: Ceiling,
}

/// What several places may keep together (Q-213): stores, and directories of
/// files somebody else writes -- Debian's packages -- of which only the files
/// of one ending count. Past it, what has gone longest unused in any of them
/// goes first. Shared between clones.
#[derive(Debug, Clone)]
pub struct Ceiling {
    shared: std::sync::Arc<Shared>,
}

/// What a [`Ceiling`]'s clones share.
#[derive(Debug)]
struct Shared {
    bytes: u64,
    /// What its places held when they were last walked, and what was written
    /// to a store under it since -- or [`NOT_WALKED`]. A walk looks at every
    /// entry, and one per write was most of what writing cost on a store of a
    /// few images ([measurement 0018]); this says when one is due.
    ///
    /// [measurement 0018]: ../../../docs/measurements/0018-a-walk-per-write.md
    held: AtomicU64,
    places: std::sync::Mutex<Vec<Place>>,
}

/// One place a ceiling counts.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    /// A store's directory: every entry, never what is still being written.
    Store(PathBuf),
    /// A directory of files somebody else writes: the ones of `ending`
    /// directly in it, never one whose name starts with a dot -- a file still
    /// being written, by the convention its writer keeps.
    Files { directory: PathBuf, ending: String },
}

impl Ceiling {
    /// A ceiling of `bytes`, counting nothing yet.
    #[must_use]
    pub fn new(bytes: u64) -> Self {
        Self {
            shared: std::sync::Arc::new(Shared {
                bytes,
                held: AtomicU64::new(NOT_WALKED),
                places: std::sync::Mutex::new(Vec::new()),
            }),
        }
    }

    /// How much it may keep.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.shared.bytes
    }

    /// The same ceiling, counting the files of `ending` in `directory` too:
    /// taken away, longest unused first, as entries are. Nothing else there
    /// is counted or touched.
    #[must_use]
    pub fn counting(self, directory: impl Into<PathBuf>, ending: &str) -> Self {
        self.add(Place::Files {
            directory: directory.into(),
            ending: ending.to_owned(),
        });
        self
    }

    fn add(&self, place: Place) {
        let mut places = self.places();
        if !places.contains(&place) {
            places.push(place);
            // Not walked with it: the next write walks everything.
            self.shared.held.store(NOT_WALKED, Ordering::Relaxed);
        }
    }

    fn places(&self) -> std::sync::MutexGuard<'_, Vec<Place>> {
        self.shared
            .places
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What [`Store::held`] says before the first walk.
const NOT_WALKED: u64 = u64::MAX;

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
        Self::within(root, &Ceiling::new(ceiling))
    }

    /// The same, under a ceiling it shares with other places (Q-213).
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn within(root: impl Into<PathBuf>, ceiling: &Ceiling) -> Result<Self, Error> {
        let store = Self {
            root: root.into(),
            ceiling: ceiling.clone(),
        };
        std::fs::create_dir_all(store.staging()).map_err(|source| store.unusable(source))?;
        if !a_folder(&store.staging()) {
            return Err(store.unusable(std::io::Error::other(
                "its staging folder is a link, and a store writes nothing through one",
            )));
        }
        ceiling.add(Place::Store(store.root.clone()));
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
        let (directory, path) = self.entry(key)?;
        // Read through no link: what is not the store's own is a miss.
        let linked = std::fs::symlink_metadata(&path).is_ok_and(|found| !found.is_file());
        if !a_folder(&directory) || linked {
            return Ok(None);
        }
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
    /// Written to a temporary file and renamed into place, so that nobody
    /// reads an entry while it is being written. **Not synced to the disk**
    /// first: a crash can leave an entry whose bytes did not all reach it.
    /// One cut short is caught by the length in its header, and every reader
    /// of a store checks what it reads against a hash -- the engine's seal on
    /// what a step made, a blob's own digest -- which catches the rest, as a
    /// miss. A sync per entry was a wait for the disk on every one, for an
    /// answer those checks already give ([measurement 0018]).
    ///
    /// [measurement 0018]: ../../../docs/measurements/0018-a-walk-per-write.md
    ///
    /// # Errors
    ///
    /// [`Error`], naming the cache and what the system said.
    pub fn put(&self, key: &str, payload: &[u8]) -> Result<(), Error> {
        self.write(key, payload)?;
        // After the write rather than before it, so that an entry is never
        // refused for being the one that would not fit: what is kept is
        // decided by what has been used, not by what happens to arrive last.
        // And only when the store may be full, which the first write of a
        // handle does not know and the rest are counted towards.
        let added = (HEADER + payload.len()) as u64;
        let shared = &self.ceiling.shared;
        let counted = shared
            .held
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held != NOT_WALKED).then(|| held.saturating_add(added))
            });
        if counted.map_or(true, |before| before.saturating_add(added) > shared.bytes) {
            self.tidy();
        }
        Ok(())
    }

    /// Write one entry.
    fn write(&self, key: &str, payload: &[u8]) -> Result<(), Error> {
        let (directory, path) = self.entry(key)?;
        // Keys are spread by their first two characters, because a cache with
        // one directory and a hundred thousand files in it is slow on every
        // filesystem in a different way.
        std::fs::create_dir_all(&directory).map_err(|source| self.unusable(source))?;
        if let Some(linked) = [&directory, &self.staging()]
            .into_iter()
            .find(|folder| !a_folder(folder))
        {
            return Err(self.unusable(std::io::Error::other(format!(
                "{} is a link, and a store writes nothing through one",
                linked.display()
            ))));
        }

        let (temporary, mut file) = self.temporary().map_err(|source| self.unusable(source))?;

        let mut write = || -> std::io::Result<()> {
            file.write_all(MAGIC)?;
            file.write_all(&(payload.len() as u64).to_le_bytes())?;
            file.write_all(payload)?;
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

    /// Throw away what has gone longest unused, in every place under the
    /// ceiling, until what is left fits with room to spare, and remember how
    /// much that is.
    ///
    /// The room is a tenth of the ceiling: trimmed to just under it, the next
    /// block written -- a hundred and twenty-eight kibibytes -- is over it
    /// again, and every block of a build packed into a full cache walked the
    /// whole of it.
    ///
    /// Quiet, and deliberately so: a cache that could not tidy itself is a
    /// cache that is too large, which is worth nobody's build failing over.
    fn tidy(&self) {
        let places = self.ceiling.places().clone();
        // What is weighed, and whether it is a store's entry, which is
        // checked to be one before it goes.
        let mut kept: Vec<(Weighed, bool)> = Vec::new();
        let mut total = 0u64;
        for place in &places {
            let (held, entries, stored) = match place {
                Place::Store(root) => {
                    abandoned(&root.join("staging"));
                    let (held, entries) = entries_of(root);
                    (held, entries, true)
                }
                Place::Files { directory, ending } => {
                    let (held, entries) = files_of(directory, ending);
                    (held, entries, false)
                }
            };
            total += held;
            kept.extend(entries.into_iter().map(|entry| (entry, stored)));
        }

        let ceiling = self.ceiling.bytes();
        if total > ceiling {
            let room = ceiling - ceiling / 10;
            // Oldest first, and only as many as it takes.
            kept.sort_by_key(|((used, _, _), _)| *used);
            for ((_, size, path), stored) in kept {
                if total <= room {
                    break;
                }
                // Named like an entry and not one: somebody else's, which
                // neither goes nor counts.
                if stored && !an_entry(&path) {
                    total -= size;
                    continue;
                }
                if std::fs::remove_file(&path).is_ok() {
                    total -= size;
                }
            }
        }
        self.ceiling.shared.held.store(total, Ordering::Relaxed);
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

/// An entry, as a ceiling weighs it: when it was last used, how large it is,
/// and where.
type Weighed = (std::time::SystemTime, u64, PathBuf);

/// Every entry of the store at `root`, and how much they hold together:
/// only what has an entry's place -- a file named in hexadecimal, in a
/// folder of two hexadecimal characters, as [`Store::put`] writes it -- and
/// never what is still being written, in its staging directory.
///
/// Nothing else is counted, and so nothing else is ever thrown away: a store
/// opened on a folder that holds anything but a store, by a mistyped path or
/// by a link somebody put there, takes nothing of it. A link is never
/// followed -- what the system says of a child is the child's own -- and
/// anything that cannot be looked at is not counted either: this is
/// housekeeping, and housekeeping that fails is not something a build should
/// hear about.
fn entries_of(root: &Path) -> (u64, Vec<Weighed>) {
    let hexadecimal = |path: &Path, length: Option<usize>| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                length.is_none_or(|length| name.len() == length)
                    && !name.is_empty()
                    && name.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
    };
    let mut kept = Vec::new();
    let mut total = 0u64;
    for (directory, metadata) in children(root) {
        if !metadata.is_dir() || !hexadecimal(&directory, Some(2)) {
            continue;
        }
        for (path, metadata) in children(&directory) {
            if metadata.is_file() && hexadecimal(&path, None) {
                total += metadata.len();
                kept.push((used(&metadata), metadata.len(), path));
            }
        }
    }
    (total, kept)
}

/// Whether the file at `path` is an entry of a store: it begins as one.
/// Asked of what a store is about to throw away, so that a file of the
/// right name and somebody else's is left where it is.
fn an_entry(path: &Path) -> bool {
    let mut magic = [0u8; MAGIC.len()];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut magic))
        .is_ok_and(|()| &magic == MAGIC)
}

/// The files of `ending` directly in `directory`, and how much they hold:
/// never one whose name starts with a dot, which its writer has not finished.
fn files_of(directory: &Path, ending: &str) -> (u64, Vec<Weighed>) {
    let mut kept = Vec::new();
    let mut total = 0u64;
    for (path, metadata) in children(directory) {
        let counted = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| !name.starts_with('.') && name.ends_with(ending));
        if counted && metadata.is_file() {
            total += metadata.len();
            kept.push((used(&metadata), metadata.len(), path));
        }
    }
    (total, kept)
}

/// What is in `directory`, with what the system says of each -- as far as it
/// can be looked at.
fn children(directory: &Path) -> impl Iterator<Item = (PathBuf, std::fs::Metadata)> {
    std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|child| Some((child.path(), child.metadata().ok()?)))
}

/// Whether `path` is a folder itself, rather than a link to one or nothing.
fn a_folder(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.is_dir())
}

/// When a file was last used: its time of change, which a read sets too.
fn used(metadata: &std::fs::Metadata) -> std::time::SystemTime {
    metadata.modified().unwrap_or(std::time::UNIX_EPOCH)
}

/// Take away what a write left half-done long ago in `staging`.
///
/// A write lasts seconds and renames its file away when it is done, so a file
/// in the staging directory a day old is one a crash or a killed build left --
/// never an entry, never read, and without this never counted against the
/// ceiling or removed.
fn abandoned(staging: &Path) {
    // A staging folder that has become a link since the store was opened
    // is somebody else's folder, of which nothing goes.
    if !a_folder(staging) {
        return;
    }
    let day_ago = std::time::SystemTime::now() - ABANDONED;
    // What cannot be looked at is left alone, as in `tidy`.
    for (path, metadata) in children(staging) {
        if metadata.modified().is_ok_and(|modified| modified < day_ago) {
            let _ = std::fs::remove_file(path);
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
