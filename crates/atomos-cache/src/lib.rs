// SPDX-License-Identifier: Apache-2.0

//! What a build has already done, kept so it does not have to do it again.
//!
//! A store of bytes under keys, and deliberately nothing more: it does not
//! know what a step is, what an image is, or what the bytes mean. The engine
//! knows all three and hands over a key and a payload. That split is what lets
//! this crate depend on nothing of the project's but the SHA-256 a root knows
//! its record by, the system's calls, and the one encoder and the one bounded
//! decoder of the Zstandard its files are kept in (§5), and what makes its
//! rules about atomicity, naming and trust easy to state on their own.
//!
//! ## A cache never fails a build
//!
//! Every way of not having something is the same answer: **a miss**. A key
//! that is not there, an entry a crash left half-written, a file that does
//! not begin with the entry's name — all of them mean "do the work", because doing
//! the work is always correct and serving the wrong bytes never is. A
//! half-written entry is caught here when it is short; one that is long enough
//! and wrong is caught by its reader, which checks every entry against a hash
//! of its own — the reason this store need not sync each write. A download is
//! read through [`Store::held`], which checks it against the digest it is
//! named by and takes a broken one away, so that it is fetched again.
//!
//! The one thing that is *not* a miss is an entry that cannot be written. That
//! is reported, because a build that silently caches nothing looks exactly like
//! a build that caches everything and is slow for a reason nobody can see.
//!
//! ## It does not grow without bound
//!
//! What a build reads or keeps is noted as it is ([`usage`]), and a build
//! registers it as its root ([`roots`]), anchored at the record it wrote.
//! At the end of every build what no root reaches goes, and under a cap
//! what has gone longest unused goes after it ([`collection`]) -- never
//! what a running build holds ([`lease`]) -- in every place of the one
//! table of them ([`places`]). The rule is reachability, the
//! owner's (2026-12-15): Nix's garbage collector and its roots, not a size
//! and the oldest first.
//!
//! ## Everything fetched and everything built, by its content
//!
//! The base's artefacts are kept here too ([`content`]): every file by the
//! SHA-256 of its bytes, beside the downloads named the same way, each
//! artefact's manifest of its parts' trees in their normal form, and the
//! output index that records, once, what every action made -- the early
//! cutoff and the shallow lookups a build is planned by.
//!
//! ## One account's, on a disk of the machine's own
//!
//! A cache is checked before a build leases it ([`suited`]): it belongs to
//! the account that builds -- a build service builds as an account of its
//! own -- so that every entry can be marked used; and it is on a
//! filesystem whose locks are the kernel's own `flock(2)`, which a lease
//! and a collection rely on. NFS emulates them with locks of the process,
//! and a build that asked whether its own lease is held would be told it
//! is not.
//!
//! ## What is in a key
//!
//! Nothing this crate decides. The engine derives it over the parent key, the
//! module's epoch, the step's inputs, what the step read, the packages it
//! installs and the paths it takes over — so an entry is only ever served to
//! a step that would have produced it (§13). Here a key is
//! a name, and the only thing checked is that it is a name and not a path: a
//! key with a slash in it would be a key that can leave the directory.

#![forbid(unsafe_code)]

use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{Existing, Staged};

use crate::header::Header;
use crate::usage::Usage;

pub mod arriving;
pub mod collection;
pub mod content;
pub mod lease;
pub mod places;
pub mod roots;
pub mod usage;

/// What the file starts with, so that a file that is not one of ours is a
/// miss rather than a payload: the format's name, and no number of a form,
/// as none is written before 1.0 (Q-535).
const MAGIC: &[u8; 13] = b"atomos-cache\n";

/// What an entry kept compressed starts with ([`Store::put_compressed`]):
/// its payload a Zstandard frame of the bytes it holds, which every reader
/// is handed as they were put. The entry says it is compressed, never the
/// bytes: a file whose own bytes are a Zstandard frame -- a `.zst`
/// download -- is kept as it is under [`MAGIC`] and handed back as it is.
/// The format's name and no number of a form, as [`MAGIC`] (Q-535).
const COMPRESSED: &[u8; 18] = b"atomos-cache-zstd\n";

/// How long the header is: the magic, then the payload's length.
const HEADER: usize = MAGIC.len() + 8;

/// How long a compressed entry's header is: the magic, the length of the
/// frame that follows, and the length of the bytes it holds -- what a
/// reader allocates, and holds the frame to.
const COMPRESSED_HEADER: usize = COMPRESSED.len() + 16;

/// The header every entry of a store starts with, read by
/// [`crate::header::read`] alone and written by
/// [`crate::header::Header::written`] alone: `atomos-cache` and a line
/// feed, then the length of the payload that follows, eight bytes
/// little-endian; or, for an entry kept compressed
/// ([`crate::Store::put_compressed`]), `atomos-cache-zstd` and a line
/// feed, then the length of the Zstandard frame that follows and the length
/// of the bytes it holds, eight bytes little-endian each. Neither magic
/// begins the other, so that an entry's first bytes say which header they
/// begin.
///
/// Every look at an entry reads its header here -- an entry served, sought
/// in, asked whether it holds a length, judged broken, or asked by a
/// collection whether it is an entry at all -- from its first bytes: as
/// many as the longest header has, or as the file holds. What a header
/// says is held to the length of its file by whoever reads the payload:
/// the first bytes do not say it.
pub mod header {
    use super::{COMPRESSED, COMPRESSED_HEADER, HEADER, MAGIC};

    /// What an entry's header says: how its payload is kept, and how long
    /// it is.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Header {
        /// An entry kept as it is: its payload the `holds` bytes after the
        /// header.
        Plain {
            /// How many bytes its payload holds.
            holds: u64,
        },
        /// An entry kept compressed: its payload a Zstandard frame of
        /// `frame` bytes after the header, of the `holds` bytes it was made
        /// of -- what a reader allocates, and holds the frame to.
        Compressed {
            /// How long its frame is.
            frame: u64,
            /// How many bytes its frame holds.
            holds: u64,
        },
    }

    /// Why an entry's first bytes give no [`Header`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
    pub enum Error {
        /// They begin with neither magic whole: no entry of a store's. A
        /// file of somebody else's, or one shorter than a magic, which
        /// nothing tells from an entry a crash cut before its magic was
        /// whole: a store leaves it where it is, as nobody's.
        #[error("no entry of a store: it begins with neither magic an entry begins with")]
        Foreign,
        /// They begin with a magic and end before the lengths after it do:
        /// an entry of a store's whose header a crash cut short, a broken
        /// entry, which a store takes away.
        #[error("an entry of a store whose header is cut short")]
        Cut,
    }

    impl Header {
        /// The header as an entry starts with it, its payload after it:
        /// its magic, then each of its lengths, eight bytes little-endian.
        #[must_use]
        pub fn written(&self) -> Vec<u8> {
            match *self {
                Self::Plain { holds } => [&MAGIC[..], &holds.to_le_bytes()].concat(),
                Self::Compressed { frame, holds } => {
                    [&COMPRESSED[..], &frame.to_le_bytes(), &holds.to_le_bytes()].concat()
                }
            }
        }

        /// How long it is: where in its entry the payload starts.
        #[must_use]
        pub const fn start(&self) -> u64 {
            match self {
                Self::Plain { .. } => HEADER as u64,
                Self::Compressed { .. } => COMPRESSED_HEADER as u64,
            }
        }

        /// How many bytes its payload holds, kept compressed or not.
        #[must_use]
        pub const fn holds(&self) -> u64 {
            match *self {
                Self::Plain { holds } | Self::Compressed { holds, .. } => holds,
            }
        }

        /// How many bytes its payload takes in its entry after it: its
        /// frame, or the bytes it holds.
        pub(crate) const fn stored(&self) -> u64 {
            match *self {
                Self::Plain { holds } => holds,
                Self::Compressed { frame, .. } => frame,
            }
        }
    }

    /// The header `bytes` begin with -- an entry's first bytes, its payload
    /// after them or not -- as [`Header::written`] writes it: what follows
    /// the header is not read.
    ///
    /// # Errors
    ///
    /// [`Error::Foreign`] where they begin with neither magic whole, and
    /// [`Error::Cut`] where they begin with one and end before its header
    /// does.
    pub fn read(bytes: &[u8]) -> Result<Header, Error> {
        let field = |rest: &[u8], at: usize| {
            rest.get(at..)
                .and_then(|rest| rest.first_chunk::<8>())
                .map(|field| u64::from_le_bytes(*field))
                .ok_or(Error::Cut)
        };
        if let Some(rest) = bytes.strip_prefix(COMPRESSED) {
            return Ok(Header::Compressed {
                frame: field(rest, 0)?,
                holds: field(rest, 8)?,
            });
        }
        match bytes.strip_prefix(MAGIC) {
            Some(rest) => Ok(Header::Plain {
                holds: field(rest, 0)?,
            }),
            None => Err(Error::Foreign),
        }
    }
}

/// How old a half-written file has to be before it is taken for one a crash
/// left: far longer than any write, short enough that the leftovers of a
/// crash do not outlive a day.
const ABANDONED: std::time::Duration = std::time::Duration::from_hours(24);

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

    /// A cache a lease is refused on: what is wrong with it, and what to
    /// do ([`suited`]).
    #[error("the cache at {path} {cause}: {remedy}")]
    Unsuited {
        /// Where it is.
        path: String,
        /// What is wrong with it.
        cause: String,
        /// What to do about it.
        remedy: &'static str,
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

/// What a store holds under a key, as [`Store::answered`] read it: a payload
/// whole, or a miss of one of two kinds -- each a miss alike, told apart for
/// whoever says why it did the work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// No entry is under the key.
    Absent,
    /// An entry is under the key that does not read whole: not of this
    /// store's form, cut short, or claiming more than it holds.
    Unreadable,
    /// The payload of the entry under the key, read whole.
    Whole(Vec<u8>),
}

impl Answer {
    /// The payload, where it was read whole; none for either miss.
    #[must_use]
    pub fn whole(self) -> Option<Vec<u8>> {
        match self {
            Self::Whole(payload) => Some(payload),
            Self::Absent | Self::Unreadable => None,
        }
    }
}

/// A cache on a directory.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    /// Where what is read and kept is noted, and as which place: a build's
    /// stores note what they serve and keep, so that it is the build's root.
    noting: Option<(Usage, String)>,
}

/// The folder, inside a store, where entries are written until they are
/// whole.
pub(crate) const STAGING: &str = "staging";

/// How the name of an entry being written begins -- in its key's folder,
/// or in the staging folder where the file system has no unnamed file --
/// never a dot, so that a collection takes one a killed writer left away
/// by its age.
const WRITING: &str = "writing-";

impl Store {
    /// Open, or create, a cache at a directory.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the directory cannot be made or written to. A
    /// cache that cannot be written is reported rather than ignored: a build
    /// that silently caches nothing looks like one that is slow for no reason.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, Error> {
        let store = Self {
            root: root.into(),
            noting: None,
        };
        std::fs::create_dir_all(store.staging()).map_err(|source| store.unusable(source))?;
        if !a_folder(&store.staging()) {
            return Err(store.unusable(std::io::Error::other(
                "its staging folder is a link, and a store writes nothing through one",
            )));
        }
        Ok(store)
    }

    /// The same, noting in `usage` every entry it serves or keeps, as an
    /// entry of `place` -- its directory below the cache's root, `steps`.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn noted(root: impl Into<PathBuf>, usage: &Usage, place: &str) -> Result<Self, Error> {
        Ok(Self {
            noting: Some((usage.clone(), place.to_owned())),
            ..Self::open(root)?
        })
    }

    /// The same store, noting through `usage` what it serves and keeps
    /// from now on, as the same place: a [`usage::Scope`]'s handle, given
    /// to the work that scope is the scope of. A store that notes nothing
    /// notes nothing through it either.
    #[must_use]
    pub fn noting_through(&self, usage: &Usage) -> Self {
        Self {
            root: self.root.clone(),
            noting: (self.noting.as_ref()).map(|(_, place)| (usage.clone(), place.clone())),
        }
    }

    /// Where the cache is, for a message that has to say.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Whether an entry is kept under a key: a file of the store's own
    /// there, not read and not marked used -- what tells a build which of
    /// its steps will run before any does. Whether it reads whole is
    /// [`Store::get`]'s to say.
    #[must_use]
    pub fn holds(&self, key: &str) -> bool {
        self.entry(key).is_ok_and(|(directory, path)| {
            a_folder(&directory)
                && std::fs::symlink_metadata(&path).is_ok_and(|found| found.is_file())
        })
    }

    /// Where a file to be kept under `key` arrives while it is fetched: a
    /// name of its own in the staging folder, the same for every build, so
    /// that a fetch cut short is gone on with by the next -- and taken away
    /// with everything else there a day old, where nothing keeps it.
    ///
    /// # Errors
    ///
    /// [`Error::BadKey`] for a key that is not a name.
    pub fn arriving(&self, key: &str) -> Result<PathBuf, Error> {
        self.entry(key)?;
        Ok(self.staging().join(format!("arriving-{key}")))
    }

    /// The key `key` held for whoever is to make its entry, waited for as
    /// long as another holds it ([`arriving::Lock::waited`]): so that two
    /// builds that would make the same entry at once make it once -- the
    /// second finds it kept when its turn comes. The lock is
    /// `.making-<key>.lock` in the staging folder, of the protocol every arriving
    /// file keeps, so the collection never takes it from its holder; a
    /// holder that is killed leaves nobody waiting. `waiting` is told once,
    /// before the wait, where another holds the key then.
    ///
    /// # Errors
    ///
    /// [`Error::BadKey`] for a key that is not a name, [`Error::Unusable`]
    /// where the lock cannot be opened or taken.
    pub fn making(&self, key: &str, waiting: impl FnOnce()) -> Result<arriving::Lock, Error> {
        self.entry(key)?;
        arriving::Lock::waited(&self.staging().join(format!(".making-{key}.lock")), waiting)
            .map_err(|source| self.unusable(source))
    }

    /// What is stored under a key, if an entry is.
    ///
    /// # Errors
    ///
    /// [`Error::BadKey`] for a key that is not a name; [`Error::Unusable`]
    /// for an entry that cannot be marked used, which is never served
    /// unmarked. Everything else is a miss.
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        self.got(key, true).map(Answer::whole)
    }

    /// What is stored under a key, as [`Store::get`] reads it, a miss told
    /// apart by its kind: no entry, or one that does not read whole -- what
    /// a build says of a result it built rather than was served
    /// (`atomos_engine::store::Unserved`).
    ///
    /// # Errors
    ///
    /// As [`Store::get`].
    pub fn answered(&self, key: &str) -> Result<Answer, Error> {
        self.got(key, true)
    }

    /// The same, read without marking it used or noting it: an entry its
    /// reader may yet refuse -- a record of the release's the base line
    /// does not vouch for ([`content::outputs`]) -- and which a build that
    /// refuses it must not keep alive. One it takes is marked then
    /// ([`Store::mark_used`]).
    ///
    /// # Errors
    ///
    /// [`Error::BadKey`] for a key that is not a name.
    pub fn get_unmarked(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        self.got(key, false).map(Answer::whole)
    }

    /// [`Store::answered`], marking what it hands back used where `marking`.
    fn got(&self, key: &str, marking: bool) -> Result<Answer, Error> {
        let Some((file, path)) = self.opened(key)? else {
            return Ok(Answer::Absent);
        };
        let Some(payload) = payload_of(&file, None) else {
            return Ok(Answer::Unreadable);
        };
        if marking {
            self.used(&file, key, &path)?;
        }
        Ok(Answer::Whole(payload))
    }

    /// What is stored under a key, where it is `intact` -- a download held to
    /// the digest it is named by, on every read (Q-307). An entry that does
    /// not is never served, nor marked used or noted, and is taken away as
    /// a collection takes an entry, with one `unlink(2)` -- the file read,
    /// and not one a writer has put in its place since -- so that what
    /// comes in its stead is fetched into an empty place rather than beside
    /// a broken one (the owner, 2026-12-08: "kaputte verwerfen und neu
    /// laden").
    ///
    /// # Errors
    ///
    /// As [`Store::get`]. A broken entry that cannot be taken away is no
    /// error: it is a miss all the same, and the entry fetched in its stead
    /// is renamed over it.
    pub fn held(
        &self,
        key: &str,
        intact: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Option<Vec<u8>>, Error> {
        self.held_as(key, None, intact)
    }

    /// The same, of `length` bytes: an entry that holds another length is
    /// broken, and one kept compressed is never decompressed past it -- so
    /// that a file whose length its name's list gives costs no more memory
    /// than that, whatever its header claims.
    ///
    /// # Errors
    ///
    /// As [`Store::held`].
    pub fn held_of(
        &self,
        key: &str,
        length: u64,
        intact: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Option<Vec<u8>>, Error> {
        self.held_as(key, Some(length), intact)
    }

    /// [`Store::held`], of `length` bytes where one is given.
    fn held_as(
        &self,
        key: &str,
        length: Option<u64>,
        intact: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some((file, path)) = self.opened(key)? else {
            return Ok(None);
        };
        // Broken is an entry of this store's whose payload is cut short or
        // does not hold. One of another length than the one asked is whole,
        // and what asked for it is wrong: a miss, and it stays; so is a file
        // of another version's, or of nobody's, as a collection leaves it.
        match payload_of(&file, length) {
            Some(payload) if intact(&payload) => {
                self.used(&file, key, &path)?;
                Ok(Some(payload))
            }
            Some(_) => {
                discarded(&file, &path);
                Ok(None)
            }
            None => {
                if broken(&file, length) {
                    discarded(&file, &path);
                }
                Ok(None)
            }
        }
    }

    /// Store a payload under a key.
    ///
    /// Written to a file of its own in its key's folder and renamed within
    /// it once whole, so that nobody reads an entry while it is being
    /// written ([`Writing`]); never moved in from another folder, which
    /// waits for every such move of the file system ([measurement 0459]).
    /// **Not synced to the disk**
    /// first: a crash can leave an entry whose bytes did not all reach it.
    /// One cut short is caught by the length in its header, and every reader
    /// of a store checks what it reads against a hash -- the engine's seal on
    /// what a step made, a blob's own digest -- which catches the rest, as a
    /// miss. A sync per entry was a wait for the disk on every one, for an
    /// answer those checks already give ([measurement 0018]).
    ///
    /// [measurement 0018]: ../../../docs/measurements/0018-a-walk-per-write.md
    /// [measurement 0459]: ../../../docs/measurements/0459-a-stage-under-six-builds-at-once.md
    ///
    /// # Errors
    ///
    /// [`Error`], naming the cache and what the system said.
    pub fn put(&self, key: &str, payload: &[u8]) -> Result<(), Error> {
        let (mut writing, path) = self.beside(key)?;
        let written = writing.write_all(payload);
        writing
            .placed_at(key, &path, written, Placing::Over)
            .map(|_| ())
    }

    /// An entry to be kept under `key`, made beside it: the key is a name
    /// before anything is written for it, and the entry is made in its
    /// key's folder, and renamed within that folder -- never moved in from
    /// another (measurement 0459). Its folder is looked at once, here, on
    /// every block of a build's image: made only where it is missing, never
    /// followed where it is a link ([`Staged::beside`]). The path it is to
    /// be named by besides.
    fn beside(&self, key: &str) -> Result<(Writing<'_>, PathBuf), Error> {
        let (directory, path) = self.entry(key)?;
        let writing = match self.written(&directory, Staged::beside) {
            Err(Error::Unusable { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                self.folder(&directory)?;
                self.written(&directory, Staged::beside)?
            }
            Err(Error::Unusable { source, .. })
                if Errno::from_io_error(&source) == Some(Errno::NOTDIR) =>
            {
                return Err(self.linked(&directory));
            }
            made => made?,
        };
        Ok((writing, path))
    }

    /// Store a payload under a key, compressed by Zstandard at `level` --
    /// at most [`content::HIGHEST_LEVEL`] -- where that makes it smaller
    /// and as it is where it does not: a file already compressed -- a
    /// package, an archive -- gains nothing and costs a decompression on
    /// every read. Read back by every reader as the bytes that were put
    /// ([`Store::get`], [`Store::held`]), except by [`Store::reader`],
    /// which reads a payload where it lies and so only one kept as it is.
    /// Written as [`Store::put`] writes.
    ///
    /// # Errors
    ///
    /// As [`Store::put`]; and [`Error::Unusable`], of the kind
    /// [`std::io::ErrorKind::InvalidInput`], for a level above
    /// [`content::HIGHEST_LEVEL`].
    pub fn put_compressed(&self, key: &str, payload: &[u8], level: i32) -> Result<(), Error> {
        self.entry(key)?;
        let mut compressing = self.compressing(level)?;
        self.usable(compressing.write_all(payload))?;
        let writing = self.usable(compressing.finish())?;
        // Compressing is to save room, never a condition of keeping: a
        // frame no smaller than the payload is the payload kept as it is.
        if !writing.keep_compressed(key, payload.len() as u64)? {
            self.put(key, payload)?;
        }
        Ok(())
    }

    /// A writing whose payload is compressed by Zstandard at `level` as it
    /// comes, so that a file of gigabytes is kept without being held whole:
    /// kept by [`Writing::keep_compressed`] once it is finished. Encoded by
    /// the workspace's one encoder, `atomos-archive-encoder`. A level above
    /// [`content::HIGHEST_LEVEL`] is refused before anything is written:
    /// its frame would name a window larger than the store's readers decode
    /// ([`content::WINDOW`]), and be refused at every read.
    pub(crate) fn compressing(
        &self,
        level: i32,
    ) -> Result<atomos_archive_encoder::Encoder<Writing<'_>>, Error> {
        if level > content::HIGHEST_LEVEL {
            return Err(self.unusable(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "the Zstandard level {level} is above {}, the highest whose window the \
                     cache's readers decode",
                    content::HIGHEST_LEVEL
                ),
            )));
        }
        let mut writing = self.writing()?;
        self.usable(writing.holding_compressed())?;
        self.usable(atomos_archive_encoder::Encoder::new(
            atomos_archive_encoder::Encoding::Zstd(atomos_archive_methods::Zstd(level)),
            writing,
        ))
    }

    /// The payload under `key`, of `length` bytes, as a reader of it as it
    /// comes -- decompressed as it is read where it is kept compressed --
    /// so that a file of gigabytes is laid without being held whole. Its
    /// reader holds it to its digest and then says it is intact
    /// ([`Streamed::intact`], which marks it used) or broken
    /// ([`Streamed::broken`], which takes it away). An entry of another
    /// length is a miss and stays; one whose header is cut short is taken
    /// away now.
    pub(crate) fn streamed(&self, key: &str, length: u64) -> Result<Option<Streamed<'_>>, Error> {
        let Some((file, path)) = self.opened(key)? else {
            return Ok(None);
        };
        let Some((reading, _, _)) = payload_reader(&file, Some(length)) else {
            if broken(&file, Some(length)) {
                discarded(&file, &path);
            }
            return Ok(None);
        };
        Ok(Some(Streamed {
            store: self,
            key: key.to_owned(),
            file,
            path,
            reading,
        }))
    }

    /// Store a payload under a key **once**: where an entry is kept under
    /// it already, that entry stays, and what it holds is the answer --
    /// the write-once rule of an index, where a second, different payload
    /// under one key is a finding to name, never a value to put in place
    /// of the first ([`content::outputs`]). It is put in place by
    /// `link(2)`, which makes no name that is taken -- on the filesystems a
    /// cache lies on (ext4, Btrfs, XFS, ZFS, tmpfs), where `renameat2(2)`'s
    /// `RENAME_NOREPLACE` is not on all -- so of two writers at once one
    /// keeps its payload and the other is handed it. A filesystem that makes
    /// no hard link refuses the keeping, said. An entry
    /// under the key that a crash left cut short is taken away, and the
    /// payload kept in its stead.
    ///
    /// # Errors
    ///
    /// As [`Store::put`]; and where something under the key is no entry of
    /// this store's -- a directory, a file of nobody's -- or an entry is
    /// broken again each time it is taken away, which is said rather than
    /// taken for a keeping.
    pub fn put_once(&self, key: &str, payload: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.entry(key)?;
        // Twice at most: the second time after a broken entry is taken
        // away; a third would be a writer that breaks entries as fast as
        // they are taken.
        for _ in 0..2 {
            let (mut writing, path) = self.beside(key)?;
            let written = writing.write_all(payload);
            if writing.placed_at(key, &path, written, Placing::Once)? == Placed::Kept {
                return Ok(None);
            }
            if let Some((file, path)) = self.opened(key)? {
                match payload_of(&file, None) {
                    Some(earlier) => {
                        self.used(&file, key, &path)?;
                        return Ok(Some(earlier));
                    }
                    None if broken(&file, None) => discarded(&file, &path),
                    None => break,
                }
            }
        }
        Err(self.unusable(std::io::Error::other(format!(
            "what is under {key} is no whole entry of this store, and stays"
        ))))
    }

    /// An entry written as it comes -- a feed of hundreds of megabytes as it
    /// arrives, never held whole -- and kept under a key named only once it
    /// is whole: [`Writing::keep`]. Written to a file with no name, made in
    /// the staging folder, and linked under its key once kept, or gone again
    /// where it is never kept.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`], naming the cache, where no file can be made in
    /// its staging folder, or that folder is a link.
    pub fn writing(&self) -> Result<Writing<'_>, Error> {
        let staging = self.staging();
        if !a_folder(&staging) {
            return Err(self.linked(&staging));
        }
        self.written(&staging, Staged::in_directory)
    }

    /// An entry's file made in `directory` by `made`, to be written from
    /// after its header.
    fn written(
        &self,
        directory: &Path,
        made: fn(&Path, u32, &str) -> Result<Staged, std::io::Error>,
    ) -> Result<Writing<'_>, Error> {
        let opened = || -> Result<(Staged, std::fs::File), std::io::Error> {
            let staged = made(directory, 0o644, WRITING)?;
            let mut file = staged.file().try_clone()?;
            // The payload begins after the header, which is written once
            // its length is known.
            file.seek(std::io::SeekFrom::Start(HEADER as u64))?;
            Ok((staged, file))
        };
        let (staged, file) = opened().map_err(|source| self.unusable(source))?;
        Ok(Writing {
            store: self,
            staged,
            file: std::io::BufWriter::new(file),
            length: 0,
            compressed: None,
        })
    }

    /// The folder `directory` of a key, made where it is not: an error
    /// where it cannot be, or is a link.
    fn folder(&self, directory: &Path) -> Result<(), Error> {
        // Keys are spread by their first two characters, because a cache
        // with one directory and a hundred thousand files in it is slow on
        // every filesystem in a different way.
        std::fs::create_dir_all(directory).map_err(|source| self.unusable(source))?;
        if a_folder(directory) {
            Ok(())
        } else {
            Err(self.linked(directory))
        }
    }

    /// The refusal of a folder `directory` that is a link.
    fn linked(&self, directory: &Path) -> Error {
        self.unusable(std::io::Error::other(format!(
            "{} is a link, and a store writes nothing through one",
            directory.display()
        )))
    }

    /// What is stored under a key, as a reader of its payload that reads no
    /// more of it than it is asked for: a feed of hundreds of megabytes read
    /// as it is parsed. A miss as [`Store::get`]'s; and a file cut short
    /// since it was opened ends early, which its reader's hash catches, as
    /// it catches every other wrong entry. An entry kept compressed
    /// ([`Store::put_compressed`]) is a miss here: its payload is no bytes
    /// to seek in, and the places read this way -- the scan's feeds -- keep
    /// none.
    ///
    /// # Errors
    ///
    /// [`Error::BadKey`] for a key that is not a name; [`Error::Unusable`]
    /// for an entry that cannot be marked used, as [`Store::get`] says.
    /// Everything else is a miss.
    pub fn reader(&self, key: &str) -> Result<Option<Payload>, Error> {
        let Some((mut file, path)) = self.opened(key)? else {
            return Ok(None);
        };
        let Some(length) = length_of(&file) else {
            return Ok(None);
        };
        self.used(&file, key, &path)?;
        Ok(file
            .seek(std::io::SeekFrom::Start(HEADER as u64))
            .ok()
            .map(|_| Payload {
                file,
                length,
                at: 0,
            }))
    }

    /// The entry under `key` marked used now and noted, without being read:
    /// a download a build is made of that it reads nothing of, because it
    /// reads what it made of it -- a table read from an index -- so that
    /// the build's root reaches it and a cap counts it as used now
    /// ([decision 0091](../../../docs/decisions/0091-the-cache-kept-by-reachability.md)).
    /// Where nothing is kept under it, nothing is marked or noted.
    ///
    /// # Errors
    ///
    /// As [`Store::get`]: a key that is not a name, an entry that cannot
    /// be marked.
    pub fn mark_used(&self, key: &str) -> Result<(), Error> {
        match self.opened(key)? {
            Some((file, path)) => self.used(&file, key, &path),
            None => Ok(()),
        }
    }

    /// The same, where what is under `key` is an entry of this store's
    /// whose header says it holds `length` bytes -- compressed or not --
    /// and whether it is: one marked stays through any collection that
    /// began before, so that a writer that finds one need not write it
    /// again. Anything else under the key -- a file of nobody's, one of
    /// another length -- is no answer, and a writer puts its own over it.
    ///
    /// # Errors
    ///
    /// As [`Store::mark_used`].
    pub fn mark_held(&self, key: &str, length: u64) -> Result<bool, Error> {
        match self.opened(key)? {
            Some((file, path)) if header_of(&file).is_ok_and(|header| header.holds() == length) => {
                self.used(&file, key, &path).map(|()| true)
            }
            _ => Ok(false),
        }
    }

    /// The entry under `key`, opened to be read, and where it is: none
    /// where there is none, and none where its folder or the entry itself
    /// is a link or anything but a file -- what is not the store's own is
    /// a miss. Opened with `O_NOFOLLOW`, so that a link put in its place
    /// after it was looked at is not followed either, and with
    /// `O_NONBLOCK`, so that a FIFO there -- which an open for reading
    /// waits on until somebody writes -- is a miss at once rather than a
    /// build that hangs.
    fn opened(&self, key: &str) -> Result<Option<(std::fs::File, PathBuf)>, Error> {
        let (directory, path) = self.entry(key)?;
        if !a_folder(&directory) {
            return Ok(None);
        }
        let opened = atomos_syscall::fs::open(
            path.as_path(),
            atomos_syscall::fs::OFlags::RDONLY
                | atomos_syscall::fs::OFlags::NOFOLLOW
                | atomos_syscall::fs::OFlags::NONBLOCK,
            atomos_syscall::fs::Mode::empty(),
        )
        .map(std::fs::File::from);
        Ok(opened
            .ok()
            .filter(|file| file.metadata().is_ok_and(|found| found.is_file()))
            .map(|file| (file, path)))
    }

    /// The entry under `key`, open as `file`, was used now: marked so, as
    /// the last of all to go under a cap -- "used" means read as well as
    /// written, and a file's own time of change says so without a second
    /// index to keep in step, never the time it was last read, which a
    /// filesystem mounted `noatime` does not keep -- and noted as this
    /// build's. An entry that cannot be marked is an error, never served
    /// unmarked: the mark is what keeps a collection running beside the
    /// build from taking it ([`collection`]).
    fn used(&self, file: &std::fs::File, key: &str, path: &Path) -> Result<(), Error> {
        marked_used(file, path)?;
        if let Some((usage, place)) = &self.noting {
            usage.note(place, key);
        }
        Ok(())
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
        self.root.join(STAGING)
    }

    /// What the system said, where it said something, as the store's
    /// error: the store unusable.
    pub(crate) fn usable<T>(&self, said: Result<T, std::io::Error>) -> Result<T, Error> {
        said.map_err(|source| self.unusable(source))
    }

    fn unusable(&self, source: std::io::Error) -> Error {
        Error::Unusable {
            path: self.root.display().to_string(),
            source,
        }
    }
}

/// An entry being written as it comes ([`Store::writing`]): kept under its
/// key by [`Writing::keep`], and gone, never kept, where it is dropped
/// before -- a file with no name, which the kernel takes away with its
/// last descriptor ([`Staged`]). [`Store::put`] writes through one too,
/// made under a name of its own in its key's folder and renamed within it.
#[derive(Debug)]
pub struct Writing<'a> {
    store: &'a Store,
    /// The entry, until it is named.
    staged: Staged,
    /// The entry's file, written through as the payload comes.
    file: std::io::BufWriter<std::fs::File>,
    /// How much of the payload is written.
    length: u64,
    /// How long the bytes are that the payload holds compressed, for an
    /// entry kept compressed ([`Store::put_compressed`]).
    compressed: Option<u64>,
}

/// How an entry is put in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placing {
    /// In place of whatever is there: an entry is what its key names, and
    /// two of one key hold the same bytes or are both checked by a hash.
    Over,
    /// Only where nothing is: the first entry of a key stays
    /// ([`Store::put_once`]).
    Once,
}

/// What became of an entry put in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    /// It is kept under its key.
    Kept,
    /// Another was kept under the key first, and stays.
    Taken,
}

impl Writing<'_> {
    /// The payload to come is a Zstandard frame of `length` bytes: written
    /// after the longer header such an entry starts with. Asked before
    /// anything is written.
    fn holding_compressed(&mut self) -> Result<(), std::io::Error> {
        self.file
            .seek(std::io::SeekFrom::Start(COMPRESSED_HEADER as u64))?;
        Ok(())
    }

    /// The frame written ([`Store::compressing`]), kept under `key` as the
    /// `holds` bytes it was made of where it is smaller than they are --
    /// and whether it is: one that is not is taken away, and its payload is
    /// its writer's to keep as it is.
    pub(crate) fn keep_compressed(mut self, key: &str, holds: u64) -> Result<bool, Error> {
        if self.length + (COMPRESSED_HEADER - HEADER) as u64 >= holds {
            return Ok(false);
        }
        self.compressed = Some(holds);
        self.finish(key, Ok(())).map(|()| true)
    }

    /// How much of the payload is written.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }

    /// The entry, whole, kept under `key`: its length written in its
    /// header and the file linked into place, so that nobody reads it
    /// while it is being written -- not synced, as [`Store::put`] says.
    ///
    /// # Errors
    ///
    /// [`Error::BadKey`] for a key that is not a name; [`Error::Unusable`],
    /// naming the cache, where it could not be kept. Either way nothing is
    /// left behind.
    pub fn keep(self, key: &str) -> Result<(), Error> {
        self.finish(key, Ok(()))
    }

    /// The entry kept under `key`, as [`Writing::keep`] keeps it -- unless
    /// what was `written` into it failed, which is said as a failure to keep
    /// it, and nothing is left behind.
    fn finish(self, key: &str, written: Result<(), std::io::Error>) -> Result<(), Error> {
        self.placed(key, written, Placing::Over).map(|_| ())
    }

    /// The entry put in place under `key` as `placing` says, unless what
    /// was `written` into it failed, which is said as a failure to keep it;
    /// and either way nothing is left behind but the entry kept.
    fn placed(
        self,
        key: &str,
        written: Result<(), std::io::Error>,
        placing: Placing,
    ) -> Result<Placed, Error> {
        let (directory, path) = self.store.entry(key)?;
        self.store.folder(&directory)?;
        self.placed_at(key, &path, written, placing)
    }

    /// [`Writing::placed`] under `key` at `path`, its folder made and
    /// looked at already.
    fn placed_at(
        self,
        key: &str,
        path: &Path,
        written: Result<(), std::io::Error>,
        placing: Placing,
    ) -> Result<Placed, Error> {
        let store = self.store;
        let Self {
            staged,
            mut file,
            length,
            compressed,
            ..
        } = self;
        let header = match compressed {
            None => Header::Plain { holds: length },
            Some(holds) => Header::Compressed {
                frame: length,
                holds,
            },
        }
        .written();
        let finish = || -> std::io::Result<Placed> {
            written?;
            file.flush()?;
            std::os::unix::fs::FileExt::write_all_at(file.get_ref(), &header, 0)?;
            // Named, whole, under its key in its folder: renamed within it,
            // or linked into it from the staging folder, never moved from
            // one folder into another, which waits for every other such
            // rename of the file system (measurement 0459). Over an entry
            // under the same key it is replaced: the key is derived over
            // what it holds, and a crash may have left it cut short. Once,
            // it is named only where nothing is, and else goes as every
            // entry never kept does.
            match placing {
                Placing::Over => staged
                    .named(path, Existing::Replaced)
                    .map(|()| Placed::Kept),
                Placing::Once => match staged.named(path, Existing::Refused) {
                    Ok(()) => Ok(Placed::Kept),
                    Err(taken) if taken.kind() == std::io::ErrorKind::AlreadyExists => {
                        Ok(Placed::Taken)
                    }
                    Err(error) => Err(error),
                },
            }
        };
        let placed = store.usable(finish())?;
        if placed == Placed::Kept
            && let Some((usage, place)) = &store.noting
        {
            usage.note(place, key);
        }
        Ok(placed)
    }
}

impl std::io::Write for Writing<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.file.write(bytes)?;
        self.length += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// The payload of an entry ([`Store::reader`]), read and sought within it
/// alone: its header is never part of it, and nothing past its length is.
#[derive(Debug)]
pub struct Payload {
    file: std::fs::File,
    /// How long the payload is.
    length: u64,
    /// Where in it the next read starts.
    at: u64,
}

impl Payload {
    /// How long the payload is, as its header says.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }
}

impl std::io::Read for Payload {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = self.length.saturating_sub(self.at);
        let most = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let read = self.file.read(&mut buffer[..most])?;
        self.at += read as u64;
        Ok(read)
    }
}

impl std::io::Seek for Payload {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let from = |base: u64, offset: i64| {
            base.checked_add_signed(offset).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "a position before the payload's start",
                )
            })
        };
        let at = match to {
            std::io::SeekFrom::Start(at) => at,
            std::io::SeekFrom::End(offset) => from(self.length, offset)?,
            std::io::SeekFrom::Current(offset) => from(self.at, offset)?,
        };
        let position = (HEADER as u64).checked_add(at).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a position past what a file can hold",
            )
        })?;
        self.file.seek(std::io::SeekFrom::Start(position))?;
        self.at = at;
        Ok(at)
    }
}

/// Whether the file at `path` is an entry of a store: it begins as one,
/// its header whole or cut short. Asked of what a collection is about to
/// take away, so that a file of the right name and somebody else's is left
/// where it is.
pub(crate) fn an_entry(path: &Path) -> bool {
    std::fs::File::open(path).is_ok_and(|file| header_of(&file) != Err(header::Error::Foreign))
}

/// What is in `directory`, with what the system says of each -- never
/// through a link: a child's own -- as far as it can be looked at.
pub(crate) fn children(directory: &Path) -> impl Iterator<Item = (PathBuf, std::fs::Metadata)> {
    std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|child| Some((child.path(), child.metadata().ok()?)))
}

/// [`children`] of `directory` whose names `named` takes, each looked at
/// only once its name is taken: a walk over a store's every entry for a
/// few of them asks the system nothing of the rest.
pub(crate) fn children_named(
    directory: &Path,
    named: impl Fn(&std::ffi::OsStr) -> bool,
) -> impl Iterator<Item = (PathBuf, std::fs::Metadata)> {
    std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(move |child| named(&child.file_name()))
        .filter_map(|child| Some((child.path(), child.metadata().ok()?)))
}

/// Whether `path` is a folder itself, rather than a link to one or nothing.
pub(crate) fn a_folder(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.is_dir())
}

/// When a file was last used: its time of change, which a read sets too.
pub(crate) fn used(metadata: &std::fs::Metadata) -> std::time::SystemTime {
    metadata.modified().unwrap_or(std::time::UNIX_EPOCH)
}

/// How much of the disk a file takes: the blocks the filesystem gave it,
/// which a file of a few bytes takes a whole one of, and a sparse or
/// compressed one fewer than its length says.
pub(crate) fn allocated(metadata: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::blocks(metadata).saturating_mul(512)
}

/// The file `file`, at `path`, marked used now: the mark a collection
/// reads ([`collection`]), set or said as an error naming the file.
///
/// # Errors
///
/// [`Error::Unusable`], naming the file, where its time cannot be set --
/// never in a cache [`suited`] admitted, which belongs to the account
/// that builds.
pub fn marked_used(file: &std::fs::File, path: &Path) -> Result<(), Error> {
    file.set_modified(std::time::SystemTime::now())
        .map_err(|source| Error::Unusable {
            path: path.display().to_string(),
            source,
        })
}

/// The filesystems whose locks are the kernel's own `flock(2)`, by the
/// magic number `statfs(2)` names each with: the local ones a build
/// machine keeps a cache on. Every other -- NFS, which emulates them
/// with locks of the process, a FUSE filesystem, SMB, 9P, Ceph -- is
/// refused rather than guessed at.
const LOCAL: [(u64, &str); 11] = [
    (0xef53, "ext4"),
    (0x5846_5342, "XFS"),
    (0x9123_683e, "Btrfs"),
    (0x2fc1_2fc1, "ZFS"),
    (0x0102_1994, "tmpfs"),
    (0xf2f5_2010, "F2FS"),
    (0xca45_1a4e, "bcachefs"),
    (0x794c_7630, "overlayfs"),
    (0x8584_58f6, "ramfs"),
    (0x3153_464a, "JFS"),
    (0x5265_4973, "ReiserFS"),
];

/// The filesystems [`suited`] names when it refuses one: the magic
/// numbers of those a cache is put on by mistake.
const REMOTE: [(u64, &str); 7] = [
    (0x6969, "NFS"),
    (0x6573_5546, "FUSE"),
    (0x517b, "SMB"),
    (0xff53_4d42, "CIFS"),
    (0xfe53_4d42, "SMB2"),
    (0x0102_1997, "9P"),
    (0x00c3_6400, "Ceph"),
];

/// Whether the cache at `root` can be leased: on a local filesystem whose
/// locks are the kernel's own `flock(2)` -- ext4, XFS, Btrfs, ZFS and
/// tmpfs among them -- and the running account's own.
///
/// # Errors
///
/// [`Error::Unsuited`], saying what is wrong and what to do;
/// [`Error::Unusable`] where the directory cannot be looked at.
pub fn suited(root: &Path) -> Result<(), Error> {
    let unusable = |source| Error::Unusable {
        path: root.display().to_string(),
        source,
    };
    let kind = atomos_syscall::fs::statfs(root)
        .map_err(|error| unusable(error.into()))?
        .f_type;
    let owner = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(root).map_err(unusable)?);
    let builder = atomos_syscall::process::geteuid().as_raw();
    suited_by(
        root,
        u64::try_from(kind).unwrap_or(u64::MAX),
        (owner, builder),
    )
}

/// [`suited`], from the filesystem's magic number `kind`, the account
/// that `owner`s the directory and the one that `builder` runs as.
fn suited_by(root: &Path, kind: u64, (owner, builder): (u32, u32)) -> Result<(), Error> {
    let refused = |cause: String, remedy| Error::Unsuited {
        path: root.display().to_string(),
        cause,
        remedy,
    };
    if !LOCAL.iter().any(|(local, _)| *local == kind) {
        let named = REMOTE
            .iter()
            .find(|(remote, _)| *remote == kind)
            .map_or_else(String::new, |(_, name)| format!(" ({name})"));
        return Err(refused(
            format!(
                "is on a filesystem of type {kind:#x}{named}, whose locks are not known to be \
                 the kernel's own flock(2), which a running build's lease relies on"
            ),
            "keep the cache on a disk of this machine's own -- ext4, XFS, Btrfs, ZFS or \
             tmpfs -- with --cache or XDG_CACHE_HOME",
        ));
    }
    if owner != builder {
        return Err(refused(
            format!("belongs to the account {owner}, and this build runs as {builder}"),
            "a cache belongs to one account, which marks what it uses: give each account a \
             cache of its own, and run a build service as the account its cache belongs to",
        ));
    }
    Ok(())
}

/// Whether a file a write or a lease left half-made is one a crash left:
/// changed last a day before `now`. A write lasts seconds and renames its
/// file away when it is done.
pub(crate) fn abandoned_by(metadata: &std::fs::Metadata, now: std::time::SystemTime) -> bool {
    now.checked_sub(ABANDONED)
        .is_some_and(|day_ago| used(metadata) < day_ago)
}

/// The length of the payload of the entry `file`, read from its header,
/// where it is kept as it is ([`Header::Plain`]): a length that claims
/// more than the file holds is a miss, however large it is.
fn length_of(file: &std::fs::File) -> Option<u64> {
    let Ok(Header::Plain { holds }) = header_of(file) else {
        return None;
    };
    let held = file.metadata().ok()?.len().saturating_sub(HEADER as u64);
    (holds <= held).then_some(holds)
}

/// Whether the open `file`, which gave no payload asked as of `asked` bytes
/// -- or of none -- is a broken entry of this store's: one whose header is
/// cut short, or says it holds what was asked and does not. One that says
/// another length is whole and was asked wrongly, and stays.
fn broken(file: &std::fs::File, asked: Option<u64>) -> bool {
    match header_of(file) {
        Ok(header) => asked.is_none_or(|asked| asked == header.holds()),
        Err(error) => error == header::Error::Cut,
    }
}

/// The header of the entry `file` ([`header::read`]), read from its first
/// bytes: as many as the longest header has, or as the file holds. A file
/// that cannot be read says nothing of being an entry, and is read as one
/// of no bytes, nobody's ([`header::Error::Foreign`]): a miss, left where
/// it is.
fn header_of(file: &std::fs::File) -> Result<Header, header::Error> {
    let mut bytes = [0u8; COMPRESSED_HEADER];
    let read = std::os::unix::fs::FileExt::read_at(file, &mut bytes, 0).unwrap_or(0);
    header::read(&bytes[..read])
}

/// The payload of the entry `file` as a reader of it, how many bytes it holds
/// and whether it is kept compressed, where its header holds -- the length
/// `expected`, where one is given, and a payload or a frame no longer than the
/// file -- and read through a descriptor of its own. A compressed one is
/// decompressed as it is read, and refused at the byte past what its header
/// says it holds ([`content::inflating`]); a reader that knows the length asks
/// for it, so that a header that claims more is a miss before anything is
/// decompressed.
fn payload_reader(
    file: &std::fs::File,
    expected: Option<u64>,
) -> Option<(Box<dyn std::io::Read>, u64, bool)> {
    let header = header_of(file).ok()?;
    let after = file.metadata().ok()?.len().saturating_sub(header.start());
    if header.stored() > after || expected.is_some_and(|expected| expected != header.holds()) {
        return None;
    }
    let mut copy = file.try_clone().ok()?;
    copy.seek(std::io::SeekFrom::Start(header.start())).ok()?;
    Some(match header {
        Header::Compressed { frame, holds } => (
            Box::new(content::inflating(copy.take(frame), holds)),
            holds,
            true,
        ),
        Header::Plain { holds } => (Box::new(copy.take(holds)), holds, false),
    })
}

/// The entry `file`, opened at `path` and found broken, taken away: where
/// `path` still names that file -- the same device and inode -- and not one
/// a writer renamed over it since. What is left of a race between the look
/// and the unlink is a whole entry taken away, which is fetched again: a
/// download that costs time, never one served unchecked.
fn discarded(file: &std::fs::File, path: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    let the_one_read = |there: std::fs::Metadata| {
        file.metadata()
            .is_ok_and(|read| (read.dev(), read.ino()) == (there.dev(), there.ino()))
    };
    if std::fs::symlink_metadata(path).is_ok_and(the_one_read) {
        let _ = std::fs::remove_file(path);
    }
}

/// The payload inside a stored file, if it is an entry
/// ([`payload_reader`]), of the `expected` length where one is given.
///
/// Read from behind the header, into one allocation of the right size: an
/// entry can be a whole folded root filesystem, and reading it whole to move
/// it down by sixteen bytes is time spent on nothing. A length field that
/// claims more than the file holds is a miss, however large it is -- nothing
/// is allocated from it; one a frame claims to hold is made room for no
/// further than [`AHEAD`], and grows with what is decompressed.
fn payload_of(file: &std::fs::File, expected: Option<u64>) -> Option<Vec<u8>> {
    let (mut reading, holds, compressed) = payload_reader(file, expected)?;
    let room =
        usize::try_from(holds).map_or(
            AHEAD,
            |holds| {
                if compressed { holds.min(AHEAD) } else { holds }
            },
        );
    let mut payload = Vec::with_capacity(room);
    reading.read_to_end(&mut payload).ok()?;
    // A file cut short since it was measured is as short as one cut before.
    (payload.len() as u64 == holds).then_some(payload)
}

/// The most room made ahead for what a frame holds: past it, room grows
/// with what is decompressed, so that a header that claims more than a
/// frame holds costs no more than the frame does.
const AHEAD: usize = 64 << 20;

/// An entry being read as it comes ([`Store::streamed`]).
pub(crate) struct Streamed<'s> {
    store: &'s Store,
    key: String,
    file: std::fs::File,
    path: PathBuf,
    reading: Box<dyn std::io::Read>,
}

impl Streamed<'_> {
    /// Its reader found it whole and what its key names: marked used and
    /// noted, as every entry served is.
    pub(crate) fn intact(self) -> Result<(), Error> {
        self.store.used(&self.file, &self.key, &self.path)
    }

    /// Its reader found it cut short or not what its key names: taken away,
    /// as every broken entry is.
    pub(crate) fn broken(self) {
        discarded(&self.file, &self.path);
    }
}

impl std::io::Read for Streamed<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.reading.read(buffer)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::header::{self, Header};
    use super::{Error, Store, suited, suited_by};

    #[test]
    fn an_entry_s_header_is_its_magic_then_its_lengths_and_reads_back_whatever_follows_it() {
        // Technique: known answer, the bytes of each header. Oracle: the
        // format the header module states -- the magic, then each length,
        // eight bytes little-endian -- and what follows it never read.
        let plain = Header::Plain { holds: 5 };
        let compressed = Header::Compressed {
            frame: 2,
            holds: 0x0102,
        };
        assert_eq!(plain.written(), b"atomos-cache\n\x05\0\0\0\0\0\0\0");
        assert_eq!(
            compressed.written(),
            b"atomos-cache-zstd\n\x02\0\0\0\0\0\0\0\x02\x01\0\0\0\0\0\0"
        );
        assert_eq!((plain.start(), plain.holds()), (21, 5));
        assert_eq!((compressed.start(), compressed.holds()), (34, 0x0102));
        for each in [plain, compressed] {
            let mut entry = each.written();
            assert_eq!(header::read(&entry), Ok(each));
            entry.extend_from_slice(b"atomos-cache-zstd\n and a payload");
            assert_eq!(header::read(&entry), Ok(each));
        }
    }

    #[test]
    fn bytes_without_a_whole_magic_are_nobody_s_and_a_magic_without_its_lengths_is_cut_short() {
        // Technique: equivalence classes and their boundaries -- nothing, a
        // magic cut, the one magic's beginning of the other's, another
        // file's bytes; a magic with none of its lengths or all but their
        // last byte. Oracle: `header::read`'s two refusals, as its
        // documentation states them.
        let compressed = Header::Compressed { frame: 1, holds: 2 }.written();
        let foreign: [&[u8]; 6] = [
            b"",
            b"atomos-cach",
            b"atomos-cache-",
            b"atomos-cache-zstd",
            b"ATOMOS-CACHE\n\0\0\0\0\0\0\0\0",
            b"\x28\xb5\x2f\xfd a Zstandard frame",
        ];
        for bytes in foreign {
            assert_eq!(
                header::read(bytes),
                Err(header::Error::Foreign),
                "{bytes:?}"
            );
        }
        let cut: [&[u8]; 4] = [
            b"atomos-cache\n",
            b"atomos-cache\n\x01\0\0\0\0\0\0",
            b"atomos-cache-zstd\n",
            &compressed[..compressed.len() - 1],
        ];
        for bytes in cut {
            assert_eq!(header::read(bytes), Err(header::Error::Cut), "{bytes:?}");
        }
        assert_eq!(
            header::Error::Foreign.to_string(),
            "no entry of a store: it begins with neither magic an entry begins with"
        );
        assert_eq!(
            header::Error::Cut.to_string(),
            "an entry of a store whose header is cut short"
        );
    }

    #[test]
    fn a_file_arrives_under_a_name_of_its_key_in_the_staging_folder_and_nowhere_else() {
        let directory = tempfile::tempdir().expect("a directory");
        let store = Store::open(directory.path()).expect("a store");
        assert_eq!(
            store.arriving("abcd0123").expect("a name"),
            directory.path().join("staging/arriving-abcd0123")
        );
        for key in ["../x", "ab", "not hexadecimal"] {
            assert!(
                matches!(store.arriving(key), Err(Error::BadKey { .. })),
                "{key}"
            );
        }
    }

    #[test]
    fn a_cache_is_leased_on_a_local_filesystem_of_the_account_that_builds() {
        let directory = tempfile::tempdir().expect("a directory");
        suited(directory.path()).expect("this account's, on a disk of this machine's");
        let root = Path::new("/srv/cache");
        // ext4, Btrfs, ZFS, tmpfs: the kernel's own locks.
        for local in [0xef53, 0x9123_683e, 0x2fc1_2fc1, 0x0102_1994] {
            assert!(suited_by(root, local, (1000, 1000)).is_ok(), "{local:#x}");
        }
        let said = |kind, accounts| match suited_by(root, kind, accounts) {
            Err(error @ Error::Unsuited { .. }) => error.to_string(),
            other => panic!("{other:?}"),
        };
        let nfs = said(0x6969, (1000, 1000));
        assert!(
            nfs.starts_with("the cache at /srv/cache is on a filesystem of type 0x6969 (NFS)"),
            "{nfs}"
        );
        assert!(nfs.contains("flock(2)") && nfs.contains("--cache"), "{nfs}");
        assert!(said(0x6573_5546, (1000, 1000)).contains("(FUSE)"));
        let unknown = said(0x1234, (1000, 1000));
        assert!(unknown.contains("type 0x1234, whose"), "{unknown}");
        let shared = said(0xef53, (1001, 1000));
        assert!(
            shared.contains("belongs to the account 1001, and this build runs as 1000"),
            "{shared}"
        );
        assert!(
            shared.contains("run a build service as the account"),
            "{shared}"
        );
    }

    #[test]
    fn a_file_that_cannot_be_marked_used_is_an_error_naming_it() {
        // A file of the system's, which this account may read and not mark.
        let path = Path::new("/etc/passwd");
        let file = std::fs::File::open(path).expect("readable");
        let error = super::marked_used(&file, path).expect_err("not this account's");
        assert!(
            matches!(&error, Error::Unusable { path, .. } if path == "/etc/passwd"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_key_whose_making_cannot_be_held_is_unusable_naming_the_cache_and_nobody_waits() {
        // Technique: error guessing -- the staging folder the lock is made
        // in is a file, so no lock can be opened there. Oracle: `making`'s
        // documentation, an unusable cache named; and a bad key refused
        // before anything is opened.
        let directory = tempfile::tempdir().expect("a directory");
        let store = Store::open(directory.path()).expect("a store");
        let staging = directory.path().join("staging");
        std::fs::remove_dir_all(&staging).expect("its staging folder");
        std::fs::write(&staging, b"").expect("a file in its place");
        let error = store
            .making("abcd0123", || panic!("waited for a lock nobody holds"))
            .expect_err("no lock in a file");
        let said = atomos_error::said(&error);
        assert!(
            matches!(&error, Error::Unusable { path, .. } if Path::new(path) == directory.path()),
            "{said}"
        );
        assert!(said.contains("Not a directory"), "{said}");
        assert!(matches!(
            store.making("../x", || panic!("waited for a bad key")),
            Err(Error::BadKey { .. })
        ));
    }

    #[test]
    fn a_cache_that_cannot_be_looked_at_is_unusable() {
        let error = suited(Path::new("/nowhere/atomos/cache")).expect_err("not there");
        assert!(
            matches!(error, Error::Unusable { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }
}
