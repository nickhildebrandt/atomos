// SPDX-License-Identifier: Apache-2.0

//! The base's one store: everything fetched and everything built, by its
//! content (the owner, 2026-12-24 01:38, D-20261224-0138-5; roadmap
//! M15.123).
//!
//! Three places of a cache, beside the ones a build already has:
//!
//! - **`blobs`**: every file by the SHA-256 of its bytes -- a download, as
//!   it always was ([Q-307], held to its digest on every read), and every
//!   file of every tree kept here. One place for both, because both are
//!   the same thing: bytes under the digest that names them. A file a
//!   recipe installs unchanged from one version to the next, or a source
//!   fetched twice, is kept once. Each is kept compressed by Zstandard at
//!   [`LEVEL`] where that makes it smaller, and handed back as it was.
//! - **`manifests`**: each artefact's [`Manifest`] -- its parts' trees in
//!   their normal form ([`tree`]) -- under the framed SHA-256 of its one
//!   form.
//! - **`outputs`**: the output index ([`outputs`]), for every action's key
//!   the digest of what it made, written once, in the namespace of whoever
//!   made it.
//!
//! What is kept here is bounded as everything in a cache is: by what the
//! roots reach ([decision 0091]). A build that serves a manifest marks it
//! and every file it names used, and notes them ([`Contents::reaches`]),
//! so that a build whose every action is recorded still reaches the bytes
//! its record is made of.
//!
//! [Q-307]: ../../../../docs/QUESTIONS.md
//! [decision 0091]: ../../../../docs/decisions/0091-the-cache-kept-by-reachability.md

pub mod manifest;
pub mod outputs;
pub mod tree;

use std::collections::BTreeMap;
use std::io::{Read, Seek as _, Write};
use std::path::{Path, PathBuf};

use atomos_cryptography::digest::Hashing;
use atomos_syscall::fs::{Mode, OFlags};
use atomos_tree_digest::Tree;

use crate::usage::Usage;
use crate::{Error, Store};
use manifest::Manifest;
use outputs::Outputs;

/// What the system said reading the file at `path` to keep it.
fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Unkept + use<> {
    let path = path.to_path_buf();
    move |source| Unkept::Unread { path, source }
}

/// How much of a file is read, hashed and written at once.
const CHUNK: usize = 1 << 20;

/// What a file read to be kept holds, `now`, held to the `content` its tree
/// names: a file changed since the tree was read is refused, never kept
/// under the digest of what it held.
fn held_to(content: Digest, now: Digest, path: &Path) -> Result<(), Unkept> {
    if now == content {
        return Ok(());
    }
    Err(Unkept::Changed {
        path: path.to_path_buf(),
        read: content,
        now,
    })
}

/// Where under a cache every file is kept by the SHA-256 of its bytes:
/// every download, and every file of every tree kept.
pub const BLOBS: &str = "blobs";

/// Where under a cache every artefact's manifest is kept, by its name.
pub const MANIFESTS: &str = "manifests";

/// Where under a cache the output index is kept.
pub const OUTPUTS: &str = "outputs";

/// The Zstandard level a file of a tree is kept at: the knee measured over
/// 1,349 programs of a build VM's `/usr/bin` (421 MB): 3.12 times smaller
/// at 90 MB/s, where level 3 makes them 2.88 times smaller at 244 MB/s,
/// level 12 3.15 at 35 MB/s and level 15 3.19 at 7 MB/s; read back at
/// about 1.5 GB/s at every level (`docs/build/cache.md`, "The base's one
/// store").
pub const LEVEL: i32 = 9;

/// The highest Zstandard level the store may compress at: the highest
/// `atomos-archive-encoder` offers, and the highest whose window is within
/// [`WINDOW`]. [`LEVEL`] is held within it where the crate is compiled.
pub const HIGHEST_LEVEL: i32 = 19;

const _: () = assert!(
    LEVEL <= HIGHEST_LEVEL,
    "a level whose window the store's readers decode"
);

/// The most memory a frame of the store may make its decoder take: a
/// window of 8 MiB. The store's frames are its own, written as they come,
/// their length not said ahead, at a level no higher than
/// [`HIGHEST_LEVEL`] -- and libzstd gives such a frame the window of its
/// level's parameters for a source of unknown size (`clevels.h`): 8 MiB
/// at levels 17 to 19, 4 MiB at [`LEVEL`] and levels 10 to 16, less
/// below. A frame that names a larger window is none the store wrote, and
/// is refused before the memory is taken, as a damaged one is: the
/// decoder's bound for streams from elsewhere,
/// [`atomos_archive_decoder::PRESET_MEMORY`], would let a damaged entry
/// ask sixteen times as much.
pub const WINDOW: u64 = 8 << 20;

/// The SHA-256 of some bytes: a file's, or a manifest's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// The SHA-256 of `bytes` -- what a download of them is named by.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(atomos_cryptography::digest::content(bytes))
    }

    /// Its sixty-four hexadecimal characters, its name in a place.
    #[must_use]
    pub fn hex(&self) -> String {
        atomos_hexadecimal::encode(self.0)
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.hex())
    }
}

atomos_error::error! {
    /// Why a tree could not be kept.
    #[derive(Debug)]
    pub enum Unkept {
        /// A file of it could not be read again.
        #[error("{path}", path = path.display())]
        Unread {
            /// Where it was found.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A file of it changed between being read into the tree and kept.
        #[error("{path} changed since it was read into the tree: it holds {now}, not {read}", path = path.display())]
        Changed {
            /// Where it was found.
            path: PathBuf,
            /// What the tree names.
            read: Digest,
            /// What it holds now.
            now: Digest,
        },
        /// The tree names a content no file was given for.
        #[error("the content {0} is named by the tree, and no file of it was given")]
        Unlocated(Digest),
        /// The store could not keep it.
        #[error("the store")]
        Store(#[from] Error),
    }
}

/// The three places of a cache this store is, opened.
#[derive(Debug, Clone)]
pub struct Contents {
    blobs: Store,
    manifests: Store,
    outputs: Outputs,
}

impl Contents {
    /// The file at `path`, of `length` bytes and the content `content`,
    /// kept in `blobs` as it comes -- compressed as it is read, and kept
    /// as it is, read a second time, where that gains nothing -- so that a
    /// file of gigabytes is never held whole. Read as a file to keep is
    /// read: never through a link at its end, never waiting on a FIFO, and
    /// no more than one byte past its length, so that whatever stands at
    /// the path now, a device that never ends among them, costs no more
    /// than the file would and is refused by its digest.
    fn kept(&self, content: Digest, length: u64, path: &Path) -> Result<(), Unkept> {
        let file = std::fs::File::from(
            atomos_syscall::fs::open(
                path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|errno| unread(path)(errno.into()))?,
        );
        let key = content.hex();
        let mut compressing = self.blobs.compressing()?;
        let now = self.copied(&file, length, &mut compressing, path)?;
        held_to(content, now, path)?;
        let writing = self.blobs.usable(compressing.finish())?;
        if writing.keep_compressed(&key, length)? {
            return Ok(());
        }
        (&file)
            .seek(std::io::SeekFrom::Start(0))
            .map_err(unread(path))?;
        let mut writing = self.blobs.writing()?;
        let now = self.copied(&file, length, &mut writing, path)?;
        held_to(content, now, path)?;
        writing.keep(&key)?;
        Ok(())
    }

    /// The digest of `file`, at `path`, read no more than one byte past
    /// `length` and written into `into` as it comes.
    fn copied(
        &self,
        mut file: &std::fs::File,
        length: u64,
        into: &mut impl Write,
        path: &Path,
    ) -> Result<Digest, Unkept> {
        let mut hash = Hashing::content();
        let mut buffer = vec![0u8; CHUNK];
        let mut reading = (&mut file).take(length.saturating_add(1));
        loop {
            let got = reading.read(&mut buffer).map_err(unread(path))?;
            if got == 0 {
                return Ok(Digest(hash.finish()));
            }
            hash.update(&buffer[..got]);
            self.blobs.usable(into.write_all(&buffer[..got]))?;
        }
    }

    /// The store in the cache at `root`, noting in `usage` what it serves,
    /// keeps and marks used where one is given -- a build's, which opens it
    /// under the lease it holds on the cache, as it opens every place.
    ///
    /// # Errors
    ///
    /// [`Error`] where a place cannot be made or written to.
    pub fn open(root: &Path, usage: Option<&Usage>) -> Result<Self, Error> {
        let place = |name: &str| match usage {
            Some(usage) => Store::noted(root.join(name), usage, name),
            None => Store::open(root.join(name)),
        };
        Ok(Self {
            blobs: place(BLOBS)?,
            manifests: place(MANIFESTS)?,
            outputs: Outputs::new(place(OUTPUTS)?),
        })
    }

    /// The output index.
    #[must_use]
    pub fn outputs(&self) -> &Outputs {
        &self.outputs
    }

    /// `manifest` kept, and every file it names that is not kept yet, read from
    /// where `files` says it lies -- never through a link at its end, and no
    /// more than one byte past its length -- and held to its digest: a file
    /// changed since the tree was read is refused, never kept under the digest
    /// of what it held. A file the store holds already, an entry that says it
    /// holds that length, is marked used, so that no collection takes it from
    /// under the manifest, and is neither read nor written again; one damaged
    /// on the disk since is found when it is next read, taken away and kept
    /// anew by the next keeping. The name the manifest is kept under is the
    /// answer.
    ///
    /// # Errors
    ///
    /// [`Unkept`]: a file that cannot be read, has changed, or is named
    /// and given no file; a store that cannot keep it.
    pub fn keep(
        &self,
        manifest: &Manifest,
        files: &BTreeMap<Digest, PathBuf>,
    ) -> Result<Digest, Unkept> {
        for (content, length) in manifest.contents() {
            if self.blobs.mark_held(&content.hex(), length)? {
                continue;
            }
            let path = files.get(&content).ok_or(Unkept::Unlocated(content))?;
            self.kept(content, length, path)?;
        }
        let encoded = manifest.encode();
        let digest = manifest::digest_of(&encoded);
        self.manifests.put(&digest.hex(), &encoded)?;
        Ok(digest)
    }

    /// The manifest kept as `digest`, where it is there and is what that
    /// name names -- the bytes a manifest's name is made of, so they read
    /// as the manifest they were written from; one that is not is taken
    /// away, as a broken download is.
    ///
    /// # Errors
    ///
    /// [`Error`] where it cannot be marked used.
    pub fn manifest(&self, digest: &Digest) -> Result<Option<Manifest>, Error> {
        Ok(self
            .manifests
            .held(&digest.hex(), |bytes| manifest::digest_of(bytes) == *digest)?
            .and_then(|bytes| Manifest::read(&bytes).ok()))
    }

    /// The bytes of the file `digest` names, of `length` bytes, where they
    /// are kept and hold: never more decompressed than `length`.
    ///
    /// # Errors
    ///
    /// [`Error`] where they cannot be marked used.
    pub fn content(&self, digest: &Digest, length: u64) -> Result<Option<Vec<u8>>, Error> {
        self.blobs
            .held_of(&digest.hex(), length, |bytes| Digest::of(bytes) == *digest)
    }

    /// `tree` laid into `into`, every file's bytes from this store, each
    /// held to its digest and length (`tree::lay`).
    ///
    /// # Errors
    ///
    /// [`tree::Refused`]: a file the store does not hold whole, or what
    /// the system said.
    pub fn lay(&self, tree: &Tree, into: &Path) -> Result<(), tree::Refused> {
        tree::lay(tree, into, |digest, length| {
            self.blobs.streamed(&digest.hex(), length)
        })
    }

    /// The manifest `digest` and every file it names marked used and noted
    /// as this build's, without reading a file: what a build reaches whose
    /// action was found recorded and that restored nothing of it, so that
    /// no collection beside it takes them, and its root keeps the bytes the
    /// next build restores. Nothing where the manifest is not kept.
    ///
    /// # Errors
    ///
    /// [`Error`] where the manifest or a file cannot be marked used.
    pub fn reaches(&self, digest: &Digest) -> Result<(), Error> {
        let Some(manifest) = self.manifest(digest)? else {
            return Ok(());
        };
        for content in manifest.contents().into_keys() {
            self.blobs.mark_used(&content.hex())?;
        }
        Ok(())
    }
}

/// The bytes a Zstandard `frame` holds, where it is whole and holds exactly
/// `holds` bytes: a frame cut short, damaged, or holding fewer or more is
/// none, and so is one that names a window larger than [`WINDOW`] --
/// decompressed no further than `holds` and refused at the byte past it,
/// as the store reads every compressed entry (`inflating`).
#[must_use]
pub fn inflated(frame: &[u8], holds: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    inflating(frame, holds).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 == holds).then_some(bytes)
}

/// A reader of what the Zstandard frame `frame` reads holds, decompressed
/// as it is read by the workspace's one bounded decoder,
/// `atomos-archive-decoder`: no further than `holds` -- a frame that holds
/// more is refused at the byte past them, its reader's read failing -- and
/// within a window of [`WINDOW`], a frame that names more refused before
/// the memory is taken.
pub(crate) fn inflating<'f>(frame: impl Read + 'f, holds: u64) -> impl Read + 'f {
    atomos_archive_decoder::Decoder::new(
        atomos_archive_methods::Zstd::default(),
        frame,
        atomos_archive_decoder::Bounds {
            expanded_bytes: holds,
            memory_bytes: WINDOW,
        },
    )
}
