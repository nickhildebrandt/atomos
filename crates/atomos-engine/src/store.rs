// SPDX-License-Identifier: Apache-2.0

//! The cache, from the build's side.
//!
//! [`atomos_cache`] keeps bytes under names and knows nothing about builds;
//! [`crate::layer`] turns what a step did into bytes and back. This is the
//! piece that decides *when* to ask: before a step, whether its result is
//! already known, and after one, whether to keep what it produced.
//!
//! ## What a hit means
//!
//! A step's key is derived over the key before it, so it covers everything the
//! build has done up to that point as well as the step itself. That is what
//! makes a hit safe in the middle of a run: whether the image reached this
//! state by being restored or by doing the work, it is the same state, so the
//! layer stored against this key is the one that belongs here.
//!
//! It also means hits and misses interleave without ceremony. A configuration
//! whose third step changed leaves the first two hits, the third a miss, and
//! everything after it a miss — because everything after it has a different
//! parent and therefore a different key.
//!
//! ## What a miss means
//!
//! Do the work. Every way of not having something is a miss: a key that was
//! never stored, an entry a crash left behind, one from a version that wrote
//! layers differently. None of them is a failure, because doing the work is
//! always correct.

use std::collections::BTreeSet;
use std::sync::Arc;

use atomos_cache::Store;
use atomos_cache::content::Digest as ContentDigest;
use atomos_cache::content::outputs::{self, Namespace, Outputs};
use atomos_cache::lease::Lease;
use atomos_cache::places::{BLOBS, OUTPUTS, RECIPES, SOURCES, STEPS, TESTS_ENDING};
use atomos_cache::roots::Anchor;
use atomos_cache::usage::{Reference, Usage};
use atomos_cryptography::digest::{Framed, content, framed};
use atomos_gettext::Message;
use atomos_image::squashfs::{Compressor, Uncompressed};
use atomos_modulekit::rootfs::Rootfs;
use atomos_oci::digest::Digest;

use crate::keys::Key;
use crate::layer;

/// Where a build looks first and leaves its results.
///
/// Two stores, in two directories, because they hold two kinds of thing and
/// the keys would otherwise share a space: a step's key and a blob's digest
/// are both sixty-four hexadecimal characters and mean entirely different
/// things. And a third, for what recipes built ([`crate::facility`]): kept
/// under the hash of everything it depends on and nothing of the machine's,
/// so that one directory can serve any build that asks for the same -- the
/// acceptance tests' one, for every test. And a fourth, retained rather than
/// cached: the pinned sources of recipes ([`SOURCES`]).
#[derive(Debug, Clone)]
pub struct Cache {
    /// What steps produced. Absent means a build that neither reads nor
    /// writes — which is what most tests want, and is a real answer rather
    /// than a disabled one. `--fresh` is not that: it keeps what it builds and
    /// only serves nothing, which is `serves` below.
    steps: Option<Store>,
    /// Every download of a known digest, by that digest ([`Cache::download`]).
    blobs: Option<Store>,
    /// What recipes built, by the recipe's own key.
    recipes: Option<Store>,
    /// Whether the recipes' store serves and never keeps: a cache that
    /// holds the flag [`RECIPES_SERVED_ONLY`] -- an acceptance test's,
    /// whose store only the effect stage's recipes job keeps. A recipe
    /// missed there fails at once, by its key, and is never built.
    recipes_served_only: bool,
    /// The place of the run of tests this build is one of, where its
    /// cache's directory names one ([`STEPS_SHARED`], [`STEPS_COMPARED`]):
    /// the steps' results alone, never an answer, a mirror, a token source,
    /// an index's table or a compressed block, which stay in `steps`.
    run: Option<RunSteps>,
    /// The pinned sources of recipes, by their SHA-256: kept for good.
    sources: Option<Store>,
    /// The output index: for every kept action's key, the digest of what it
    /// made, written once ([`atomos_cache::content::outputs`]) -- the
    /// image's own actions' (roadmap M15.79), whose bytes are in `blobs`.
    outputs: Option<Store>,
    /// What the build's compressor and its index tables made and were
    /// served, counted for its record ([`Counted`]): one count for every
    /// clone of the cache.
    counted: Arc<Counted>,
    /// What the results of the steps from the first one that installs packages
    /// are kept under besides their key — see [`Cache::beyond`].
    beyond: Beyond,
    /// Whether what a build made is handed out again: a step's result, a
    /// recipe's, a table read from an index, a remembered answer. Off for a
    /// build told to be fresh, which keeps what it produces and trusts none
    /// of it -- see [`Cache::fresh`]. A download is served either way, held
    /// to its digest on every read ([`Cache::download`]).
    serves: bool,
    /// Every entry the build read or kept, in any store and in the pool:
    /// its root, once it is done ([`atomos_cache::usage`]).
    usage: Usage,
    /// The build's hold on the cache, for as long as any clone of it lives
    /// ([`atomos_cache::lease`]).
    lease: Option<Arc<Lease>>,
}

/// The state of the outside a build installs from, as far as the cache needs
/// it (Q-079).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beyond {
    /// Nothing was asked: nothing in this build installs from anywhere, or no
    /// module says where from. Every result is kept under its key alone.
    Nothing,
    /// The state it was in, from an answer that was checked — or the last such
    /// answer, when this build's question was not answered.
    State([u8; 32]),
    /// Asked, and no state is known, now or from before.
    Unknown,
}

/// The last checked answer about an outside, kept for a build that cannot ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remembered {
    /// The state it was in.
    pub state: [u8; 32],
    /// Each release file as it was verified: what the state is the digest
    /// of, and the date of the release's own suite's among them, the moment
    /// a build from that state stamps (Q-277).
    pub releases: Vec<crate::upstream::ReleaseFile>,
    /// When that was the answer.
    pub since: std::time::SystemTime,
    /// The package indexes the answer named, so that a build that cannot ask
    /// still reads what was kept of them: each package's checksum and the
    /// names it installs (Q-084, Q-090). None in an answer
    /// kept before they were.
    pub indexes: Vec<crate::index::Index>,
}

/// Why the store did not serve a recipe's result ([`Cache::recipe_result`]),
/// which the build then made: what its record says of each result it built
/// ([`crate::facility::Found`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unserved {
    /// The build keeps no results: it has no store to keep one in.
    Unkept,
    /// The store was not asked: a build told to be fresh, which trusts
    /// nothing atomos made before it ([`Cache::fresh`]).
    Unasked,
    /// The store holds nothing under its key.
    Absent,
    /// What the store holds under its key does not read: not whole, not
    /// under its seal, or no layer -- or the store could not mark it used,
    /// which it serves nothing unmarked.
    Unreadable,
}

impl std::fmt::Display for Unserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unkept => "the build keeps no results",
            Self::Unasked => "--fresh: the store was not asked",
            Self::Absent => "the store held nothing under its key",
            Self::Unreadable => "what the store held under its key did not read",
        })
    }
}

/// A count of the compressed blocks the store did not take.
const UNKEPT: Message = Message::counted(
    "%s compressed block could not be kept",
    "%s compressed blocks could not be kept",
);

/// Why the cache did not keep something. Never fatal: a build that could not
/// write a result down still has it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store refused the entry; said with every cause under it.
    #[error("{}", atomos_error::said(why))]
    Unkept {
        /// What the store said.
        why: atomos_cache::Error,
    },
    /// A step's result depends on the state of the archive, which the build
    /// could not learn: kept under its key alone it would be served on
    /// another state.
    #[error("it depends on the state of the archive, which this build could not learn (Q-079)")]
    Unstated,
    /// A note of the run's steps that could not be written
    /// (D-20261229-1656): the step's result is the build's all the same.
    #[error(
        "the run's note of it in {path} could not be written, so the run counts one step short \
         (D-20261229-1656): {}",
        atomos_error::said(why)
    )]
    Unnoted {
        /// The run's folder.
        path: String,
        /// What writing it said.
        why: std::io::Error,
    },
    /// Compressed blocks the store did not take.
    #[error(
        "{}, so the next build compresses them again",
        UNKEPT.english_counted(*.count as u64)
    )]
    BlocksUnkept {
        /// How many.
        count: usize,
    },
    /// An index of an answer to remember that is no row of the remembered
    /// answer's table of indexes.
    #[error("the index {path} is no row of a remembered answer: {why}")]
    Unwritable {
        /// The index's path under its release file's directory.
        path: String,
        /// Why it is none.
        why: atomos_tsv::Unwritable,
    },
}

/// What a file the cache keeps is held to, and the name it is kept under:
/// a digest of its bytes ([`Digest`]), or a lock's pin of another kind
/// ([`atomos_ecosystem::Integrity`], Go's `h1:` among them) -- one way a
/// file comes into a build, however it is pinned (Q-307).
pub trait Held: std::fmt::Display {
    /// The name the file is kept under: hexadecimal, and one name for the
    /// files of one pin alone.
    fn key(&self) -> String;

    /// Whether `bytes` are the file it pins.
    fn holds(&self, bytes: &[u8]) -> bool;
}

impl Held for Digest {
    /// Its sixty-four hexadecimal digits, without the algorithm.
    fn key(&self) -> String {
        self.encoded().to_owned()
    }

    fn holds(&self, bytes: &[u8]) -> bool {
        self.names(bytes)
    }
}

impl Held for atomos_ecosystem::Integrity {
    /// A SHA-256's or a SHA-512's hexadecimal digits, as the digest of the
    /// same bytes is kept under, so that one file is kept once however it
    /// was pinned; Go's `h1:` followed by a byte that says what it is over
    /// -- `01` a module's zip, `02` its `go.mod` --, a name of 66 digits,
    /// which no digest's of 64 or 128 is, beginning as the hash does, so
    /// that the store spreads it over its folders as it spreads a digest.
    fn key(&self) -> String {
        match self {
            Self::Sha256(_) | Self::Sha512(_) => self.hexadecimal(),
            Self::GoZip(_) => format!("{}01", self.hexadecimal()),
            Self::GoMod(_) => format!("{}02", self.hexadecimal()),
        }
    }

    fn holds(&self, bytes: &[u8]) -> bool {
        atomos_ecosystem::Integrity::holds(self, bytes)
    }
}

/// A download, had ([`Cache::download`]).
#[derive(Debug)]
pub struct Downloaded {
    /// The file, held to its digest.
    pub bytes: Vec<u8>,
    /// Why it was fetched and not kept, where it was: the next build
    /// fetches it again, which the build says.
    pub unkept: Option<Error>,
}

impl Downloaded {
    /// Its bytes, fetched from `url`: said, where they were not kept, as
    /// fetched again next time (`fetched-not-kept`) -- the one place the
    /// build says so of a file its cache fetched.
    #[must_use]
    pub fn said(self, url: &str) -> Vec<u8> {
        if let Some(error) = self.unkept {
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::FETCHED_NOT_KEPT,
                "{url}: not kept, so fetched again next time: {}",
                atomos_error::said(&error)
            );
        }
        self.bytes
    }
}

/// Why a download could not be had ([`Cache::download`]).
#[derive(Debug)]
pub enum Undownloaded<E> {
    /// It could not be fetched: what the fetch said.
    Unfetched(E),
    /// What was fetched is not the file named: its length and its SHA-256,
    /// in lower-case hexadecimal.
    Mismatched {
        /// How many bytes came.
        length: u64,
        /// Their SHA-256.
        sha256: String,
    },
}

/// What happened to one step's result on the way into the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unstored {
    /// Which step's result could not be kept.
    pub summary: String,
    /// What the cache said.
    pub why: String,
}

impl Cache {
    /// A build that uses no cache.
    #[must_use]
    pub fn none() -> Self {
        Self {
            steps: None,
            blobs: None,
            recipes: None,
            recipes_served_only: false,
            run: None,
            sources: None,
            outputs: None,
            counted: Arc::default(),
            beyond: Beyond::Nothing,
            serves: false,
            usage: Usage::new(),
            lease: None,
        }
    }

    /// A build that uses the cache at a directory: its lease taken before
    /// anything is read ([`atomos_cache::lease`]), every entry it reads or
    /// keeps noted ([`Cache::used`]).
    ///
    /// # Errors
    ///
    /// [`atomos_cache::Error`] if the directory cannot be used. That is
    /// reported rather than turned into "no cache", because a build that
    /// silently caches nothing looks exactly like one that is slow for a
    /// reason nobody can see.
    pub fn at(root: impl Into<std::path::PathBuf>) -> Result<Self, atomos_cache::Error> {
        Self::opened(&root.into(), None)
    }

    /// The same, for a build whose root will be anchored at `anchor` -- the
    /// record it writes: what the root of that anchor reaches is held for
    /// it while it runs, as what it is likely to ask for.
    ///
    /// # Errors
    ///
    /// As [`Self::at`].
    pub fn anchored(
        root: impl Into<std::path::PathBuf>,
        anchor: &Anchor,
    ) -> Result<Self, atomos_cache::Error> {
        Self::opened(&root.into(), Some(anchor))
    }

    /// [`Self::at`] and [`Self::anchored`], the anchor where there is one.
    fn opened(
        root: &std::path::Path,
        anchor: Option<&Anchor>,
    ) -> Result<Self, atomos_cache::Error> {
        let lease = Lease::taken(root, anchor, None)?;
        let usage = Usage::new();
        let store = |place: &str| Store::noted(root.join(place), &usage, place);
        Ok(Self {
            steps: Some(store(STEPS)?),
            blobs: Some(store(BLOBS)?),
            recipes: Some(store(RECIPES)?),
            recipes_served_only: root.join(RECIPES_SERVED_ONLY).exists(),
            run: RunSteps::named(root)?,
            sources: Some(store(SOURCES)?),
            outputs: Some(store(OUTPUTS)?),
            counted: Arc::default(),
            beyond: Beyond::Nothing,
            serves: true,
            usage: usage.clone(),
            lease: Some(Arc::new(lease)),
        })
    }

    /// The cache at a directory, for a build told to be fresh: it runs every
    /// step again and nothing more (Q-307). Everything it produces is kept,
    /// and nothing a build made is handed out -- no step's result, no
    /// recipe's, no table read from an index, no remembered answer about the
    /// archive: what atomos made is held only to a seal of atomos's own,
    /// which is what a fresh build distrusts. A download still comes from
    /// the cache ([`Cache::download`]): it is held to the digest its signed
    /// list names on every read, fresh or not, and fetched again where it
    /// does not hold. A fresh build does not stop storing, so the build
    /// after it is warm again.
    #[must_use]
    pub fn fresh(self) -> Self {
        Self {
            serves: false,
            ..self
        }
    }

    /// Every entry the build has read or kept so far, in any of the cache's
    /// places: what its root reaches.
    #[must_use]
    pub fn used(&self) -> BTreeSet<Reference> {
        self.usage.used()
    }

    /// Where what a build takes from Debian's package pool is noted
    /// ([`crate::run::Supplies::usage`]).
    #[must_use]
    pub fn usage(&self) -> &Usage {
        &self.usage
    }

    /// Whether it holds a lease, as a cache at a directory does.
    #[must_use]
    pub fn leased(&self) -> bool {
        self.lease.is_some()
    }

    /// The same cache, for a build whose steps from the first one that installs
    /// packages depend on the state of the archive (Q-079).
    ///
    /// `None` when that state is not known, now or from an earlier answer:
    /// those steps then neither come from the cache nor go into it, because a
    /// result kept without its state would be served whatever the state became.
    /// Steps before the first one that installs are not affected either way —
    /// their results do not depend on the archive.
    #[must_use]
    pub fn beyond(&self, state: Option<[u8; 32]>) -> Self {
        Self {
            beyond: state.map_or(Beyond::Unknown, Beyond::State),
            ..self.clone()
        }
    }

    /// The name a step's result is kept under, or `None` if it may not be kept
    /// or served at all.
    ///
    /// `past_packages` is whether this step is the first one that installs
    /// packages or comes after it — the chain of keys means everything after a
    /// step that installed different packages is built on a different tree.
    #[must_use]
    pub fn stored_under(&self, key: &Key, past_packages: bool) -> Option<Key> {
        match (past_packages, self.beyond) {
            (false, _) | (true, Beyond::Nothing) => Some(*key),
            (true, Beyond::State(state)) => Some(key.beyond(&state)),
            (true, Beyond::Unknown) => None,
        }
    }

    /// Whether a result is taken from it: not for a build told to be fresh,
    /// nor one with no cache.
    #[must_use]
    pub fn serves(&self) -> bool {
        self.serves
    }

    /// The last checked answer about an outside, if there was one.
    ///
    /// A miss for anything that is not a whole, sealed record, like every other
    /// entry; and nothing at all for a build with no cache.
    #[must_use]
    pub fn remembered(&self, source: &str) -> Option<Remembered> {
        if !self.serves {
            return None;
        }
        let under = remembered_under(source);
        let bytes = self.steps.as_ref()?.get(&under).ok()??;
        let record = opened(&under, &bytes)?;
        let (state, rest) = record.split_at_checked(NOTED)?;
        let (seconds, rest) = rest.split_at_checked(8)?;
        let (length, rest) = rest.split_at_checked(8)?;
        let length = usize::try_from(u64::from_le_bytes(length.try_into().ok()?)).ok()?;
        let (releases, indexes) = rest.split_at_checked(length)?;
        let seconds = u64::from_le_bytes(seconds.try_into().ok()?);
        Some(Remembered {
            state: state.try_into().ok()?,
            releases: atomos_json::from_slice(releases).ok()?,
            // Checked, like every other part of a record: a time past what the
            // clock can hold is a record nobody wrote, and a miss.
            since: std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))?,
            indexes: std::str::from_utf8(indexes)
                .ok()?
                .lines()
                .map(crate::index::Index::from_line)
                .collect::<Option<_>>()?,
        })
    }

    /// Keep a checked answer about an outside, for a later build that cannot
    /// ask.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal: the build that has the answer
    /// in hand does not need it kept.
    pub fn remember(&self, source: &str, answer: &Remembered) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let seconds = answer
            .since
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        // Release files are strings and numbers: nothing in them can fail to
        // serialise.
        let releases = atomos_json::to_vec(&answer.releases).unwrap_or_default();
        let mut record = answer.state.to_vec();
        record.extend_from_slice(&seconds.to_le_bytes());
        record.extend_from_slice(&(releases.len() as u64).to_le_bytes());
        record.extend_from_slice(&releases);
        for index in &answer.indexes {
            let line = index.line().map_err(|why| Error::Unwritable {
                path: index.path.clone(),
                why,
            })?;
            record.extend_from_slice(line.as_bytes());
            record.push(b'\n');
        }
        let under = remembered_under(source);
        kept_in(store, &under, &sealed(&under, &record))
    }

    /// The mirror this build machine's last race chose for the archive
    /// `archive` ([`crate::mirror::race`]), where one is kept.
    #[must_use]
    pub fn mirror(&self, archive: &str) -> Option<crate::mirror::race::Kept> {
        if !self.serves {
            return None;
        }
        let under = mirror_under(archive);
        let bytes = self.steps.as_ref()?.get(&under).ok()??;
        atomos_json::from_slice(opened(&under, &bytes)?).ok()
    }

    /// Keep the mirror a race chose for the archive `archive`.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal: the next build races again,
    /// as it would have.
    pub fn remember_mirror(
        &self,
        archive: &str,
        kept: &crate::mirror::race::Kept,
    ) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let under = mirror_under(archive);
        // A record of strings and numbers: nothing in it can fail to
        // serialise.
        let record = atomos_json::to_vec(kept).unwrap_or_default();
        kept_in(store, &under, &sealed(&under, &record))
    }

    /// Where a registry last handed out tokens for a repository, for the next
    /// conversation to ask first ([`atomos_oci::client::Client::tokens_from`]).
    ///
    /// An address the registry gives anybody who asks, not a token: a wrong
    /// one costs the conversation the round trip it was kept to save, and
    /// nothing else.
    #[must_use]
    pub fn token_source(&self, registry: &str, repository: &str) -> Option<String> {
        if !self.serves {
            return None;
        }
        let under = token_source_under(registry, repository);
        let bytes = self.steps.as_ref()?.get(&under).ok()??;
        String::from_utf8(opened(&under, &bytes)?.to_vec()).ok()
    }

    /// Keep where a registry handed out tokens for a repository.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal: the next build asks the
    /// registry where, as it would have.
    pub fn remember_token_source(
        &self,
        registry: &str,
        repository: &str,
        address: &str,
    ) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let under = token_source_under(registry, repository);
        kept_in(store, &under, &sealed(&under, address.as_bytes()))
    }

    /// Where a step's result is kept: its key, by the code that ran it --
    /// which lays the root from nothing, so that nothing else stands under a
    /// step (Q-375; until then, a base image's digest did, Q-078).
    fn address(key: &Key) -> String {
        named(
            "atomos step from nothing",
            &[&crate::epoch::STEPS, key.bytes()],
        )
    }

    /// Put a step's stored result into the image, if there is one.
    ///
    /// Answers what the step's module wrote itself, as the layer marks it --
    /// the step then does not have to run, and is recorded as it would have
    /// been running -- and `None` when there was nothing to put back. What it
    /// put back is recorded in the image as every change is, for the build to
    /// take as the step's ([`atomos_modulekit::rootfs::Record`]).
    ///
    /// # Errors
    ///
    /// [`layer::Error::Midway`]: the layer read back whole and the image could
    /// not take it, so the image is changed part of the way. Every other way a
    /// stored result can be unusable is a miss, and leaves the image as it was.
    pub fn restore(
        &self,
        key: &Key,
        image: &mut Rootfs,
    ) -> Result<Option<BTreeSet<String>>, layer::Error> {
        let (Some(store), true) = (&self.steps, self.serves) else {
            return Ok(None);
        };
        let address = Self::address(key);
        if let Some(by_module) = self.restored_from(store, &address, image)? {
            return Ok(Some(by_module));
        }
        // Then the run's share, where the cache names one: what another
        // test of the run kept under the same key (D-20261229-1656).
        let Some(run) = self.shared() else {
            return Ok(None);
        };
        self.restored_from(&run.steps, &address, image)
    }

    /// Note in the run's share that this build was served the step under
    /// `key` from it ([`SERVED`]): a step [`Cache::restore`] put back that
    /// the cache's own store does not hold -- which, with a share named,
    /// keeps nothing ([`Cache::keep`]). Nothing for a cache that names no
    /// share.
    ///
    /// # Errors
    ///
    /// The note could not be written: never fatal, said with the build's
    /// other warnings, as the run's count is one short.
    pub fn served_in_the_run(&self, key: &Key) -> Result<(), Error> {
        let (Some(store), Some(run)) = (&self.steps, self.shared()) else {
            return Ok(());
        };
        let address = Self::address(key);
        if store.holds(&address) {
            return Ok(());
        }
        run.noted(SERVED, &address)
    }

    /// [`Cache::restore`] from `store`, the entry at `address`.
    fn restored_from(
        &self,
        store: &Store,
        address: &str,
        image: &mut Rootfs,
    ) -> Result<Option<BTreeSet<String>>, layer::Error> {
        let Ok(Some(bytes)) = store.get(address) else {
            return Ok(None);
        };
        let Some(layer) = opened(address, &bytes) else {
            return Ok(None);
        };
        let by_module = match layer::apply(image, layer) {
            Ok(by_module) => by_module,
            Err(midway @ layer::Error::Midway { .. }) => return Err(midway),
            // Read before anything was put back: a miss like any other.
            Err(_) => return Ok(None),
        };
        // What the step used when it ran is used again, though it does not
        // run: its closure stays reached ([`atomos_cache::usage`]). Gone or
        // unreadable, it is nothing worse than an entry that may go.
        let references = references_under(address);
        if let Ok(Some(bytes)) = store.get(&references)
            && let Some(listed) = opened(&references, &bytes)
            && let Ok(listed) = std::str::from_utf8(listed)
            && let Ok(listed) = atomos_cache::usage::read(listed)
        {
            self.usage.note_all(listed);
        }
        Ok(Some(by_module))
    }

    /// Whether a step's result is kept under `key` and would be served:
    /// what tells, before the steps run, which of them will run -- and so
    /// whose packages a build fetches ahead ([`crate::run::first_to_run`]). A
    /// result that is there and turns out unusable when it is restored is a
    /// step that runs all the same, and fetches what it then needs.
    #[must_use]
    pub fn holds(&self, key: &Key) -> bool {
        let (Some(store), true) = (&self.steps, self.serves) else {
            return false;
        };
        let address = Self::address(key);
        store.holds(&address) || self.shared().is_some_and(|run| run.steps.holds(&address))
    }

    /// The run's share this cache names, where it names one rather than a
    /// comparison ([`STEPS_SHARED`]).
    fn shared(&self) -> Option<&RunSteps> {
        self.run.as_ref().filter(|run| run.way == Way::Shared)
    }

    /// Where a step's result is kept: in the run's share, where the cache
    /// names one -- the one copy every test of the run is served -- and in
    /// the cache's own step store otherwise.
    fn results(&self) -> Option<&Store> {
        self.shared().map(|run| &run.steps).or(self.steps.as_ref())
    }

    /// Keep what a step did, so the next build does not have to do it: the
    /// one way a step's result is kept.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report, and what the run's
    /// store said where it could not take a note or the result. Never fatal:
    /// a build that produced an image and could not write it down still
    /// produced the image.
    ///
    /// `references` is what the step used while it ran -- a recipe's
    /// result, a blob, Debian's packages: kept beside the result, and noted
    /// again whenever it is served ([`Cache::restore`]), so that what it was
    /// made of stays as long as it does.
    ///
    /// Kept in the run's share where the cache names one ([`STEPS_SHARED`]),
    /// and in its own step store otherwise. Where the cache names a run of
    /// tests this build is one of (D-20261229-1656), the run notes the step:
    /// in a share, that it ran; in a comparison, that it ran, and its result
    /// held to the one the run kept first under the key -- one that differs
    /// is written down in the run's [`DIFFERENCES`], naming the step by its
    /// summary and module (`step`), both builds and both digests, and the
    /// paths whose entries differ, and one alike noted in [`ALIKE`].
    pub fn keep(
        &self,
        key: &Key,
        image: &Rootfs,
        ((changed, by_module), references): (
            (&BTreeSet<String>, &BTreeSet<String>),
            &BTreeSet<Reference>,
        ),
        step: (&str, &str),
    ) -> Result<(), Error> {
        let Some(store) = self.results() else {
            return Ok(());
        };
        let address = Self::address(key);
        let entry = sealed_layer(&address, image, changed, by_module);
        kept_in(store, &address, &entry)?;
        // Most steps use nothing beside the tree: no entry for them.
        if !references.is_empty() {
            let under = references_under(&address);
            let listed = atomos_cache::usage::written(references);
            kept_in(store, &under, &sealed(&under, listed.as_bytes()))?;
        }
        let Some(run) = &self.run else {
            return Ok(());
        };
        match run.way {
            Way::Shared => run.noted(RAN, &address),
            Way::Compared => {
                // Both written whatever the other's fate: a run's count of
                // what ran and of what it compared then disagree where one
                // could not be, and the guard says so.
                let compared = run.compared(&address, &entry, step);
                run.noted(RAN, &address).and(compared)
            }
        }
    }

    /// The step's key `key` held in the run's share for this build, from
    /// before its result is looked for until the next step's key is held,
    /// or the result is found there ([`atomos_cache::Store::making`], as a
    /// recipe's key is held): a test
    /// that needs a key another test of the run holds waits, and finds the
    /// result kept when its turn comes -- so that a step the run's tests
    /// need at once runs once ([`crate::run::watched`]). None for a cache
    /// that names no share, a build that serves nothing, or where the key
    /// cannot be held, which is said and only costs the step a second run.
    #[must_use]
    pub fn step_making(&self, key: &Key) -> Option<atomos_cache::arriving::Lock> {
        let run = self.shared().filter(|_| self.serves)?;
        let waiting = || {
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::STEP_AWAITED,
                "the step {key}: another test of the run holds it; waiting for it"
            );
        };
        match run.steps.making(&Self::address(key), waiting) {
            Ok(held) => Some(held),
            Err(error) => {
                atomos_journal::event!(
                    Info,
                    &atomos_journal::message::build::STEP_NOT_HELD,
                    "the step {key}: not held, so another test of the run may run it too: {}",
                    atomos_error::said(&error)
                );
                None
            }
        }
    }

    /// A scope noting what is used from now until it ends: what a step
    /// that runs uses, for [`Cache::keep`] -- through the cache its handle
    /// is given to ([`Cache::noting_through`]), and through nothing else.
    #[must_use]
    pub fn scope(&self) -> atomos_cache::usage::Scope {
        self.usage.scope()
    }

    /// The same cache, every store of it noting what it serves and keeps
    /// through `usage` from now on: a scope's handle, for the one piece of
    /// work whose scope it is ([`atomos_cache::usage`]), so that two steps
    /// running at once never note into each other's.
    #[must_use]
    pub fn noting_through(&self, usage: &Usage) -> Self {
        let through =
            |store: &Option<Store>| store.as_ref().map(|store| store.noting_through(usage));
        Self {
            steps: through(&self.steps),
            blobs: through(&self.blobs),
            recipes: through(&self.recipes),
            sources: through(&self.sources),
            outputs: through(&self.outputs),
            usage: usage.clone(),
            ..self.clone()
        }
    }

    /// What was read of a package index before, by the index's SHA-256, if
    /// it is still here and still what was kept (Q-084).
    #[must_use]
    pub fn index_table(&self, sha256: &str) -> Option<Vec<u8>> {
        if !self.serves {
            return None;
        }
        let under = index_key(sha256);
        let bytes = self.steps.as_ref()?.get(&under).ok()??;
        opened(&under, &bytes).map(<[u8]>::to_vec)
    }

    /// Keep what was read of a package index, so that the next build need not
    /// fetch and unpack it again.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal, like every other write to it.
    pub fn keep_index_table(&self, sha256: &str, table: &[u8]) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let under = index_key(sha256);
        kept_in(store, &under, &sealed(&under, table))
    }

    /// The container images' layout kept under `key`
    /// ([`crate::containers`]), if a build kept it and it still matches the
    /// hash noted for it: none for a build that serves nothing.
    #[must_use]
    pub fn containers(&self, key: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.serves {
            return None;
        }
        let under = containers_key(key);
        let bytes = self.steps.as_ref()?.get(&under).ok()??;
        opened(&under, &bytes).map(<[u8]>::to_vec)
    }

    /// Each of `references` noted, so that the build's root reaches it, and
    /// marked used now where it is an entry of one of this cache's stores
    /// and still there -- so that a cap, which takes what was used longest
    /// ago first, does not take what a result served now is made of before
    /// the result ([`atomos_cache::Store::mark_used`]). One that cannot be
    /// marked is one of another account's, in a store shared with this
    /// build, and costs at most its making again.
    fn marks_all_used(&self, references: BTreeSet<Reference>) {
        let stores = [
            (BLOBS, &self.blobs),
            (RECIPES, &self.recipes),
            (SOURCES, &self.sources),
            (STEPS, &self.steps),
        ];
        for reference in &references {
            if let Some(store) = stores
                .iter()
                .find(|(place, _)| reference.place == *place)
                .and_then(|(_, store)| store.as_ref())
            {
                let _ = store.mark_used(&reference.name);
            }
        }
        self.usage.note_all(references);
    }

    /// Keep the container images' layout `archive` under `key`, so that the
    /// next build of the same images packs nothing.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal, like every other write to it.
    pub fn keep_containers(&self, key: &[u8; 32], archive: &[u8]) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let under = containers_key(key);
        kept_in(store, &under, &sealed(&under, archive))
    }

    /// What a recipe built under `key` ([`crate::facility`]), if a build
    /// kept it: the key is the recipe's own, the hash of everything its
    /// result depends on. What the recipe kept while it was built -- the
    /// files its result names by their hashes -- is used again with it, as
    /// a step's references are ([`Cache::restore`]): they stay as long as
    /// the result does.
    ///
    /// # Errors
    ///
    /// Why it is not served ([`Unserved`]): never a failure, a recipe the
    /// store does not serve is built.
    pub fn recipe_result(&self, key: &[u8; 32]) -> Result<Vec<u8>, Unserved> {
        let store = self.recipes.as_ref().ok_or(Unserved::Unkept)?;
        if !self.serves {
            return Err(Unserved::Unasked);
        }
        let under = recipe_key(key);
        let result = match store.answered(&under) {
            Ok(atomos_cache::Answer::Whole(bytes)) => opened(&under, &bytes)
                .map(<[u8]>::to_vec)
                .ok_or(Unserved::Unreadable),
            Ok(atomos_cache::Answer::Absent) => Err(Unserved::Absent),
            Ok(atomos_cache::Answer::Unreadable) | Err(_) => Err(Unserved::Unreadable),
        }?;
        // Gone or unreadable, what the recipe kept is nothing worse than an
        // entry that may go: a file of it the store lost is made again by
        // the one who asks ([`atomos_modulekit::facility::Facility::file`]).
        let references = recipe_references(key);
        if let Some(steps) = &self.steps
            && let Ok(Some(bytes)) = steps.get(&references)
            && let Some(listed) = opened(&references, &bytes)
            && let Ok(listed) = std::str::from_utf8(listed)
            && let Ok(listed) = atomos_cache::usage::read(listed)
        {
            self.marks_all_used(listed);
        }
        Ok(result)
    }

    /// Whether the recipes' store serves and never keeps
    /// ([`RECIPES_SERVED_ONLY`]): a recipe it does not hold is refused,
    /// never built ([`crate::facility::recipe`]).
    #[must_use]
    pub const fn recipes_served_only(&self) -> bool {
        self.recipes_served_only
    }

    /// The recipe's key `key` held for this build while it looks for, builds
    /// and keeps its result ([`atomos_cache::Store::making`]): a build that
    /// asks for a key another holds waits, and finds the result kept when
    /// its turn comes, so that two builds at once build a recipe once. None
    /// for a build that serves nothing from the cache -- it builds every
    /// recipe anyway -- for one whose recipes are served only, which builds
    /// none, or where the key cannot be held, which is said and only costs
    /// a build twice.
    #[must_use]
    pub fn recipe_making(&self, key: &[u8; 32]) -> Option<atomos_cache::arriving::Lock> {
        if !self.serves || self.recipes_served_only {
            return None;
        }
        let store = self.recipes.as_ref()?;
        let named = atomos_hexadecimal::encode(key);
        let waiting = || {
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::RECIPE_AWAITED,
                "the recipe {named}: another build makes it; waiting for its result"
            );
        };
        match store.making(&recipe_key(key), waiting) {
            Ok(held) => Some(held),
            Err(error) => {
                atomos_journal::event!(
                    Info,
                    &atomos_journal::message::build::RECIPE_NOT_HELD,
                    "the recipe {named}: not held, so another build may make it too: {}",
                    atomos_error::said(&error)
                );
                None
            }
        }
    }

    /// Keep what a recipe built under `key`, so that the next build with the
    /// same inputs builds nothing. Two builds that keep the same key at once
    /// leave one whole entry: each is written aside and renamed into place,
    /// and what is read is checked against its seal.
    ///
    /// `references` is what the recipe used and kept while it was built --
    /// its source, the files its result names by their hashes: kept first,
    /// in the store of steps beside what each step used, and noted again
    /// whenever the result is served ([`Cache::recipe_result`]), so that
    /// what it was made of stays as long as it does. The recipes' store
    /// holds results alone, which the recipes job keeps for the acceptance
    /// tests (`atomos_ci::recipes`).
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal, like every other write to it.
    pub fn keep_recipe_result(
        &self,
        key: &[u8; 32],
        result: &[u8],
        references: &BTreeSet<Reference>,
    ) -> Result<(), Error> {
        let Some(store) = self.recipes.as_ref().filter(|_| !self.recipes_served_only) else {
            return Ok(());
        };
        if let Some(steps) = &self.steps
            && !references.is_empty()
        {
            // Not kept, they cost at most the making again of what a
            // collection took: the result is kept all the same.
            let under = recipe_references(key);
            let listed = atomos_cache::usage::written(references);
            if let Err(error) = kept_in(steps, &under, &sealed(&under, listed.as_bytes())) {
                atomos_journal::event!(
                    Info,
                    &atomos_journal::message::build::RECIPE_REFERENCES_NOT_KEPT,
                    "what the recipe {} was made of: not kept, so a collection may take it \
                     before its result: {}",
                    atomos_hexadecimal::encode(key),
                    atomos_error::said(&error)
                );
            }
        }
        let under = recipe_key(key);
        kept_in(store, &under, &sealed(&under, result))
    }

    /// The file a download of `digest` is, from the store `kept` names --
    /// the blob store, or the source store for a recipe's pinned source --
    /// where it is kept and holds, or fetched by `fetch` and kept there: the
    /// one way a file of
    /// a known digest comes into a build -- a Debian index, a pinned
    /// download, a recipe's source, a toolchain's
    /// part, a registry's blob (Q-307). Held to `digest`, and to `length`
    /// where what names it gives one, on every read and on its way in,
    /// whether the build is fresh or not: a download is checked against the
    /// list that names it, not trusted as what atomos made. A kept file that
    /// does not hold is taken away and fetched again; one fetched that does
    /// not hold is refused and not kept.
    ///
    /// Not kept is no failure: the bytes are this build's either way, and
    /// [`Downloaded::unkept`] says why, for the build to say.
    ///
    /// # Errors
    ///
    /// [`Undownloaded::Unfetched`] with what `fetch` said;
    /// [`Undownloaded::Mismatched`] where what it brought is not the file.
    pub fn download<E>(
        &self,
        kept: Retention,
        digest: &impl Held,
        length: Option<u64>,
        fetch: impl FnOnce() -> Result<Vec<u8>, E>,
    ) -> Result<Downloaded, Undownloaded<E>> {
        if let Some(bytes) = self.kept_file(kept, digest, length) {
            atomos_journal::event!(
                Debug,
                &atomos_journal::message::build::STORED_FILE_READ,
                "{digest}: from the store"
            );
            return Ok(Downloaded {
                bytes,
                unkept: None,
            });
        }
        let bytes = fetch().map_err(Undownloaded::Unfetched)?;
        if !of_length(length, &bytes) || !digest.holds(&bytes) {
            return Err(Undownloaded::Mismatched {
                length: bytes.len() as u64,
                sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
            });
        }
        let unkept = self.keep_file(kept, digest, &bytes).err();
        atomos_journal::event!(
            Debug,
            &atomos_journal::message::build::STORED_FILE_FETCHED,
            "{digest}: fetched, {} bytes, {}",
            bytes.len(),
            if unkept.is_none() { "kept" } else { "not kept" }
        );
        Ok(Downloaded { bytes, unkept })
    }

    /// A download the build is made of marked used, and noted, without
    /// being read -- the index a table kept in the cache was read from: what
    /// the build's root
    /// reaches, so that it stays while the build's record does, goes no
    /// sooner under a cap than what the build read, and a fresh build finds
    /// it there ([`atomos_cache::Store::mark_used`]). A download not kept is
    /// nothing to mark. One that cannot be marked is one of another account,
    /// in a cache the build's lease was refused on before ([`atomos_cache::suited`]),
    /// and costs at most a fetch: what the build read of it is in hand, as
    /// a read of the step store's that cannot be marked is a miss.
    pub fn marks_used(&self, digest: &Digest) {
        if let Some(store) = &self.blobs {
            let _ = store.mark_used(&digest.key());
        }
    }

    /// Whether the build keeps a blob store: one that keeps a file under its
    /// hash for the next build ([`Cache::keep_blob`]) -- not a build that
    /// keeps no cache ([`Cache::none`]).
    #[must_use]
    pub const fn keeps_blobs(&self) -> bool {
        self.blobs.is_some()
    }

    /// What the blob store holds under `digest`, of `length` where one is
    /// given, if it is there and holds ([`Cache::kept_file`]).
    #[must_use]
    pub fn blob(&self, digest: &Digest, length: Option<u64>) -> Option<Vec<u8>> {
        self.kept_file(Retention::Collected, digest, length)
    }

    /// What the store `kept` names holds under `digest`, of `length` where
    /// one is given, if it is there and holds -- fresh or not; one that does
    /// not is taken away ([`atomos_cache::Store::held`]). A file is addressed by
    /// the digest of its contents, so an entry cannot go stale, but it can
    /// be damaged: hashing a few hundred megabytes costs a fraction of
    /// fetching them again, and an unverified layer is arbitrary code in
    /// the image.
    #[must_use]
    pub fn kept_file(
        &self,
        kept: Retention,
        digest: &impl Held,
        length: Option<u64>,
    ) -> Option<Vec<u8>> {
        // A file that is not what its digest names is broken and taken
        // away; one that is, of another length than asked, is a miss and
        // stays: it is the file, and the list that asked is what is wrong.
        // One that cannot be marked used is a miss, as [`Cache::download`]
        // fetches it again: never served unmarked (decision 0091).
        self.kept(kept)?
            .held(&digest.key(), |bytes| digest.holds(bytes))
            .ok()
            .flatten()
            .filter(|bytes| of_length(length, bytes))
    }

    /// Where a file of `digest` -- a pinned download, a recipe's source --
    /// arrives while it is fetched, to be kept as `kept` says once it is
    /// whole ([`atomos_cache::Store::arriving`]): none for a build that
    /// keeps no cache.
    #[must_use]
    pub fn arriving(&self, kept: Retention, digest: &Digest) -> Option<std::path::PathBuf> {
        self.kept(kept)?.arriving(&digest.key()).ok()
    }

    /// Keep a file of a known hash as `kept` says: a pinned download in the
    /// blob store, a recipe's source in the source store.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report.
    pub fn keep_file(
        &self,
        kept: Retention,
        digest: &impl Held,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let Some(store) = self.kept(kept) else {
            return Ok(());
        };
        kept_in(store, &digest.key(), bytes)
    }

    /// The store `kept` names, if the build keeps a cache.
    fn kept(&self, kept: Retention) -> Option<&Store> {
        match kept {
            Retention::Collected => self.blobs.as_ref(),
            Retention::Retained => self.sources.as_ref(),
        }
    }

    /// Keep a download under its digest, so the next build need not fetch
    /// it: what the store serves is held to that digest on every read
    /// ([`Cache::blob`]), whoever kept it.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report.
    pub fn keep_blob(&self, digest: &Digest, bytes: &[u8]) -> Result<(), Error> {
        self.keep_file(Retention::Collected, digest, bytes)
    }

    /// The download the blob store holds under `digest`, as a reader of it
    /// that reads no more than it is asked for, if it is there: an archive
    /// a step takes one file of, read from the file and never whole
    /// ([`crate::download::Fetching::entry`]). Held to nothing here -- its
    /// reader holds it to its pin before it reads an entry of it -- but
    /// marked used, as every read of the store's is.
    #[must_use]
    pub fn blob_reader(&self, digest: &Digest) -> Option<atomos_cache::Payload> {
        self.blobs.as_ref()?.reader(&digest.key()).ok().flatten()
    }

    /// Keep what `read` yields, the download `digest` names, in the blob
    /// store, streamed into its entry: an archive too large to be read
    /// whole, arrived from where it is published.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report: one that cannot be
    /// written, or read from `read`.
    pub fn keep_blob_from(
        &self,
        digest: &Digest,
        read: &mut dyn std::io::Read,
    ) -> Result<(), Error> {
        let Some(store) = &self.blobs else {
            return Ok(());
        };
        let mut writing = store.writing().map_err(|why| Error::Unkept { why })?;
        std::io::copy(read, &mut writing).map_err(|source| Error::Unkept {
            why: atomos_cache::Error::Unusable {
                path: store.path().display().to_string(),
                source,
            },
        })?;
        writing
            .keep(&digest.key())
            .map_err(|why| Error::Unkept { why })
    }

    /// The archive of a tree kept by its `content` -- atomos's canonical
    /// SHA-256 of what it holds ([`crate::content`]) -- in the source store,
    /// if it is there and `holds` takes it: a branch's commit, a tag's
    /// export, which a forge makes anew on each fetch, so that no digest of
    /// its bytes names it. Held on every read, fresh or not, by `holds`,
    /// which reads its content -- what a warm build pays for it; one it does
    /// not take is taken away, and fetched again.
    #[must_use]
    pub fn tree_archive(
        &self,
        content: &[u8; 32],
        holds: impl FnOnce(&[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        self.sources
            .as_ref()?
            .held(&tree_archive_key(content), holds)
            .ok()
            .flatten()
    }

    /// Keep `archive`, a tree's archive whose content is `content`, in the
    /// source store, for good ([`Cache::tree_archive`]): once its content
    /// is held to its pin.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report.
    pub fn keep_tree_archive(&self, content: &[u8; 32], archive: &[u8]) -> Result<(), Error> {
        let Some(store) = &self.sources else {
            return Ok(());
        };
        kept_in(store, &tree_archive_key(content), archive)
    }
}

/// Where the archive of a tree is kept by its content: its own domain and
/// atomos's canonical SHA-256 of the files it holds -- never a file's
/// digest, as a file of the source store is kept by.
fn tree_archive_key(content: &[u8; 32]) -> String {
    named("atomos tree archive by its content", &[content])
}

/// A compressor that remembers what it compressed (Q-028).
///
/// A warm build whose steps all came from the cache packs the same tree it
/// packed last time, and compressing it is most of what that build does —
/// 3.5 of 5.2 seconds for the example. Blocks are compressed one by one and
/// independently, so a block whose bytes are the same compresses to the same
/// bytes: this looks each one up by the hash of what it holds, and compresses
/// only what it has not seen. Which blocks changed nobody has to know — a
/// changed file is a changed block and every other block is found.
///
/// Kept in the step store, as atomos's own derived output (§13), each sealed
/// with its hash like every other entry. The name carries the compressor's
/// description — the library's version and the level — so a block another
/// libzstd made is never mixed into an image this one would have written
/// differently: a warm image is byte for byte the cold one.
pub struct Remembering<'c> {
    inner: &'c dyn Compressor,
    described: String,
    store: Option<&'c Store>,
    serves: bool,
    /// Where the blocks it compressed and the blocks the store served are
    /// counted: the cache's, for the build's record.
    counted: &'c Counted,
    /// Blocks that could not be kept. Counted rather than reported one by one:
    /// a cache that cannot keep a block costs the next build time, not this one
    /// anything.
    unkept: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for Remembering<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Remembering")
            .field("described", &self.described)
            .field("keeps", &self.store.is_some())
            .field("serves", &self.serves)
            .finish_non_exhaustive()
    }
}

impl Compressor for Remembering<'_> {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Uncompressed> {
        let Some(store) = self.store else {
            self.counted.block(Block::Compressed, data.len());
            return self.inner.compress(data);
        };
        let name = named(
            "atomos compressed block",
            &[
                &crate::epoch::BLOCKS,
                self.described.as_bytes(),
                &atomos_cryptography::digest::content(data),
            ],
        );
        if self.serves
            && let Ok(Some(bytes)) = store.get(&name)
            && let Some(block) = opened(&name, &bytes)
        {
            self.counted.block(Block::Served, data.len());
            return Ok(block.to_vec());
        }
        self.counted.block(Block::Compressed, data.len());
        let compressed = self.inner.compress(data)?;
        // Not synced: every block is checked against its hash when it is read.
        if store.put(&name, &sealed(&name, &compressed)).is_err() {
            // Ordering: Relaxed -- a count whose own value is all that is read, by `finish`,
            // which owns it; no other data is published through it.
            self.unkept
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(compressed)
    }

    fn id(&self) -> u16 {
        self.inner.id()
    }
}

impl Remembering<'_> {
    /// Say what could not be kept, now that every block has been offered.
    ///
    /// # Errors
    ///
    /// How many blocks could not be kept, for the build report. Never fatal:
    /// the image was written either way.
    pub fn finish(self) -> Result<(), Error> {
        match self.unkept.into_inner() {
            0 => Ok(()),
            count => Err(Error::BlocksUnkept { count }),
        }
    }
}

impl Cache {
    /// A compressor that finds what it compressed before in this cache, and
    /// keeps what it compresses now (Q-028). With no cache, or for a build
    /// told to be fresh, it finds nothing — and a fresh build still keeps.
    #[must_use]
    pub fn remembering<'c>(
        &'c self,
        inner: &'c dyn Compressor,
        described: String,
    ) -> Remembering<'c> {
        Remembering {
            inner,
            described,
            store: self.steps.as_ref(),
            serves: self.serves,
            counted: &self.counted,
            unkept: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// The same cache, counting what its compressor and its index tables
    /// make and are served from nothing ([`Self::counted`]): a build's own
    /// counts, where machines built at once share one cache.
    #[must_use]
    pub fn counted_afresh(self) -> Self {
        Self {
            counted: Arc::default(),
            ..self
        }
    }

    /// What the output index says the action of `key` made, as this build's
    /// namespace, `local`, reads it ([`Namespace::reads`]): nothing for a
    /// build that keeps no cache or serves nothing -- a build told to be
    /// fresh -- nor
    /// where the entry cannot be marked used, which is never served
    /// unmarked (decision 0091). No base line index holds the release's
    /// entries yet (roadmap M24.7): an entry of the release's is refused,
    /// said, and the action runs.
    #[must_use]
    pub fn output_found(&self, key: &outputs::Key) -> outputs::Found {
        let Some(store) = self.outputs.as_ref().filter(|_| self.serves) else {
            return outputs::Found::Unrecorded;
        };
        Outputs::new(store.clone())
            .found(NAMESPACE, key, None)
            .unwrap_or(outputs::Found::Unrecorded)
    }

    /// `output` offered to the output index as what the action of `key`
    /// made, in this build's namespace: recorded where nothing is, compared
    /// where something is ([`outputs::Outputs::record`]) -- a fresh build's
    /// too, which keeps what it makes. None for a build that keeps no
    /// cache.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report.
    pub fn output_recorded(
        &self,
        key: &outputs::Key,
        output: &outputs::Output,
    ) -> Result<Option<outputs::Recorded>, Error> {
        let Some(store) = &self.outputs else {
            return Ok(None);
        };
        Outputs::new(store.clone())
            .record(NAMESPACE, key, output)
            .map(Some)
            .map_err(|why| Error::Unkept { why })
    }

    /// The bytes of an action's output the blob store keeps under `digest`,
    /// held to it, and `length` of them where the reader knows how many:
    /// none where they are not there whole -- one damaged is taken away
    /// ([`Cache::kept_file`]).
    #[must_use]
    pub fn output_bytes(&self, digest: &ContentDigest, length: Option<u64>) -> Option<Vec<u8>> {
        self.kept_file(Retention::Collected, digest, length)
    }

    /// The action's key `key` held in the output index for this build, from
    /// before its output is looked for until it is recorded
    /// ([`atomos_cache::Store::making`]): a build that would make the same
    /// action at once waits, and finds it recorded when its turn comes --
    /// two machines of a run with one image make it once. None for a build
    /// that keeps no cache or serves nothing, or where the key cannot be
    /// held, which only costs the action a second making.
    #[must_use]
    pub fn output_making(&self, key: &outputs::Key) -> Option<atomos_cache::arriving::Lock> {
        let store = self.outputs.as_ref().filter(|_| self.serves)?;
        let held = atomos_hexadecimal::encode(key.0);
        let waiting = || {
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::IMAGE_ACTION_AWAITED,
                "the action {held}: another build holds it; waiting for it"
            );
        };
        store.making(&held, waiting).ok()
    }

    /// Keep `bytes`, an action's output or a part of one, in the blob store
    /// under `digest`, the SHA-256 of them: reached by the build's root, so
    /// that a collection keeps what the output index names.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report.
    pub fn keep_output_bytes(&self, digest: &ContentDigest, bytes: &[u8]) -> Result<(), Error> {
        self.keep_file(Retention::Collected, digest, bytes)
    }

    /// What this build's compressor and its index tables made and were
    /// served, so far.
    #[must_use]
    pub fn counted(&self) -> &Counted {
        &self.counted
    }
}

impl Held for ContentDigest {
    /// Its sixty-four hexadecimal digits, as a download of the same bytes
    /// is kept under.
    fn key(&self) -> String {
        self.hex()
    }

    fn holds(&self, bytes: &[u8]) -> bool {
        Self::of(bytes) == *self
    }
}

/// Whose word what a build writes into the output index is: a person's
/// own, `local` -- never the release's, which the release job alone writes,
/// on the release machine (`docs/build/cache.md`, "Namespaces, and whom a
/// reader trusts"). No build knows the pull request it is built for until
/// the gate machines' builds say it (01-baseci2), which then write and read
/// `ci/<number>`.
const NAMESPACE: Namespace = Namespace::Local;

/// What became of one block the packing's compressor was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    /// Compressed: the store held no block of its bytes, or served none.
    Compressed,
    /// Served from the store, compressed by a build before.
    Served,
}

/// What a build's compressor and its index tables made and were served,
/// counted as it goes (buildspeed-r40-1): counts that run in every build,
/// so that a change in what the store serves is seen in its record.
#[derive(Debug, Default)]
pub struct Counted {
    /// Blocks compressed, and the bytes they held uncompressed.
    compressed: [std::sync::atomic::AtomicU64; 2],
    /// Blocks served, and the bytes they held uncompressed.
    served: [std::sync::atomic::AtomicU64; 2],
    /// Index tables derived from their indexes, and served.
    tables: [std::sync::atomic::AtomicU64; 2],
}

impl Counted {
    /// One block of `bytes`, `what` became of it.
    pub fn block(&self, what: Block, bytes: usize) {
        let counts = match what {
            Block::Compressed => &self.compressed,
            Block::Served => &self.served,
        };
        // Ordering: Relaxed -- counts whose own values are all that is read,
        // once the packing has ended; no other data is published through them.
        counts[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        counts[1].fetch_add(bytes as u64, std::sync::atomic::Ordering::Relaxed);
    }

    /// One index table, derived from its index where `derived`, and served
    /// by the store where not.
    pub fn table(&self, derived: bool) {
        // Ordering: Relaxed -- a count whose own value is all that is read.
        self.tables[usize::from(!derived)].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The index tables another reading counted, `tables`, taken by this
    /// build: as they were counted where this build read them itself
    /// (`own`), and every one of them served where it took another
    /// machine's reading of the run (decision 0275 point 6).
    pub fn tables_taken(&self, tables: crate::manifest::Tables, own: bool) {
        let (derived, served) = if own {
            (tables.derived, tables.served)
        } else {
            (0, tables.derived + tables.served)
        };
        for (count, taken) in self.tables.iter().zip([derived, served]) {
            // Ordering: Relaxed -- a count whose own value is all that is read.
            count.fetch_add(taken, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The blocks, as the build's record counts them.
    #[must_use]
    pub fn blocks(&self) -> crate::manifest::Blocks {
        let read = |count: &std::sync::atomic::AtomicU64| {
            // Ordering: Relaxed -- a count whose own value is all that is read.
            count.load(std::sync::atomic::Ordering::Relaxed)
        };
        crate::manifest::Blocks {
            compressed: read(&self.compressed[0]),
            compressed_bytes: read(&self.compressed[1]),
            served: read(&self.served[0]),
            served_bytes: read(&self.served[1]),
        }
    }

    /// The index tables, as the build's record counts them.
    #[must_use]
    pub fn tables(&self) -> crate::manifest::Tables {
        let read = |count: &std::sync::atomic::AtomicU64| {
            // Ordering: Relaxed -- a count whose own value is all that is read.
            count.load(std::sync::atomic::Ordering::Relaxed)
        };
        crate::manifest::Tables {
            derived: read(&self.tables[0]),
            served: read(&self.tables[1]),
        }
    }
}

/// How long the hash noted in front of every kept entry is.
const NOTED: usize = 32;

/// A layer with the hash atomos notes for it in front (Q-080): every entry,
/// not only the large one, because a quiet bit flip in a layer that is served
/// into an image is otherwise never found, and one check for all is simpler to
/// justify than an exception.
fn sealed(name: &str, layer: &[u8]) -> Vec<u8> {
    sealed_as(name, layer.len(), |out| out.extend_from_slice(layer))
}

/// A layer as [`sealed`] keeps it, written straight after the room for its
/// hash: a step's layer can be a few hundred megabytes, and sealing it by
/// copying would hold it twice.
fn sealed_layer(
    name: &str,
    image: &Rootfs,
    changed: &BTreeSet<String>,
    by_module: &BTreeSet<String>,
) -> Vec<u8> {
    sealed_as(name, layer::encoded_len(image, changed), |out| {
        layer::encode_into(out, image, changed, by_module);
    })
}

/// `length` bytes, as `write` puts them, with their hash in front.
fn sealed_as(name: &str, length: usize, write: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(NOTED + length);
    bytes.resize(NOTED, 0);
    write(&mut bytes);
    let hash = noted(name, &bytes[NOTED..]);
    bytes[..NOTED].copy_from_slice(&hash);
    bytes
}

/// Put an entry in a store, or say what the store said.
fn kept_in(store: &Store, under: &str, bytes: &[u8]) -> Result<(), Error> {
    store.put(under, bytes).map_err(|why| Error::Unkept { why })
}

/// The layer in an entry, if it still matches the hash noted for it.
fn opened<'b>(name: &str, bytes: &'b [u8]) -> Option<&'b [u8]> {
    let (written, layer) = bytes.split_at_checked(NOTED)?;
    (noted(name, layer) == written).then_some(layer)
}

/// How much of an entry is hashed as one piece.
const PIECE: usize = 1 << 20;

/// The hash noted for an entry: SHA-256 over the name it is kept under, its
/// length, and the SHA-256 of each mebibyte of it, in order.
///
/// Not one pass over the whole, because one pass is one core, and a package
/// step's layer is a few hundred megabytes: checking every layer of a warm
/// build that way was a seventh of the build. The pieces are hashed on every
/// core, and what is hashed once more is 32 bytes a mebibyte. The pieces are
/// all one size and the length is in the hash, so two entries never note the
/// same pieces. An entry of one piece — a compressed block, most steps — is
/// hashed where it is asked for, which costs no thread.
fn noted(name: &str, entry: &[u8]) -> [u8; NOTED] {
    let pieces: Vec<&[u8]> = entry.chunks(PIECE).collect();
    let mut hashes = vec![[0u8; NOTED]; pieces.len()];
    let share = pieces.len().div_ceil(cores()).max(1);
    let hash = |pieces: &[&[u8]], hashes: &mut [[u8; NOTED]]| {
        for (piece, hash) in pieces.iter().zip(hashes) {
            *hash = atomos_cryptography::digest::content(piece);
        }
    };

    let mut shares = pieces.chunks(share).zip(hashes.chunks_mut(share));
    let first = shares.next();
    std::thread::scope(|scope| {
        for (pieces, hashes) in shares {
            scope.spawn(atomos_journal::event::inherited(move || {
                hash(pieces, hashes);
            }));
        }
        // The calling thread takes a share too, rather than waiting idle.
        if let Some((pieces, hashes)) = first {
            hash(pieces, hashes);
        }
    });

    // The name it is kept under first: an entry that ended up under another
    // name -- moved, or written over by a writer that took the wrong file --
    // is not that name's, however whole its bytes are.
    let mut whole = Framed::new("atomos kept entry");
    whole
        .field(name.as_bytes())
        .field(&(entry.len() as u64).to_le_bytes());
    for hash in &hashes {
        whole.field(hash);
    }
    whole.finish()
}

/// How many cores there are, asked once: the answer is read out of the
/// control group's files on every call, and an entry is checked thousands of
/// times a build — once for every block of the packed image.
fn cores() -> usize {
    static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CORES.get_or_init(|| std::thread::available_parallelism().map_or(1, std::num::NonZero::get))
}

/// The flag, a file in a cache's directory, that its recipes' store serves
/// and never keeps ([`Cache::recipes_served_only`]): the acceptance tests'
/// caches hold it (`shared_with_every_test`), whose store of recipes only
/// the effect stage's recipes job keeps (`atomos_ci::recipes`), so that a
/// test whose recipe was not built before it fails at once, naming the key
/// it missed, and no test builds one.
pub const RECIPES_SERVED_ONLY: &str = "recipes-served-only";

/// The link, in a cache's directory, to the directory of a run of tests
/// whose steps' results its tests share (D-20261229-1656): a step's result
/// is served from there where the cache's own store does not hold it, and
/// kept there rather than in the cache, under the step's key alone -- so
/// that every distinct step of the run runs once, held while it runs
/// ([`Cache::step_making`]). The step store's other records -- the
/// remembered answers about the archive, the mirror chosen, a registry's
/// token source, an index's table, a compressed block -- stay the cache's
/// own: none is kept under a step's key.
pub const STEPS_SHARED: &str = "steps-shared";

/// The link, in a cache's directory, to the directory of a run of tests
/// that shares nothing and compares (D-20261229-1656): every step's result
/// is kept and served as the cache's own, and held as well to the first
/// result any test of the run kept under the same key -- a step whose
/// result is not repeatable is found ([`Cache::keep`]).
pub const STEPS_COMPARED: &str = "steps-compared";

/// The file, in a cache's directory, holding what the run names the
/// builds of that cache by in what it notes ([`STEPS_SHARED`],
/// [`STEPS_COMPARED`]): the test's name. Without it, the cache's path.
pub const STEPS_NOTED_AS: &str = "steps-noted-as";

/// The folder of a run's directory where every step that ran and was kept
/// there is noted: a file named by the step's address and the build that
/// ran it, holding the build's name.
pub const RAN: &str = "ran";

/// The folder of a run's directory where every step served from its share
/// is noted, as [`RAN`] notes one that ran.
pub const SERVED: &str = "served";

/// The folder of a run's directory where a comparison notes which build
/// kept a step's result first: a file named by the step's address, holding
/// the build's name.
pub const FIRSTS: &str = "firsts";

/// The folder of a run's directory where a comparison writes down every
/// result that differs from the first kept under its key: a text a file,
/// named as [`RAN`] names a note.
pub const DIFFERENCES: &str = "differences";

/// The folder of a run's directory where a comparison notes every result
/// alike to the first kept under its key, as [`RAN`] notes a step that
/// ran: each later run of a step is in it or in [`DIFFERENCES`], so that a
/// comparison that could not be written down is told from one that found
/// nothing.
pub const ALIKE: &str = "alike";

/// How many differing paths a written difference names: the first in path
/// order, and how many more.
const NAMED_DIFFERENCES: usize = 40;

/// The run of tests a cache's directory names: where its steps' results
/// are shared or compared, and what this build is called there.
#[derive(Debug, Clone)]
struct RunSteps {
    /// Shared or compared.
    way: Way,
    /// The run's directory, as the cache's link reaches it.
    directory: std::path::PathBuf,
    /// Its store of steps' results: in a share, every result the run's
    /// tests kept; in a comparison, the first result under each key.
    steps: Store,
    /// The build's name in what the run notes ([`STEPS_NOTED_AS`]).
    by: String,
    /// What tells this build's notes from every other build's of the run,
    /// a test's next build into the same cache's too: sixteen hexadecimal
    /// digits of the SHA-256 of its name, its cache, its process and when
    /// the cache was opened.
    noted_as: String,
}

/// How a run's tests stand to each other's steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// They share them ([`STEPS_SHARED`]).
    Shared,
    /// They compare them ([`STEPS_COMPARED`]).
    Compared,
}

impl RunSteps {
    /// The run the cache at `root` names, if it names one.
    ///
    /// # Errors
    ///
    /// [`atomos_cache::Error::Unsuited`] for a cache that names a share and
    /// a comparison at once; what the run's store said where it cannot be
    /// used.
    fn named(root: &std::path::Path) -> Result<Option<Self>, atomos_cache::Error> {
        let linked = |name: &str| std::fs::symlink_metadata(root.join(name)).is_ok();
        let (way, link) = match (linked(STEPS_SHARED), linked(STEPS_COMPARED)) {
            (false, false) => return Ok(None),
            (true, false) => (Way::Shared, STEPS_SHARED),
            (false, true) => (Way::Compared, STEPS_COMPARED),
            (true, true) => {
                return Err(atomos_cache::Error::Unsuited {
                    path: root.display().to_string(),
                    cause: format!(
                        "names both a run's share of steps ({STEPS_SHARED}) and a run's comparison of them ({STEPS_COMPARED})"
                    ),
                    remedy: "a test's cache names one: the run shares its steps, or it compares them (D-20261229-1656)",
                });
            }
        };
        let directory = root.join(link);
        let steps = Store::open(directory.join(STEPS))?;
        let by = std::fs::read_to_string(root.join(STEPS_NOTED_AS))
            .ok()
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| root.display().to_string());
        let opened = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let this_build = format!("{by}\n{}\n{}\n{opened}", root.display(), std::process::id());
        let mut noted_as = atomos_hexadecimal::encode(content(this_build.as_bytes()));
        noted_as.truncate(16);
        Ok(Some(Self {
            way,
            directory,
            steps,
            by,
            noted_as,
        }))
    }

    /// The name of this build's note of the step at `address`: the address,
    /// and what tells this build's notes from the others' (`noted_as`).
    fn note_name(&self, address: &str) -> String {
        format!("{address}.{}", self.noted_as)
    }

    /// Note in the run's folder `folder` that this build ran or was served
    /// the step at `address`.
    fn noted(&self, folder: &str, address: &str) -> Result<(), Error> {
        written(
            &self.directory.join(folder),
            &self.note_name(address),
            &self.by,
        )
    }

    /// The result `kept` under `address`, held to the first result the run
    /// kept under it, or kept as that first; a difference written down in
    /// [`DIFFERENCES`], naming the step `(summary, module)`.
    fn compared(&self, address: &str, kept: &[u8], step: (&str, &str)) -> Result<(), Error> {
        let firsts = self.directory.join(FIRSTS);
        let first = match self.steps.put_once(address, kept) {
            Ok(None) => return written(&firsts, address, &self.by),
            Ok(Some(first)) => first,
            Err(why) => return Err(Error::Unkept { why }),
        };
        if first.get(..NOTED) == kept.get(..NOTED) {
            return self.noted(ALIKE, address);
        }
        let by_first = std::fs::read_to_string(firsts.join(address))
            .unwrap_or_else(|_| "a build of the run that has not said its name yet".to_owned());
        let text = difference(address, step, (&by_first, &first), (&self.by, kept));
        written(
            &self.directory.join(DIFFERENCES),
            &self.note_name(address),
            &text,
        )
    }
}

/// `text` written to the file `name` in the run's folder `place`, the
/// folder made first.
fn written(place: &std::path::Path, name: &str, text: &str) -> Result<(), Error> {
    std::fs::create_dir_all(place)
        .and_then(|()| std::fs::write(place.join(name), text))
        .map_err(|why| Error::Unnoted {
            path: place.display().to_string(),
            why,
        })
}

/// What a comparison writes down of two results of one step that differ:
/// the step `(summary, module)` and its address, each build `(name,
/// kept entry)` with its digest, and what the two layers say differently.
fn difference(
    address: &str,
    (summary, module): (&str, &str),
    first: (&str, &[u8]),
    second: (&str, &[u8]),
) -> String {
    let digest = |entry: &[u8]| atomos_hexadecimal::encode(entry.get(..NOTED).unwrap_or(entry));
    let differing = match (opened(address, first.1), opened(address, second.1)) {
        (Some(one), Some(other)) => layer::differences(one, other),
        _ => vec!["an entry that does not match the hash noted for it".to_owned()],
    };
    let more = differing.len().saturating_sub(NAMED_DIFFERENCES);
    let lines: Vec<String> = [
        format!(
            "the step {summary:?} of the module {module}, its result kept under {address}, \
             differs between two builds of the run:"
        ),
        format!("  {}: {}", first.0, digest(first.1)),
        format!("  {}: {}", second.0, digest(second.1)),
        "what differs:".to_owned(),
    ]
    .into_iter()
    .chain(
        differing
            .iter()
            .take(NAMED_DIFFERENCES)
            .map(|line| format!("  {line}")),
    )
    .chain((more > 0).then(|| format!("  and {more} more")))
    .collect();
    lines.join("\n") + "\n"
}

/// How long a file of a known hash is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    /// In the blob store, until no root reaches it: a pinned download.
    Collected,
    /// In the source store, for good: a recipe's pinned source.
    Retained,
}

/// What the test image made from the image `shipped` for the test daemon
/// `testd` is kept under in [`atomos_cache::places::TESTS`]: the framed
/// digest of its domain, the epoch of the code that fits an image for a
/// test, `fitted` -- the test fitting's, `atomos_test_image::kept_as`, which
/// reaches this crate's delivery too -- and the two inputs' SHA-256 and that
/// of the program standing in for atomos Setup, where one does (`setup`,
/// decision 0258 as amended 2026-12-23: another image, and a newer stand-in
/// another again), and the SHA-256 of the certificates it admits a version
/// by where it is handed them (`signers`, roadmap M8.51: the run's own
/// key's among them, so another run's is another image) -- so that a change
/// to that code is a test image made again, never one of the old code
/// served. An image whose tests place files is never kept (roadmap M3.151),
/// so no file names one.
#[must_use]
pub fn test_image_name(
    fitted: &[u8; 32],
    shipped: &[u8],
    testd: &[u8],
    (setup, signers): (Option<&[u8]>, Option<&str>),
) -> String {
    let setup = setup.map(content);
    let signers = signers.map(|pem| content(pem.as_bytes()));
    let name = named(
        "atomos test image",
        &[
            fitted,
            &content(shipped),
            &content(testd),
            setup.as_ref().map_or(&[][..], |digest| &digest[..]),
            signers.as_ref().map_or(&[][..], |digest| &digest[..]),
        ],
    );
    format!("{name}{TESTS_ENDING}")
}

/// A test image as it is kept under `name`: with the hash noted in front
/// that every entry of the cache carries (Q-080).
#[must_use]
pub fn sealed_test_image(name: &str, image: &[u8]) -> Vec<u8> {
    sealed(name, image)
}

/// The test image in what was kept under `name`, where it still matches
/// the hash noted for it: none for one cut short, damaged or moved, which
/// is made again like one that was never kept.
#[must_use]
pub fn opened_test_image<'b>(name: &str, kept: &'b [u8]) -> Option<&'b [u8]> {
    opened(name, kept)
}

/// Where what a step used when it ran is kept: its own domain, and the
/// address of the step's result.
fn references_under(address: &str) -> String {
    named("atomos step references", &[address.as_bytes()])
}

/// Where what was read of a package index is kept: its own domain, the source
/// that reads it, and the index's hash.
fn index_key(sha256: &str) -> String {
    named(
        "atomos package index",
        &[&crate::epoch::INDEX, sha256.as_bytes()],
    )
}

/// Where a recipe's result is kept: its own domain, the engine's code that
/// ran it -- the facility, its environment and its sandbox, which the
/// recipe's own key cannot see (decision 0056) -- and the key the recipe
/// worked out of its own code and inputs.
pub(crate) fn recipe_key(key: &[u8; 32]) -> String {
    named("atomos recipe result", &[&crate::epoch::RECIPES, key])
}

/// Where a layout of container images is kept: its own domain, the
/// engine's code that packs it, and the key of what it is packed from
/// ([`crate::containers`]).
fn containers_key(key: &[u8; 32]) -> String {
    named("atomos container images", &[&crate::epoch::CONTAINERS, key])
}

/// Where what a recipe used and kept while it was built is kept, in the
/// store of steps: its own domain, and the result's key.
fn recipe_references(key: &[u8; 32]) -> String {
    named("atomos recipe references", &[&crate::epoch::RECIPES, key])
}

/// Where the last answer about an outside is kept: its own domain, and the
/// outside as its module names it.
fn remembered_under(source: &str) -> String {
    // The third form, which holds the release files as they were verified,
    // their dates among them (Q-277, Q-328): one kept in an earlier form is
    // not found, and the build that cannot ask is told so, rather than read
    // with release files it never had.
    named(
        "atomos upstream last answered, as verified",
        &[source.as_bytes()],
    )
}

/// Where the mirror a race chose for an archive is kept: its own domain and
/// the archive's name.
fn mirror_under(archive: &str) -> String {
    named("atomos archive mirror raced", &[archive.as_bytes()])
}

/// Where a registry's token address is kept: its own domain, the registry and
/// the repository, because a token is for one repository.
fn token_source_under(registry: &str, repository: &str) -> String {
    named(
        "atomos registry tokens from",
        &[registry.as_bytes(), repository.as_bytes()],
    )
}

/// A name in the store: the [`framed`] digest of what kind of name it is
/// and the fields it is made of, in hexadecimal.
fn named(domain: &str, fields: &[&[u8]]) -> String {
    atomos_hexadecimal::encode(framed(domain, fields))
}

/// Whether `bytes` are of `length` bytes, where a signed list or a pin
/// names one.
fn of_length(length: Option<u64>, bytes: &[u8]) -> bool {
    length.is_none_or(|length| bytes.len() as u64 == length)
}

#[cfg(test)]
mod tests {
    use super::{Cache, remembered_under, sealed};

    /// Verifies: REQ-ENGINE-13. Technique: fault-injection -- a recipe's
    /// entry the store holds whole but not sealed under its key, one that
    /// is no entry of the store's at all, and one kept as a build keeps it.
    /// Oracle: specification (docs/build/manifest.md, `steps`: what the
    /// store held under its key not reading is `unreadable`, never served).
    #[test]
    fn a_recipe_s_entry_that_does_not_read_is_never_served() {
        let temporary = tempfile::TempDir::new().expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        let store = cache.recipes.as_ref().expect("a recipe store");
        let (unsealed, foreign, kept) = ([1; 32], [2; 32], [3; 32]);
        store
            .put(&super::recipe_key(&unsealed), b"no seal")
            .expect("kept");
        let under = super::recipe_key(&foreign);
        store
            .put(&under, &sealed(&under, b"a layer"))
            .expect("kept");
        let (head, rest) = under.split_at(2);
        std::fs::write(
            root.join(super::RECIPES).join(head).join(rest),
            b"no entry of the store's",
        )
        .expect("written over");
        cache
            .keep_recipe_result(&kept, b"a layer", &std::collections::BTreeSet::new())
            .expect("kept");
        assert_eq!(
            [unsealed, foreign, kept].map(|key| cache.recipe_result(&key)),
            [
                Err(super::Unserved::Unreadable),
                Err(super::Unserved::Unreadable),
                Ok(b"a layer".to_vec()),
            ]
        );
    }

    #[test]
    fn a_remembered_time_past_what_the_clock_holds_is_a_miss() {
        // Only a record written by hand can say it, which is why this is in
        // here: sealed, so it is whole, and still nothing the clock can hold.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-far-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        let under = remembered_under("the archive");
        let mut record = vec![0u8; super::NOTED];
        record.extend_from_slice(&u64::MAX.to_le_bytes());
        record.extend_from_slice(&2u64.to_le_bytes());
        record.extend_from_slice(b"[]");
        cache
            .steps
            .as_ref()
            .expect("a step store")
            .put(&under, &sealed(&under, &record))
            .expect("kept");
        let remembered = cache.remembered("the archive");
        assert_eq!(remembered, None);
    }

    #[test]
    fn a_remembered_answer_whose_indexes_do_not_read_is_a_miss() {
        // Sealed, so whole, and a time the clock holds: the indexes after it
        // are not lines of text, or are lines no index is read out of.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-unread-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        let under = remembered_under("the archive");
        let remembered = |indexes: &[u8]| {
            let mut record = vec![0u8; super::NOTED];
            record.extend_from_slice(&0u64.to_le_bytes());
            record.extend_from_slice(&2u64.to_le_bytes());
            record.extend_from_slice(b"[]");
            record.extend_from_slice(indexes);
            cache
                .steps
                .as_ref()
                .expect("a step store")
                .put(&under, &sealed(&under, &record))
                .expect("kept");
            cache.remembered("the archive")
        };
        let (untext, unread) = (remembered(b"\xff\xfe\n"), remembered(b"no index\n"));
        let read = remembered(b"");
        assert_eq!(untext, None);
        assert_eq!(unread, None);
        assert!(read.is_some_and(|read| read.releases.is_empty() && read.indexes.is_empty()));
    }

    #[test]
    fn a_remembered_answer_whose_release_files_do_not_read_is_a_miss() {
        // Sealed, so whole: release files that are no list of them, or are
        // longer than what is left.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-releases-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        let under = remembered_under("the archive");
        let remembered = |length: u64, releases: &[u8]| {
            let mut record = vec![0u8; super::NOTED];
            record.extend_from_slice(&0u64.to_le_bytes());
            record.extend_from_slice(&length.to_le_bytes());
            record.extend_from_slice(releases);
            cache
                .steps
                .as_ref()
                .expect("a step store")
                .put(&under, &sealed(&under, &record))
                .expect("kept");
            cache.remembered("the archive")
        };
        let (unread, short) = (remembered(3, b"{x}"), remembered(9, b"[]"));
        assert_eq!(unread, None);
        assert_eq!(short, None);
    }

    #[test]
    fn an_empty_entry_is_kept_and_served_as_one() {
        // No piece to hash, and still a hash: its name and its length.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-empty-entry-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        let digest = "e".repeat(64);
        cache.keep_index_table(&digest, b"").expect("kept");
        let served = cache.index_table(&digest);
        assert_eq!(served, Some(Vec::new()));
        assert_ne!(super::noted("one", b""), super::noted("other", b""));
    }

    /// Verifies: M24.86. Technique: state-transition. Oracle: specification.
    /// The archive of a tree is kept in the source store by its content,
    /// served where the check given takes it and taken away where it does
    /// not, so that the next build fetches it again into an empty place; a
    /// build that keeps no cache keeps and serves nothing -- kept, served,
    /// refused, gone.
    #[test]
    fn a_tree_s_archive_is_kept_by_its_content_and_taken_away_where_it_does_not_hold() {
        let temporary = tempfile::tempdir().expect("a directory");
        let cache = Cache::at(temporary.path()).expect("a cache");
        let content = [3u8; 32];
        assert_eq!(cache.tree_archive(&content, |_| true), None, "none kept");
        cache
            .keep_tree_archive(&content, b"an archive")
            .expect("kept");
        let entry = temporary
            .path()
            .join(atomos_cache::places::SOURCES)
            .join(&super::tree_archive_key(&content)[..2]);
        assert!(entry.is_dir(), "in the source store");
        let mut read = Vec::new();
        let served = cache.tree_archive(&content, |bytes| {
            read = bytes.to_vec();
            true
        });
        assert_eq!(served.as_deref(), Some(&b"an archive"[..]));
        assert_eq!(read, b"an archive", "held by what it holds");
        assert_eq!(
            cache.tree_archive(&[4u8; 32], |_| true),
            None,
            "another content"
        );
        assert_eq!(cache.tree_archive(&content, |_| false), None, "refused");
        assert_eq!(
            cache.tree_archive(&content, |_| true),
            None,
            "taken away once refused"
        );
        Cache::none()
            .keep_tree_archive(&content, b"an archive")
            .expect("nothing to keep");
        assert_eq!(Cache::none().tree_archive(&content, |_| true), None);
    }

    #[test]
    fn a_recipe_is_held_by_a_cache_that_serves_and_one_that_cannot_hold_it_says_so() {
        // Technique: equivalence partitions of the cache -- one that serves,
        // a fresh one, none, and one whose recipe store has no room for a
        // lock. Oracle: `recipe_making`'s documentation: none held where
        // the cache serves nothing, and an unholdable key said, with why,
        // and not held -- which only costs a build twice.
        let log = atomos_testkit::heard::listen();
        let temporary = tempfile::Builder::new()
            .prefix("atomos-making-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        let key = [7u8; 32];
        let held = cache.recipe_making(&key).expect("held");
        assert!(held.held(), "its name still names it");
        drop(held);
        assert!(cache.clone().fresh().recipe_making(&key).is_none(), "fresh");
        assert!(Cache::none().recipe_making(&key).is_none(), "no store");
        let staging = root.join(atomos_cache::places::RECIPES).join("staging");
        std::fs::remove_dir_all(&staging).expect("its staging folder");
        std::fs::write(&staging, b"").expect("a file in its place");
        assert!(cache.recipe_making(&key).is_none(), "no lock in a file");
        let said = format!(
            "the recipe {}: not held, so another build may make it too: ",
            atomos_hexadecimal::encode(key)
        );
        let heard = log.said();
        assert!(
            heard.iter().any(
                |line| line.is(&atomos_journal::message::build::RECIPE_NOT_HELD)
                    && line.priority == atomos_journal::Priority::Info
                    && line.text.starts_with(&said)
                    && line.text.contains("Not a directory")
            ),
            "{said:?} in {heard:?}"
        );
    }

    #[test]
    fn a_cache_holds_a_lease_while_it_lives_and_notes_what_it_serves_and_keeps() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-noted-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        assert!(cache.leased() && !Cache::none().leased());
        let leases = || {
            std::fs::read_dir(root.join("leases"))
                .expect("there")
                .count()
        };
        assert_eq!(leases(), 1, "taken");
        let fresh = cache.clone().fresh();
        assert!(!fresh.serves() && cache.serves());
        cache
            .keep_index_table(&"d".repeat(64), &[1u8; 5])
            .expect("kept");
        let used = cache.used();
        assert_eq!(used.len(), 1, "{used:?}");
        assert!(
            used.iter()
                .all(|reference| reference.place == atomos_cache::places::STEPS)
        );
        drop(cache);
        assert_eq!(leases(), 1, "held by the fresh clone");
        drop(fresh);
        assert_eq!(leases(), 0, "given up with the last");
    }
}
