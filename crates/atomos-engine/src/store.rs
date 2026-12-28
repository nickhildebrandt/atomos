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
use atomos_cache::lease::Lease;
use atomos_cache::places::{BLOBS, RECIPES, SOURCES, STEPS, TESTS_ENDING};
use atomos_cache::roots::Anchor;
use atomos_cache::usage::{Reference, Usage};
use atomos_cryptography::digest::{Framed, content, framed};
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
    /// The pinned sources of recipes, by their SHA-256: kept for good.
    sources: Option<Store>,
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
    /// Compressed blocks the store did not take.
    #[error(
        "{count} compressed block(s) could not be kept, so the next build compresses them again"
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
#[derive(Debug, PartialEq, Eq)]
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
            sources: None,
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
            sources: Some(store(SOURCES)?),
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
    /// been running -- and `None` when there was nothing to put back.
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
        let Ok(Some(bytes)) = store.get(&address) else {
            return Ok(None);
        };
        let Some(layer) = opened(&address, &bytes) else {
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
        let references = references_under(&address);
        if let Ok(Some(bytes)) = store.get(&references)
            && let Some(listed) = opened(&references, &bytes)
            && let Ok(listed) = std::str::from_utf8(listed)
            && let Ok(listed) = atomos_cache::usage::read(listed)
        {
            self.usage.note_all(listed);
        }
        // The changes the layer made are the step's own, and the step is not
        // going to run: taken here, so that the next step's layer is what the
        // next step did.
        image.take_changes();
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
        store.holds(&Self::address(key))
    }

    /// Keep what a step did, so the next build does not have to do it.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report. Never fatal: a build
    /// that produced an image and could not write it down still produced the
    /// image.
    ///
    /// `references` is what the step used while it ran -- a recipe's
    /// result, a blob, Debian's packages: kept beside the result, and noted
    /// again whenever it is served ([`Cache::restore`]), so that what it was
    /// made of stays as long as it does.
    pub fn keep(
        &self,
        key: &Key,
        image: &Rootfs,
        (changed, by_module): (&BTreeSet<String>, &BTreeSet<String>),
        references: &BTreeSet<Reference>,
    ) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let address = Self::address(key);
        kept_in(
            store,
            &address,
            &sealed_layer(&address, image, changed, by_module),
        )?;
        // Most steps use nothing beside the tree: no entry for them.
        if references.is_empty() {
            return Ok(());
        }
        let under = references_under(&address);
        let listed = atomos_cache::usage::written(references);
        kept_in(store, &under, &sealed(&under, listed.as_bytes()))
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

    /// What a recipe built under `key` ([`crate::facility`]), if a build
    /// kept it: the key is the recipe's own, the hash of everything its
    /// result depends on.
    #[must_use]
    pub fn recipe_result(&self, key: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.serves {
            return None;
        }
        let under = recipe_key(key);
        let bytes = self.recipes.as_ref()?.get(&under).ok()??;
        opened(&under, &bytes).map(<[u8]>::to_vec)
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
        let named = hex::encode(key);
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
    /// # Errors
    ///
    /// The message the cache gave. Never fatal, like every other write to it.
    pub fn keep_recipe_result(&self, key: &[u8; 32], result: &[u8]) -> Result<(), Error> {
        let Some(store) = self.recipes.as_ref().filter(|_| !self.recipes_served_only) else {
            return Ok(());
        };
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
        digest: &Digest,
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
        if !of_length(length, &bytes) || !digest.names(&bytes) {
            return Err(Undownloaded::Mismatched {
                length: bytes.len() as u64,
                sha256: hex::encode(atomos_cryptography::digest::content(&bytes)),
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
            let _ = store.mark_used(&hex(digest));
        }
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
        digest: &Digest,
        length: Option<u64>,
    ) -> Option<Vec<u8>> {
        // A file that is not what its digest names is broken and taken
        // away; one that is, of another length than asked, is a miss and
        // stays: it is the file, and the list that asked is what is wrong.
        // One that cannot be marked used is a miss, as [`Cache::download`]
        // fetches it again: never served unmarked (decision 0091).
        self.kept(kept)?
            .held(&hex(digest), |bytes| digest.names(bytes))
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
        self.kept(kept)?.arriving(&hex(digest)).ok()
    }

    /// Keep a file of a known hash as `kept` says: a pinned download in the
    /// blob store, a recipe's source in the source store.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report.
    pub fn keep_file(&self, kept: Retention, digest: &Digest, bytes: &[u8]) -> Result<(), Error> {
        let Some(store) = self.kept(kept) else {
            return Ok(());
        };
        kept_in(store, &hex(digest), bytes)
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
            return Ok(block.to_vec());
        }
        let compressed = self.inner.compress(data)?;
        // Not synced: every block is checked against its hash when it is read.
        if store.put(&name, &sealed(&name, &compressed)).is_err() {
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
            unkept: std::sync::atomic::AtomicUsize::new(0),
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
    hex::encode(framed(domain, fields))
}

/// A digest as the store spells a key: hexadecimal, without the algorithm
/// -- a SHA-256's sixty-four digits or a SHA-512's hundred and twenty-eight,
/// so that one key names one file whichever pinned it.
fn hex(digest: &Digest) -> String {
    digest.encoded().to_owned()
}

/// Whether `bytes` are of `length` bytes, where a signed list or a pin
/// names one.
fn of_length(length: Option<u64>, bytes: &[u8]) -> bool {
    length.is_none_or(|length| bytes.len() as u64 == length)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop};

    use super::{
        Cache, opened_test_image, remembered_under, sealed, sealed_test_image, test_image_name,
    };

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
            hex::encode(key)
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

    /// Technique: equivalence partitions -- an entry as sealed, under
    /// another name, a byte of its hash or of its body changed, cut short,
    /// and shorter than its hash. Oracle: specification -- the hash noted in
    /// front of every entry, of the name it is kept under and its bytes
    /// (Q-080).
    #[test]
    fn an_entry_opens_as_its_body_under_its_own_name_alone_and_whole() {
        let kept = sealed_test_image("a-b.efi", b"fitted");
        assert_eq!(kept.len(), super::NOTED + 6);
        assert_eq!(opened_test_image("a-b.efi", &kept), Some(&b"fitted"[..]));
        assert_eq!(opened_test_image("a-x.efi", &kept), None, "another name");
        let changed = |at: usize| {
            let mut changed = kept.clone();
            changed[at] ^= 0x80;
            opened_test_image("a-b.efi", &changed).map(<[u8]>::to_vec)
        };
        assert_eq!(changed(0), None, "its hash");
        assert_eq!(changed(super::NOTED), None, "its body");
        assert_eq!(
            opened_test_image("a-b.efi", &kept[..kept.len() - 1]),
            None,
            "cut short"
        );
        assert_eq!(
            opened_test_image("a-b.efi", &kept[..super::NOTED - 1]),
            None,
            "no whole hash"
        );
        let empty = sealed_test_image("a-b.efi", b"");
        assert_eq!(opened_test_image("a-b.efi", &empty), Some(&b""[..]));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Technique: property-based, any name and body, one byte changed
        /// anywhere, and every proper prefix. Oracle: specification -- an
        /// entry opens as the body it sealed under its own name, and as
        /// nothing once anything of it is other than it was.
        #[test]
        fn a_sealed_entry_opens_as_its_body_and_nothing_else_of_it_opens(
            name in ".{0,16}",
            body in prop::collection::vec(any::<u8>(), 0..256),
            at in any::<prop::sample::Index>(),
        ) {
            let kept = sealed_test_image(&name, &body);
            proptest::prop_assert_eq!(opened_test_image(&name, &kept), Some(body.as_slice()));
            proptest::prop_assert_eq!(opened_test_image(&format!("{name}."), &kept), None);
            let mut changed = kept.clone();
            changed[at.index(kept.len())] ^= 1;
            proptest::prop_assert_eq!(opened_test_image(&name, &changed), None);
            for end in 0..kept.len() {
                proptest::prop_assert_eq!(opened_test_image(&name, &kept[..end]), None);
            }
        }
    }

    /// The seeds of the fuzz target `open_store_entry`
    /// (`fuzz/corpus/open_store_entry`), each in the target's layout -- a
    /// byte saying how long the name is, the name, and the entry -- with
    /// its entry sealed by the store's own seal ([`sealed_test_image`]),
    /// held byte for byte to what it writes now: `ATOMOS_BLESS=1 cargo test
    /// -p atomos-engine --lib store::tests::the_fuzz_target` writes them
    /// again. A test image as it is kept under its name, an empty one, one
    /// kept under another name and one cut short: the first two open as
    /// their bodies, the others are refused.
    #[test]
    fn the_fuzz_target_s_seeds_are_sealed_by_the_store_s_own_seal() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/open_store_entry");
        let name = test_image_name(&[7; 32], b"shipped", b"testd", (None, None));
        let length = u8::try_from(name.len()).expect("a name one byte counts");
        let body = b"MZ, a test image fitted for the test daemon";
        let image = sealed_test_image(&name, body);
        let empty = sealed_test_image(&name, b"");
        let elsewhere = sealed_test_image("another.sealed", body);
        let cut = &image[..image.len() - 1];
        for (file, entry, opens) in [
            ("seed-image", image.as_slice(), Some(&body[..])),
            ("seed-empty", empty.as_slice(), Some(&b""[..])),
            ("seed-elsewhere", elsewhere.as_slice(), None),
            ("seed-cut", cut, None),
        ] {
            let seed = [&[length][..], name.as_bytes(), entry].concat();
            atomos_testkit::golden::held(corpus.join(file), &seed);
            assert_eq!(opened_test_image(&name, entry), opens, "{file}");
        }
    }
}
