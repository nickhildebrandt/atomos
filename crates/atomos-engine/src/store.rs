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

use atomos_cache::Store;
use atomos_image::squashfs::{Compressor, Uncompressed};
use atomos_modulekit::rootfs::Rootfs;
use atomos_oci::digest::{self, Digest};
use openssl::sha::Sha256;

use crate::keys::{self, Key};
use crate::layer;

/// Where a build looks first and leaves its results.
///
/// Two stores, in two directories, because they hold two kinds of thing and
/// the keys would otherwise share a space: a step's key and a blob's digest
/// are both sixty-four hexadecimal characters and mean entirely different
/// things. And a third, for what recipes built ([`crate::facility`]): kept
/// under the hash of everything it depends on and nothing of the machine's,
/// so that one directory can serve any build that asks for the same -- the
/// acceptance tests' one, for every test.
#[derive(Debug, Clone)]
pub struct Cache {
    /// What steps produced. Absent means a build that neither reads nor
    /// writes — which is what most tests want, and is a real answer rather
    /// than a disabled one. `--fresh` is not that: it keeps what it builds and
    /// only serves nothing, which is `serves` below.
    steps: Option<Store>,
    /// What the registry served, by the digest it was served under.
    blobs: Option<Store>,
    /// What recipes built, by the recipe's own key.
    recipes: Option<Store>,
    /// The manifest digest of the base image this build stands on, once it is
    /// known — see [`Cache::on`].
    base: Option<String>,
    /// What the results of the steps from the first one that installs packages
    /// are kept under besides their key — see [`Cache::beyond`].
    beyond: Beyond,
    /// Whether anything kept is handed out again. Off for a build told to be
    /// fresh, which keeps what it produces and trusts nothing it finds — see
    /// [`Cache::fresh`].
    serves: bool,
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
    /// still reads what was kept of them: each package's checksum, the names
    /// it installs, the rescue shell (Q-084, Q-090, Q-094). None in an answer
    /// kept before they were.
    pub indexes: Vec<crate::index::Index>,
}

/// Why the cache did not keep something. Never fatal: a build that could not
/// write a result down still has it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store refused the entry; said with every cause under it.
    #[error("{}", atomos_journal::said(why))]
    Unkept {
        /// What the store said.
        why: atomos_cache::Error,
    },
    /// A step's result was offered before the base image was named.
    #[error(
        "the cache was not told which base image this step was built on, and a result is only \
         kept for the base it was made on (Q-078)"
    )]
    Unbased,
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
            base: None,
            beyond: Beyond::Nothing,
            serves: false,
        }
    }

    /// A build that uses the cache at a directory.
    ///
    /// # Errors
    ///
    /// [`atomos_cache::Error`] if the directory cannot be used. That is
    /// reported rather than turned into "no cache", because a build that
    /// silently caches nothing looks exactly like one that is slow for a
    /// reason nobody can see.
    pub fn at(root: impl Into<std::path::PathBuf>) -> Result<Self, atomos_cache::Error> {
        Self::within(root, atomos_cache::CEILING)
    }

    /// The same, keeping at most `ceiling` bytes (Q-213): the steps' results,
    /// the blobs, and Debian's packages kept beside them in `packages/pool`
    /// ([`crate::pool`]) -- one number for the lot, what has gone longest
    /// unused in any of them going first.
    ///
    /// # Errors
    ///
    /// As [`Self::at`].
    pub fn within(
        root: impl Into<std::path::PathBuf>,
        ceiling: u64,
    ) -> Result<Self, atomos_cache::Error> {
        let root = root.into();
        let ceiling = atomos_cache::Ceiling::new(ceiling).counting(
            root.join("packages").join(crate::pool::DIRECTORY),
            crate::pool::ENDING,
        );
        Ok(Self {
            steps: Some(Store::within(root.join("steps"), &ceiling)?),
            blobs: Some(Store::within(root.join("blobs"), &ceiling)?),
            recipes: Some(Store::within(root.join("recipes"), &ceiling)?),
            base: None,
            beyond: Beyond::Nothing,
            serves: true,
        })
    }

    /// The cache at a directory, for a build told to be fresh: everything it
    /// produces is kept, and nothing that is there is handed out — no step's
    /// result, no blob, no folded base image, no remembered answer about the
    /// archive. A fresh build distrusts what is stored; it does not stop
    /// storing, so the build after it is warm again.
    ///
    /// # Errors
    ///
    /// As [`Self::at`].
    pub fn fresh(root: impl Into<std::path::PathBuf>) -> Result<Self, atomos_cache::Error> {
        Self::fresh_within(root, atomos_cache::CEILING)
    }

    /// [`Self::fresh`], keeping at most `ceiling` bytes, as [`Self::within`].
    ///
    /// # Errors
    ///
    /// As [`Self::at`].
    pub fn fresh_within(
        root: impl Into<std::path::PathBuf>,
        ceiling: u64,
    ) -> Result<Self, atomos_cache::Error> {
        Ok(Self {
            serves: false,
            ..Self::within(root, ceiling)?
        })
    }

    /// The same cache, for steps built on one base image (Q-078).
    ///
    /// A step's key covers everything the configuration says, and nothing
    /// about the base image: the plan is derived before the registry is asked,
    /// so that `atomos validate --plan` needs no network. The base comes in
    /// here instead, into **where** a result is kept: a layer is only ever
    /// served on the base it was made on. When Debian rebuilds `trixie-slim`
    /// every step runs again, rather than laying the old packages over the new
    /// image.
    ///
    /// A cache that was not told its base keeps no step result and serves
    /// none — forgetting this fails towards doing the work, and says so in the
    /// build report.
    #[must_use]
    pub fn on(&self, digest: &str) -> Self {
        Self {
            base: Some(digest.to_owned()),
            ..self.clone()
        }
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
            releases: serde_json::from_slice(releases).ok()?,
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
        let releases = serde_json::to_vec(&answer.releases).unwrap_or_default();
        let mut record = answer.state.to_vec();
        record.extend_from_slice(&seconds.to_le_bytes());
        record.extend_from_slice(&(releases.len() as u64).to_le_bytes());
        record.extend_from_slice(&releases);
        for index in &answer.indexes {
            record.extend_from_slice(index.line().as_bytes());
            record.push(b'\n');
        }
        let under = remembered_under(source);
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

    /// Where a step's result is kept: its key, on this cache's base as the
    /// code that folds it made it, by the code that ran it.
    ///
    /// The folding code's epoch too, not only the manifest's digest: the same
    /// manifest folded by changed code is another tree, and a layer is only
    /// ever served on the tree it was made on.
    fn address(&self, key: &Key) -> Option<String> {
        let base = self.base.as_ref()?;
        Some(named(&[
            b"atomos step on a base",
            &crate::epoch::STEPS.to_le_bytes(),
            &crate::epoch::BASE_TREE.to_le_bytes(),
            base.as_bytes(),
            key.bytes(),
        ]))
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
        let (Some(store), Some(address), true) = (&self.steps, self.address(key), self.serves)
        else {
            return Ok(None);
        };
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
        // The changes the layer made are the step's own, and the step is not
        // going to run: taken here, so that the next step's layer is what the
        // next step did.
        image.take_changes();
        Ok(Some(by_module))
    }

    /// Keep what a step did, so the next build does not have to do it.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report. Never fatal: a build
    /// that produced an image and could not write it down still produced the
    /// image.
    pub fn keep(
        &self,
        key: &Key,
        image: &Rootfs,
        changed: &BTreeSet<String>,
        by_module: &BTreeSet<String>,
    ) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let Some(address) = self.address(key) else {
            return Err(Error::Unbased);
        };
        kept_in(
            store,
            &address,
            &sealed_layer(&address, image, changed, by_module),
        )
    }

    /// The base image as a tree, if it was folded before (Q-076).
    ///
    /// Kept in the step store rather than beside the layers, because it is
    /// what a step result is — atomos's own derived output — and not a
    /// download: nobody else names a digest for it, so there is no one else's
    /// hash to check it against. What *is* checked is what can be, cheaply:
    ///
    /// - **the hash atomos noted when it kept the tree**, which a damaged or
    ///   half-written entry does not match;
    /// - **every path in it**, which goes back into the tree through the same
    ///   checks as any restored layer, so nothing in it can name a place
    ///   outside the image;
    /// - **the tree as a whole**, through the same door a freshly folded one
    ///   comes in by: nothing below a file or a link, and every hard link
    ///   naming a file that is there — what a restored layer does not ask,
    ///   because a step's layer is a change to a tree rather than a tree;
    /// - **that it is a tree at all** — an empty one is no base image.
    ///
    /// Somebody who rewrote the tree together with its hash would pass. The
    /// owner has accepted that: whoever can do it is already on the machine,
    /// with the step store and the build itself within reach.
    ///
    /// Anything that fails a check is a miss, and the layers are folded again.
    #[must_use]
    pub fn base_tree(&self, digest: &str) -> Option<Rootfs> {
        if !self.serves {
            return None;
        }
        let under = base_key(digest);
        let bytes = self.steps.as_ref()?.get(&under).ok()??;
        let layer = opened(&under, &bytes)?;
        let mut restored = Rootfs::new();
        layer::apply(&mut restored, layer).ok()?;
        // Seeded, which also says that restoring it is not something a step
        // did.
        let tree = Rootfs::seeded(restored.into_entries()).ok()?;
        (!tree.is_empty()).then_some(tree)
    }

    /// Keep the base image as a tree, so that the next build with the same
    /// manifest does not unpack and fold its layers again.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal, like every other write to it.
    pub fn keep_base_tree(&self, digest: &str, tree: &Rootfs) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let everything: BTreeSet<String> = tree.entries().keys().cloned().collect();
        let under = base_key(digest);
        kept_in(
            store,
            &under,
            &sealed_layer(&under, tree, &everything, &BTreeSet::new()),
        )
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

    /// The rescue shell taken out of the package with this hash, if a build
    /// kept it (Q-094).
    #[must_use]
    pub fn rescue_shell(&self, sha256: &str) -> Option<Vec<u8>> {
        if !self.serves {
            return None;
        }
        let under = rescue_key(sha256);
        let bytes = self.steps.as_ref()?.get(&under).ok()??;
        opened(&under, &bytes).map(<[u8]>::to_vec)
    }

    /// Keep a rescue shell taken out of its package, so that the next build
    /// need not fetch and unpack the package again.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal, like every other write to it.
    pub fn keep_rescue_shell(&self, sha256: &str, program: &[u8]) -> Result<(), Error> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let under = rescue_key(sha256);
        kept_in(store, &under, &sealed(&under, program))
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

    /// Keep what a recipe built under `key`, so that the next build with the
    /// same inputs builds nothing. Two builds that keep the same key at once
    /// leave one whole entry: each is written aside and renamed into place,
    /// and what is read is checked against its seal.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal, like every other write to it.
    pub fn keep_recipe_result(&self, key: &[u8; 32], result: &[u8]) -> Result<(), Error> {
        let Some(store) = &self.recipes else {
            return Ok(());
        };
        let under = recipe_key(key);
        kept_in(store, &under, &sealed(&under, result))
    }

    /// What the registry served under a digest, if it is still here.
    ///
    /// A blob is addressed by the digest of its contents, so an entry cannot
    /// go stale — but it can be damaged, so what comes back is checked against
    /// the digest that asked for it. Hashing a few hundred megabytes costs a
    /// fraction of fetching them again, and an unverified layer is arbitrary
    /// code in the image.
    #[must_use]
    pub fn blob(&self, digest: &Digest) -> Option<Vec<u8>> {
        if !self.serves {
            return None;
        }
        let bytes = self.blobs.as_ref()?.get(&hex(digest)).ok()??;
        digest::verified(digest, bytes).ok()
    }

    /// Keep what the registry served, so the next build need not ask for it.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report.
    pub fn keep_blob(&self, digest: &Digest, bytes: &[u8]) -> Result<(), Error> {
        let Some(store) = &self.blobs else {
            return Ok(());
        };
        kept_in(store, &hex(digest), bytes)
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
        let name = named(&[
            b"atomos compressed block",
            &crate::epoch::BLOCKS.to_le_bytes(),
            self.described.as_bytes(),
            &keys::digest(data),
        ]);
        if self.serves
            && let Ok(Some(bytes)) = store.get(&name)
            && let Some(block) = opened(&name, &bytes)
        {
            return Ok(block.to_vec());
        }
        let compressed = self.inner.compress(data)?;
        // Not synced: every block is checked against its hash when it is read.
        // And not tidied one by one either: the store walks itself only when
        // it may be full, and then makes room for a tenth of its ceiling.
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
            *hash = keys::digest(piece);
        }
    };

    let mut shares = pieces.chunks(share).zip(hashes.chunks_mut(share));
    let first = shares.next();
    std::thread::scope(|scope| {
        for (pieces, hashes) in shares {
            scope.spawn(move || hash(pieces, hashes));
        }
        // The calling thread takes a share too, rather than waiting idle.
        if let Some((pieces, hashes)) = first {
            hash(pieces, hashes);
        }
    });

    let mut whole = Sha256::new();
    // The name it is kept under first: an entry that ended up under another
    // name -- moved, or written over by a writer that took the wrong file --
    // is not that name's, however whole its bytes are.
    whole.update(&(name.len() as u64).to_le_bytes());
    whole.update(name.as_bytes());
    whole.update(&(entry.len() as u64).to_le_bytes());
    for hash in &hashes {
        whole.update(hash);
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

/// Where the folded base image is kept in the step store.
///
/// Its own domain, so it can never be a step's address; the manifest's digest,
/// so another image is another tree; and the epoch computed from the code that
/// folds it, so a change there does not serve a tree the old code made.
fn base_key(digest: &str) -> String {
    named(&[
        b"atomos base tree",
        &crate::epoch::BASE_TREE.to_le_bytes(),
        digest.as_bytes(),
    ])
}

/// Where what was read of a package index is kept: its own domain, the source
/// that reads it, and the index's hash.
fn index_key(sha256: &str) -> String {
    named(&[
        b"atomos package index",
        &crate::epoch::INDEX.to_le_bytes(),
        sha256.as_bytes(),
    ])
}

/// Where a rescue shell is kept: its own domain, the code that takes it out
/// of its package, and the package's hash.
fn rescue_key(sha256: &str) -> String {
    named(&[
        b"atomos rescue shell",
        &crate::epoch::RESCUE.to_le_bytes(),
        sha256.as_bytes(),
    ])
}

/// Where a recipe's result is kept: its own domain, and the key the recipe
/// worked out -- which already names the code that built it.
fn recipe_key(key: &[u8; 32]) -> String {
    named(&[b"atomos recipe result", key])
}

/// Where the last answer about an outside is kept: its own domain, and the
/// outside as its module names it.
fn remembered_under(source: &str) -> String {
    // The third form, which holds the release files as they were verified,
    // their dates among them (Q-277, Q-328): one kept in an earlier form is
    // not found, and the build that cannot ask is told so, rather than read
    // with release files it never had.
    named(&[
        b"atomos upstream last answered, as verified",
        source.as_bytes(),
    ])
}

/// Where a registry's token address is kept: its own domain, the registry and
/// the repository, because a token is for one repository.
fn token_source_under(registry: &str, repository: &str) -> String {
    named(&[
        b"atomos registry tokens from",
        registry.as_bytes(),
        repository.as_bytes(),
    ])
}

/// A name in the store: the fields, each with its length in front so none can
/// be written to look like the start of the next, hashed.
fn named(fields: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hex::encode(hasher.finish())
}

/// A digest as the store spells a key: hexadecimal, without the algorithm.
fn hex(digest: &Digest) -> String {
    digest.to_string().replace("sha256:", "")
}

#[cfg(test)]
mod tests {
    use super::{Cache, remembered_under, sealed};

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
    fn the_cache_keeps_its_packages_under_the_one_ceiling_it_keeps_the_rest_under() {
        // Q-213: Debian's packages beside the steps are the cache's too --
        // the oldest of them goes when a result is kept in a full cache, and
        // what is not a package stays.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-ceiling-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let pool = root.join("packages").join(crate::pool::DIRECTORY);
        let old = pool.join(format!("{}{}", "e".repeat(64), crate::pool::ENDING));
        std::fs::create_dir_all(&pool).expect("the packages' folder");
        std::fs::write(&old, vec![0u8; 4_000]).expect("a package");
        std::fs::write(pool.join(".being-written.atomos"), vec![0u8; 4_000])
            .expect("a package still being written");
        std::thread::sleep(std::time::Duration::from_millis(20));
        let cache = Cache::within(root, 4_000).expect("a small cache");
        cache
            .keep_rescue_shell(&"d".repeat(64), &[1u8; 500])
            .expect("kept");
        assert!(!old.exists(), "the oldest");
        assert!(pool.join(".being-written.atomos").exists(), "no package");
        assert!(
            cache.rescue_shell(&"d".repeat(64)).is_some(),
            "what was kept"
        );
        // And told to be fresh, under the same one.
        assert!(Cache::fresh_within(root, 4_000).is_ok());
    }
}
