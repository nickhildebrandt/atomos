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
use atomos_modulekit::Rootfs;
use atomos_oci::Digest;
use atomos_oci::digest;

use sha2::{Digest as _, Sha256};

use crate::keys::{self, Key};
use crate::layer;

/// Where a build looks first and leaves its results.
///
/// Two stores, in two directories, because they hold two kinds of thing and
/// the keys would otherwise share a space: a step's key and a blob's digest
/// are both sixty-four hexadecimal characters and mean entirely different
/// things.
#[derive(Debug, Default)]
pub struct Cache {
    /// What steps produced. Absent means a build that neither reads nor
    /// writes — which is what every test and `--fresh` want, and is a real
    /// answer rather than a disabled one.
    steps: Option<Store>,
    /// What the registry served, by the digest it was served under.
    blobs: Option<Store>,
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
        let root = root.into();
        Ok(Self {
            steps: Some(Store::open(root.join("steps"))?),
            blobs: Some(Store::open(root.join("blobs"))?),
        })
    }

    /// Put a step's stored result into the image, if there is one.
    ///
    /// Answers whether the step still has to be run.
    pub fn restore(&self, key: &Key, image: &mut Rootfs) -> bool {
        let Some(store) = &self.steps else {
            return false;
        };
        let Ok(Some(bytes)) = store.get(&key.to_string()) else {
            return false;
        };
        // A layer that cannot be applied is a miss like any other. It has
        // already changed part of the image by the time it fails, which is
        // why the step is run afterwards: running it over what the layer
        // managed to put there is what the step would do anyway.
        if layer::apply(image, &bytes).is_err() {
            return false;
        }
        // The changes the layer made are the step's own, and the step is not
        // going to run; dropping them keeps the next step's layer to what the
        // next step did.
        image.take_changes();
        true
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
    ) -> Result<(), String> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let bytes = layer::encode(image, changed);
        store
            .put(&key.to_string(), &bytes)
            .map_err(|error| atomos_modulekit::said(&error))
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
    /// - **that it is a tree at all** — an empty one is no base image.
    ///
    /// Somebody who rewrote the tree together with its hash would pass. The
    /// owner has accepted that: whoever can do it is already on the machine,
    /// with the step store and the build itself within reach.
    ///
    /// Anything that fails a check is a miss, and the layers are folded again.
    #[must_use]
    pub fn base_tree(&self, digest: &str) -> Option<Rootfs> {
        let bytes = self.steps.as_ref()?.get(&base_key(digest)).ok()??;
        let (noted, layer) = bytes.split_at_checked(NOTED)?;
        if keys::digest(layer) != noted {
            return None;
        }
        let mut tree = Rootfs::new();
        layer::apply(&mut tree, layer).ok()?;
        // Restoring it is not something a step did.
        tree.take_changes();
        (!tree.is_empty()).then_some(tree)
    }

    /// Keep the base image as a tree, so that the next build with the same
    /// manifest does not unpack and fold its layers again.
    ///
    /// # Errors
    ///
    /// The message the cache gave. Never fatal, like every other write to it.
    pub fn keep_base_tree(&self, digest: &str, tree: &Rootfs) -> Result<(), String> {
        let Some(store) = &self.steps else {
            return Ok(());
        };
        let everything: BTreeSet<String> = tree.entries().keys().cloned().collect();
        let layer = layer::encode(tree, &everything);
        let mut bytes = Vec::with_capacity(NOTED + layer.len());
        bytes.extend_from_slice(&keys::digest(&layer));
        bytes.extend_from_slice(&layer);
        store
            .put(&base_key(digest), &bytes)
            .map_err(|error| atomos_modulekit::said(&error))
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
        let bytes = self.blobs.as_ref()?.get(&hex(digest)).ok()??;
        digest::verified(digest, bytes).ok()
    }

    /// Keep what the registry served, so the next build need not ask for it.
    ///
    /// # Errors
    ///
    /// The message the cache gave, for the build report.
    pub fn keep_blob(&self, digest: &Digest, bytes: &[u8]) -> Result<(), String> {
        let Some(store) = &self.blobs else {
            return Ok(());
        };
        store
            .put(&hex(digest), bytes)
            .map_err(|error| atomos_modulekit::said(&error))
    }
}

/// How long the hash noted in front of a kept base tree is.
const NOTED: usize = 32;

/// Where the folded base image is kept in the step store.
///
/// Its own domain, so it can never be a step's key; the manifest's digest, so
/// another image is another tree; and the epoch computed from the code that
/// folds it, so a change there does not serve a tree the old code made.
fn base_key(digest: &str) -> String {
    let mut hasher = Sha256::new();
    for field in [
        &b"atomos base tree"[..],
        &crate::epoch::BASE_TREE.to_le_bytes(),
        digest.as_bytes(),
    ] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// A digest as the store spells a key: hexadecimal, without the algorithm.
fn hex(digest: &Digest) -> String {
    digest.to_string().replace("sha256:", "")
}
