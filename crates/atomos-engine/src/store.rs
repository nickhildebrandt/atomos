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

use crate::keys::Key;
use crate::layer;

/// Where a build looks first and leaves its results.
#[derive(Debug, Default)]
pub struct Cache {
    /// Absent means a build that neither reads nor writes — which is what
    /// every test and `--fresh` want, and is a real answer rather than a
    /// disabled one.
    store: Option<Store>,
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
        Self { store: None }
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
        Ok(Self {
            store: Some(Store::open(root)?),
        })
    }

    /// Put a step's stored result into the image, if there is one.
    ///
    /// Answers whether the step still has to be run.
    pub fn restore(&self, key: &Key, image: &mut Rootfs) -> bool {
        let Some(store) = &self.store else {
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
        let Some(store) = &self.store else {
            return Ok(());
        };
        let bytes = layer::encode(image, changed);
        store
            .put(&key.to_string(), &bytes)
            .map_err(|error| error.to_string())
    }
}
