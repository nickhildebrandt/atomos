// SPDX-License-Identifier: Apache-2.0

//! A key-value store, written in the project as an entry of its own (roadmap
//! M5.87; research `platform-services.md` §4.3, §5.8): one Valkey instance
//! each, from its maker's image (Q-401).
//!
//! ```yaml
//! key_value_stores:
//!   - name: shop-cache
//!     memory: 512MiB
//!     evicting: true      # a cache: the least recently used key goes when it is full
//!   - name: shop-jobs
//!     memory: 256MiB
//!     evicting: false     # a queue: nothing goes, and what it holds is persisted
//!     machines: [srv3]
//! ```
//!
//! The word is `evicting`, the study's `evicts` as the language audit of
//! 2026-12-23 spells a yes or no (its Y6: an adjective or a participle,
//! Valkey's "key eviction"); its placement word is `machines`, as every
//! stateful entry's, bounded to one (the audit's row 39).
//!
//! Whether a store evicts is a fact of the application, never guessed (D4):
//! a cache that never evicts refuses writes once full, and a queue that
//! evicts loses jobs. A store that evicts keeps nothing, so it is neither
//! placed nor backed up; one that does not keeps its append-only file on
//! the pool of the one machine it is placed on.

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::units::{Size, named};
use crate::error::Error;

/// One store.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyValueStore {
    /// Its name, unique among the project's databases, key-value stores and
    /// buckets: a workload refers to it by this name alone.
    pub name: Spanned<String>,
    /// Valkey's `maxmemory`: a choice.
    #[serde(default)]
    pub memory: Option<Spanned<Size>>,
    /// Whether the least recently used key goes when it is full (Valkey's
    /// "key eviction"): a fact, required.
    pub evicting: Spanned<bool>,
    /// The one machine whose pool holds its append-only file: a choice where
    /// it does not evict and several machines hold workloads' data, a
    /// consequence elsewhere ([`crate::workload::placement`]).
    #[serde(default)]
    pub machines: Option<Spanned<Vec<Spanned<String>>>>,
    /// Whether what it persists is backed up: absent, the standard; written
    /// `false` on a store that does not evict, a deviation acknowledged.
    #[serde(default)]
    pub backed_up: Option<Spanned<bool>>,
}

/// Each store on its own terms: its name.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, stores: &[KeyValueStore]) -> Result<(), Error> {
    for store in stores {
        named(
            path,
            "key_value_stores.name",
            &store.name,
            NAME,
            "names the store, and the binding a workload that refers to it reads",
        )?;
    }
    Ok(())
}
