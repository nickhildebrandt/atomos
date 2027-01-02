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
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One store.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyValueStore {
    /// Described in [`Self::BLOCK`] as `name`.
    pub name: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `memory`.
    #[serde(default)]
    pub memory: Option<Spanned<Size>>,
    /// Described in [`Self::BLOCK`] as `evicting`.
    ///
    /// Valkey's "key eviction".
    pub evicting: Spanned<bool>,
    /// Described in [`Self::BLOCK`] as `machines`.
    ///
    /// The pool holds its append-only file. Where one machine may hold
    /// workloads' data, a consequence ([`crate::workload::placement`]). A
    /// machine that provides a network is refused in it (F11).
    #[serde(default)]
    pub machines: Option<Spanned<Vec<Spanned<String>>>>,
    /// Described in [`Self::BLOCK`] as `backed_up`.
    #[serde(default)]
    pub backed_up: Option<Spanned<bool>>,
}

impl Described for KeyValueStore {
    const BLOCK: &'static Block = {
        let (name, memory, evicting, machines, backed_up) = match None::<&Self> {
            Some(Self {
                name,
                memory,
                evicting,
                machines,
                backed_up,
            }) => (
                Some(name),
                Some(memory),
                Some(evicting),
                Some(machines),
                Some(backed_up),
            ),
            None => (None, None, None, None, None),
        };
        &Block {
            name: "KeyValueStore",
            help: "A Valkey key-value store, used as a cache or a queue.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the store's name, which a workload's `key_value_stores` names; one \
                            namespace with the databases, buckets and volumes",
                    ),
                    "Its name, by which a workload refers to it, and which no other database, \
                        key-value store, bucket or volume of the project has.",
                )
                .naming("a key-value store's name"),
                Field::of(
                    memory,
                    "memory",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on every store, its maxmemory; 256MiB is recommended",
                    ),
                    "The most memory it holds its keys in, Valkey's `maxmemory`.",
                )
                .recommending(crate::workload::choices::recommended_store_memory),
                Field::of(
                    evicting,
                    "evicting",
                    Kind::Fact,
                    Absence::Refused(
                        "whether it evicts the least recently used key when full -- a cache -- or \
                            keeps every key and persists -- a queue; only what it is for says",
                    ),
                    "Whether a key-value store drops the least recently used key when it is \
                        full, as a cache does, or keeps every key and persists it, as a queue \
                        does.",
                ),
                Field::of(
                    machines,
                    "machines",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on a store that does not evict, where several single \
                            machines that provide no network may hold workloads' data, the one \
                            whose pool holds it; refused on one that evicts, where one machine \
                            may, and naming a machine that provides a network",
                    ),
                    "The one machine whose pool keeps what it persists, where it keeps every key \
                        and several machines may hold the workloads' data.",
                )
                .naming("machine names"),
                Field::of(
                    backed_up,
                    "backed_up",
                    Kind::Standard,
                    Absence::Standard(
                        "backed up, the standard, where the store does not evict; written only \
                            `false` -- the warning `not-backed-up` -- and refused on a store that \
                            evicts, which keeps nothing; `true`, the standard written, is refused",
                    ),
                    "Whether what it persists is backed up: `false` leaves it out, which the \
                        build warns of.",
                ),
            ],
        }
    };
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
