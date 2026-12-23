// SPDX-License-Identifier: Apache-2.0

//! What an entry derives as its own, rather than a reference's (research
//! `platform-services.md` §3.2): where it is placed, how it is protected,
//! how it is observed and how it is upgraded. A reference inherits the
//! entry's protection and observation and adds its own credential, reach and
//! projection.

use super::Declaration;
use super::derivation::{Answer, Observation, Protection, Upgrade};
use super::placement::Placement;
use super::reference::Scope;
use super::registry::EntryKind;
use crate::schema::buckets::Bucket;
use crate::schema::database_clusters::DatabaseCluster;
use crate::schema::key_value_stores::KeyValueStore;
use crate::schema::volumes::Volume;

/// The four things every entry derives.
pub trait Entry {
    /// Its kind, as the registry knows it.
    fn kind(&self) -> EntryKind;
    /// Its name.
    fn name(&self) -> &str;
    /// Where it stands.
    fn placement(&self, scope: Scope<'_>) -> Answer<Placement>;
    /// What of it is backed up, and how.
    fn protection(&self, scope: Scope<'_>) -> Answer<Protection>;
    /// What is measured of it.
    fn observation(&self, scope: Scope<'_>) -> Answer<Observation>;
    /// How its engine and its data move to a newer version.
    fn upgrade(&self, scope: Scope<'_>) -> Answer<Upgrade>;
}

/// Why something is written out of the backup.
const DECLINED: &str = "written out of the backup, as content that is fetched or rebuilt";

/// A store's protection: its append-only file in its pool's snapshots,
/// unless it evicts or is written out of the backup.
#[must_use]
pub fn store_protection(store: &KeyValueStore) -> Protection {
    if store.evicting.value {
        Protection::Never("it evicts, and keeps nothing")
    } else if store
        .backed_up
        .as_ref()
        .is_some_and(|written| !written.value)
    {
        Protection::Never(DECLINED)
    } else {
        Protection::Snapshotted
    }
}

/// A bucket's protection: its shards, unless written out of the backup.
#[must_use]
pub fn bucket_protection(bucket: &Bucket) -> Protection {
    if bucket
        .backed_up
        .as_ref()
        .is_some_and(|written| !written.value)
    {
        Protection::Never(DECLINED)
    } else {
        Protection::Sharded
    }
}

/// A volume's protection: its pool's snapshots, unless written out of the
/// backup.
#[must_use]
pub fn volume_protection(volume: &Volume) -> Protection {
    if volume
        .backed_up
        .as_ref()
        .is_some_and(|written| !written.value)
    {
        Protection::Never(DECLINED)
    } else {
        Protection::Snapshotted
    }
}

impl Entry for Declaration<'_, DatabaseCluster> {
    fn kind(&self) -> EntryKind {
        EntryKind::DatabaseCluster
    }

    fn name(&self) -> &str {
        &self.declared.name.value
    }

    fn placement(&self, _scope: Scope<'_>) -> Answer<Placement> {
        Answer::Derived(self.placement.clone())
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(Protection::Archived)
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec![
                "connections",
                "replication lag",
                "transactions' age",
                "room used against its disk",
            ],
        })
    }

    fn upgrade(&self, _scope: Scope<'_>) -> Answer<Upgrade> {
        Answer::Derived(Upgrade::ReleasedMajor {
            engine: "PostgreSQL",
        })
    }
}

impl Entry for Declaration<'_, KeyValueStore> {
    fn kind(&self) -> EntryKind {
        EntryKind::KeyValueStore
    }

    fn name(&self) -> &str {
        &self.declared.name.value
    }

    fn placement(&self, _scope: Scope<'_>) -> Answer<Placement> {
        Answer::Derived(self.placement.clone())
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(store_protection(self.declared))
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec!["memory against its maxmemory", "evicted keys", "commands"],
        })
    }

    fn upgrade(&self, _scope: Scope<'_>) -> Answer<Upgrade> {
        Answer::Derived(Upgrade::PinnedImage {
            image: "valkey/valkey",
        })
    }
}

impl Entry for Declaration<'_, Bucket> {
    fn kind(&self) -> EntryKind {
        EntryKind::Bucket
    }

    fn name(&self) -> &str {
        &self.declared.name.value
    }

    fn placement(&self, _scope: Scope<'_>) -> Answer<Placement> {
        Answer::Derived(self.placement.clone())
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(bucket_protection(self.declared))
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec!["objects and bytes stored", "requests by outcome"],
        })
    }

    fn upgrade(&self, _scope: Scope<'_>) -> Answer<Upgrade> {
        Answer::Derived(Upgrade::WithAtomos {
            engine: "atomos's object storage",
        })
    }
}

impl Entry for Declaration<'_, Volume> {
    fn kind(&self) -> EntryKind {
        EntryKind::Volume
    }

    fn name(&self) -> &str {
        &self.declared.name.value
    }

    fn placement(&self, _scope: Scope<'_>) -> Answer<Placement> {
        Answer::Derived(self.placement.clone())
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(volume_protection(self.declared))
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec!["bytes used against its pool's free room"],
        })
    }

    fn upgrade(&self, _scope: Scope<'_>) -> Answer<Upgrade> {
        Answer::Derived(Upgrade::WithAtomos {
            engine: "a dataset of ZFS",
        })
    }
}
