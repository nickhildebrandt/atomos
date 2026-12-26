// SPDX-License-Identifier: Apache-2.0

//! The entries a version keeps its workloads' data in (research
//! `platform-services.md` §4.1 item 2; decision 0097): each database
//! cluster and each database of one, named by its cluster's name and its
//! own, each key-value store that does not
//! evict, each bucket and each volume -- a store that evicts keeps nothing,
//! and taking it out loses nothing.
//!
//! The machine that takes an update counts each entry the version it runs
//! keeps and the update does not as a deletion, before it writes a byte
//! (`atomos_update::braked`), under the velocity brake's approvals: the
//! version without it withdraws the object that holds its data. A workload
//! is none of them, so a workload taken out or renamed counts nothing --
//! but for its mounts: a volume's claim stands in the namespace of the
//! workload that mounts it, so until the CSI driver retains each volume
//! apart (roadmap M19.29; decision 0148 as amended 2026-12-25) each mount is
//! kept as `<workload>/<volume>`, and a workload that mounts a volume, taken
//! out or renamed, is counted.

use atomos_brake::kept::{Entry, Kept, Kind};

use super::Platform;

/// What `platform` keeps.
#[must_use]
pub fn of(platform: &Platform<'_>) -> Kept {
    let entry = |kind, name: &str| Entry {
        kind,
        name: name.to_owned(),
    };
    let clusters = platform.database_clusters.iter().flat_map(|cluster| {
        std::iter::once(entry(Kind::DatabaseCluster, &cluster.declared.name.value)).chain(
            cluster
                .declared
                .databases
                .value
                .iter()
                .map(move |database| {
                    entry(
                        Kind::Database,
                        &format!("{}/{}", cluster.declared.name.value, database.name.value),
                    )
                }),
        )
    });
    let stores = platform
        .key_value_stores
        .iter()
        .filter(|store| !store.declared.evicting.value)
        .map(|store| entry(Kind::KeyValueStore, &store.declared.name.value));
    let buckets = platform
        .buckets
        .iter()
        .map(|bucket| entry(Kind::Bucket, &bucket.declared.name.value));
    let volumes = platform
        .volumes
        .iter()
        .map(|volume| entry(Kind::Volume, &volume.declared.name.value));
    let mounts = platform.workloads.iter().flat_map(|running| {
        let workload = running.declaration.declared;
        workload.mounts.iter().map(move |mount| {
            entry(
                Kind::Mount,
                &format!("{}/{}", workload.name.value, mount.volume.value),
            )
        })
    });
    Kept::of(
        clusters
            .chain(stores)
            .chain(buckets)
            .chain(volumes)
            .chain(mounts),
    )
}
