// SPDX-License-Identifier: Apache-2.0

//! What the workloads' and the entries' lines raise (decision 0154): each a
//! held finding of the catalogue, raised at the line that weakens, about its
//! entry or its workload as the subject an acknowledgement names.
//!
//! - [`LOCAL_STATE`]: a workload that keeps its state on a local volume and
//!   runs once -- raised only where it is provable (F2, 2026-12-20).
//! - [`DATABASE_MIGRATES_AT_START`]: `migrations: { at_start: true }`.
//! - [`DATABASE_PASSWORD`]: `password_authentication: scram-sha-256`.
//! - [`NOT_BACKED_UP`]: `backed_up: false`.
//! - [`UNBUILT_WORKLOADS`]: anything declared at all, while what runs it is
//!   not built (§6a: a field accepted and not acted on is said) -- the
//!   images' delivery (roadmap M5.35), each workload of a local image by
//!   its name, which every build takes and nothing deploys until the lock
//!   list pins it (Q-709), each kind of entry's provider
//!   ([`super::objects::PROVIDERS`]), and a cluster, where no site has
//!   one. Its facts name each, so that what is built changes them.
//! - what a workload's `metrics` raise, as a native service's do
//!   ([`crate::observation::raised`]).

use super::objects::PROVIDERS;
use super::{Platform, Trust};
use crate::schema::at;
use crate::warnings::{
    DATABASE_MIGRATES_AT_START, DATABASE_PASSWORD, LOCAL_STATE, NOT_BACKED_UP, UNBUILT_WORKLOADS,
    Warning,
};

/// What `platform`'s workloads raise.
fn of_workloads(platform: &Platform<'_>) -> Vec<Warning> {
    let mut raised = Vec::new();
    for running in &platform.workloads {
        let workload = running.declaration.declared;
        let name = &workload.name.value;
        // F2 (2026-12-20), "warn only where it is provable": a workload that
        // mounts a volume runs once, and a single copy with a local volume
        // is provably down while its machine is. Copies each with a volume
        // of their own -- F2's other cases -- wait for replconfig (M5.116),
        // which gives a volume more than one machine, and the runtime-data
        // rule's volume per replica (M5.117).
        if let Some(mount) = workload.mounts.first() {
            raised.push(
                Warning::held(
                    &LOCAL_STATE,
                    format!("volume: {}; copies: 1", mount.volume.value),
                    format!(
                        "{name} keeps its state on the local volume {} and runs once: while \
                         its machine is down or maintained, it is down, and what the volume \
                         holds is as safe as its pool and its backup",
                        mount.volume.value
                    ),
                )
                .at("workloads.mounts.volume", at(&mount.volume))
                .of(name.clone()),
            );
        }
        if let Some(at_start) = workload
            .migrations
            .as_ref()
            .and_then(|migrations| migrations.value.at_start.as_ref())
        {
            raised.push(
                Warning::held(
                    &DATABASE_MIGRATES_AT_START,
                    "migrations: at_start",
                    format!(
                        "{name} migrates its database itself when it starts: its pods act as \
                         the database's owner, every version change is exclusive with a \
                         snapshot first, and the migrator is no longer apart from the runtime"
                    ),
                )
                .at("workloads.migrations.at_start", at(at_start))
                .of(name.clone()),
            );
        }
        // What its `metrics` raise (decision 0278 sections 1 and 5).
        raised.extend(crate::observation::raised(
            &crate::observation::Observed::workload("", workload),
            "workloads",
        ));
    }
    raised
}

/// The first line of the project's that declares a workload or an entry,
/// and its field: where what nothing runs yet is said.
fn first_declared(platform: &Platform<'_>) -> Option<(&'static str, crate::error::Location)> {
    let project = |trust: super::Trust| trust == super::Trust::Project;
    let names = platform
        .workloads
        .iter()
        .filter(|running| project(running.declaration.trust))
        .map(|running| ("workloads", at(&running.declaration.declared.name)))
        .chain(
            platform
                .database_clusters
                .iter()
                .filter(|cluster| project(cluster.trust))
                .map(|cluster| ("database_clusters", at(&cluster.declared.name))),
        )
        .chain(
            platform
                .key_value_stores
                .iter()
                .filter(|store| project(store.trust))
                .map(|store| ("key_value_stores", at(&store.declared.name))),
        )
        .chain(
            platform
                .buckets
                .iter()
                .filter(|bucket| project(bucket.trust))
                .map(|bucket| ("buckets", at(&bucket.declared.name))),
        )
        .chain(
            platform
                .volumes
                .iter()
                .filter(|volume| project(volume.trust))
                .map(|volume| ("volumes", at(&volume.declared.name))),
        );
    names.min_by_key(|(_, location)| (location.line, location.column))
}

/// What runs the project's workloads and entries that is not there: a
/// cluster, where no site has one; the images' delivery, where it declares
/// a workload, and each workload of a local image by its name; each kind of
/// entry's provider, where it declares one.
fn unbuilt(platform: &Platform<'_>) -> Vec<String> {
    let project = |trust: Trust| trust == Trust::Project;
    let mut unbuilt = Vec::new();
    if platform.cluster.is_none() {
        unbuilt.push("a cluster: no site writes one (sites.cluster)".to_owned());
    }
    if platform
        .workloads
        .iter()
        .any(|running| project(running.declaration.trust))
    {
        unbuilt.push(
            "the images on the cluster's machines, which nothing pulls (roadmap M5.35)".to_owned(),
        );
    }
    // Q-709 and the coordinator's ruling of 2026-12-28: a workload of a
    // local image is built -- every build takes its image and keeps it by
    // its digest -- and not deployed until the lock list pins it; said by
    // the workload's name, never left silent.
    for running in &platform.workloads {
        let workload = running.declaration.declared;
        if let (true, Some(local)) = (project(running.declaration.trust), &workload.local_image) {
            unbuilt.push(format!(
                "{}'s local image {}, which every build takes and keeps by its digest and \
                 nothing deploys until the lock list pins it (roadmap M5.35)",
                workload.name.value, local.value
            ));
        }
    }
    let declared = [
        platform
            .database_clusters
            .iter()
            .any(|cluster| project(cluster.trust)),
        platform
            .key_value_stores
            .iter()
            .any(|store| project(store.trust)),
        platform.buckets.iter().any(|bucket| project(bucket.trust)),
        platform.volumes.iter().any(|volume| project(volume.trust)),
    ];
    for (provider, declared) in PROVIDERS.iter().zip(declared) {
        if declared {
            unbuilt.push(format!(
                "each {}'s objects, from {} (roadmap {})",
                provider.kind, provider.by, provider.row
            ));
        }
    }
    unbuilt
}

/// Every finding `platform`'s lines raise, each for its facts -- what an
/// acknowledgement's digest binds -- and not yet weighed ([`weighed`]).
#[must_use]
pub fn raised(platform: &Platform<'_>) -> Vec<Warning> {
    let mut raised: Vec<Warning> = first_declared(platform)
        .map(|(field, location)| {
            let unbuilt = unbuilt(platform);
            Warning::held(
                &UNBUILT_WORKLOADS,
                unbuilt.join("; "),
                format!(
                    "the project's workloads are given to its cluster as objects derived from \
                     their lines, and what runs them is not there yet: {}",
                    unbuilt.join("; ")
                ),
            )
            .at(field, location)
        })
        .into_iter()
        .collect();
    raised.extend(of_workloads(platform));
    for cluster in &platform.database_clusters {
        for database in &cluster.declared.databases.value {
            if let Some(method) = &database.password_authentication {
                raised.push(
                    Warning::held(
                        &DATABASE_PASSWORD,
                        format!("password_authentication: {}", method.value.word()),
                        format!(
                            "{} takes a password ({}, inside TLS) from an outside system, \
                             where a certificate proves more and leaks less",
                            database.name.value,
                            method.value.word()
                        ),
                    )
                    .at(
                        "database_clusters.databases.password_authentication",
                        at(method),
                    )
                    .of(database.name.value.clone()),
                );
            }
        }
    }
    let declined = platform
        .key_value_stores
        .iter()
        .map(|store| {
            (
                &store.declared.name,
                &store.declared.backed_up,
                "key_value_stores",
            )
        })
        .chain(
            platform
                .buckets
                .iter()
                .map(|bucket| (&bucket.declared.name, &bucket.declared.backed_up, "buckets")),
        )
        .chain(
            platform
                .volumes
                .iter()
                .map(|volume| (&volume.declared.name, &volume.declared.backed_up, "volumes")),
        );
    for (name, backed_up, block) in declined {
        if let Some(written) = backed_up.as_ref().filter(|written| !written.value) {
            raised.push(
                Warning::held(
                    &NOT_BACKED_UP,
                    format!("{block}.backed_up: false"),
                    format!(
                        "{} is written out of the backup: what it holds is gone with its \
                         disks, and comes back only as its workload fetches or rebuilds it",
                        name.value
                    ),
                )
                .at(format!("{block}.backed_up"), at(written))
                .of(name.value.clone()),
            );
        }
    }
    raised
}

/// `raised`, each weighed by the project alone (Q-617, roadmap M4.83): its
/// own impact against the `tier` of the project's scale, as every finding
/// about the project as a whole is, which no machine's exposure raises.
#[must_use]
pub fn weighed(raised: Vec<Warning>, tier: crate::risk::Tier) -> Vec<Warning> {
    raised
        .into_iter()
        .map(|warning| match warning.entry.impact {
            Some(impact) => warning.weighed(crate::risk::severity(impact, tier)),
            None => warning,
        })
        .collect()
}
