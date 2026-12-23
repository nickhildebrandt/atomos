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
//! - [`UNBUILT_WORKLOADS`]: anything declared at all, while nothing runs
//!   it (§6a: a field accepted and not acted on is said).

use super::Platform;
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
                Warning::new(
                    &LOCAL_STATE,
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
                Warning::new(
                    &DATABASE_MIGRATES_AT_START,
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

/// Every finding `platform`'s lines raise.
#[must_use]
pub fn raised(platform: &Platform<'_>) -> Vec<Warning> {
    let mut raised: Vec<Warning> = first_declared(platform)
        .map(|(field, location)| {
            Warning::new(
                &UNBUILT_WORKLOADS,
                "the project's workloads and the entries that keep their data are read, \
                 checked and printed, and nothing runs them yet: the cluster that runs them \
                 is roadmap M5.87's second part",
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
                    Warning::new(
                        &DATABASE_PASSWORD,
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
                Warning::new(
                    &NOT_BACKED_UP,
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
