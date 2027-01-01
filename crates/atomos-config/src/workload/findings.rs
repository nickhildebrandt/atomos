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
//! - [`SECRET_IN_ENVIRONMENT`]: a variable whose source is `secret`.
//! - [`SECRET_IN_PUBLIC_VARIABLE`]: a secret under a variable's name a web
//!   framework puts into its pages.
//! - what a workload's `metrics` raise, as a native service's do
//!   ([`crate::observation::raised`]).

use super::Platform;
use crate::schema::at;
use crate::schema::environment;
use crate::warnings::{
    DATABASE_MIGRATES_AT_START, DATABASE_PASSWORD, LOCAL_STATE, NOT_BACKED_UP,
    SECRET_IN_ENVIRONMENT, SECRET_IN_PUBLIC_VARIABLE, Warning,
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
        raised.extend(of_secrets(workload));
        // What its `metrics` raise (decision 0278 sections 1 and 5).
        raised.extend(crate::observation::raised(
            &crate::observation::Observed::workload("", workload),
            "workloads",
        ));
    }
    raised
}

/// What `workload`'s secrets raise: its variables that hold a value, said
/// together -- their names and entries its facts, so that one more lapses
/// the acknowledgement -- at the first of them; and its secrets under a
/// name a framework makes public, the same way.
fn of_secrets(workload: &crate::schema::workloads::Workload) -> Vec<Warning> {
    let name = &workload.name.value;
    let mut raised = Vec::new();
    let sourced: Vec<(&atomos_yaml::Spanned<String>, environment::Source)> = workload
        .environment
        .iter()
        .filter_map(|variable| Some((&variable.name, variable.source()?)))
        .collect();
    let held: Vec<&(&atomos_yaml::Spanned<String>, environment::Source)> = sourced
        .iter()
        .filter(|(_, source)| source.holds_the_value())
        .collect();
    if let Some((first, _)) = held.iter().min_by_key(|(variable, _)| at(*variable)) {
        let facts: Vec<String> = held
            .iter()
            .map(|(variable, source)| format!("{}: {}", variable.value, source.entry().value))
            .collect();
        raised.push(
            Warning::held(
                &SECRET_IN_ENVIRONMENT,
                facts.join("; "),
                format!(
                    "{name} holds a secret's value in a variable -- {} -- which every process it \
                     starts inherits, which /proc/<pid>/environ shows its own user and which an \
                     error page may print: `secret_file` gives the path of a file that holds it \
                     instead",
                    held.iter()
                        .map(|(variable, _)| variable.value.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .at("workloads.environment.secret", at(*first))
            .of(name.clone()),
        );
    }
    let public: Vec<(
        &atomos_yaml::Spanned<String>,
        &environment::Source,
        environment::Public,
    )> = sourced
        .iter()
        .filter_map(|(variable, source)| {
            environment::public(&variable.value).map(|public| (*variable, source, public))
        })
        .collect();
    if let Some((first, _, _)) = public.iter().min_by_key(|(variable, _, _)| at(*variable)) {
        let facts: Vec<String> = public
            .iter()
            .map(|(variable, source, _)| format!("{}: {}", variable.value, source.entry().value))
            .collect();
        raised.push(
            Warning::held(
                &SECRET_IN_PUBLIC_VARIABLE,
                facts.join("; "),
                format!(
                    "{name} gives a secret under a name its framework puts into the web pages it \
                     serves -- {} -- where everyone who loads a page reads it",
                    public
                        .iter()
                        .map(|(variable, _, public)| format!(
                            "{}, {}'s `{}`",
                            variable.value, public.framework, public.prefix
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .at("workloads.environment.name", at(*first))
            .of(name.clone()),
        );
    }
    raised
}

/// Every finding `platform`'s lines raise, each for its facts -- what an
/// acknowledgement's digest binds -- and not yet weighed ([`weighed`]).
#[must_use]
pub fn raised(platform: &Platform<'_>) -> Vec<Warning> {
    let mut raised: Vec<Warning> = of_workloads(platform);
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
