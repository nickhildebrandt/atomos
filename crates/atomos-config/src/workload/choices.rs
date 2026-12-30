// SPDX-License-Identifier: Apache-2.0

//! The choices of the entries and the workloads, each where it applies
//! (decision 0100, D7; research `platform-services.md` §4.3): every one not
//! written is refused with the line to copy, together with the rest of the
//! project's ([`crate::choices`]).
//!
//! | Choice | Applies | Recommended |
//! | --- | --- | --- |
//! | `database_clusters.machines` | several machines hold workloads' data | two of them |
//! | `database_clusters.memory` | always | 1GiB |
//! | `database_clusters.databases.connection_limit` | a cluster of several databases | nothing |
//! | `key_value_stores.memory` | always | 256MiB |
//! | `key_value_stores.machines` | it does not evict, and several machines hold data | its workload's |
//! | `volumes.machines` | several machines hold data | its workload's |
//! | `workloads.minimum_replicas` | it mounts no volume | 2 |
//! | `workloads.maximum_replicas` | it mounts no volume | nothing |
//! | `workloads.memory` | always | nothing |
//! | `workloads.uses.restore` | both keep data that is backed up | `together` |

use std::num::NonZeroU64;

use atomos_yaml::Spanned;

use super::placement::Placement;
use super::{Context, Declared, Platform};
use crate::choices::Missing;
use crate::error::Error;
use crate::project::{Entry, ImageFile, Project};
use crate::schema::units::Size;
use crate::schema::workloads::Restore;

/// The memory recommended for one instance of a database cluster: enough
/// for a small application's working set, from which its settings follow
/// (DAS-301).
pub const CLUSTER_MEMORY: NonZeroU64 = match NonZeroU64::new(1024 << 20) {
    Some(bytes) => bytes,
    None => panic!("a recommended memory is more than none"),
};

/// The memory recommended for a key-value store's `maxmemory`.
pub const STORE_MEMORY: NonZeroU64 = match NonZeroU64::new(256 << 20) {
    Some(bytes) => bytes,
    None => panic!("a recommended memory is more than none"),
};

/// The fewest copies recommended for a workload: two, so that one serves
/// while the other restarts or its machine is maintained (the owner,
/// 2026-12-20: what runs twice is updated and maintained with no error
/// anybody sees).
pub const MINIMUM_REPLICAS: u32 = 2;

/// Where a missing choice of an entry or a workload is filled, and with
/// what: each entry by its index in the project's list
/// (`atomos_config::recommended`, the tests' helper).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fill {
    /// A cluster's `machines`.
    ClusterMachines(usize, Vec<String>),
    /// A cluster's `memory`, in bytes.
    ClusterMemory(usize, NonZeroU64),
    /// The `connection_limit` of a cluster's database, which nothing
    /// recommends.
    ConnectionLimit(usize, usize),
    /// A store's `memory`, in bytes.
    StoreMemory(usize, NonZeroU64),
    /// A store's `machines`.
    StoreMachines(usize, Vec<String>),
    /// A volume's `machines`.
    VolumeMachines(usize, Vec<String>),
    /// A workload's `minimum_replicas`.
    MinimumReplicas(usize, u32),
    /// A workload's `maximum_replicas`, which nothing recommends.
    MaximumReplicas(usize),
    /// A workload's `memory`, which nothing recommends.
    WorkloadMemory(usize),
    /// The `restore` of a workload's use.
    Restore(usize, usize, Restore),
}

/// A size as a file writes it.
fn size(bytes: NonZeroU64) -> String {
    Size::of_bytes(bytes).to_string()
}

/// What atomos recommends for a workload's `minimum_replicas`, as a file
/// writes it: the schema registry's recommendation (`Field::recommend`),
/// where no `maximum_replicas` below it is written.
pub(crate) fn recommended_minimum_replicas() -> String {
    MINIMUM_REPLICAS.to_string()
}

/// What atomos recommends for a database cluster's `memory`.
pub(crate) fn recommended_cluster_memory() -> String {
    size(CLUSTER_MEMORY)
}

/// What atomos recommends for a key-value store's `memory`.
pub(crate) fn recommended_store_memory() -> String {
    size(STORE_MEMORY)
}

/// What atomos recommends for the `restore` of a workload's use: to one
/// instant, as one consistency group.
pub const RESTORE: Restore = Restore::Together;

/// What atomos recommends for the `restore` of a workload's use, as a file
/// writes it.
pub(crate) fn recommended_restore() -> String {
    RESTORE.word().to_owned()
}

/// One missing choice of `project`'s at `path`.
struct Asked<'a> {
    /// The project file.
    path: &'a str,
    /// What goes missing.
    missing: &'a mut Vec<Missing>,
}

impl Asked<'_> {
    /// A field of the entry named `name` in the block `block`, not written.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one part of a refusal's text"
    )]
    fn field(
        &mut self,
        (block, name): (&str, &Spanned<String>),
        field: &str,
        line: &str,
        recommended: Option<String>,
        why: &str,
        set: &str,
        fill: Fill,
    ) {
        self.missing.push(Missing {
            path: self.path.to_owned(),
            field: format!("{block}.{field}"),
            after: name.defined.line(),
            replaces: None,
            text: format!("{}{line}", crate::choices::indent_of(name)),
            recommended,
            why: why.to_owned(),
            command: format!("atomos project set {block}.{}.{set}", name.value),
            fill: crate::choices::Fill::Platform(fill),
        });
    }
}

/// The machines a store or a volume of a workload is recommended on: those
/// its workload's other local entries stand on, where one is written, else
/// the first machine that may hold data -- at most `most` of them, a store
/// standing on one.
fn recommended_machines(
    platform: &Platform<'_>,
    context: &Context<'_>,
    entry: &str,
    most: usize,
) -> Vec<String> {
    let user = platform.workloads.iter().find(|running| {
        let workload = running.declaration.declared;
        workload.volumes().any(|name| name.value == entry)
            || workload
                .key_value_stores
                .iter()
                .any(|name| name.value == entry)
    });
    let placed = user.and_then(|running| {
        let workload = running.declaration.declared;
        let volumes = workload
            .volumes()
            .filter_map(|name| platform.volume(&name.value))
            .map(|volume| &volume.placement);
        let stores = workload
            .key_value_stores
            .iter()
            .filter_map(|name| platform.key_value_store(&name.value))
            .map(|store| &store.placement);
        volumes
            .chain(stores)
            .find_map(Placement::machines)
            .map(|machines| machines.iter().take(most).cloned().collect::<Vec<_>>())
    });
    placed.unwrap_or_else(|| {
        context
            .holders
            .iter()
            .take(1)
            .map(|machine| machine.name.to_owned())
            .collect()
    })
}

/// Every choice of `project`'s entries and workloads, read from `path`, not
/// written where it applies, added to `missing` -- its machines' `files`
/// read, as [`Context::of`] takes them, so that a machine that provides a
/// network is never recommended.
///
/// # Errors
///
/// As [`Platform::of`]: a placement on a machine its file says provides a
/// network, which the project's file alone cannot tell.
pub fn gathered(
    project: &Project,
    path: &str,
    files: &[(&Entry, &str, &ImageFile)],
    missing: &mut Vec<Missing>,
) -> Result<(), Error> {
    let declared = [Declared::by_the_project(project, path)];
    if declared[0].is_empty() {
        return Ok(());
    }
    let context = Context::of(project, files);
    let platform = Platform::of(&context, &declared)?;
    let mut asked = Asked { path, missing };
    clusters(&mut asked, &platform, &context);
    for (index, store) in platform.key_value_stores.iter().enumerate() {
        let named = ("key_value_stores", &store.declared.name);
        if store.declared.memory.is_none() {
            asked.field(
                named,
                "memory",
                &format!("memory: {}  # its maxmemory", size(STORE_MEMORY)),
                Some(size(STORE_MEMORY)),
                "how much it may hold before it evicts or refuses writes: a session cache's or \
                 a small queue's, and its container's limit is derived above it",
                &format!("memory={}", size(STORE_MEMORY)),
                Fill::StoreMemory(index, STORE_MEMORY),
            );
        }
        if store.placement == Placement::Unwritten {
            let machines = recommended_machines(&platform, &context, &store.declared.name.value, 1);
            asked.field(
                named,
                "machines",
                &format!(
                    "machines: [{}]  # the pool that holds its append-only file",
                    machines.join(", ")
                ),
                Some(machines.join(", ")),
                "a store that does not evict persists on one machine's pool, the same as its \
                 workload's other local entries",
                &format!("machines={}", machines.join(",")),
                Fill::StoreMachines(index, machines),
            );
        }
    }
    for (index, volume) in platform.volumes.iter().enumerate() {
        let named = ("volumes", &volume.declared.name);
        if volume.placement == Placement::Unwritten {
            let machines =
                recommended_machines(&platform, &context, &volume.declared.name.value, usize::MAX);
            asked.field(
                named,
                "machines",
                &format!(
                    "machines: [{}]  # the pools that hold it",
                    machines.join(", ")
                ),
                Some(machines.join(", ")),
                "a volume is held on a machine's pool, the same as its workload's other local \
                 entries",
                &format!("machines={}", machines.join(",")),
                Fill::VolumeMachines(index, machines),
            );
        }
    }
    workloads(&mut asked, &platform);
    Ok(())
}

/// The clusters' choices.
fn clusters(asked: &mut Asked<'_>, platform: &Platform<'_>, context: &Context<'_>) {
    for (index, cluster) in platform.database_clusters.iter().enumerate() {
        let named = ("database_clusters", &cluster.declared.name);
        if cluster.placement == Placement::Unwritten {
            let machines: Vec<String> = context
                .holders
                .iter()
                .take(2)
                .map(|machine| machine.name.to_owned())
                .collect();
            asked.field(
                named,
                "machines",
                &format!(
                    "machines: [{}]  # an instance on each, in no order",
                    machines.join(", ")
                ),
                Some(machines.join(", ")),
                "a standby on a second machine serves while the first is down or maintained, and \
                 a planned switchover loses nothing (the owner, 2026-12-20); one machine \
                 alone pauses its applications whenever it does",
                &format!("machines={}", machines.join(",")),
                Fill::ClusterMachines(index, machines),
            );
        }
        if cluster.declared.memory.is_none() {
            asked.field(
                named,
                "memory",
                &format!(
                    "memory: {}  # one instance's: its settings follow",
                    size(CLUSTER_MEMORY)
                ),
                Some(size(CLUSTER_MEMORY)),
                "one instance's memory, from which its buffers, its working memory and its \
                 connections are derived (DAS-301): a small application's working set",
                &format!("memory={}", size(CLUSTER_MEMORY)),
                Fill::ClusterMemory(index, CLUSTER_MEMORY),
            );
        }
        let databases = &cluster.declared.databases.value;
        if databases.len() > 1 {
            for (database_index, database) in databases.iter().enumerate() {
                if database.connection_limit.is_some() {
                    continue;
                }
                asked.field(
                    ("database_clusters.databases", &database.name),
                    "connection_limit",
                    &format!(
                        "connection_limit: {}  # its share of the cluster's connections",
                        crate::choices::COUNT
                    ),
                    None,
                    "a cluster of several databases shares its connections, and how many each \
                     needs only its application's load says; each share bounds its \
                     application's login roles (DAS-106)",
                    &format!("connection_limit={}", crate::choices::COUNT),
                    Fill::ConnectionLimit(index, database_index),
                );
            }
        }
    }
}

/// The workloads' choices.
fn workloads(asked: &mut Asked<'_>, platform: &Platform<'_>) {
    for (index, running) in platform.workloads.iter().enumerate() {
        let workload = running.declaration.declared;
        let named = ("workloads", &workload.name);
        let unmounted = workload.mounts.is_empty();
        if unmounted && workload.minimum_replicas.is_none() {
            let (least, why) = match &workload.maximum_replicas {
                Some(most) if most.value < MINIMUM_REPLICAS => (
                    most.value,
                    "as many as the `maximum_replicas` written, fewer than the two recommended \
                     at the fewest: the fewest are never more than the most (decision 0431)",
                ),
                _ => (
                    MINIMUM_REPLICAS,
                    "two copies at the fewest, spread over the machines that may run them: \
                     one serves while the other restarts or its machine is maintained (the \
                     owner, 2026-12-20)",
                ),
            };
            asked.field(
                named,
                "minimum_replicas",
                &format!("minimum_replicas: {least}  # the fewest copies that run"),
                Some(least.to_string()),
                why,
                &format!("minimum_replicas={least}"),
                Fill::MinimumReplicas(index, least),
            );
        }
        if unmounted && workload.maximum_replicas.is_none() {
            asked.field(
                named,
                "maximum_replicas",
                &format!(
                    "maximum_replicas: {}  # the most copies that run under load",
                    crate::choices::COUNT
                ),
                None,
                "the bound the operator sets: atomos adds copies as the workload's processor \
                 and memory use rise and gives them back as they fall, never more than this \
                 nor than the machines carry; written equal to `minimum_replicas`, it runs \
                 that many always (the owner, 2026-12-27; decision 0431)",
                &format!("maximum_replicas={}", crate::choices::COUNT),
                Fill::MaximumReplicas(index),
            );
        }
        if workload.memory.is_none() {
            asked.field(
                named,
                "memory",
                &format!(
                    "memory: {}  # the memory one copy is granted",
                    crate::choices::AMOUNT
                ),
                None,
                "what one copy may take, its request and its limit: too little and it is \
                 killed, too much and it starves the rest; only the application's own load says",
                &format!("memory={}", crate::choices::AMOUNT),
                Fill::WorkloadMemory(index),
            );
        }
        for (use_index, used) in workload.uses.iter().enumerate() {
            let applies = used.restore.is_none()
                && platform
                    .workload(&used.workload.value)
                    .is_some_and(|other| {
                        platform.restore_applies(workload, other.declaration.declared)
                    });
            if applies {
                asked.missing.push(Missing {
                    path: asked.path.to_owned(),
                    field: "workloads.uses.restore".to_owned(),
                    after: used.workload.defined.line(),
                    replaces: None,
                    text: format!(
                        "{}restore: {}  # restored to one instant with {}",
                        crate::choices::indent_of_key(&used.workload, "workload"),
                        RESTORE.word(),
                        used.workload.value
                    ),
                    recommended: Some(recommended_restore()),
                    why: format!(
                        "{} and {} both keep data that is backed up: restored together, they \
                         come back to one instant, as one consistency group (per-service \
                         restore §4.2)",
                        workload.name.value, used.workload.value
                    ),
                    command: format!(
                        "atomos project set workloads.{}.uses.{}.restore={}",
                        workload.name.value,
                        used.workload.value,
                        RESTORE.word()
                    ),
                    fill: crate::choices::Fill::Platform(Fill::Restore(index, use_index, RESTORE)),
                });
            }
        }
    }
}
