// SPDX-License-Identifier: Apache-2.0

//! What `atomos validate` prints of a project's workloads and entries:
//! each, with what this part derives of it, each line with the line of the
//! project file it follows from (decision 0100: "derived, and printed with
//! the line it follows from"), the cluster that runs each workload and the
//! objects it is given among them. The continuity objectives each resource
//! needs, and the sites' working hours, are [`super::objectives`]'s. What
//! other rows derive -- the ingress, the login, the mail, an entry's
//! objects -- is said where they are built, and is absent here rather than
//! a placeholder.

use std::collections::BTreeMap;
use std::fmt;

use atomos_brake::kept::{Kept, Kind as KeptKind};

use super::derivation::Answer;
use super::entry::Entry;
use super::placement::Placement;
use super::reference::{self, Scope};
use super::{Context, Copies, Declared, Platform, findings};
use crate::error::{Error, Location};
use crate::project::{ImageFile, Project};
use crate::schema::at;
use crate::warnings::Warning;

/// One line of the print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// What it is about: `workload shop`, `bucket shop-media`.
    pub subject: String,
    /// Which of its aspects: `runs`, `placement`, `database: credential`.
    pub aspect: String,
    /// What is derived.
    pub said: String,
    /// The line of the project file it follows from, where one does.
    pub from: Option<Location>,
}

impl fmt::Display for Said {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let from = self
            .from
            .map_or_else(String::new, |from| format!(" (:{})", from.line));
        write!(
            formatter,
            "{}  {}  {}{from}",
            self.subject, self.aspect, self.said
        )
    }
}

/// What `validate` says of a project's workloads and entries.
#[derive(Debug, Default)]
pub struct Shown {
    /// Every line, workloads first, then the entries, then what each needs
    /// to continue and the sites' working hours, then the memory each
    /// machine is asked for.
    pub said: Vec<Said>,
    /// What their lines raise.
    pub findings: Vec<Warning>,
    /// What each machine is asked for, which [`sizes`] says a member's
    /// size by.
    pub asked: Asked,
}

/// What the project asks of its machines' memory, as [`Shown`]'s lines
/// sum it.
#[derive(Debug, Default)]
pub struct Asked {
    /// What stands on each machine named, by its name.
    pub placed: BTreeMap<String, crate::requirements::Standing>,
    /// What the scheduler spreads over the machines that may run it.
    pub spread: crate::requirements::Standing,
}

/// One line, of `subject`'s `aspect`.
fn line(subject: &str, aspect: &str, said: impl fmt::Display, from: Option<Location>) -> Said {
    Said {
        subject: subject.to_owned(),
        aspect: aspect.to_owned(),
        said: said.to_string(),
        from,
    }
}

/// What `project`, read from `path`, says of its workloads and entries --
/// its machines' `files` read, as [`Context::of`] takes them: nothing where
/// it declares none.
///
/// # Errors
///
/// As [`Platform::of`]: a placement on a machine its file says provides a
/// network, which the project's file alone cannot tell.
pub fn of(
    project: &Project,
    path: &str,
    files: &[(&crate::project::Entry, &str, &ImageFile)],
) -> Result<Shown, Error> {
    let declared = [Declared::by_the_project(project, path)];
    if declared[0].is_empty() {
        return Ok(Shown::default());
    }
    let context = Context::of(project, files);
    let platform = Platform::of(&context, &declared)?;
    let domain = context.domain.unwrap_or_default();
    let mut said = workloads_said(&platform, domain);
    let scope = Scope {
        trust: super::Trust::Project,
        domain,
    };
    let entries: Vec<(&dyn Entry, Location)> = platform
        .database_clusters
        .iter()
        .map(|cluster| (cluster as &dyn Entry, at(&cluster.declared.name)))
        .chain(
            platform
                .key_value_stores
                .iter()
                .map(|store| (store as &dyn Entry, at(&store.declared.name))),
        )
        .chain(
            platform
                .buckets
                .iter()
                .map(|bucket| (bucket as &dyn Entry, at(&bucket.declared.name))),
        )
        .chain(
            platform
                .volumes
                .iter()
                .map(|volume| (volume as &dyn Entry, at(&volume.declared.name))),
        )
        .collect();
    let kept = super::kept::of(&platform);
    for (entry, named) in entries {
        let subject = format!("{} {}", entry.kind().word(), entry.name());
        said.push(line(
            &subject,
            "kept",
            kept_said(&kept, entry.kind(), entry.name()),
            Some(named),
        ));
        let placement = entry.placement(scope);
        let from = placement.derived().and_then(Placement::from);
        said.push(line(&subject, "placement", said_of(&placement), from));
        said.push(line(
            &subject,
            "protection",
            said_of(&entry.protection(scope)),
            Some(named),
        ));
        said.push(line(
            &subject,
            "observation",
            said_of(&entry.observation(scope)),
            Some(named),
        ));
        said.push(line(
            &subject,
            "upgrade",
            said_of(&entry.upgrade(scope)),
            Some(named),
        ));
    }
    said.extend(super::objectives::said(&platform));
    said.extend(super::objectives::hours(project));
    let (memory_said, asked) = memory(&platform);
    said.extend(memory_said);
    Ok(Shown {
        said,
        asked,
        findings: findings::weighed(
            findings::raised(&platform)
                .into_iter()
                // Raised at the project's own lines: of that project alone.
                .map(|warning| warning.in_the_project(&project.name.value))
                .collect(),
            crate::project::scale(project).tier(),
        ),
    })
}

/// What the version keeps of the entry `name` of the kind `kind`, among
/// `kept` (decision 0097 as amended 2026-12-25): taking out what it keeps is
/// a deletion the velocity brake counts -- a cluster with its databases, a
/// volume with each workload's mount of it; a store that evicts keeps
/// nothing.
fn kept_said(kept: &Kept, kind: super::registry::EntryKind, name: &str) -> String {
    use super::registry::EntryKind;
    let word = match kind {
        EntryKind::DatabaseCluster => KeptKind::DatabaseCluster,
        EntryKind::KeyValueStore => KeptKind::KeyValueStore,
        EntryKind::Bucket => KeptKind::Bucket,
        EntryKind::Volume => KeptKind::Volume,
    };
    let (within, mounted) = (format!("{name}/"), format!("/{name}"));
    let named: Vec<String> = kept
        .entries()
        .filter(|entry| {
            (entry.kind == word && entry.name == name)
                || (word == KeptKind::DatabaseCluster
                    && entry.kind == KeptKind::Database
                    && entry.name.starts_with(&within))
                || (word == KeptKind::Volume
                    && entry.kind == KeptKind::Mount
                    && entry.name.ends_with(&mounted))
        })
        .map(ToString::to_string)
        .collect();
    if named.is_empty() {
        return "nothing: a store that evicts keeps nothing, and taking it out loses nothing"
            .to_owned();
    }
    format!(
        "{} by the version; taking it out is a deletion the velocity brake counts (decision \
         0097)",
        named.join(", ")
    )
}

/// What `platform`'s workloads say: how and where each runs, the cluster
/// and the objects it is given, its identity and each reference's six
/// derivations.
fn workloads_said(platform: &Platform<'_>, domain: &str) -> Vec<Said> {
    let mut said = Vec::new();
    for running in &platform.workloads {
        let workload = running.declaration.declared;
        let subject = format!("workload {}", workload.name.value);
        let scope = Scope {
            trust: running.declaration.trust,
            domain,
        };
        let copies = match &running.copies {
            Copies::Bounded { least, most } if most.0 > least.0 => (
                format!(
                    "{} to {} copies, as their processor and memory use ask, never more than \
                     the machines carry beside what each keeps for itself (decision 0431)",
                    least.0, most.0
                ),
                Some(most.1),
            ),
            Copies::Bounded { least, .. } => (format!("{} copies", least.0), Some(least.1)),
            Copies::One { volume, at } => (format!("once, as it mounts {volume}"), Some(*at)),
            Copies::Unwritten => ("copies not written".to_owned(), None),
        };
        said.push(line(&subject, "runs", copies.0, copies.1));
        said.push(match &platform.cluster {
            Some(cluster) => line(
                &subject,
                "cluster",
                format!("the cluster of the site {}", cluster.site.name),
                Some(cluster.site.at),
            ),
            None => line(
                &subject,
                "cluster",
                "none: no site writes one (sites.cluster), and nothing runs it",
                Some(at(&workload.name)),
            ),
        });
        // Its copies and its memory not written are said as such by the
        // choices, which hold the file: no objects follow until they are.
        // A workload that mounts a volume is given none until the volume's
        // claim is built.
        let bound = if running.declaration.placement.machines().is_some() {
            "; its pods on the nodes of its placement"
        } else {
            ""
        };
        let objects = super::objects::of(running, &super::projection::Generations::new())
            .map_or_else(
                |_| "none until its copies and its memory are written".to_owned(),
                |objects| {
                    if objects.is_empty() {
                        return "none until the claims of the volumes it mounts are built (roadmap \
                            M19.29)"
                        .to_owned();
                    }
                    let named: Vec<String> = objects
                        .iter()
                        .map(|object| format!("{} {}", object.kind(), object.named()))
                        .collect();
                    format!(
                        "{}; its image by its digest, never pulled; its memory its request and \
                     its limit{bound}",
                        named.join(", ")
                    )
                },
            );
        said.push(line(&subject, "objects", objects, Some(at(&workload.name))));
        said.push(line(
            &subject,
            "placement",
            &running.declaration.placement,
            running.declaration.placement.from(),
        ));
        said.extend(set_said(&subject, running));
        said.push(line(
            &subject,
            "identity",
            scope.identity(&workload.name.value),
            Some(at(&workload.name)),
        ));
        for referred in reference::of(platform, running) {
            let kind = referred.kind().word();
            let from = referred.written();
            for (aspect, answer) in [
                ("instance", said_of(&referred.instance(scope))),
                ("credential", said_of(&referred.credential(scope))),
                ("reach", said_of(&referred.reach(scope))),
                ("projection", said_of(&referred.projection(scope))),
                ("observation", said_of(&referred.observation(scope))),
                ("protection", said_of(&referred.protection(scope))),
            ] {
                said.push(line(&subject, &format!("{kind}: {aspect}"), answer, from));
            }
        }
    }
    said
}

/// What the set of `running`, the workload `subject`, is and how it meets
/// the loss of a machine and a drain (roadmap M5.12), each with the line it
/// follows from: nothing where its copies are not written, which the
/// choices refuse.
fn set_said(subject: &str, running: &super::Running<'_>) -> Vec<Said> {
    let Some(set) = super::disruption::derived(running) else {
        return Vec::new();
    };
    set.said()
        .into_iter()
        .map(|(aspect, said)| line(subject, aspect, said, Some(set.from)))
        .collect()
}

/// An answer as the print says it.
fn said_of<T: fmt::Display>(answer: &Answer<T>) -> String {
    answer.to_string()
}

/// The memory each machine is asked for by what stands on it, summed
/// (Q-505): a cluster's on each of its machines, a store's that does not
/// evict on its one, a workload's that runs with its local entries on
/// theirs; and, apart, what the scheduler spreads -- a workload's at its
/// most copies, what its load may ask (decision 0431). The project holds no
/// record of a machine's hardware -- an inventory is read where the machine
/// is -- so the sum is printed for a person to compare, not compared.
fn memory(platform: &Platform<'_>) -> (Vec<Said>, Asked) {
    let mut placed: BTreeMap<String, (u64, Vec<String>)> = BTreeMap::new();
    let mut spread = (0_u64, Vec::new());
    let mut asked = Asked::default();
    let mut add = |placement: &Placement, name: &str, bytes: u64, tasks: u64| {
        if let Some(machines) = placement.machines() {
            for machine in machines {
                let (sum, names) = placed.entry(machine.clone()).or_default();
                *sum = sum.saturating_add(bytes);
                names.push(name.to_owned());
                let standing = asked.placed.entry(machine.clone()).or_default();
                standing.memory = standing.memory.saturating_add(bytes);
                standing.tasks = standing.tasks.max(tasks);
            }
        } else {
            spread.0 = spread.0.saturating_add(bytes);
            spread.1.push(name.to_owned());
            asked.spread.memory = asked.spread.memory.saturating_add(bytes);
            asked.spread.tasks = asked.spread.tasks.max(tasks);
        }
    };
    for cluster in &platform.database_clusters {
        if let Some(memory) = &cluster.declared.memory {
            add(
                &cluster.placement,
                &cluster.declared.name.value,
                memory.value.bytes(),
                crate::requirements::DATABASE_POD_TASKS,
            );
        }
    }
    for store in &platform.key_value_stores {
        if let Some(memory) = &store.declared.memory {
            add(
                &store.placement,
                &store.declared.name.value,
                memory.value.bytes(),
                0,
            );
        }
    }
    for running in &platform.workloads {
        let workload = running.declaration.declared;
        if let (Some(memory), Some(most)) = (&workload.memory, running.copies.most()) {
            add(
                &running.declaration.placement,
                &workload.name.value,
                memory.value.bytes().saturating_mul(u64::from(most)),
                0,
            );
        }
    }
    // Every sum adds one written memory at least, none of them nothing.
    let gib = |bytes: u64| {
        let bytes = std::num::NonZeroU64::new(bytes).unwrap_or(std::num::NonZeroU64::MIN);
        crate::schema::units::Size::of_bytes(bytes).to_string()
    };
    let mut said: Vec<Said> = placed
        .into_iter()
        .map(|(machine, (sum, names))| {
            line(
                &format!("machine {machine}"),
                "memory",
                format!(
                    "{} asked for by {}; printed, not compared: no record of its hardware is \
                     known to the project (Q-505)",
                    gib(sum),
                    names.join(", ")
                ),
                None,
            )
        })
        .collect();
    if !spread.1.is_empty() {
        said.push(line(
            "the scheduler",
            "memory",
            format!(
                "{} at the most copies, spread over the machines that may run it: {}",
                gib(spread.0),
                spread.1.join(", ")
            ),
            None,
        ));
    }
    (said, asked)
}

/// For each member of a site's cluster on which something stands -- what
/// is placed on it, and its part of what the scheduler spreads over the
/// members -- the least size of a machine that holds it, and the least
/// that holds it twice ([`crate::requirements::member_holding`], roadmap
/// M5.288): one line each, a size a person can buy by, said as estimated
/// until a member's margin is measured with a database cluster on it
/// (roadmap M5.292); the reckoning is the manual's
/// (`how-a-configuration-is-checked`). `members` are the
/// members' names with their machines' configurations.
#[must_use]
pub fn sizes(asked: &Asked, members: &[(&str, &crate::schema::Config)]) -> Vec<Said> {
    let count = u64::try_from(members.len()).unwrap_or(u64::MAX).max(1);
    let size = |bytes: Option<u64>| {
        bytes.map_or_else(
            || "more than 1 TiB".to_owned(),
            |bytes| match bytes >> 30 {
                1024 => "1 TiB".to_owned(),
                gibibytes => format!("{gibibytes} GiB"),
            },
        )
    };
    members
        .iter()
        .filter_map(|(name, config)| {
            let placed = asked.placed.get(*name).copied().unwrap_or_default();
            let standing = crate::requirements::Standing {
                memory: placed
                    .memory
                    .saturating_add(asked.spread.memory.div_ceil(count)),
                tasks: placed.tasks.max(asked.spread.tasks),
            };
            (standing != crate::requirements::Standing::default()).then(|| {
                line(
                    &format!("machine {name}"),
                    "size",
                    format!(
                        "holds what stands on it from {}; comfortable from {} (estimated)",
                        size(crate::requirements::member_holding(config, standing, 1)),
                        size(crate::requirements::member_holding(config, standing, 2)),
                    ),
                    None,
                )
            })
        })
        .collect()
}
