// SPDX-License-Identifier: Apache-2.0

//! What `atomos validate` prints of a project's workloads and entries:
//! each, with what this part derives of it, each line with the line of the
//! project file it follows from (decision 0100: "derived, and printed with
//! the line it follows from"). The continuity objectives each resource
//! needs, and the sites' working hours, are [`super::objectives`]'s. What
//! other rows derive -- the ingress, the login, the mail -- is said where
//! they are built, and is absent here rather than a placeholder.

use std::collections::BTreeMap;
use std::fmt;

use super::derivation::Answer;
use super::entry::Entry;
use super::placement::Placement;
use super::reference::{self, Scope};
use super::{Context, Copies, Declared, Platform, findings};
use crate::error::{Error, Location};
use crate::project::{MachineFile, Project};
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
    files: &[(&crate::project::Entry, &str, &MachineFile)],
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
    for (entry, named) in entries {
        let subject = format!("{} {}", entry.kind().word(), entry.name());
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
    said.extend(memory(&platform));
    Ok(Shown {
        said,
        findings: findings::weighed(
            findings::raised(&platform),
            crate::project::scale(project).tier(),
        ),
    })
}

/// What `platform`'s workloads say: how and where each runs, its identity
/// and each reference's six derivations.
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
            Copies::Written(count, at) => (format!("{count} copies"), Some(*at)),
            Copies::One { volume, at } => (format!("once, as it mounts {volume}"), Some(*at)),
            Copies::Unwritten => ("copies not written".to_owned(), None),
        };
        said.push(line(&subject, "runs", copies.0, copies.1));
        said.push(line(
            &subject,
            "placement",
            &running.declaration.placement,
            running.declaration.placement.from(),
        ));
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

/// An answer as the print says it.
fn said_of<T: fmt::Display>(answer: &Answer<T>) -> String {
    answer.to_string()
}

/// The memory each machine is asked for by what stands on it, summed
/// (Q-505): a cluster's on each of its machines, a store's that does not
/// evict on its one, a workload's that runs with its local entries on
/// theirs; and, apart, what the scheduler spreads. The project holds no
/// record of a machine's hardware -- an inventory is read where the machine
/// is -- so the sum is printed for a person to compare, not compared.
fn memory(platform: &Platform<'_>) -> Vec<Said> {
    let mut placed: BTreeMap<String, (u64, Vec<String>)> = BTreeMap::new();
    let mut spread = (0_u64, Vec::new());
    let mut add = |placement: &Placement, name: &str, bytes: u64| {
        if let Some(machines) = placement.machines() {
            for machine in machines {
                let (sum, names) = placed.entry(machine.clone()).or_default();
                *sum = sum.saturating_add(bytes);
                names.push(name.to_owned());
            }
        } else {
            spread.0 = spread.0.saturating_add(bytes);
            spread.1.push(name.to_owned());
        }
    };
    for cluster in &platform.database_clusters {
        if let Some(memory) = &cluster.declared.memory {
            add(
                &cluster.placement,
                &cluster.declared.name.value,
                memory.value.bytes(),
            );
        }
    }
    for store in &platform.key_value_stores {
        if let Some(memory) = &store.declared.memory {
            add(
                &store.placement,
                &store.declared.name.value,
                memory.value.bytes(),
            );
        }
    }
    for running in &platform.workloads {
        let workload = running.declaration.declared;
        if let (Some(memory), Some(copies)) = (&workload.memory, running.copies.count()) {
            add(
                &running.declaration.placement,
                &workload.name.value,
                memory.value.bytes().saturating_mul(u64::from(copies)),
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
                "{} spread over the machines that may run it: {}",
                gib(spread.0),
                spread.1.join(", ")
            ),
            None,
        ));
    }
    said
}
