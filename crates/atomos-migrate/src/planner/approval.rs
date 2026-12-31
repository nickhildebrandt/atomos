// SPDX-License-Identifier: Apache-2.0

//! The breaking-change check, folded into the planner (decided.md, "The
//! build service, updates": "'Breaking' is detected by itself";
//! atomos-migrations §2.9).
//!
//! decided.md's check: an update is unproblematic where every binding a
//! machine's settings hold still meets the new image and no new binding is
//! needed -- no new network needing a port, no new pool, no new vault
//! secret, no changed partitioning; then it installs by itself, otherwise
//! it is reported. In the planner's terms an automatic update -- the
//! plane's, within its scoped key (Q-381) -- runs by itself only where it
//! needs no new binding, **and** where its plan holds no outage and no
//! conversion of stored data. That second half is the research's addition
//! beyond decided.md's check (§2.9): a security update that silently takes
//! a service down or converts data is another act than a package raised,
//! and it follows from Q-358's "applies exactly what it showed": such an
//! act is an administrator's to sign. Every other plan waits for an
//! administrator's publication, under their own signature alone (decision
//! 0418).

use std::collections::BTreeSet;
use std::fmt;

use atomos_modulekit::migration::declaration::ImpactClass;

use crate::contract::Unit;
use crate::planner::plan::{Act, Instance, Subject};
use crate::planner::{Observed, Target};

/// What a machine's settings bind that an image must meet (decided.md's
/// list).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Binding {
    /// A network that needs a port, by its name.
    Port(String),
    /// A pool, or a dataset of one, by its name.
    Pool(String),
    /// An entry of the vault, by its name: what the entry holds is never
    /// here.
    Vault(String),
    /// The machine's partitioning, by what describes it whole: a changed
    /// partitioning is a binding the machine does not hold.
    Partitioning(String),
}

impl fmt::Display for Binding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Port(network) => write!(formatter, "a port on the network {network}"),
            Self::Pool(pool) => write!(formatter, "the pool {pool}"),
            Self::Vault(entry) => write!(formatter, "the vault entry {entry}"),
            Self::Partitioning(layout) => write!(formatter, "the partitioning {layout}"),
        }
    }
}

/// Why a plan waits for an administrator's publication.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Breaking {
    /// It is the administrators' publication: no automatic update.
    Published,
    /// A unit needs a binding its settings do not hold.
    NewBinding {
        /// The unit.
        unit: Unit,
        /// The binding.
        binding: Binding,
    },
    /// An instance of it takes a service down.
    Outage(Subject),
    /// An instance of it converts stored data.
    Convert(Subject),
}

impl fmt::Display for Breaking {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let subject = |subject: &Subject| match subject {
            Subject::Fleet => "the fleet".to_owned(),
            Subject::Unit(unit) => unit.to_string(),
            Subject::Group(group) => group.to_string(),
            Subject::Application(name) => format!("the application {name}"),
        };
        match self {
            Self::Published => formatter.write_str("the administrators publish it"),
            Self::NewBinding { unit, binding } => {
                write!(formatter, "{unit} needs {binding}, which it does not bind")
            }
            Self::Outage(of) => write!(formatter, "it takes {} down", subject(of)),
            Self::Convert(of) => write!(formatter, "it converts the data of {}", subject(of)),
        }
    }
}

/// Whether a plan runs by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// An automatic update that breaks nothing: it runs by itself, its
    /// pauses shown as any publication's are.
    Automatic,
    /// It waits for an administrator's publication, signed by the
    /// administrator alone (decision 0418), for each reason named, in
    /// order.
    Administrators(BTreeSet<Breaking>),
}

/// Whether the plan of `instances`, moving `observed` to `target`, runs by
/// itself.
pub(crate) fn decide(observed: &Observed, target: &Target<'_>, instances: &[Instance]) -> Approval {
    let mut breaking = BTreeSet::new();
    if !target.automatic {
        breaking.insert(Breaking::Published);
    }
    for machine in &observed.machines {
        for binding in target
            .bindings
            .get(&machine.unit)
            .into_iter()
            .flatten()
            .filter(|binding| !machine.bindings.contains(binding))
        {
            breaking.insert(Breaking::NewBinding {
                unit: machine.unit,
                binding: binding.clone(),
            });
        }
    }
    // An outage the administrators accepted is an administrator's to sign
    // (Q-607, decision 0418).
    breaking.extend(
        target
            .accepted
            .iter()
            .map(|&group| Breaking::Outage(Subject::Group(group))),
    );
    for instance in instances {
        if instance.impact == Some(ImpactClass::Outage) {
            breaking.insert(Breaking::Outage(instance.subject.clone()));
        }
        if matches!(instance.act, Act::Convert(_) | Act::Background(_)) {
            breaking.insert(Breaking::Convert(instance.subject.clone()));
        }
    }
    if breaking.is_empty() {
        Approval::Automatic
    } else {
        Approval::Administrators(breaking)
    }
}
