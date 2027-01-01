// SPDX-License-Identifier: Apache-2.0

//! The planner of migrations (roadmap M16.2, its first part;
//! atomos-migrations §2.5, §2.9): a pure, deterministic function from the
//! fleet as it is observed, the signed target and the modules'
//! declarations (M16.1) to the plan -- a directed acyclic graph of
//! migration instances, each bound to its subject, ordered by edges that
//! each say why.
//!
//! - [`Observed`]: each unit with the version it runs, its generation
//!   vector, its bindings and its place; each consistency group with the
//!   component whose state it holds, its members and the generation it
//!   has made effective; the applications of foreign images.
//! - [`Target`]: the releases a unit may stop at, oldest first, each with
//!   the generation vector its build carries
//!   ([`atomos_modulekit::migration::vector::Vector::carried`]), the last
//!   the target; the bindings the target's images need; the sites in
//!   order; whether it is an automatic update.
//! - [`compose`]: the [`Plan`], or the [`Refusal`] that names why no plan
//!   exists -- the edge a component lacks, the orders that contradict.
//!
//! How it plans:
//!
//! 1. **Paths** ([`path`]): the units that share a group of two members or
//!    more move together, a cohort; each cohort's stops are the fewest
//!    releases that every component it carries reaches over its declared
//!    edges and its step rules, never onto a denied generation, each
//!    one-step component through every generation between.
//! 2. **Mixed windows**: a group whose members would run further apart
//!    than its component's window is moved by one exclusive pass, an
//!    outage; the path with the fewest such passes is planned, and the
//!    shortest shown beside it where it is another. A unit alone skips as
//!    its rules let it.
//! 3. **Phases** ([`plan`]): a group's expands before the first of its
//!    members takes the pass's release; its finalisation after the last;
//!    its contracts, converts and background conversions after its
//!    finalisation; the next pass after all of it.
//! 4. **Order inside a cluster**: servers before agents, a database
//!    cluster's primary last after its switchover, the plane's machines
//!    after every other machine of their pass and the cohorts of the plane
//!    last (Q-472, Q-511), the sites in their order (Q-385).
//! 5. **Foreign images** (Q-603): an application without a module is
//!    changed by the strategy its project wrote, its snapshot first, its
//!    class at least a pause.
//! 6. **The breaking-change check** ([`approval`], decided.md "'Breaking'
//!    is detected by itself"): an automatic update runs only where it
//!    needs no new binding and no outage or convert.
//!
//! 7. **Budgets** ([`budget`]): each group's derived by the structure
//!    function from what its kind needs (§2.6), the one admission
//!    predicate beside them.
//! 8. **In time** ([`schedule`]): the plan laid back from the deadline
//!    under the budgets (Q-607), a shortage explained; each instance's
//!    range and its source ([`cost`]); each service's impact ([`impact`]).
//!
//! The ledger per machine, whose hops are the costs' first source, is
//! `atomos-machine-ledger`'s ([`cost::Estimate::isolated`]).

pub mod approval;
pub mod budget;
pub mod cost;
mod fleet;
pub mod impact;
pub mod path;
pub mod plan;
pub mod schedule;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use atomos_modulekit::migration::Migrations;
use atomos_modulekit::migration::application::{Governance, Holdings};
use atomos_modulekit::migration::names::{Generation, Name};
use atomos_modulekit::migration::vector::Vector;

use crate::contract::{Group, Unit};
use crate::planner::approval::Binding;
use crate::planner::budget::{Need, Redundancy};
use crate::planner::path::Edge;
use crate::planner::plan::{Contradiction, Plan};

pub use crate::planner::fleet::Composer;

/// What a unit does in its cluster (Kubernetes' version skew policy: a
/// kubelet is never newer than its API server).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// A k3s server: the control plane and etcd.
    Server,
    /// A k3s agent.
    Agent,
    /// No member of a cluster.
    Alone,
}

/// Where a unit stands in the fleet: its site, its cluster and role, and
/// whether it runs the project's plane.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    /// The site it is at.
    pub site: String,
    /// The cluster it is a member of, where it is one.
    pub cluster: Option<String>,
    /// What it does there.
    pub role: Role,
    /// Whether it runs the project's plane (Q-511).
    pub plane: bool,
}

/// A unit as observed: the attested report of decision 0098 and what its
/// build's record carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// The unit.
    pub unit: Unit,
    /// The version it runs, blessed.
    pub version: String,
    /// Its binary generation of each component it runs: its build's
    /// vector.
    pub running: Vector,
    /// What its settings bind: networks with ports, pools, secrets, its
    /// partitioning.
    pub bindings: BTreeSet<Binding>,
    /// Where it stands.
    pub place: Place,
}

/// A consistency group as observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consistency {
    /// The group.
    pub group: Group,
    /// What kind of group it is, and what it needs of its members to
    /// serve (§2.6).
    pub need: Need,
    /// The component whose state it holds.
    pub component: Name,
    /// Its members.
    pub members: Vec<Unit>,
    /// The generation of its component it has made effective: what it
    /// writes (§2.8).
    pub effective: Generation,
    /// Its primary, for a database cluster: the member that hands over
    /// last.
    pub primary: Option<Unit>,
}

/// An application whose image the target changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change<'a> {
    /// The application, by its name in the project.
    pub application: String,
    /// What governs its change: its module's contract, or the strategy
    /// its project wrote for a foreign image.
    pub governance: Governance<'a>,
    /// How many instances serve.
    pub instances: NonZeroU32,
    /// What it keeps that a change could lose.
    pub holdings: Holdings,
}

/// The fleet as it is observed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Observed {
    /// Every unit.
    pub machines: Vec<Machine>,
    /// Every consistency group.
    pub groups: Vec<Consistency>,
}

/// A release a unit may take: a version published, with the vector its
/// build carries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Release {
    /// The version, its build's moment (Q-325): versions sort as moments.
    pub version: String,
    /// The generation of each component its build carries.
    pub carries: Vector,
}

/// The signed target, and the releases on the way to it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Target<'a> {
    /// The releases a unit may stop at, the target last: the barriers kept
    /// and the version published.
    pub releases: Vec<Release>,
    /// What each unit's settings bind under the target.
    pub bindings: BTreeMap<Unit, BTreeSet<Binding>>,
    /// The sites, in the order they are rolled (Q-385).
    pub sites: Vec<String>,
    /// The applications whose image it changes.
    pub changes: Vec<Change<'a>>,
    /// Whether it is an automatic update, signed by the plane's scoped key
    /// (Q-381) rather than by the administrators.
    pub automatic: bool,
    /// The groups whose outage the administrators accept (Q-607): each
    /// one's budget its whole membership, its outage stated in the plan and
    /// signed with it.
    pub accepted: BTreeSet<Group>,
}

/// Every module's declarations, by the module's name.
#[derive(Debug, Clone, Copy)]
pub struct Declared<'a> {
    /// The modules' declarations.
    modules: &'a BTreeMap<&'static str, Migrations>,
}

impl<'a> Declared<'a> {
    /// The declarations of `modules`, which the module registry has
    /// checked (M16.1's rules over every declaration of a build).
    #[must_use]
    pub fn new(modules: &'a BTreeMap<&'static str, Migrations>) -> Self {
        Self { modules }
    }

    /// Every component declared, by its name.
    fn components(self) -> BTreeMap<Name, &'a atomos_modulekit::migration::Component> {
        self.modules
            .values()
            .flat_map(Migrations::components)
            .map(|component| (component.name(), component))
            .collect()
    }
}

atomos_error::error! {
    /// Why no plan exists.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The target names no release.
        #[error("the target names no release")]
        NoRelease,
        /// A unit of the fleet is no member of the observed fleet, or two
        /// units share a number.
        #[error("{0} is named by a group, or twice, and is no one unit of the fleet")]
        Unknown(Unit),
        /// No path reaches the target: the edge a component lacks.
        #[error("no path reaches the target: {0}")]
        Unreachable(Box<Edge>),
        /// A unit runs a version newer than the target: versions only go
        /// forward (Q-383).
        #[error("{unit} runs {running}, newer than the target {target}")]
        Ahead {
            /// The unit.
            unit: Unit,
            /// What it runs.
            running: String,
            /// The target's version.
            target: String,
        },
        /// The orders asked of one pass contradict each other: a cycle of them.
        #[error("the orders contradict each other: {0}")]
        Contradictory(Contradiction),
        /// An outage accepted of a group the fleet does not have.
        #[error("the outage of {0} is accepted, and the fleet has no such group")]
        UnknownGroup(Group),
    }
}

/// The plan that moves the fleet `observed` to `target` under the
/// modules' declarations `declared`: the same plan, to the byte of its
/// canonical form ([`Plan::canonical`]), for the same inputs in any order.
///
/// # Errors
///
/// [`Refusal`]: no release, a group naming a unit the fleet does not
/// have, an outage accepted of a group it does not have, a target no path
/// reaches, or orders that contradict.
pub fn compose(
    observed: &Observed,
    target: &Target<'_>,
    declared: Declared<'_>,
) -> Result<Plan, Refusal> {
    let mut releases = target.releases.clone();
    releases.sort();
    releases.dedup();
    let Some(last) = releases.last() else {
        return Err(Refusal::NoRelease);
    };
    let machines = by_unit(&observed.machines)?;
    for group in &observed.groups {
        if let Some(stranger) = group
            .members
            .iter()
            .chain(&group.primary)
            .find(|unit| !machines.contains_key(unit))
        {
            return Err(Refusal::Unknown(*stranger));
        }
    }
    if let Some(&stranger) = target
        .accepted
        .iter()
        .find(|&&accepted| !observed.groups.iter().any(|group| group.group == accepted))
    {
        return Err(Refusal::UnknownGroup(stranger));
    }
    if let Some(ahead) = machines
        .values()
        .find(|machine| machine.version > last.version)
    {
        return Err(Refusal::Ahead {
            unit: ahead.unit,
            running: ahead.version.clone(),
            target: last.version.clone(),
        });
    }
    let components = declared.components();
    let rules = path_rules(&components, observed, &releases);
    let mut layout = plan::Layout::new(observed, target, &releases);
    for (first, cohort) in cohorts(observed, &machines) {
        let units: BTreeMap<Unit, path::Running> = cohort
            .iter()
            .filter_map(|unit| {
                let machine = machines.get(unit)?;
                let running = path::Running {
                    version: machine.version.clone(),
                    vector: machine.running.clone(),
                };
                Some((*unit, running))
            })
            .collect();
        let groups = observed
            .groups
            .iter()
            .filter(|group| group.members.len() >= 2 && cohort.contains(&group.members[0]))
            .map(|group| (group.group, (group.component, group.members.clone())))
            .collect();
        let paths = path::find(&path::Cohort { units, groups }, &releases, &rules)
            .map_err(Refusal::Unreachable)?;
        layout.cohort(
            first,
            &cohort,
            &paths.planned,
            paths.shorter.as_ref(),
            &components,
        );
    }
    // Each group with the budget the structure function gives it (§2.6),
    // its whole membership where its outage is accepted: what the signed
    // plan holds a rollout to.
    let redundancy = Redundancy::of(&observed.groups, &target.accepted);
    for group in &observed.groups {
        layout.group(
            group.group,
            &group.members,
            redundancy.budget(group.group),
            target.accepted.contains(&group.group),
        );
    }
    layout.changes();
    layout.finish().map_err(Refusal::Contradictory)
}

/// The machines by their units.
///
/// # Errors
///
/// [`Refusal::Unknown`], for a unit two machines name.
fn by_unit(machines: &[Machine]) -> Result<BTreeMap<Unit, &Machine>, Refusal> {
    let mut by_unit = BTreeMap::new();
    for machine in machines {
        if by_unit.insert(machine.unit, machine).is_some() {
            return Err(Refusal::Unknown(machine.unit));
        }
    }
    Ok(by_unit)
}

/// Each declared component's rules, with every generation known of it:
/// the releases', the units' and the groups'.
fn path_rules<'a>(
    components: &BTreeMap<Name, &'a atomos_modulekit::migration::Component>,
    observed: &Observed,
    releases: &[Release],
) -> BTreeMap<Name, path::Rules<'a>> {
    components
        .iter()
        .map(|(&name, &component)| {
            let mut published: Vec<Generation> = releases
                .iter()
                .filter_map(|release| release.carries.get(name))
                .chain(
                    observed
                        .machines
                        .iter()
                        .filter_map(|machine| machine.running.get(name)),
                )
                .chain(
                    observed
                        .groups
                        .iter()
                        .filter(|group| group.component == name)
                        .map(|group| group.effective),
                )
                .collect();
            published.sort_unstable();
            published.dedup();
            (
                name,
                path::Rules {
                    component,
                    published,
                },
            )
        })
        .collect()
}

/// The cohorts of the fleet: the units joined by a group of two members or
/// more, each by its first unit.
fn cohorts(
    observed: &Observed,
    machines: &BTreeMap<Unit, &Machine>,
) -> BTreeMap<Unit, BTreeSet<Unit>> {
    // Union by the smallest unit: each unit's cohort is named by the
    // smallest unit it reaches.
    let mut root: BTreeMap<Unit, Unit> = machines.keys().map(|&unit| (unit, unit)).collect();
    for group in observed
        .groups
        .iter()
        .filter(|group| group.members.len() >= 2)
    {
        for pair in group.members.windows(2) {
            let (one, other) = (find(&root, pair[0]), find(&root, pair[1]));
            let (low, high) = (one.min(other), one.max(other));
            root.insert(high, low);
        }
    }
    let mut cohorts: BTreeMap<Unit, BTreeSet<Unit>> = BTreeMap::new();
    for &unit in machines.keys() {
        cohorts.entry(find(&root, unit)).or_default().insert(unit);
    }
    cohorts
}

/// The unit `unit`'s cohort's name in `root`: the unit its links lead to.
fn find(root: &BTreeMap<Unit, Unit>, mut unit: Unit) -> Unit {
    while let Some(&up) = root.get(&unit).filter(|&&up| up != unit) {
        unit = up;
    }
    unit
}

#[cfg(test)]
mod tests;
