// SPDX-License-Identifier: Apache-2.0

//! The plan: migration instances bound to their subjects, and the edges
//! that order them, each with its reason (atomos-migrations §2.5 "Output",
//! points 3 and 4; Q-385, Q-472, Q-511, Q-603).
//!
//! The graph is laid on the one dependency model's engine (decision 0159):
//! an edge `later -> earlier` is [`Relation::OrderedAfter`], and an order
//! asked of a pass that contradicts another -- a primary last in its
//! database cluster, and a server first in its cluster, where the primary
//! is an agent -- is a cycle the engine names, and no plan.
//!
//! Its canonical form ([`Plan::canonical`]) is one text for one plan,
//! whatever order the fleet was handed in: what the plan's digest (roadmap
//! M9.16) takes in.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_graph::{Cyclic, Graph, Relation};
use atomos_modulekit::migration::Component;
use atomos_modulekit::migration::application::{
    Governance, UpdateStrategy, VersionChange, version_change,
};
use atomos_modulekit::migration::canonical::escaped;
use atomos_modulekit::migration::declaration::{
    GroupKind, ImpactClass, Migration, Phase, Reversibility, Shape,
};
use atomos_modulekit::migration::names::{Generation, Name};

use crate::contract::{Group, PlanDigest, Unit};
use crate::planner::approval::{self, Approval};
use crate::planner::path::{MigrationName, Path};
use crate::planner::{Consistency, Machine, Observed, Release, Role, Target};

/// When an instance runs: in a pass of a cohort, at the start of a wave,
/// or with the workloads.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// The pass `pass` of the cohort named by its first unit.
    Pass {
        /// The cohort's first unit.
        cohort: Unit,
        /// The pass, from 0.
        pass: usize,
    },
    /// The start of a wave: every cohort of the plane, or of a site, after
    /// the waves before it.
    Wave {
        /// Whether it is the plane's.
        plane: bool,
        /// Its site's place in the order, and the site.
        site: (usize, String),
    },
    /// The applications' changes.
    Workload,
}

/// What an instance acts on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// The fleet as a whole: a wave's start.
    Fleet,
    /// A unit.
    Unit(Unit),
    /// A consistency group.
    Group(Group),
    /// An application, by its name in the project.
    Application(String),
}

impl Subject {
    /// The unit, where the subject is one.
    #[must_use]
    pub fn unit(&self) -> Option<Unit> {
        match self {
            Self::Unit(unit) => Some(*unit),
            Self::Fleet | Self::Group(_) | Self::Application(_) => None,
        }
    }
}

/// What an instance does.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Act {
    /// A wave begins.
    Wave,
    /// A group's expand: compatible with the generation before.
    Expand(MigrationName),
    /// Every member of a group stopped, for an exclusive pass.
    Stop,
    /// A unit takes a release: written, started, on trial, blessed.
    Hop {
        /// The release's version.
        version: String,
    },
    /// A database cluster's primary handed to a replica before it moves.
    Switchover,
    /// Every member of a group started again after an exclusive pass.
    Start,
    /// A group's effective generation raised: from here on it writes the
    /// new form.
    Finalise {
        /// The component.
        component: Name,
        /// The generation made effective.
        generation: Generation,
    },
    /// A group's contract, after its finalisation.
    Contract(MigrationName),
    /// A group's conversion of its stored data, after its finalisation.
    Convert(MigrationName),
    /// A throttled conversion while the group serves, after the
    /// finalisation that introduced the form.
    Background(MigrationName),
    /// An application's volumes snapshotted and its database backed up,
    /// before any instance of it stops.
    Snapshot {
        /// Its volumes.
        volumes: bool,
        /// Its database, with the WAL position it is restored to.
        database: bool,
    },
    /// An application's instances replaced at its version change, by the
    /// strategy its project wrote for a foreign image -- none for a
    /// module's application that migrates on start unavoidably.
    Replace {
        /// The strategy.
        strategy: Option<UpdateStrategy>,
        /// The instance, from 1, one at a time; none for all at once.
        instance: Option<u32>,
    },
}

/// One node of the plan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instance {
    /// When it runs.
    pub stage: Stage,
    /// What it acts on.
    pub subject: Subject,
    /// What it does.
    pub act: Act,
    /// What it does to a service's availability, where it is said: a
    /// migration's declared class, an exclusive pass's outage, an
    /// application's replacement's class.
    pub impact: Option<ImpactClass>,
    /// Whether nothing brings the old form back after it.
    pub irreversible: bool,
}

/// Why one instance comes after another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// An expand before the first member of its group moves (§2.5 point 3).
    ExpandFirst,
    /// The migrations of a component's edges in the edges' order.
    EdgeOrder,
    /// Every member stopped before an exclusive pass moves one.
    Stopped,
    /// Every member moved before an exclusive pass starts them again.
    Moved,
    /// A group finalised after its last member moved.
    FinaliseLast,
    /// A contract, a convert and a background conversion after their
    /// group's finalisation.
    AfterFinalisation,
    /// A unit's or a group's next pass after all of the one before.
    NextPass,
    /// A cluster's servers before its agents (Kubernetes' version skew
    /// policy).
    ServersFirst,
    /// A database cluster's replicas before its switchover.
    ReplicasFirst,
    /// A database cluster's primary after its switchover.
    SwitchoverFirst,
    /// The plane's machines after every other machine (Q-472, Q-511).
    PlaneLast,
    /// The sites in their order (Q-385).
    SiteOrder,
    /// A wave after the waves before it.
    WaveOrder,
    /// An application's snapshot before any instance of it stops (Q-603).
    SnapshotFirst,
    /// An application's instances one at a time.
    OneAtATime,
}

impl fmt::Display for Reason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

impl Reason {
    /// The word the canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ExpandFirst => "expand-first",
            Self::EdgeOrder => "edge-order",
            Self::Stopped => "stopped",
            Self::Moved => "moved",
            Self::FinaliseLast => "finalise-last",
            Self::AfterFinalisation => "after-finalisation",
            Self::NextPass => "next-pass",
            Self::ServersFirst => "servers-first",
            Self::ReplicasFirst => "replicas-first",
            Self::SwitchoverFirst => "switchover-first",
            Self::PlaneLast => "plane-last",
            Self::SiteOrder => "site-order",
            Self::WaveOrder => "wave-order",
            Self::SnapshotFirst => "snapshot-first",
            Self::OneAtATime => "one-at-a-time",
        }
    }
}

/// The path a cohort takes, and the shorter one shown beside it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    /// The cohort's first unit.
    pub cohort: Unit,
    /// The versions of its stops, in order.
    pub stops: Vec<String>,
    /// The groups each stop moves exclusively.
    pub exclusive: Vec<BTreeSet<Group>>,
    /// The path of the fewest passes, where it is another: its stops and
    /// its exclusive passes, what it costs.
    pub shorter: Option<(Vec<String>, Vec<BTreeSet<Group>>)>,
}

/// A consistency group as the plan moves it: its members, and how many
/// of them may be out of service at once where that is derived.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Membership {
    /// The group.
    pub group: Group,
    /// Its members, in order.
    pub members: Vec<Unit>,
    /// Its budget (§2.6), where the plan derives one.
    pub budget: Option<u32>,
    /// Whether the administrators accepted its outage (Q-607): its budget
    /// is then its whole membership.
    pub accepted: bool,
}

/// The plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Every instance, in their own order.
    instances: Vec<Instance>,
    /// Every edge: the later instance's place, the earlier's, and why.
    edges: Vec<(usize, usize, Reason)>,
    /// Each cohort's route.
    routes: Vec<Route>,
    /// Each group, in the order of the groups.
    groups: Vec<Membership>,
    /// Whether it runs by itself or waits for the administrators.
    approval: Approval,
}

impl Plan {
    /// Every instance, in their own order.
    #[must_use]
    pub fn instances(&self) -> &[Instance] {
        &self.instances
    }

    /// Every edge, by the instances' places: `(later, earlier, why)`.
    #[must_use]
    pub fn edges(&self) -> &[(usize, usize, Reason)] {
        &self.edges
    }

    /// Each cohort's route, in the order of the cohorts' first units.
    #[must_use]
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// Each group, its members and its budget, in the order of the groups.
    #[must_use]
    pub fn groups(&self) -> &[Membership] {
        &self.groups
    }

    /// The groups whose outage the administrators accepted.
    #[must_use]
    pub fn accepted(&self) -> BTreeSet<Group> {
        self.groups
            .iter()
            .filter(|membership| membership.accepted)
            .map(|membership| membership.group)
            .collect()
    }

    /// Whether it runs by itself or waits for the administrators.
    #[must_use]
    pub fn approval(&self) -> &Approval {
        &self.approval
    }

    /// Whether `later` comes after `earlier`, by the edges: whether a walk
    /// over them reaches `earlier` from `later`.
    #[must_use]
    pub fn after(&self, later: usize, earlier: usize) -> bool {
        let mut seen = vec![false; self.instances.len()];
        let mut stack = vec![later];
        while let Some(at) = stack.pop() {
            for &(from, to, _) in &self.edges {
                if from == at && !std::mem::replace(&mut seen[to], true) {
                    if to == earlier {
                        return true;
                    }
                    stack.push(to);
                }
            }
        }
        false
    }

    /// The plan in its one text: what its digest takes in. A line for each
    /// fact, its word first, its fields after it separated by tabs, a text
    /// of the project's (an application's or a site's name) escaped as the
    /// declarations' canonical form escapes a hand-written text:
    ///
    /// ```text
    /// atomos-migration-plan
    /// approval\tautomatic|administrators
    /// breaking\t<what>                       each reason, in order
    /// route\t<cohort>\t<version>...           each cohort's stops
    /// exclusive\t<cohort>\t<stop>\t<group>...  each stop's exclusive groups
    /// shorter\t<cohort>\t<version>...         the shorter path, where shown
    /// shorter-exclusive\t<cohort>\t<stop>\t<group>...  and its exclusive groups
    /// group\t<group>\t<budget>|-\t<unit>...    each group, its members
    /// accepted\t<group>                       each group whose outage is accepted
    /// instances\t<n>
    /// <stage>\t<subject>\t<act>\t<impact>\t<reversibility>
    /// edges\t<m>
    /// <later>\t<earlier>\t<reason>
    /// ```
    ///
    /// A group's budget holds every pass of the plan but those of its
    /// `exclusive` lines: a pass that stops the group whole is its own
    /// outage, which the plan states and its signature covers, and the
    /// group's budget does not hold that pass back; every other group of
    /// its members' still does. An `accepted` group's budget is its whole
    /// membership in every pass.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut lines = vec!["atomos-migration-plan".to_owned()];
        match &self.approval {
            Approval::Automatic => lines.push("approval\tautomatic".to_owned()),
            Approval::Administrators(breaking) => {
                lines.push("approval\tadministrators".to_owned());
                lines.extend(
                    breaking
                        .iter()
                        .map(|reason| format!("breaking\t{}", escaped(&reason.to_string()))),
                );
            }
        }
        for route in &self.routes {
            lines.push(fields(
                "route",
                route.cohort,
                route.stops.iter().map(|stop| escaped(stop)),
            ));
            exclusive_lines(&mut lines, "exclusive", route.cohort, &route.exclusive);
            if let Some((stops, exclusive)) = &route.shorter {
                lines.push(fields(
                    "shorter",
                    route.cohort,
                    stops.iter().map(|stop| escaped(stop)),
                ));
                exclusive_lines(&mut lines, "shorter-exclusive", route.cohort, exclusive);
            }
        }
        for membership in &self.groups {
            let budget = membership
                .budget
                .map_or_else(|| "-".to_owned(), |budget| budget.to_string());
            lines.push(fields(
                "group",
                membership.group,
                std::iter::once(budget).chain(membership.members.iter().map(ToString::to_string)),
            ));
        }
        lines.extend(
            self.groups
                .iter()
                .filter(|membership| membership.accepted)
                .map(|membership| format!("accepted\t{}", membership.group)),
        );
        lines.push(format!("instances\t{}", self.instances.len()));
        lines.extend(self.instances.iter().map(ToString::to_string));
        lines.push(format!("edges\t{}", self.edges.len()));
        lines.extend(
            self.edges
                .iter()
                .map(|(later, earlier, reason)| format!("{later}\t{earlier}\t{}", reason.word())),
        );
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }

    /// The digest of its canonical form, SHA-256: what fences every effect
    /// of a rollout of it (the contract's [`PlanDigest`]). The digest the
    /// administrators sign covers the publication's whole plan, of which
    /// this is the migrations' part (roadmap M9.16).
    #[must_use]
    pub fn digest(&self) -> PlanDigest {
        PlanDigest(atomos_cryptography::digest::content(
            self.canonical().as_bytes(),
        ))
    }
}

/// One line: `word`, `of`, then each of `rest`, separated by tabs.
fn fields(word: &str, of: impl fmt::Display, rest: impl Iterator<Item = String>) -> String {
    std::iter::once(word.to_owned())
        .chain(std::iter::once(of.to_string()))
        .chain(rest)
        .collect::<Vec<_>>()
        .join("\t")
}

/// The exclusive groups of each stop of `cohort`'s route, a line for each
/// stop that has one, its first field `word`.
fn exclusive_lines(
    lines: &mut Vec<String>,
    word: &str,
    cohort: Unit,
    exclusive: &[BTreeSet<Group>],
) {
    for (stop, groups) in exclusive.iter().enumerate() {
        if !groups.is_empty() {
            lines.push(fields(
                word,
                cohort,
                std::iter::once(stop.to_string()).chain(groups.iter().map(ToString::to_string)),
            ));
        }
    }
}

impl fmt::Display for Instance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stage = match &self.stage {
            Stage::Pass { cohort, pass } => format!("pass\t{cohort}\t{pass}"),
            Stage::Wave {
                plane,
                site: (rank, site),
            } => {
                let of = if *plane { "plane" } else { "fleet" };
                format!("wave\t{of}\t{rank}\t{}", escaped(site))
            }
            Stage::Workload => "workload".to_owned(),
        };
        let subject = match &self.subject {
            Subject::Fleet => "fleet".to_owned(),
            Subject::Unit(unit) => format!("unit\t{unit}"),
            Subject::Group(group) => format!("group\t{group}"),
            Subject::Application(name) => format!("application\t{}", escaped(name)),
        };
        let act = match &self.act {
            Act::Wave => "wave".to_owned(),
            Act::Expand(migration) => format!("expand\t{migration}"),
            Act::Stop => "stop".to_owned(),
            Act::Hop { version } => format!("hop\t{}", escaped(version)),
            Act::Switchover => "switchover".to_owned(),
            Act::Start => "start".to_owned(),
            Act::Finalise {
                component,
                generation,
            } => format!("finalise\t{component}\t{generation}"),
            Act::Contract(migration) => format!("contract\t{migration}"),
            Act::Convert(migration) => format!("convert\t{migration}"),
            Act::Background(migration) => format!("background\t{migration}"),
            Act::Snapshot { volumes, database } => {
                let volumes = if *volumes { "volumes" } else { "-" };
                let database = if *database { "database" } else { "-" };
                format!("snapshot\t{volumes}\t{database}")
            }
            Act::Replace { strategy, instance } => {
                let strategy = strategy.map_or("unavoidable", UpdateStrategy::word);
                let instance = instance.map_or_else(|| "all".to_owned(), |at| at.to_string());
                format!("replace\t{strategy}\t{instance}")
            }
        };
        let impact = self.impact.map_or("-", ImpactClass::word);
        let reversible = if self.irreversible {
            "irreversible"
        } else {
            "reversible"
        };
        write!(
            formatter,
            "{stage}\t{subject}\t{act}\t{impact}\t{reversible}"
        )
    }
}

/// Orders that contradict each other: each cycle of them, by its shortest
/// way round, every step the instance that waits, the one it waits for
/// and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contradiction {
    /// Each cycle, in the order of its first instance.
    pub cycles: Vec<Vec<(Instance, Instance, Reason)>>,
}

impl Contradiction {
    /// The cycles the graph's order found.
    fn of(cyclic: &Cyclic<'_, Instance, Reason>) -> Self {
        Self {
            cycles: cyclic
                .cycles
                .iter()
                .map(|cycle| {
                    cycle
                        .path
                        .iter()
                        .map(|step| (step.from.clone(), step.to.clone(), *step.reason))
                        .collect()
                })
                .collect(),
        }
    }
}

impl fmt::Display for Contradiction {
    /// Each cycle, its steps as "later after earlier (why)" separated by
    /// commas, the cycles by semicolons.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cycles: Vec<String> = self
            .cycles
            .iter()
            .map(|cycle| {
                cycle
                    .iter()
                    .map(|(later, earlier, why)| format!("{later} after {earlier} ({why})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .collect();
        formatter.write_str(&cycles.join("; "))
    }
}

/// One group's part of one pass: what its members do, what it migrates,
/// and to which generation it is finalised.
pub(crate) struct GroupPass<'p> {
    /// The pass.
    pub(crate) stage: Stage,
    /// The group.
    pub(crate) group: Group,
    /// Its kind, and its primary where it has one.
    pub(crate) kind: GroupKind,
    /// Its primary, where it is a database cluster that has one.
    pub(crate) primary: Option<Unit>,
    /// Its members' hops of the pass: the instances, by unit.
    pub(crate) hops: &'p BTreeMap<Unit, Instance>,
    /// Its members.
    pub(crate) members: &'p [Unit],
    /// The migrations of its component the pass crosses, in the edges'
    /// order, each with its phase, reversibility and declared class.
    pub(crate) migrations: Vec<Crossed>,
    /// Whether every member is stopped for it.
    pub(crate) exclusive: bool,
    /// The component and the generation it is finalised at, where the pass
    /// raises it.
    pub(crate) finalise: Option<(Name, Generation)>,
}

/// A plan being laid: its instances and edges.
pub(crate) struct Layout<'o> {
    /// The observed fleet.
    machines: BTreeMap<Unit, &'o Machine>,
    /// The observed groups.
    observed: &'o Observed,
    /// The target.
    target: &'o Target<'o>,
    /// The releases, oldest first.
    releases: &'o [Release],
    /// Every instance.
    instances: BTreeSet<Instance>,
    /// Every edge: later, earlier, why.
    edges: BTreeSet<(Instance, Instance, Reason)>,
    /// Each cohort's route.
    routes: Vec<Route>,
    /// Each group the plan moves.
    groups: Vec<Membership>,
    /// The expands that lead the roll: every group's of its first pass.
    leading: Vec<Instance>,
    /// Each cohort's wave, its first instances and its last.
    waves: Vec<(Stage, Vec<Instance>, Vec<Instance>)>,
}

impl<'o> Layout<'o> {
    /// A plan of nothing yet, for `observed` moving to `target` by
    /// `releases`.
    pub(crate) fn new(
        observed: &'o Observed,
        target: &'o Target<'o>,
        releases: &'o [Release],
    ) -> Self {
        Self {
            machines: observed
                .machines
                .iter()
                .map(|machine| (machine.unit, machine))
                .collect(),
            observed,
            target,
            releases,
            instances: BTreeSet::new(),
            edges: BTreeSet::new(),
            routes: Vec::new(),
            groups: Vec::new(),
            leading: Vec::new(),
            waves: Vec::new(),
        }
    }

    /// The group `group` of `members`, its budget `budget` where one is
    /// derived: what the plan moves, whether or not it lays any of it.
    pub(crate) fn group(
        &mut self,
        group: Group,
        members: &[Unit],
        budget: Option<u32>,
        accepted: bool,
    ) {
        let mut members = members.to_vec();
        members.sort();
        members.dedup();
        self.groups.push(Membership {
            group,
            members,
            budget,
            accepted,
        });
    }

    /// `instance` an instance of the plan.
    pub(crate) fn place(&mut self, instance: &Instance) {
        self.instances.insert(instance.clone());
    }

    /// `later` after `earlier`, for `why`: both instances of the plan.
    fn after(&mut self, later: &Instance, earlier: &Instance, why: Reason) {
        self.instances.insert(later.clone());
        self.instances.insert(earlier.clone());
        self.edges.insert((later.clone(), earlier.clone(), why));
    }

    /// The site's place in the target's order: the sites it names in
    /// their order, any other after them.
    fn rank(&self, site: &str) -> usize {
        self.target
            .sites
            .iter()
            .position(|named| named == site)
            .unwrap_or(self.target.sites.len())
    }

    /// The passes of the cohort `cohort`, named by its first unit `first`,
    /// along `planned`, `shorter` shown beside it, its groups' migrations
    /// read from `components`.
    pub(crate) fn cohort(
        &mut self,
        first: Unit,
        cohort: &BTreeSet<Unit>,
        planned: &Path,
        shorter: Option<&Path>,
        components: &BTreeMap<Name, &Component>,
    ) {
        self.route(first, planned, shorter);
        let groups: Vec<&Consistency> = self
            .observed
            .groups
            .iter()
            .filter(|group| {
                group
                    .members
                    .first()
                    .is_some_and(|unit| cohort.contains(unit))
            })
            .collect();
        let mut running: BTreeMap<Unit, String> = cohort
            .iter()
            .filter_map(|unit| Some((*unit, self.machines.get(unit)?.version.clone())))
            .collect();
        let mut effective: BTreeMap<Group, Generation> = groups
            .iter()
            .map(|group| (group.group, group.effective))
            .collect();
        // What the next pass of each unit and each group waits for.
        let mut before_unit: BTreeMap<Unit, Vec<Instance>> = BTreeMap::new();
        let mut before_group: BTreeMap<Group, Vec<Instance>> = BTreeMap::new();
        let mut firsts: Vec<Instance> = Vec::new();
        let mut lasts: Vec<Instance> = Vec::new();
        for (pass, &stop) in planned.stops.iter().enumerate() {
            let release = &self.releases[stop];
            let stage = Stage::Pass {
                cohort: first,
                pass,
            };
            let hops = self.hops(&stage, &release.version, &mut running, &mut before_unit);
            let mut this_pass: Vec<Instance> = hops.values().cloned().collect();
            self.orders(&hops);
            for group in &groups {
                let Some(component) = components.get(&group.component) else {
                    continue;
                };
                let was = effective
                    .get(&group.group)
                    .copied()
                    .unwrap_or(group.effective);
                let to = release.carries.get(group.component).filter(|to| *to > was);
                let migrations =
                    to.map_or_else(Vec::new, |to| crossed(component.migrations(), was, to));
                let (opening, closing) = self.group_pass(&GroupPass {
                    stage: stage.clone(),
                    group: group.group,
                    kind: group.need.kind(),
                    primary: group.primary,
                    hops: &hops,
                    members: &group.members,
                    migrations,
                    exclusive: planned
                        .exclusive
                        .get(pass)
                        .is_some_and(|exclusive| exclusive.contains(&group.group)),
                    finalise: to.map(|to| (group.component, to)),
                });
                if let Some(to) = to {
                    effective.insert(group.group, to);
                }
                // The expands of a group's first pass lead the whole roll,
                // in no wave: an expand is compatible with the generation
                // before it by definition (§2.5 point 3).
                let (leading, opening): (Vec<Instance>, Vec<Instance>) = opening
                    .into_iter()
                    .partition(|instance| pass == 0 && matches!(instance.act, Act::Expand(_)));
                self.leading.extend(leading);
                self.follow(
                    group,
                    &opening,
                    &closing,
                    &mut before_unit,
                    &mut before_group,
                );
                this_pass.extend(opening);
                this_pass.extend(closing);
            }
            if pass == 0 {
                firsts.clone_from(&this_pass);
            }
            lasts = this_pass;
        }
        self.wave(cohort, firsts, lasts);
    }

    /// The route of the cohort `first` names: `planned`, and `shorter`
    /// beside it.
    fn route(&mut self, first: Unit, planned: &Path, shorter: Option<&Path>) {
        let versions = |path: &Path| {
            path.stops
                .iter()
                .map(|&stop| self.releases[stop].version.clone())
                .collect::<Vec<_>>()
        };
        let route = Route {
            cohort: first,
            stops: versions(planned),
            exclusive: planned.exclusive.clone(),
            shorter: shorter.map(|path| (versions(path), path.exclusive.clone())),
        };
        self.routes.push(route);
    }

    /// The hops of a pass `stage` to `version`: each unit of `running`
    /// that runs an older version, after what it waits for of the pass
    /// before (`before_unit`), which it then is.
    fn hops(
        &mut self,
        stage: &Stage,
        version: &str,
        running: &mut BTreeMap<Unit, String>,
        before_unit: &mut BTreeMap<Unit, Vec<Instance>>,
    ) -> BTreeMap<Unit, Instance> {
        let hops: BTreeMap<Unit, Instance> = running
            .iter()
            .filter(|(_, runs)| runs.as_str() < version)
            .map(|(&unit, _)| {
                let hop = Instance {
                    stage: stage.clone(),
                    subject: Subject::Unit(unit),
                    act: Act::Hop {
                        version: version.to_owned(),
                    },
                    impact: None,
                    irreversible: false,
                };
                (unit, hop)
            })
            .collect();
        for (&unit, hop) in &hops {
            self.instances.insert(hop.clone());
            for earlier in before_unit.remove(&unit).unwrap_or_default() {
                self.after(hop, &earlier, Reason::NextPass);
            }
            before_unit.entry(unit).or_default().push(hop.clone());
            running.insert(unit, version.to_owned());
        }
        hops
    }

    /// `group`'s pass, `opening` and `closing`, after what the group's
    /// pass before closed with; its members' next hops and its next pass
    /// after what it closes with -- what the pass before closed with,
    /// where it lays nothing.
    fn follow(
        &mut self,
        group: &Consistency,
        opening: &[Instance],
        closing: &[Instance],
        before_unit: &mut BTreeMap<Unit, Vec<Instance>>,
        before_group: &mut BTreeMap<Group, Vec<Instance>>,
    ) {
        let kept = before_group.remove(&group.group).unwrap_or_default();
        for earlier in &kept {
            for later in opening {
                self.after(later, earlier, Reason::NextPass);
            }
        }
        for unit in &group.members {
            before_unit
                .entry(*unit)
                .or_default()
                .extend(closing.iter().cloned());
        }
        let next = if closing.is_empty() {
            kept
        } else {
            closing.to_vec()
        };
        before_group.insert(group.group, next);
    }

    /// The wave of `cohort`, its `firsts` and `lasts`: the plane's where
    /// every machine of it is the plane's, at its first site in the
    /// target's order.
    fn wave(&mut self, cohort: &BTreeSet<Unit>, firsts: Vec<Instance>, lasts: Vec<Instance>) {
        let plane = cohort.iter().all(|unit| {
            self.machines
                .get(unit)
                .is_some_and(|machine| machine.place.plane)
        });
        let site = cohort
            .iter()
            .filter_map(|unit| self.machines.get(unit))
            .map(|machine| (self.rank(&machine.place.site), machine.place.site.clone()))
            .min()
            .unwrap_or_default();
        self.waves
            .push((Stage::Wave { plane, site }, firsts, lasts));
    }

    /// The orders inside one pass among its `hops`: the plane's machines
    /// after every other, the sites in their order.
    fn orders(&mut self, hops: &BTreeMap<Unit, Instance>) {
        let placed: Vec<(&Instance, &Machine)> = hops
            .iter()
            .filter_map(|(unit, hop)| Some((hop, *self.machines.get(unit)?)))
            .collect();
        let mut edges = Vec::new();
        for &(later, of_later) in &placed {
            for &(earlier, of_earlier) in &placed {
                let (one, other) = (&of_later.place, &of_earlier.place);
                if one.plane && !other.plane {
                    edges.push((later.clone(), earlier.clone(), Reason::PlaneLast));
                }
                if self.rank(&one.site) > self.rank(&other.site) {
                    edges.push((later.clone(), earlier.clone(), Reason::SiteOrder));
                }
            }
        }
        for (later, earlier, why) in edges {
            self.after(&later, &earlier, why);
        }
    }

    /// One group's part of a pass ([`GroupPass`]): its expands before the
    /// first of its members' hops, every member stopped first and started
    /// after for an exclusive pass, its primary last after a switchover,
    /// its finalisation after the last, and what waits for the
    /// finalisation after it. Answers the instances the pass opens with and
    /// those it closes with, none of either where it lays nothing.
    pub(crate) fn group_pass(&mut self, part: &GroupPass<'_>) -> (Vec<Instance>, Vec<Instance>) {
        let subject = Subject::Group(part.group);
        let of = |act: Act, impact, irreversible| Instance {
            stage: part.stage.clone(),
            subject: subject.clone(),
            act,
            impact,
            irreversible,
        };
        let members: Vec<&Instance> = part
            .members
            .iter()
            .filter_map(|unit| part.hops.get(unit))
            .collect();
        let (expands, after) = self.migrations(part);
        let mut opening: Vec<Instance> = expands.clone();
        for expand in &expands {
            self.instances.insert(expand.clone());
        }
        // Every member stopped before any moves, for an exclusive pass.
        let stop = (part.exclusive && !members.is_empty())
            .then(|| of(Act::Stop, Some(ImpactClass::Outage), false));
        if let Some(stop) = &stop {
            for expand in &expands {
                self.after(stop, expand, Reason::ExpandFirst);
            }
            self.instances.insert(stop.clone());
            opening.push(stop.clone());
        }
        let switchover = (part.kind == GroupKind::DatabaseCluster && stop.is_none())
            .then_some(part.primary)
            .flatten()
            .filter(|primary| part.hops.contains_key(primary) && members.len() >= 2)
            .map(|_| of(Act::Switchover, None, false));
        let (earliers, why) = match &stop {
            Some(stop) => (std::slice::from_ref(stop), Reason::Stopped),
            None => (expands.as_slice(), Reason::ExpandFirst),
        };
        for hop in &members {
            for earlier in earliers {
                self.after(hop, earlier, why);
            }
            if stop.is_none() && expands.is_empty() {
                opening.push((*hop).clone());
            }
        }
        if let (Some(switchover), Some(primary)) = (&switchover, part.primary) {
            for hop in &members {
                if hop.subject == Subject::Unit(primary) {
                    self.after(hop, switchover, Reason::SwitchoverFirst);
                } else {
                    self.after(switchover, hop, Reason::ReplicasFirst);
                }
            }
        }
        let start = stop.as_ref().map(|_| of(Act::Start, None, false));
        if let Some(start) = &start {
            for hop in &members {
                self.after(start, hop, Reason::Moved);
            }
        }
        let finalise = part.finalise.map(|(component, generation)| {
            of(
                Act::Finalise {
                    component,
                    generation,
                },
                None,
                true,
            )
        });
        let mut closing: Vec<Instance> = Vec::new();
        if let Some(finalise) = &finalise {
            let moved: Vec<Instance> = match &start {
                Some(start) => vec![start.clone()],
                None => members.iter().map(|hop| (*hop).clone()).collect(),
            };
            let earliers: &[Instance] = if moved.is_empty() { &expands } else { &moved };
            for earlier in earliers {
                self.after(finalise, earlier, Reason::FinaliseLast);
            }
            self.instances.insert(finalise.clone());
            if opening.is_empty() {
                opening.push(finalise.clone());
            }
            for later in &after {
                self.after(later, finalise, Reason::AfterFinalisation);
            }
            closing.push(finalise.clone());
            closing.extend(after.iter().cloned());
        } else {
            closing.extend(start.iter().cloned());
            closing.extend(members.iter().map(|hop| (*hop).clone()));
        }
        (opening, closing)
    }

    /// The instances of `part`'s migrations, each chain in the edges'
    /// order: its expands, and what runs after its finalisation.
    fn migrations(&mut self, part: &GroupPass<'_>) -> (Vec<Instance>, Vec<Instance>) {
        let mut expands: Vec<Instance> = Vec::new();
        let mut after: Vec<Instance> = Vec::new();
        for &(migration, phase, reversibility, shape, impact) in &part.migrations {
            let act = match (phase, shape) {
                (Phase::Expand, _) => Act::Expand(migration),
                (_, Shape::Background(_)) => Act::Background(migration),
                (Phase::Contract { .. }, _) => Act::Contract(migration),
                (Phase::Convert, _) => Act::Convert(migration),
            };
            let instance = Instance {
                stage: part.stage.clone(),
                subject: Subject::Group(part.group),
                act,
                impact: Some(impact),
                irreversible: reversibility == Reversibility::Irreversible,
            };
            let chain = if phase == Phase::Expand {
                &mut expands
            } else {
                &mut after
            };
            if let Some(before) = chain.last().cloned() {
                self.after(&instance, &before, Reason::EdgeOrder);
            }
            chain.push(instance);
        }
        (expands, after)
    }

    /// The applications' changes the target names: each replaced by its
    /// governance, its snapshot first (Q-603).
    pub(crate) fn changes(&mut self) {
        for change in &self.target.changes {
            let strategy = match change.governance {
                Governance::Foreign(strategy) => Some(strategy),
                Governance::Module(_) => None,
            };
            let VersionChange::Replaced(replacement) =
                version_change(change.governance, change.instances, change.holdings)
            else {
                continue;
            };
            let subject = Subject::Application(change.application.clone());
            let of = |act: Act, impact| Instance {
                stage: Stage::Workload,
                subject: subject.clone(),
                act,
                impact,
                irreversible: false,
            };
            let saves = atomos_modulekit::migration::application::SnapshotFirst::saves(
                replacement.first().steps(),
            );
            let snapshot = (!replacement.first().steps().is_empty()).then(|| {
                of(
                    Act::Snapshot {
                        volumes: saves.volumes,
                        database: saves.database,
                    },
                    None,
                )
            });
            let class = Some(replacement.class());
            let replaced: Vec<Instance> = match replacement.shape() {
                Shape::Rolling => (1..=change.instances.get())
                    .map(|instance| {
                        of(
                            Act::Replace {
                                strategy,
                                instance: Some(instance),
                            },
                            class,
                        )
                    })
                    .collect(),
                _ => vec![of(
                    Act::Replace {
                        strategy,
                        instance: None,
                    },
                    class,
                )],
            };
            for (index, instance) in replaced.iter().enumerate() {
                self.instances.insert(instance.clone());
                if let Some(snapshot) = &snapshot {
                    self.after(instance, snapshot, Reason::SnapshotFirst);
                }
                if let Some(before) = index.checked_sub(1).and_then(|at| replaced.get(at)) {
                    self.after(instance, before, Reason::OneAtATime);
                }
            }
        }
    }

    /// The plan laid: the waves ordered, the graph checked for orders that
    /// contradict, the approval decided.
    ///
    /// # Errors
    ///
    /// [`Contradiction`]: every cycle of orders.
    pub(crate) fn finish(mut self) -> Result<Plan, Contradiction> {
        self.lay_waves();
        self.lay_leading();
        self.lay_clusters();
        self.check()?;
        Ok(self.assemble())
    }

    /// Whether the orders laid contradict each other.
    ///
    /// # Errors
    ///
    /// [`Contradiction`]: every cycle of orders.
    fn check(&self) -> Result<(), Contradiction> {
        let graph = Graph::of_edges(
            self.instances.iter().cloned(),
            self.edges.iter().map(|(later, earlier, why)| {
                (later.clone(), Relation::OrderedAfter, earlier.clone(), *why)
            }),
        );
        graph
            .order(Relation::orders)
            .map(|_| ())
            .map_err(|cyclic| Contradiction::of(&cyclic))
    }

    /// The plan of what is laid, as it is: the instances in their own
    /// order, the edges by their places, the approval decided.
    pub(crate) fn assemble(mut self) -> Plan {
        let instances: Vec<Instance> = self.instances.iter().cloned().collect();
        let place = |instance: &Instance| instances.binary_search(instance).unwrap_or_default();
        let edges: Vec<(usize, usize, Reason)> = self
            .edges
            .iter()
            .map(|(later, earlier, why)| (place(later), place(earlier), *why))
            .collect();
        let approval = approval::decide(self.observed, self.target, &instances);
        self.routes.sort();
        self.groups.sort();
        Plan {
            instances,
            edges,
            routes: self.routes,
            groups: self.groups,
            approval,
        }
    }

    /// The waves: where the cohorts stand at more than one site or the
    /// plane's apart from the rest, a wave's start before its cohorts'
    /// first instances and after every last instance of the wave before.
    fn lay_waves(&mut self) {
        let mut waves: BTreeMap<Stage, (Vec<Instance>, Vec<Instance>)> = BTreeMap::new();
        for (wave, firsts, lasts) in std::mem::take(&mut self.waves) {
            let entry = waves.entry(wave).or_default();
            entry.0.extend(firsts);
            entry.1.extend(lasts);
        }
        if waves.len() < 2 {
            return;
        }
        let mut before: Vec<Instance> = Vec::new();
        for (stage, (firsts, lasts)) in waves {
            let start = Instance {
                stage,
                subject: Subject::Fleet,
                act: Act::Wave,
                impact: None,
                irreversible: false,
            };
            self.instances.insert(start.clone());
            for earlier in &before {
                self.after(&start, earlier, Reason::WaveOrder);
            }
            for first in &firsts {
                self.after(first, &start, Reason::WaveOrder);
            }
            before = lasts;
        }
    }

    /// The leading expands before every hop of the roll: no machine takes
    /// a release before every group's first expands have run, whichever
    /// group, cohort, site or wave it is in.
    fn lay_leading(&mut self) {
        let hops: Vec<Instance> = self
            .instances
            .iter()
            .filter(|instance| matches!(instance.act, Act::Hop { .. }))
            .cloned()
            .collect();
        for expand in std::mem::take(&mut self.leading) {
            for hop in &hops {
                self.after(hop, &expand, Reason::ExpandFirst);
            }
        }
    }

    /// A cluster's servers before its agents, whatever cohort each moves
    /// in (Kubernetes' version skew policy: a kubelet is never newer than
    /// its API server): an agent's hop to a version after each server's
    /// first hop to that version or a later one.
    fn lay_clusters(&mut self) {
        let hops_of = |unit: Unit| -> Vec<(&str, &Instance)> {
            self.instances
                .iter()
                .filter_map(|instance| match (&instance.subject, &instance.act) {
                    (Subject::Unit(of), Act::Hop { version }) if *of == unit => {
                        Some((version.as_str(), instance))
                    }
                    _ => None,
                })
                .collect()
        };
        let mut edges = Vec::new();
        for agent in self.machines.values() {
            let servers = self.machines.values().filter(|server| {
                agent.place.role == Role::Agent
                    && server.place.role == Role::Server
                    && server.place.cluster.is_some()
                    && server.place.cluster == agent.place.cluster
            });
            for server in servers {
                let reached = hops_of(server.unit);
                // A server that already runs the version holds nothing back.
                let newer = |&(version, _): &(&str, &Instance)| server.version.as_str() < version;
                // Each of the agent's hops after the server's first hop to
                // that version or a later one.
                edges.extend(hops_of(agent.unit).into_iter().filter(newer).filter_map(
                    |(version, later)| {
                        let earlier = reached
                            .iter()
                            .filter(|(at, _)| *at >= version)
                            .min_by_key(|(at, _)| *at)?;
                        Some((later.clone(), earlier.1.clone(), Reason::ServersFirst))
                    },
                ));
            }
        }
        for (later, earlier, why) in edges {
            self.after(&later, &earlier, why);
        }
    }
}

/// What the plan reads of a migration: its name, phase, reversibility,
/// shape and declared class.
pub(crate) type Crossed = (MigrationName, Phase, Reversibility, Shape, ImpactClass);

/// Of `migrations`, those a group crosses from `from` to `to`, in the
/// edges' order and each edge's phases in theirs: expand, contract,
/// convert. The edges are taken from `from` on, each the longest declared
/// from where the one before ended: a direct edge a module declares
/// replaces the edges it spans (atomos-migrations §2.5, "Version skips").
pub(crate) fn crossed(migrations: &[Migration], from: Generation, to: Generation) -> Vec<Crossed> {
    let declared: BTreeSet<(Generation, Generation)> = migrations
        .iter()
        .map(|migration| (migration.declaration().from, migration.declaration().to))
        .filter(|&(start, end)| from <= start && end <= to)
        .collect();
    let mut taken: BTreeSet<(Generation, Generation)> = BTreeSet::new();
    let mut at = from;
    while let Some(&(start, end)) = declared
        .iter()
        .filter(|(start, _)| at <= *start)
        .min_by_key(|&&(start, end)| (start, std::cmp::Reverse(end)))
    {
        taken.insert((start, end));
        at = end;
    }
    let mut crossed: Vec<Crossed> = migrations
        .iter()
        .filter(|migration| {
            let declared = migration.declaration();
            taken.contains(&(declared.from, declared.to))
        })
        .map(|migration| {
            let declared = migration.declaration();
            (
                MigrationName {
                    component: migration.component(),
                    from: declared.from,
                    to: declared.to,
                    name: declared.name,
                },
                declared.phase,
                declared.reversibility,
                declared.shape,
                declared.impact.class(),
            )
        })
        .collect();
    crossed.sort_by_key(|(name, phase, ..)| (name.from, name.to, phase_rank(*phase), name.name));
    crossed
}

/// A phase's place in an edge's order: the expand, then the contract,
/// then the convert (§2.5 point 3).
pub(crate) fn phase_rank(phase: Phase) -> u8 {
    match phase {
        Phase::Expand => 0,
        Phase::Contract { .. } => 1,
        Phase::Convert => 2,
    }
}
