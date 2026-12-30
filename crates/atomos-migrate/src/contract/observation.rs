// SPDX-License-Identifier: Apache-2.0

//! What a reconciler is told of the world: everything it decides by.
//!
//! An observation is the world read at one moment. It reaches the
//! reconciler late -- at most the plan's
//! [`Limits::observation`](crate::contract::Limits) after it was read --
//! and may arrive out of order or twice; a reconciler started again sees
//! nothing until its first observation arrives. Every deadline a reconciler
//! waits for is derived from a moment observed here -- when an admission
//! ends, when a unit entered its state, when a step was first run -- never
//! from a moment it kept itself, so that an incarnation started again waits
//! for the same deadline as the one before it (decision 0098).

use atomos_modulekit::migration::names::Generation;

use crate::contract::decision::Halt;
use crate::contract::identity::{Group, Incarnation, LeaseGeneration, PlanDigest, Unit, Version};
use crate::contract::time::Moment;

/// The world read at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// When the world was read.
    pub at: Moment,
    /// The rollout's lease, where an incarnation holds it.
    pub lease: Option<Lease>,
    /// Why the rollout holds, where it was halted.
    pub halted: Option<Halt>,
    /// The admissions the rollout holds: the units it may take out of
    /// service (§2.6, "admission is a lease").
    pub admissions: Admissions,
    /// Every unit of the plan, by its number.
    pub units: Vec<UnitState>,
    /// Every group of the plan, by its number.
    pub groups: Vec<GroupState>,
}

impl Observation {
    /// The state of `unit`, where it was read.
    #[must_use]
    pub fn unit(&self, unit: Unit) -> Option<&UnitState> {
        self.units.iter().find(|state| state.unit == unit)
    }

    /// The state of `group`, where it was read.
    #[must_use]
    pub fn group(&self, group: Group) -> Option<&GroupState> {
        self.groups.iter().find(|state| state.group == group)
    }
}

/// The rollout's lease: one incarnation holds it, under a generation every
/// effect it writes is fenced by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// The incarnation that holds it.
    pub holder: Incarnation,
    /// Its generation, raised with every taking.
    pub generation: LeaseGeneration,
}

/// The table of admissions, one object of the world with one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admissions {
    /// Its version, which an admission is written against.
    pub version: Version,
    /// The admissions held, by unit.
    pub held: Vec<Admission>,
}

impl Admissions {
    /// The admission `unit` holds, where it holds one.
    #[must_use]
    pub fn of(&self, unit: Unit) -> Option<&Admission> {
        self.held.iter().find(|admission| admission.unit == unit)
    }
}

/// A unit's admission to leave service: granted against every budget it
/// counts in, until a deadline. It is given back by the unit's rejoining
/// or by a release; one that ran out once its unit began its hop stays,
/// and keeps its budget consumed (§2.6: that is what stops a cascade).
/// One that ran out before the hop began is released, as nothing of the
/// unit changed yet (§2.7's diagram; the coordinator's ruling of
/// 2026-12-30 on the review of M16.7's first part): its `until` is the
/// one deadline of that wait ([`Waiting::Admission`]).
///
/// [`Waiting::Admission`]: crate::contract::Waiting::Admission
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    /// The unit admitted.
    pub unit: Unit,
    /// The plan it was admitted for.
    pub plan: PlanDigest,
    /// When it was granted.
    pub since: Moment,
    /// When it runs out.
    pub until: Moment,
}

/// One unit as the world knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitState {
    /// The unit.
    pub unit: Unit,
    /// Its version, which a write to it names.
    pub version: Version,
    /// Whether and how it serves.
    pub service: Service,
    /// When it entered that state.
    pub service_since: Moment,
    /// Where its system stands.
    pub system: System,
    /// When its system entered that state.
    pub system_since: Moment,
    /// The binary generation it runs.
    pub running: Generation,
    /// The binary generation it has proven by its own boot assessment, and
    /// falls back to while it runs another on trial (Q-383, decision 0078).
    pub blessed: Generation,
}

/// Whether and how a unit serves (§2.6, "what isolated means").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Service {
    /// In service.
    Serving,
    /// Leaving service: its roles' isolations run.
    Isolating,
    /// Out of service, every role's isolation verified.
    Isolated,
    /// Coming back: its rejoin is verified.
    Rejoining,
    /// Not answering: crashed, powered off, or cut off.
    Down,
}

/// Where a unit's system stands (§2.7, the image hop; decision 0098).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum System {
    /// It runs its blessed generation.
    Blessed,
    /// It writes the generation `to` into its free slot and starts it.
    Writing {
        /// The generation written.
        to: Generation,
    },
    /// It runs `to` on trial, falling back to its blessed generation where
    /// the trial fails.
    OnTrial {
        /// The generation on trial.
        to: Generation,
    },
    /// Its trial of `from` failed, and it runs its blessed generation again.
    FellBack {
        /// The generation that failed its trial.
        from: Generation,
    },
}

/// One group as the world knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupState {
    /// The group.
    pub group: Group,
    /// Its version, which a write to it names.
    pub version: Version,
    /// The generation the group has committed to: raised by finalisation
    /// alone (§2.8).
    pub effective: Generation,
    /// The plan's migrations run on it, as marked on its data (rule 2).
    pub marks: Vec<Mark>,
}

impl GroupState {
    /// The mark of the plan's migration `migration`, where one was run.
    #[must_use]
    pub fn mark(&self, migration: usize) -> Option<&Mark> {
        self.marks.iter().find(|mark| mark.migration == migration)
    }
}

/// A migration's mark on a group's data: when it was first run, and how
/// far it came (rule 2: progress is marked on the data, so a restore takes
/// the mark back with it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    /// The migration, by its place in the group's plan.
    pub migration: usize,
    /// When it was first run.
    pub since: Moment,
    /// How far it came.
    pub progress: Progress,
}

/// How far a migration's run came, as its mark says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Progress {
    /// It runs: run again now, it would do its work twice.
    Running,
    /// It failed, and resumes from its mark when run again.
    Failed,
    /// It completed.
    Done,
}
