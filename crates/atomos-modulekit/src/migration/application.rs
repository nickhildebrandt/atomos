// SPDX-License-Identifier: Apache-2.0

//! How an application's version changes: what its module declares of it,
//! or, for a foreign image without a module, the strategy its project
//! writes (atomos-migrations §2.3 rule 6, §2.10; Q-603).
//!
//! **No migration in a service's own start** (rule 6). A module that wraps
//! an application which migrates its state when it starts says so, and how
//! that is switched off: [`AutoMigrate::DisabledBy`] -- the planner (M16.2)
//! starts the application with the switch and runs its migration as an
//! explicit `job.run` of the module's migrations the declaration names,
//! which the registry requires to exist -- or [`AutoMigrate::Unavoidable`], where
//! nothing switches it off, and every version change of it is the whole
//! group stopped, with a snapshot first. An application that migrates on
//! start cannot be declared without one of the two ([`Start`]).
//!
//! **A foreign image without a module** has no contract: atomos cannot know
//! whether its version change migrates data. Its project writes one
//! [`UpdateStrategy`] per application -- one instance at a time, or all
//! stopped and then started -- with no default: where the project's files
//! are read, one not written is to be refused as `choice-not-written`
//! (decision 0100; the field and its refusal are roadmap M5.87, not built
//! here), so that a strategy here is always one written. A module that
//! declares the contract replaces the choice ([`Governance`]).
//!
//! **A snapshot first, always,** for every change atomos has no contract
//! for: [`SnapshotFirst`], the one constructor of what such a change begins
//! with -- a ZFS snapshot of the application's volumes, and a `CloudNativePG`
//! on-demand backup of its database with the WAL position it is restored to
//! by point-in-time recovery, never a ZFS snapshot of an instance's volume
//! (the coordinator, item 6.4 of 2026-12-22, decided (a)). A
//! [`Replacement`] cannot be had without it, so it is
//! [`Reversibility::Snapshotted`] by construction wherever the application
//! keeps anything.

use std::num::NonZeroU32;
use std::panic::Location;

use crate::limit::Limit;
use crate::migration::declaration::{
    FailurePolicy, ImpactClass, MigrationStep, Operation, Reversibility, Shape,
};
use crate::migration::names::Name;

/// How a module switches off an application's migration on start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Switch {
    /// An environment variable set to a value.
    Environment {
        /// The variable.
        variable: &'static str,
        /// Its value.
        value: &'static str,
    },
    /// An argument on the application's command line.
    Flag(&'static str),
}

/// What a module declares of an application that migrates on start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AutoMigrate {
    /// Switched off by `switch`, and its migration run instead by the
    /// module's migrations of the name `migration`, each with the
    /// application's command as a `job.run` (rule 6); the registry refuses
    /// a module that declares none
    /// ([`crate::migration::check::Rule::ApplicationWithoutItsJob`]).
    DisabledBy {
        /// What switches the migration on start off.
        switch: Switch,
        /// The name of the module's migrations that run it as a job.
        migration: Name,
    },
    /// Nothing switches it off.
    Unavoidable,
}

/// What an application does to its state when it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Start {
    /// It migrates nothing.
    Plain,
    /// It migrates on start, and the module says what of it.
    Migrates(AutoMigrate),
}

/// An application a module wraps, as its module declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    /// Its name.
    name: Name,
    /// What it does when it starts.
    start: Start,
    /// Where the module declared it.
    at: &'static Location<'static>,
}

impl Application {
    /// The application `name`, doing `start` when it starts, declared at
    /// the caller's line.
    #[must_use]
    #[track_caller]
    pub fn new(name: Name, start: Start) -> Self {
        Self {
            name,
            start,
            at: Location::caller(),
        }
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> Name {
        self.name
    }

    /// What it does when it starts.
    #[must_use]
    pub fn start(&self) -> Start {
        self.start
    }

    /// The line it was declared at.
    #[must_use]
    pub fn at(&self) -> &'static Location<'static> {
        self.at
    }
}

/// How a foreign image's instances are replaced at a version change, as
/// its project writes it (Q-603).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpdateStrategy {
    /// One instance at a time.
    OneAtATime,
    /// All stopped, then all started.
    StopAll,
}

impl UpdateStrategy {
    /// The word a project writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::OneAtATime => "one-at-a-time",
            Self::StopAll => "stop-all",
        }
    }

    /// How a version change runs under it: instance by instance, or the
    /// whole group stopped together.
    #[must_use]
    pub fn shape(self) -> Shape {
        match self {
            Self::OneAtATime => Shape::Rolling,
            Self::StopAll => Shape::Collective { exclusive: true },
        }
    }
}

/// What governs an application's version change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Governance<'a> {
    /// The contract its module declares, which replaces any choice.
    Module(&'a Application),
    /// A foreign image without a module: the strategy its project writes.
    Foreign(UpdateStrategy),
}

/// What an application keeps that a version change could lose.
///
/// Its caller says it today; from roadmap M5.87 on it is read from the
/// workload's entries (`volumes`, `database_clusters`), so that no caller
/// can leave out a snapshot the application needs (M16.18 waits for it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Holdings {
    /// Whether it has volumes.
    pub volumes: bool,
    /// Whether it has a database.
    pub database: bool,
}

/// What every change atomos has no contract for begins with: the
/// application's volumes snapshotted, and its database backed up with the
/// WAL position it is restored to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFirst {
    /// The steps, the volumes' snapshot first.
    steps: Vec<MigrationStep>,
}

impl SnapshotFirst {
    /// How long a ZFS snapshot may take: one transaction group's sync,
    /// seconds on any pool.
    const VOLUMES: Limit = Limit::minutes(5);

    /// How long a database's on-demand backup may take: a base backup
    /// copies the whole database, and the planner grows the limit by its
    /// size (`Limit::and`).
    const DATABASE: Limit = Limit::minutes(30);

    /// The steps that save what `holdings` says the application keeps.
    #[must_use]
    pub fn of(holdings: Holdings) -> Self {
        let Holdings { volumes, database } = holdings;
        let steps = [
            volumes.then_some(MigrationStep {
                operation: Operation::ZfsSnapshot,
                limit: Self::VOLUMES,
            }),
            database.then_some(MigrationStep {
                operation: Operation::CnpgBackup,
                limit: Self::DATABASE,
            }),
        ];
        Self {
            steps: steps.into_iter().flatten().collect(),
        }
    }

    /// The steps, in order.
    #[must_use]
    pub fn steps(&self) -> &[MigrationStep] {
        &self.steps
    }

    /// What the snapshot `steps` begin with saves: the run of snapshotting
    /// steps before the first that takes none. A declared migration is
    /// held to it ([`crate::migration::declaration::Refusal::SnapshotNotFirst`],
    /// [`crate::migration::declaration::Refusal::DatabaseNotBackedUp`]), so
    /// that one type says what a snapshot first is.
    #[must_use]
    pub fn saves(steps: &[MigrationStep]) -> Holdings {
        steps
            .iter()
            .take_while(|step| step.operation.snapshots())
            .fold(
                Holdings {
                    volumes: false,
                    database: false,
                },
                |saved, step| Holdings {
                    volumes: saved.volumes || step.operation == Operation::ZfsSnapshot,
                    database: saved.database || step.operation == Operation::CnpgBackup,
                },
            )
    }
}

/// A version change atomos has no contract for: its shape, and the
/// snapshot it begins with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    /// How the instances are replaced.
    shape: Shape,
    /// How many instances serve.
    instances: NonZeroU32,
    /// What it begins with.
    first: SnapshotFirst,
}

impl Replacement {
    /// How the instances are replaced.
    #[must_use]
    pub fn shape(&self) -> Shape {
        self.shape
    }

    /// What it begins with.
    #[must_use]
    pub fn first(&self) -> &SnapshotFirst {
        &self.first
    }

    /// What can be done about it: the snapshot restored, where the
    /// application keeps anything; an application that keeps nothing loses
    /// nothing, and the version before reads all it has.
    #[must_use]
    pub fn reversibility(&self) -> Reversibility {
        if self.first.steps.is_empty() {
            Reversibility::Compatible
        } else {
            Reversibility::Snapshotted
        }
    }

    /// What happens when it fails: the snapshot taken first is restored,
    /// where there is one; the instances are held otherwise.
    #[must_use]
    pub fn on_failure(&self) -> FailurePolicy {
        match self.reversibility() {
            Reversibility::Snapshotted => FailurePolicy::Restore,
            _ => FailurePolicy::Hold,
        }
    }

    /// Its class in the plan: an outage where every instance stops at
    /// once -- all stopped together, or the one instance replaced -- a
    /// pause otherwise; never invisible, which only a module's contract can
    /// prove (§2.10).
    #[must_use]
    pub fn class(&self) -> ImpactClass {
        match self.shape {
            Shape::Collective { exclusive: true } => ImpactClass::Outage,
            _ if self.instances == NonZeroU32::MIN => ImpactClass::Outage,
            _ => ImpactClass::Pause,
        }
    }
}

/// How an application's version change runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionChange {
    /// As its module's declared migrations say, the application started
    /// with the switch that keeps it from migrating, where it has one.
    Declared(Option<Switch>),
    /// Replaced as no contract governs, with a snapshot first.
    Replaced(Replacement),
}

/// How a version change of an application under `governance`, served by
/// `instances` and keeping `holdings`, runs.
#[must_use]
pub fn version_change(
    governance: Governance<'_>,
    instances: NonZeroU32,
    holdings: Holdings,
) -> VersionChange {
    let replaced = |shape| {
        VersionChange::Replaced(Replacement {
            shape,
            instances,
            first: SnapshotFirst::of(holdings),
        })
    };
    match governance {
        Governance::Module(application) => match application.start {
            Start::Plain => VersionChange::Declared(None),
            Start::Migrates(AutoMigrate::DisabledBy { switch, .. }) => {
                VersionChange::Declared(Some(switch))
            }
            Start::Migrates(AutoMigrate::Unavoidable) => {
                replaced(Shape::Collective { exclusive: true })
            }
        },
        Governance::Foreign(strategy) => replaced(strategy.shape()),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::{
        Application, AutoMigrate, Governance, Holdings, Replacement, SnapshotFirst, Start, Switch,
        UpdateStrategy, VersionChange, version_change,
    };
    use crate::limit::Limit;
    use crate::migration::declaration::{
        FailurePolicy, ImpactClass, MigrationStep, Operation, Reversibility, Shape,
    };
    use crate::migration::names::Name;

    const ALL: Holdings = Holdings {
        volumes: true,
        database: true,
    };
    const NOTHING: Holdings = Holdings {
        volumes: false,
        database: false,
    };
    /// Two instances, the fewest that can be replaced one at a time while
    /// another serves.
    const TWO: NonZeroU32 = NonZeroU32::MIN.saturating_add(1);
    const SWITCH: Switch = Switch::Environment {
        variable: "APP_SKIP_MIGRATIONS",
        value: "1",
    };
    const DISABLED: AutoMigrate = AutoMigrate::DisabledBy {
        switch: SWITCH,
        migration: Name::new("app-migrate"),
    };

    fn application(start: Start) -> Application {
        Application::new(Name::new("wiki"), start)
    }

    /// The replacement a change is, where it is one.
    fn replacement(change: VersionChange) -> Replacement {
        match change {
            VersionChange::Replaced(replacement) => replacement,
            VersionChange::Declared(switch) => panic!("declared, with {switch:?}"),
        }
    }

    /// Verifies: REQ-MIGRATIONS-14, REQ-MIGRATIONS-15. Technique: partition. Oracle: specification.
    #[test]
    fn each_governance_gives_its_version_change() {
        // Partition over Q-603's cases (the module declares a contract /
        // one-at-a-time / stop-all) and rule 6's three starts; oracle:
        // Q-603 and section 2.3 rule 6. The case "nothing written" is the
        // project files' refusal (choice-not-written), never a governance.
        let plain = application(Start::Plain);
        let disabled = application(Start::Migrates(DISABLED));
        let unavoidable = application(Start::Migrates(AutoMigrate::Unavoidable));
        assert_eq!(
            version_change(Governance::Module(&plain), TWO, ALL),
            VersionChange::Declared(None)
        );
        assert_eq!(
            version_change(Governance::Module(&disabled), TWO, ALL),
            VersionChange::Declared(Some(SWITCH))
        );
        let cases = [
            (
                Governance::Module(&unavoidable),
                Shape::Collective { exclusive: true },
                ImpactClass::Outage,
            ),
            (
                Governance::Foreign(UpdateStrategy::OneAtATime),
                Shape::Rolling,
                ImpactClass::Pause,
            ),
            (
                Governance::Foreign(UpdateStrategy::StopAll),
                Shape::Collective { exclusive: true },
                ImpactClass::Outage,
            ),
        ];
        for (governance, shape, class) in cases {
            let replaced = replacement(version_change(governance, TWO, ALL));
            assert_eq!(
                (replaced.shape(), replaced.class()),
                (shape, class),
                "{governance:?}"
            );
            assert_eq!(replaced.reversibility(), Reversibility::Snapshotted);
            assert_eq!(replaced.on_failure(), FailurePolicy::Restore);
            assert_eq!(replaced.first(), &SnapshotFirst::of(ALL));
        }
    }

    /// Verifies: REQ-MIGRATIONS-15. Technique: boundary. Oracle: specification.
    #[test]
    fn an_application_that_keeps_nothing_is_replaced_without_a_snapshot_and_held_on_failure() {
        // Boundary: no volume and no database, the snapshot's empty edge.
        let replaced = replacement(version_change(
            Governance::Foreign(UpdateStrategy::OneAtATime),
            TWO,
            NOTHING,
        ));
        assert_eq!(replaced.first().steps(), []);
        assert_eq!(replaced.reversibility(), Reversibility::Compatible);
        assert_eq!(replaced.on_failure(), FailurePolicy::Hold);
    }

    /// Verifies: REQ-MIGRATIONS-15. Technique: boundary. Oracle: specification.
    #[test]
    fn one_instance_replaced_one_at_a_time_is_an_outage_and_two_a_pause() {
        // Boundary at one and two instances: with one, nothing serves while
        // it is replaced.
        let class = |instances| {
            replacement(version_change(
                Governance::Foreign(UpdateStrategy::OneAtATime),
                instances,
                ALL,
            ))
            .class()
        };
        assert_eq!(class(NonZeroU32::MIN), ImpactClass::Outage);
        assert_eq!(class(TWO), ImpactClass::Pause);
        assert_eq!(class(TWO.saturating_add(1)), ImpactClass::Pause);
    }

    /// Verifies: REQ-MIGRATIONS-16. Technique: partition. Oracle: specification.
    #[test]
    fn the_snapshot_first_saves_the_volumes_by_zfs_and_the_database_by_its_own_backup() {
        // Partition over what an application keeps; oracle: Q-603 ("a
        // snapshot of its volumes and database always first") and item 6.4
        // (a database by point-in-time recovery, never a ZFS snapshot).
        let operations = |volumes, database| -> Vec<Operation> {
            SnapshotFirst::of(Holdings { volumes, database })
                .steps()
                .iter()
                .map(|step| step.operation)
                .collect()
        };
        assert_eq!(operations(false, false), []);
        assert_eq!(operations(true, false), [Operation::ZfsSnapshot]);
        assert_eq!(operations(false, true), [Operation::CnpgBackup]);
        assert_eq!(
            operations(true, true),
            [Operation::ZfsSnapshot, Operation::CnpgBackup]
        );
        assert!(
            SnapshotFirst::of(ALL)
                .steps()
                .iter()
                .all(|step| step.operation.snapshots())
        );
    }

    /// Verifies: REQ-MIGRATIONS-16, REQ-MIGRATIONS-2. Technique: partition, metamorphic. Oracle: invariant.
    #[test]
    fn what_a_snapshot_first_saves_is_read_back_from_the_steps_it_begins() {
        // Metamorphic: the steps the one constructor makes save exactly
        // what it was asked to, for every holding; and only the leading run
        // counts -- a backup after another step saves nothing first.
        for volumes in [false, true] {
            for database in [false, true] {
                let holdings = Holdings { volumes, database };
                assert_eq!(
                    SnapshotFirst::saves(SnapshotFirst::of(holdings).steps()),
                    holdings
                );
            }
        }
        let step = |operation| MigrationStep {
            operation,
            limit: Limit::minutes(1),
        };
        let late = [
            step(Operation::ZfsSnapshot),
            step(Operation::ImageHop),
            step(Operation::CnpgBackup),
        ];
        assert_eq!(
            SnapshotFirst::saves(&late),
            Holdings {
                volumes: true,
                database: false
            }
        );
        assert_eq!(SnapshotFirst::saves(&[]), NOTHING);
    }

    /// Verifies: REQ-MIGRATIONS-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_declared_application_keeps_its_name_start_and_line() {
        const UNAVOIDABLE: Start = Start::Migrates(AutoMigrate::Unavoidable);
        let declared = Application::new(Name::new("wiki"), UNAVOIDABLE);
        let line = line!() - 1;
        assert_eq!(declared.name(), Name::new("wiki"));
        assert_eq!(declared.start(), UNAVOIDABLE);
        assert_eq!(
            (declared.at().file(), declared.at().line()),
            (file!(), line)
        );
    }

    /// Verifies: REQ-MIGRATIONS-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_strategy_is_written_as_its_word() {
        assert_eq!(UpdateStrategy::OneAtATime.word(), "one-at-a-time");
        assert_eq!(UpdateStrategy::StopAll.word(), "stop-all");
    }
}
