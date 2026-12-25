// SPDX-License-Identifier: Apache-2.0

//! `atomos-test-generation`: a component that exists to be migrated
//! (atomos-migrations §2.11 level 2, roadmap M16.13 and M16.16).
//!
//! Its generations are declared so that every execution shape and every
//! reversibility a migration has is one of its migrations at least once,
//! each a path atomos's own stage 3 runs under load and with faults. Here
//! it is declarations alone; no image carries it until the QEMU tests that
//! run it register it in a test build.
//!
//! | Edge | Migration | Phase | Shape | Reversibility |
//! | --- | --- | --- | --- | --- |
//! | 1 -> 2 | `widen` | expand | rolling | compatible |
//! | 1 -> 2 | `narrow` | contract, completing `widen` | collective, online | irreversible |
//! | 2 -> 3 | `checkpoint` | expand | collective, exclusive | checkpointed |
//! | 3 -> 4 | `rewrite` | convert | collective, exclusive | snapshotted |
//! | 4 -> 5 | `recode` | convert | background | irreversible |
//!
//! One migration claims an edge in a phase, so the two converts take an
//! edge each. A replica of the test service leaves service by a drain, and
//! counts again once it rolls under load with no failed request.

use std::num::NonZeroU32;

use atomos_modulekit::limit::Limit;
use atomos_modulekit::migration::declaration::{
    Basis, Check, CostModel, Declaration, FailurePolicy, GroupKind, Impact, MigrationStep,
    Operation, Phase, Predicate, Reversibility, Scope, Shape, Throttle, Trigger,
};
use atomos_modulekit::migration::isolation::{Isolate, Isolation};
use atomos_modulekit::migration::names::{Generation, Identifier, Name};
use atomos_modulekit::migration::rules::Compatibility;
use atomos_modulekit::migration::{Component, Migrations};

/// The component's name.
pub const COMPONENT: Name = Name::new("atomos-test-generation");

/// The name the declarations are checked under, as a module's would be.
pub const DECLARER: &str = "test-generation";

/// The role a replica of the test service holds.
pub const REPLICA: Name = Name::new("test-generation-replica");

/// The stage-3 claim that rolls it under load and counts no failed
/// request.
const UNDER_LOAD: Name = Name::new("test-generation-rolls-under-load");

/// What a pause or an outage of it is modelled at until stage 3 measures
/// it: a restart of the test service.
const RESTART: CostModel = CostModel::new(1, 30, Basis::Modelled);

/// A group of two replicas of the test service.
const REPLICAS: Scope = Scope::Group {
    kind: GroupKind::Replicas,
    members: NonZeroU32::MIN.saturating_add(1),
};

/// The component's declarations: one migration for every shape and every
/// reversibility. One that broke a rule of §2.3 would be kept as refused
/// and reported where the declarations are checked.
#[must_use]
pub fn migrations() -> Migrations {
    let [widen, narrow, checkpoint, rewrite, recode] = [
        transition(1, 2, "widen", Phase::Expand, Shape::Rolling)
            .with(
                Reversibility::Compatible,
                Impact::Invisible { claim: UNDER_LOAD },
            )
            .steps(&[Operation::ImageHop]),
        transition(
            1,
            2,
            "narrow",
            Phase::Contract {
                completes: Some(Name::new("widen")),
            },
            Shape::Collective { exclusive: false },
        )
        .with(Reversibility::Irreversible, Impact::Pause(RESTART))
        .steps(&[Operation::SqlApply {
            table: Identifier::new("test_generation_migrations"),
        }]),
        transition(
            2,
            3,
            "checkpoint",
            Phase::Expand,
            Shape::Collective { exclusive: true },
        )
        .with(Reversibility::Checkpointed, Impact::Outage(RESTART))
        .steps(&[Operation::ImageHop]),
        transition(
            3,
            4,
            "rewrite",
            Phase::Convert,
            Shape::Collective { exclusive: true },
        )
        .with(Reversibility::Snapshotted, Impact::Outage(RESTART))
        .steps(&[Operation::ZfsSnapshot, Operation::ZpoolRaiseCompatibility]),
        transition(
            4,
            5,
            "recode",
            Phase::Convert,
            Shape::Background(Throttle {
                batch: NonZeroU32::MIN.saturating_add(99),
                interval: NonZeroU32::MIN,
            }),
        )
        .with(Reversibility::Irreversible, Impact::Pause(RESTART))
        .steps(&[Operation::S3Recode]),
    ];
    Migrations::new()
        .component(
            Component::own(COMPONENT, Compatibility::OWN)
                .migration(widen)
                .migration(narrow)
                .migration(checkpoint)
                .migration(rewrite)
                .migration(recode),
        )
        .isolation(Isolation::new(
            REPLICA,
            Isolate::Drain,
            Check::Invariant(Name::new("no-evictable-pod-left")),
            Some(Check::Claim(UNDER_LOAD)),
        ))
}

/// A migration of the component from `from` to `to`, its other fields
/// chosen by [`Partial::with`] and [`Partial::steps`].
fn transition(from: u32, to: u32, name: &'static str, phase: Phase, shape: Shape) -> Partial {
    Partial(Declaration {
        from: Generation::of(&[from]),
        to: Generation::of(&[to]),
        name: Name::new(name),
        trigger: Trigger::Version,
        scope: REPLICAS,
        shape,
        phase,
        reversibility: Reversibility::Compatible,
        preconditions: vec![Predicate::MembersHealthy],
        steps: Vec::new(),
        verification: vec![Check::Claim(UNDER_LOAD)],
        impact: Impact::Pause(RESTART),
        on_failure: FailurePolicy::Hold,
    })
}

/// A declaration being written.
struct Partial(Declaration);

impl Partial {
    /// Its reversibility and impact, and the failure policy they lead to:
    /// undone where it can be, restored where it took a snapshot, held
    /// otherwise.
    fn with(mut self, reversibility: Reversibility, impact: Impact) -> Self {
        self.0.reversibility = reversibility;
        self.0.impact = impact;
        self.0.on_failure = match reversibility {
            Reversibility::Compatible | Reversibility::Checkpointed => FailurePolicy::Revert,
            Reversibility::Snapshotted => FailurePolicy::Restore,
            Reversibility::Irreversible => FailurePolicy::Hold,
        };
        self
    }

    /// Its steps, each limited to ten minutes.
    fn steps(mut self, operations: &[Operation]) -> Declaration {
        self.0.steps = operations
            .iter()
            .map(|&operation| MigrationStep {
                operation,
                limit: Limit::minutes(10),
            })
            .collect();
        self.0
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_modulekit::migration::check;
    use atomos_modulekit::migration::declaration::{Reversibility, Shape};
    use atomos_modulekit::migration::isolation::Isolate;

    use super::{COMPONENT, DECLARER, REPLICA, migrations};

    /// Verifies: REQ-MIGRATIONS-18, REQ-MIGRATIONS-19. Technique: combinatorial. Oracle: specification.
    ///
    /// Each of the four shapes and the four reversibilities is declared at
    /// least once (atomos-migrations section 2.11 level 2), nothing is
    /// refused and the project-wide rules raise nothing.
    #[test]
    fn the_test_component_declares_every_shape_and_reversibility_and_holds_together() {
        let declared = migrations();
        let [component] = declared.components() else {
            panic!("one component: {:?}", declared.components());
        };
        assert_eq!(component.name(), COMPONENT);
        assert!(component.refused().is_empty(), "{:?}", component.refused());
        let shapes: BTreeSet<&str> = component
            .migrations()
            .iter()
            .map(|migration| match migration.declaration().shape {
                Shape::Rolling => "rolling",
                Shape::Collective { exclusive: false } => "online",
                Shape::Collective { exclusive: true } => "exclusive",
                Shape::Background(_) => "background",
            })
            .collect();
        assert_eq!(
            shapes,
            BTreeSet::from(["rolling", "online", "exclusive", "background"])
        );
        let reversibilities: BTreeSet<Reversibility> = component
            .migrations()
            .iter()
            .map(|migration| migration.declaration().reversibility)
            .collect();
        assert_eq!(
            reversibilities,
            BTreeSet::from([
                Reversibility::Compatible,
                Reversibility::Checkpointed,
                Reversibility::Snapshotted,
                Reversibility::Irreversible,
            ])
        );
        // One migration for each edge and phase (the coordinator's ruling 4
        // (a) of 2026-12-23).
        let edges: BTreeSet<(String, &str)> = component
            .migrations()
            .iter()
            .map(|migration| {
                let declared = migration.declaration();
                (
                    format!("{}->{}", declared.from, declared.to),
                    declared.phase.word(),
                )
            })
            .collect();
        assert_eq!(edges.len(), component.migrations().len());
        let roles: Vec<_> = declared
            .isolations()
            .iter()
            .map(|isolation| (isolation.role(), isolation.isolate()))
            .collect();
        assert_eq!(roles, [(REPLICA, Isolate::Drain)]);
        assert_eq!(check::findings(&BTreeMap::from([(DECLARER, declared)])), []);
    }
}
