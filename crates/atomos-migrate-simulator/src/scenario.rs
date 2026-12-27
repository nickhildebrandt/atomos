// SPDX-License-Identifier: Apache-2.0

//! What one run simulates: a fleet and the migrations its modules
//! declare, how the world takes its time, and what the adversary does --
//! all drawn from one seed. The plan is the planner's (`run::simulate`).

use std::num::NonZeroU32;

use atomos_migrate::contract::{Fleet, FleetGroup, Group, Limits, Moment, Unit};
use atomos_migrate::planner::budget::Need;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::migration::declaration::{
    Basis, CostModel, Declaration, FailurePolicy, GroupKind, Impact, Migration, MigrationStep,
    Operation, Phase, Reversibility, Scope, Shape, Trigger,
};
use atomos_modulekit::migration::names::{Generation, Identifier, Name};

use crate::entropy::Entropy;

/// The most units a scenario has: small, so that a run is fast (a fuzz
/// seed within 250 ms of the processor, CONTRIBUTING §7).
pub const MOST_UNITS: u32 = 8;

/// The most groups a scenario has.
pub const MOST_GROUPS: u32 = 3;

/// One run's world.
#[derive(Debug, Clone)]
pub struct Scenario {
    /// The seed everything was drawn from, and every chance of the run is.
    pub seed: u64,
    /// The bytes the run's chance reads before the seed's.
    pub tape: Vec<u8>,
    /// Every unit, with the generation it starts at, blessed.
    pub units: Vec<(Unit, Generation)>,
    /// The fleet as it is -- every group, with what it is and the
    /// migrations its modules declare -- which the planner plans for.
    pub fleet: Fleet,
    /// How long the world takes.
    pub timing: Timing,
    /// What the adversary does, and how often.
    pub adversary: Adversary,
    /// When the run ends at the latest.
    pub horizon: Moment,
}

/// How long the world takes, in seconds: each a range drawn from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// How often the world is read for the reconciler.
    pub period: u64,
    /// How late an observation arrives, ordinarily: up to this.
    pub observation_delay: u64,
    /// How late an effect arrives, ordinarily: up to this.
    pub effect_delay: u64,
    /// A unit's isolation.
    pub isolation: (u64, u64),
    /// A unit's next generation written and started.
    pub hop: (u64, u64),
    /// A unit's trial.
    pub trial: (u64, u64),
    /// A unit's rejoining.
    pub rejoin: (u64, u64),
    /// A migration's run.
    pub run: (u64, u64),
    /// A crashed unit's time down.
    pub down: (u64, u64),
    /// A partition's length.
    pub partition: (u64, u64),
    /// A reconciler's time to start again.
    pub restart: (u64, u64),
}

impl Timing {
    /// The world's times: each within the plan's limit for it, so that a
    /// rollout without faults completes.
    pub const ORDINARY: Self = Self {
        period: 10,
        observation_delay: 5,
        effect_delay: 2,
        isolation: (5, 60),
        hop: (30, 120),
        trial: (60, 300),
        rejoin: (5, 30),
        run: (5, 60),
        down: (30, 900),
        partition: (30, 300),
        restart: (5, 60),
    };
}

/// The adversary's rates, each in a thousand: how often each kind of
/// fault comes (roadmap M16.12, the row's list).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adversary {
    /// A unit crashes, per period.
    pub crash: u16,
    /// An observation arrives as late as the contract allows.
    pub delay: u16,
    /// An observation arrives twice.
    pub duplicate: u16,
    /// A step fails: an isolation or a migration hangs, a trial falls
    /// back, a migration's run fails.
    pub fail: u16,
    /// The driver is cut off from the world, per period.
    pub partition: u16,
    /// The reconciler is taken down between two of a decision's effects.
    pub kill: u16,
    /// The reconciler, cut off, is taken for dead and another started
    /// while it lives on and decides, per period.
    pub split: u16,
}

impl Adversary {
    /// No fault at all.
    pub const NONE: Self = Self {
        crash: 0,
        delay: 0,
        duplicate: 0,
        fail: 0,
        partition: 0,
        kill: 0,
        split: 0,
    };

    /// Rates drawn from `entropy`: each kind from none to its most, so that
    /// across seeds every kind comes, alone and together.
    pub fn draw(entropy: &mut Entropy) -> Self {
        let mut rate = |most: u64| u16::try_from(entropy.below(most + 1)).unwrap_or(0);
        Self {
            crash: rate(20),
            delay: rate(200),
            duplicate: rate(200),
            fail: rate(150),
            partition: rate(10),
            kill: rate(250),
            split: rate(10),
        }
    }
}

/// The limits of every plan the simulation makes (decision 0051; §2.7's
/// table of waits), each above the world's ordinary time for it.
pub const LIMITS: Limits = Limits {
    lease: Limit::minutes(10),
    admission: Limit::long(
        7200,
        "a unit's whole window: its isolation, hop, trial and rejoining, each within its own limit",
    ),
    repair: Limit::minutes(20),
    isolation: Limit::minutes(5),
    hop: Limit::minutes(10),
    trial: Limit::minutes(15),
    rejoin: Limit::minutes(5),
    window: Limit::minutes(10),
    observation: Limit::seconds(20),
};

/// The generation every plan moves its units to.
pub const TARGET: Generation = Generation::of(&[2]);

/// The generation the fleet comes from.
pub const SOURCE: Generation = Generation::of(&[1]);

impl Scenario {
    /// The scenario of `seed`.
    #[must_use]
    pub fn generate(seed: u64) -> Self {
        Self::with_tape(seed, Vec::new())
    }

    /// The scenario of a fuzz target's input: its first eight bytes the
    /// seed, the rest the tape the run's chance reads first.
    #[must_use]
    pub fn read(input: &[u8]) -> Self {
        let mut seed = [0u8; 8];
        let (head, tape) = input.split_at(input.len().min(8));
        seed[..head.len()].copy_from_slice(head);
        Self::with_tape(u64::from_le_bytes(seed), tape.to_vec())
    }

    /// The scenario of `seed`, its chance reading `tape` first.
    #[must_use]
    pub fn with_tape(seed: u64, tape: Vec<u8>) -> Self {
        let mut entropy = Entropy::new(seed);
        let unit_count = u32::try_from(entropy.between(2, u64::from(MOST_UNITS))).unwrap_or(2);
        let units: Vec<Unit> = (0..unit_count).map(Unit).collect();
        let group_count = u32::try_from(entropy.between(1, u64::from(MOST_GROUPS))).unwrap_or(1);
        let mut groups: Vec<FleetGroup> = (0..group_count)
            .map(|number| shape(&mut entropy, Group(number), &units))
            .collect();
        // Every unit a member of a group: one left out joins the first,
        // whose need then follows its whole membership.
        for &unit in &units {
            let alone = !groups.iter().any(|group| group.members.contains(&unit));
            if let (true, Some(first)) = (alone, groups.first_mut()) {
                first.members.push(unit);
                first.needed = needed(first.kind, first.member_count(), first.needed);
            }
        }
        let starts = units
            .iter()
            .map(|&unit| {
                // Some units start at the target: a rollout resumed.
                let at = if entropy.chance(150) { TARGET } else { SOURCE };
                (unit, at)
            })
            .collect();
        for group in &mut groups {
            group.migrations = migrations(&mut entropy, group);
        }
        let adversary = Adversary::draw(&mut entropy);
        Self {
            seed,
            tape,
            units: starts,
            fleet: Fleet {
                target: TARGET,
                units,
                groups,
            },
            timing: Timing::ORDINARY,
            adversary,
            horizon: Moment::from_seconds(12 * 3600),
        }
    }

    /// The same, without faults.
    #[must_use]
    pub fn without_faults(mut self) -> Self {
        self.adversary = Adversary::NONE;
        self
    }

    /// The group `group` as it is.
    #[must_use]
    pub fn group(&self, group: Group) -> Option<&FleetGroup> {
        self.fleet.group(group)
    }
}

/// A group of `kind`, of members drawn from `units`, needing as many as
/// its kind does (§2.6's table).
fn shape(entropy: &mut Entropy, group: Group, units: &[Unit]) -> FleetGroup {
    const KINDS: [GroupKind; 5] = [
        GroupKind::Replicas,
        GroupKind::DatabaseCluster,
        GroupKind::ObjectStore,
        GroupKind::Etcd,
        GroupKind::RouterPair,
    ];
    let count = u64::try_from(units.len()).unwrap_or(0);
    let kind = KINDS[usize::try_from(entropy.below(5)).unwrap_or(0)];
    let size = match kind {
        GroupKind::RouterPair => 2,
        GroupKind::Etcd if count >= 5 && entropy.chance(500) => 5,
        GroupKind::Etcd => 3.min(count),
        GroupKind::Replicas | GroupKind::DatabaseCluster | GroupKind::ObjectStore => {
            entropy.between(2, count)
        }
    }
    .min(count);
    // The members: a window of the units from a drawn start.
    let start = entropy.below(count);
    let mut members: Vec<Unit> = (0..size)
        .map(|offset| units[usize::try_from((start + offset) % count).unwrap_or(0)])
        .collect();
    members.sort();
    let size = u32::try_from(size).unwrap_or(2);
    // A service's minimum capacity, from a half to all but one.
    let drawn = if kind == GroupKind::Replicas {
        let least = size.div_ceil(2);
        u32::try_from(entropy.between(u64::from(least), u64::from(size - 1))).unwrap_or(least)
    } else {
        0
    };
    FleetGroup {
        group,
        kind,
        members,
        needed: needed(kind, size, drawn),
        migrations: Vec::new(),
    }
}

/// What a group of `kind` with `members` needs of them to serve (§2.6's
/// table), never fewer than one: `drawn` for a service's replicas, the
/// share its minimum capacity asks.
fn needed(kind: GroupKind, members: u32, drawn: u32) -> u32 {
    match kind {
        GroupKind::Replicas => drawn,
        // A primary and its replicas: one serves.
        GroupKind::DatabaseCluster | GroupKind::RouterPair => 1,
        // All but its parity, as the planner needs it (§2.6): k+1 from
        // three to seven machines, k+2 from eight.
        GroupKind::ObjectStore => Need::ObjectStore.of(members),
        // A quorum.
        GroupKind::Etcd => members / 2 + 1,
    }
    .max(1)
}

/// The migrations of `group`'s state: none to two expands, none to two
/// contracts or converts after its finalisation, each as a module would
/// declare it and held to the module kit's rules.
fn migrations(entropy: &mut Entropy, group: &FleetGroup) -> Vec<Migration> {
    let members = NonZeroU32::new(group.member_count()).unwrap_or(NonZeroU32::MIN);
    let scope = Scope::Group {
        kind: group.kind,
        members,
    };
    let expands = entropy.below(3);
    let afterwards = entropy.below(3);
    let mut declared = Vec::new();
    for number in 0..expands {
        declared.push(expand(scope, number));
    }
    for number in 0..afterwards {
        declared.push(if entropy.chance(500) {
            contract(scope, number)
        } else {
            convert(scope, number)
        });
    }
    declared
        .into_iter()
        .filter_map(|declaration| Migration::declare(Name::new("state"), declaration).ok())
        .collect()
}

/// A migration's name from `names`, by its place among its kind.
fn named(names: [&'static str; 2], number: u64) -> Name {
    Name::new(names[usize::try_from(number).unwrap_or(0) % names.len()])
}

/// The schema's table of migrations, which marks each run.
const TABLE: Identifier = Identifier::new("schema_migrations");

/// An online, compatible expand: SQL applied before the roll.
fn expand(scope: Scope, number: u64) -> Declaration {
    Declaration {
        from: SOURCE,
        to: TARGET,
        name: named(["widen", "index"], number),
        trigger: Trigger::Version,
        scope,
        shape: Shape::Collective { exclusive: false },
        phase: Phase::Expand,
        reversibility: Reversibility::Compatible,
        preconditions: Vec::new(),
        steps: vec![MigrationStep {
            operation: Operation::SqlApply { table: TABLE },
            limit: Limit::minutes(5),
        }],
        verification: Vec::new(),
        impact: Impact::Pause(CostModel::new(1, 5, Basis::Modelled)),
        on_failure: FailurePolicy::Hold,
    }
}

/// An irreversible contract: SQL that drops what the generation before
/// needed, after finalisation.
fn contract(scope: Scope, number: u64) -> Declaration {
    Declaration {
        name: named(["narrow", "drop"], number),
        phase: Phase::Contract { completes: None },
        reversibility: Reversibility::Irreversible,
        ..expand(scope, number)
    }
}

/// An irreversible convert: the store's blobs recoded after finalisation.
fn convert(scope: Scope, number: u64) -> Declaration {
    Declaration {
        name: named(["recode", "compact"], number),
        phase: Phase::Convert,
        reversibility: Reversibility::Irreversible,
        steps: vec![MigrationStep {
            operation: Operation::S3Recode,
            limit: Limit::minutes(5),
        }],
        ..expand(scope, number)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_modulekit::migration::declaration::{Migration, Phase, Reversibility};
    use atomos_modulekit::migration::names::Name;

    use super::{MOST_GROUPS, MOST_UNITS, Scenario, contract, convert, expand};

    /// Verifies: REQ-MIGRATIONS-37. Technique: partition. Oracle: specification.
    #[test]
    fn every_migration_the_simulation_declares_keeps_the_module_kit_s_rules() {
        let scope = atomos_modulekit::migration::declaration::Scope::Group {
            kind: atomos_modulekit::migration::declaration::GroupKind::Replicas,
            members: std::num::NonZeroU32::MIN.saturating_add(1),
        };
        for declaration in [expand(scope, 0), contract(scope, 1), convert(scope, 0)] {
            let migration = Migration::declare(Name::new("state"), declaration);
            assert!(migration.is_ok(), "{migration:?}");
        }
        let contract = contract(scope, 0);
        assert_eq!(contract.reversibility, Reversibility::Irreversible);
        assert_eq!(convert(scope, 0).phase, Phase::Convert);
    }

    /// Verifies: REQ-MIGRATIONS-37. Technique: property. Oracle: specification.
    #[test]
    fn a_scenario_s_fleet_is_within_its_bounds_and_every_unit_in_a_group() {
        for seed in 0..200 {
            let scenario = Scenario::generate(seed);
            let units = u32::try_from(scenario.units.len()).unwrap_or(u32::MAX);
            assert!((2..=MOST_UNITS).contains(&units), "seed {seed}");
            let groups = u32::try_from(scenario.fleet.groups.len()).unwrap_or(u32::MAX);
            assert!((1..=MOST_GROUPS).contains(&groups), "seed {seed}");
            let mut covered = BTreeSet::new();
            for shape in &scenario.fleet.groups {
                assert!(shape.needed >= 1, "seed {seed}");
                assert!(shape.needed <= shape.member_count(), "seed {seed}");
                assert!(shape.migrations.len() <= 4, "seed {seed}");
                covered.extend(shape.members.iter().copied());
            }
            assert_eq!(covered.len(), scenario.units.len(), "seed {seed}");
            assert_eq!(
                scenario.fleet.units.len(),
                scenario.units.len(),
                "seed {seed}"
            );
        }
    }

    /// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-37. Technique: partition. Oracle: specification.
    #[test]
    fn a_group_s_need_follows_its_whole_membership_a_store_k_plus_two_from_eight() {
        use atomos_modulekit::migration::declaration::GroupKind;
        // atomos-migrations §2.6: a store needs all but its parity -- none
        // below three machines, one from three to seven (k+1), two from
        // eight (k+2); etcd its quorum; a cluster and a pair one. A group
        // that units left out joined needs it of its whole membership.
        let mut sizes = BTreeSet::new();
        for seed in 0..2000 {
            for shape in &Scenario::generate(seed).fleet.groups {
                let members = shape.member_count();
                let needs = match shape.kind {
                    GroupKind::ObjectStore => {
                        sizes.insert(members);
                        members
                            - match members {
                                0..=2 => 0,
                                3..=7 => 1,
                                _ => 2,
                            }
                    }
                    GroupKind::Etcd => members / 2 + 1,
                    GroupKind::DatabaseCluster | GroupKind::RouterPair => 1,
                    GroupKind::Replicas => continue,
                };
                assert_eq!(shape.needed, needs, "seed {seed}");
            }
        }
        // Each part met: a store of two, of three to seven, and of eight.
        assert!(
            sizes.contains(&2) && sizes.contains(&3) && sizes.contains(&8),
            "{sizes:?}"
        );
    }

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
    #[test]
    fn a_fuzz_input_s_first_eight_bytes_are_its_seed_and_the_rest_its_tape() {
        let read = Scenario::read(&[1, 0, 0, 0, 0, 0, 0, 0, 9, 8]);
        assert_eq!(read.seed, 1);
        assert_eq!(read.tape, [9, 8]);
        // Boundary: fewer than eight bytes, the seed's low bytes.
        let short = Scenario::read(&[2]);
        assert_eq!((short.seed, short.tape.len()), (2, 0));
        assert_eq!(Scenario::read(&[]).seed, 0);
        assert_eq!(
            Scenario::generate(5).fleet,
            Scenario::with_tape(5, vec![1, 2]).fleet
        );
        assert!(
            Scenario::generate(5)
                .group(atomos_migrate::contract::Group(0))
                .is_some()
        );
        assert_eq!(
            Scenario::generate(5).without_faults().adversary,
            super::Adversary::NONE
        );
    }
}
