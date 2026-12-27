// SPDX-License-Identifier: Apache-2.0

//! A group's budget for planned disruption, derived from its redundancy by
//! the one structure function (decision 0159; dependency-model §3.2;
//! atomos-migrations §2.6), and the one admission predicate a schedule and
//! a rollout ask: may these units leave service together now?
//!
//! **Derived, never written.** What a group needs of its members to serve
//! is its kind's own arithmetic ([`Need`], §2.6's table): a stateless
//! service's replicas `max(1, ceil(minimum_capacity * n))` of decision
//! 0084, never fewer than one; a database cluster one, its primary; etcd its
//! quorum, `floor(n / 2) + 1`; the S3 store all but its parity, one parity
//! machine from three to seven (k+1), two from eight (k+2); a router pair
//! one. Its budget follows by the structure function ([`derive()`]): the most
//! members out at once that still leave it able to lose one more -- one at
//! a time where its redundancy allows no such margin, and for a kind whose
//! service judges its members one at a time. A group that can spare none is
//! given one: its member's window is its pause, which the plan states.
//!
//! **One predicate** ([`Redundancy::admits`]): a set of units may leave
//! service beside those already out where no group of theirs would then
//! have more members out than its budget. A budget is the structure
//! function's answer for a group, read once; a count against it answers
//! "does the group stay at its class when these are isolated?" for every
//! set at once (a property test holds the two equal on any group). The
//! planner's schedule asks it; so will roadmap M16.9's run-time admission,
//! which adds the conditions only the running fleet shows (a member down,
//! a healing backlog: repair comes first). Where the administrators accept
//! an outage of a group (Q-607), or the plan moves it in one exclusive
//! pass (§2.5 point 2) -- an outage the plan shows and their signature
//! approves (Q-358) -- its budget is its whole membership.
//!
//! **The groups** come from [`Redundancy::of`]: the observed groups and
//! their members, a group graph of the one engine. It is the one place the
//! project model of dependency-model DM-d replaces, when that model reads
//! the groups and their nesting from the project's configuration.
//!
//! The simulation (`atomos-migrate-simulator`) derives each group's budget
//! by [`of`] from the group as it is, and judges every tick against that --
//! not against the plan's -- so that a planner's budgets are judged too.

use std::collections::{BTreeMap, BTreeSet};

use atomos_graph::{Builder, Relation};
use atomos_modulekit::migration::declaration::GroupKind;

use crate::contract::{FleetGroup, Group, Unit};
use crate::planner::Consistency;

/// The budget of `group`, as it is.
#[must_use]
pub fn of(group: &FleetGroup) -> u32 {
    derive(group.kind, group.member_count(), group.needed)
}

/// How many of a group's `members` may be out of service for a plan at
/// once, where the group works while `needed` of them do.
///
/// The most that leaves room for one unplanned failure besides -- the
/// group still up with that many out and one more down -- where its
/// redundancy allows that; one at a time otherwise, the window in which
/// the group tolerates no further failure (§2.6: an etcd of three). A
/// group whose service judges its members one at a time -- a database
/// cluster, etcd, an object store, a router pair -- is never given more
/// than one (§2.6's table). A group that cannot spare a member at all is
/// given one: its member's window is its pause, which the plan states.
#[must_use]
pub fn derive(kind: GroupKind, members: u32, needed: u32) -> u32 {
    let one_at_a_time = !matches!(kind, GroupKind::Replicas);
    let up = up_with(members, needed);
    let with_margin = (1..=members)
        .take_while(|&out| up(out + 1))
        .last()
        .unwrap_or(0);
    let budget = with_margin.max(1);
    if one_at_a_time { budget.min(1) } else { budget }
}

/// Whether a group of `members` that needs `needed` of them still works
/// with `out` of them out of service and one more failed: whether it
/// tolerates a further failure (§2.6, "every budget leaves room for one
/// unplanned failure ... and the plan says where it does not").
#[must_use]
pub fn tolerates_another(members: u32, needed: u32, out: u32) -> bool {
    up_with(members, needed)(out.saturating_add(1))
}

/// Whether the group of `members` that needs `needed` works with `out` of
/// them down, by the structure function.
fn up_with(members: u32, needed: u32) -> impl Fn(u32) -> bool {
    /// The group's own node, beside its members' numbers.
    const GROUP: u32 = u32::MAX;
    let mut builder: Builder<u32, ()> = Builder::new();
    builder.group(GROUP, usize::try_from(needed).unwrap_or(usize::MAX));
    for member in 0..members {
        builder
            .node(member)
            .edge(GROUP, Relation::HasMember, member, ());
    }
    let built = builder.build().ok().and_then(|graph| {
        let group = graph.node(&GROUP)?;
        Some((graph, group))
    });
    move |out: u32| {
        let Some((graph, group)) = &built else {
            // A group that needs none of its members or more than it has
            // is no group the simulation makes; it works with none out.
            return out == 0;
        };
        if out > members {
            return false;
        }
        let failed: Vec<_> = (0..out).filter_map(|member| graph.node(&member)).collect();
        !graph.structure().down(&failed).contains(group)
    }
}

/// A share of a service's replicas that keeps serving: decision 0084's
/// `minimum_capacity`, in thousandths, from none to the whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Proportion(u16);

impl Proportion {
    /// None of the replicas: the service needs only one to serve.
    pub const NONE: Self = Self(0);
    /// Half of them.
    pub const HALF: Self = Self(500);
    /// All of them: no replica may leave without a pause.
    pub const WHOLE: Self = Self(1000);

    /// `thousandths` of the replicas; none past the whole.
    #[must_use]
    pub fn thousandths(thousandths: u16) -> Option<Self> {
        (thousandths <= 1000).then_some(Self(thousandths))
    }

    /// How many of `replicas` it is, rounded up: `ceil(share * n)`.
    #[must_use]
    pub fn of(self, replicas: u32) -> u32 {
        let thousandths = u64::from(self.0) * u64::from(replicas);
        u32::try_from(thousandths.div_ceil(1000)).unwrap_or(replicas)
    }
}

/// What a group needs of its members to serve: its kind, and for a
/// stateless service the share of its replicas the continuity objective
/// asks (§2.6's table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Need {
    /// The replicas of a stateless service, of which `minimum_capacity`
    /// serve (decision 0084), and never fewer than one.
    Replicas {
        /// Decision 0084's `minimum_capacity`.
        minimum_capacity: Proportion,
    },
    /// A `CloudNativePG` cluster: its primary serves.
    DatabaseCluster,
    /// The S3 store: all but its parity.
    ObjectStore,
    /// The k3s servers' etcd: its quorum.
    Etcd,
    /// A VRRP router pair, a Kea pair: its master serves.
    RouterPair,
}

impl Need {
    /// The kind of group.
    #[must_use]
    pub fn kind(self) -> GroupKind {
        match self {
            Self::Replicas { .. } => GroupKind::Replicas,
            Self::DatabaseCluster => GroupKind::DatabaseCluster,
            Self::ObjectStore => GroupKind::ObjectStore,
            Self::Etcd => GroupKind::Etcd,
            Self::RouterPair => GroupKind::RouterPair,
        }
    }

    /// How many of `members` the group needs to serve: §2.6's arithmetic,
    /// never more than it has nor, for a group of any, fewer than one.
    #[must_use]
    pub fn of(self, members: u32) -> u32 {
        let needed = match self {
            Self::Replicas { minimum_capacity } => minimum_capacity.of(members).max(1),
            Self::DatabaseCluster | Self::RouterPair => 1,
            Self::ObjectStore => members - parity(members),
            Self::Etcd => members / 2 + 1,
        };
        needed.min(members)
    }
}

/// The parity of an S3 store of `machines` storage machines: one from three
/// to seven (k+1), two from eight (k+2), none below three, where no erasure
/// code spans the machines.
fn parity(machines: u32) -> u32 {
    match machines {
        0..=2 => 0,
        3..=7 => 1,
        _ => 2,
    }
}

/// One group as admission judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Judged {
    /// Its members.
    members: BTreeSet<Unit>,
    /// How many of them it needs.
    needed: u32,
    /// How many may be out at once.
    budget: u32,
    /// Whether its whole membership may be out: an outage the plan shows.
    lifted: bool,
}

/// Why a set of units may not leave service now: the first group, by its
/// number, that would have more members out than its budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Refused {
    /// The group.
    pub group: Group,
    /// Its budget.
    pub budget: u32,
}

/// Every consistency group of a fleet, each with what it needs and the
/// budget the structure function gives it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Redundancy {
    groups: BTreeMap<Group, Judged>,
}

impl Redundancy {
    /// The groups of `observed`, each judged by its kind and members; those
    /// of `lifted` -- an outage the administrators accepted -- with their
    /// whole membership as their budget. An exclusive pass is not lifted
    /// here: only its own hold is spared its group's budget (the plan's
    /// `exclusive` lines). A group's member named twice counts once.
    ///
    /// This is the one place the group graph is built from the observed
    /// groups: dependency-model DM-d's project model replaces it.
    #[must_use]
    pub fn of(observed: &[Consistency], lifted: &BTreeSet<Group>) -> Self {
        let groups = observed
            .iter()
            .map(|group| {
                let members: BTreeSet<Unit> = group.members.iter().copied().collect();
                let count = u32::try_from(members.len()).unwrap_or(u32::MAX);
                let needed = group.need.of(count);
                let lifted = lifted.contains(&group.group);
                let budget = if lifted {
                    count
                } else {
                    derive(group.need.kind(), count, needed)
                };
                (
                    group.group,
                    Judged {
                        members,
                        needed,
                        budget,
                        lifted,
                    },
                )
            })
            .collect();
        Self { groups }
    }

    /// The budget of `group`, where the fleet has it.
    #[must_use]
    pub fn budget(&self, group: Group) -> Option<u32> {
        self.groups.get(&group).map(|judged| judged.budget)
    }

    /// Every group `unit` is a member of, in order.
    pub fn groups_of(&self, unit: Unit) -> impl Iterator<Item = Group> + '_ {
        self.groups
            .iter()
            .filter(move |(_, judged)| judged.members.contains(&unit))
            .map(|(&group, _)| group)
    }

    /// Whether `candidates` may leave service now, beside the units `out`
    /// already out: no group of theirs with more members out than its
    /// budget -- else the first group, by its number, that would have.
    ///
    /// # Errors
    ///
    /// [`Refused`]: the group, and its budget.
    pub fn admits(&self, out: &BTreeSet<Unit>, candidates: &[Unit]) -> Result<(), Refused> {
        self.refusals(out, candidates).next().map_or(Ok(()), Err)
    }

    /// Every group, by its number, that would have more members out than
    /// its budget were `candidates` to leave beside `out`.
    pub fn refusals<'a>(
        &'a self,
        out: &'a BTreeSet<Unit>,
        candidates: &'a [Unit],
    ) -> impl Iterator<Item = Refused> + 'a {
        self.groups.iter().filter_map(move |(&group, judged)| {
            if !candidates.iter().any(|unit| judged.members.contains(unit)) {
                return None;
            }
            let leaving = judged
                .members
                .iter()
                .filter(|unit| out.contains(unit) || candidates.contains(unit))
                .count();
            (u32::try_from(leaving).unwrap_or(u32::MAX) > judged.budget).then_some(Refused {
                group,
                budget: judged.budget,
            })
        })
    }

    /// Whether `group`, with `out` of its members out of service, still
    /// tolerates one more failure; none for a group the fleet does not
    /// have, or whose outage the plan shows.
    #[must_use]
    pub fn tolerates_another(&self, group: Group, out: u32) -> bool {
        self.groups.get(&group).is_some_and(|judged| {
            !judged.lifted
                && tolerates_another(
                    u32::try_from(judged.members.len()).unwrap_or(u32::MAX),
                    judged.needed,
                    out,
                )
        })
    }

    /// Whether `group` serves with `out` of its members out of service:
    /// whether its members' window is a pause of it.
    #[must_use]
    pub fn serves_with(&self, group: Group, out: u32) -> bool {
        self.groups.get(&group).is_some_and(|judged| {
            up_with(
                u32::try_from(judged.members.len()).unwrap_or(u32::MAX),
                judged.needed,
            )(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_graph::{Builder, Relation};
    use atomos_modulekit::migration::declaration::GroupKind;
    use atomos_modulekit::migration::names::{Generation, Name};
    use proptest::prelude::*;

    use super::{Need, Proportion, Redundancy, Refused, derive, tolerates_another};
    use crate::contract::{Group, Unit};
    use crate::planner::Consistency;

    /// The group `number` of `need` of `members`.
    fn consistency(number: u32, need: Need, members: &[u32]) -> Consistency {
        Consistency {
            group: Group(number),
            need,
            component: Name::new("store"),
            members: members.iter().map(|&unit| Unit(unit)).collect(),
            effective: Generation::of(&[1]),
            primary: None,
        }
    }

    /// The units `numbers`.
    fn units(numbers: &[u32]) -> BTreeSet<Unit> {
        numbers.iter().map(|&unit| Unit(unit)).collect()
    }

    /// Verifies: REQ-MIGRATIONS-34, REQ-MIGRATIONS-64. Technique: boundary. Oracle: specification.
    #[test]
    fn replicas_keep_one_failure_of_margin_where_their_redundancy_allows() {
        // atomos-migrations §2.6: n - max(1, ceil(minimum_capacity * n)),
        // one of it kept for an unplanned failure.
        // Ten replicas needing five spare five: four planned, one margin.
        assert_eq!(derive(GroupKind::Replicas, 10, 5), 4);
        // The coordinator's ruling of 2026-12-27 (REQ-MIGRATIONS-64): five
        // with minimum_capacity 0 need one, and three leave at once -- the
        // table's former `n - needs` gave four, no room for a failure.
        assert_eq!(
            derive(
                GroupKind::Replicas,
                5,
                Need::Replicas {
                    minimum_capacity: Proportion::NONE
                }
                .of(5)
            ),
            3
        );
        // Boundary: three needing one spare two: one planned, one margin.
        assert_eq!(derive(GroupKind::Replicas, 3, 1), 1);
        // Boundary: two needing one spare one: one at a time, no margin.
        assert_eq!(derive(GroupKind::Replicas, 2, 1), 1);
        // Boundary: all needed -- a single instance's pause.
        assert_eq!(derive(GroupKind::Replicas, 1, 1), 1);
        assert_eq!(derive(GroupKind::Replicas, 4, 4), 1);
    }

    /// Verifies: REQ-MIGRATIONS-34. Technique: partition. Oracle: specification.
    #[test]
    fn a_service_that_judges_its_members_one_at_a_time_is_given_one() {
        // §2.6's table: etcd of five tolerates one more failure, still one
        // at a time; a database cluster, an object store and a router pair
        // one at a time.
        assert_eq!(derive(GroupKind::Etcd, 5, 3), 1);
        assert_eq!(derive(GroupKind::Etcd, 3, 2), 1);
        assert_eq!(derive(GroupKind::DatabaseCluster, 3, 1), 1);
        assert_eq!(derive(GroupKind::ObjectStore, 8, 6), 1);
        assert_eq!(derive(GroupKind::RouterPair, 2, 1), 1);
    }

    /// Verifies: REQ-MIGRATIONS-34. Technique: boundary. Oracle: specification.
    #[test]
    fn a_group_that_is_no_group_spares_nothing_and_is_given_one() {
        // Boundary: needing none, or more than it has: no graph is made,
        // and the derivation falls back to one at a time.
        assert_eq!(derive(GroupKind::Replicas, 3, 0), 1);
        assert_eq!(derive(GroupKind::Replicas, 3, 4), 1);
        assert!(!tolerates_another(3, 0, 0));
    }

    /// Verifies: REQ-MIGRATIONS-64. Technique: boundary. Oracle: specification.
    #[test]
    fn a_stateless_service_needs_its_minimum_capacity_of_its_replicas_and_never_none() {
        // §2.6's first row at n = 2, 3, 5 and minimum_capacity 0, 0.5, 1:
        // (n, share, needed, budget, a further failure tolerated with the
        // budget out).
        let rows = [
            (2, Proportion::NONE, 1, 1, false),
            (3, Proportion::NONE, 1, 1, true),
            (5, Proportion::NONE, 1, 3, true),
            (2, Proportion::HALF, 1, 1, false),
            (3, Proportion::HALF, 2, 1, false),
            (5, Proportion::HALF, 3, 1, true),
            (2, Proportion::WHOLE, 2, 1, false),
            (3, Proportion::WHOLE, 3, 1, false),
            (5, Proportion::WHOLE, 5, 1, false),
        ];
        for (members, minimum_capacity, needed, budget, margin) in rows {
            let need = Need::Replicas { minimum_capacity };
            assert_eq!(need.kind(), GroupKind::Replicas);
            assert_eq!(
                need.of(members),
                needed,
                "{members} at {minimum_capacity:?}"
            );
            assert_eq!(
                derive(need.kind(), members, needed),
                budget,
                "{members} at {minimum_capacity:?}"
            );
            assert_eq!(
                tolerates_another(members, needed, budget),
                margin,
                "{members} at {minimum_capacity:?}"
            );
        }
        // The share rounds up, and none is past the whole.
        let third = Proportion::thousandths(334).expect("a share");
        assert_eq!(third.of(3), 2);
        assert_eq!(Proportion::thousandths(1000), Some(Proportion::WHOLE));
        assert_eq!(Proportion::thousandths(1001), None);
        assert_eq!(Proportion::NONE.of(7), 0);
    }

    /// Verifies: REQ-MIGRATIONS-64, REQ-MIGRATIONS-65. Technique: boundary. Oracle: specification.
    #[test]
    fn quorum_parity_and_a_primary_are_each_kind_s_own_arithmetic() {
        // (need, members, needed, a further failure tolerated with one out,
        // the group serving with one out).
        let rows = [
            // etcd: a quorum of three is two -- one out leaves no margin;
            // of five three -- one more failure tolerated (§2.6).
            (Need::Etcd, 3, 2, false, true),
            (Need::Etcd, 5, 3, true, true),
            // The S3 store, k+1 from three to seven machines: one in
            // maintenance uses the whole parity; k+2 from eight.
            (Need::ObjectStore, 3, 2, false, true),
            (Need::ObjectStore, 7, 6, false, true),
            (Need::ObjectStore, 8, 6, true, true),
            // Below three, no erasure code spans the machines.
            (Need::ObjectStore, 2, 2, false, false),
            // A database cluster: its primary serves.
            (Need::DatabaseCluster, 1, 1, false, false),
            (Need::DatabaseCluster, 2, 1, false, true),
            (Need::DatabaseCluster, 3, 1, true, true),
            // A router pair: the backup goes, the master serves.
            (Need::RouterPair, 2, 1, false, true),
        ];
        for (need, members, needed, margin, serves) in rows {
            assert_eq!(need.of(members), needed, "{need:?} of {members}");
            assert_eq!(derive(need.kind(), members, needed), 1, "{need:?}");
            assert_eq!(tolerates_another(members, needed, 1), margin, "{need:?}");
            let fleet = Redundancy::of(
                &[consistency(0, need, &(0..members).collect::<Vec<_>>())],
                &BTreeSet::new(),
            );
            assert_eq!(fleet.serves_with(Group(0), 1), serves, "{need:?}");
            assert_eq!(fleet.tolerates_another(Group(0), 1), margin, "{need:?}");
        }
        // A group of none needs none.
        assert_eq!(Need::ObjectStore.of(0), 0);
        assert_eq!(Need::Etcd.kind(), GroupKind::Etcd);
        assert_eq!(Need::ObjectStore.kind(), GroupKind::ObjectStore);
        assert_eq!(Need::DatabaseCluster.kind(), GroupKind::DatabaseCluster);
        assert_eq!(Need::RouterPair.kind(), GroupKind::RouterPair);
    }

    /// Verifies: REQ-MIGRATIONS-64. Technique: partition. Oracle: specification.
    #[test]
    fn units_leave_together_only_within_every_budget_of_theirs() {
        // Five replicas at no minimum (budget three) beside an etcd of
        // three (budget one) sharing units 0 and 1.
        let replicas = Need::Replicas {
            minimum_capacity: Proportion::NONE,
        };
        let groups = [
            consistency(4, replicas, &[0, 1, 2, 3, 4, 4]),
            consistency(2, Need::Etcd, &[0, 1, 5]),
        ];
        let fleet = Redundancy::of(&groups, &BTreeSet::new());
        assert_eq!(
            fleet.budget(Group(4)),
            Some(3),
            "a member named twice counts once"
        );
        assert_eq!(fleet.budget(Group(2)), Some(1));
        assert_eq!(fleet.budget(Group(9)), None);
        assert_eq!(
            fleet.groups_of(Unit(1)).collect::<Vec<_>>(),
            [Group(2), Group(4)]
        );
        assert_eq!(fleet.groups_of(Unit(7)).count(), 0);
        // Within both budgets.
        assert_eq!(fleet.admits(&units(&[2, 3]), &[Unit(0)]), Ok(()));
        // The etcd's one is taken: refused by it, the first by number.
        assert_eq!(
            fleet.admits(&units(&[2, 3, 0]), &[Unit(1)]),
            Err(Refused {
                group: Group(2),
                budget: 1
            })
        );
        // The replicas' three are taken.
        assert_eq!(
            fleet.admits(&units(&[2, 3, 4]), &[Unit(0)]),
            Err(Refused {
                group: Group(4),
                budget: 3
            })
        );
        // Several at once count together, and a unit of no group is
        // admitted alone.
        assert_eq!(
            fleet.admits(&BTreeSet::new(), &[Unit(0), Unit(5)]),
            Err(Refused {
                group: Group(2),
                budget: 1
            })
        );
        assert_eq!(fleet.admits(&units(&[0, 1, 5]), &[Unit(7)]), Ok(()));
        // An outage accepted lifts the budget to the whole group, and its
        // window tolerates nothing more.
        let lifted = Redundancy::of(&groups, &[Group(2)].into_iter().collect());
        assert_eq!(lifted.budget(Group(2)), Some(3));
        assert_eq!(
            lifted.admits(&BTreeSet::new(), &[Unit(0), Unit(1), Unit(5)]),
            Ok(())
        );
        assert!(!lifted.tolerates_another(Group(2), 0));
        assert!(!lifted.tolerates_another(Group(9), 0), "no such group");
        assert!(!lifted.serves_with(Group(9), 0), "no such group");
    }

    /// The structure function's own answer, without the budget: whether
    /// `leaving` -- the members of a group of `members` needing `needed` of
    /// kind `kind` out of service together -- leave it at its class: one
    /// at a time for a kind judged so, else none more than keeps it able
    /// to lose one more, or one alone (dependency-model §3.2; §2.6).
    fn stays_at_its_class(kind: GroupKind, members: u32, needed: u32, leaving: u32) -> bool {
        if leaving <= 1 {
            return true;
        }
        if kind != GroupKind::Replicas {
            return false;
        }
        let mut builder: Builder<u32, ()> = Builder::new();
        builder.group(u32::MAX, usize::try_from(needed).unwrap_or(usize::MAX));
        for member in 0..members {
            builder
                .node(member)
                .edge(u32::MAX, Relation::HasMember, member, ());
        }
        let Ok(graph) = builder.build() else {
            return false;
        };
        let group = graph.node(&u32::MAX).expect("the group");
        // Out, and one more failure besides.
        let failed: Vec<_> = (0..=leaving)
            .filter_map(|member| graph.node(&member))
            .collect();
        leaving < members && !graph.structure().down(&failed).contains(&group)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-MIGRATIONS-64. Technique: property. Oracle: specification.
        #[test]
        fn admission_agrees_with_the_structure_function_on_any_group(
            kind in 0..5u8,
            members in 1..9u32,
            share in 0..=1000u16,
            out in proptest::collection::btree_set(0..9u32, 0..9),
            candidate in 0..9u32,
        ) {
            let need = match kind {
                0 => Need::Replicas {
                    minimum_capacity: Proportion::thousandths(share).expect("a share"),
                },
                1 => Need::DatabaseCluster,
                2 => Need::ObjectStore,
                3 => Need::Etcd,
                _ => Need::RouterPair,
            };
            let numbers: Vec<u32> = (0..members).collect();
            let fleet = Redundancy::of(&[consistency(0, need, &numbers)], &BTreeSet::new());
            let out: BTreeSet<Unit> = out.into_iter().map(Unit).collect();
            let admitted = fleet.admits(&out, &[Unit(candidate)]).is_ok();
            let leaving = numbers
                .iter()
                .filter(|&&unit| out.contains(&Unit(unit)) || unit == candidate)
                .count();
            let expected = candidate >= members
                || stays_at_its_class(
                    need.kind(),
                    members,
                    need.of(members),
                    u32::try_from(leaving).expect("a count"),
                );
            prop_assert_eq!(admitted, expected);
        }
    }
}
