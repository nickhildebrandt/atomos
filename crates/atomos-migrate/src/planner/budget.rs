// SPDX-License-Identifier: Apache-2.0

//! A group's budget for planned disruption, derived from its redundancy by
//! the one structure function (decision 0159; dependency-model §3.2;
//! atomos-migrations §2.6).
//!
//! The planner derives the budgets a plan carries from here (roadmap
//! M16.2); the simulation (`atomos-migrate-simulator`) derives them from
//! the group as it is, by the same function, and judges every tick against
//! that -- not against the plan's -- so that a planner's budgets are judged
//! too. The second part of M16.2 widens it to §2.6's whole table.

use atomos_graph::{Builder, Relation};
use atomos_modulekit::migration::declaration::GroupKind;

use crate::contract::FleetGroup;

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

#[cfg(test)]
mod tests {
    use atomos_modulekit::migration::declaration::GroupKind;

    use super::derive;

    /// Verifies: REQ-MIGRATIONS-34. Technique: boundary. Oracle: specification.
    #[test]
    fn replicas_keep_one_failure_of_margin_where_their_redundancy_allows() {
        // atomos-migrations §2.6: n - max(1, ceil(minimum_capacity * n)),
        // one of it kept for an unplanned failure.
        // Ten replicas needing five spare five: four planned, one margin.
        assert_eq!(derive(GroupKind::Replicas, 10, 5), 4);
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
    }
}
