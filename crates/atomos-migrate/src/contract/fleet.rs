// SPDX-License-Identifier: Apache-2.0

//! What a planner is handed: the fleet as its groups are, and the
//! migrations their modules declare (atomos-migrations §2.5, §2.6).

use atomos_modulekit::migration::declaration::{GroupKind, Migration};
use atomos_modulekit::migration::names::Generation;

use crate::contract::identity::{Group, Unit};

/// The fleet a plan is made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fleet {
    /// The binary generation every unit is to move to.
    pub target: Generation,
    /// Every unit, each a member of at least one group.
    pub units: Vec<Unit>,
    /// Every consistency group.
    pub groups: Vec<FleetGroup>,
}

impl Fleet {
    /// The group `group`, where the fleet has it.
    #[must_use]
    pub fn group(&self, group: Group) -> Option<&FleetGroup> {
        self.groups.iter().find(|shape| shape.group == group)
    }
}

/// A consistency group as it is: what kind, its members, how many of them
/// it needs to work, and the migrations of its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetGroup {
    /// The group.
    pub group: Group,
    /// What kind of group: the judge of how its members may leave.
    pub kind: GroupKind,
    /// Its members.
    pub members: Vec<Unit>,
    /// How many of them it needs to work.
    pub needed: u32,
    /// The migrations its modules declare for the move to the target, in
    /// the order they run: the expands, then the contracts and converts.
    pub migrations: Vec<Migration>,
}

impl FleetGroup {
    /// How many members it has.
    #[must_use]
    pub fn member_count(&self) -> u32 {
        u32::try_from(self.members.len()).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::migration::declaration::GroupKind;
    use atomos_modulekit::migration::names::Generation;

    use super::{Fleet, FleetGroup};
    use crate::contract::identity::{Group, Unit};

    /// Verifies: REQ-MIGRATIONS-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_fleet_s_group_is_found_by_its_name_and_counts_its_members() {
        let fleet = Fleet {
            target: Generation::of(&[2]),
            units: vec![Unit(0), Unit(1)],
            groups: vec![FleetGroup {
                group: Group(4),
                kind: GroupKind::RouterPair,
                members: vec![Unit(0), Unit(1)],
                needed: 1,
                migrations: Vec::new(),
            }],
        };
        assert_eq!(fleet.group(Group(4)).map(FleetGroup::member_count), Some(2));
        assert_eq!(fleet.group(Group(5)), None);
    }
}
