// SPDX-License-Identifier: Apache-2.0

//! A published configuration taken by the directory: the roles it withdraws
//! end their assignments and are said once each, and the names its images
//! use for accounts and groups are refused while a person or a group holds
//! one.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_identity::act::Operation;
use atomos_identity::published::Catalogue;
use atomos_identity::records::{Assignment, GroupIdentifier};
use atomos_identity::{Change, Finding, Memory, Rule, Store};
use proptest::prelude::{Just, prop_assert_eq, proptest};
use proptest::sample::subsequence;
use proptest::strategy::Strategy;

use common::{
    add_group, add_person, assignment, directory, group, project, publish, published, refused,
    role, taken,
};

/// Verifies: REQ-IDENTITY-318. Technique: scenario. Oracle: specification.
#[test]
fn a_withdrawn_role_ends_every_assignment_of_it_and_is_said_once_with_its_groups() {
    let mut directory = directory();
    for (number, name) in [(1, "family"), (2, "office"), (3, "guests")] {
        taken(&mut directory, add_group(number, name));
    }
    for (number, role) in [
        (1, "household"),
        (2, "household"),
        (2, "printing"),
        (3, "printing"),
        (3, "diagnostics-readers"),
    ] {
        taken(
            &mut directory,
            Operation::AssignRole(assignment(number, role)),
        );
    }
    let next = published(&["printing"], &["root"]);
    // Unconfirmed, the publish is refused naming each assignment it ends.
    assert_eq!(
        refused(&mut directory, publish(next.clone(), false)),
        (
            Rule::WithdrawalUnconfirmed,
            "the assignments of diagnostics-readers to guests; of household to family, office"
                .to_owned()
        )
    );
    let outcome = taken(&mut directory, publish(next.clone(), true));
    assert_eq!(
        outcome.changes(),
        [
            Change::AssignmentEnded(assignment(1, "household")),
            Change::AssignmentEnded(assignment(2, "household")),
            Change::AssignmentEnded(assignment(3, "diagnostics-readers")),
            Change::Published(next.clone()),
        ]
    );
    assert_eq!(
        outcome.findings(),
        [
            Finding::RoleWithdrawn {
                role: role("diagnostics-readers"),
                groups: BTreeSet::from([group(3)]),
            },
            Finding::RoleWithdrawn {
                role: role("household"),
                groups: BTreeSet::from([group(1), group(2)]),
            },
        ]
    );
    assert_eq!(directory.published(), Ok(next.clone()));
    assert_eq!(
        directory.assignments(),
        Ok(BTreeSet::from([
            assignment(2, "printing"),
            assignment(3, "printing")
        ]))
    );
    // A role that is no longer published is no longer assigned.
    assert_eq!(
        refused(
            &mut directory,
            Operation::AssignRole(assignment(1, "household"))
        )
        .0,
        Rule::RoleNotInCatalogue
    );
}

/// Verifies: REQ-IDENTITY-318. Technique: partition. Oracle: specification.
#[test]
fn a_publish_that_withdraws_nothing_says_nothing_and_is_taken() {
    let mut directory = directory();
    taken(&mut directory, add_group(1, "family"));
    taken(
        &mut directory,
        Operation::AssignRole(assignment(1, "household")),
    );
    let mut next = project();
    next.catalogue = Catalogue::new(next.catalogue.roles().cloned().chain([role("kiosk")]));
    // Nothing withdrawn, nothing to confirm.
    let outcome = taken(&mut directory, publish(next.clone(), false));
    assert_eq!(outcome.changes(), [Change::Published(next.clone())]);
    assert_eq!(outcome.findings(), []);
    // The same configuration again changes nothing, and is not recorded.
    assert_eq!(
        refused(&mut directory, publish(next, true)),
        (
            Rule::Unchanged,
            "the published configuration, taken already".to_owned()
        )
    );
}

/// Verifies: REQ-IDENTITY-313. Technique: partition. Oracle: specification.
#[test]
fn a_publish_whose_images_use_a_name_a_person_or_group_holds_is_refused_naming_each() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    taken(&mut directory, add_group(2, "family"));
    taken(&mut directory, add_person(3, "grace"));
    let next = published(&["household"], &["root", "Ada", "family"]);
    assert_eq!(
        refused(&mut directory, publish(next, true)),
        (Rule::SystemAccountHeld, "the names ada, family".to_owned())
    );
    assert_eq!(directory.published(), Ok(project()));
    let next = published(&["household"], &["root", "Grace"]);
    assert_eq!(
        refused(&mut directory, publish(next, true)),
        (Rule::SystemAccountHeld, "the name grace".to_owned())
    );
}

/// Verifies: REQ-IDENTITY-313, REQ-IDENTITY-315. Technique: partition.
/// Oracle: specification.
#[test]
fn a_directory_begins_from_a_configuration_and_holds_to_it_before_any_record() {
    let mut directory = Memory::new(published(&["household"], &["root", "audio"]));
    assert_eq!(
        refused(&mut directory, add_person(1, "root")).0,
        Rule::SystemAccount
    );
    assert_eq!(
        refused(&mut directory, add_group(1, "audio")).0,
        Rule::SystemAccount
    );
    taken(&mut directory, add_group(1, "family"));
    taken(
        &mut directory,
        Operation::AssignRole(assignment(1, "household")),
    );
    assert_eq!(
        refused(
            &mut directory,
            Operation::AssignRole(assignment(1, "printing"))
        )
        .0,
        Rule::RoleNotInCatalogue
    );
}

/// The groups each role names, of `assignments`.
fn by_role(assignments: &[(u8, usize)]) -> BTreeMap<String, BTreeSet<GroupIdentifier>> {
    let mut by_role: BTreeMap<String, BTreeSet<GroupIdentifier>> = BTreeMap::new();
    for (number, index) in assignments {
        by_role
            .entry(ROLES[*index].to_owned())
            .or_default()
            .insert(group(*number));
    }
    by_role
}

/// The assignments `made`, in their order, to a directory of six groups,
/// then a configuration that keeps the roles `kept`: what it said, and the
/// assignments left.
fn withdrawn(made: &[(u8, usize)], kept: &[&str]) -> (Vec<Finding>, BTreeSet<Assignment>) {
    let mut directory = Memory::new(published(&ROLES, &[]));
    for number in 1..=6 {
        taken(
            &mut directory,
            add_group(number, &format!("group-{number}")),
        );
    }
    for (number, index) in made {
        // An assignment made twice is refused as changing nothing, and the
        // first stands.
        let operation = Operation::AssignRole(assignment(*number, ROLES[*index]));
        if let Err(error) = atomos_identity::apply(&mut directory, &common::act(operation)) {
            assert_eq!(
                error.refusal().map(|refusal| refusal.rule),
                Some(Rule::Unchanged)
            );
        }
    }
    // A system account's name makes every next configuration a change.
    let outcome = taken(&mut directory, publish(published(kept, &["root"]), true));
    let Ok(left) = directory.assignments();
    (outcome.findings().to_vec(), left)
}

const ROLES: [&str; 5] = [
    "household",
    "printing",
    "diagnostics-readers",
    "backups",
    "kiosk",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDENTITY-318. Technique: metamorphic. Oracle: relation.
    ///
    /// The same assignments made in another order give the same findings
    /// and leave the same assignments; and both are what the assignments
    /// made say: one finding for each withdrawn role that was assigned,
    /// with exactly the groups it was assigned to, and left exactly the
    /// assignments of the roles kept.
    #[test]
    fn a_withdrawal_s_findings_are_exactly_the_assignments_that_named_each_role(
        (made, reordered) in proptest::collection::vec((1_u8..=6, 0_usize..ROLES.len()), 0..24)
            .prop_flat_map(|made| (Just(made.clone()), Just(made).prop_shuffle())),
        kept in subsequence(ROLES.to_vec(), 0..=ROLES.len()),
    ) {
        let (findings, left) = withdrawn(&made, &kept);
        prop_assert_eq!(withdrawn(&reordered, &kept), (findings.clone(), left.clone()));
        let named = by_role(&made);
        let said: BTreeMap<String, BTreeSet<GroupIdentifier>> = findings
            .into_iter()
            .map(|Finding::RoleWithdrawn { role, groups }| (role.text().to_owned(), groups))
            .collect();
        let expected: BTreeMap<String, BTreeSet<GroupIdentifier>> = named
            .iter()
            .filter(|(role, _)| !kept.contains(&role.as_str()))
            .map(|(role, groups)| (role.clone(), groups.clone()))
            .collect();
        prop_assert_eq!(said, expected);
        let kept_assignments: BTreeSet<Assignment> = made
            .iter()
            .filter(|(_, index)| kept.contains(&ROLES[*index]))
            .map(|(number, index)| assignment(*number, ROLES[*index]))
            .collect();
        prop_assert_eq!(left, kept_assignments);
    }
}
