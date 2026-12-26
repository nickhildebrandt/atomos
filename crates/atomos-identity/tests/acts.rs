// SPDX-License-Identifier: Apache-2.0

//! Each act of the directory, partitioned into what it does and each rule
//! that refuses it: a refusal names its rule and leaves the directory as it
//! was, and what an act does is every change it lists, in a store's order.

mod common;

use std::collections::BTreeSet;

use atomos_identity::act::{ChangePerson, DeviceOwner, Operation};
use atomos_identity::records::{Device, Group, LifeCycle, Person};
use atomos_identity::{Change, Holder, Rule, Store, decide, held_roles};

use common::{
    account, add_device, add_group, add_person, assignment, device, device_name, directory,
    display, group, mail, member, person, refused, role, taken,
};

/// Verifies: REQ-IDENTITY-312. Technique: partition. Oracle: specification.
#[test]
fn a_person_is_added_active_under_the_identifier_and_name_the_act_gives() {
    let mut directory = directory();
    let outcome = taken(
        &mut directory,
        Operation::AddPerson(atomos_identity::act::AddPerson {
            person: person(1),
            name: account("ada"),
            display_name: display("Ada Lovelace"),
            mail: Some(mail("ada@example.org")),
        }),
    );
    let ada = Person {
        name: account("ada"),
        display_name: display("Ada Lovelace"),
        mail: Some(mail("ada@example.org")),
        life_cycle: LifeCycle::Active,
    };
    assert_eq!(
        outcome.changes(),
        [Change::PersonAdded(person(1), ada.clone())]
    );
    assert_eq!(outcome.findings(), []);
    assert_eq!(directory.person(person(1)), Ok(Some(ada)));
    assert_eq!(
        directory.holder(&account("ada")),
        Ok(Some(Holder::Person(person(1))))
    );
}

/// Verifies: REQ-IDENTITY-312, REQ-IDENTITY-320, REQ-IDENTITY-313. Technique: partition.
/// Oracle: specification.
#[test]
fn a_person_is_refused_an_identifier_or_a_name_another_record_or_an_image_holds() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    taken(&mut directory, add_group(2, "family"));
    taken(&mut directory, add_device(3, "ada-phone", None));
    for taken_identifier in [1, 2, 3] {
        let (rule, subject) = refused(&mut directory, add_person(taken_identifier, "grace"));
        assert_eq!(rule, Rule::IdentifierUsed);
        assert!(subject.starts_with("the identifier "), "{subject}");
    }
    assert_eq!(
        refused(&mut directory, add_person(4, "ada")),
        (Rule::NameHeld, "the name ada".to_owned())
    );
    // A person and a group share one namespace, as a machine's account and
    // its own group do.
    assert_eq!(
        refused(&mut directory, add_person(4, "family")).0,
        Rule::NameHeld
    );
    assert_eq!(
        refused(&mut directory, add_person(4, "messagebus")),
        (Rule::SystemAccount, "the name messagebus".to_owned())
    );
}

/// Verifies: REQ-IDENTITY-321. Technique: partition. Oracle: specification.
#[test]
fn a_mail_address_is_one_person_s_in_any_case_of_its_letters() {
    let mut directory = directory();
    let with_mail = |number: u8, name: &str, address: &str| {
        Operation::AddPerson(atomos_identity::act::AddPerson {
            person: person(number),
            name: account(name),
            display_name: display(name),
            mail: Some(mail(address)),
        })
    };
    taken(&mut directory, with_mail(1, "ada", "ada@example.org"));
    assert_eq!(
        refused(&mut directory, with_mail(2, "grace", "Ada@example.org")),
        (
            Rule::MailHeld,
            "the mail address Ada@example.org".to_owned()
        )
    );
    taken(&mut directory, with_mail(2, "grace", "grace@example.org"));
    assert_eq!(
        refused(
            &mut directory,
            Operation::ChangePerson(ChangePerson {
                person: person(2),
                display_name: display("grace"),
                mail: Some(mail("ADA@example.org")),
            })
        )
        .0,
        Rule::MailHeld
    );
}

/// Verifies: REQ-IDENTITY-319. Technique: state-transition. Oracle: specification.
#[test]
fn a_person_s_display_name_and_mail_are_set_whole_and_a_change_to_the_same_is_refused() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    let change = |name: &str, address: Option<&str>| {
        Operation::ChangePerson(ChangePerson {
            person: person(1),
            display_name: display(name),
            mail: address.map(mail),
        })
    };
    let outcome = taken(&mut directory, change("Ada King", Some("ada@example.org")));
    let changed = Person {
        name: account("ada"),
        display_name: display("Ada King"),
        mail: Some(mail("ada@example.org")),
        life_cycle: LifeCycle::Active,
    };
    assert_eq!(
        outcome.changes(),
        [Change::PersonChanged(person(1), changed.clone())]
    );
    // Its own address again, with another display name: no other person's.
    taken(&mut directory, change("Ada", Some("ada@example.org")));
    assert_eq!(
        refused(&mut directory, change("Ada", Some("ada@example.org"))),
        (Rule::Unchanged, "the person ada".to_owned())
    );
    taken(&mut directory, change("Ada", None));
    assert_eq!(directory.person(person(1)).unwrap().unwrap().mail, None);
    assert_eq!(
        refused(
            &mut directory,
            Operation::ChangePerson(ChangePerson {
                person: person(9),
                display_name: display("Nobody"),
                mail: None,
            })
        )
        .0,
        Rule::NoSuchPerson
    );
}

/// Verifies: REQ-IDENTITY-317, REQ-IDENTITY-315. Technique: state-transition.
/// Oracle: specification.
#[test]
fn a_person_goes_from_active_to_disabled_and_back_and_each_state_is_left_only_to_the_other() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    assert_eq!(
        refused(&mut directory, Operation::EnablePerson(person(1))),
        (Rule::Unchanged, "the person ada, active already".to_owned())
    );
    taken(&mut directory, Operation::DisablePerson(person(1)));
    assert_eq!(
        directory.person(person(1)).unwrap().unwrap().life_cycle,
        LifeCycle::Disabled
    );
    assert_eq!(
        refused(&mut directory, Operation::DisablePerson(person(1))),
        (
            Rule::Unchanged,
            "the person ada, disabled already".to_owned()
        )
    );
    taken(&mut directory, Operation::EnablePerson(person(1)));
    assert_eq!(
        directory.person(person(1)).unwrap().unwrap().life_cycle,
        LifeCycle::Active
    );
    assert_eq!(
        refused(&mut directory, Operation::DisablePerson(person(9))).0,
        Rule::NoSuchPerson
    );
}

/// Verifies: REQ-IDENTITY-317, REQ-IDENTITY-314. Technique: state-transition.
/// Oracle: specification.
#[test]
fn a_person_is_removed_only_once_disabled_with_each_membership_and_device_listed_first() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    taken(&mut directory, add_group(2, "family"));
    taken(&mut directory, add_group(3, "office"));
    taken(&mut directory, Operation::AddMember(member(2, 1)));
    taken(&mut directory, Operation::AddMember(member(3, 1)));
    taken(&mut directory, add_device(4, "ada-phone", Some(1)));
    assert_eq!(
        refused(&mut directory, Operation::RemovePerson(person(1))),
        (Rule::StillActive, "the person ada".to_owned())
    );
    taken(&mut directory, Operation::DisablePerson(person(1)));
    let outcome = taken(&mut directory, Operation::RemovePerson(person(1)));
    assert_eq!(
        outcome.changes(),
        [
            Change::MemberRemoved(member(2, 1)),
            Change::MemberRemoved(member(3, 1)),
            Change::DeviceOwnerSet(device(4), None),
            Change::PersonRemoved(person(1)),
        ]
    );
    assert_eq!(directory.person(person(1)), Ok(None));
    assert!(directory.memberships().is_empty());
    assert_eq!(
        directory.device(device(4)),
        Ok(Some(Device {
            name: device_name("ada-phone"),
            owner: None
        }))
    );
    // The name is free again, and the identifier names nothing.
    taken(&mut directory, add_person(5, "ada"));
    assert_eq!(
        refused(&mut directory, Operation::RemovePerson(person(1))).0,
        Rule::NoSuchPerson
    );
}

/// Verifies: REQ-IDENTITY-312, REQ-IDENTITY-313. Technique: partition. Oracle: specification.
#[test]
fn a_group_is_added_under_a_name_no_person_group_or_image_holds() {
    let mut directory = directory();
    let outcome = taken(&mut directory, add_group(1, "family"));
    assert_eq!(
        outcome.changes(),
        [Change::GroupAdded(
            group(1),
            Group {
                name: account("family")
            }
        )]
    );
    assert_eq!(
        directory.holder(&account("family")),
        Ok(Some(Holder::Group(group(1))))
    );
    taken(&mut directory, add_person(2, "ada"));
    assert_eq!(
        refused(&mut directory, add_group(3, "ada")).0,
        Rule::NameHeld
    );
    assert_eq!(
        refused(&mut directory, add_group(3, "family")).0,
        Rule::NameHeld
    );
    // An image's group, `audio`, is no group of the directory.
    assert_eq!(
        refused(&mut directory, add_group(3, "audio")),
        (Rule::SystemAccount, "the name audio".to_owned())
    );
    assert_eq!(
        refused(&mut directory, add_group(2, "office")).0,
        Rule::IdentifierUsed
    );
}

/// Verifies: REQ-IDENTITY-314. Technique: partition. Oracle: specification.
#[test]
fn a_group_is_removed_with_each_membership_and_assignment_listed_first() {
    let mut directory = directory();
    taken(&mut directory, add_group(1, "family"));
    taken(&mut directory, add_person(2, "ada"));
    taken(&mut directory, add_person(3, "grace"));
    taken(&mut directory, Operation::AddMember(member(1, 2)));
    taken(&mut directory, Operation::AddMember(member(1, 3)));
    taken(
        &mut directory,
        Operation::AssignRole(assignment(1, "household")),
    );
    taken(
        &mut directory,
        Operation::AssignRole(assignment(1, "printing")),
    );
    let outcome = taken(&mut directory, Operation::RemoveGroup(group(1)));
    assert_eq!(
        outcome.changes(),
        [
            Change::MemberRemoved(member(1, 2)),
            Change::MemberRemoved(member(1, 3)),
            Change::AssignmentEnded(assignment(1, "household")),
            Change::AssignmentEnded(assignment(1, "printing")),
            Change::GroupRemoved(group(1)),
        ]
    );
    assert_eq!(directory.group(group(1)), Ok(None));
    assert_eq!(directory.assignments(), Ok(BTreeSet::new()));
    assert!(directory.memberships().is_empty());
    assert_eq!(
        refused(&mut directory, Operation::RemoveGroup(group(1))),
        (
            Rule::NoSuchGroup,
            "the group 00000000-0000-0000-0000-000000000001".to_owned()
        )
    );
}

/// Verifies: REQ-IDENTITY-316, REQ-IDENTITY-314. Technique: partition. Oracle: specification.
#[test]
fn a_membership_joins_a_person_to_a_group_once_and_names_both_as_records() {
    let mut directory = directory();
    taken(&mut directory, add_group(1, "family"));
    taken(&mut directory, add_person(2, "ada"));
    let outcome = taken(&mut directory, Operation::AddMember(member(1, 2)));
    assert_eq!(outcome.changes(), [Change::MemberAdded(member(1, 2))]);
    assert_eq!(directory.members(group(1)), Ok(BTreeSet::from([person(2)])));
    assert_eq!(
        refused(&mut directory, Operation::AddMember(member(1, 2))),
        (
            Rule::Unchanged,
            "the person ada, a member of family already".to_owned()
        )
    );
    assert_eq!(
        refused(&mut directory, Operation::AddMember(member(9, 2))).0,
        Rule::NoSuchGroup
    );
    // A group's identifier is no person's: a group is never a member.
    assert_eq!(
        refused(&mut directory, Operation::AddMember(member(1, 1))).0,
        Rule::NoSuchPerson
    );
    let outcome = taken(&mut directory, Operation::RemoveMember(member(1, 2)));
    assert_eq!(outcome.changes(), [Change::MemberRemoved(member(1, 2))]);
    assert_eq!(
        refused(&mut directory, Operation::RemoveMember(member(1, 2))),
        (
            Rule::Unchanged,
            "the person ada, no member of family".to_owned()
        )
    );
}

/// Verifies: REQ-IDENTITY-315. Technique: partition. Oracle: specification.
#[test]
fn a_role_of_the_catalogue_is_assigned_to_a_group_once_and_ended_once() {
    let mut directory = directory();
    taken(&mut directory, add_group(1, "family"));
    let outcome = taken(
        &mut directory,
        Operation::AssignRole(assignment(1, "household")),
    );
    assert_eq!(
        outcome.changes(),
        [Change::RoleAssigned(assignment(1, "household"))]
    );
    assert_eq!(
        refused(
            &mut directory,
            Operation::AssignRole(assignment(1, "household"))
        ),
        (
            Rule::Unchanged,
            "the role household, assigned to family already".to_owned()
        )
    );
    assert_eq!(
        refused(
            &mut directory,
            Operation::AssignRole(assignment(1, "accounting"))
        ),
        (Rule::RoleNotInCatalogue, "the role accounting".to_owned())
    );
    assert_eq!(
        refused(
            &mut directory,
            Operation::AssignRole(assignment(9, "household"))
        )
        .0,
        Rule::NoSuchGroup
    );
    let outcome = taken(
        &mut directory,
        Operation::EndAssignment(assignment(1, "household")),
    );
    assert_eq!(
        outcome.changes(),
        [Change::AssignmentEnded(assignment(1, "household"))]
    );
    assert_eq!(
        refused(
            &mut directory,
            Operation::EndAssignment(assignment(1, "household"))
        ),
        (
            Rule::Unchanged,
            "the role household, not assigned to family".to_owned()
        )
    );
    assert_eq!(
        refused(
            &mut directory,
            Operation::EndAssignment(assignment(9, "household"))
        )
        .0,
        Rule::NoSuchGroup
    );
}

/// Verifies: REQ-IDENTITY-315. Technique: decision-table. Oracle: specification.
#[test]
fn an_active_person_holds_their_groups_roles_and_a_disabled_person_none() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    taken(&mut directory, add_group(2, "family"));
    taken(&mut directory, add_group(3, "office"));
    taken(&mut directory, add_group(4, "guests"));
    taken(&mut directory, Operation::AddMember(member(2, 1)));
    taken(&mut directory, Operation::AddMember(member(3, 1)));
    taken(
        &mut directory,
        Operation::AssignRole(assignment(2, "household")),
    );
    taken(
        &mut directory,
        Operation::AssignRole(assignment(3, "household")),
    );
    taken(
        &mut directory,
        Operation::AssignRole(assignment(3, "printing")),
    );
    taken(
        &mut directory,
        Operation::AssignRole(assignment(4, "diagnostics-readers")),
    );
    assert_eq!(
        held_roles(&directory, person(1)),
        Ok(Some(BTreeSet::from([role("household"), role("printing")])))
    );
    taken(&mut directory, Operation::DisablePerson(person(1)));
    assert_eq!(held_roles(&directory, person(1)), Ok(Some(BTreeSet::new())));
    assert_eq!(held_roles(&directory, person(9)), Ok(None));
}

/// Verifies: REQ-IDENTITY-321, REQ-IDENTITY-314. Technique: partition. Oracle: specification.
#[test]
fn a_device_is_added_under_a_name_of_its_own_and_belongs_to_a_person_or_to_nobody() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    taken(&mut directory, add_person(2, "grace"));
    let outcome = taken(&mut directory, add_device(3, "ada-phone", Some(1)));
    assert_eq!(
        outcome.changes(),
        [Change::DeviceAdded(
            device(3),
            Device {
                name: device_name("ada-phone"),
                owner: Some(person(1))
            }
        )]
    );
    assert_eq!(
        directory.device_named(&device_name("ada-phone")),
        Ok(Some(device(3)))
    );
    assert_eq!(
        refused(&mut directory, add_device(4, "ada-phone", None)),
        (Rule::DeviceNameHeld, "the device name ada-phone".to_owned())
    );
    assert_eq!(
        refused(&mut directory, add_device(4, "printer", Some(9))).0,
        Rule::NoSuchPerson
    );
    assert_eq!(
        refused(&mut directory, add_device(1, "printer", None)).0,
        Rule::IdentifierUsed
    );
    // Devices' names are a namespace of their own, apart from accounts':
    // `root`, an image's account, names a device as well as any name does.
    taken(&mut directory, add_device(4, "root", None));
    let owner = |number: u8, owner: Option<u8>| {
        Operation::SetDeviceOwner(DeviceOwner {
            device: device(number),
            owner: owner.map(person),
        })
    };
    let outcome = taken(&mut directory, owner(3, Some(2)));
    assert_eq!(
        outcome.changes(),
        [Change::DeviceOwnerSet(device(3), Some(person(2)))]
    );
    assert_eq!(
        directory.devices_of(person(2)),
        Ok(BTreeSet::from([device(3)]))
    );
    assert_eq!(
        refused(&mut directory, owner(3, Some(2))),
        (
            Rule::Unchanged,
            "the device ada-phone, its owner already".to_owned()
        )
    );
    assert_eq!(
        refused(&mut directory, owner(3, Some(9))).0,
        Rule::NoSuchPerson
    );
    assert_eq!(
        refused(&mut directory, owner(9, None)).0,
        Rule::NoSuchDevice
    );
    taken(&mut directory, owner(3, None));
    let outcome = taken(&mut directory, Operation::RemoveDevice(device(3)));
    assert_eq!(outcome.changes(), [Change::DeviceRemoved(device(3))]);
    assert_eq!(
        refused(&mut directory, Operation::RemoveDevice(device(3))).0,
        Rule::NoSuchDevice
    );
}

/// Verifies: REQ-IDENTITY-319. Technique: partition. Oracle: specification.
#[test]
fn a_decision_alone_changes_nothing_and_says_what_the_act_would_change() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    let before = directory.clone();
    let outcome = decide(&directory, &Operation::DisablePerson(person(1))).unwrap();
    assert_eq!(directory, before);
    assert_eq!(outcome.changes().len(), 1);
    assert_eq!(
        decide(&directory, &Operation::RemovePerson(person(1)))
            .unwrap_err()
            .to_string(),
        "refused: the person ada: a person is removed only once disabled (rule still-active)"
    );
}

/// Verifies: REQ-IDENTITY-320. Technique: state-transition. Oracle: specification.
#[test]
fn an_identifier_once_used_is_never_given_again_even_after_its_record_is_removed() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    taken(&mut directory, add_group(2, "family"));
    taken(&mut directory, add_device(3, "ada-phone", None));
    taken(&mut directory, Operation::DisablePerson(person(1)));
    taken(&mut directory, Operation::RemovePerson(person(1)));
    taken(&mut directory, Operation::RemoveGroup(group(2)));
    taken(&mut directory, Operation::RemoveDevice(device(3)));
    for used in [1, 2, 3] {
        assert_eq!(
            refused(&mut directory, add_person(used, "ada")).0,
            Rule::IdentifierUsed
        );
        assert_eq!(
            refused(&mut directory, add_group(used, "family")).0,
            Rule::IdentifierUsed
        );
        assert_eq!(
            refused(&mut directory, add_device(used, "ada-phone", None)).0,
            Rule::IdentifierUsed
        );
    }
    // The names are free again, under identifiers of their own.
    taken(&mut directory, add_person(4, "ada"));
    taken(&mut directory, add_group(5, "family"));
    taken(&mut directory, add_device(6, "ada-phone", Some(4)));
}

/// Verifies: REQ-IDENTITY-320. Technique: partition. Oracle: specification.
#[test]
fn the_directory_in_memory_lists_each_record_under_its_identifier() {
    let mut directory = directory();
    taken(&mut directory, add_person(1, "ada"));
    taken(&mut directory, add_group(2, "family"));
    taken(&mut directory, add_device(3, "ada-phone", Some(1)));
    let persons: Vec<_> = directory
        .persons()
        .iter()
        .map(|(identifier, person)| (*identifier, person.name.text()))
        .collect();
    assert_eq!(persons, [(person(1), "ada")]);
    let groups: Vec<_> = directory
        .groups()
        .iter()
        .map(|(identifier, group)| (*identifier, group.name.text()))
        .collect();
    assert_eq!(groups, [(group(2), "family")]);
    let devices: Vec<_> = directory
        .devices()
        .iter()
        .map(|(identifier, device)| (*identifier, device.name.text(), device.owner))
        .collect();
    assert_eq!(devices, [(device(3), "ada-phone", Some(person(1)))]);
}
