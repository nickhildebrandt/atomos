// SPDX-License-Identifier: Apache-2.0

//! Random sequences of acts, each taken or refused: whatever the sequence,
//! the directory's invariants hold after every act, and a refused act
//! changes nothing.

mod common;

use std::collections::BTreeSet;

use atomos_identity::act::{AddPerson, ChangePerson, DeviceOwner, Operation};
use atomos_identity::{Change, Error, Memory, Store, apply};
use proptest::prelude::{
    BoxedStrategy, Just, prop_assert, prop_assert_eq, prop_assert_ne, prop_oneof, proptest,
};
use proptest::strategy::Strategy;

use common::{
    account, act, add_device, add_group, assignment, device, display, group, mail, member, person,
    publish, published,
};

/// Few names and identifiers, so that acts meet each other's records.
const NAMES: [&str; 6] = ["ada", "grace", "family", "root", "office", "audio"];
const ROLES: [&str; 4] = ["household", "printing", "kiosk", "backups"];
const MAILS: [&str; 3] = ["ada@example.org", "ADA@example.org", "grace@example.org"];

fn small() -> impl Strategy<Value = u8> {
    1_u8..=6
}

fn name() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(NAMES.to_vec())
}

fn role_name() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(ROLES.to_vec())
}

fn configuration() -> impl Strategy<Value = Operation> {
    (
        proptest::sample::subsequence(ROLES.to_vec(), 0..=ROLES.len()),
        proptest::sample::subsequence(NAMES.to_vec(), 0..=2),
        proptest::bool::ANY,
    )
        .prop_map(|(roles, accounts, confirm)| publish(published(&roles, &accounts), confirm))
}

fn operation() -> BoxedStrategy<Operation> {
    prop_oneof![
        (
            small(),
            name(),
            proptest::option::of(proptest::sample::select(MAILS.to_vec()))
        )
            .prop_map(|(number, name, address)| Operation::AddPerson(AddPerson {
                person: person(number),
                name: account(name),
                display_name: display(name),
                mail: address.map(mail),
            })),
        (
            small(),
            proptest::option::of(proptest::sample::select(MAILS.to_vec()))
        )
            .prop_map(|(number, address)| Operation::ChangePerson(ChangePerson {
                person: person(number),
                display_name: display("Changed"),
                mail: address.map(mail),
            })),
        small().prop_map(|number| Operation::DisablePerson(person(number))),
        small().prop_map(|number| Operation::EnablePerson(person(number))),
        small().prop_map(|number| Operation::RemovePerson(person(number))),
        (small(), name()).prop_map(|(number, name)| add_group(number, name)),
        small().prop_map(|number| Operation::RemoveGroup(group(number))),
        (small(), small()).prop_map(|(group, person)| Operation::AddMember(member(group, person))),
        (small(), small())
            .prop_map(|(group, person)| Operation::RemoveMember(member(group, person))),
        (small(), role_name())
            .prop_map(|(number, role)| Operation::AssignRole(assignment(number, role))),
        (small(), role_name())
            .prop_map(|(number, role)| Operation::EndAssignment(assignment(number, role))),
        (small(), name(), proptest::option::of(small()))
            .prop_map(|(number, name, owner)| add_device(number, name, owner)),
        (small(), proptest::option::of(small())).prop_map(|(number, owner)| {
            Operation::SetDeviceOwner(DeviceOwner {
                device: device(number),
                owner: owner.map(person),
            })
        }),
        small().prop_map(|number| Operation::RemoveDevice(device(number))),
        configuration(),
        Just(publish(published(&ROLES, &["root"]), false)),
    ]
    .boxed()
}

/// Whether every change that ends a reference to a record removed in the
/// outcome comes before the removal, and none names it after: what a store
/// with foreign keys that refuse a dangling reference can make in order.
fn ordered(changes: &[Change]) -> Result<(), String> {
    for (index, change) in changes.iter().enumerate() {
        let names = |other: &Change| match (change, other) {
            (Change::PersonRemoved(person), Change::MemberRemoved(membership)) => {
                membership.person == *person
            }
            // Only a removed person's devices are given to nobody in the
            // outcome that removes them.
            (Change::PersonRemoved(_), Change::DeviceOwnerSet(_, None)) => true,
            (Change::GroupRemoved(group), Change::MemberRemoved(membership)) => {
                membership.group == *group
            }
            (Change::GroupRemoved(group), Change::AssignmentEnded(assignment)) => {
                assignment.group == *group
            }
            _ => false,
        };
        if changes[index + 1..].iter().any(names) {
            return Err(format!(
                "a reference ended after its record went: {changes:?}"
            ));
        }
    }
    Ok(())
}

/// The directory's invariants, read from its records.
fn whole(directory: &Memory) -> Result<(), String> {
    let Ok(published) = directory.published();
    let persons = directory.persons();
    let groups = directory.groups();
    for membership in directory.memberships() {
        if !groups.contains_key(&membership.group) || !persons.contains_key(&membership.person) {
            return Err(format!("a membership names no record: {membership:?}"));
        }
    }
    for assignment in directory.assignments().unwrap_or_default() {
        if !groups.contains_key(&assignment.group) {
            return Err(format!("an assignment names no group: {assignment:?}"));
        }
        if !published.catalogue.contains(&assignment.role) {
            return Err(format!(
                "an assignment outside the catalogue: {assignment:?}"
            ));
        }
    }
    for found in directory.devices().values() {
        if found
            .owner
            .is_some_and(|owner| !persons.contains_key(&owner))
        {
            return Err(format!("a device's owner is no person: {found:?}"));
        }
    }
    let names: Vec<_> = persons
        .values()
        .map(|person| &person.name)
        .chain(groups.values().map(|group| &group.name))
        .collect();
    if names.len() != names.iter().collect::<BTreeSet<_>>().len() {
        return Err(format!("a name held twice: {names:?}"));
    }
    if let Some(name) = names.iter().find(|name| published.accounts.contains(name)) {
        return Err(format!("a name an image uses held: {name}"));
    }
    let mails: Vec<String> = persons
        .values()
        .filter_map(|person| {
            person
                .mail
                .as_ref()
                .map(atomos_identity::names::Mail::folded)
        })
        .collect();
    if mails.len() != mails.iter().collect::<BTreeSet<_>>().len() {
        return Err(format!("a mail address held twice: {mails:?}"));
    }
    let devices: Vec<_> = directory
        .devices()
        .values()
        .map(|device| &device.name)
        .collect();
    if devices.len() != devices.iter().collect::<BTreeSet<_>>().len() {
        return Err(format!("a device name held twice: {devices:?}"));
    }
    let identifiers: Vec<_> = persons
        .keys()
        .map(|person| person.0)
        .chain(groups.keys().map(|group| group.0))
        .chain(directory.devices().keys().map(|device| device.0))
        .collect();
    if identifiers.len() != identifiers.iter().collect::<BTreeSet<_>>().len() {
        return Err(format!("an identifier held twice: {identifiers:?}"));
    }
    Ok(())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDENTITY-312, REQ-IDENTITY-313, REQ-IDENTITY-314, REQ-IDENTITY-315,
    /// REQ-IDENTITY-316, REQ-IDENTITY-319, REQ-IDENTITY-320, REQ-IDENTITY-321.
    /// Technique: property. Oracle: invariant.
    ///
    /// Any sequence of acts leaves no reference dangling, no name of an
    /// image's account held, no assignment outside the catalogue, no name,
    /// mail address, device name or identifier held twice; a group's
    /// members are persons by their type, so no group is nested. A refused
    /// act leaves the directory as it was; a taken one changes something,
    /// and lists every reference it ends before the record that goes.
    #[test]
    fn any_sequence_of_acts_keeps_the_directory_whole(
        operations in proptest::collection::vec(operation(), 0..64),
    ) {
        let mut directory = Memory::new(published(&ROLES, &["root"]));
        for operation in operations {
            let before = directory.clone();
            match apply(&mut directory, &act(operation)) {
                Ok(outcome) => {
                    prop_assert!(!outcome.changes().is_empty());
                    prop_assert_ne!(&directory, &before);
                    if let Err(why) = ordered(outcome.changes()) {
                        prop_assert!(false, "{}", why);
                    }
                }
                Err(Error::Refused(_)) => prop_assert_eq!(&directory, &before),
                Err(Error::Store(never)) => match never {},
            }
            if let Err(why) = whole(&directory) {
                prop_assert!(false, "{}", why);
            }
        }
    }
}
