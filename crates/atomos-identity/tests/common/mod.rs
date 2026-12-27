// SPDX-License-Identifier: Apache-2.0

//! What the directory's tests share: records by small numbers, names by
//! their text, and a directory that has taken a published configuration.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_identity::act::{Act, AddDevice, AddGroup, AddPerson, Operation, Publish};
use atomos_identity::names::{AccountName, DeviceName, DisplayName, Mail, RoleName};
use atomos_identity::published::{Catalogue, Published, SystemAccounts};
use atomos_identity::records::{
    Assignment, DeviceIdentifier, GroupIdentifier, Identifier, Membership, PersonIdentifier,
};
use atomos_identity::{Error, Memory, Outcome, Rule, apply};

/// The identifier of a small number.
#[must_use]
pub(crate) fn identifier(number: u8) -> Identifier {
    let mut bytes = [0; 16];
    bytes[15] = number;
    Identifier::new(bytes)
}

#[must_use]
pub(crate) fn person(number: u8) -> PersonIdentifier {
    PersonIdentifier(identifier(number))
}

#[must_use]
pub(crate) fn group(number: u8) -> GroupIdentifier {
    GroupIdentifier(identifier(number))
}

#[must_use]
pub(crate) fn device(number: u8) -> DeviceIdentifier {
    DeviceIdentifier(identifier(number))
}

#[must_use]
pub(crate) fn account(text: &str) -> AccountName {
    text.parse().unwrap()
}

#[must_use]
pub(crate) fn role(text: &str) -> RoleName {
    text.parse().unwrap()
}

#[must_use]
pub(crate) fn device_name(text: &str) -> DeviceName {
    text.parse().unwrap()
}

#[must_use]
pub(crate) fn display(text: &str) -> DisplayName {
    text.parse().unwrap()
}

#[must_use]
pub(crate) fn mail(text: &str) -> Mail {
    text.parse().unwrap()
}

/// A published configuration of these roles and images' account names.
#[must_use]
pub(crate) fn published(roles: &[&str], accounts: &[&str]) -> Published {
    Published {
        catalogue: Catalogue::new(roles.iter().map(|text| role(text))),
        accounts: SystemAccounts::new(accounts),
    }
}

/// The act that takes `published`, confirming or not that the assignments
/// of the roles it withdraws end.
#[must_use]
pub(crate) const fn publish(published: Published, confirm: bool) -> Operation {
    Operation::Publish(Publish { published, confirm })
}

/// The roles and accounts the tests' project publishes.
#[must_use]
pub(crate) fn project() -> Published {
    published(
        &["household", "printing", "diagnostics-readers"],
        &[
            "root",
            "daemon",
            "messagebus",
            "Debian-exim",
            "atomos-greeter",
            "audio",
        ],
    )
}

/// The operation asked by an administrator.
#[must_use]
pub(crate) fn act(operation: Operation) -> Act<&'static str> {
    Act {
        actor: "an administrator",
        operation,
    }
}

/// Apply an act that the directory is to take.
pub(crate) fn taken(directory: &mut Memory, operation: Operation) -> Outcome {
    match apply(directory, &act(operation)) {
        Ok(outcome) => outcome,
        Err(error) => panic!("refused: {}", atomos_error::said(&error)),
    }
}

/// Apply an act that the directory is to refuse, and the rule it names;
/// the directory is unchanged by it.
pub(crate) fn refused(directory: &mut Memory, operation: Operation) -> (Rule, String) {
    let before = directory.clone();
    let error = apply(directory, &act(operation)).unwrap_err();
    assert_eq!(*directory, before, "a refused act changed the directory");
    match &error {
        Error::Refused(refusal) => {
            assert_eq!(error.refusal(), Some(refusal));
            (refusal.rule, refusal.subject.clone())
        }
        Error::Store(never) => match *never {},
    }
}

#[must_use]
pub(crate) fn add_person(number: u8, name: &str) -> Operation {
    Operation::AddPerson(AddPerson {
        person: person(number),
        name: account(name),
        display_name: display(&format!("Person {number}")),
        mail: None,
    })
}

#[must_use]
pub(crate) fn add_group(number: u8, name: &str) -> Operation {
    Operation::AddGroup(AddGroup {
        group: group(number),
        name: account(name),
    })
}

#[must_use]
pub(crate) fn add_device(number: u8, name: &str, owner: Option<u8>) -> Operation {
    Operation::AddDevice(AddDevice {
        device: device(number),
        name: device_name(name),
        owner: owner.map(person),
    })
}

#[must_use]
pub(crate) fn member(group_number: u8, person_number: u8) -> Membership {
    Membership {
        group: group(group_number),
        person: person(person_number),
    }
}

#[must_use]
pub(crate) fn assignment(group_number: u8, role_name: &str) -> Assignment {
    Assignment {
        group: group(group_number),
        role: role(role_name),
    }
}

/// A directory begun from the tests' project.
#[must_use]
pub(crate) fn directory() -> Memory {
    Memory::new(project())
}
