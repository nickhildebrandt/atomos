// SPDX-License-Identifier: Apache-2.0

//! A store that fails: the act is not done, the failure is said as the
//! store's with its cause, and nothing of the act is kept.

mod common;

use std::collections::BTreeSet;
use std::error::Error as _;

use atomos_identity::act::{ChangePerson, DeviceOwner, Operation};
use atomos_identity::names::{AccountName, DeviceName, Mail, RoleName};
use atomos_identity::published::{Published, SystemAccounts};
use atomos_identity::records::{
    Assignment, Device, DeviceIdentifier, Group, GroupIdentifier, Identifier, Person,
    PersonIdentifier,
};
use atomos_identity::{Decided, Error, Holder, Memory, Rule, Store, apply, decide, held_roles};

use common::{
    act, add_device, add_group, add_person, assignment, device, directory, display, group, mail,
    member, person, publish, published, taken,
};

atomos_error::error! {
    /// The store's own failure.
    #[error("the connection was lost")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Lost;
}

/// A store in memory whose reads fail from the one after the first
/// `reads` on, and whose write fails where `writes` is false; its published
/// configuration is `answers` where one is given, whatever its records hold.
struct Failing {
    memory: Memory,
    reads: std::cell::Cell<usize>,
    writes: bool,
    answers: Option<Published>,
}

impl Failing {
    fn new(memory: Memory, reads: usize, writes: bool) -> Self {
        Self {
            memory,
            reads: std::cell::Cell::new(reads),
            writes,
            answers: None,
        }
    }

    fn read<T>(&self, answer: Result<T, std::convert::Infallible>) -> Result<T, Lost> {
        let left = self.reads.get();
        if left == 0 {
            return Err(Lost);
        }
        self.reads.set(left - 1);
        let Ok(value) = answer;
        Ok(value)
    }
}

impl Store for Failing {
    type Failure = Lost;

    fn published(&self) -> Result<Published, Lost> {
        match &self.answers {
            Some(answers) => self.read(Ok(answers.clone())),
            None => self.read(self.memory.published()),
        }
    }

    fn used(&self, identifier: Identifier) -> Result<bool, Lost> {
        self.read(self.memory.used(identifier))
    }

    fn person(&self, person: PersonIdentifier) -> Result<Option<Person>, Lost> {
        self.read(self.memory.person(person))
    }

    fn group(&self, group: GroupIdentifier) -> Result<Option<Group>, Lost> {
        self.read(self.memory.group(group))
    }

    fn device(&self, device: DeviceIdentifier) -> Result<Option<Device>, Lost> {
        self.read(self.memory.device(device))
    }

    fn holder(&self, name: &AccountName) -> Result<Option<Holder>, Lost> {
        self.read(self.memory.holder(name))
    }

    fn holding(&self, accounts: &SystemAccounts) -> Result<BTreeSet<AccountName>, Lost> {
        self.read(self.memory.holding(accounts))
    }

    fn mail_holder(&self, mail: &Mail) -> Result<Option<PersonIdentifier>, Lost> {
        self.read(self.memory.mail_holder(mail))
    }

    fn device_named(&self, name: &DeviceName) -> Result<Option<DeviceIdentifier>, Lost> {
        self.read(self.memory.device_named(name))
    }

    fn members(&self, group: GroupIdentifier) -> Result<BTreeSet<PersonIdentifier>, Lost> {
        self.read(self.memory.members(group))
    }

    fn groups_of(&self, person: PersonIdentifier) -> Result<BTreeSet<GroupIdentifier>, Lost> {
        self.read(self.memory.groups_of(person))
    }

    fn roles(&self, group: GroupIdentifier) -> Result<BTreeSet<RoleName>, Lost> {
        self.read(self.memory.roles(group))
    }

    fn assignments(&self) -> Result<BTreeSet<Assignment>, Lost> {
        self.read(self.memory.assignments())
    }

    fn devices_of(&self, person: PersonIdentifier) -> Result<BTreeSet<DeviceIdentifier>, Lost> {
        self.read(self.memory.devices_of(person))
    }

    fn commit(&mut self, decided: Decided<'_>) -> Result<(), Lost> {
        if !self.writes {
            return Err(Lost);
        }
        let Ok(()) = self.memory.commit(decided);
        Ok(())
    }
}

/// Verifies: REQ-IDENTITY-319. Technique: fault-injection. Oracle: specification.
#[test]
fn a_store_that_cannot_be_written_keeps_nothing_of_the_act_and_its_failure_is_said() {
    let mut store = Failing::new(directory(), usize::MAX, false);
    let before = store.memory.clone();
    let error = apply(&mut store, &act(add_person(1, "ada"))).unwrap_err();
    assert_eq!(store.memory, before);
    assert!(error.refusal().is_none());
    assert_eq!(error.to_string(), "the directory's store failed");
    assert_eq!(
        error.source().map(ToString::to_string),
        Some("the connection was lost".to_owned())
    );
    assert!(matches!(error, Error::Store(Lost)));
}

/// A directory in which every act below meets records: persons in groups
/// with roles, a disabled person with a device, an active one with mail.
fn populated() -> Memory {
    let mut directory = directory();
    for operation in [
        add_person(1, "ada"),
        add_person(2, "grace"),
        add_group(3, "family"),
        Operation::AddMember(member(3, 1)),
        Operation::AddMember(member(3, 2)),
        Operation::AssignRole(assignment(3, "household")),
        add_device(4, "grace-phone", Some(2)),
        Operation::DisablePerson(person(2)),
    ] {
        taken(&mut directory, operation);
    }
    directory
}

/// Verifies: REQ-IDENTITY-319. Technique: fault-injection. Oracle: specification.
///
/// Each act, and the roles a person holds, read the store more than once;
/// a failure of each of those reads in turn ends the decision with the
/// store's failure and changes nothing, and with every read answered the
/// decision is the one the store in memory gives.
#[test]
fn a_failure_of_each_read_of_a_decision_ends_it_as_the_store_s_and_changes_nothing() {
    let operations = [
        add_person(9, "edsger"),
        Operation::ChangePerson(ChangePerson {
            person: person(1),
            display_name: display("Ada"),
            mail: Some(mail("ada@example.org")),
        }),
        Operation::DisablePerson(person(1)),
        Operation::RemovePerson(person(2)),
        add_group(9, "office"),
        Operation::RemoveGroup(group(3)),
        Operation::AddMember(member(3, 9)),
        Operation::RemoveMember(member(3, 1)),
        Operation::AssignRole(assignment(3, "printing")),
        Operation::EndAssignment(assignment(3, "household")),
        add_device(9, "ada-laptop", Some(1)),
        Operation::SetDeviceOwner(DeviceOwner {
            device: device(4),
            owner: Some(person(1)),
        }),
        Operation::RemoveDevice(device(4)),
        publish(published(&["printing"], &["root"]), true),
        publish(published(&["printing"], &["root"]), false),
    ];
    for operation in operations {
        let expected = decide(&populated(), &operation).map_err(|error| atomos_error::said(&error));
        let mut reads = 0;
        loop {
            let mut store = Failing::new(populated(), reads, true);
            match apply(&mut store, &act(operation.clone())) {
                Err(Error::Store(Lost)) => {
                    assert_eq!(store.memory, populated(), "{operation:?}");
                    reads += 1;
                }
                answered => {
                    assert_eq!(
                        answered.map_err(|error| atomos_error::said(&error)),
                        expected,
                        "{operation:?}"
                    );
                    break;
                }
            }
        }
        assert!(reads > 0, "{operation:?} reads the store");
    }
    for (number, expected) in [(1, 3), (2, 1)] {
        let mut reads = 0;
        while held_roles(&Failing::new(populated(), reads, true), person(number)) == Err(Lost) {
            reads += 1;
        }
        assert_eq!(reads, expected, "the reads of person {number}'s roles");
    }
}

/// Verifies: REQ-IDENTITY-313, REQ-IDENTITY-315. Technique: partition.
/// Oracle: specification.
///
/// The catalogue and the images' names an act is decided by are what the
/// store answers as its published configuration, one record, and nothing
/// else it keeps: a store cannot answer a role or a name from another.
#[test]
fn the_catalogue_and_the_images_names_are_read_from_the_published_configuration_alone() {
    let mut memory = directory();
    taken(&mut memory, add_group(1, "family"));
    let mut store = Failing::new(memory, usize::MAX, true);
    store.answers = Some(published(&["kiosk"], &["ada"]));
    let rule = |operation: Operation| {
        decide(&store, &operation)
            .err()
            .and_then(|error| error.refusal().map(|refusal| refusal.rule))
    };
    assert_eq!(rule(Operation::AssignRole(assignment(1, "kiosk"))), None);
    assert_eq!(
        rule(Operation::AssignRole(assignment(1, "household"))),
        Some(Rule::RoleNotInCatalogue)
    );
    assert_eq!(rule(add_person(2, "ada")), Some(Rule::SystemAccount));
    assert_eq!(rule(add_person(2, "root")), None);
}
