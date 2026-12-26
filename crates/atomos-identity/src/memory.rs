// SPDX-License-Identifier: Apache-2.0

//! The directory's records kept in memory: the store the directory's tests
//! and a preview of a publish run against, and the model PostgreSQL's store
//! (roadmap M6.9) is held to.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

use crate::names::{AccountName, DeviceName, Mail, RoleName};
use crate::published::{Published, SystemAccounts};
use crate::records::{
    Assignment, Device, DeviceIdentifier, Group, GroupIdentifier, Identifier, Membership, Person,
    PersonIdentifier,
};
use crate::store::{Change, Decided, Holder, Store};

/// The directory's records, in memory, begun from a published
/// configuration: a directory never holds a record before it knows the
/// roles it may assign and the names its images use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memory {
    published: Published,
    used: BTreeSet<Identifier>,
    persons: BTreeMap<PersonIdentifier, Person>,
    groups: BTreeMap<GroupIdentifier, Group>,
    devices: BTreeMap<DeviceIdentifier, Device>,
    memberships: BTreeSet<Membership>,
    assignments: BTreeSet<Assignment>,
}

impl Memory {
    /// A directory with no records, holding to `published`.
    #[must_use]
    pub const fn new(published: Published) -> Self {
        Self {
            published,
            used: BTreeSet::new(),
            persons: BTreeMap::new(),
            groups: BTreeMap::new(),
            devices: BTreeMap::new(),
            memberships: BTreeSet::new(),
            assignments: BTreeSet::new(),
        }
    }

    /// Every person, by identifier.
    #[must_use]
    pub const fn persons(&self) -> &BTreeMap<PersonIdentifier, Person> {
        &self.persons
    }

    /// Every group, by identifier.
    #[must_use]
    pub const fn groups(&self) -> &BTreeMap<GroupIdentifier, Group> {
        &self.groups
    }

    /// Every device, by identifier.
    #[must_use]
    pub const fn devices(&self) -> &BTreeMap<DeviceIdentifier, Device> {
        &self.devices
    }

    /// Every membership.
    #[must_use]
    pub const fn memberships(&self) -> &BTreeSet<Membership> {
        &self.memberships
    }

    fn make(&mut self, change: &Change) {
        match change {
            Change::PersonAdded(identifier, person) => {
                self.used.insert(identifier.0);
                self.persons.insert(*identifier, person.clone());
            }
            Change::PersonChanged(identifier, person) => {
                self.persons.insert(*identifier, person.clone());
            }
            Change::PersonRemoved(identifier) => {
                self.persons.remove(identifier);
            }
            Change::GroupAdded(identifier, group) => {
                self.used.insert(identifier.0);
                self.groups.insert(*identifier, group.clone());
            }
            Change::GroupRemoved(identifier) => {
                self.groups.remove(identifier);
            }
            Change::MemberAdded(membership) => {
                self.memberships.insert(*membership);
            }
            Change::MemberRemoved(membership) => {
                self.memberships.remove(membership);
            }
            Change::RoleAssigned(assignment) => {
                self.assignments.insert(assignment.clone());
            }
            Change::AssignmentEnded(assignment) => {
                self.assignments.remove(assignment);
            }
            Change::DeviceAdded(identifier, device) => {
                self.used.insert(identifier.0);
                self.devices.insert(*identifier, device.clone());
            }
            Change::DeviceOwnerSet(identifier, owner) => {
                self.devices
                    .entry(*identifier)
                    .and_modify(|device| device.owner = *owner);
            }
            Change::DeviceRemoved(identifier) => {
                self.devices.remove(identifier);
            }
            Change::Published(published) => self.published = published.clone(),
        }
    }
}

impl Store for Memory {
    type Failure = Infallible;

    fn published(&self) -> Result<Published, Infallible> {
        Ok(self.published.clone())
    }

    fn used(&self, identifier: Identifier) -> Result<bool, Infallible> {
        Ok(self.used.contains(&identifier))
    }

    fn person(&self, person: PersonIdentifier) -> Result<Option<Person>, Infallible> {
        Ok(self.persons.get(&person).cloned())
    }

    fn group(&self, group: GroupIdentifier) -> Result<Option<Group>, Infallible> {
        Ok(self.groups.get(&group).cloned())
    }

    fn device(&self, device: DeviceIdentifier) -> Result<Option<Device>, Infallible> {
        Ok(self.devices.get(&device).cloned())
    }

    fn holder(&self, name: &AccountName) -> Result<Option<Holder>, Infallible> {
        let person = self
            .persons
            .iter()
            .find(|(_, person)| person.name == *name)
            .map(|(identifier, _)| Holder::Person(*identifier));
        let group = || {
            self.groups
                .iter()
                .find(|(_, group)| group.name == *name)
                .map(|(identifier, _)| Holder::Group(*identifier))
        };
        Ok(person.or_else(group))
    }

    fn holding(&self, accounts: &SystemAccounts) -> Result<BTreeSet<AccountName>, Infallible> {
        let persons = self.persons.values().map(|person| &person.name);
        let groups = self.groups.values().map(|group| &group.name);
        Ok(persons
            .chain(groups)
            .filter(|name| accounts.contains(name))
            .cloned()
            .collect())
    }

    fn mail_holder(&self, mail: &Mail) -> Result<Option<PersonIdentifier>, Infallible> {
        let folded = mail.folded();
        Ok(self
            .persons
            .iter()
            .find(|(_, person)| person.mail.as_ref().map(Mail::folded) == Some(folded.clone()))
            .map(|(identifier, _)| *identifier))
    }

    fn device_named(&self, name: &DeviceName) -> Result<Option<DeviceIdentifier>, Infallible> {
        Ok(self
            .devices
            .iter()
            .find(|(_, device)| device.name == *name)
            .map(|(identifier, _)| *identifier))
    }

    fn members(&self, group: GroupIdentifier) -> Result<BTreeSet<PersonIdentifier>, Infallible> {
        Ok(self
            .memberships
            .iter()
            .filter(|membership| membership.group == group)
            .map(|membership| membership.person)
            .collect())
    }

    fn groups_of(&self, person: PersonIdentifier) -> Result<BTreeSet<GroupIdentifier>, Infallible> {
        Ok(self
            .memberships
            .iter()
            .filter(|membership| membership.person == person)
            .map(|membership| membership.group)
            .collect())
    }

    fn roles(&self, group: GroupIdentifier) -> Result<BTreeSet<RoleName>, Infallible> {
        Ok(self
            .assignments
            .iter()
            .filter(|assignment| assignment.group == group)
            .map(|assignment| assignment.role.clone())
            .collect())
    }

    fn assignments(&self) -> Result<BTreeSet<Assignment>, Infallible> {
        Ok(self.assignments.clone())
    }

    fn devices_of(
        &self,
        person: PersonIdentifier,
    ) -> Result<BTreeSet<DeviceIdentifier>, Infallible> {
        Ok(self
            .devices
            .iter()
            .filter(|(_, device)| device.owner == Some(person))
            .map(|(identifier, _)| *identifier)
            .collect())
    }

    fn commit(&mut self, decided: Decided<'_>) -> Result<(), Infallible> {
        for change in decided.outcome().changes() {
            self.make(change);
        }
        Ok(())
    }
}
