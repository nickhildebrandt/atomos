// SPDX-License-Identifier: Apache-2.0

//! What the directory keeps its records in: the reads its decisions need,
//! and one write, the changes an act's [`Outcome`] lists, made together.
//!
//! The directory decides and the store keeps: an act's decision reads the
//! store and lists every change it makes -- the act's own, and each reference
//! it ends -- in the order a store makes them, every reference ended before
//! the record it named goes. A store makes them all or none, and only as
//! [`crate::apply`] hands them over ([`Decided`]), right after the decision
//! that made them, so that no outcome decided on other records is made.
//! PostgreSQL's (roadmap M6.9) reads and makes them in one transaction,
//! under constraints that hold what the decisions hold (decision 0388, "The
//! store").

use std::collections::BTreeSet;

use crate::names::{AccountName, DeviceName, Mail, RoleName};
use crate::published::{Published, SystemAccounts};
use crate::records::{
    Assignment, Device, DeviceIdentifier, Group, GroupIdentifier, Identifier, Membership, Person,
    PersonIdentifier,
};

/// A change to the directory's records, as a store makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A person added.
    PersonAdded(PersonIdentifier, Person),
    /// A person's record replaced whole.
    PersonChanged(PersonIdentifier, Person),
    /// A person removed: no membership names them and no device is theirs.
    PersonRemoved(PersonIdentifier),
    /// A group added.
    GroupAdded(GroupIdentifier, Group),
    /// A group removed: no membership and no assignment names it.
    GroupRemoved(GroupIdentifier),
    /// A membership begun.
    MemberAdded(Membership),
    /// A membership ended.
    MemberRemoved(Membership),
    /// An assignment made.
    RoleAssigned(Assignment),
    /// An assignment ended.
    AssignmentEnded(Assignment),
    /// A device added.
    DeviceAdded(DeviceIdentifier, Device),
    /// A device given to a person, or to nobody.
    DeviceOwnerSet(DeviceIdentifier, Option<PersonIdentifier>),
    /// A device removed.
    DeviceRemoved(DeviceIdentifier),
    /// A published configuration taken: no assignment names a role its
    /// catalogue lacks.
    Published(Published),
}

/// What a decision says beside its changes, for a person to read: one
/// finding for each cause, never one for each record it touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A role the published configuration withdrew, with every group it was
    /// assigned to; each of those assignments is ended (REQ-IDENTITY-318).
    RoleWithdrawn {
        /// The role.
        role: RoleName,
        /// The groups it was assigned to.
        groups: BTreeSet<GroupIdentifier>,
    },
}

/// What an act does, as the directory decided it: every change, the act's
/// own last, and what a person is told of them. Only a decision makes one,
/// so a store is given no change a decision did not make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    changes: Vec<Change>,
    findings: Vec<Finding>,
}

impl Outcome {
    /// The outcome of the changes and findings a decision made: only a
    /// decision makes one.
    pub(crate) const fn new(changes: Vec<Change>, findings: Vec<Finding>) -> Self {
        Self { changes, findings }
    }

    /// The changes, in the order a store makes them.
    #[must_use]
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// What a person is told of them.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }
}

/// An outcome as [`crate::apply`] hands it to [`Store::commit`], the moment
/// its decision is made on the store's records: no other code can make one,
/// so a store makes no outcome decided before the records changed.
#[derive(Debug, Clone, Copy)]
pub struct Decided<'a>(&'a Outcome);

impl<'a> Decided<'a> {
    /// The outcome `apply` has just decided on the store it commits to.
    pub(crate) const fn new(outcome: &'a Outcome) -> Self {
        Self(outcome)
    }

    /// The outcome to make.
    #[must_use]
    pub const fn outcome(self) -> &'a Outcome {
        self.0
    }
}

/// A person or a group, by the name they hold: the one namespace both
/// share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    /// A person.
    Person(PersonIdentifier),
    /// A group.
    Group(GroupIdentifier),
}

/// The directory's records, as its decisions read them and its outcomes
/// change them.
pub trait Store {
    /// Why the store could not be read or written.
    type Failure: std::error::Error + 'static;

    /// The published configuration taken last: the one record the decisions
    /// read the catalogue and the images' names from.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn published(&self) -> Result<Published, Self::Failure>;

    /// Whether a record of any kind is, or ever was, kept under the
    /// identifier: one is never given again (REQ-IDENTITY-320).
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn used(&self, identifier: Identifier) -> Result<bool, Self::Failure>;

    /// The person kept under the identifier.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn person(&self, person: PersonIdentifier) -> Result<Option<Person>, Self::Failure>;

    /// The group kept under the identifier.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn group(&self, group: GroupIdentifier) -> Result<Option<Group>, Self::Failure>;

    /// The device kept under the identifier.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn device(&self, device: DeviceIdentifier) -> Result<Option<Device>, Self::Failure>;

    /// The person or group holding the name.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn holder(&self, name: &AccountName) -> Result<Option<Holder>, Self::Failure>;

    /// Every name a person or a group holds that an image uses.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn holding(&self, accounts: &SystemAccounts) -> Result<BTreeSet<AccountName>, Self::Failure>;

    /// The person with the mail address, compared folded
    /// ([`Mail::folded`]).
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn mail_holder(&self, mail: &Mail) -> Result<Option<PersonIdentifier>, Self::Failure>;

    /// The device holding the name.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn device_named(&self, name: &DeviceName) -> Result<Option<DeviceIdentifier>, Self::Failure>;

    /// The group's members.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn members(&self, group: GroupIdentifier) -> Result<BTreeSet<PersonIdentifier>, Self::Failure>;

    /// The groups the person is a member of.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn groups_of(
        &self,
        person: PersonIdentifier,
    ) -> Result<BTreeSet<GroupIdentifier>, Self::Failure>;

    /// The roles assigned to the group.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn roles(&self, group: GroupIdentifier) -> Result<BTreeSet<RoleName>, Self::Failure>;

    /// Every assignment.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn assignments(&self) -> Result<BTreeSet<Assignment>, Self::Failure>;

    /// The devices that belong to the person.
    ///
    /// # Errors
    ///
    /// The store could not be read.
    fn devices_of(
        &self,
        person: PersonIdentifier,
    ) -> Result<BTreeSet<DeviceIdentifier>, Self::Failure>;

    /// Make every change of the decided outcome, in its order, or none.
    ///
    /// # Errors
    ///
    /// The store could not be written; it holds what it held before.
    fn commit(&mut self, decided: Decided<'_>) -> Result<(), Self::Failure>;
}
