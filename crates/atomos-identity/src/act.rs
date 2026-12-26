// SPDX-License-Identifier: Apache-2.0

//! The acts on the directory: what the management API registers as its
//! methods (roadmap M9.17) and the ledger records (roadmap M6.16), each a
//! value with the actor who asks it and no input or output of its own.

use crate::names::{AccountName, DeviceName, DisplayName, Mail};
use crate::published::Published;
use crate::records::{Assignment, DeviceIdentifier, GroupIdentifier, Membership, PersonIdentifier};

/// An act as it is asked: who asks it, and what.
///
/// The directory decides on the [`Operation`] alone. Whether the actor may
/// ask it is the management API's, by the administrators' rights and the
/// scopes (decision 0096), before the act reaches the directory; the actor
/// is carried so that the act and its record are one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act<Actor> {
    /// Who asks it, in the form the management API names an actor.
    pub actor: Actor,
    /// What is asked.
    pub operation: Operation,
}

/// What an act asks of the directory: one variant for each act, each
/// decided by a function of its own ([`crate::decide`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// A person added, active.
    AddPerson(AddPerson),
    /// A person's display name and mail address set.
    ChangePerson(ChangePerson),
    /// A person disabled: they hold no role until enabled again.
    DisablePerson(PersonIdentifier),
    /// A disabled person enabled again.
    EnablePerson(PersonIdentifier),
    /// A disabled person removed, with their memberships and their devices'
    /// ownership.
    RemovePerson(PersonIdentifier),
    /// A group added, with no member and no role.
    AddGroup(AddGroup),
    /// A group removed, with its memberships and its assignments.
    RemoveGroup(GroupIdentifier),
    /// A person made a member of a group.
    AddMember(Membership),
    /// A person's membership of a group ended.
    RemoveMember(Membership),
    /// A role of the catalogue assigned to a group.
    AssignRole(Assignment),
    /// A role's assignment to a group ended.
    EndAssignment(Assignment),
    /// A device added.
    AddDevice(AddDevice),
    /// A device given to a person, or to nobody.
    SetDeviceOwner(DeviceOwner),
    /// A device removed.
    RemoveDevice(DeviceIdentifier),
    /// A published configuration taken: its catalogue and its images' names
    /// of accounts, the assignments of every role it withdraws ended where
    /// the act confirms it.
    Publish(Publish),
}

/// A published configuration to take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publish {
    /// The configuration.
    pub published: Published,
    /// Whether the assignments of the roles it withdraws are to end, as
    /// `atomos restore --confirm` confirms what a restore destroys: without
    /// it, a configuration that would end one is refused naming each
    /// (decision 0388).
    pub confirm: bool,
}

/// A person to add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddPerson {
    /// What the person is to be kept under.
    pub person: PersonIdentifier,
    /// Their account's name.
    pub name: AccountName,
    /// What they are called where people read it.
    pub display_name: DisplayName,
    /// Their mail address, where they have one.
    pub mail: Option<Mail>,
}

/// A person's display name and mail address, set whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangePerson {
    /// The person.
    pub person: PersonIdentifier,
    /// What they are to be called.
    pub display_name: DisplayName,
    /// Their mail address from now on, or none.
    pub mail: Option<Mail>,
}

/// A group to add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddGroup {
    /// What the group is to be kept under.
    pub group: GroupIdentifier,
    /// Its name.
    pub name: AccountName,
}

/// A device to add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddDevice {
    /// What the device is to be kept under.
    pub device: DeviceIdentifier,
    /// Its name.
    pub name: DeviceName,
    /// The person it belongs to.
    pub owner: Option<PersonIdentifier>,
}

/// The person a device is to belong to, or nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceOwner {
    /// The device.
    pub device: DeviceIdentifier,
    /// The person, or nobody.
    pub owner: Option<PersonIdentifier>,
}
