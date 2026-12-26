// SPDX-License-Identifier: Apache-2.0

//! The directory's decisions: one function for each act, from the store's
//! records and the act to the changes it makes or the rule it breaks.
//!
//! A decision only reads. It refuses at the first rule the act breaks,
//! naming it, and then nothing is changed (REQ-IDENTITY-319); or it lists
//! every change, every reference the act ends among them (REQ-IDENTITY-314),
//! which [`apply`] has the store make together.

use std::collections::{BTreeMap, BTreeSet};

use crate::act::{
    Act, AddDevice, AddGroup, AddPerson, ChangePerson, DeviceOwner, Operation, Publish,
};
use crate::names::{AccountName, Mail, RoleName};
use crate::records::{
    Assignment, Device, DeviceIdentifier, Group, GroupIdentifier, Identifier, LifeCycle,
    Membership, Person, PersonIdentifier,
};
use crate::refusal::{Error, Refusal, Rule};
use crate::store::{Change, Decided, Finding, Outcome, Store};

/// What the act would change, or the rule it breaks: the decision alone,
/// with nothing changed -- what a preview shows before the act is asked.
///
/// # Errors
///
/// [`Error::Refused`] naming the rule the act breaks; [`Error::Store`]
/// where the store could not be read.
pub fn decide<S: Store>(store: &S, operation: &Operation) -> Result<Outcome, Error<S::Failure>> {
    match operation {
        Operation::AddPerson(add) => add_person(store, add),
        Operation::ChangePerson(change) => change_person(store, change),
        Operation::DisablePerson(person) => set_life_cycle(store, *person, LifeCycle::Disabled),
        Operation::EnablePerson(person) => set_life_cycle(store, *person, LifeCycle::Active),
        Operation::RemovePerson(person) => remove_person(store, *person),
        Operation::AddGroup(add) => add_group(store, add),
        Operation::RemoveGroup(group) => remove_group(store, *group),
        Operation::AddMember(membership) => add_member(store, *membership),
        Operation::RemoveMember(membership) => remove_member(store, *membership),
        Operation::AssignRole(assignment) => assign_role(store, assignment),
        Operation::EndAssignment(assignment) => end_assignment(store, assignment),
        Operation::AddDevice(add) => add_device(store, add),
        Operation::SetDeviceOwner(owner) => set_device_owner(store, *owner),
        Operation::RemoveDevice(device) => remove_device(store, *device),
        Operation::Publish(asked) => publish(store, asked),
    }
}

/// Decide the act and have the store make what it changes, together.
///
/// # Errors
///
/// As [`decide`]; and [`Error::Store`] where the store could not make the
/// changes, which it then makes none of.
pub fn apply<S: Store, Actor>(
    store: &mut S,
    act: &Act<Actor>,
) -> Result<Outcome, Error<S::Failure>> {
    let outcome = decide(store, &act.operation)?;
    store.commit(Decided::new(&outcome)).map_err(Error::Store)?;
    Ok(outcome)
}

/// The roles a person holds: an active person those assigned to their
/// groups, a disabled person none (REQ-IDENTITY-315); none where the
/// directory has no such person.
///
/// # Errors
///
/// The store could not be read.
pub fn held_roles<S: Store>(
    store: &S,
    person: PersonIdentifier,
) -> Result<Option<BTreeSet<RoleName>>, S::Failure> {
    let Some(found) = store.person(person)? else {
        return Ok(None);
    };
    let mut roles = BTreeSet::new();
    if found.life_cycle == LifeCycle::Active {
        for group in store.groups_of(person)? {
            roles.extend(store.roles(group)?);
        }
    }
    Ok(Some(roles))
}

fn refused<Failure: std::error::Error + 'static>(rule: Rule, subject: String) -> Error<Failure> {
    Error::Refused(Refusal { rule, subject })
}

/// The outcome of an act that says nothing beside its changes.
const fn done(changes: Vec<Change>) -> Outcome {
    Outcome::new(changes, Vec::new())
}

fn existing_person<S: Store>(
    store: &S,
    person: PersonIdentifier,
) -> Result<Person, Error<S::Failure>> {
    store
        .person(person)
        .map_err(Error::Store)?
        .ok_or_else(|| refused(Rule::NoSuchPerson, format!("the person {}", person.0)))
}

fn existing_group<S: Store>(store: &S, group: GroupIdentifier) -> Result<Group, Error<S::Failure>> {
    store
        .group(group)
        .map_err(Error::Store)?
        .ok_or_else(|| refused(Rule::NoSuchGroup, format!("the group {}", group.0)))
}

fn existing_device<S: Store>(
    store: &S,
    device: DeviceIdentifier,
) -> Result<Device, Error<S::Failure>> {
    store
        .device(device)
        .map_err(Error::Store)?
        .ok_or_else(|| refused(Rule::NoSuchDevice, format!("the device {}", device.0)))
}

/// No record of any kind is or was kept under the identifier: one
/// identifier for one record, never given again, as SCIM's `id` is.
fn unused<S: Store>(store: &S, identifier: Identifier) -> Result<(), Error<S::Failure>> {
    if store.used(identifier).map_err(Error::Store)? {
        Err(refused(
            Rule::IdentifierUsed,
            format!("the identifier {identifier}"),
        ))
    } else {
        Ok(())
    }
}

/// A name a person or a group may take: no image uses it, and no person or
/// group holds it.
fn free_name<S: Store>(store: &S, name: &AccountName) -> Result<(), Error<S::Failure>> {
    if store
        .published()
        .map_err(Error::Store)?
        .accounts
        .contains(name)
    {
        return Err(refused(Rule::SystemAccount, format!("the name {name}")));
    }
    if store.holder(name).map_err(Error::Store)?.is_some() {
        return Err(refused(Rule::NameHeld, format!("the name {name}")));
    }
    Ok(())
}

/// A mail address no other person than `person` has.
fn free_mail<S: Store>(
    store: &S,
    mail: Option<&Mail>,
    person: PersonIdentifier,
) -> Result<(), Error<S::Failure>> {
    let Some(mail) = mail else {
        return Ok(());
    };
    match store.mail_holder(mail).map_err(Error::Store)? {
        Some(holder) if holder != person => {
            Err(refused(Rule::MailHeld, format!("the mail address {mail}")))
        }
        _ => Ok(()),
    }
}

fn add_person<S: Store>(store: &S, add: &AddPerson) -> Result<Outcome, Error<S::Failure>> {
    unused(store, add.person.0)?;
    free_name(store, &add.name)?;
    free_mail(store, add.mail.as_ref(), add.person)?;
    Ok(done(vec![Change::PersonAdded(
        add.person,
        Person {
            name: add.name.clone(),
            display_name: add.display_name.clone(),
            mail: add.mail.clone(),
            life_cycle: LifeCycle::Active,
        },
    )]))
}

fn change_person<S: Store>(store: &S, change: &ChangePerson) -> Result<Outcome, Error<S::Failure>> {
    let person = existing_person(store, change.person)?;
    let changed = Person {
        display_name: change.display_name.clone(),
        mail: change.mail.clone(),
        ..person.clone()
    };
    if changed == person {
        return Err(refused(
            Rule::Unchanged,
            format!("the person {}", person.name),
        ));
    }
    free_mail(store, changed.mail.as_ref(), change.person)?;
    Ok(done(vec![Change::PersonChanged(change.person, changed)]))
}

fn set_life_cycle<S: Store>(
    store: &S,
    person: PersonIdentifier,
    life_cycle: LifeCycle,
) -> Result<Outcome, Error<S::Failure>> {
    let found = existing_person(store, person)?;
    if found.life_cycle == life_cycle {
        return Err(refused(
            Rule::Unchanged,
            format!("the person {}, {} already", found.name, life_cycle.word()),
        ));
    }
    Ok(done(vec![Change::PersonChanged(
        person,
        Person {
            life_cycle,
            ..found
        },
    )]))
}

fn remove_person<S: Store>(
    store: &S,
    person: PersonIdentifier,
) -> Result<Outcome, Error<S::Failure>> {
    let found = existing_person(store, person)?;
    if found.life_cycle == LifeCycle::Active {
        return Err(refused(
            Rule::StillActive,
            format!("the person {}", found.name),
        ));
    }
    let mut changes: Vec<Change> = store
        .groups_of(person)
        .map_err(Error::Store)?
        .into_iter()
        .map(|group| Change::MemberRemoved(Membership { group, person }))
        .collect();
    changes.extend(
        store
            .devices_of(person)
            .map_err(Error::Store)?
            .into_iter()
            .map(|device| Change::DeviceOwnerSet(device, None)),
    );
    changes.push(Change::PersonRemoved(person));
    Ok(done(changes))
}

fn add_group<S: Store>(store: &S, add: &AddGroup) -> Result<Outcome, Error<S::Failure>> {
    unused(store, add.group.0)?;
    free_name(store, &add.name)?;
    Ok(done(vec![Change::GroupAdded(
        add.group,
        Group {
            name: add.name.clone(),
        },
    )]))
}

fn remove_group<S: Store>(store: &S, group: GroupIdentifier) -> Result<Outcome, Error<S::Failure>> {
    existing_group(store, group)?;
    let mut changes: Vec<Change> = store
        .members(group)
        .map_err(Error::Store)?
        .into_iter()
        .map(|person| Change::MemberRemoved(Membership { group, person }))
        .collect();
    changes.extend(
        store
            .roles(group)
            .map_err(Error::Store)?
            .into_iter()
            .map(|role| Change::AssignmentEnded(Assignment { group, role })),
    );
    changes.push(Change::GroupRemoved(group));
    Ok(done(changes))
}

/// The group and the person of a membership, both of the directory, and
/// whether the person is a member.
fn membership<S: Store>(
    store: &S,
    membership: Membership,
) -> Result<(Group, Person, bool), Error<S::Failure>> {
    let group = existing_group(store, membership.group)?;
    let person = existing_person(store, membership.person)?;
    let member = store
        .groups_of(membership.person)
        .map_err(Error::Store)?
        .contains(&membership.group);
    Ok((group, person, member))
}

fn add_member<S: Store>(store: &S, member: Membership) -> Result<Outcome, Error<S::Failure>> {
    let (group, person, already) = membership(store, member)?;
    if already {
        return Err(refused(
            Rule::Unchanged,
            format!(
                "the person {}, a member of {} already",
                person.name, group.name
            ),
        ));
    }
    Ok(done(vec![Change::MemberAdded(member)]))
}

fn remove_member<S: Store>(store: &S, member: Membership) -> Result<Outcome, Error<S::Failure>> {
    let (group, person, is) = membership(store, member)?;
    if !is {
        return Err(refused(
            Rule::Unchanged,
            format!("the person {}, no member of {}", person.name, group.name),
        ));
    }
    Ok(done(vec![Change::MemberRemoved(member)]))
}

fn assign_role<S: Store>(store: &S, assignment: &Assignment) -> Result<Outcome, Error<S::Failure>> {
    let group = existing_group(store, assignment.group)?;
    if !store
        .published()
        .map_err(Error::Store)?
        .catalogue
        .contains(&assignment.role)
    {
        return Err(refused(
            Rule::RoleNotInCatalogue,
            format!("the role {}", assignment.role),
        ));
    }
    if store
        .roles(assignment.group)
        .map_err(Error::Store)?
        .contains(&assignment.role)
    {
        return Err(refused(
            Rule::Unchanged,
            format!(
                "the role {}, assigned to {} already",
                assignment.role, group.name
            ),
        ));
    }
    Ok(done(vec![Change::RoleAssigned(assignment.clone())]))
}

fn end_assignment<S: Store>(
    store: &S,
    assignment: &Assignment,
) -> Result<Outcome, Error<S::Failure>> {
    let group = existing_group(store, assignment.group)?;
    if !store
        .roles(assignment.group)
        .map_err(Error::Store)?
        .contains(&assignment.role)
    {
        return Err(refused(
            Rule::Unchanged,
            format!(
                "the role {}, not assigned to {}",
                assignment.role, group.name
            ),
        ));
    }
    Ok(done(vec![Change::AssignmentEnded(assignment.clone())]))
}

fn add_device<S: Store>(store: &S, add: &AddDevice) -> Result<Outcome, Error<S::Failure>> {
    unused(store, add.device.0)?;
    if store
        .device_named(&add.name)
        .map_err(Error::Store)?
        .is_some()
    {
        return Err(refused(
            Rule::DeviceNameHeld,
            format!("the device name {}", add.name),
        ));
    }
    if let Some(owner) = add.owner {
        existing_person(store, owner)?;
    }
    Ok(done(vec![Change::DeviceAdded(
        add.device,
        Device {
            name: add.name.clone(),
            owner: add.owner,
        },
    )]))
}

fn set_device_owner<S: Store>(store: &S, owner: DeviceOwner) -> Result<Outcome, Error<S::Failure>> {
    let device = existing_device(store, owner.device)?;
    if let Some(person) = owner.owner {
        existing_person(store, person)?;
    }
    if device.owner == owner.owner {
        return Err(refused(
            Rule::Unchanged,
            format!("the device {}, its owner already", device.name),
        ));
    }
    Ok(done(vec![Change::DeviceOwnerSet(
        owner.device,
        owner.owner,
    )]))
}

fn remove_device<S: Store>(
    store: &S,
    device: DeviceIdentifier,
) -> Result<Outcome, Error<S::Failure>> {
    existing_device(store, device)?;
    Ok(done(vec![Change::DeviceRemoved(device)]))
}

/// Take a published configuration: refused while a person or a group holds
/// a name its images use (REQ-IDENTITY-313); every assignment of a role its
/// catalogue lacks ended where the act confirms it, and refused naming each
/// where it does not, one finding for each such role (REQ-IDENTITY-318).
fn publish<S: Store>(store: &S, publish: &Publish) -> Result<Outcome, Error<S::Failure>> {
    let published = &publish.published;
    if store.published().map_err(Error::Store)? == *published {
        return Err(refused(
            Rule::Unchanged,
            "the published configuration, taken already".to_owned(),
        ));
    }
    let held = store.holding(&published.accounts).map_err(Error::Store)?;
    if !held.is_empty() {
        let names: Vec<&str> = held.iter().map(AccountName::text).collect();
        let subject = match names.as_slice() {
            [name] => format!("the name {name}"),
            _ => format!("the names {}", names.join(", ")),
        };
        return Err(refused(Rule::SystemAccountHeld, subject));
    }
    let mut withdrawn: BTreeMap<RoleName, BTreeSet<GroupIdentifier>> = BTreeMap::new();
    let mut changes = Vec::new();
    for assignment in store.assignments().map_err(Error::Store)? {
        if !published.catalogue.contains(&assignment.role) {
            withdrawn
                .entry(assignment.role.clone())
                .or_default()
                .insert(assignment.group);
            changes.push(Change::AssignmentEnded(assignment));
        }
    }
    if !withdrawn.is_empty() && !publish.confirm {
        return Err(refused(
            Rule::WithdrawalUnconfirmed,
            ending(store, &withdrawn)?,
        ));
    }
    changes.push(Change::Published(published.clone()));
    let findings = withdrawn
        .into_iter()
        .map(|(role, groups)| Finding::RoleWithdrawn { role, groups })
        .collect();
    Ok(Outcome::new(changes, findings))
}

/// Each assignment a withdrawal would end, in words: `the assignments of
/// household to family, office; of printing to guests`.
fn ending<S: Store>(
    store: &S,
    withdrawn: &BTreeMap<RoleName, BTreeSet<GroupIdentifier>>,
) -> Result<String, Error<S::Failure>> {
    let mut roles = Vec::new();
    for (role, groups) in withdrawn {
        let mut names = Vec::new();
        for group in groups {
            names.push(existing_group(store, *group)?.name.text().to_owned());
        }
        roles.push(format!("of {role} to {}", names.join(", ")));
    }
    Ok(format!("the assignments {}", roles.join("; ")))
}
