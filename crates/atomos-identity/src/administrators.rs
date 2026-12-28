// SPDX-License-Identifier: Apache-2.0

//! Who of the directory administers the project, where the project runs
//! atomos Identity (D-20261227-1526-31: administrators follow groups, from
//! Identity or without it from the project's file; D-20261228-0305-4: a
//! further administrator counts once an existing one has signed; Q-392 as
//! amended 2026-12-28). The project file's administrator list stays the one
//! record of who is an administrator and what they may do; the directory is
//! where they come from.
//!
//! - **Every entry is a person.** Each entry of the list stands for the
//!   active person of the directory whose mail address it names, the two
//!   compared with their letters in lower case as [`Mail::folded`] compares
//!   them (REQ-IDENTITY-321). An entry that names no person, or a person
//!   Identity has disabled, is an error of the project
//!   (REQ-IDENTITY-326): an administrator the directory knows nothing of,
//!   or one it has taken every role from, would keep the project's keys
//!   all the same.
//! - **A membership proposes, a signature makes.** A membership of the
//!   group that proposes administrators is a proposal and nothing more
//!   until an administrator who holds `full` has signed the person's entry
//!   (REQ-IDENTITY-327): whoever breaks into Identity makes no
//!   administrator. A disabled member proposes nothing, as they hold no
//!   role (REQ-IDENTITY-315).
//!
//! This is the rule over the records alone, [`judge`]. Reading it where a
//! project's plane runs Identity waits for Identity's runtime, which gives
//! it its persons (roadmap M6.25, M6.26); roadmap M18.57 names that step.
//!
//! [`Mail::folded`]: crate::names::Mail::folded

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_config::schema::administrators::Administrator;

use crate::records::{LifeCycle, Person, PersonIdentifier};

/// An entry of the administrator list, as the rule reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed<'a> {
    /// Its name in the project.
    pub name: &'a str,
    /// Its mail address.
    pub mail: &'a str,
    /// Whether an admission is written for it. Whether that admission's
    /// signature verifies is the configuration's reading of the list to
    /// judge, which refuses a list where one does not.
    pub admitted: bool,
}

impl<'a> From<&'a Administrator> for Listed<'a> {
    fn from(entry: &'a Administrator) -> Self {
        Self {
            name: &entry.name.value,
            mail: &entry.mail.value,
            admitted: entry.admitted.is_some(),
        }
    }
}

/// Why an entry of the list stands for no active person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unmatched {
    /// No person of the directory has its mail address.
    NoPerson,
    /// The person who has it is disabled.
    Disabled(PersonIdentifier),
}

/// An entry of the list that stands for no active person of the directory:
/// an error of the project (REQ-IDENTITY-326).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stray<'a> {
    /// The entry.
    pub entry: Listed<'a>,
    /// Why it stands for nobody.
    pub why: Unmatched,
}

impl fmt::Display for Stray<'_> {
    /// What the error says: the entry, why it is nobody's, and the two ways
    /// out -- the person made one of Identity's, or the entry taken out.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Listed { name, mail, .. } = self.entry;
        match self.why {
            Unmatched::NoPerson => write!(
                formatter,
                "{name}'s entry in the administrator list names {mail}, and no person of the \
                 project's Identity has that address: an administrator of a project with \
                 Identity is one of its persons -- add {name} to Identity with that address, \
                 or take the entry out with `atomos admin remove {name}`"
            ),
            Unmatched::Disabled(_) => write!(
                formatter,
                "{name}'s entry in the administrator list names {mail}, the address of a \
                 person Identity has disabled: a disabled person holds no role, and so no \
                 administrator's right -- enable them in Identity, or take the entry out with \
                 `atomos admin remove {name}`"
            ),
        }
    }
}

/// Where a member of the group that proposes administrators stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proposal {
    /// An admitted entry of the list has their mail address: they are an
    /// administrator.
    Signed,
    /// An entry has their address and nothing admits it yet: an
    /// administrator who holds `full` admits them with `atomos admin add`.
    Unsigned,
    /// No entry has their address: they ask to be one with `atomos admin
    /// init`, which writes their entry and key, and wait to be admitted.
    Unlisted,
    /// They have no mail address, which every entry of the list carries:
    /// they can be proposed only once Identity gives them one.
    WithoutMail,
}

/// What [`judge`] finds: the entries that stand for nobody, and where each
/// active member of the proposing group stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement<'a> {
    /// The entries that stand for no active person, in the list's order:
    /// each an error of the project.
    pub strays: Vec<Stray<'a>>,
    /// Each active member of the proposing group and where they stand, in
    /// the order of their identifiers.
    pub proposals: Vec<(PersonIdentifier, Proposal)>,
}

/// The rule of this module over `list`, a project's administrator list,
/// `persons`, every person of its directory, and `proposing`, the members
/// of the group that proposes administrators.
#[must_use]
pub fn judge<'a, 'p>(
    list: impl IntoIterator<Item = Listed<'a>>,
    persons: impl IntoIterator<Item = (PersonIdentifier, &'p Person)>,
    proposing: &BTreeSet<PersonIdentifier>,
) -> Judgement<'a> {
    let persons: BTreeMap<PersonIdentifier, &Person> = persons.into_iter().collect();
    let holders: BTreeMap<String, (PersonIdentifier, LifeCycle)> = persons
        .iter()
        .filter_map(|(&identifier, person)| {
            let mail = person.mail.as_ref()?;
            Some((mail.folded(), (identifier, person.life_cycle)))
        })
        .collect();
    let list: Vec<Listed<'a>> = list.into_iter().collect();
    let strays = list
        .iter()
        .filter_map(|&entry| {
            let why = match holders.get(&folded(entry.mail)) {
                None => Unmatched::NoPerson,
                Some(&(identifier, LifeCycle::Disabled)) => Unmatched::Disabled(identifier),
                Some(&(_, LifeCycle::Active)) => return None,
            };
            Some(Stray { entry, why })
        })
        .collect();
    let admitted: BTreeMap<String, bool> = list
        .iter()
        .map(|entry| (folded(entry.mail), entry.admitted))
        .collect();
    let proposals = persons
        .iter()
        .filter(|(identifier, person)| {
            proposing.contains(identifier) && person.life_cycle == LifeCycle::Active
        })
        .map(|(&identifier, person)| {
            let proposal = match person.mail.as_ref() {
                None => Proposal::WithoutMail,
                Some(mail) => match admitted.get(&mail.folded()) {
                    None => Proposal::Unlisted,
                    Some(true) => Proposal::Signed,
                    Some(false) => Proposal::Unsigned,
                },
            };
            (identifier, proposal)
        })
        .collect();
    Judgement { strays, proposals }
}

/// A mail address of the list as [`crate::names::Mail::folded`] folds one of
/// the directory: its letters in lower case.
fn folded(mail: &str) -> String {
    mail.to_ascii_lowercase()
}
