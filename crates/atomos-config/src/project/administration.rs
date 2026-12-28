// SPDX-License-Identifier: Apache-2.0

//! Who administers a project, as the findings on its owners weigh it.
//!
//! **One count.** The project's *owners* are the persons who hold `full`
//! ([decision 0096](../../../../docs/decisions/0096-the-administrators-rights.md)):
//! the entries of its administrator list that an administrator admitted
//! and that are granted `full`. Each entry is one person -- the list
//! refuses a mail address written twice, as it refuses a key written twice
//! (`crate::schema::administrators::validate`) -- so the owners are counted
//! by their entries, one per mail address, and never by their keys: a key
//! renewed is the same entry's, and one person holds no second entry.
//! [`owners`] is that count, and both findings on it read it alone:
//!
//! - **too few** -- `sole-owner-at-organisation-scale`: fewer than
//!   [`FEWEST_OWNERS`] in a project of the large tier (D-20261227-1912,
//!   its record drafted by onepermission; the coordinator's ruling of
//!   2026-12-23 on roadmap M4.83): nobody else notices what the one owner
//!   does, and nobody else can act when they are away or their key is lost;
//! - **too many** -- `too-many-owners`: more than [`MOST_OWNERS`], at any
//!   scale (the owner, voice, 2026-12-25 08:52, D-20261225-0852: "a few
//!   hold all rights, and atomos warns when that group grows large"): each
//!   owner's key reads every secret of the project alone (D-20261225-0846)
//!   -- and, once D-20261227-1912 is carried, does alone whatever atomos
//!   does -- so every further one is a further key that can;
//! - **all of them** -- `every-administrator-an-owner`, a hint and never a
//!   hold: every administrator in force of a team of [`SINGLE_RIGHTS_FROM`]
//!   or more holds `full` (the owner, D-20261225-0852: "single rights are
//!   recommended; a small group holds all"), where those whose work is
//!   narrower would do it with a single right.
//!
//! **Admitted, or not in force.** An entry that no administrator admitted
//! -- a person who asked to be one, by `atomos admin init` -- is not in
//! force (D-20261228-0305-4: "a new administrator is valid only once an
//! existing one has signed"): it holds no right, its key signs nothing and
//! opens no vault, and it counts as nobody. [`Administration::waiting`]
//! names each, so that the project says it (`administrator-not-admitted`)
//! rather than keep it unseen.
//!
//! How many administrators a project has never decides whether it has a
//! plane (D-20261227-1526-31: who is one follows its groups, from Identity
//! or without it from the project's file): a team of them is an image
//! project where no machine of it provides to others ([`super::plane`]).

use super::Project;
use crate::error::Location;
use crate::schema::administrators::{Administrator, is_owner};
use crate::schema::at;

/// The fewest owners a project of the large tier is held to: two persons,
/// as control 1.1.3 of the CIS Microsoft 365 Foundations Benchmark ("between
/// two and four global admins"), Microsoft Entra and Google Workspace ask
/// of the role that holds everything -- so that one away, or one key lost,
/// leaves somebody who can act and who sees what the other does. No
/// published guidance asks more by size, so none is asked here
/// (D-20261227-1912, its record drafted).
pub const FEWEST_OWNERS: usize = 2;

/// The most owners a project is not warned of: four persons, the upper
/// bound of the same control 1.1.3 ("between two and four global admins")
/// and Microsoft's own recommendation for Entra ID's Global Administrator
/// ("fewer than five"). Neither depends on an organisation's size, so
/// neither does this bound.
pub const MOST_OWNERS: usize = 4;

/// The fewest administrators in force from which a team in which every one
/// holds `full` is hinted at: three -- two are the fewest owners
/// ([`FEWEST_OWNERS`]), so a third who holds `full` too is the first whose
/// right was chosen rather than needed (the coordinator's brief of
/// 2026-12-27 for D-20261225-0852's "single rights are recommended").
pub const SINGLE_RIGHTS_FROM: usize = 3;

/// An owner of the project: a person its list admits to `full`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Owner {
    /// Their name in the project.
    pub name: String,
    /// Their mail address: the person, once in the list.
    pub mail: String,
}

/// An entry of the list that no administrator admitted: a person who
/// asked to be one, not in force (D-20261228-0305-4).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Waiting {
    /// Their name in the project.
    pub name: String,
    /// Where their entry's name is written.
    pub at: Location,
}

/// Who administers a project: its owners, counted once ([`owners`]), and
/// the entries not in force.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Administration {
    /// The project's owners, in the list's order.
    pub owners: Vec<Owner>,
    /// The entries no administrator admitted, in the list's order.
    pub waiting: Vec<Waiting>,
    /// How many persons are administrators in force: the entries an
    /// administrator admitted, whatever their rights.
    pub administrators: usize,
    /// Where the list's first entry is written: the line a finding on the
    /// owners is said at.
    pub at: Location,
}

impl Administration {
    /// How many persons hold `full`: the one count of owners.
    #[must_use]
    pub fn persons(&self) -> usize {
        self.owners.len()
    }

    /// Whether every administrator in force holds `full`, in a team of
    /// [`SINGLE_RIGHTS_FROM`] or more of them.
    #[must_use]
    pub fn all_owners(&self) -> bool {
        self.administrators >= SINGLE_RIGHTS_FROM && self.persons() == self.administrators
    }
}

/// The owners of `list`, a project's administrator list its check passed:
/// each admitted entry granted `full`, a person by their mail address, in
/// the list's order.
#[must_use]
pub fn owners(list: &[Administrator]) -> Vec<Owner> {
    list.iter()
        .filter(|entry| is_owner(entry))
        .map(|entry| Owner {
            name: entry.name.value.clone(),
            mail: entry.mail.value.clone(),
        })
        .collect()
}

/// [`Administration`] of `project`: none where it lists no administrator,
/// as nobody administers it to count.
pub(super) fn of(project: &Project) -> Option<Administration> {
    let first = project.administrators.first()?;
    Some(Administration {
        owners: owners(&project.administrators),
        waiting: project
            .administrators
            .iter()
            .filter(|entry| entry.admitted.is_none())
            .map(|entry| Waiting {
                name: entry.name.value.clone(),
                at: at(&entry.name),
            })
            .collect(),
        administrators: project
            .administrators
            .iter()
            .filter(|entry| entry.admitted.is_some())
            .count(),
        at: at(&first.name),
    })
}
