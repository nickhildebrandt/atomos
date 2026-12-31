// SPDX-License-Identifier: Apache-2.0

//! Which claims name an account of the machine, and where in their
//! identifier (Q-489): every claim's identifier is an [`Id`], made by the
//! constructor that says where it names an account -- [`Id::account`],
//! [`Id::accounts`], [`Id::home`], [`Id::places_unit`] -- or that it names
//! none, [`Id::of`]. The kind of claim declares its naming where its
//! identifier is made, and no list beside the claims has to be kept with
//! them.
//!
//! The release document names an account by its place among the machine's
//! (`account-<n>`, REQ-DOCUMENT-5) and everything else as written: the
//! names of networks, services, machines and paths are the operator's,
//! and one that happens to be an account's name is not the account. So an
//! identifier is rewritten where its naming says, at the place it says --
//! never because two names are alike. A path names an account where it is
//! in the account's home, `/home/<account>`, whichever block wrote it: a
//! file copied there, a dataset mounted there; a service reads no path
//! there, which `services.reads` refuses, and no mount stands there, which
//! D-20261229-1348 refuses.
//!
//! Text whose naming nobody declared -- an identifier read back from a
//! record or a table, [`Id::text`] -- names an account wherever a run of
//! it is an account's name: what is not known to be the operator's word
//! is taken for the account, so that a name never leaks by being unknown.
//! A claim met holding an account's name whose naming places none fails
//! this crate's test (`tests/accounts.rs`) over every configuration the
//! project documents and those that write an account's home into every
//! path a machine's file can.

use std::fmt;
use std::ops::Range;

/// Where a kind of claim names an account in its identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Naming {
    /// The account is the first part of its subject, after the kind's `/`:
    /// `users:exists/<account>`, `ssh:key/<account>/<n>`.
    Account,
    /// Each part of its subject is an account where it is one's name: the
    /// account and a group called as an account, which is that account's
    /// own -- `users:group/<account>/<group>` --, and a person's after a
    /// word no account's is -- `media:sound/starts_for_a_person/<account>`.
    Accounts,
    /// Its subject is a path, which names an account where it is in the
    /// account's home, `/home/<account>`: `storage:dataset/home/<account>`,
    /// `files:owner/home/<account>/notes.txt`.
    Home,
    /// Its subject is a unit, which names an account where it is the unit
    /// that makes the places of the account's home
    /// (`crate::schema::desktop::places_unit`):
    /// `hardening:confined/atomos-session-places-<account>.service`.
    PlacesUnit,
    /// It names no account, whatever its subject shares with an account's
    /// name: `networks:up/lan`, `kiosk:display`.
    Nothing,
}

/// What an identifier is made of: text, never another [`Id`]. An `Id`
/// turns into its text, so a constructor that took `impl Into<String>`
/// would take one and drop the naming it declared -- `Id::of(Id::account(..))`
/// names no account, and the account's name would reach the release
/// document (REQ-DOCUMENT-5). Sealed: only text is.
pub trait Text: Into<String> + sealed::Sealed {}

impl Text for String {}
impl Text for &str {}
impl Text for &String {}

mod sealed {
    /// What [`super::Text`] is implemented for and nothing else can be: a
    /// trait no caller beyond this module can name, so that no type of
    /// theirs -- an [`super::Id`] least of all -- becomes text.
    pub trait Sealed {}
    impl Sealed for String {}
    impl Sealed for &str {}
    impl Sealed for &String {}
}

/// A claim's identifier, `<area>:<facet>` and its subject after a `/`,
/// with where it names an account: declared by the constructor that made
/// it, or not declared at all for text read back ([`Id::text`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id {
    /// The identifier as reports and skips write it.
    text: String,
    /// Where it names an account; none where nobody declared it.
    naming: Option<Naming>,
}

impl Id {
    /// An identifier that names no account, whatever its subject holds.
    #[must_use]
    pub fn of(text: impl Text) -> Self {
        Self::declared(text, Naming::Nothing)
    }

    /// An identifier whose subject's first part is an account
    /// ([`Naming::Account`]).
    #[must_use]
    pub fn account(text: impl Text) -> Self {
        Self::declared(text, Naming::Account)
    }

    /// An identifier whose subject is accounts and groups
    /// ([`Naming::Accounts`]).
    #[must_use]
    pub fn accounts(text: impl Text) -> Self {
        Self::declared(text, Naming::Accounts)
    }

    /// An identifier whose subject is a path ([`Naming::Home`]).
    #[must_use]
    pub fn home(text: impl Text) -> Self {
        Self::declared(text, Naming::Home)
    }

    /// An identifier whose subject is a unit ([`Naming::PlacesUnit`]).
    #[must_use]
    pub fn places_unit(text: impl Text) -> Self {
        Self::declared(text, Naming::PlacesUnit)
    }

    /// An identifier whose naming nobody declared: read back from a record
    /// or a table, it names an account wherever a run of it is one.
    #[must_use]
    pub fn text(text: impl Text) -> Self {
        Self {
            text: text.into(),
            naming: None,
        }
    }

    /// An identifier `text`, which names accounts as `naming` says.
    #[must_use]
    pub fn declared(text: impl Text, naming: Naming) -> Self {
        Self {
            text: text.into(),
            naming: Some(naming),
        }
    }

    /// The identifier as reports and skips write it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Where it names an account: none where nobody declared it.
    #[must_use]
    pub const fn naming(&self) -> Option<Naming> {
        self.naming
    }

    /// Its kind: the area and facet, before the first `/`.
    #[must_use]
    pub fn kind(&self) -> &str {
        kind(&self.text)
    }

    /// The accounts it names, at the places its naming says: the byte
    /// range of each name there that is one of `accounts`; where nobody
    /// declared its naming, every run of it that is one of `accounts`.
    #[must_use]
    pub fn accounts_in(&self, accounts: &[&str]) -> Vec<Range<usize>> {
        match self.naming {
            Some(naming) => placed(&self.text, naming, accounts),
            None => runs(&self.text)
                .filter(|run| accounts.contains(&&self.text[run.clone()]))
                .collect(),
        }
    }
}

impl std::ops::Deref for Id {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl AsRef<str> for Id {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl std::borrow::Borrow<str> for Id {
    fn borrow(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Id {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl PartialEq<str> for Id {
    fn eq(&self, other: &str) -> bool {
        self.text == other
    }
}

impl PartialEq<&str> for Id {
    fn eq(&self, other: &&str) -> bool {
        self.text == *other
    }
}

impl PartialEq<String> for Id {
    fn eq(&self, other: &String) -> bool {
        &self.text == other
    }
}

impl PartialEq<Id> for String {
    fn eq(&self, other: &Id) -> bool {
        *self == other.text
    }
}

impl PartialEq<Id> for str {
    fn eq(&self, other: &Id) -> bool {
        self == other.text
    }
}

impl PartialEq<Id> for &str {
    fn eq(&self, other: &Id) -> bool {
        *self == other.text
    }
}

impl From<Id> for String {
    fn from(id: Id) -> Self {
        id.text
    }
}

/// The kind of the claim `id`: its area and facet, before the first `/`.
#[must_use]
pub fn kind(id: &str) -> &str {
    id.split_once('/').map_or(id, |(kind, _)| kind)
}

/// The byte ranges of the runs of `text` a name is written with: lower
/// case letters, digits and hyphens, and each part of such a run between
/// its hyphens.
fn runs(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let named = |character: char| {
        character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
    };
    let mut whole = Vec::new();
    let mut begins = None;
    for (at, character) in text.char_indices().chain([(text.len(), '/')]) {
        match (named(character), begins) {
            (true, None) => begins = Some(at),
            (false, Some(start)) => {
                whole.push(start..at);
                begins = None;
            }
            _ => {}
        }
    }
    whole.into_iter().flat_map(move |run| {
        let start = run.start;
        let pieces = text[run.clone()].split('-').scan(start, |at, piece| {
            let begins = *at;
            *at += piece.len() + 1;
            Some(begins..begins + piece.len())
        });
        std::iter::once(run.clone()).chain(pieces.filter(move |piece| *piece != run))
    })
}

/// The accounts `id` names as `naming` places them.
fn placed(id: &str, naming: Naming, accounts: &[&str]) -> Vec<Range<usize>> {
    let Some((kind, subject)) = id.split_once('/') else {
        return Vec::new();
    };
    let start = kind.len() + 1;
    // Each part of the subject, with where it begins in `id`.
    let mut parts = subject.split('/').scan(start, |at, part| {
        let begins = *at;
        *at += part.len() + 1;
        Some((begins, part))
    });
    let named: Vec<(usize, &str)> = match naming {
        Naming::Account => parts.next().into_iter().collect(),
        Naming::Accounts => parts.collect(),
        Naming::Home => match (parts.next(), parts.next()) {
            (Some((_, "home")), Some(account)) => vec![account],
            _ => Vec::new(),
        },
        Naming::PlacesUnit => parts
            .next()
            .and_then(|(begins, unit)| {
                let person = crate::schema::desktop::places_unit_person(unit)?;
                Some((begins + person.start, &unit[person]))
            })
            .into_iter()
            .collect(),
        Naming::Nothing => Vec::new(),
    };
    named
        .into_iter()
        .filter(|(_, name)| accounts.contains(name))
        .map(|(begins, name)| begins..begins + name.len())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Id, kind};

    #[test]
    fn an_account_is_found_where_its_naming_places_it_and_nowhere_else() {
        // Technique: equivalence partitioning over the namings, a name at
        // its place and the same name elsewhere. Oracle: Q-489 as
        // REQ-DOCUMENT-5 reads it.
        let accounts = ["anna", "ben"];
        let found = |id: &Id| -> Vec<String> {
            id.accounts_in(&accounts)
                .into_iter()
                .map(|range| id[range].to_owned())
                .collect()
        };
        assert_eq!(found(&Id::account("users:exists/anna")), ["anna"]);
        assert_eq!(found(&Id::account("ssh:key/anna/0")), ["anna"]);
        assert_eq!(
            found(&Id::accounts("users:group/ben/anna")),
            ["ben", "anna"]
        );
        assert_eq!(found(&Id::accounts("users:group/ben/video")), ["ben"]);
        assert_eq!(
            found(&Id::accounts("media:sound/starts_for_a_person/anna")),
            ["anna"]
        );
        assert_eq!(found(&Id::home("storage:mounted/home/anna")), ["anna"]);
        assert_eq!(
            found(&Id::home("storage:dataset/home/anna/archive")),
            ["anna"]
        );
        assert_eq!(found(&Id::home("files:owner/home/ben/notes.txt")), ["ben"]);
        assert_eq!(
            found(&Id::places_unit(
                "hardening:confined/atomos-session-places-anna.service"
            )),
            ["anna"]
        );
        assert_eq!(
            found(&Id::places_unit(
                "hardening:running/atomos-session-places-ben.service"
            )),
            ["ben"]
        );
        // A path that is no home, an identifier that names none, a name
        // that is no account's, an identifier with no subject: nothing.
        let none: [&str; 0] = [];
        assert_eq!(found(&Id::home("storage:dataset/srv/anna")), none);
        assert_eq!(found(&Id::home("storage:dataset/home")), none);
        assert_eq!(found(&Id::home("files:owner/srv/home/anna")), none);
        assert_eq!(found(&Id::of("firewall:answers/anna")), none);
        assert_eq!(found(&Id::account("users:exists/carl")), none);
        assert_eq!(found(&Id::of("kiosk:display")), none);
        assert_eq!(found(&Id::account("users:exists")), none);
        // A unit that is no places unit, though it holds an account's name;
        // a places unit of a name that is no account's.
        assert_eq!(
            found(&Id::places_unit("hardening:confined/anna.service")),
            none
        );
        assert_eq!(
            found(&Id::places_unit("hardening:running/atomos-session-anna")),
            none
        );
        assert_eq!(
            found(&Id::places_unit(
                "hardening:confined/atomos-session-places-carl.service"
            )),
            none
        );
        assert_eq!(kind("ssh:key/anna/0"), "ssh:key");
    }

    #[test]
    fn text_nobody_declared_names_an_account_wherever_a_run_of_it_is_one() {
        // Technique: equivalence partitioning over where a name stands in
        // text read back: a part, a hyphen's piece, inside a longer run.
        // Oracle: Q-489, a name never leaks by being unknown.
        let accounts = ["anna", "ben"];
        let found = |id: &Id| -> Vec<String> {
            id.accounts_in(&accounts)
                .into_iter()
                .map(|range| id[range].to_owned())
                .collect()
        };
        assert_eq!(found(&Id::text("firewall:answers/anna")), ["anna"]);
        assert_eq!(found(&Id::text("users:group/ben/anna")), ["ben", "anna"]);
        assert_eq!(
            found(&Id::text(
                "hardening:confined/atomos-session-places-anna.service"
            )),
            ["anna"]
        );
        assert_eq!(found(&Id::text("networks:up/anna-lan")), ["anna"]);
        let none: [&str; 0] = [];
        assert_eq!(found(&Id::text("networks:up/annabel")), none);
        assert_eq!(found(&Id::text("kiosk:display")), none);
        assert_eq!(Id::text("x:y/anna").naming(), None);
        assert_eq!(Id::of("x:y/anna"), "x:y/anna");
    }
}
