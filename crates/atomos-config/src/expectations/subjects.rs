// SPDX-License-Identifier: Apache-2.0

//! Which claims name an account of the machine, and where in their
//! identifier (Q-489): a judgement of each kind of claim -- its area and
//! facet, the part of its identifier before the first `/` -- whose
//! identifier can hold a name an account of the machine has.
//!
//! The release document names an account by its place among the machine's
//! (`account-<n>`, REQ-DOCUMENT-5) and everything else as written: the
//! names of networks, services, machines and paths are the operator's,
//! and one that happens to be an account's name is not the account. So an
//! identifier is rewritten only where its kind is judged here to name an
//! account, and only at the place the judgement says -- never because two
//! names are alike. A path names an account where it is in the account's
//! home, `/home/<account>`, whichever block wrote it: a file copied there,
//! a dataset mounted there; a service reads no path there, which
//! `services.reads` refuses. A kind whose identifier is met holding an
//! account's name without a judgement here fails this crate's test
//! (`tests/accounts.rs`) -- over every
//! configuration the project documents and one that writes an account's
//! home into every path a machine's file can -- as does a judgement no
//! such configuration places an account by.

/// Where a kind of claim names an account in its identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// name: `kiosk:display`, whose word is no account's.
    Nothing,
}

/// Each kind of claim whose identifier is met holding a name an account
/// of the machine has, judged.
pub const KINDS: [(&str, Naming); 36] = [
    ("files:content", Naming::Home),
    ("files:directory", Naming::Home),
    ("files:group", Naming::Home),
    ("files:mode", Naming::Home),
    ("files:owner", Naming::Home),
    ("files:present", Naming::Home),
    ("files:tree", Naming::Home),
    ("hardening:confined", Naming::PlacesUnit),
    ("hardening:running", Naming::PlacesUnit),
    ("kiosk:display", Naming::Nothing),
    ("media:sound", Naming::Accounts),
    ("memory:seat", Naming::Account),
    ("mounts:nothing_raised", Naming::Home),
    ("mounts:own_namespace", Naming::Account),
    ("ssh:allowed", Naming::Account),
    ("ssh:denied", Naming::Account),
    ("ssh:generated_key", Naming::Account),
    ("ssh:key", Naming::Account),
    ("ssh:logs_in", Naming::Account),
    ("ssh:security_key", Naming::Account),
    ("storage:dataset", Naming::Home),
    ("storage:group", Naming::Home),
    ("storage:mode", Naming::Home),
    ("storage:mounted", Naming::Home),
    ("storage:owned", Naming::Home),
    ("storage:owner", Naming::Home),
    ("users:disks_refused", Naming::Account),
    ("users:exists", Naming::Account),
    ("users:group", Naming::Accounts),
    ("users:id", Naming::Account),
    ("users:mask", Naming::Account),
    ("users:no_password", Naming::Account),
    ("users:runs_as", Naming::Account),
    ("users:service_home", Naming::Account),
    ("users:service_id", Naming::Account),
    ("users:shell", Naming::Account),
];

/// The kind of the claim `id`: its area and facet, before the first `/`.
#[must_use]
pub fn kind(id: &str) -> &str {
    id.split_once('/').map_or(id, |(kind, _)| kind)
}

/// Where the claim `id` names an account: its kind's judgement, and
/// [`Naming::Nothing`] for a kind no judgement names.
#[must_use]
pub fn naming(id: &str) -> Naming {
    let kind = kind(id);
    KINDS
        .iter()
        .find(|(judged, _)| *judged == kind)
        .map_or(Naming::Nothing, |(_, naming)| *naming)
}

/// The accounts the claim `id` names, as its kind's judgement places them:
/// the byte range in `id` of each name there that is one of `accounts`.
#[must_use]
pub fn accounts_in(id: &str, accounts: &[&str]) -> Vec<std::ops::Range<usize>> {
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
    let named: Vec<(usize, &str)> = match naming(id) {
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
    use super::{Naming, accounts_in, kind, naming};

    #[test]
    fn an_account_is_found_where_its_kind_s_judgement_places_it_and_nowhere_else() {
        // Technique: equivalence partitioning over the judgements, a name
        // at its place and the same name elsewhere. Oracle: Q-489 as
        // REQ-DOCUMENT-5 reads it.
        let accounts = ["anna", "ben"];
        let found = |id: &str| -> Vec<String> {
            accounts_in(id, &accounts)
                .into_iter()
                .map(|range| id[range].to_owned())
                .collect()
        };
        assert_eq!(found("users:exists/anna"), ["anna"]);
        assert_eq!(found("ssh:key/anna/0"), ["anna"]);
        assert_eq!(found("users:group/ben/anna"), ["ben", "anna"]);
        assert_eq!(found("users:group/ben/video"), ["ben"]);
        assert_eq!(found("media:sound/starts_for_a_person/anna"), ["anna"]);
        assert_eq!(found("storage:mounted/home/anna"), ["anna"]);
        assert_eq!(found("storage:dataset/home/anna/archive"), ["anna"]);
        assert_eq!(found("files:owner/home/ben/notes.txt"), ["ben"]);
        assert_eq!(found("storage:dataset/home/anna"), ["anna"]);
        assert_eq!(
            found("hardening:confined/atomos-session-places-anna.service"),
            ["anna"]
        );
        assert_eq!(
            found("hardening:running/atomos-session-places-ben.service"),
            ["ben"]
        );
        // A path that is no home, a kind that names none, a name that is no
        // account's, a kind with no subject: nothing.
        let none: [&str; 0] = [];
        assert_eq!(found("storage:dataset/srv/anna"), none);
        assert_eq!(found("storage:dataset/home"), none);
        assert_eq!(found("files:owner/srv/home/anna"), none);
        assert_eq!(found("firewall:answers/anna"), none);
        assert_eq!(found("users:exists/carl"), none);
        assert_eq!(found("kiosk:display"), none);
        assert_eq!(found("users:exists"), none);
        // A unit that is no places unit, though it holds an account's name;
        // a places unit of a name that is no account's.
        assert_eq!(found("hardening:confined/anna.service"), none);
        assert_eq!(found("hardening:running/atomos-session-anna"), none);
        assert_eq!(
            found("hardening:confined/atomos-session-places-carl.service"),
            none
        );
        assert_eq!(kind("ssh:key/anna/0"), "ssh:key");
        assert_eq!(naming("kiosk:display"), Naming::Nothing);
        assert_eq!(naming("networks:up/lan"), Naming::Nothing);
    }
}
