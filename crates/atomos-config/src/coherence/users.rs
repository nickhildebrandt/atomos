// SPDX-License-Identifier: Apache-2.0

//! Accounts the configuration names and does not declare (Q-090).
//!
//! A file may belong to `www-data` and a person may join `audio` although
//! nothing in the file creates either, because every Debian image has them;
//! a file may belong to `postgres` because the package that creates it is
//! what the configuration installs. Which names those are is
//! [`crate::accounts`]' to say, from lists copied into this crate. A name on
//! neither list and declared nowhere is a spelling mistake, refused here with
//! the names that were probably meant -- not after a build has fetched a base
//! image and installed half a system.
//!
//! Whether the package that creates a package's account is installed is not
//! something a check without the archive can know: it may come as somebody
//! else's dependency. That is the build's to find out, in the image, and its
//! refusal names the package.

use super::{Anchor, Contradiction, location};
use crate::accounts::{self, Kind, Maker};
use crate::error::Error;
use crate::near;
use crate::schema::Config;

/// Every account check.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    a_person_is_not_an_account_debian_has(path, config)?;
    an_account_is_not_one_atomos_makes(path, config)?;
    people_join_groups_the_image_has(path, config)?;
    accounts_join_no_circle_of_groups(path, config)?;
    no_two_accounts_share_a_number(path, config)?;
    files_belong_to_accounts_the_image_has(path, config)
}

/// Each declared account's numbers are its entry's alone (Q-125, amended
/// 2026-12-24): two that would share an id, or two persons a block of
/// subordinate ids, are refused, naming both and the `uid` that parts them
/// -- never one of them given another number, which moved it whenever an
/// account was declared or removed, and gave the files a pool or a mounted
/// home keeps of one person to another.
fn no_two_accounts_share_a_number(path: &str, config: &Config) -> Result<(), Error> {
    let Some(found) = accounts::shared(&config.users) else {
        return Ok(());
    };
    let (first, second) = (&found.first.name.value, &found.second.name.value);
    let (what, number) = match found.number {
        accounts::Number::Id(id) => ("the id", id),
        accounts::Number::Block(start) => ("the subordinate ids from", start),
    };
    let proposed = accounts::unshared(&config.users, found.second).map_or_else(
        || " -- and every id of its range is another account's".to_owned(),
        |free| format!(" -- `uid: {free}` is free"),
    );
    let anchor = |user: &crate::schema::User, note: String| {
        user.uid.as_ref().map_or_else(
            || Anchor {
                location: location(&user.name),
                field: "users.name".to_owned(),
                note: note.clone(),
            },
            |uid| Anchor {
                location: location(uid),
                field: "users.uid".to_owned(),
                note: note.clone(),
            },
        )
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!("{first:?} and {second:?} would both have {what} {number}"),
        primary: anchor(found.second, format!("{second} would have {what} {number}")),
        related: vec![anchor(found.first, format!("and so would {first}"))],
        remedy: format!(
            "an account's numbers are its own, and a pool or a mounted home keeps its files' \
             owners as numbers: write a `uid` of its own on the one of the two that is new, so \
             that the other keeps the number its files have{proposed}"
        ),
    }
    .at())
}

/// An account that joins another declared account's group is made after it,
/// whose group that is -- so a circle of accounts each joining the next one's
/// group is one none of which can be made first.
fn accounts_join_no_circle_of_groups(path: &str, config: &Config) -> Result<(), Error> {
    let joins = |name: &str| -> Vec<&str> {
        config
            .users
            .iter()
            .find(|user| user.name.value == name)
            .map_or_default(|user| {
                user.groups
                    .iter()
                    .map(|group| group.value.as_str())
                    .filter(|group| {
                        *group != name && config.users.iter().any(|user| user.name.value == *group)
                    })
                    .collect()
            })
    };
    for user in &config.users {
        // Every account the groups lead to from this one, a step at a time.
        let start = user.name.value.as_str();
        let mut seen: Vec<&str> = Vec::new();
        let mut pending = joins(start);
        while let Some(next) = pending.pop() {
            if next == start {
                let group = user
                    .groups
                    .iter()
                    .find(|group| {
                        group.value != start && joins(start).contains(&group.value.as_str())
                    })
                    .unwrap_or(&user.name);
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "{start:?} joins a group that, through the groups each account joins, \
                         leads back to its own"
                    ),
                    primary: Anchor {
                        location: location(group),
                        field: "users.groups".to_owned(),
                        note: format!("{start} joins {}'s group", group.value),
                    },
                    related: Vec::new(),
                    remedy: "an account is made after the accounts whose groups it joins, and a \
                             circle has no first: let one of them not join the other's group, \
                             or put both in a group of its own"
                        .to_owned(),
                }
                .at());
            }
            if !seen.contains(&next) {
                seen.push(next);
                pending.extend(joins(next));
            }
        }
    }
    Ok(())
}

/// Whether the image has this user or group: one the configuration declares
/// -- every account brings a group of its own name, which is a standard the
/// account module carries -- or one Debian makes.
pub(super) fn has(config: &Config, kind: Kind, name: &str) -> bool {
    name == "root"
        || config.users.iter().any(|user| user.name.value == name)
        || accounts::maker(kind, name).is_some()
}

/// What to say about a name the image does not have: the names nearest it,
/// if any is near.
pub(super) fn meant(kind: Kind, name: &str) -> String {
    match accounts::nearest(kind, name).as_slice() {
        [] => String::new(),
        [one] => format!("`{one}` is a {} Debian has; ", kind.word()),
        several => format!(
            "{} are {}s Debian has; ",
            near::listed(several),
            kind.word()
        ),
    }
}

/// A person declared under a name base-passwd already gives an account or a
/// group: the account module would find it taken, after the packages.
fn a_person_is_not_an_account_debian_has(path: &str, config: &Config) -> Result<(), Error> {
    for user in &config.users {
        let name = &user.name.value;
        let Some((kind, id)) = [Kind::User, Kind::Group].into_iter().find_map(|kind| {
            match accounts::maker(kind, name)? {
                Maker::Fixed(id) => Some((kind, id)),
                Maker::Packages(_) => None,
            }
        }) else {
            continue;
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: location(&user.name),
            field: "users.name".to_owned(),
            problem: format!("a name every Debian image already gives a {}", kind.word()),
            expected: "a name base-passwd does not use".to_owned(),
            found: format!("{name:?}"),
            remedy: format!(
                "base-passwd makes the {} {name:?} with id {id} on every Debian image, and an \
                 account comes with a group of its own name; choose another name",
                kind.word()
            ),
        }
        .at());
    }
    Ok(())
}

/// An account declared under a name atomos's own modules give the service
/// account they make (§12b): the account module would find it taken.
fn an_account_is_not_one_atomos_makes(path: &str, config: &Config) -> Result<(), Error> {
    let Some(user) = config
        .users
        .iter()
        .find(|user| accounts::is_atomos(&user.name.value))
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: location(&user.name),
        field: "users.name".to_owned(),
        problem: "a name atomos gives a service account of its own".to_owned(),
        expected: format!(
            "a name none of {} is, nor one beginning with {}",
            accounts::ATOMOS.join(", "),
            accounts::ATOMOS_FAMILIES.join(" or ")
        ),
        found: format!("{:?}", user.name.value),
        remedy: format!(
            "atomos makes the service account {:?} for a service of its own, and an account \
             declared under that name would be the same account only by coincidence; choose \
             another name",
            user.name.value
        ),
    }
    .at())
}

/// A person who joins a group nothing creates: a spelling mistake the build
/// would find only after the packages are installed.
fn people_join_groups_the_image_has(path: &str, config: &Config) -> Result<(), Error> {
    for user in &config.users {
        let Some(group) = user
            .groups
            .iter()
            .find(|group| !has(config, Kind::Group, &group.value))
        else {
            continue;
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: location(group),
            field: "users.groups".to_owned(),
            problem: "a group nothing in this image creates".to_owned(),
            expected: "a group Debian has -- base-passwd's, or one a package creates -- or one \
                       named after an account under `users`"
                .to_owned(),
            found: format!("{:?}", group.value),
            remedy: format!(
                "{}a group named after an account comes with it",
                meant(Kind::Group, &group.value)
            ),
        }
        .at());
    }
    Ok(())
}

/// A copied file owned by a name nothing creates. The copy would succeed and
/// the file would end up owned by whatever the name resolved to, which on a
/// system that does not have it is nobody. A numeric id never comes here:
/// the schema refuses it (C-4, Q-337).
fn files_belong_to_accounts_the_image_has(path: &str, config: &Config) -> Result<(), Error> {
    for file in &config.files {
        for (declared, field, kind) in [
            (file.owner.as_ref(), "files.owner", Kind::User),
            (file.group.as_ref(), "files.group", Kind::Group),
        ] {
            let Some(name) = declared else { continue };
            if has(config, kind, &name.value) {
                continue;
            }
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{} is given to {:?}, which neither this configuration nor Debian creates",
                    file.to.value, name.value
                ),
                primary: Anchor {
                    location: location(name),
                    field: field.to_owned(),
                    note: format!("names {:?}", name.value),
                },
                related: vec![Anchor {
                    location: location(&file.to),
                    field: "files.to".to_owned(),
                    note: "the file copied here".to_owned(),
                }],
                remedy: format!(
                    "{}declare the {} under `users`, or leave it out and the file stays root's",
                    meant(kind, &name.value),
                    match kind {
                        Kind::User => "account",
                        Kind::Group => "account the group is named after",
                    }
                ),
            }
            .at());
        }
    }
    Ok(())
}
