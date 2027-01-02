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

use std::collections::BTreeSet;

use atomos_yaml::near;

use super::{Anchor, Contradiction, location};
use crate::accounts::{self, Kind, Maker};
use crate::error::Error;
use crate::schema::{Config, roles};

/// Every account check.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    a_person_is_not_an_account_debian_has(path, config)?;
    an_account_is_not_one_atomos_makes(path, config)?;
    nobody_joins_a_group_atomos_makes_for_itself(path, config)?;
    people_join_groups_the_image_has(path, config)?;
    accounts_join_no_circle_of_groups(path, config)?;
    no_two_accounts_share_an_id(path, config)?;
    no_two_groups_made_for_roles_share_an_id(path, config)?;
    no_group_made_for_a_role_takes_an_account_s_id(path, config)?;
    files_belong_to_accounts_the_image_has(path, config)
}

/// Each declared account's id is its entry's alone (Q-125, amended
/// 2026-12-24): two that would share one are refused, naming both and the
/// `uid` that parts them -- never one of them given another id, which moved
/// it whenever an account was declared or removed, and gave the files a pool
/// or a mount keeps of one person to another.
fn no_two_accounts_share_an_id(path: &str, config: &Config) -> Result<(), Error> {
    let Some(found) = accounts::shared(&config.users) else {
        return Ok(());
    };
    let (first, second) = (&found.first.name.value, &found.second.name.value);
    let id = found.id;
    let proposed = accounts::unshared(&config.users, found.second).map_or_else(
        || " -- and every id of its range is another account's".to_owned(),
        |free| format!(" -- `uid: {free}` is free"),
    );
    let anchor = |user: &crate::schema::User, note: String| {
        user.uid.as_ref().map_or_else(
            || Anchor {
                file: None,
                location: location(&user.name),
                field: "users.name".to_owned(),
                note: note.clone(),
            },
            |uid| Anchor {
                file: None,
                location: location(uid),
                field: "users.uid".to_owned(),
                note: note.clone(),
            },
        )
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!("{first:?} and {second:?} would both have the id {id}"),
        primary: anchor(found.second, format!("{second} would have the id {id}")),
        related: vec![anchor(found.first, format!("and so would {first}"))],
        remedy: format!(
            "an account's id is its own, and a pool or a mount keeps its files' owners \
             as numbers: write a `uid` of its own on the one of the two that is new, so that \
             the other keeps the id its files have{proposed}"
        ),
    }
    .at())
}

/// An account that joins another declared account's group is made after it,
/// whose group that is -- so a circle of accounts each joining the next one's
/// group is one none of which can be made first. Every circle is named, each
/// account on it at the entry of its groups that names the next.
fn accounts_join_no_circle_of_groups(path: &str, config: &Config) -> Result<(), Error> {
    let Err(circles) = crate::schema::in_order(&config.users) else {
        return Ok(());
    };
    let problem = format!(
        "accounts join groups that, through the groups each account joins, lead each back to \
         its own: {}",
        atomos_error::said(&circles)
    );
    // The first account on a circle is where it is said, and every other
    // join beside it.
    let contradiction = circles.circles.iter().flatten().fold(
        None,
        |contradiction: Option<Contradiction>, (user, group)| {
            let anchor = Anchor {
                file: None,
                location: location(group),
                field: "users.groups".to_owned(),
                note: format!("{} joins {}'s group", user.name.value, group.value),
            };
            Some(match contradiction {
                None => Contradiction {
                    path: path.to_owned(),
                    problem: problem.clone(),
                    primary: anchor,
                    related: Vec::new(),
                    remedy: "an account is made after the accounts whose groups it joins, and \
                             a circle has no first: let one of them not join the other's group, \
                             or put both in a group of its own"
                        .to_owned(),
                },
                Some(mut contradiction) => {
                    contradiction.related.push(anchor);
                    contradiction
                }
            })
        },
    );
    contradiction.map_or(Ok(()), |contradiction| Err(contradiction.at()))
}

/// Whether the image has this user or group: one the configuration declares
/// -- every account brings a group of its own name, which is a standard the
/// account module carries, and the `users` module makes a group a role
/// names that a person joins ([`roles::groups_made`]) -- or one Debian
/// makes.
pub(super) fn has(config: &Config, kind: Kind, name: &str) -> bool {
    name == "root"
        || config.users.iter().any(|user| user.name.value == name)
        || accounts::maker(kind, name).is_some()
        || (kind == Kind::Group
            && roles::groups_made(config)
                .iter()
                .any(|made| made.value == name))
}

/// Two groups the `users` module makes for the roles ([`roles::groups_made`])
/// whose names lead to one id: the second would be given the next free one,
/// which moves whenever the first is named or left out, and a pool or a
/// mount keeps its files' groups as numbers. Refused at the second, the
/// first beside it, as two accounts sharing one are (Q-125).
fn no_two_groups_made_for_roles_share_an_id(path: &str, config: &Config) -> Result<(), Error> {
    let made = roles::groups_made(config);
    let Some((first, second, id)) = made.iter().enumerate().find_map(|(at, second)| {
        let id = roles::made_id(&second.value);
        made[..at]
            .iter()
            .find(|first| roles::made_id(&first.value) == id)
            .map(|first| (*first, *second, id))
    }) else {
        return Ok(());
    };
    let anchor = |group: &atomos_yaml::Spanned<String>, note: String| Anchor {
        file: None,
        location: location(group),
        field: "roles.groups".to_owned(),
        note,
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the groups {:?} and {:?}, which the users module makes for the roles, would both \
             have the id {id}",
            first.value, second.value
        ),
        primary: anchor(second, format!("{} would have the id {id}", second.value)),
        related: vec![anchor(first, format!("and so would {}", first.value))],
        remedy: "a group made for a role has the id its name leads to, and a pool or a mount \
                 keeps its files' groups as numbers: name one of the two otherwise, so that \
                 neither moves when the other is named or left out"
            .to_owned(),
    }
    .at())
}

/// A group the `users` module makes for a role ([`roles::groups_made`])
/// with the id a person's account of the image has: the account's own
/// group, made after it, would be given another id than its account's, and
/// a pool or a mount keeps its files' groups as numbers. Refused as two
/// accounts sharing one are, at the role's group and the account, with the
/// `uid` that parts them (Q-125).
fn no_group_made_for_a_role_takes_an_account_s_id(
    path: &str,
    config: &Config,
) -> Result<(), Error> {
    let made = roles::groups_made(config);
    let Some((group, user, id)) = made.iter().find_map(|group| {
        let id = roles::made_id(&group.value);
        config
            .users
            .iter()
            .find(|user| accounts::id(user) == id)
            .map(|user| (*group, user, id))
    }) else {
        return Ok(());
    };
    let held: BTreeSet<u32> = made
        .iter()
        .map(|group| roles::made_id(&group.value))
        .collect();
    let proposed = a_free_uid(accounts::unheld(&config.users, user, &held));
    let (name, account) = (&group.value, &user.name.value);
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the group {name:?}, which the users module makes for a role, and the account \
             {account:?} would both have the id {id}"
        ),
        // At the `uid` that gives the account the id, where one does.
        primary: Anchor {
            file: None,
            location: user
                .uid
                .as_ref()
                .map_or_else(|| location(&user.name), location),
            field: if user.uid.is_some() {
                "users.uid"
            } else {
                "users.name"
            }
            .to_owned(),
            note: format!("{account} would have the id {id}"),
        },
        related: vec![Anchor {
            file: None,
            location: location(group),
            field: "roles.groups".to_owned(),
            note: format!("and so would the group {name}, which its name leads to"),
        }],
        remedy: format!(
            "an account's own group has its account's id, and a pool or a mount keeps its files' \
             groups as numbers: write a `uid` of its own on the account{proposed}"
        ),
    }
    .at())
}

/// The `uid` a refusal of a shared id proposes, of `free`: the first id
/// nothing holds, where one is.
fn a_free_uid(free: Option<u32>) -> String {
    free.map_or_else(
        || " -- and every id of its range is another account's or group's".to_owned(),
        |free| format!(" -- `uid: {free}` is free"),
    )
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
        .find(|user| accounts::reserved(&user.name.value))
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
            names(accounts::ATOMOS).join(", "),
            names(accounts::ATOMOS_FAMILIES).join(" or ")
        ),
        found: format!("{:?}", user.name.value),
        remedy: format!(
            "atomos keeps the name {:?} for a service account of its own, and an account \
             declared under it would be that account only by coincidence; choose another name",
            user.name.value
        ),
    }
    .at())
}

/// An account declared into the group of a service account atomos makes for
/// itself (§12b): that group holds its account alone, and a person in it
/// would reach what is that account's. Refused for what it is, not as a
/// group the image does not have.
fn nobody_joins_a_group_atomos_makes_for_itself(path: &str, config: &Config) -> Result<(), Error> {
    let Some(group) = config
        .users
        .iter()
        .flat_map(|user| &user.groups)
        .find(|group| accounts::reserved(&group.value))
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: location(group),
        field: "users.groups".to_owned(),
        problem: "the group of a service account atomos makes for itself".to_owned(),
        expected: "a group Debian has -- base-passwd's, or one a package creates -- one named \
                   after an account under `users`, or one a role names that a person joins"
            .to_owned(),
        found: format!("{:?}", group.value),
        remedy: format!(
            "atomos makes the service account {:?} for a service of its own, and its group holds \
             that account alone: a process in it is taken for that service's own; leave the \
             group out",
            group.value
        ),
    }
    .at())
}

/// The names of atomos's own accounts, or of its families' beginnings.
fn names(own: &[accounts::Own]) -> Vec<&'static str> {
    own.iter().map(|own| own.name).collect()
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
            expected: "a group Debian has -- base-passwd's, or one a package creates -- one \
                       named after an account under `users`, or one a role names that a \
                       person joins"
                .to_owned(),
            found: format!("{:?}", group.value),
            remedy: format!(
                "{}a group named after an account comes with it, and a group a role of the \
                 project names is made where a person joins it",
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
                    file: None,
                    location: location(name),
                    field: field.to_owned(),
                    note: format!("names {:?}", name.value),
                },
                related: vec![Anchor {
                    file: None,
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

#[cfg(test)]
mod tests {
    use super::a_free_uid;

    /// Verifies: Q-125 (a shared id's refusal proposes a free one).
    /// Technique: partition -- a free id, and a range all taken, which no
    /// configuration of a test can reach. Oracle: specification.
    #[test]
    fn a_refusal_proposes_a_free_uid_or_says_there_is_none() {
        assert_eq!(a_free_uid(Some(1042)), " -- `uid: 1042` is free");
        assert_eq!(
            a_free_uid(None),
            " -- and every id of its range is another account's or group's"
        );
    }
}
