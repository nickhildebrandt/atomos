// SPDX-License-Identifier: Apache-2.0

//! `roles`: what the project's people may use, declared once in the
//! project's file (Q-356, roadmap M3.34).
//!
//! ```yaml
//! roles:
//!   - name: household
//!     description: The people who run the house's automation
//!   - name: developers
//!     sign_in:
//!       images: [devserver]
//!     groups: [developers]
//! ```
//!
//! Permissions arise only in configuration (Q-356): a role is
//! configuration, and a group permits nothing until it is assigned a role.
//! Who holds a role is a group's membership alone (decision 0388): where a
//! plane runs Identity, Identity's assignment of the role to its groups at
//! run time (roadmap M6.10), so the organisation's people and their groups
//! are never written here (Q-356, Q-392); where none does, the groups the
//! role names, of the project's accounts' `groups` -- who may sign in is
//! said "by groups, in the YAML or in Identity" (D-20261229-2201-2) --
//! people's groups alone: never one of the system's own range or a
//! service's, and one of the project's own made by the `users` module where
//! a person joins it ([`groups_made`]). What a role permits is written with
//! it, each kind of thing a person may use by the block that builds that
//! thing (the owner, 2026-12-22: which dashboards, which applications'
//! data, metrics or logs).
//!
//! **Signing in** is the first kind built (D-20261229-2201-2,
//! D-20261229-2325): `sign_in` names the images, sites and machines the
//! role's people may sign in on, and the build compiles, for each machine,
//! the roles that name it into its table ([`here`]), which every way in
//! judges by one function (`atomos_access::sign_in::may_sign_in`). Where
//! no role names a machine, every person of the project signs in on an
//! image with a person's session, and its administrators alone on one
//! without; an administrator signs in wherever root is theirs, whatever
//! the roles say. Whom a device is assigned to plays no part
//! (D-20261229-2306-5).
//!
//! A role is never an administrator's right. The rights are atomos's fixed
//! catalogue in the signed administrator list (Q-482, decision 0096), the
//! control plane's, which Identity never grants (Q-392); a role is the
//! operational plane's, so it is named with no right's word.
//!
//! A role that gives nobody anything yet -- one where a plane runs
//! Identity, which assigns none yet, or one that permits no kind built --
//! is the held finding `unbuilt-roles` ([`crate::unbuilt`]), acknowledged
//! once in the project's file.

use atomos_access::sign_in::{self, Session, Table, Written};
use atomos_brake::kept::NAME;
use atomos_vault::administrator::rights::{Held, Right};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::units::named;
use super::{at, once, one_line};
use crate::error::{Error, Location};
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One role.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    /// What the role is called, in the project's file and in every
    /// assignment of it.
    pub name: Spanned<String>,

    /// What the role is for, for whoever assigns it: one line.
    #[serde(default)]
    pub description: Option<Spanned<String>>,

    /// Where its people may sign in: the images, sites and machines it
    /// names (D-20261229-2201-2).
    #[serde(default)]
    pub sign_in: Option<Spanned<SignIn>>,

    /// The groups that hold it where no plane runs Identity, each one that
    /// a person's account of the project joins (`users.groups`); where a
    /// plane runs Identity, Identity assigns it to its groups at run time,
    /// and none is written here (decision 0388, D-20261229-2201-2).
    #[serde(default)]
    pub groups: Vec<Spanned<String>>,
}

/// Where a role's people may sign in: each image, site and machine named,
/// by its name in the project.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    /// The images, each by its file's name in the project without
    /// `.atomos.yaml`: every machine built from it.
    #[serde(default)]
    pub images: Vec<Spanned<String>>,

    /// The sites: every machine at each.
    #[serde(default)]
    pub sites: Vec<Spanned<String>>,

    /// The machines, each by the name the project's `machines` gives it --
    /// a router pair by its pair's.
    #[serde(default)]
    pub machines: Vec<Spanned<String>>,
}

impl Described for SignIn {
    const BLOCK: &'static Block = {
        let (images, sites, machines) = match None::<&Self> {
            Some(Self {
                images,
                sites,
                machines,
            }) => (Some(images), Some(sites), Some(machines)),
            None => (None, None, None),
        };
        &Block {
            name: "SignIn",
            help: "Where a role's people may sign in: each image, site and machine named, by its \
                name in the project.",
            closed: true,
            fields: &[
                Field::of(
                    images,
                    "images",
                    Kind::Opening,
                    Absence::Nothing("none: no image by its name"),
                    "The images, each by its file's name in the project without `.atomos.yaml`: \
                        every machine built from it.",
                ),
                Field::of(
                    sites,
                    "sites",
                    Kind::Opening,
                    Absence::Nothing("none: no site by its name"),
                    "The sites: every machine at each.",
                ),
                Field::of(
                    machines,
                    "machines",
                    Kind::Opening,
                    Absence::Nothing("none: no machine by its name"),
                    "The machines, each by the name the project's `machines` gives it -- a router \
                        pair by its pair's.",
                ),
            ],
        }
    };
}

impl Described for Role {
    const BLOCK: &'static Block = {
        let (name, description, sign_in, groups) = match None::<&Self> {
            Some(Self {
                name,
                description,
                sign_in,
                groups,
            }) => (Some(name), Some(description), Some(sign_in), Some(groups)),
            None => (None, None, None, None),
        };
        &Block {
            name: "Role",
            help: "One role.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("nothing names the role otherwise"),
                    "What the role is called, in the project's file and in every assignment of \
                        it.",
                ),
                Field::of(
                    description,
                    "description",
                    Kind::Fact,
                    Absence::Nothing("none: the role is known by its name alone"),
                    "What the role is for, for whoever assigns it: one line.",
                ),
                Field::of(
                    sign_in,
                    "sign_in",
                    Kind::Feature,
                    Absence::Nothing("none: the role lets nobody sign in anywhere"),
                    "Where its people may sign in: the images, sites and machines it names \
                        (D-20261229-2201-2).",
                ),
                Field::of(
                    groups,
                    "groups",
                    Kind::Opening,
                    Absence::Nothing(
                        "none: no group of the project's file holds it; where a plane runs \
                            Identity, Identity assigns it at run time",
                    ),
                    "The groups that hold it where no plane runs Identity, each one that a \
                        person's account of the project joins (`users.groups`); where a plane \
                        runs Identity, Identity assigns it to its groups at run time, and none is \
                        written here (decision 0388, D-20261229-2201-2).",
                ),
            ],
        }
    };
}

/// What a role's references are resolved against (docs/schema/rules.md,
/// S-ROLE-9): the project's images, sites and machines by their names, and
/// whether a plane runs Identity, which assigns the roles where it does.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Known<'a> {
    /// The images, each by its file's name without `.atomos.yaml`.
    pub(crate) images: &'a [&'a str],
    /// The sites.
    pub(crate) sites: &'a [&'a str],
    /// The machines, by the names the project's `machines` gives them.
    pub(crate) machines: &'a [&'a str],
    /// Whether a plane runs Identity.
    pub(crate) identity: bool,
}

/// Check the project's roles on their own terms and against the project:
/// each named by the one grammar and by no right's word, its description
/// one line, every place its `sign_in` names one of the project's and
/// each once, and its groups written only where no plane runs Identity,
/// each a group's name and once -- and, where none does, written where it
/// lets people sign in; then each name once.
///
/// # Errors
///
/// [`Error::Invalid`] at the first field refused, in the order the file
/// writes them.
pub(crate) fn validate(path: &str, roles: &[Role], known: Known<'_>) -> Result<(), Error> {
    for role in roles {
        named(
            path,
            "roles.name",
            &role.name,
            NAME,
            "names what people may use, and every assignment of it names it",
        )?;
        no_right_s_word(path, &role.name)?;
        if let Some(description) = &role.description {
            one_line(
                path,
                "roles.description",
                description,
                "it says what the role is for to whoever assigns it; write it on one line",
            )?;
        }
        if let Some(sign_in) = &role.sign_in {
            places(path, sign_in, known)?;
        }
        holders(path, role, known.identity)?;
    }
    let names: Vec<Spanned<String>> = roles.iter().map(|role| role.name.clone()).collect();
    once(path, &names, "roles.name", "role")
}

/// A role's `sign_in`: somewhere named, and every image, site and machine
/// one of the project's, each once.
fn places(path: &str, sign_in: &Spanned<SignIn>, known: Known<'_>) -> Result<(), Error> {
    let SignIn {
        images,
        sites,
        machines,
    } = &sign_in.value;
    if images.is_empty() && sites.is_empty() && machines.is_empty() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(sign_in),
            field: "roles.sign_in".to_owned(),
            problem: "names no image, site or machine".to_owned(),
            expected: "`images`, `sites` or `machines`, each naming one of the project's"
                .to_owned(),
            found: "nothing named".to_owned(),
            remedy: "name where the role's people sign in, or leave `sign_in` out: a role that \
                     names nowhere lets nobody sign in"
                .to_owned(),
        }
        .at());
    }
    for (written, field, kind, of) in [
        (images, "roles.sign_in.images", "image", known.images),
        (sites, "roles.sign_in.sites", "site", known.sites),
        (
            machines,
            "roles.sign_in.machines",
            "machine",
            known.machines,
        ),
    ] {
        for name in written {
            resolved(path, name, (field, kind), of)?;
        }
        once(path, written, field, kind)?;
    }
    Ok(())
}

/// `name`, a `kind` a role's `sign_in` names at `field`, one of the
/// project's `known`: refused naming each it has.
fn resolved(
    path: &str,
    name: &Spanned<String>,
    (field, kind): (&str, &str),
    known: &[&str],
) -> Result<(), Error> {
    if known.contains(&name.value.as_str()) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: field.to_owned(),
        problem: format!("no {kind} of the project's"),
        expected: format!("a {kind} of the project"),
        found: if known.is_empty() {
            format!("{:?}, where the project has no {kind}", name.value)
        } else {
            format!(
                "{:?}, where the project has {}",
                name.value,
                known.join(", ")
            )
        },
        remedy: format!(
            "a role lets its people sign in where the project says: name a {kind} it declares"
        ),
    }
    .at())
}

/// A role's `groups`: written only where no plane runs Identity -- which
/// assigns the roles to its groups at run time, where the organisation's
/// groups are never the project file's (Q-356, decision 0388) -- each a
/// group's name, and once; and where no plane runs, written where the role
/// lets people sign in, as nothing else could hold it there.
fn holders(path: &str, role: &Role, identity: bool) -> Result<(), Error> {
    if let (false, Some(sign_in), true) = (identity, &role.sign_in, role.groups.is_empty()) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(sign_in),
            field: "roles.sign_in".to_owned(),
            problem: "lets people sign in, and no group holds the role".to_owned(),
            expected: "`groups`: the groups whose people the role lets sign in".to_owned(),
            found: "no `groups`".to_owned(),
            remedy: "name under `groups` the groups the role's people join under `users`: \
                     where no plane runs Identity, nothing else gives anybody the role, and a \
                     machine it names would let its administrators alone in"
                .to_owned(),
        }
        .at());
    }
    if let (true, Some(first)) = (identity, role.groups.first()) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(first),
            field: "roles.groups".to_owned(),
            problem: "a group of the project's file holding a role where a plane runs Identity"
                .to_owned(),
            expected: "no group: Identity assigns the role to its groups at run time".to_owned(),
            found: format!("{:?}", first.value),
            remedy: "leave `groups` out: where a plane runs Identity, who holds a role is \
                     Identity's assignment of it to a group, the one relation an access review \
                     reads (Q-356, decision 0388, D-20261229-2201-2)"
                .to_owned(),
        }
        .at());
    }
    for group in &role.groups {
        if !atomos_accounts::name::Rule::System.admits(&group.value) {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(group),
                field: "roles.groups".to_owned(),
                problem: "not a group's name".to_owned(),
                expected: "a group's name, as an account's `groups` writes it".to_owned(),
                found: format!("{:?}", group.value),
                remedy: "name a group a person's account of the project joins".to_owned(),
            }
            .at());
        }
        if let Some(whose) = the_system_s(&group.value) {
            return Err(not_people_s(path, group, &whose));
        }
    }
    once(path, &role.groups, "roles.groups", "group")
}

/// Whose a group of the system's own range is, by its name alone, where it
/// is one: root's, base-passwd's, a package's, or one atomos makes for a
/// service or a device of its own. A role holds people's groups, never
/// one of these (the coordinator's ruling of 2027-01-01 20:12).
fn the_system_s(name: &str) -> Option<String> {
    use crate::accounts::{Kind, Maker};
    if name == "root" {
        return Some("root's own".to_owned());
    }
    if let Some(maker) = crate::accounts::maker(Kind::Group, name) {
        return Some(match maker {
            Maker::Fixed(id) => format!("base-passwd's, with the id {id}"),
            Maker::Packages(packages) => {
                format!("the one {} creates", atomos_yaml::near::either(&packages))
            }
        });
    }
    let own = crate::accounts::reserved(name)
        || crate::schema::devices::OWN_GROUPS
            .iter()
            .any(|(group, _)| *group == name);
    own.then(|| "one atomos makes for a service or a device of its own".to_owned())
}

/// The refusal of a role's `group` that is the system's or a service's,
/// `whose` saying which.
fn not_people_s(path: &str, group: &Spanned<String>, whose: &str) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(group),
        field: "roles.groups".to_owned(),
        problem: "a group of the system's own range or a service's, not people's".to_owned(),
        expected: "a group of people: one of the project's own, which the `users` module makes \
                   where a person joins it, or one named after a person's account"
            .to_owned(),
        found: format!("{:?}, {whose}", group.value),
        remedy: "a role hands its people what it permits, and a group of the system's or a \
                 service's is what programs run in: name a group of the project's own, such as \
                 `developers`, and let the role's people join it under `users`"
            .to_owned(),
    }
    .at()
}

/// No group a role names is a service's own: the group of a service
/// account `users` declares, or of a service `services` declares, on any
/// image of the project (the coordinator's ruling of 2027-01-01 20:12: a
/// role never hands a person a service's group). Asked where every image
/// of the project is read.
///
/// # Errors
///
/// [`Error::Invalid`] at the first such group.
pub(crate) fn no_service_s_group(
    path: &str,
    roles: &[Role],
    users: &[&crate::schema::User],
    services: &[&str],
) -> Result<(), Error> {
    for group in roles.iter().flat_map(|role| &role.groups) {
        let name = group.value.as_str();
        let whose = if users
            .iter()
            .any(|user| user.is_a_service() && user.name.value == name)
        {
            "the own group of a service account under `users`"
        } else if services.contains(&name) {
            "the own group of the account of a service under `services`"
        } else {
            continue;
        };
        return Err(not_people_s(path, group, whose));
    }
    Ok(())
}

/// Each group a role names joined by a person's account of the project,
/// of `users`, every account of every image (docs/schema/rules.md,
/// S-ROLE-9: every reference resolved): a group no person joins would hold
/// the role for nobody, and where the role names a machine, its people
/// would lose the sign-in no role gave them. Asked where every image of
/// the project is read.
///
/// # Errors
///
/// [`Error::Invalid`] at the first group no person's account joins.
pub(crate) fn groups_joined(
    path: &str,
    roles: &[Role],
    users: &[&crate::schema::User],
) -> Result<(), Error> {
    let mut joined: Vec<&str> = users
        .iter()
        .filter(|user| !user.is_a_service())
        .flat_map(|user| user.groups.iter().map(|group| group.value.as_str()))
        .collect();
    joined.sort_unstable();
    joined.dedup();
    let Some(group) = roles
        .iter()
        .flat_map(|role| &role.groups)
        .find(|group| !joined.contains(&group.value.as_str()))
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(group),
        field: "roles.groups".to_owned(),
        problem: "a group no person's account of the project joins".to_owned(),
        expected: "a group an account's `groups` names, of a person's account".to_owned(),
        found: if joined.is_empty() {
            format!("{:?}, where no person's account joins a group", group.value)
        } else {
            format!(
                "{:?}, where the persons' accounts join {}",
                group.value,
                joined.join(", ")
            )
        },
        remedy: "name a group the role's people join under `users`, or add it to their \
                 accounts' `groups`: a group nobody joins holds the role for nobody"
            .to_owned(),
    }
    .at())
}

/// The groups the `users` module makes on the image of `config`, in the
/// order the roles first name them: each group a role names that a
/// person's account of the image joins and the image would lack --
/// neither Debian's, base-passwd's or a package's, nor one named after an
/// account or a service -- so that a role holds a group of the project's
/// own, the owner's "people of a group" (D-20261229-2201-2), without
/// Identity. Made in the step before the accounts that join it, each with
/// the id its name leads to in the people's range ([`made_id`]).
#[must_use]
pub fn groups_made(config: &crate::schema::Config) -> Vec<&Spanned<String>> {
    let services = crate::accounts::of_services(config);
    let mut made: Vec<&Spanned<String>> = Vec::new();
    for group in config.roles.iter().flat_map(|role| &role.groups) {
        let name = group.value.as_str();
        let joined = config.users.iter().any(|user| {
            !user.is_a_service() && user.groups.iter().any(|joined| joined.value == name)
        });
        let had = the_system_s(name).is_some()
            || config.users.iter().any(|user| user.name.value == name)
            || services.accounts.contains(name);
        if joined && !had && !made.iter().any(|already| already.value == name) {
            made.push(group);
        }
    }
    made
}

/// The id a group of [`groups_made`] wants: the one its name leads to in
/// the people's range (Q-125), as a person's account's is -- of its name
/// alone, so that no account or group declared, removed or renamed moves
/// it, as `validate` refuses a declared account or another such group that
/// has it. Where a group the image already has holds it -- none of
/// Debian's is in the people's range -- the group is given the next free
/// id (`atomos_modules::account::install_role_group`).
#[must_use]
pub fn made_id(name: &str) -> u32 {
    crate::accounts::derived(name, crate::accounts::PEOPLE)
}

/// A machine as a role's `sign_in` names it: the image it is built from,
/// its name in the project, and its site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place<'a> {
    /// Its image, by its file's name without `.atomos.yaml`.
    pub image: &'a str,
    /// Its name in the project: a router pair's member by its pair's.
    pub machine: &'a str,
    /// Its site, where it is at one.
    pub site: Option<&'a str>,
}

/// Which list of a role's `sign_in` names a machine: what a claim of the
/// role's line points at, its field's path the claim's own to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// `machines`: the machine itself.
    Machine,
    /// `sites`: its site.
    Site,
    /// `images`: the image it is built from.
    Image,
}

impl SignIn {
    /// The entry that names `place`, the most particular first -- the
    /// machine itself, else its site, else its image -- with its list.
    #[must_use]
    pub fn naming(&self, place: Place<'_>) -> Option<(By, &Spanned<String>)> {
        let find = |list: &'_ [Spanned<String>], name: &str| {
            list.iter().position(|written| written.value == name)
        };
        if let Some(at) = find(&self.machines, place.machine) {
            return Some((By::Machine, &self.machines[at]));
        }
        if let Some(at) = place.site.and_then(|site| find(&self.sites, site)) {
            return Some((By::Site, &self.sites[at]));
        }
        find(&self.images, place.image).map(|at| (By::Image, &self.images[at]))
    }
}

/// Who may sign in on one machine, as its assembly derives it from the
/// project's roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Here {
    /// The table its image carries, which every way in judges by.
    pub table: Table,
    /// For each role of the table, in its order, the list of its
    /// `sign_in` that names the machine and where it does: what a claim of
    /// the role's line points at.
    pub named: Vec<(By, Location)>,
}

/// Who may sign in on the machine at `place`, of the project's `roles`
/// read from its file, where its image opens a person's session or not
/// (`session`): every role whose `sign_in` names it, in the order the file
/// writes them, each with the line its name is at and the groups that hold
/// it, and where it names the machine.
#[must_use]
pub fn here(roles: &[Role], place: Place<'_>, session: Session) -> Here {
    let (roles, named) = roles
        .iter()
        .filter_map(|role| {
            let (by, entry) = role.sign_in.as_ref()?.value.naming(place)?;
            Some((
                sign_in::Role {
                    name: role.name.value.clone(),
                    at: Written {
                        file: crate::project::FILE.to_owned(),
                        line: role.name.defined.line(),
                    },
                    groups: role
                        .groups
                        .iter()
                        .map(|group| group.value.clone())
                        .collect(),
                },
                (by, at(entry)),
            ))
        })
        .unzip();
    Here {
        table: Table { session, roles },
        named,
    }
}

/// Each person whose session the machine's desktop opens at its start
/// (`desktop.users`) one the machine's table lets sign in, judged as the
/// login daemon judges a person (`atomos_access::sign_in::may_sign_in`),
/// with the groups their account joins and no administrator's right: a
/// session opened at the start is a way in, and the one judgement is every
/// way in's. A name `users` does not declare is the desktop check's to
/// refuse.
///
/// # Errors
///
/// [`Error::Invalid`] at the first such person the table refuses.
pub(crate) fn boot_session_admitted(
    path: &str,
    here: &Here,
    desktop: Option<&Spanned<crate::schema::desktop::Desktop>>,
    users: &[crate::schema::User],
) -> Result<(), Error> {
    for name in desktop.map_or(&[][..], |desktop| desktop.value.users.as_slice()) {
        let Some(user) = users.iter().find(|user| user.name.value == name.value) else {
            continue;
        };
        let memberships: Vec<String> = user
            .groups
            .iter()
            .map(|group| group.value.clone())
            .collect();
        let person = sign_in::Person {
            account: &name.value,
            memberships: &memberships,
        };
        let ground = sign_in::may_sign_in(&here.table, &person, &Held::default());
        if !ground.admits() {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(name),
                field: "desktop.users".to_owned(),
                problem: "a person the machine's roles do not let sign in, whose session opens \
                          at its start"
                    .to_owned(),
                expected: "a person a role that names this machine lets in".to_owned(),
                found: format!("{:?}: {ground}", name.value),
                remedy: "add the account to a group that holds one of those roles, under its \
                         `groups`, or name a person who is in one: the session a machine opens \
                         at its start is judged as the login screen judges"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// A role named with no word of the administrators' rights: the two planes
/// are apart (Q-392), and a role never reads as a right (Q-482).
fn no_right_s_word(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    let Some(right) = Right::read(&name.value) else {
        return Ok(());
    };
    let words: Vec<&str> = Right::ALL.iter().map(|right| right.word()).collect();
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "roles.name".to_owned(),
        problem: format!(
            "the word of the administrators' right `{}`, which no role is",
            right.word()
        ),
        expected: format!(
            "a name that is none of the rights' words: {}",
            words.join(", ")
        ),
        found: format!("{:?}", name.value),
        remedy: "an administrator's right is atomos's, held in the signed administrator list, \
                 and Identity never grants one (Q-482, Q-392); name the role for its people or \
                 for what they use, `household` or `diagnostics-readers`, say"
            .to_owned(),
    }
    .at())
}
