// SPDX-License-Identifier: Apache-2.0

//! The machines of a project's test world alone (`target: test_world`,
//! decision 0277 §5, roadmap M3.153): what of the project ships never
//! depends on one.
//!
//! Such a machine is built like every machine and booted by `atomos test`
//! alone; in the field it does not exist. So nothing that ships may name it
//! or rest on it: it provides no network -- a network's clients take their
//! addresses, routes and names from its provider -- holds no site's backups
//! nor the project's builds or tests, is no plane and is never recommended
//! for one ([`super::placement`]); and no link, recorded host key or
//! administrator's right names it. A project's test may name it, as the
//! machine that asks (`by`) or the one asked (`on`): tests are the test
//! world's.

use atomos_yaml::Spanned;

use super::{Entry, ImageFile, Project, refused};
use crate::error::Error;
use crate::schema::storage::Holds;
use crate::schema::{TEST_WORLD_ALONE, Target, at};

/// Every machine of `read` whose own file says it is of the test world
/// alone, by its name.
pub(super) fn of_the_test_world<'a>(read: &'a [(&Entry, String, ImageFile)]) -> Vec<&'a str> {
    read.iter()
        .filter(|(_, _, machine)| {
            machine
                .target
                .as_ref()
                .is_some_and(|target| target.value == Target::TestWorld)
        })
        .map(|(entry, ..)| entry.name.value.as_reference())
        .collect()
}

/// [`of_the_test_world`], each name owned, for what outlives `read`.
pub(super) fn owned(read: &[(&Entry, String, ImageFile)]) -> Vec<String> {
    of_the_test_world(read)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Nothing of the project that ships depends on a machine of its test world
/// alone: none of those, in `read`, provides a network or holds backups,
/// builds or tests, and
/// neither the plane, a link, a recorded host key nor an administrator's
/// right names one.
///
/// # Errors
///
/// [`Error::Invalid`] at the first such field, naming the machine.
pub(super) fn nothing_that_ships_depends_on_it(
    project: &Project,
    project_path: &str,
    read: &[(&Entry, String, ImageFile)],
) -> Result<(), Error> {
    let alone = of_the_test_world(read);
    if alone.is_empty() {
        return Ok(());
    }
    for (entry, path, machine) in read {
        if !alone.contains(&entry.name.value.as_reference()) {
            continue;
        }
        if let Some(role) = machine
            .networks
            .iter()
            .filter(|attachment| attachment.provides())
            .find_map(|attachment| attachment.role.as_ref())
        {
            return Err(rested_on(
                path,
                at(role),
                "networks.role",
                "a network provided by a machine of the test world alone",
                entry.name.value.as_reference(),
            ));
        }
        // Its own state it holds as every machine does; what a pool holds
        // for others -- a site's backups, the project's builds and tests --
        // is the field's.
        for (what, problem) in [
            (
                Holds::Backups,
                "a site's backups held by a machine of the test world alone",
            ),
            (
                Holds::Builds,
                "the project's builds held by a machine of the test world alone",
            ),
            (
                Holds::Tests,
                "the project's tests held by a machine of the test world alone",
            ),
        ] {
            if let Some(holds) = machine.pools.iter().find_map(|pool| pool.holding(what)) {
                return Err(rested_on(
                    path,
                    at(holds),
                    "pools.holds",
                    problem,
                    entry.name.value.as_reference(),
                ));
            }
        }
    }
    let named_by: [(&str, &str, Option<Spanned<String>>); 4] = [
        (
            "plane",
            "the plane on a machine of the test world alone",
            named(&alone, project.plane.iter()),
        ),
        (
            "links.between",
            "a link to a machine of the test world alone",
            named(
                &alone,
                project
                    .links
                    .iter()
                    .flat_map(|link| link.between.value.iter()),
            ),
        ),
        (
            "host_keys.machine",
            "a host key recorded of a machine of the test world alone",
            named(&alone, project.host_keys.iter().map(|key| &key.machine)),
        ),
        (
            "administrators.rights.machines",
            "a right held on a machine of the test world alone",
            named(
                &alone,
                project
                    .administrators
                    .iter()
                    .flat_map(|administrator| &administrator.rights)
                    .filter_map(|granted| granted.machines.as_ref())
                    .flat_map(|machines| machines.value.iter()),
            ),
        ),
    ];
    for (field, problem, name) in named_by {
        if let Some(name) = name {
            return Err(rested_on(
                project_path,
                at(&name),
                field,
                problem,
                &name.value,
            ));
        }
    }
    Ok(())
}

/// The first of `names` that is a machine of the test world alone, `alone`.
fn named<'a>(
    alone: &[&str],
    mut names: impl Iterator<Item = &'a Spanned<String>>,
) -> Option<Spanned<String>> {
    names
        .find(|name| alone.contains(&name.value.as_str()))
        .cloned()
}

/// The refusal of `field`, at `location` in `path`, that makes what ships
/// depend on `machine`, of the test world alone.
fn rested_on(
    path: &str,
    location: crate::error::Location,
    field: &str,
    problem: &str,
    machine: &str,
) -> Error {
    refused(
        path,
        location,
        field,
        (
            problem,
            "nothing that ships resting on a machine that is never delivered",
        ),
        format!("{machine:?}, `target: test_world`"),
        &format!(
            "{TEST_WORLD_ALONE}: let a machine of the field do it, or make {machine:?} one \
             (`target: installation` or `vm`)"
        ),
    )
}
