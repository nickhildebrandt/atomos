// SPDX-License-Identifier: Apache-2.0

//! The project's allowances held to the machines they name (decision 0089,
//! as amended 2026-12-25): each held where a resolver asks upstream, and
//! each network it names served by a machine it holds on -- an allowance
//! that lifts nothing refused, since it reads as a protection lifted.

use std::collections::BTreeSet;

use super::{Attachment, Entry, Project, refused};
use crate::error::Error;
use crate::schema::networks::Served;
use crate::schema::{Config, at};

/// Each machine an allowance of the project names one whose resolver asks
/// upstream, where the threat feeds refuse and the allowance lets a name
/// through (decision 0089, as amended 2026-12-25): on a machine that asks
/// nobody upstream -- one that runs no resolver of its own, or answers only
/// the project's names -- nothing is refused, so an allowance that names
/// only it lifts nothing, a line that reads as a protection lifted.
///
/// # Errors
///
/// [`Error::Invalid`] at the first machine so named, in the project file.
pub(super) fn held_by_a_resolver(
    project: &Project,
    project_path: &str,
    assembled: &[(&Entry, String, Config)],
    apart: &BTreeSet<String>,
) -> Result<(), Error> {
    // A machine whose file is refused is told the allowance as a fact of
    // its file's, which stops what is told it ([`super::told::Fact`]).
    for machine in project
        .allowances
        .iter()
        .flat_map(|allowance| &allowance.machines)
        .filter(|machine| !apart.contains(&machine.value))
    {
        let asks_upstream = assembled.iter().any(|(_, _, config)| {
            config.known_as() == machine.value && crate::threats::protected(config)
        });
        if !asks_upstream {
            return Err(refused(
                project_path,
                at(machine),
                "allowances.machines",
                (
                    "a machine whose resolver asks no resolver upstream: no threat feed \
                     refuses a name there, so the allowance lets nothing through on it",
                    "a machine that serves a network and names its resolvers in `dns.upstream`",
                ),
                format!("{:?}", machine.value),
                "name the machine whose resolver the clients ask -- the router of their \
                 network -- or leave `machines` out to let the name through on every \
                 machine that asks upstream",
            ));
        }
    }
    Ok(())
}

/// Each network an allowance of the project names served by a machine
/// the allowance holds on (decision 0089, as amended 2026-12-25): one
/// whose clients no resolver of its machines serves is let through
/// nowhere, a line that reads as a protection lifted and lifts none.
///
/// # Errors
///
/// [`Error::Invalid`] at the first network so named, in the project file.
pub(super) fn reach_their_clients(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, Option<&[Attachment]>)],
) -> Result<(), Error> {
    for allowance in &project.allowances {
        let held_on = |entry: &Entry| {
            allowance.machines.is_empty()
                || allowance
                    .machines
                    .iter()
                    .any(|machine| machine.value == entry.known_as())
        };
        // A network whose `without` leaves its DNS out has its clients ask
        // no resolver of the project's (roadmap M3.172).
        let resolved = |name: &str| {
            !project
                .networks
                .iter()
                .any(|declared| declared.name.value == name && declared.without(Served::Dns))
        };
        if let Some(network) = allowance
            .networks
            .iter()
            .find(|network| !resolved(&network.value))
        {
            return Err(refused(
                project_path,
                at(network),
                "allowances.networks",
                (
                    "a network whose DNS is left out: its clients ask no resolver of the \
                     project's, so none lets the name through for them",
                    "a network whose provider serves its names",
                ),
                format!("{:?}", network.value),
                "take the network out of the allowance, or `dns` out of the network's \
                 `without`; where its clients ask a resolver of somebody else's, the \
                 allowance is theirs to make",
            ));
        }
        let unserved = allowance.networks.iter().find(|network| {
            !machines.iter().any(|(entry, networks)| {
                held_on(entry) && super::network_plan::may_provide(*networks, &network.value)
            })
        });
        if let Some(network) = unserved {
            return Err(refused(
                project_path,
                at(network),
                "allowances.networks",
                (
                    "a network no machine the allowance holds on serves: its clients ask \
                     no resolver it lets the name through on",
                    "a network one of the allowance's machines provides",
                ),
                format!("{:?}", network.value),
                "name the networks whose provider is among the allowance's `machines`, or \
                 name that provider under `machines`; where the network's resolver is \
                 somebody else's, the allowance is theirs to make",
            ));
        }
    }
    Ok(())
}
