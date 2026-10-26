// SPDX-License-Identifier: Apache-2.0

//! What one machine of a project is told of the others (round 15, the
//! project's derivation): the machine that runs a network answers, on it, the
//! names of the other machines on it and of the sites they serve to it.
//!
//! Nobody writes it. A machine says what it is on a network and what it
//! serves to which; the provider's resolver is the one place a client asks,
//! so it is told -- and a name that two machines would both answer to is
//! refused here, naming both, rather than answered with whichever came last.

use std::collections::BTreeMap;

use super::{Entry, Instances};
use crate::error::{Anchor, ConfigError, Contradiction, Location};
use crate::schema::{Config, Role, at};

/// A machine of the project on a network this machine runs, as its resolver
/// answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    /// Its host name.
    pub name: String,
    /// Its address on the network, without its prefix length; none where it
    /// takes one by DHCP, and its name is then the lease's.
    pub address: Option<String>,
    /// The sites it serves to the network, by name: `wiki` is answered as
    /// `wiki.<domain>`.
    pub sites: Vec<String>,
    /// Where it is entered in the project file: what the names it is
    /// answered by are derived from.
    pub entered: Location,
}

impl Neighbour {
    /// Its address on the network, where it has one of its own.
    #[must_use]
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }
}

/// One name a provider answers on a network, and whose it is: the machine,
/// and the line that made it a name there -- in which file.
struct Claimed<'a> {
    machine: &'a str,
    file: &'a str,
    location: Location,
    field: String,
}

/// Each machine that runs a network told of the others on it: their names,
/// their addresses there and the sites they serve to it.
///
/// A class is not among them: its devices are told apart by the installer,
/// and a name that is any number of machines is no name to answer.
///
/// # Errors
///
/// [`ConfigError::Contradiction`] where one network would answer one name
/// for two things -- two machines' sites of one name, or a site called as a
/// machine is.
pub(super) fn introduce(
    project_path: &str,
    machines: &mut [(&Entry, String, Config)],
) -> Result<(), ConfigError> {
    let mut told: Vec<(usize, usize, Vec<Neighbour>)> = Vec::new();
    for (index, (_, _, provider)) in machines.iter().enumerate() {
        for (attached, network) in provider.networks.iter().enumerate() {
            if network.role.value != Role::Provider {
                continue;
            }
            let on = network.name.value.as_str();
            let neighbours: Vec<Neighbour> = machines
                .iter()
                .enumerate()
                .filter(|(other, (entry, _, _))| {
                    *other != index && entry.instances.value == Instances::One
                })
                .filter_map(|(_, (entry, _, machine))| neighbour(entry, machine, on))
                .collect();
            answered_once(project_path, machines, index, on)?;
            if !neighbours.is_empty() {
                told.push((index, attached, neighbours));
            }
        }
    }
    for (index, attached, neighbours) in told {
        machines[index].2.networks[attached].neighbours = neighbours;
    }
    Ok(())
}

/// `machine` as the provider of `network` answers it, where it is on it.
fn neighbour(entry: &Entry, machine: &Config, network: &str) -> Option<Neighbour> {
    let attachment = machine
        .networks
        .iter()
        .find(|attachment| attachment.name.value == network)?;
    let address = match attachment.address.value.as_str() {
        "dhcp" | "pppoe" => None,
        written => Some(written.split('/').next().unwrap_or(written).to_owned()),
    };
    Some(Neighbour {
        name: machine.hostname_or_default().to_owned(),
        address,
        sites: sites(machine, network)
            .map(|(name, ..)| name.to_owned())
            .collect(),
        entered: at(&entry.name),
    })
}

/// The sites `machine` serves to `network`, each with where it is named and
/// the field it is named in.
fn sites<'a>(
    machine: &'a Config,
    network: &'a str,
) -> impl Iterator<Item = (&'a str, Location, String)> {
    machine
        .served()
        .into_iter()
        .filter(move |served| {
            machine.domain.is_some()
                && served.site()
                && served
                    .reachable_from
                    .iter()
                    .any(|reaching| reaching.value == network)
        })
        .map(|served| {
            (
                served.name.value.as_str(),
                at(served.name),
                served.field("name"),
            )
        })
}

/// Every name the provider of `network` -- the machine at `index` -- answers
/// there, each once: the machines on it and the sites they serve to it.
fn answered_once(
    project_path: &str,
    machines: &[(&Entry, String, Config)],
    index: usize,
    network: &str,
) -> Result<(), ConfigError> {
    let mut answered: BTreeMap<&str, Claimed<'_>> = BTreeMap::new();
    for (other, (entry, path, machine)) in machines.iter().enumerate() {
        let on_it = machine
            .networks
            .iter()
            .any(|attachment| attachment.name.value == network);
        if !on_it || (other != index && entry.instances.value == Instances::Many) {
            continue;
        }
        let name = machine.name.value.as_str();
        let host = (
            machine.hostname_or_default(),
            Claimed {
                machine: name,
                file: project_path,
                location: at(&entry.name),
                field: "machines.name".to_owned(),
            },
        );
        let served = sites(machine, network).map(|(site, location, field)| {
            (
                site,
                Claimed {
                    machine: name,
                    file: path,
                    location,
                    field,
                },
            )
        });
        for (said, claimed) in std::iter::once(host).chain(served) {
            if let Some(first) = answered.get(said) {
                return Err(twice(network, said, first, &claimed));
            }
            answered.insert(said, claimed);
        }
    }
    Ok(())
}

/// One name, answered on one network for two things.
fn twice(network: &str, name: &str, first: &Claimed<'_>, second: &Claimed<'_>) -> ConfigError {
    Contradiction {
        path: second.file.to_owned(),
        problem: format!(
            "{network:?} would answer {name:?} for two things: {}'s and {}'s",
            first.machine, second.machine
        ),
        primary: Anchor {
            location: second.location,
            field: second.field.clone(),
            note: format!("{} is called {name:?} here", second.machine),
        },
        related: vec![Anchor {
            location: first.location,
            field: format!("{}: {}", first.file, first.field),
            note: format!("and {} is called so here", first.machine),
        }],
        remedy: "a name on a network is one thing's: its provider answers it with one address \
                 -- call one of them something else"
            .to_owned(),
    }
    .at()
}
