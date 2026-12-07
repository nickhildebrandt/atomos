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

/// What every machine of a project trusts of its own (round 15): the internal
/// CA's root, where a machine of the project serves a site with a certificate
/// of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    /// The sites it is trusted for, each with the machine that serves it --
    /// and `clock`, for a machine that serves NTS with a certificate of it.
    pub for_sites: Vec<(String, String)>,
    /// Where the first machine serving one is entered in the project file:
    /// what the trust is derived from.
    pub entered: Location,
    /// The root's certificate as `atomos vault ca` made it, bound by the
    /// command that reads the project from beside it: none where it is not
    /// made yet.
    pub root: Option<String>,
}

/// A site of another machine of the project this machine reaches (round
/// 15, the project's test world, step 4): served with a certificate of the
/// internal CA, and reachable from a network this machine is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    /// Its name: the site's under the instance's domain.
    pub site: String,
    /// The machine that serves it.
    pub machine: String,
    /// Where that machine is entered in the project file: what the claim
    /// is derived from.
    pub entered: Location,
}

/// The machine of a project that runs a network another is on, as that
/// one is told of it (round 15, the project's test world, step 4): which
/// resolver answers its name there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedBy {
    /// Its address on the network, without its prefix length: the resolver
    /// the network's clients are told to ask.
    pub resolver: String,
    /// Where it is entered in the project file: what the claim is derived
    /// from.
    pub entered: Location,
    /// The other networks it runs that this machine is on: told on the first
    /// of them alone, as dnsmasq gives a name to one lease -- the last
    /// asked for -- and answers it with that lease's address, on whichever
    /// of them.
    pub also: Vec<String>,
    /// Its name on the network, where it serves the network NTS (Q-263) and
    /// keeps its own clock from somewhere: the clock this machine asks first
    /// (Q-243), by the name its certificate is for, which its resolver
    /// answers.
    pub clock: Option<String>,
}

impl Trust {
    /// Where the root is put, as Debian's `ca-certificates` takes a local
    /// authority from.
    pub const FILE: &'static str = "/usr/local/share/ca-certificates/atomos-instance.crt";

    /// The bundle every client reads the authorities from, which
    /// `update-ca-certificates` makes.
    pub const BUNDLE: &'static str = "/etc/ssl/certs/ca-certificates.crt";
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
    // Each machine told who names it, at the attachment it is named on.
    let mut named: Vec<(usize, usize, NamedBy)> = Vec::new();
    for (index, (runs, _, provider)) in machines.iter().enumerate() {
        for (attached, network) in provider.networks.iter().enumerate() {
            if network.role.value != Role::Provider {
                continue;
            }
            let on = network.name.value.as_str();
            // Every other machine on it, and whether it is a single one --
            // which the router answers by name; a class's devices it
            // answers by their leases alone.
            let neighbours: Vec<(usize, usize, bool, Neighbour)> = machines
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .filter_map(|(other, (entry, _, machine))| {
                    let single = entry.instances.value == Instances::One;
                    let (there, told) = neighbour(entry, machine, on)?;
                    Some((other, there, single, told))
                })
                .collect();
            answered_once(project_path, machines, index, on)?;
            // Each told in turn who answers its name there -- and keeps its
            // clock, where it serves NTS and has a clock of its own to serve:
            // one that follows nothing is one no client selects.
            let address = &network.address.value;
            let resolver = address.split('/').next().unwrap_or(address);
            let clock = crate::schema::time::served_names(provider)
                .and(crate::expectations::time::reached(provider))
                .and_then(|_| crate::schema::time::served_name(provider, network));
            for (other, there, ..) in &neighbours {
                match named
                    .iter_mut()
                    .find(|(told, _, by)| *told == *other && by.entered == at(&runs.name))
                {
                    Some((_, _, by)) => by.also.push(on.to_owned()),
                    None => named.push((
                        *other,
                        *there,
                        NamedBy {
                            resolver: resolver.to_owned(),
                            entered: at(&runs.name),
                            also: Vec::new(),
                            clock: clock.clone(),
                        },
                    )),
                }
            }
            let neighbours: Vec<Neighbour> = neighbours
                .into_iter()
                .filter(|(_, _, single, _)| *single)
                .map(|(.., told)| told)
                .collect();
            if !neighbours.is_empty() {
                told.push((index, attached, neighbours));
            }
        }
    }
    for (index, attached, neighbours) in told {
        machines[index].2.networks[attached].neighbours = neighbours;
    }
    for (index, attached, runs) in named {
        machines[index].2.networks[attached].named_by = Some(runs);
    }
    ways_out(machines)?;
    trusted(machines);
    reached(machines);
    Ok(())
}

/// Each machine told the sites of the project's other single machines it
/// reaches: of the internal CA, and reachable from a network it is on.
fn reached(machines: &mut [(&Entry, String, Config)]) {
    let mut told: Vec<(usize, Reached)> = Vec::new();
    for (index, (_, _, client)) in machines.iter().enumerate() {
        for (other, (entry, _, server)) in machines.iter().enumerate() {
            if other == index || entry.instances.value != Instances::One {
                continue;
            }
            let Some(domain) = &server.domain else {
                continue;
            };
            for served in server.served() {
                let on_it = served.reachable_from.iter().any(|from| {
                    client
                        .networks
                        .iter()
                        .any(|network| network.name.value == from.value)
                });
                if served.site()
                    && served.certificate() == crate::schema::Certificate::Internal
                    && on_it
                {
                    told.push((
                        index,
                        Reached {
                            site: served.site_name(&domain.value),
                            machine: server.name.value.clone(),
                            entered: at(&entry.name),
                        },
                    ));
                }
            }
        }
    }
    for (index, reached) in told {
        machines[index].2.reaches.push(reached);
    }
}

/// Each machine's way out (Q-272): a public network it is on; else the one
/// network it is on whose provider routes it to a public network -- said of
/// its entry in the project file, as derived. Several, and the machine says
/// which with `way_out`; it says so only there.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for a machine with several ways out that names
/// none, or one that names a way out where there is one to derive.
fn ways_out(machines: &mut [(&Entry, String, Config)]) -> Result<(), ConfigError> {
    let mut derived: Vec<(usize, usize)> = Vec::new();
    for (index, (_, path, machine)) in machines.iter().enumerate() {
        // The networks it is on that its provider routes to a public one of
        // its own -- the provider being another machine of the project.
        let candidates: Vec<usize> = machine
            .networks
            .iter()
            .enumerate()
            .filter(|(_, network)| {
                // One it said is its way out among them: public to it only
                // because it said so.
                network.role.value != Role::Provider
                    && (network.way_out.is_some() || network.marked_public().is_none())
                    && routed_out(machines, &network.name.value)
            })
            .map(|(attached, _)| attached)
            .collect();
        let written = machine
            .networks
            .iter()
            .find(|network| network.way_out.is_some());
        let public = machine
            .networks
            .iter()
            .any(|network| network.way_out.is_none() && network.marked_public().is_some());
        // A way out written beside a public network is two public ones,
        // which each machine's own checks refused before this.
        match (written, public, candidates.as_slice()) {
            (Some(network), _, [only]) => {
                return Err(said_twice(path, network, &machine.networks[*only]));
            }
            (None, false, [only]) => derived.push((index, *only)),
            (None, false, [first, ..]) => {
                let names: Vec<&str> = candidates
                    .iter()
                    .map(|attached| machine.networks[*attached].name.value.as_str())
                    .collect();
                return Err(crate::error::Invalid {
                    path: path.clone(),
                    location: at(&machine.networks[*first].name),
                    field: "networks.way_out".to_owned(),
                    problem: format!(
                        "{} has {} ways out, and says none is its own",
                        machine.name.value,
                        names.len()
                    ),
                    expected: "`way_out: true` on the one it goes out by".to_owned(),
                    found: format!("{} each routed to the internet", names.join(" and ")),
                    remedy: "the project cannot know which a machine's default route is: say \
                             it on that network"
                        .to_owned(),
                }
                .at());
            }
            _ => {}
        }
    }
    for (index, attached) in derived {
        let name = &machines[index].0.name;
        let (entered, public) = (
            at(name),
            serde_saphyr::Spanned::new(true, name.referenced, name.defined),
        );
        let machine = &mut machines[index].2;
        machine.networks[attached].public = Some(public);
        machine.from_the_project.push(super::FromTheProject {
            at: entered,
            field: "networks.public",
            written: "machines.name",
        });
    }
    Ok(())
}

/// Whether the provider of `network` -- a machine of the project -- routes
/// it to a public network of its own.
fn routed_out(machines: &[(&Entry, String, Config)], network: &str) -> bool {
    machines.iter().any(|(_, _, provider)| {
        provider
            .networks
            .iter()
            .any(|own| own.name.value == network && own.role.value == Role::Provider)
            && provider.public_network().is_some_and(|public| {
                provider
                    .firewall
                    .routes
                    .iter()
                    .any(|route| route.from.value == network && route.to.value == public.name.value)
            })
    })
}

/// A way out written where the project already knows it.
fn said_twice(
    path: &str,
    written: &crate::schema::Network,
    known: &crate::schema::Network,
) -> ConfigError {
    crate::error::Invalid {
        path: path.to_owned(),
        location: written.way_out.unwrap_or_else(|| at(&written.name)),
        field: "networks.way_out".to_owned(),
        problem: "a way out the project already knows".to_owned(),
        expected: "no way_out: it is said only where a machine has several".to_owned(),
        found: format!(
            "way_out on {:?}, where {:?} is its one way out",
            written.name.value, known.name.value
        ),
        remedy: "take it out: what is derived is not written".to_owned(),
    }
    .at()
}

/// Every machine told to trust the internal CA's root, where a single machine
/// of the project serves a site with a certificate of it: a class among them,
/// whose devices reach the sites as every machine does.
fn trusted(machines: &mut [(&Entry, String, Config)]) {
    let issuing: Vec<(Location, String, String)> = machines
        .iter()
        .filter(|(entry, _, _)| entry.instances.value == Instances::One)
        .flat_map(|(entry, _, machine)| {
            machine
                .served()
                .into_iter()
                .filter(|served| {
                    served.site() && served.certificate() == crate::schema::Certificate::Internal
                })
                .map(|served| {
                    (
                        at(&entry.name),
                        machine.name.value.clone(),
                        served.name.value.clone(),
                    )
                })
                // And its clock, served over NTS with one (Q-263), which
                // every machine on a network it runs asks first (Q-243).
                .chain(crate::schema::time::served_names(machine).map(|_| {
                    (
                        at(&entry.name),
                        machine.name.value.clone(),
                        "clock".to_owned(),
                    )
                }))
                .collect::<Vec<_>>()
        })
        .collect();
    let Some((entered, ..)) = issuing.first() else {
        return;
    };
    let trust = Trust {
        entered: *entered,
        for_sites: issuing
            .iter()
            .map(|(_, machine, site)| (machine.clone(), site.clone()))
            .collect(),
        root: None,
    };
    for (_, _, machine) in machines.iter_mut() {
        machine.trust = Some(trust.clone());
    }
}

/// `machine` as the provider of `network` answers it, where it is on it:
/// which of its attachments that is, and what the provider is told.
fn neighbour(entry: &Entry, machine: &Config, network: &str) -> Option<(usize, Neighbour)> {
    let (there, attachment) = machine
        .networks
        .iter()
        .enumerate()
        .find(|(_, attachment)| attachment.name.value == network)?;
    let address = match attachment.address.value.as_str() {
        "dhcp" | "pppoe" => None,
        written => Some(written.split('/').next().unwrap_or(written).to_owned()),
    };
    Some((
        there,
        Neighbour {
            name: machine.hostname_or_default().to_owned(),
            address,
            sites: sites(machine, network)
                .map(|(name, ..)| name.to_owned())
                .collect(),
            entered: at(&entry.name),
        },
    ))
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
