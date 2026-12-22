// SPDX-License-Identifier: Apache-2.0

//! What one machine of a project is told of the others (round 15, the
//! project's derivation): the machine that runs a network answers, on it, the
//! names of the other machines on it.
//!
//! Nobody writes it. A machine says what it is on a network; the provider's
//! resolver is the one place a client asks, so it is told. A machine's name
//! is its entry's, which the project names once.

use super::{Entry, Instances};
use crate::error::{Error, Location};
use crate::schema::networks::Role;
use crate::schema::{Config, at};

/// A machine of the project on a network this machine runs, as its resolver
/// answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    /// Its host name.
    pub name: String,
    /// Its address on the network, without its prefix length; none where it
    /// takes one by DHCP, and its name is then the lease's.
    pub address: Option<String>,
    /// The hardware address it is on the network by, where its file names
    /// its socket so (Q-119): the one client a lease asking its name is
    /// given it for. None, and no client is (decision 0076).
    pub hardware: Option<String>,
    /// Where it is entered in the project file: what the names it is
    /// answered by are derived from.
    pub entered: Location,
}

/// What every machine of a project trusts of its own (round 15): the internal
/// CA's root, where a machine of the project serves NTS with a certificate of
/// it (Q-263).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    /// The machines whose clock it is trusted for.
    pub for_clocks: Vec<String>,
    /// Whether it is trusted for the project's telemetry receiver, which the
    /// machines ship their journals to (roadmap M7.5, decision 0122): a
    /// receiver the internal CA certifies, as the clock's server is.
    pub for_telemetry: bool,
    /// Where the first machine serving one is entered in the project file:
    /// what the trust is derived from.
    pub entered: Location,
    /// The root's certificate as the build that made it wrote it, bound by the
    /// command that reads the project from beside it: none where it is not
    /// made yet.
    pub root: Option<String>,
}

impl Trust {
    /// Why every machine trusts the root, as a summary says it.
    #[must_use]
    pub fn because(&self) -> String {
        let clocks = (!self.for_clocks.is_empty()).then(|| {
            format!(
                "the clock of {} is served with a certificate of the internal CA, and every \
                 machine of the project may ask it",
                self.for_clocks.join(", ")
            )
        });
        let telemetry = self.for_telemetry.then(|| {
            "the project's telemetry receiver is checked against it by every machine that \
             ships its journal there"
                .to_owned()
        });
        clocks
            .into_iter()
            .chain(telemetry)
            .collect::<Vec<_>>()
            .join("; and ")
    }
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
    /// of them alone, as the service that reads Kea's leases gives a name to
    /// one lease -- the first to ask for it while that lease lasts -- and the
    /// resolver answers it with that lease's address, on whichever of them.
    pub also: Vec<String>,
    /// The domain the names on the network live under, where it hands
    /// addresses out ([`crate::schema::networks::Network::names_domain`]):
    /// what a lease's name is qualified with, the name a class's device
    /// asks for among them (decision 0076). None where it has none.
    pub domain: Option<String>,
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

    /// How many days before the root ends `trust:root_lasts` fails: the day
    /// the issuing machine's keyring begins to say it ends (Q-162), which
    /// `atomos-keyring`'s tests hold to this.
    pub const WARNED_DAYS: i64 = 60;
}

impl Neighbour {
    /// Its address on the network, where it has one of its own.
    #[must_use]
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }
}

/// Each machine that runs a network told of the others on it: their names
/// and their addresses there.
///
/// A class is not among them: its devices are told apart by the installer,
/// and a name that is any number of machines is no name to answer.
///
/// # Errors
///
/// [`Error::Invalid`] for a machine whose way out is not one
/// ([`ways_out`]).
pub(super) fn introduce(machines: &mut [(&Entry, String, Config)]) -> Result<(), Error> {
    let mut told: Vec<(usize, usize, Vec<Neighbour>)> = Vec::new();
    // Each machine told who names it, at the attachment it is named on.
    let mut named: Vec<(usize, usize, NamedBy)> = Vec::new();
    for (index, (runs, _, provider)) in machines.iter().enumerate() {
        // Each network it runs, at the address its resolver answers there:
        // every one has a fixed address by now, as each machine alone was
        // admitted only so (`providers_have_a_fixed_address`).
        for (attached, network, resolver) in
            provider
                .networks
                .iter()
                .enumerate()
                .filter_map(|(attached, network)| {
                    (network.role.value == Role::Provider)
                        .then(|| provider.served_address(network))
                        .flatten()
                        .map(|resolver| (attached, network, resolver))
                })
        {
            let on = network.name.value.as_str();
            // Every other machine on it, and whether it is a single one --
            // which the router answers by name; a class's devices it
            // answers by their leases alone.
            let neighbours: Vec<(usize, usize, bool, Neighbour)> = machines
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .filter_map(|(other, (entry, _, machine))| {
                    let single = entry.instances.value != Instances::Many;
                    let (there, told) = neighbour(entry, machine, on)?;
                    Some((other, there, single, told))
                })
                .collect();
            // Each told in turn who answers its name there -- and keeps its
            // clock, where it serves NTS and has a clock of its own to serve:
            // one that follows nothing is one no client selects.
            let domain = provider
                .domain
                .as_ref()
                .and_then(|instance| network.names_domain(&instance.value));
            let clock = crate::schema::time::served_names(provider)
                .and(crate::schema::time::reached(provider))
                .and_then(|_| crate::schema::time::served_name(provider, network));
            let pair_of = |entry: &Entry| {
                entry
                    .pair
                    .as_ref()
                    .map(|membership| membership.pair.value.clone())
            };
            for (other, there, ..) in &neighbours {
                // A member of the same pair runs the network as this one
                // does: neither is the other's provider.
                if pair_of(runs).is_some() && pair_of(machines[*other].0) == pair_of(runs) {
                    continue;
                }
                match named
                    .iter_mut()
                    .find(|(told, _, by)| *told == *other && by.entered == at(&runs.name))
                {
                    Some((_, _, by)) => by.also.push(on.to_owned()),
                    None => named.push((
                        *other,
                        *there,
                        NamedBy {
                            resolver: resolver.clone(),
                            entered: at(&runs.name),
                            also: Vec::new(),
                            domain: domain.clone(),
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
    Ok(())
}

/// Each machine's way out (Q-272): a network it is on that the internet is
/// behind; else the one network it is on whose provider routes it to one --
/// said of its entry in the project file, as derived, as a network the
/// internet is behind and does not reach into (Q-330). Several, and the
/// machine says which with `way_out`; where there is one, writing it states
/// what is derived (D8), and naming another contradicts it.
///
/// # Errors
///
/// [`Error::Invalid`] for a machine with several ways out that names
/// none, or one that names a way out other than the one there is.
fn ways_out(machines: &mut [(&Entry, String, Config)]) -> Result<(), Error> {
    let mut derived: Vec<(usize, usize)> = Vec::new();
    for (index, (_, path, machine)) in machines.iter().enumerate() {
        // The networks it is on that its provider routes to a way out of its
        // own -- the provider being another machine of the project.
        let candidates: Vec<usize> = machine
            .networks
            .iter()
            .enumerate()
            .filter(|(_, network)| {
                // One it said is its way out among them: the internet behind
                // it only because it said so.
                network.role.value != Role::Provider
                    && (network.way_out.is_some() || network.reaches_internet().is_none())
                    && routed_out(machines, &network.name.value)
            })
            .map(|(attached, _)| attached)
            .collect();
        let written = machine
            .networks
            .iter()
            .find(|network| network.way_out.is_some());
        // A way out written beside a network the internet is behind is a
        // second way out: the machine has its own.
        let own = machine
            .networks
            .iter()
            .find(|network| network.way_out.is_none() && network.reaches_internet().is_some());
        match (written, own, candidates.as_slice()) {
            (Some(network), Some(own), _) => {
                return Err(said_twice(path, network, own));
            }
            // The one there is, written: the derived value stated (D8).
            (Some(network), _, [only])
                if machine.networks[*only].name.value == network.name.value => {}
            (Some(network), _, [only]) => {
                return Err(said_twice(path, network, &machine.networks[*only]));
            }
            (None, None, [only]) => derived.push((index, *only)),
            (None, None, [first, ..]) => {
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
        // A fixed address on it -- from the machine's name -- comes with no
        // router, as one a DHCP server hands out does: the provider is it.
        let network = &machines[index].2.networks[attached];
        let router = (network.written_address() && network.gateway.is_none())
            .then(|| provider_s_address(machines, &network.name.value))
            .flatten();
        let name = &machines[index].0.name;
        let (entered, outbound) = (
            at(name),
            atomos_yaml::Spanned::new(crate::schema::networks::Internet::Outbound, name.defined),
        );
        let gateway = router.map(|router| atomos_yaml::Spanned::new(router, name.defined));
        let machine = &mut machines[index].2;
        machine.networks[attached].internet = Some(outbound);
        if gateway.is_some() {
            machine.networks[attached].gateway = gateway;
        }
        machine.from_the_project.push(super::FromTheProject {
            at: entered,
            field: "networks.internet",
            written: "machines.name",
        });
    }
    Ok(())
}

/// The address the provider of `network` -- a machine of the project -- has
/// on it, without its prefix length.
fn provider_s_address(machines: &[(&Entry, String, Config)], network: &str) -> Option<String> {
    machines.iter().find_map(|(_, _, provider)| {
        provider
            .networks
            .iter()
            .find(|own| own.name.value == network && own.role.value == Role::Provider)
            .and_then(|own| own.address.value.fixed())
            .map(|fixed| fixed.host().to_string())
    })
}

/// Whether the provider of `network` -- a machine of the project -- routes
/// it to a way out of its own, a network the internet is behind.
fn routed_out(machines: &[(&Entry, String, Config)], network: &str) -> bool {
    machines.iter().any(|(_, _, provider)| {
        provider
            .networks
            .iter()
            .any(|own| own.name.value == network && own.role.value == Role::Provider)
            && provider.firewall.routes.iter().any(|route| {
                route.from.value == network
                    && provider.networks.iter().any(|out| {
                        out.name.value == route.to.value && out.reaches_internet().is_some()
                    })
            })
    })
}

/// A way out written on another network than the one the project knows,
/// or beside a network the internet is behind, which is the machine's own.
fn said_twice(
    path: &str,
    written: &crate::schema::networks::Network,
    known: &crate::schema::networks::Network,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: written.way_out.unwrap_or_else(|| at(&written.name)),
        field: "networks.way_out".to_owned(),
        problem: "a way out other than the one the project knows".to_owned(),
        expected: format!(
            "way_out on {:?}, its one way out, or none: it is derived",
            known.name.value
        ),
        found: format!(
            "way_out on {:?}, where {:?} is its one way out",
            written.name.value, known.name.value
        ),
        remedy: "take it out, or move it to the network the machine goes out by: a way out \
                 written states the one the project derives, and never another"
            .to_owned(),
    }
    .at()
}

/// Every machine told to trust the internal CA's root, where a single machine
/// of the project serves NTS with a certificate of it (Q-263) -- which every
/// machine on a network it runs asks first (Q-243): a class among them, whose
/// devices ask it as every machine does -- or where the project names a
/// receiver of its telemetry, which the machines check against it (decision
/// 0122).
fn trusted(machines: &mut [(&Entry, String, Config)]) {
    let issuing: Vec<(Location, String)> = machines
        .iter()
        .filter(|(entry, _, machine)| {
            entry.instances.value != Instances::Many
                && crate::schema::time::served_names(machine).is_some()
        })
        .map(|(entry, _, machine)| (at(&entry.name), machine.name.value.clone()))
        .collect();
    let telemetry = machines
        .iter()
        .find_map(|(_, _, machine)| machine.telemetry.as_ref().map(at));
    let Some(entered) = issuing.first().map(|(entered, _)| *entered).or(telemetry) else {
        return;
    };
    let trust = Trust {
        entered,
        for_clocks: issuing.into_iter().map(|(_, machine)| machine).collect(),
        for_telemetry: telemetry.is_some(),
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
    let address = attachment
        .address
        .value
        .fixed()
        .map(|fixed| fixed.host().to_string());
    Some((
        there,
        Neighbour {
            name: machine.host_name().to_owned(),
            address,
            hardware: attachment.hardware_address().map(str::to_owned),
            entered: at(&entry.name),
        },
    ))
}
