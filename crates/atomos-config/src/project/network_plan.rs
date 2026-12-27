// SPDX-License-Identifier: Apache-2.0

//! The project's network plan, checked across every machine of it (Q-331:
//! guards are checked across the project): what no one machine's file shows
//! wrong, because the other half is in another machine's file or in the
//! project's.
//!
//! - Each network a machine's file says it is on is one the project
//!   declares.
//! - Each network's range is its own, and each subdomain one network's,
//!   and hides no name of the project's.
//! - Each fixed address is one host's on its network -- a machine's, its
//!   provider's, a `WireGuard` peer's -- and none is in the run its provider
//!   hands out.
//! - Each VLAN id is one network's among those the machines of one site are
//!   on: one id is one broadcast domain on a site's switches, and two sites'
//!   wires are apart.
//! - Each network's `WireGuard` tunnel is ended by a machine that provides
//!   the network.
//!
//! And what follows from the plan as a whole: a single machine's address on
//! a network the project provides, where its file writes none, derived from
//! its name among the hosts nobody else holds.
//!
//! A machine's own file is held to the same where it can see both halves,
//! by the coherence checks every assembled machine is put through.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use atomos_yaml::Spanned;

use super::{Attachment, Entry, ImageFile, Instances, Member, Project, ProjectNetwork};
use crate::error::{Anchor, Contradiction, Error, Location};
use crate::schema::networks::{
    Addressing, Fixed, Role, mask, parse_cidr, parse_octets, parse_range,
};
use crate::schema::{Config, NameInUse, at};

/// The project's network each attachment of each machine names, in the
/// order they are written: what every inference of the project from its
/// machines' networks reads.
///
/// # Errors
///
/// Every attachment that names a network the project does not declare,
/// each at the line of the machine's file that names it, with the
/// project's network nearest the name as the mend.
pub(super) fn declared_networks<'p>(
    project: &'p Project,
    machines: &[(&Entry, String, ImageFile)],
) -> Result<Vec<Vec<&'p ProjectNetwork>>, Error> {
    let mut declared = Vec::with_capacity(machines.len());
    let mut refusals = Vec::new();
    // A line refused once: the members of a pair are read from one file.
    let mut said = BTreeSet::new();
    for (_, path, machine) in machines {
        let mut found = Vec::with_capacity(machine.networks.len());
        for attachment in &machine.networks {
            match project.network(&attachment.network.value) {
                Some(network) => found.push(network),
                None if said.insert((path, attachment.network.defined)) => {
                    refusals.push(undeclared(project, path, attachment));
                }
                None => {}
            }
        }
        declared.push(found);
    }
    Error::every(refusals).map_or(Ok(declared), Err)
}

/// The refusal of `attachment`, which names a network the project does not
/// declare: at its line, the project's networks offered, the nearest as the
/// mend.
fn undeclared(project: &Project, path: &str, attachment: &Attachment) -> Error {
    let known: Vec<&str> = project
        .networks
        .iter()
        .map(|network| network.name.value.as_str())
        .collect();
    let near = atomos_yaml::near::nearest(&attachment.network.value, known.iter().copied());
    let remedy = if near.is_empty() {
        "declare the network once, in the project, and say here that the machine is on it"
            .to_owned()
    } else {
        format!(
            "did you mean {}? A network is declared once, in the project, and a machine says \
             here that it is on it",
            atomos_yaml::near::either(&near)
        )
    };
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(&attachment.network),
        field: "networks.network".to_owned(),
        problem: "a network the project does not declare".to_owned(),
        expected: format!("one of the project's networks: {}", known.join(", ")),
        found: format!("{:?}", attachment.network.value),
        remedy,
    }
    .at()
}

/// Two of the project's networks whose ranges share an address: one holds
/// the other, or they are one.
///
/// # Errors
///
/// [`Error::Contradiction`] naming both ranges' lines.
pub(super) fn ranges_apart(project: &Project, path: &str) -> Result<(), Error> {
    let ranges: Vec<(&ProjectNetwork, &Spanned<String>, u32, u32)> = project
        .networks
        .iter()
        .filter_map(|network| {
            let range = network.range.as_ref()?;
            let (octets, prefix) = parse_cidr(&range.value)?;
            Some((network, range, u32::from_be_bytes(octets), mask(prefix)))
        })
        .collect();
    for (index, &(network, range, base, width)) in ranges.iter().enumerate() {
        // Compared under the wider of the two masks: the narrower would miss
        // a range inside a larger one.
        let Some(&(other, theirs, ..)) =
            ranges[..index].iter().find(|&&(_, _, other, other_width)| {
                base & width.min(other_width) == other & width.min(other_width)
            })
        else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the networks {:?} and {:?} cover the same addresses",
                other.name.value, network.name.value
            ),
            primary: Anchor {
                file: None,
                location: at(range),
                field: "networks.range".to_owned(),
                note: format!("{:?} is {}", network.name.value, range.value),
            },
            related: vec![Anchor {
                file: None,
                location: at(theirs),
                field: "networks.range".to_owned(),
                note: format!("and {:?} is {}", other.name.value, theirs.value),
            }],
            remedy: "an address in the overlap is both networks': a route, a link between two \
                     sites or a peer's tunnel carries it to one of them, by the order of the \
                     routes rather than by this file -- give each network a range of its own, \
                     and two sites each their own"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Two of the project's networks under one subdomain: a name below the
/// domain is one network's. A network whose provider hands addresses out
/// and that declares no subdomain is under its name (decision 0076).
///
/// # Errors
///
/// [`Error::Contradiction`] naming both subdomains' lines.
pub(super) fn subdomains_apart(project: &Project, path: &str) -> Result<(), Error> {
    for (index, network) in project.networks.iter().enumerate() {
        let Some(subdomain) = network.own_subdomain() else {
            continue;
        };
        let Some((other, theirs)) = project.networks[..index].iter().find_map(|other| {
            let theirs = other
                .own_subdomain()
                .filter(|theirs| theirs.value == subdomain.value)?;
            Some((other, theirs))
        }) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "two networks answer under {:?}: {:?} and {:?}",
                subdomain.value, other.name.value, network.name.value
            ),
            primary: Anchor {
                file: None,
                location: at(subdomain),
                field: network.own_subdomain_field().to_owned(),
                note: format!("on {:?}", network.name.value),
            },
            related: vec![Anchor {
                file: None,
                location: at(theirs),
                field: other.own_subdomain_field().to_owned(),
                note: format!("and on {:?}", other.name.value),
            }],
            remedy: "a name below the domain resolves to one network; under two, it resolves to \
                     whichever provider answered first -- a network that hands addresses out \
                     and declares no subdomain answers under its name: give each network a \
                     subdomain of its own"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// No network's own subdomain hides a name of the project's (decision 0076):
/// a single machine's name under the domain, or a name any machine serves or
/// reaches ([`Config::names_in_use`]) -- whichever machine runs the network,
/// as a name hidden by one network's resolver is hidden from every client
/// of it. A machine's own name there is the zone's to answer on a network
/// it is named on: one it provides, or takes its address on by DHCP.
///
/// # Errors
///
/// [`Error::Contradiction`] at the subdomain's line, naming the name's, each
/// in its file.
pub(super) fn subdomains_hide_no_name(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, Config)],
) -> Result<(), Error> {
    let Some(domain) = &project.domain else {
        return Ok(());
    };
    let mut named: Vec<NameInUse> = machines
        .iter()
        .filter(|(entry, ..)| entry.instances.value != Instances::Many)
        .map(|(entry, ..)| NameInUse {
            name: format!("{}.{}", entry.name.value, domain.value),
            what: "the name of a machine of the project",
            field: "machines.name",
            at: at(&entry.name),
            served: true,
        })
        .collect();
    // A pair's own name, which its virtual addresses answer to: once, at
    // its entry.
    for (entry, ..) in machines {
        if let Some(membership) = entry
            .pair
            .as_ref()
            .filter(|membership| membership.member == super::Member::A)
        {
            named.push(NameInUse {
                name: format!("{}.{}", membership.pair.value, domain.value),
                what: "the name of a router pair of the project",
                field: "machines.name",
                at: at(&membership.pair),
                served: true,
            });
        }
    }
    for network in &project.networks {
        let on = network.name.value.as_str();
        let Some(own) = network.own_subdomain() else {
            continue;
        };
        if !machines.iter().any(|(.., config)| {
            config
                .networks
                .iter()
                .any(|attached| attached.name.value == on && attached.role.value == Role::Provider)
        }) {
            continue;
        }
        let zone = format!("{}.{}", own.value, domain.value);
        let subdomain = (on, own, network.own_subdomain_field());
        if let Some(hidden) = named.iter().find(|named| named.hidden_by(&zone, None)) {
            return Err(crate::coherence::a_subdomain_hides(
                project_path,
                subdomain,
                &zone,
                hidden,
                (None, hidden.field.to_owned()),
            ));
        }
        for (_, path, config) in machines {
            let answered = config
                .networks
                .iter()
                .any(|attached| {
                    attached.name.value == on
                        && (attached.role.value == Role::Provider
                            || attached.address.value == Addressing::Dhcp)
                })
                .then(|| format!("{}.{zone}", config.host_name()));
            let Some(hidden) = config
                .names_in_use(Some(&domain.value))
                .into_iter()
                .find(|used| used.hidden_by(&zone, answered.as_deref()))
            else {
                continue;
            };
            // A line the project gave the machine is the project file's,
            // under the field written there.
            let (file, field) = config
                .from_the_project
                .iter()
                .find(|owned| owned.at == hidden.at && hidden.field.starts_with(owned.field))
                .map_or((path.as_str(), hidden.field.to_owned()), |owned| {
                    (
                        project_path,
                        format!("{}{}", owned.written, &hidden.field[owned.field.len()..]),
                    )
                });
            return Err(crate::coherence::a_subdomain_hides(
                project_path,
                subdomain,
                &zone,
                &hidden,
                (of_its_file(file, project_path), field),
            ));
        }
    }
    Ok(())
}

/// A network with a `WireGuard` tunnel that no machine of the project
/// provides: a tunnel's end is its network's provider, and a tunnel nobody
/// ends is peers that reach nothing -- and whose fields nothing checks,
/// as a peer is held to its network inside the configuration of the machine
/// that ends it (CONTRIBUTING 11b: a field that does nothing is a field
/// somebody believes in).
///
/// # Errors
///
/// [`Error::Contradiction`] at the network's `wireguard` line,
/// naming its `name` line.
pub(super) fn tunnels_ended(
    project: &Project,
    project_path: &str,
    machines: &[(&str, &ImageFile)],
) -> Result<(), Error> {
    for network in &project.networks {
        let Some(tunnelled) = &network.wireguard else {
            continue;
        };
        let name = network.name.value.as_str();
        if machines.iter().any(|(_, machine)| {
            attachment_on(machine, name).is_some_and(|(_, attachment)| attachment.provides())
        }) {
            continue;
        }
        return Err(Contradiction {
            path: project_path.to_owned(),
            problem: format!(
                "{name:?} has a tunnel that no machine ends: no machine of the project \
                 provides it"
            ),
            primary: Anchor {
                file: None,
                location: at(tunnelled),
                field: "networks.wireguard".to_owned(),
                note: format!("its peers join {name:?} through it, at the network's provider"),
            },
            related: vec![Anchor {
                file: None,
                location: at(&network.name),
                field: "networks.name".to_owned(),
                note: "which no machine's file says `role: provider` on".to_owned(),
            }],
            remedy: "the network's end is the machine that provides it: give it one -- `role: \
                     provider` on this network in that machine's file -- or take `wireguard` out"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A single machine's address on a network its project provides, derived
/// from its name where its file writes none (projects.md, Addresses): never
/// in a file, told as the project's machines are assembled, and said among
/// the machine's decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressFromName {
    /// The machine that provides the network, whose resolver answers the
    /// name with the address.
    pub provider: String,
    /// The host its name leads to, where another holds it and the machine
    /// took the next free one.
    pub moved_past: Option<HeldBefore>,
}

/// The host a machine's name leads to, held by another before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBefore {
    /// The host, without a prefix length.
    pub address: String,
    /// Whose it is, as a reader is told: `the address the machine files
    /// writes`.
    pub by: String,
}

/// One machine's address derived from its name, on one of its attachments.
pub(super) struct FromAName {
    /// Which of the machine's attachments, in its file's order.
    pub(super) attachment: usize,
    /// The address with the range's prefix length, said at the machine's
    /// entry in the project file, whose name it is derived from.
    pub(super) address: Spanned<Addressing>,
    /// What the machine's decisions say of it.
    pub(super) told: AddressFromName,
}

/// The hosts of a range a name may lead to: every host of it but those in
/// the run its provider hands out, counted in order.
struct Hosts {
    /// The range's first host, the one after its own address.
    first: u32,
    /// How many hosts there are outside the run.
    count: u32,
    /// The run handed out, first and last, inside the range's hosts as the
    /// project's own check holds it.
    run: Option<(u32, u32)>,
}

impl Hosts {
    /// The hosts of a range, a /30 at the most as the project's check holds
    /// it, outside `run`.
    fn of((octets, length): ([u8; 4], u8), run: Option<(u32, u32)>) -> Self {
        let base = u32::from_be_bytes(octets) & mask(length);
        // Neither the range's own address nor its broadcast address.
        let all = (!mask(length)).saturating_sub(1);
        let handed = run.map_or(0, |(start, end)| end.saturating_sub(start) + 1);
        Self {
            first: base + 1,
            count: all.saturating_sub(handed),
            run,
        }
    }

    /// The host counted `index` from the first, past the run.
    fn nth(&self, index: u32) -> u32 {
        let host = self.first + index;
        match self.run {
            Some((start, end)) if host >= start => host + (end - start + 1),
            _ => host,
        }
    }

    /// The host `name` leads to -- the first eight bytes of its SHA-256 taken
    /// modulo the count, as an account's id is (Q-125) -- and the first one
    /// from there on, round to the first again, that nobody in `taken`
    /// holds; none where every one is held.
    fn for_name(&self, name: &str, taken: &BTreeMap<u32, String>) -> Option<(u32, u32)> {
        let led = (self.count > 0).then(|| crate::accounts::derived(name, 0..self.count))?;
        let host = (led..self.count)
            .chain(0..led)
            .map(|index| self.nth(index))
            .find(|host| !taken.contains_key(host))?;
        Some((self.nth(led), host))
    }
}

/// Every single machine's address on a network the project provides where
/// its file writes none: derived from its name, among the hosts of the
/// network's range outside the run its provider hands out, past every host
/// held already -- its provider's, a fixed address another machine writes, a
/// `WireGuard` peer's, and one derived from a name before it. The names are
/// taken in their order, never the files': of two that lead to one host, the
/// one that sorts first holds it, and the other takes the next free one, and
/// says so. A class is handed its addresses by DHCP, and a network nobody in
/// the project provides is somebody else's to address.
///
/// Each machine's, by its place in `machines`.
///
/// # Errors
///
/// [`Error::Invalid`] for a network with no free host left for a
/// name, said of its range.
pub(super) fn addresses_from_names(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, ImageFile)],
) -> Result<Vec<Vec<FromAName>>, Error> {
    let mut derived: Vec<Vec<FromAName>> = machines.iter().map(|_| Vec::new()).collect();
    for network in &project.networks {
        let on = network.name.value.as_str();
        let Some((range, fixed)) = network
            .range
            .as_ref()
            .and_then(|range| Some((range, range.value.parse::<Fixed>().ok()?)))
        else {
            continue;
        };
        let Some(provider) = machines.iter().find_map(|(entry, _, machine)| {
            attachment_on(machine, on)
                .filter(|(_, attachment)| attachment.provides())
                .map(|_| entry.name.value.host_name())
        }) else {
            continue;
        };
        let hosts = Hosts::of(
            fixed.cidr(),
            network
                .dhcp
                .as_ref()
                .and_then(|run| parse_range(&run.value)),
        );
        let mut taken = held_before_the_names(network, hosts.first, machines);
        let mut named: Vec<(usize, usize, &Entry)> = machines
            .iter()
            .enumerate()
            .filter(|(_, (entry, ..))| entry.instances.value != Instances::Many)
            .filter_map(|(index, (entry, _, machine))| {
                let (there, attachment) = attachment_on(machine, on)?;
                // A member of a pair takes its own address from its name on
                // the networks the pair provides too: what is written, or
                // derived, for the provider there is the pair's virtual one.
                let own = if entry.pair.is_some() {
                    attachment.provides() || attachment.address.is_none()
                } else {
                    !attachment.provides() && attachment.address.is_none()
                };
                (own && attachment.pppoe.is_none()).then_some((index, there, *entry))
            })
            .collect();
        // The machines of the field before those of the test world alone
        // (decision 0277 §5): what a machine that ships is derived is the
        // same with them or without them.
        let of_the_test_world = |index: usize| {
            machines[index]
                .2
                .target
                .as_ref()
                .is_some_and(|target| !target.value.delivered())
        };
        named.sort_by(|(one_index, _, one), (other_index, _, other)| {
            (of_the_test_world(*one_index), &one.name.value)
                .cmp(&(of_the_test_world(*other_index), &other.name.value))
        });
        for (index, there, entry) in named {
            let name = entry.name.value.host_name();
            let Some((led, host)) = hosts.for_name(name, &taken) else {
                return Err(super::refused(
                    project_path,
                    at(range),
                    "networks.range",
                    (
                        &format!("no host of {on:?} left for {name}'s address"),
                        "a host of the range, outside the run handed out, that nobody holds",
                    ),
                    format!(
                        "every host of {} outside the run held, and {name} writing no address \
                         on it",
                        range.value
                    ),
                    "a single machine's address is derived from its name among the hosts \
                     nobody holds: give the network a wider range or a shorter `dhcp` run, or \
                     write the machine's address, or `address: dhcp`",
                ));
            };
            let moved_past = taken.get(&led).map(|by| HeldBefore {
                address: Ipv4Addr::from(led).to_string(),
                by: by.clone(),
            });
            taken.insert(
                host,
                format!("the address derived from the name {name}, which sorts first"),
            );
            derived[index].push(FromAName {
                attachment: there,
                address: Spanned::new(
                    Addressing::Fixed(fixed.with_host(Ipv4Addr::from(host))),
                    entry.name.defined,
                ),
                told: AddressFromName {
                    provider: provider.to_owned(),
                    moved_past,
                },
            });
        }
    }
    Ok(derived)
}

/// Each machine that asks for its address on a network the project
/// provides, and whose provider hands none out: a class, which is told its
/// addresses, or `address: dhcp` -- where the project gives the network no
/// `dhcp` run, nobody answers, and the machine has no address there. Asked
/// where the provider is among `machines`; a network somebody else runs
/// hands out what it does.
///
/// # Errors
///
/// [`Error::Invalid`] at the machine's attachment.
pub(super) fn handed_where_handed_out(
    project: &Project,
    machines: &[(&Entry, String, ImageFile)],
) -> Result<(), Error> {
    for network in project
        .networks
        .iter()
        .filter(|network| network.dhcp.is_none())
    {
        let on = network.name.value.as_str();
        let Some(provider) = machines.iter().find_map(|(entry, _, machine)| {
            attachment_on(machine, on)
                .filter(|(_, attachment)| attachment.provides())
                .map(|_| entry.name.value.host_name())
        }) else {
            continue;
        };
        for (entry, path, machine) in machines {
            let Some((_, attachment)) = attachment_on(machine, on) else {
                continue;
            };
            if attachment.provides() || attachment.pppoe.is_some() {
                continue;
            }
            let (location, field) = match &attachment.address {
                Some(written) if written.value == "dhcp" => (at(written), "networks.address"),
                None if entry.instances.value == Instances::Many => {
                    (at(&attachment.network), "networks.network")
                }
                _ => continue,
            };
            return Err(super::refused(
                path,
                location,
                field,
                (
                    "an address asked of a network that hands none out",
                    "a network whose provider hands out addresses, a `dhcp` run in the project",
                ),
                format!("{on:?}, which {provider} provides and the project gives no `dhcp` run"),
                "give the network a `dhcp` run in the project, which its provider then hands \
                 out of; a single machine may instead write its address, or none and be given \
                 one by its name",
            ));
        }
    }
    Ok(())
}

/// Every host of `network` held before a name leads anywhere, and whose it
/// is, as a reader is told: each machine's own on it -- its provider's the
/// range's first host, `first`, unless written -- and each peer's of its
/// tunnel.
fn held_before_the_names(
    network: &ProjectNetwork,
    first: u32,
    machines: &[(&Entry, String, ImageFile)],
) -> BTreeMap<u32, String> {
    let mut taken: BTreeMap<u32, String> = BTreeMap::new();
    for (entry, _, machine) in machines {
        let Some((_, attachment)) = attachment_on(machine, &network.name.value) else {
            continue;
        };
        let name = &entry.name.value;
        let runs = attachment.provides();
        let host = match &attachment.address {
            Some(written) => parse_octets(&written.value).map(u32::from_be_bytes),
            None => runs.then_some(first),
        };
        if let Some(host) = host {
            taken.entry(host).or_insert_with(|| {
                if runs {
                    format!("the provider {name}'s address")
                } else {
                    format!("the address the machine {name} writes")
                }
            });
        }
    }
    for peer in network
        .wireguard
        .iter()
        .flat_map(|tunnelled| &tunnelled.value.peers.value)
    {
        if let Some(octets) = parse_octets(&peer.address.value) {
            taken
                .entry(u32::from_be_bytes(octets))
                .or_insert_with(|| format!("the WireGuard peer {}'s address", peer.name.value));
        }
    }
    taken
}

/// A machine's attachment to `network`, as its file writes it, and which of
/// its attachments that is.
fn attachment_on<'a>(machine: &'a ImageFile, network: &str) -> Option<(usize, &'a Attachment)> {
    machine
        .networks
        .iter()
        .enumerate()
        .find(|(_, attachment)| attachment.network.value == network)
}

/// Who holds a fixed address on a network.
#[derive(Debug, Clone, Copy)]
enum Holder<'a> {
    /// A machine, at the address its file writes.
    Machine { name: &'a str, provides: bool },
    /// The network's provider, at its range's first host, which its file
    /// does not write.
    Derived { name: &'a str },
    /// A `WireGuard` peer of the network, which the project declares.
    Peer { name: &'a str },
    /// A router pair's virtual address on a network it provides (decision
    /// 0128): written by its file, or its range's first host.
    Pair { name: &'a str, written: bool },
}

/// A fixed address on a network, its holder, and the line it is written at.
struct Held<'a> {
    network: &'a str,
    host: u32,
    holder: Holder<'a>,
    file: &'a str,
    at: Location,
}

impl Held<'_> {
    /// The holder, in a sentence.
    fn who(&self) -> String {
        match self.holder {
            Holder::Machine {
                name,
                provides: true,
            }
            | Holder::Derived { name } => format!("the provider {name}"),
            Holder::Machine { name, .. } => format!("the machine {name}"),
            Holder::Peer { name } => format!("the WireGuard peer {name}"),
            Holder::Pair { name, .. } => format!("the router pair {name}"),
        }
    }

    /// Its line, said beside one in `primary`: of its own file where that is
    /// another.
    fn anchor(&self, primary: &str) -> Anchor {
        let network = self.network;
        let (field, note) = match self.holder {
            Holder::Machine {
                name,
                provides: true,
            } => (
                "networks.address",
                format!("{name} provides {network:?} at it"),
            ),
            Holder::Machine { name, .. } => (
                "networks.address",
                format!("{name}'s address on {network:?}"),
            ),
            Holder::Derived { name } => (
                "networks.range",
                format!(
                    "its first host is {name}'s address: {name} provides {network:?} and writes \
                     none"
                ),
            ),
            Holder::Peer { name } => (
                "networks.wireguard.peers.address",
                format!("{name} sends from it through the tunnel"),
            ),
            Holder::Pair { name, written } => (
                if written {
                    "networks.address"
                } else {
                    "networks.range"
                },
                format!("the virtual address the router pair {name} provides {network:?} at"),
            ),
        };
        Anchor {
            file: of_its_file(self.file, primary),
            location: self.at,
            field: field.to_owned(),
            note,
        }
    }
}

/// The file a place is in, as a contradiction of `primary` names it: none
/// where it is `primary` itself.
fn of_its_file(file: &str, primary: &str) -> Option<String> {
    (file != primary).then(|| file.to_owned())
}

/// Every fixed address on the project's networks: each `WireGuard` peer's,
/// as the project declares it, then each machine's, as assembled -- a
/// provider's that its file does not write said of the range it is derived
/// from.
fn held<'a>(project_path: &'a str, machines: &'a [(&Entry, String, Config)]) -> Vec<Held<'a>> {
    // The peers of each tunnel a machine ends, which its own check has held
    // to be addresses: selected here rather than guarded in the loop, which
    // would be a branch nothing reaches.
    let mut held: Vec<Held<'a>> = machines
        .iter()
        .flat_map(|(_, _, config)| &config.wireguard)
        .flat_map(|access| {
            access.peers.value.iter().filter_map(move |peer| {
                Some(Held {
                    network: &access.network.value,
                    host: u32::from_be_bytes(parse_octets(&peer.address.value)?),
                    holder: Holder::Peer {
                        name: &peer.name.value,
                    },
                    file: project_path,
                    at: at(&peer.address),
                })
            })
        })
        .collect();
    for (_, path, config) in machines {
        let name = config.name.value.host_name();
        for network in &config.networks {
            let Some((octets, _)) = network.address.value.fixed().map(Fixed::cidr) else {
                continue;
            };
            // An address its file does not write is the project file's: a
            // provider's, of the range; a single machine's, of its name.
            let derived = config.from_the_project.iter().find(|owned| {
                owned.field == "networks.address" && owned.at == at(&network.address)
            });
            let file = derived.map_or(path.as_str(), |_| project_path);
            let holder = match derived {
                Some(owned) if owned.written == "networks.range" => Holder::Derived { name },
                _ => Holder::Machine {
                    name,
                    provides: network.role.value == Role::Provider,
                },
            };
            held.push(Held {
                network: &network.name.value,
                host: u32::from_be_bytes(octets),
                holder,
                file,
                at: at(&network.address),
            });
        }
        // A pair's virtual address, once: of its first member, whose file is
        // the pair's.
        if let Some(pair) = config.pair.as_ref().filter(|pair| pair.member == Member::A) {
            held.extend(pair.networks.iter().filter_map(|shared| {
                parse_octets(&shared.address).map(|octets| Held {
                    network: &shared.network,
                    host: u32::from_be_bytes(octets),
                    holder: Holder::Pair {
                        name: &pair.name,
                        written: shared.written,
                    },
                    file: if shared.written {
                        path.as_str()
                    } else {
                        project_path
                    },
                    at: shared.at,
                })
            }));
        }
    }
    held
}

/// Each fixed address on a network one host's -- two machines', a
/// machine's and its provider's, a machine's and a `WireGuard` peer's --
/// and none in the run of addresses the network's provider hands out.
///
/// # Errors
///
/// [`Error::Contradiction`] naming both lines, each in its file.
pub(super) fn addresses_held_once(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, Config)],
) -> Result<(), Error> {
    let held = held(project_path, machines);
    for (index, here) in held.iter().enumerate() {
        let address = Ipv4Addr::from(here.host);
        let network = here.network;
        if let Some(run) = project
            .network(network)
            .and_then(|declared| declared.dhcp.as_ref())
            && parse_range(&run.value)
                .is_some_and(|(first, last)| (first..=last).contains(&here.host))
        {
            return Err(Contradiction {
                path: here.file.to_owned(),
                problem: format!(
                    "{} holds {address} on {network:?}, in the run of addresses its provider \
                     hands out",
                    here.who()
                ),
                primary: here.anchor(here.file),
                related: vec![Anchor {
                    file: of_its_file(project_path, here.file),
                    location: at(run),
                    field: "networks.dhcp".to_owned(),
                    note: format!("hands out {}", run.value),
                }],
                remedy: format!(
                    "the provider would hand {address} to another host while {} holds it: write \
                     an address outside {}, or shorten the run",
                    here.who(),
                    run.value
                ),
            }
            .at());
        }
        let Some(there) = held[..index]
            .iter()
            .find(|there| there.network == network && there.host == here.host)
        else {
            continue;
        };
        let provider = |holder: Holder| {
            matches!(
                holder,
                Holder::Derived { .. }
                    | Holder::Machine { provides: true, .. }
                    | Holder::Pair { .. }
            )
        };
        let remedy = if matches!(here.holder, Holder::Peer { .. })
            || matches!(there.holder, Holder::Peer { .. })
        {
            "a peer sends from its address through the tunnel, and a host at the same address \
             on the wire takes its replies: give one of the two an address of its own, outside \
             the run the provider hands out"
        } else if provider(here.holder) || provider(there.holder) {
            "the provider's address -- its range's first host unless its file writes one -- is \
             the gateway, resolver and clock every client on the network is told: give the \
             other machine an address of its own, or `address: dhcp`"
        } else {
            "two hosts at one address answer for it in turn, and each loses its connections to \
             the other: give one of the two machines an address of its own, or `address: dhcp`"
        };
        return Err(Contradiction {
            path: here.file.to_owned(),
            problem: format!(
                "{address} is the address of two hosts on {network:?}: {} and {}",
                there.who(),
                here.who()
            ),
            primary: here.anchor(here.file),
            related: vec![there.anchor(here.file)],
            remedy: remedy.to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Each VLAN id one network's among those the machines of one site are on:
/// a site's switches carry two networks on one id as one broadcast domain.
/// Two sites' wires are apart, and each may use an id the other does -- two
/// lines of a provider that asks for VLAN 7. A machine without a site is at
/// the project's one.
///
/// # Errors
///
/// [`Error::Contradiction`] naming both networks' `vlan` lines.
pub(super) fn vlans_apart_on_each_site(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, Config)],
) -> Result<(), Error> {
    // Each site's ids: the network on it, a machine of the site on that
    // network, and the line the id is written at.
    let mut seen: BTreeMap<(&str, u16), (&str, &str, Location)> = BTreeMap::new();
    for (entry, _, config) in machines {
        // Every machine is at a site once its choices are settled.
        let site = project
            .site_of(project_path, entry)?
            .map_or("", |site| site.name.value.as_str());
        let machine = config.name.value.host_name();
        for network in &config.networks {
            let Some(vlan) = &network.vlan else {
                continue;
            };
            let name = network.name.value.as_str();
            let Some(&(other, theirs, there)) = seen.get(&(site, vlan.value)) else {
                seen.insert((site, vlan.value), (name, machine, at(vlan)));
                continue;
            };
            if other == name {
                continue;
            }
            return Err(Contradiction {
                path: project_path.to_owned(),
                problem: format!(
                    "VLAN {} is two networks' at the site {site}: {other:?} and {name:?}",
                    vlan.value
                ),
                primary: Anchor {
                    file: None,
                    location: at(vlan),
                    field: "networks.vlan".to_owned(),
                    note: format!("on {name:?}, which {machine} is on"),
                },
                related: vec![Anchor {
                    file: None,
                    location: there,
                    field: "networks.vlan".to_owned(),
                    note: format!("and on {other:?}, which {theirs} is on"),
                }],
                remedy: "one VLAN id is one broadcast domain on a site's switches: they would \
                         carry both networks as one, and the firewall between them would not \
                         exist -- give one of the two another id. Two sites' wires are apart, \
                         and each may use an id the other does"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}
