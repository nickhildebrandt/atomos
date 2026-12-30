// SPDX-License-Identifier: Apache-2.0

//! Links between sites (round 15, [Q-274](../../../../docs/QUESTIONS.md)): a
//! `WireGuard` tunnel between two single machines, each the provider of its
//! site's networks and on an exposed network, declared once in the project and
//! carried by both ends.
//!
//! Each end's half is derived as the project is assembled: a tunnel of its
//! own named by the link -- not one of the machine's networks, as nothing is
//! served on it -- the end's address on it, the vault entry its private key
//! is, and its one peer, the other end: the networks it provides, which it
//! may send from, and where it is reached, where it is.

use std::collections::BTreeSet;
use std::ops::{Range, RangeInclusive};

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{Entry, Instances, Project, refused};
use crate::error::{Anchor, Contradiction, Error, Location};
use crate::name::MachineName;
use crate::schema::networks::Role;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use crate::schema::units::{self, NETWORK_NAME};
use crate::schema::{Config, at};

/// The UDP ports a link's port is led to by its name where it writes none
/// ([`Link::led`]): in IANA's dynamic range, where no protocol is
/// registered; above Linux's ephemeral range, 32768 to 60999
/// (`net.ipv4.ip_local_port_range`), so that no socket of the machine is
/// handed one as its source port and holds it when the tunnel starts; and
/// clear of `WireGuard`'s own, 51820 -- an access's where it writes none,
/// and the cluster's pods' tunnel's ([`super::POD_TUNNEL_PORT`]) -- and of
/// the SSDP reflector's ([`crate::openings::REFLECTOR_SEARCH_PORT`]).
pub const LINK_PORTS: RangeInclusive<u16> = 62_000..=u16::MAX;

/// [`LINK_PORTS`], as the numbers [`crate::accounts::derived`] leads a name to.
fn numbers() -> Range<u32> {
    u32::from(*LINK_PORTS.start())..u32::from(*LINK_PORTS.end()) + 1
}

/// The longest name a vault entry may have: each end's key is one.
const ENTRY: usize = 64;

/// One link, as the project declares it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// Its name: the tunnel's interface on both ends, and what the claims
    /// name it by.
    pub name: Spanned<String>,
    /// The two machines it joins.
    pub between: Spanned<Vec<Spanned<String>>>,
    /// The UDP port both ends answer on; the one its name leads to
    /// ([`Link::led`]) unless written.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,
}

impl Link {
    /// The port a link called `name` is led to by its name
    /// ([`LINK_PORTS`]): the one numbering by digest an account's id has
    /// (Q-125), so that no other link added, removed or renamed ever moves
    /// it, and both ends, which atomos writes from the one project, take the
    /// same.
    #[must_use]
    pub fn led(name: &str) -> u16 {
        // In range: `derived` gives a number of `numbers()`, every one a
        // port.
        u16::try_from(crate::accounts::derived(name, numbers())).unwrap_or(*LINK_PORTS.start())
    }

    /// The UDP port both ends answer on: the one written, else the one its
    /// name leads to ([`Link::led`]).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
            .as_ref()
            .map_or_else(|| Self::led(&self.name.value), |port| port.value)
    }

    /// Where the project file says its port: its `port:` where it writes
    /// one, else its name, which leads to it.
    fn port_said(&self) -> (Location, &'static str) {
        self.port
            .as_ref()
            .map_or((at(&self.name), "links.name"), |port| {
                (at(port), "links.port")
            })
    }
}

impl Described for Link {
    const BLOCK: &'static Block = {
        let (name, between, port) = match None::<&Self> {
            Some(Self {
                name,
                between,
                port,
            }) => (Some(name), Some(between), Some(port)),
            None => (None, None, None),
        };
        &Block {
            name: "Link",
            help: "One link, as the project declares it.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the link's own name, its interface's"),
                    "Its name: the tunnel's interface on both ends, and what the claims name it \
                        by.",
                ),
                Field::of(
                    between,
                    "between",
                    Kind::Fact,
                    Absence::Refused("the two machines it joins"),
                    "The two machines it joins.",
                ),
                Field::of(
                    port,
                    "port",
                    Kind::Fact,
                    Absence::Derived(
                        "the port the link's name leads to, 62000 to 65535, as an account's id \
                            is led to by its name (Q-125) -- no other link added or removed \
                            moves it, and two links of one machine led to one port are refused \
                            with a free one named; the UDP port a router in front of the end \
                            forwards, which `atomos validate` says",
                    ),
                    "The UDP port both ends answer on; the one its name leads to unless \
                        written.",
                ),
            ],
        }
    };
}

/// One end's half of a link, as the machine carries it: never written in a
/// file, derived as the project is assembled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkEnd {
    /// The link's name: the tunnel's interface.
    pub name: String,
    /// Where the link was declared: its name's line in the project file.
    pub entered: Location,
    /// The vault entry this end's private key is: `wireguard_<link>_<end>`.
    pub entry: String,
    /// This end's address on the tunnel: its address on the first network it
    /// provides, as a `/32`.
    pub address: String,
    /// The UDP port it answers on.
    pub port: u16,
    /// Where the link's `port` is written in the project file: nowhere,
    /// where it is the one its name leads to.
    pub port_at: Option<Location>,
    /// The networks of this end's own that cross the link, by name.
    pub sends: Vec<String>,
    /// Whether this end keeps the way open: where it is reached nowhere, the
    /// other end can only answer what it sends.
    pub keepalive: bool,
    /// The other end.
    pub peer: LinkPeer,
}

/// The other end of a link, as this end knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPeer {
    /// Its machine's name.
    pub name: String,
    /// Where the link's `between` names it, in the project file.
    pub named: Location,
    /// Its address on the tunnel, with no prefix: what it asks this end
    /// from, and is asked at.
    pub address: String,
    /// Where it is reached, `<host>:<port>`, where it is: its fixed public
    /// address, or the domain it keeps pointing at itself.
    pub endpoint: Option<String>,
    /// Its endpoint, read once as it is made, by atomos-uri's one reader of
    /// an authority: what every check of it takes.
    pub reached: Option<atomos_uri::Authority>,
    /// The networks it provides, as ranges: what it may send from.
    pub carries: Vec<String>,
    /// Its public half, which the build reads from where `atomos vault
    /// wireguard` wrote it; none until then.
    pub key: Option<String>,
}

impl LinkPeer {
    /// The address it is reached at where that is fixed -- its exposed
    /// network's address, written in its file -- and none where it is a
    /// name its domain is kept pointing at, or where it is reached nowhere:
    /// what this end knows the other end sends from before either has
    /// answered the other, which the firewall counts its handshakes on what
    /// `WireGuard` answers it from the ruleset's load (attack-r9-1).
    #[must_use]
    pub fn fixed_address(&self) -> Option<std::net::Ipv4Addr> {
        let (host, _) = self.endpoint.as_deref()?.rsplit_once(':')?;
        host.parse().ok()
    }
}

impl LinkEnd {
    /// The file the public half of `end`'s key of `link` is kept in, in the
    /// keys directory and beside the project.
    #[must_use]
    pub fn public_file(link: &str, end: &str) -> String {
        format!("wireguard-{link}-{end}.pub")
    }

    /// The vault entry `end`'s private key of `link` is.
    #[must_use]
    pub fn entry_of(link: &str, end: impl std::fmt::Display) -> String {
        format!("wireguard_{link}_{end}")
    }
}

impl Project {
    /// Its links on their own terms: each named as a network is and once
    /// among the networks and the links, between two single machines of the
    /// project, the same two once, on a port that is one.
    pub(super) fn check_links(&self, path: &str) -> Result<(), Error> {
        let names: Vec<Spanned<String>> = self
            .networks
            .iter()
            .map(|network| network.name.clone())
            .chain(self.links.iter().map(|link| link.name.clone()))
            .collect();
        crate::schema::once(path, &names, "links.name", "network or link name")?;
        let mut joined: Vec<([&MachineName; 2], &Link)> = Vec::new();
        for link in &self.links {
            units::named(
                path,
                "links.name",
                &link.name,
                NETWORK_NAME,
                "becomes the tunnel's interface on both ends",
            )?;
            units::not_a_pod_s(path, "links.name", &link.name)?;
            if let Some(port) = &link.port
                && port.value == 0
            {
                return Err(refused(
                    path,
                    at(port),
                    "links.port",
                    ("no port", "a UDP port, 1 to 65535"),
                    "0".to_owned(),
                    &format!(
                        "leave it out for the one its name leads to, {}",
                        Link::led(&link.name.value)
                    ),
                ));
            }
            let ends = self.ends(path, link)?;
            for end in ends {
                let entry = LinkEnd::entry_of(&link.name.value, &end.name.value);
                if entry.len() > ENTRY {
                    return Err(refused(
                        path,
                        at(&link.name),
                        "links.name",
                        (
                            "a link whose key's name is longer than the vault takes",
                            "`wireguard_<link>_<end>` in 64 characters",
                        ),
                        format!("{entry}, {} characters", entry.len()),
                        "shorten the link's name",
                    ));
                }
            }
            let mut pair = [&ends[0].name.value, &ends[1].name.value];
            pair.sort_unstable();
            if joined.iter().any(|(earlier, _)| *earlier == pair) {
                return Err(refused(
                    path,
                    at(&link.name),
                    "links.between",
                    (
                        "the same two machines linked twice",
                        "one link between two machines",
                    ),
                    format!("{} and {}", pair[0], pair[1]),
                    "one tunnel carries every network each end provides: delete one of them",
                ));
            }
            joined.push((pair, link));
        }
        // The ports the project's accesses answer on, where the machine
        // that provides each is not known yet: none of them is proposed.
        let accesses: BTreeSet<u32> = self
            .networks
            .iter()
            .filter_map(|network| network.wireguard.as_ref())
            .map(|access| {
                u32::from(
                    access
                        .value
                        .port
                        .as_ref()
                        .map_or(crate::schema::wireguard::DEFAULT_PORT, |port| port.value),
                )
            })
            .collect();
        one_port_a_link(path, &joined, &accesses)
    }

    /// The two machines a link joins: two, each a single machine of the
    /// project, not the same one.
    fn ends(&self, path: &str, link: &Link) -> Result<[&Entry; 2], Error> {
        let named = &link.between.value;
        let [first, second] = &named[..] else {
            return Err(refused(
                path,
                at(&link.between),
                "links.between",
                (
                    "a link that is not between two",
                    "two machines: [gw-berlin, gw-hamburg]",
                ),
                format!("{} machines", named.len()),
                "name both ends, and a link of its own for every further pair",
            ));
        };
        let entry = |written: &Spanned<String>| {
            let Some(entry) = self
                .machines
                .iter()
                .find(|entry| entry.name.value == written.value)
            else {
                return Err(refused(
                    path,
                    at(written),
                    "links.between",
                    ("a machine the project does not have", "one of its machines"),
                    format!("{:?}", written.value),
                    "name a machine of the project's `machines`",
                ));
            };
            if entry.instances.value == Instances::Many {
                return Err(refused(
                    path,
                    at(written),
                    "links.between",
                    (
                        "a class at the end of a link",
                        "a single machine, the one its site's networks are run by",
                    ),
                    format!("{:?}, a class", written.value),
                    "a link's end is one machine, with one key and one address: a class's \
                     machines are any number",
                ));
            }
            if entry.instances.value == Instances::Pair {
                return Err(refused(
                    path,
                    at(written),
                    "links.between",
                    (
                        "a router pair at the end of a link",
                        "a single machine, the one its site's networks are run by",
                    ),
                    format!("{:?}, `instances: pair`", written.value),
                    "the tunnel of a pair runs on its active member alone, with one link key \
                     both members' vaults share (Q-378), which is not built yet (roadmap \
                     M5.5): end the link at a single machine",
                ));
            }
            Ok(entry)
        };
        let ends = [entry(first)?, entry(second)?];
        if ends[0].name.value == ends[1].name.value {
            return Err(refused(
                path,
                at(second),
                "links.between",
                ("a machine linked to itself", "two machines"),
                format!("{:?} twice", second.value),
                "a link joins two sites' machines",
            ));
        }
        Ok(ends)
    }
}

/// One port answers one tunnel: two links of one machine on one port would
/// be one socket asked to be two tunnels, and the second would not start.
/// The first two such in the order of the file are refused, naming both
/// where the project says their ports and a port free at the ends of both,
/// and of every access of the project (`accesses`).
/// Where both write theirs, the person changes one; where a name leads to
/// one, `port:` is written on the one that is new, as an account's id is
/// (Q-125, amended 2026-12-24): never one of them given another port,
/// which would move it whenever a link was declared or removed, while its
/// other end and a router in front of either know it by number.
fn one_port_a_link(
    path: &str,
    joined: &[([&MachineName; 2], &Link)],
    accesses: &BTreeSet<u32>,
) -> Result<(), Error> {
    let clash = joined.iter().enumerate().find_map(|(index, (ends, link))| {
        joined[..index].iter().find_map(|(other_ends, earlier)| {
            let shared = ends.iter().find(|end| other_ends.contains(end))?;
            (earlier.port() == link.port()).then_some((*shared, *earlier, *link))
        })
    });
    let Some((machine, earlier, link)) = clash else {
        return Ok(());
    };
    let port = link.port();
    let ends: Vec<&MachineName> = joined
        .iter()
        .filter(|(_, each)| std::ptr::eq(*each, earlier) || std::ptr::eq(*each, link))
        .flat_map(|(ends, _)| ends.iter().copied())
        .collect();
    let taken: BTreeSet<u32> = joined
        .iter()
        .filter(|(each_ends, _)| each_ends.iter().any(|end| ends.contains(end)))
        .map(|(_, each)| u32::from(each.port()))
        .chain(accesses.iter().copied())
        .collect();
    let from = if LINK_PORTS.contains(&port) {
        u32::from(port)
    } else {
        numbers().start
    };
    // A free one is named where the range holds one: its 3536 ports all
    // taken at three machines' ends leaves none to name.
    let free = crate::accounts::first_free(&taken, numbers(), from)
        .map_or_default(|free| format!(" -- udp/{free} is free at the ends of both"));
    let anchor = |each: &Link, note: String| {
        let (location, field) = each.port_said();
        Anchor {
            file: None,
            location,
            field: field.to_owned(),
            note,
        }
    };
    let said = |each: &Link| match each.port {
        Some(_) => format!(
            "the link {} answers on udp/{port}, as written",
            each.name.value
        ),
        None => format!(
            "the link {}'s name leads to udp/{port}, as it writes no `port:`",
            each.name.value
        ),
    };
    let remedy = match (&earlier.port, &link.port) {
        (Some(_), Some(_)) => format!(
            "one port answers one tunnel, and the second would not start: write another `port:` \
             on one of them, or leave it out for the one its name leads to{free}"
        ),
        // One written on the port the other's name leads to: the written
        // one is the person's to change, never the other, which its other
        // end and a router in front already know by its number.
        (Some(_), None) | (None, Some(_)) => {
            let (written, led) = if link.port.is_some() {
                (link, earlier)
            } else {
                (earlier, link)
            };
            format!(
                "the link {}'s name leads to udp/{port}, which its other end and a router in front \
                 of either end know it by: write another `port:` on the link {}, which writes \
                 this one{free}",
                led.name.value, written.name.value
            )
        }
        (None, None) => format!(
            "a link's port is its own, and its other end and a router in front of either end \
             know it by its number: write `port:` on the one of the two that is new, so that \
             the other keeps its own{free}"
        ),
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the links {} and {} of {machine} both answer on udp/{port}",
            earlier.name.value, link.name.value
        ),
        primary: anchor(link, said(link)),
        related: vec![anchor(earlier, said(earlier))],
        remedy,
    }
    .at())
}

/// The links the machine `entry` is an end of, as far as the project alone
/// says them: each link, the vault entry its key of it is and the other end
/// -- so that what its file is checked against knows the key is a secret
/// it holds. The rest is [`linked`]'s, once every machine is assembled.
pub(super) fn of(project: &Project, entry: &Entry) -> Vec<LinkEnd> {
    project
        .links
        .iter()
        .filter_map(|link| {
            let [first, second] = &link.between.value[..] else {
                return None;
            };
            let other = if first.value == entry.name.value {
                second
            } else if second.value == entry.name.value {
                first
            } else {
                return None;
            };
            Some(LinkEnd {
                name: link.name.value.clone(),
                entered: at(&link.name),
                entry: LinkEnd::entry_of(&link.name.value, &entry.name.value),
                address: String::new(),
                port: link.port(),
                port_at: link.port.as_ref().map(at),
                sends: Vec::new(),
                keepalive: false,
                peer: LinkPeer {
                    name: other.value.clone(),
                    named: at(other),
                    address: String::new(),
                    endpoint: None,
                    reached: None,
                    carries: Vec::new(),
                    key: None,
                },
            })
        })
        .collect()
}

/// Each end of each link told its half, the other end being its peer.
///
/// # Errors
///
/// [`Error::Invalid`] at the link's line in the project file where an
/// end is on no exposed network or provides no network, or where neither
/// end is reached anywhere. An end that answers on the link's port for an
/// access already is refused before, in that machine's own file: the
/// access's claim on the port and the link's meet in its judgement
/// (`coherence::claims`).
pub(super) fn linked(
    project: &Project,
    project_path: &str,
    machines: &mut [(&Entry, String, Config)],
) -> Result<(), Error> {
    let mut told: Vec<(usize, LinkEnd)> = Vec::new();
    for link in &project.links {
        let index = |written: &Spanned<String>| {
            machines
                .iter()
                .position(|(entry, ..)| entry.name.value == written.value)
        };
        // A project is read whole before it is assembled: a link that is
        // not between two of its machines was refused then.
        let [first_named, second_named] = &link.between.value[..] else {
            continue;
        };
        let (Some(first), Some(second)) = (index(first_named), index(second_named)) else {
            continue;
        };
        let port = link.port();
        let halves = [
            half(
                project_path,
                link,
                machines,
                ((first, second), at(second_named)),
                port,
            )?,
            half(
                project_path,
                link,
                machines,
                ((second, first), at(first_named)),
                port,
            )?,
        ];
        if halves.iter().all(|half| half.peer.endpoint.is_none()) {
            return Err(refused(
                project_path,
                at(&link.name),
                "links.between",
                (
                    "a link neither end of which is reached",
                    "one end reached from the internet: its exposed network's address \
                     fixed, or the domain kept pointing at it by `dyndns`",
                ),
                format!(
                    "{} and {}, each on an address its provider hands it",
                    halves[1].peer.name, halves[0].peer.name
                ),
                "give one end a static address on its exposed network, or keep the domain \
                 pointing at it: the other dials it",
            ));
        }
        let [ours, theirs] = halves;
        // An end reached nowhere keeps the way open: the other can only
        // answer what it sends.
        let ours = LinkEnd {
            keepalive: theirs.peer.endpoint.is_none(),
            ..ours
        };
        let theirs = LinkEnd {
            keepalive: ours.peer.endpoint.is_none(),
            ..theirs
        };
        told.push((first, ours));
        told.push((second, theirs));
    }
    for (index, end) in told {
        let links = &mut machines[index].2.links;
        match links.iter_mut().find(|known| known.name == end.name) {
            Some(known) => *known = end,
            None => links.push(end),
        }
    }
    Ok(())
}

/// The half of `link` the machine `own` carries, the machine `other` its
/// peer -- which `between` names at `named`.
fn half(
    project_path: &str,
    link: &Link,
    machines: &[(&Entry, String, Config)],
    ((own, other), named): ((usize, usize), Location),
    port: u16,
) -> Result<LinkEnd, Error> {
    let (entry, _, machine) = &machines[own];
    let (_, _, far) = &machines[other];
    let refuse = |problem: &str, expected: &str, remedy: &str| {
        refused(
            project_path,
            at(&link.name),
            "links.between",
            (problem, expected),
            format!("{:?}", entry.name.value),
            remedy,
        )
    };
    if machine.exposed_network().is_none() {
        return Err(refuse(
            "an end of a link on no network the internet reaches into",
            "each end on a network whose `internet` is exposed, which the tunnel crosses the \
             internet by",
            "put the machine on its site's way to the internet",
        ));
    }
    let behind = provided(machine);
    let Some((_, first)) = behind.first() else {
        return Err(refuse(
            "an end of a link that runs no network",
            "each end the provider of its site's networks, which the link carries",
            "a link joins the networks two machines run: make it the provider of its site's",
        ));
    };
    let address = first.host();
    let endpoint = reached(far).map(|host| format!("{host}:{port}"));
    let endpoint_read = endpoint
        .as_deref()
        .and_then(|endpoint| atomos_uri::Authority::read(endpoint).ok());
    Ok(LinkEnd {
        name: link.name.value.clone(),
        entered: at(&link.name),
        entry: LinkEnd::entry_of(&link.name.value, &entry.name.value),
        address: format!("{address}/32"),
        port,
        port_at: link.port.as_ref().map(at),
        sends: behind.iter().map(|(name, _)| name.clone()).collect(),
        keepalive: false,
        peer: LinkPeer {
            name: far.name.value.to_string(),
            named,
            address: provided(far)
                .first()
                .map_or_default(|(_, address)| address.host().to_string()),
            endpoint,
            reached: endpoint_read,
            carries: provided(far)
                .iter()
                .map(|(_, address)| address.subnet())
                .collect(),
            key: None,
        },
    })
}

/// The networks a machine provides, by name, with its address on each --
/// none the internet is behind, which is always one somebody else runs
/// (Q-330): what is behind it, which its site is.
fn provided(machine: &Config) -> Vec<(String, crate::schema::networks::Fixed)> {
    machine
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .filter_map(|network| {
            let fixed = network.address.value.fixed()?;
            Some((network.name.value.clone(), fixed))
        })
        .collect()
}

/// Where a machine is reached from the internet, where it is: its exposed
/// network's address, where it is fixed, else the domain where it keeps that
/// pointing at itself -- never one of the names set aside for use inside a
/// network, which nothing on the internet answers.
fn reached(machine: &Config) -> Option<String> {
    let public = machine.exposed_network()?;
    if let Some(fixed) = public.address.value.fixed() {
        return Some(fixed.host().to_string());
    }
    if !machine.keeps_its_domain() {
        return None;
    }
    machine
        .domain
        .as_ref()
        .filter(|domain| !crate::schema::special_use(&domain.value))
        .map(|domain| domain.value.clone())
}

#[cfg(test)]
mod tests {
    use super::{LINK_PORTS, Link, LinkPeer};
    use crate::error::Location;

    /// Verifies: REQ-NET-844. Technique: boundary and property over names.
    /// Oracle: specification (Q-125's numbering: the first eight bytes of
    /// the name's SHA-256 modulo the range's length, past its start;
    /// values worked out apart from atomos) -- every name leads into
    /// 62000 to 65535, never to `WireGuard`'s own 51820, and the range is
    /// above Linux's ephemeral ports and below the end of UDP's.
    #[test]
    fn a_link_s_name_leads_to_a_port_of_its_range_alone() {
        assert_eq!((*LINK_PORTS.start(), *LINK_PORTS.end()), (62_000, 65_535));
        for (name, port) in [("ber-ham", 64_505), ("lab-branch", 62_277), ("b", 65_274)] {
            assert_eq!(Link::led(name), port, "{name}");
        }
        // No port of atomos's own a name could lead to: the pods' tunnel's,
        // an access's where it writes none, the SSDP reflector's.
        for (said, port) in [
            ("the pods' tunnel", crate::project::POD_TUNNEL_PORT),
            ("an access's", crate::schema::wireguard::DEFAULT_PORT),
            ("the reflector's", crate::openings::REFLECTOR_SEARCH_PORT),
        ] {
            assert!(!LINK_PORTS.contains(&port), "{said}, {port}");
        }
        for index in 0..4096 {
            let port = Link::led(&format!("link-{index}"));
            assert!(
                LINK_PORTS.contains(&port) && port > 60_999 && port != 51_820,
                "link-{index}: {port}"
            );
        }
    }

    /// Verifies: REQ-FIREWALL-210. Technique: equivalence classes of where
    /// the other end is reached -- a static address, a name, nowhere.
    /// Oracle: `reached`, which writes a static address as its host alone.
    #[test]
    fn a_peer_s_fixed_address_is_its_endpoint_s_host_and_a_name_is_none() {
        let peer = |endpoint: Option<&str>| LinkPeer {
            name: "gw-hamburg".to_owned(),
            named: Location { line: 1, column: 1 },
            address: "10.255.0.2".to_owned(),
            endpoint: endpoint.map(str::to_owned),
            reached: endpoint.and_then(|endpoint| atomos_uri::Authority::read(endpoint).ok()),
            carries: Vec::new(),
            key: None,
        };
        assert_eq!(
            peer(Some("198.51.100.20:51820")).fixed_address(),
            Some(std::net::Ipv4Addr::new(198, 51, 100, 20))
        );
        assert_eq!(peer(Some("office.example.com:51820")).fixed_address(), None);
        assert_eq!(peer(None).fixed_address(), None);
    }

    #[test]
    fn a_link_whose_key_s_name_the_vault_does_not_take_is_refused() {
        let long = format!("gw-{}", "a".repeat(55));
        let source = format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: gw\n    instances: one\n  - name: {long}\n    instances: one\nlinks:\n  - \
             name: here-there\n    between: [gw, {long}]\n"
        );
        let refused = crate::project::read("atomos.project.yaml", &source)
            .expect_err("refused")
            .to_string();
        assert!(
            refused.contains("a link whose key's name is longer than the vault takes"),
            "{refused}"
        );
    }
}
