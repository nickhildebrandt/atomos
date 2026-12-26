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

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{Entry, Instances, Project, refused};
use crate::error::{Error, Location};
use crate::schema::networks::Role;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use crate::schema::units::{self, NETWORK_NAME};
use crate::schema::{Config, at};

/// The UDP port a link answers on where it says none: `WireGuard`'s own.
const PORT: u16 = crate::schema::wireguard::DEFAULT_PORT;

/// The longest name a vault entry may have: each end's key is one.
const ENTRY: usize = 64;

/// One link, as the project declares it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// Its name: the tunnel's interface on both ends, and what the claims
    /// name it by.
    pub name: Spanned<String>,
    /// The two machines it joins, as written.
    pub between: Spanned<Vec<Spanned<String>>>,
    /// The UDP port both ends answer on; `WireGuard`'s own unless written.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,
    /// The two machines it joins: `between`'s two, settled as the project
    /// is read, which refuses a link between any other number of them, as a
    /// list's type cannot say "exactly two".
    #[serde(skip_deserializing, default = "unsettled")]
    pub ends: [Spanned<String>; 2],
}

/// Two ends not yet read: `between` says which, as the project is read.
fn unsettled() -> [Spanned<String>; 2] {
    let nobody = || Spanned::new(String::new(), atomos_text_location::Location::UNKNOWN);
    [nobody(), nobody()]
}

impl Link {
    /// Its two ends, from `between`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] at `between` where it names one machine, or more
    /// than two.
    pub(super) fn settle(&mut self, path: &str) -> Result<(), Error> {
        let named = &self.between.value;
        let [first, second] = &named[..] else {
            return Err(refused(
                path,
                at(&self.between),
                "links.between",
                (
                    "a link that is not between two",
                    "two machines: [gw-berlin, gw-hamburg]",
                ),
                format!("{} machines", named.len()),
                "name both ends, and a link of its own for every further pair",
            ));
        };
        self.ends = [first.clone(), second.clone()];
        Ok(())
    }
}

impl Described for Link {
    const BLOCK: &'static Block = {
        let (name, between, port) = match None::<&Self> {
            Some(Self {
                name,
                between,
                port,
                ends: _,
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
                    Absence::Filled(
                        "51820, `WireGuard`'s own: the UDP port a router in front of the end \
                            forwards",
                    ),
                    "The UDP port both ends answer on; `WireGuard`'s own unless written.",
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
    /// where it is `WireGuard`'s own.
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
    /// The networks it provides, as ranges: what it may send from.
    pub carries: Vec<String>,
    /// Its public half, which the build reads from where `atomos vault
    /// wireguard` wrote it; none until then.
    pub key: Option<String>,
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
        let mut joined: Vec<([&crate::name::MachineName; 2], Location)> = Vec::new();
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
                    "leave it out for WireGuard's own, 51820",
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
            joined.push((pair, at(&link.name)));
        }
        Ok(())
    }

    /// The two machines a link joins: each a single machine of the
    /// project, not the same one.
    fn ends(&self, path: &str, link: &Link) -> Result<[&Entry; 2], Error> {
        let [first, second] = &link.ends;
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
                     devices are any number",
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

/// The links the machine `entry` is an end of, as far as the project alone
/// says them: each link, the vault entry its key of it is and the other end
/// -- so that what its file is checked against knows the key is a secret
/// it holds. The rest is [`linked`]'s, once every machine is assembled.
pub(super) fn of(project: &Project, entry: &Entry) -> Vec<LinkEnd> {
    project
        .links
        .iter()
        .filter_map(|link| {
            let [first, second] = &link.ends;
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
                port: link.port.as_ref().map_or(PORT, |port| port.value),
                port_at: link.port.as_ref().map(at),
                sends: Vec::new(),
                keepalive: false,
                peer: LinkPeer {
                    name: other.value.clone(),
                    named: at(other),
                    address: String::new(),
                    endpoint: None,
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
/// end is on no exposed network, provides no network, answers on the link's
/// port for an access already, or where neither end is reached anywhere.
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
        let [first_named, second_named] = &link.ends;
        // Machines assembled without the other end -- some of the project's,
        // not all -- carry their end as the project alone says it ([`of`]).
        let (Some(first), Some(second)) = (index(first_named), index(second_named)) else {
            continue;
        };
        let port = link.port.as_ref().map_or(PORT, |port| port.value);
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
                "give one end a fixed address on its exposed network, or keep the domain \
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
    // Each end in place of the one [`of`] made as its machine was
    // assembled, which has the link's name.
    for (index, end) in told {
        for known in &mut machines[index].2.links {
            if known.name == end.name {
                known.clone_from(&end);
            }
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
    if let Some(access) = machine
        .wireguard
        .iter()
        .find(|access| access.port_or_default() == port)
    {
        return Err(refused(
            project_path,
            link.port.as_ref().map_or_else(|| at(&link.name), at),
            "links.port",
            (
                "a link on a port an access of its end answers on",
                "a port of the link's own",
            ),
            format!(
                "{port}, which {} answers the access to {} on",
                entry.name.value, access.network.value
            ),
            "write `port:` on the link: one port answers one tunnel",
        ));
    }
    let address = first.host();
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
            endpoint: reached(far).map(|host| format!("{host}:{port}")),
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
