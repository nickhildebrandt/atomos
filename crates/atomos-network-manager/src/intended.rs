// SPDX-License-Identifier: Apache-2.0

//! The intended state, a pure function of the plan and the facts the
//! machine learnt (research atomos-network-manager, section 4.6: I = f(P,
//! U, F, E)): which links there are to be, which of them up and in which
//! bond or bridge, which addresses on each, and which routes and rules.
//! No input, no output, no clock: what the kernel has is the reconciler's
//! business, not this function's.
//!
//! Two of the layers are not here, and the function's signature says so
//! rather than taking them empty: the desktop's user profiles (layer U)
//! come with the desktop's interface (roadmap M21.31); and enforcement
//! (layer E) is no kernel object the reconciler writes -- `atomos-firewall`
//! writes it, ordered by the transactions' barriers ([`crate::transaction`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use atomos_network_plan::{Addressing, Family, InterfaceName, LinkKind, Plan, Prefix};

use crate::kernel::MAIN;

/// What the machine learnt of itself and its networks (layer F): what the
/// intended state reads -- the leases, and whether the machine runs in a
/// container -- and what the model only publishes, the leases its own DHCP
/// servers gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// The lease each learnt network holds, by the network's name.
    pub leases: BTreeMap<InterfaceName, Lease>,
    /// The leases the machine's DHCP servers gave, by their network and
    /// address.
    pub served: BTreeMap<(InterfaceName, Ipv4Addr), Served>,
    /// Whether the machine runs in a container, where a wired card is the
    /// end of a virtual wire pair (`veth`) the container's host made.
    pub contained: bool,
}

/// A lease a learnt network's engine holds (RFC 2131), as the intended
/// state reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// The address it gives the machine, and its network's prefix length.
    pub local: Prefix,
    /// The router it names, of the address's family.
    pub router: Option<IpAddr>,
}

/// A lease a DHCP server of the machine gave a client, as Kea's lease
/// reader read it (research section 4.4): published for the agents that
/// follow the clients, never read by the intended state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The client's hardware address.
    pub hardware: Hardware,
    /// The name the client gave, checked against RFC 1123 by the reader.
    pub hostname: Option<String>,
    /// When it ends, in seconds since 1970.
    pub expires: u64,
}

/// An Ethernet hardware address (EUI-48).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hardware(pub [u8; 6]);

impl fmt::Display for Hardware {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [one, two, three, four, five, six] = self.0;
        write!(
            formatter,
            "{one:02x}:{two:02x}:{three:02x}:{four:02x}:{five:02x}:{six:02x}"
        )
    }
}

impl FromStr for Hardware {
    type Err = Unhardware;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0u8; 6];
        let mut parts = word.split(':');
        for byte in &mut bytes {
            let part = parts.next().ok_or_else(|| Unhardware(word.to_owned()))?;
            // `from_str_radix` takes a sign as well: "+1" is no two digits.
            if part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(Unhardware(word.to_owned()));
            }
            *byte = u8::from_str_radix(part, 16).map_err(|_| Unhardware(word.to_owned()))?;
        }
        if parts.next().is_some() {
            return Err(Unhardware(word.to_owned()));
        }
        Ok(Self(bytes))
    }
}

/// A word that is no hardware address: six bytes, each two hexadecimal
/// digits, joined by colons.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no hardware address of six bytes, each two hexadecimal digits, joined by colons")]
pub struct Unhardware(pub String);

/// The intended state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Intended {
    /// Every link to be, each after the links it is on or in.
    pub links: Vec<IntendedLink>,
    /// The addresses, each on its link.
    pub addresses: Vec<IntendedAddress>,
    /// The routes.
    pub routes: Vec<IntendedRoute>,
    /// The rules.
    pub rules: Vec<IntendedRule>,
    /// Whether a wired card may be the end of a virtual wire pair: on a
    /// machine that runs in a container, and there alone.
    pub contained: bool,
}

/// A link to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntendedLink {
    /// Its name.
    pub name: InterfaceName,
    /// What it is.
    pub kind: LinkKind,
    /// The bond or bridge it is in.
    pub master: Option<InterfaceName>,
    /// Whether it is to be up; none where its `IFF_UP` is another
    /// writer's: a `WireGuard` link's is the writer of its key and peers
    /// (roadmap M21.10), which brings it up once it holds them -- a tunnel
    /// up without them is protected by nothing it was meant to have.
    pub up: Option<bool>,
    /// Whether it carries a network the machine serves -- one it is the
    /// authority of ([`Addressing::Fixed`]) --, as the network's link or a
    /// link beneath it: a card of it that is not there is a fault of the
    /// hardware the machine's clients feel (Q-517).
    pub served: bool,
}

impl IntendedLink {
    /// The link it is on: a VLAN device's or a macvlan link's parent.
    #[must_use]
    pub fn parent(&self) -> Option<&InterfaceName> {
        match &self.kind {
            LinkKind::Vlan { parent, .. } | LinkKind::Macvlan { parent, .. } => Some(parent),
            _ => None,
        }
    }
}

/// An address to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntendedAddress {
    /// The link it is on.
    pub link: InterfaceName,
    /// The address.
    pub local: Prefix,
}

/// A route to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntendedRoute {
    /// Where to.
    pub destination: Prefix,
    /// The router it goes through.
    pub gateway: Option<IpAddr>,
    /// The link it leaves by.
    pub link: InterfaceName,
    /// Its table.
    pub table: u32,
    /// Its metric.
    pub metric: u32,
}

/// A rule to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntendedRule {
    /// Its family.
    pub family: Family,
    /// When it is asked.
    pub priority: u32,
    /// The table it asks.
    pub table: u32,
    /// The mark a packet must carry.
    pub mark: Option<u32>,
    /// The longest prefix it passes over.
    pub suppress_prefix_length: Option<u8>,
}

/// The intended state of `plan`, given what the machine learnt.
#[must_use]
pub fn intended(plan: &Plan, facts: &Facts) -> Intended {
    let mut intended = Intended {
        links: ordered(plan),
        contained: facts.contained,
        addresses: plan
            .addresses
            .iter()
            .map(|address| IntendedAddress {
                link: address.link.clone(),
                local: address.local,
            })
            .collect(),
        routes: plan
            .routes
            .iter()
            .map(|route| IntendedRoute {
                destination: route.destination.network(),
                gateway: route.gateway,
                link: route.link.clone(),
                table: route.table,
                metric: route.held_metric(),
            })
            .collect(),
        rules: plan
            .rules
            .iter()
            .map(|rule| IntendedRule {
                family: rule.family,
                priority: rule.priority,
                table: rule.table,
                mark: rule.mark,
                suppress_prefix_length: rule.suppress_prefix_length,
            })
            .collect(),
    };
    // A learnt network's address and, where it is a way out, its default
    // route: the lease's, as long as it holds one.
    for network in &plan.networks {
        let Some(lease) = facts.leases.get(&network.name) else {
            continue;
        };
        if network.addressing != Addressing::Learnt {
            continue;
        }
        intended.addresses.push(IntendedAddress {
            link: network.link.clone(),
            local: lease.local,
        });
        if let (Some(way_out), Some(router)) = (network.way_out, lease.router) {
            intended.routes.push(IntendedRoute {
                destination: Prefix::every(lease.local.family()),
                gateway: Some(router),
                link: network.link.clone(),
                table: way_out.place.map_or(MAIN, |place| place.table),
                metric: lease
                    .local
                    .family()
                    .held_metric(way_out.place.map_or(0, |place| place.metric)),
            });
        }
    }
    intended
}

/// The links of `links` that carry a network of `plan`'s the machine
/// serves: each served network's link, and every link beneath it -- the
/// link a VLAN device or a macvlan link is on, a bond's or a bridge's
/// members --, by name.
fn served(plan: &Plan, links: &[IntendedLink]) -> BTreeSet<InterfaceName> {
    let mut served = BTreeSet::new();
    let mut next: Vec<&InterfaceName> = plan
        .networks
        .iter()
        .filter(|network| network.addressing == Addressing::Fixed)
        .map(|network| &network.link)
        .collect();
    while let Some(name) = next.pop() {
        if !served.insert(name.clone()) {
            continue;
        }
        for link in links {
            if link.name == *name {
                next.extend(link.parent());
            }
            if link.master.as_ref() == Some(name) {
                next.push(&link.name);
            }
        }
    }
    served
}

/// The plan's links, each after the links it is on or in: a parent before
/// its VLAN devices, a bond or bridge before its members.
fn ordered(plan: &Plan) -> Vec<IntendedLink> {
    let mut links: Vec<IntendedLink> = plan
        .links
        .iter()
        .map(|link| IntendedLink {
            name: link.name.clone(),
            kind: link.kind.clone(),
            master: link.master.clone(),
            up: (!matches!(link.kind, LinkKind::Wireguard { .. })).then_some(true),
            served: false,
        })
        .collect();
    let served = served(plan, &links);
    for link in &mut links {
        link.served = served.contains(&link.name);
    }
    let mut placed: Vec<IntendedLink> = Vec::with_capacity(links.len());
    let mut waiting = links;
    // A read plan's links form no cycle, so every round places one at
    // least; a round that places none ends the loop all the same.
    while !waiting.is_empty() {
        let (ready, rest): (Vec<IntendedLink>, Vec<IntendedLink>) =
            waiting.into_iter().partition(|link| {
                [link.parent(), link.master.as_ref()]
                    .into_iter()
                    .flatten()
                    .all(|lower| placed.iter().any(|done| done.name == *lower))
            });
        if ready.is_empty() {
            placed.extend(rest);
            break;
        }
        placed.extend(ready);
        waiting = rest;
    }
    placed
}
