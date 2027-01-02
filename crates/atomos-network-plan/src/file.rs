// SPDX-License-Identifier: Apache-2.0

//! The plan as a file: JSON, written by one function and read by one,
//! which refuses a plan that does not hold together before anything acts
//! on it.

use std::collections::{BTreeMap, BTreeSet};

use atomos_ip_address::Family;

use crate::bridge::{PortFlag, Vlans};
use crate::cards::Card;
use crate::entities::{Addressing, Link, LinkKind, Plan};
use crate::names::InterfaceName;

/// Why a plan cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bytes are no plan.
    #[error("the network plan is not one: it is no JSON of a plan's form")]
    Malformed(#[source] atomos_json::Error),
    /// Something declared twice.
    #[error("the network plan declares {what} twice")]
    Twice {
        /// What, with its name.
        what: String,
    },
    /// A name nothing declares.
    #[error("{what} names {name}, which the network plan does not declare")]
    Undeclared {
        /// Who names it.
        what: String,
        /// What it names.
        name: String,
    },
    /// A reference to something of the wrong kind.
    #[error("{what} names {name}, which is {found}: it has to be {wanted}")]
    Mismatched {
        /// Who names it.
        what: String,
        /// What it names.
        name: String,
        /// What that is.
        found: &'static str,
        /// What it has to be.
        wanted: &'static str,
    },
    /// Links that are each other's lower links, or that each wait for
    /// another to be made.
    #[error(
        "the network plan's links go round: {}. The kernel makes no such link",
        .cycles.join("; ")
    )]
    Cycle {
        /// Each cycle by its shortest way round, every link on it named:
        /// "lab has the member tagged, tagged is on lab".
        cycles: Vec<String>,
    },
    /// A number out of its protocol's bounds, or addresses of two families
    /// where one is meant.
    #[error("{what}: {why}")]
    Unbounded {
        /// What, with its name.
        what: String,
        /// Why it cannot be.
        why: &'static str,
    },
}

impl Plan {
    /// The plan as its file holds it: JSON, indented, each table in the
    /// order it was given -- the writer's, which is the plan's own.
    #[must_use]
    pub fn json(&self) -> String {
        // Every value of a plan is written by serde's derived or string
        // forms, and JSON takes each; there is no failure to say.
        let mut text = atomos_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }
}

/// Reads a plan, and refuses one that does not hold together.
///
/// # Errors
///
/// [`Error`], naming the first entity that is not as a plan needs it.
pub fn read(input: &[u8]) -> Result<Plan, Error> {
    let plan: Plan = atomos_json::from_slice(input).map_err(Error::Malformed)?;
    held_together(&plan)?;
    Ok(plan)
}

/// Every check a read plan passes.
fn held_together(plan: &Plan) -> Result<(), Error> {
    let links = links(plan)?;
    lowers(plan, &links)?;
    bridges(plan, &links)?;
    networks(plan, &links)?;
    addresses(plan, &links)?;
    routes(plan, &links)?;
    rules(plan)?;
    sessions(plan, &links)?;
    wlans(plan, &links)?;
    vrrp(plan, &links)?;
    vetoes(plan)
}

/// Each veto's unit a service systemd takes, and named once.
fn vetoes(plan: &Plan) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for veto in &plan.vetoes {
        let what = || format!("the veto of {}", veto.unit);
        if !veto.named() {
            return Err(Error::Unbounded {
                what: what(),
                why: "a veto's unit is a service's name systemd takes, `<name>.service`",
            });
        }
        if !seen.insert(&veto.unit) {
            return Err(Error::Twice { what: what() });
        }
    }
    Ok(())
}

/// The links by name, each once, and each card under one name: two names
/// for one card are two links the hardware makes one of.
fn links(plan: &Plan) -> Result<BTreeMap<&InterfaceName, &Link>, Error> {
    let mut links = BTreeMap::new();
    let mut cards = BTreeSet::new();
    for link in &plan.links {
        if links.insert(&link.name, link).is_some() {
            return Err(Error::Twice {
                what: format!("the link {}", link.name),
            });
        }
        if let LinkKind::Ethernet { card } | LinkKind::Wireless { card } = &link.kind {
            if let Card::Unbound(_) = card {
                return Err(Error::Unbounded {
                    what: format!("the link {}", link.name),
                    why: "a card a plan declares is bound: by its PCI slot, or by its hardware \
                          address and where its adapter was found",
                });
            }
            if !cards.insert(card) {
                return Err(Error::Twice {
                    what: format!("the card {card}"),
                });
            }
        }
    }
    Ok(links)
}

/// What a link's kind is, in words.
fn kind_of(link: &Link) -> &'static str {
    match link.kind {
        LinkKind::Ethernet { .. } => "a wired card",
        LinkKind::Wireless { .. } => "a wireless card",
        LinkKind::Bond { .. } => "a bond",
        LinkKind::Vlan { .. } => "a VLAN device",
        LinkKind::Bridge { .. } => "a bridge",
        LinkKind::Dummy => "a dummy link",
        LinkKind::Macvlan { .. } => "a macvlan link",
        LinkKind::Wireguard { .. } => "a WireGuard link",
    }
}

/// The link a link is on, or is a member of: its lower links.
fn lowers(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    for link in &plan.links {
        let what = || format!("the link {}", link.name);
        if let LinkKind::Vlan { parent, .. } | LinkKind::Macvlan { parent, .. } = &link.kind {
            let found = links.get(parent).ok_or_else(|| Error::Undeclared {
                what: what(),
                name: parent.to_string(),
            })?;
            if matches!(found.kind, LinkKind::Wireguard { .. } | LinkKind::Dummy) {
                return Err(Error::Mismatched {
                    what: what(),
                    name: parent.to_string(),
                    found: kind_of(found),
                    wanted: "a link that carries frames",
                });
            }
        }
        if let LinkKind::Wireguard { peers, beside, .. } = &link.kind {
            // The wire a tunnel is beside answers ARP for its peers: a link
            // of the plan that carries frames.
            if let Some(wire) = beside {
                let found = links.get(wire).ok_or_else(|| Error::Undeclared {
                    what: what(),
                    name: wire.to_string(),
                })?;
                if matches!(found.kind, LinkKind::Wireguard { .. } | LinkKind::Dummy) {
                    return Err(Error::Mismatched {
                        what: what(),
                        name: wire.to_string(),
                        found: kind_of(found),
                        wanted: "a wire, a link that carries frames",
                    });
                }
            }
            let mut keys = BTreeSet::new();
            for peer in peers {
                if !keys.insert(&peer.public) {
                    return Err(Error::Twice {
                        what: format!("the peer {} of the link {}", peer.public, link.name),
                    });
                }
            }
        }
        if let Some(master) = &link.master {
            let found = links.get(master).ok_or_else(|| Error::Undeclared {
                what: what(),
                name: master.to_string(),
            })?;
            let fits = match found.kind {
                // A bond is of wired cards (Q-116).
                LinkKind::Bond { .. } => matches!(link.kind, LinkKind::Ethernet { .. }),
                // A bridge's port carries frames: no radio, which joins a
                // network rather than forwarding one, and no tunnel.
                LinkKind::Bridge { .. } => !matches!(
                    link.kind,
                    LinkKind::Wireless { .. }
                        | LinkKind::Wireguard { .. }
                        | LinkKind::Bridge { .. }
                ),
                _ => {
                    return Err(Error::Mismatched {
                        what: what(),
                        name: master.to_string(),
                        found: kind_of(found),
                        wanted: "a bond or a bridge",
                    });
                }
            };
            if !fits {
                return Err(Error::Mismatched {
                    what: format!("the member {} of {}", link.name, master),
                    name: link.name.to_string(),
                    found: kind_of(link),
                    wanted: "a wired card in a bond; a link that forwards frames in a bridge",
                });
            }
        }
    }
    // A link found again beneath itself is a cycle -- among them a link
    // in the bridge or bond it is on, which the kernel refuses (EBUSY).
    crate::stack::no_link_below_itself(plan)
}

/// Each bridge's VLANs and ports as the kernel takes them: a port of the
/// bridge, set once; VLANs only where the bridge filters by them, each
/// once and the untagged one not tagged as well; a port that learns
/// sources as locked locked, and learning (`br_setport` refuses either
/// without the other).
fn bridges(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    for bridge in &plan.links {
        let LinkKind::Bridge {
            vlan_filtering,
            vlans,
            ports,
            ..
        } = &bridge.kind
        else {
            continue;
        };
        tables(
            &format!("the bridge {}", bridge.name),
            vlans,
            *vlan_filtering,
        )?;
        let mut set = BTreeSet::new();
        for port in ports {
            let what = || format!("the port {} of the bridge {}", port.link, bridge.name);
            let found = links.get(&port.link).ok_or_else(|| Error::Undeclared {
                what: format!("the bridge {}", bridge.name),
                name: port.link.to_string(),
            })?;
            if found.master.as_ref() != Some(&bridge.name) {
                return Err(Error::Mismatched {
                    what: format!("the bridge {}", bridge.name),
                    name: port.link.to_string(),
                    found: "a link that is not its member",
                    wanted: "a member of the bridge, whose master it is",
                });
            }
            if !set.insert(&port.link) {
                return Err(Error::Twice { what: what() });
            }
            tables(&what(), &port.vlans, *vlan_filtering)?;
            if port.on.contains(&PortFlag::Mab)
                && !(port.on.contains(&PortFlag::Locked) && port.on.contains(&PortFlag::Learning))
            {
                return Err(Error::Unbounded {
                    what: what(),
                    why: "a port that learns sources as locked (mab) is locked, and learns",
                });
            }
        }
    }
    Ok(())
}

/// The VLANs of `what`, as a bridge that filters by them -- or, where it
/// does not (`filtering`), none -- takes them.
fn tables(what: &str, vlans: &Vlans, filtering: bool) -> Result<(), Error> {
    if !filtering && !vlans.is_empty() {
        return Err(Error::Unbounded {
            what: what.to_owned(),
            why: "a bridge that does not filter by VLAN keeps no VLANs of a port",
        });
    }
    let mut seen = BTreeSet::new();
    for id in &vlans.tagged {
        if Some(*id) == vlans.untagged {
            return Err(Error::Unbounded {
                what: what.to_owned(),
                why: "a VLAN is untagged or tagged on a port, never both",
            });
        }
        if !seen.insert(id) {
            return Err(Error::Twice {
                what: format!("the VLAN {} of {what}", id.number()),
            });
        }
    }
    Ok(())
}

/// Each network once, on a link of the plan -- or, a session, on its own.
fn networks(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    let mut names = BTreeSet::new();
    let mut carried = BTreeSet::new();
    for network in &plan.networks {
        let what = || format!("the network {}", network.name);
        if !names.insert(&network.name) {
            return Err(Error::Twice { what: what() });
        }
        if !carried.insert(&network.link) {
            return Err(Error::Twice {
                what: format!("the link {} as a network's", network.link),
            });
        }
        match (network.addressing, links.get(&network.link)) {
            (Addressing::Session, Some(found)) => {
                return Err(Error::Mismatched {
                    what: what(),
                    name: network.link.to_string(),
                    found: kind_of(found),
                    wanted: "the session's own link, which the plan declares no link of that \
                             name beside",
                });
            }
            (Addressing::Session, None) => {
                if !plan
                    .sessions
                    .iter()
                    .any(|session| session.network == network.name)
                {
                    return Err(Error::Undeclared {
                        what: what(),
                        name: format!("a session for {}", network.name),
                    });
                }
            }
            (_, None) => {
                return Err(Error::Undeclared {
                    what: what(),
                    name: network.link.to_string(),
                });
            }
            (_, Some(_)) => {}
        }
        if let Some(place) = network.way_out.and_then(|way_out| way_out.place) {
            table(&what(), place.table)?;
        }
    }
    // Each learnt network's routing has a table and rules of its own, asked
    // before what they are to be asked before, for so many and no more.
    if let Some(past) = plan
        .networks
        .iter()
        .filter(|network| network.addressing == Addressing::Learnt)
        .nth(usize::try_from(crate::LEARNT_AT_MOST).unwrap_or(usize::MAX))
    {
        return Err(Error::Unbounded {
            what: format!("the network {}", past.name),
            why: "it is past the machine's forty-fourth learnt network: forty-four have a table \
                  and rules of their own, asked before main or the ways out's places, and no \
                  more",
        });
    }
    Ok(())
}

/// Each address once on its link, a link of the plan. The same address
/// on two links is one the kernel holds, and one a machine has: a
/// tunnel's own end is its wire's address as a host prefix (Q-132,
/// Q-274).
fn addresses(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for address in &plan.addresses {
        let what = || format!("the address {} on {}", address.local, address.link);
        if !links.contains_key(&address.link) {
            return Err(Error::Undeclared {
                what: what(),
                name: address.link.to_string(),
            });
        }
        if !seen.insert((&address.link, address.local.address())) {
            return Err(Error::Twice { what: what() });
        }
    }
    Ok(())
}

/// A link's name a route or a rule may leave by: a link of the plan, or a
/// session's.
fn reachable(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>, name: &InterfaceName) -> bool {
    links.contains_key(name)
        || plan
            .networks
            .iter()
            .any(|network| network.addressing == Addressing::Session && network.link == *name)
}

/// A table a route or a rule names: never 0, which the kernel reads as no
/// table at all.
fn table(what: &str, table: u32) -> Result<(), Error> {
    if table == 0 {
        return Err(Error::Unbounded {
            what: what.to_owned(),
            why: "table 0 is no table (RT_TABLE_UNSPEC)",
        });
    }
    Ok(())
}

/// Each route on a link it can leave by, its router of its family.
fn routes(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for route in &plan.routes {
        let what = format!(
            "the route to {} in table {}",
            route.destination, route.table
        );
        if !reachable(plan, links, &route.link) {
            return Err(Error::Undeclared {
                what,
                name: route.link.to_string(),
            });
        }
        if route
            .gateway
            .is_some_and(|gateway| Family::of(gateway) != route.destination.family())
        {
            return Err(Error::Unbounded {
                what,
                why: "its router is of another family than its destination",
            });
        }
        table(&what, route.table)?;
        // The key the kernel holds a route under, its metric as it holds it.
        if !seen.insert((
            route.destination.network(),
            route.table,
            route.held_metric(),
        )) {
            return Err(Error::Twice { what });
        }
    }
    Ok(())
}

/// Each rule's table, and its suppressed length within the longest prefix.
fn rules(plan: &Plan) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for rule in &plan.rules {
        let what = format!("the {} rule of priority {}", rule.family, rule.priority);
        table(&what, rule.table)?;
        if rule
            .suppress_prefix_length
            .is_some_and(|length| length > 128)
        {
            return Err(Error::Unbounded {
                what,
                why: "it passes over prefixes longer than any address",
            });
        }
        if !seen.insert((
            rule.family,
            rule.priority,
            rule.table,
            rule.mark,
            rule.suppress_prefix_length,
        )) {
            return Err(Error::Twice { what });
        }
    }
    Ok(())
}

/// Each session once, for a network that is one, over a link of the plan.
fn sessions(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for session in &plan.sessions {
        let what = || format!("the session of {}", session.network);
        if !seen.insert(&session.network) {
            return Err(Error::Twice { what: what() });
        }
        if !plan.networks.iter().any(|network| {
            network.name == session.network && network.addressing == Addressing::Session
        }) {
            return Err(Error::Undeclared {
                what: what(),
                name: format!("a network {} that is a session", session.network),
            });
        }
        let over = links.get(&session.over).ok_or_else(|| Error::Undeclared {
            what: what(),
            name: session.over.to_string(),
        })?;
        if !matches!(
            over.kind,
            LinkKind::Ethernet { .. } | LinkKind::Bond { .. } | LinkKind::Vlan { .. }
        ) {
            return Err(Error::Mismatched {
                what: what(),
                name: session.over.to_string(),
                found: kind_of(over),
                wanted: "a wired card, a bond or a VLAN device",
            });
        }
    }
    Ok(())
}

/// Each wireless network once, on a wireless card.
fn wlans(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for wlan in &plan.wlans {
        let what = || format!("the wireless network {}", wlan.network);
        if !seen.insert(&wlan.network) {
            return Err(Error::Twice { what: what() });
        }
        if !plan
            .networks
            .iter()
            .any(|network| network.name == wlan.network)
        {
            return Err(Error::Undeclared {
                what: what(),
                name: wlan.network.to_string(),
            });
        }
        let card = links.get(&wlan.link).ok_or_else(|| Error::Undeclared {
            what: what(),
            name: wlan.link.to_string(),
        })?;
        if !matches!(card.kind, LinkKind::Wireless { .. }) {
            return Err(Error::Mismatched {
                what: what(),
                name: wlan.link.to_string(),
                found: kind_of(card),
                wanted: "a wireless card",
            });
        }
        if wlan.ssid.is_empty() || wlan.ssid.len() > 32 {
            return Err(Error::Unbounded {
                what: what(),
                why: "an SSID is 1 to 32 bytes (IEEE 802.11)",
            });
        }
    }
    Ok(())
}

/// A member's priority and its partner's distinct, each 2 to 254, its
/// interval within RFC 9568's numbers, one group at least; each group's id
/// once among them, each virtual address once and none of the machine's
/// own (decision 0151).
fn vrrp(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    let Some(member) = &plan.vrrp else {
        return Ok(());
    };
    let refused = |why| {
        Err(Error::Unbounded {
            what: "the machine's VRRP membership".to_owned(),
            why,
        })
    };
    if !(2..=254).contains(&member.priority) {
        return refused(
            "a member's priority is 2 to 254: 0 is an active router's leaving, 1 an ineligible \
             member's (decision 0151), 255 the owner of the addresses (RFC 9568, section 5.2.4)",
        );
    }
    if !(2..=254).contains(&member.partner) || member.partner == member.priority {
        return refused(
            "a partner's priority is 2 to 254 and not the member's own: the two members' \
             priorities are distinct (decision 0151)",
        );
    }
    if !(1..=4095).contains(&member.interval) {
        return refused("an interval is 1 to 4095 centiseconds (RFC 9568, section 5.2.7)");
    }
    if member.groups.is_empty() {
        return refused("a member is a member of one group at least");
    }
    let mut ids = BTreeSet::new();
    let mut held = BTreeSet::new();
    for group in &member.groups {
        let what = || format!("the VRRP group {} on {}", group.id, group.link);
        if !links.contains_key(&group.link) {
            return Err(Error::Undeclared {
                what: what(),
                name: group.link.to_string(),
            });
        }
        if !ids.insert(group.id) {
            return Err(Error::Unbounded {
                what: what(),
                why: "a virtual router's id is once among a member's groups, which move together \
                      and each name a virtual MAC address of their own (decision 0151)",
            });
        }
        if group.id == 0 {
            return Err(Error::Unbounded {
                what: what(),
                why: "a virtual router's id is 1 to 255",
            });
        }
        if group.addresses.is_empty() {
            return Err(Error::Unbounded {
                what: what(),
                why: "a group holds one address at least",
            });
        }
        for address in &group.addresses {
            let what = || format!("the virtual address {address} of {}", what());
            if plan
                .addresses
                .iter()
                .any(|own| own.link == group.link && own.local.address() == address.address())
            {
                return Err(Error::Unbounded {
                    what: what(),
                    why: "a virtual address is none of the machine's own on its link: the active \
                          member would hold it twice, and the backup one its partner holds",
                });
            }
            if !held.insert(address.address()) {
                return Err(Error::Unbounded {
                    what: what(),
                    why: "a virtual address belongs to one virtual router, once",
                });
            }
        }
    }
    Ok(())
}
