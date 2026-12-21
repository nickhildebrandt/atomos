// SPDX-License-Identifier: Apache-2.0

//! The plan as a file: JSON, written by one function and read by one,
//! which refuses a plan that does not hold together before anything acts
//! on it.

use std::collections::{BTreeMap, BTreeSet};

use crate::entities::{Addressing, Link, LinkKind, Plan};
use crate::names::InterfaceName;
use crate::prefixes::Family;

/// Why a plan cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bytes are no plan.
    #[error("the network plan is not one: it is no JSON of a plan's form")]
    Malformed(#[source] serde_json::Error),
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
    /// Links that are each other's lower links.
    #[error(
        "the link {name} is, through its parents and masters, below itself: the kernel makes no \
         such link"
    )]
    Cycle {
        /// A link on the cycle.
        name: InterfaceName,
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
        let mut text = serde_json::to_string_pretty(self).unwrap_or_default();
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
    let plan: Plan = serde_json::from_slice(input).map_err(Error::Malformed)?;
    held_together(&plan)?;
    Ok(plan)
}

/// Every check a read plan passes.
fn held_together(plan: &Plan) -> Result<(), Error> {
    let links = links(plan)?;
    lowers(plan, &links)?;
    networks(plan, &links)?;
    addresses(plan, &links)?;
    routes(plan, &links)?;
    rules(plan)?;
    sessions(plan, &links)?;
    wlans(plan, &links)?;
    vrrp(plan, &links)
}

/// The links by name, each once.
fn links(plan: &Plan) -> Result<BTreeMap<&InterfaceName, &Link>, Error> {
    let mut links = BTreeMap::new();
    for link in &plan.links {
        if links.insert(&link.name, link).is_some() {
            return Err(Error::Twice {
                what: format!("the link {}", link.name),
            });
        }
    }
    Ok(links)
}

/// What a link's kind is, in words.
fn kind_of(link: &Link) -> &'static str {
    match link.kind {
        LinkKind::Ethernet => "a wired card",
        LinkKind::Wireless => "a wireless card",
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
        if let LinkKind::Wireguard { peers, .. } = &link.kind {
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
                LinkKind::Bond { .. } => link.kind == LinkKind::Ethernet,
                // A bridge's port carries frames: no radio, which joins a
                // network rather than forwarding one, and no tunnel.
                LinkKind::Bridge { .. } => !matches!(
                    link.kind,
                    LinkKind::Wireless | LinkKind::Wireguard { .. } | LinkKind::Bridge { .. }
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
    // The links each link is over: a VLAN device's or a macvlan link's
    // parent, and a bond's or a bridge's members. A link found again
    // beneath itself is a cycle -- among them a link in the bridge or bond
    // it is on, which the kernel refuses (EBUSY).
    let mut beneath: BTreeMap<&InterfaceName, Vec<&InterfaceName>> = BTreeMap::new();
    for link in &plan.links {
        if let LinkKind::Vlan { parent, .. } | LinkKind::Macvlan { parent, .. } = &link.kind {
            beneath.entry(&link.name).or_default().push(parent);
        }
        if let Some(master) = &link.master {
            beneath.entry(master).or_default().push(&link.name);
        }
    }
    for link in &plan.links {
        let mut seen = BTreeSet::new();
        let mut next: Vec<&InterfaceName> = beneath.get(&link.name).cloned().unwrap_or_default();
        while let Some(lower) = next.pop() {
            if *lower == link.name {
                return Err(Error::Cycle {
                    name: link.name.clone(),
                });
            }
            if seen.insert(lower) {
                next.extend(beneath.get(lower).into_iter().flatten());
            }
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
            LinkKind::Ethernet | LinkKind::Bond { .. } | LinkKind::Vlan { .. }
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
        if card.kind != LinkKind::Wireless {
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

/// Each VRRP group's id once among the member's groups, within RFC 9568's
/// numbers, all of them with the member's one priority and preemption
/// delay, and each virtual address once and none of the machine's own.
fn vrrp(plan: &Plan, links: &BTreeMap<&InterfaceName, &Link>) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    let mut held = BTreeSet::new();
    for group in &plan.vrrp {
        let what = || format!("the VRRP group {} on {}", group.id, group.link);
        if !links.contains_key(&group.link) {
            return Err(Error::Undeclared {
                what: what(),
                name: group.link.to_string(),
            });
        }
        if !seen.insert((&group.link, group.id)) {
            return Err(Error::Twice { what: what() });
        }
        if plan
            .vrrp
            .iter()
            .any(|other| other.id == group.id && other.link != group.link)
        {
            return Err(Error::Unbounded {
                what: what(),
                why: "a virtual router's id is once among a member's groups, which the link of \
                      the pair's own carries together (decision 0151)",
            });
        }
        if group.id == 0 {
            return Err(Error::Unbounded {
                what: what(),
                why: "a virtual router's id is 1 to 255",
            });
        }
        if !(2..=254).contains(&group.priority) {
            return Err(Error::Unbounded {
                what: what(),
                why: "a member's priority is 2 to 254: 0 is an active router's leaving, 1 an \
                      ineligible member's (decision 0151), 255 the owner of the addresses (RFC \
                      9568, section 5.2.4)",
            });
        }
        if group.addresses.is_empty() {
            return Err(Error::Unbounded {
                what: what(),
                why: "a group holds one address at least",
            });
        }
        if plan
            .vrrp
            .first()
            .is_some_and(|first| first.priority != group.priority)
        {
            return Err(Error::Unbounded {
                what: what(),
                why: "a member's groups move together and share its one priority (decision 0151)",
            });
        }
        if plan
            .vrrp
            .first()
            .is_some_and(|first| first.preemption_delay != group.preemption_delay)
        {
            return Err(Error::Unbounded {
                what: what(),
                why: "a member's groups move together and share its one preemption delay \
                      (decision 0151)",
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
