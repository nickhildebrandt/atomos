// SPDX-License-Identifier: Apache-2.0

//! Contradictions in what the firewall permits.
//!
//! Every route is a permission and nothing denies, so there is no precedence
//! to check. What is left is whether each permission refers to things that
//! exist and whether it can be enforced at all.
//!
//! **A port number is not protected.** There used to be a check here refusing
//! 53, 67, 68 and 123 in any route, and it was too blunt: those are numbers,
//! and a user may perfectly well run their own service on one. What needs
//! protecting is atomos's *own* resolver, DHCP server and time service — and
//! that is not a property of a user's route.
//!
//! Their reachability follows from the network role and from this matrix
//! together: Unbound is one process on several addresses, not a resolver per
//! network, so a client on A reaches the resolver serving B exactly when A to
//! B is permitted. That is derived as an expectation
//! ([`crate::expectations`]) rather than forbidden here, because it is a
//! consequence of the configuration rather than a mistake in it.

use std::collections::{BTreeMap, BTreeSet};

use super::{Anchor, Contradiction, location};
use crate::Spanned;
use crate::error::{Error, Location};
use crate::schema::Config;
use crate::schema::firewall::{Port, Rated, Route, Way, parse_port};
use crate::schema::networks::{Role, mask, parse_cidr, parse_octets, parse_range};
use crate::schema::units::Rate;

/// Every firewall check.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    groups_are_named_once(path, config)?;
    a_group_names_somebody(path, config)?;
    groups_sit_on_a_declared_network(path, config)?;
    clients_sit_inside_their_network(path, config)?;
    a_reserved_address_is_one_machine_s(path, config)?;
    a_client_nobody_reserved_is_outside_the_pool(path, config)?;
    routes_name_declared_networks(path, config)?;
    routes_have_two_ends(path, config)?;
    no_route_comes_from_the_internet(path, config)?;
    a_route_out_crosses_every_way_out(path, config)?;
    routes_name_declared_groups(path, config)?;
    a_rate_has_a_route_to_limit(path, config)?;
    a_ceiling_has_connections_to_hold(path, config)?;
    groups_are_used_from_their_own_network(path, config)?;
    each_permission_is_stated_once(path, config)?;
    no_port_is_open_and_narrowed(path, config)?;
    a_machine_that_serves_nothing_routes_nothing(path, config)?;
    Ok(())
}

fn groups_are_named_once(path: &str, config: &Config) -> Result<(), Error> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for group in &config.firewall.client_groups {
        let name = group.name.value.as_str();
        if let Some(there) = seen.get(name) {
            return Err(pair(
                path,
                format!("two groups are both called {name:?}"),
                (
                    location(&group.name),
                    "firewall.client_groups.name",
                    format!("declares {name:?}"),
                ),
                Some((
                    *there,
                    "firewall.client_groups.name",
                    "already declared here".to_owned(),
                )),
                "a route naming this group would mean one of the two",
            ));
        }
        seen.insert(name, location(&group.name));
    }
    Ok(())
}

/// A group with nobody in it narrows a route to nobody.
///
/// Which is a permission that permits nothing, written as though it permitted
/// something — the shape of a file somebody edited halfway. It is refused
/// rather than built, because the built version works: the route exists, the
/// set exists, and nothing ever crosses.
fn a_group_names_somebody(path: &str, config: &Config) -> Result<(), Error> {
    for group in &config.firewall.client_groups {
        if !group.clients.is_empty() {
            continue;
        }
        return Err(pair(
            path,
            format!("group {:?} has no clients in it", group.name.value),
            (
                location(&group.name),
                "firewall.client_groups.clients",
                "names nobody".to_owned(),
            ),
            None,
            "a route narrowed to this group would permit nothing; name the clients, or \
             delete the group and the routes that use it",
        ));
    }
    Ok(())
}

fn groups_sit_on_a_declared_network(path: &str, config: &Config) -> Result<(), Error> {
    for group in &config.firewall.client_groups {
        if config
            .networks
            .iter()
            .any(|n| n.name.value == group.network.value)
        {
            continue;
        }
        return Err(pair(
            path,
            format!(
                "group {:?} is on a network called {:?}, which is not declared",
                group.name.value, group.network.value
            ),
            (
                location(&group.network),
                "firewall.client_groups.network",
                format!("names {:?}", group.network.value),
            ),
            None,
            &known_networks(config),
        ));
    }
    Ok(())
}

/// A client is another host on its own network. Outside the network, a rule
/// about it never matches; at the network's own or broadcast address, no
/// host answers from it; at this machine's address, it is not another one --
/// and a reservation would hand that address out.
fn clients_sit_inside_their_network(path: &str, config: &Config) -> Result<(), Error> {
    // Groups whose network exists and has a static address. The existence is
    // guaranteed by groups_sit_on_a_declared_network above; a network without
    // a static address has no range to be outside of, so there is nothing to
    // check there.
    let scoped = config.firewall.client_groups.iter().filter_map(|group| {
        let network = config
            .networks
            .iter()
            .find(|n| n.name.value == group.network.value)?;
        let cidr = parse_cidr(&network.address.value)?;
        Some((group, network, cidr))
    });

    for (group, network, (octets, prefix)) in scoped {
        let mask = mask(prefix);
        let own = u32::from_be_bytes(octets);
        let base = own & mask;

        // Level one accepted every address, so each one parses.
        let clients = group
            .clients
            .iter()
            .filter_map(|client| parse_octets(&client.address.value).map(|a| (client, a)));

        for (client, address) in clients {
            let address = u32::from_be_bytes(address);
            let (what, remedy) = if address & mask != base {
                (
                    "is not on",
                    "a rule about an address that cannot appear on that network is a rule that \
                     never matches, and it looks like it does",
                )
            } else if address == own {
                (
                    "is this machine's own address on",
                    "a client is another machine; what this machine itself may do is the \
                     firewall's own rules, and a reservation would hand its address out",
                )
            } else if prefix <= 30 && (address == base || address == base | !mask) {
                (
                    "is the network or broadcast address of",
                    "no machine answers from either, so a rule about it never matches; give \
                     the client the address it has",
                )
            } else {
                continue;
            };
            return Err(pair(
                path,
                format!("{} {what} {:?}", client.address.value, group.network.value),
                (
                    location(&client.address),
                    "firewall.client_groups.clients.address",
                    client.address.value.clone(),
                ),
                Some((
                    location(&network.address),
                    "networks.address",
                    format!("{:?} is {}", network.name.value, network.address.value),
                )),
                remedy,
            ));
        }
    }
    Ok(())
}

/// A client bound to its hardware is a reservation Kea hands it: one
/// address for one machine on a network. The same client in two groups is the
/// same reservation, written once; an address with two hardware addresses, or
/// a machine with two addresses, is two answers to one question -- and
/// Kea refuses to start on it.
fn a_reserved_address_is_one_machine_s(path: &str, config: &Config) -> Result<(), Error> {
    let mut by_address: BTreeMap<(&str, &str), (&str, Location)> = BTreeMap::new();
    let mut by_hardware: BTreeMap<(&str, &str), (&str, Location)> = BTreeMap::new();
    for group in &config.firewall.client_groups {
        let network = group.network.value.as_str();
        for client in &group.clients {
            let Some(mac) = &client.mac else {
                continue;
            };
            // One spelling of each, which the schema holds them to.
            let (ip, hardware) = (client.address.value.as_str(), mac.value.as_str());
            let here = location(&client.address);
            let clash = match (
                by_address.get(&(network, ip)),
                by_hardware.get(&(network, hardware)),
            ) {
                (Some((other, there)), _) if *other != hardware => Some((
                    format!(
                        "{ip} is reserved for two machines, {other} and {}",
                        mac.value
                    ),
                    *there,
                )),
                (_, Some((other, there))) if *other != ip => Some((
                    format!(
                        "the machine {} is reserved two addresses, {other} and {ip}",
                        mac.value
                    ),
                    *there,
                )),
                _ => None,
            };
            if let Some((problem, there)) = clash {
                return Err(pair(
                    path,
                    problem,
                    (
                        here,
                        "firewall.client_groups.clients.address",
                        "reserved here".to_owned(),
                    ),
                    Some((
                        there,
                        "firewall.client_groups.clients.address",
                        "and here".to_owned(),
                    )),
                    "a reservation is one address for one machine: give each machine its own \
                     address, and the same machine the same one in every group it is in",
                ));
            }
            by_address.insert((network, ip), (hardware, here));
            by_hardware.insert((network, hardware), (ip, here));
        }
    }
    Ok(())
}

/// An address the pool may hand out is not one a rule can be about — unless it
/// is reserved.
///
/// A client written with its `mac` gets a reservation, and Kea hands a
/// reserved address to nobody else. One written with only its address does
/// not: inside the pool, DHCP may give that address to another machine, and
/// the rule written for the first one then applies to the second.
fn a_client_nobody_reserved_is_outside_the_pool(path: &str, config: &Config) -> Result<(), Error> {
    // Every client without a hardware address, with the pool of its network
    // where there is one. That the network exists and that every address and
    // range parses was settled by the checks before this one.
    let unreserved = config.firewall.client_groups.iter().flat_map(|group| {
        let pool = config
            .networks
            .iter()
            .find(|n| n.name.value == group.network.value)
            .and_then(|network| {
                let dhcp = network.dhcp.as_ref()?;
                Some((network, dhcp, parse_range(&dhcp.range.value)?))
            });
        group
            .clients
            .iter()
            .filter(|client| client.mac.is_none())
            .filter_map(move |client| {
                Some((group, client, pool?, parse_octets(&client.address.value)?))
            })
    });
    let mut inside = unreserved.filter(|(_, _, (_, _, (first, last)), address)| {
        (*first..=*last).contains(&u32::from_be_bytes(*address))
    });
    let Some((group, client, (network, dhcp, _), _)) = inside.next() else {
        return Ok(());
    };
    Err(pair(
        path,
        format!(
            "{} is in the pool {:?} hands out, and nothing reserves it",
            client.address.value, network.name.value
        ),
        (
            location(&client.address),
            "firewall.client_groups.clients.address",
            format!(
                "{} in group {:?}, with no mac",
                client.address.value, group.name.value
            ),
        ),
        Some((
            location(&dhcp.range),
            "networks.dhcp.range",
            format!("hands out {}", dhcp.range.value),
        )),
        "DHCP may give this address to another machine, and the rule written for this one \
         would then apply to that one. Write the client's mac as well, which reserves the \
         address for it, or give it an address outside the range",
    ))
}

fn routes_name_declared_networks(path: &str, config: &Config) -> Result<(), Error> {
    for route in &config.firewall.routes {
        for (end, field) in [
            (&route.from, "firewall.routes.from"),
            (&route.to, "firewall.routes.to"),
        ] {
            if config.networks.iter().any(|n| n.name.value == end.value) {
                continue;
            }
            return Err(pair(
                path,
                format!(
                    "a route names a network called {:?}, which is not declared",
                    end.value
                ),
                (location(end), field, format!("names {:?}", end.value)),
                None,
                &known_networks(config),
            ));
        }
    }
    Ok(())
}

fn routes_have_two_ends(path: &str, config: &Config) -> Result<(), Error> {
    for route in &config.firewall.routes {
        if route.from.value != route.to.value {
            continue;
        }
        return Err(pair(
            path,
            format!("a route goes from {:?} to itself", route.from.value),
            (
                location(&route.from),
                "firewall.routes.from",
                route.from.value.clone(),
            ),
            Some((
                location(&route.to),
                "firewall.routes.to",
                "the same network".to_owned(),
            )),
            "traffic within one network does not pass through this host, so the route has no \
             effect -- and reads as though it does",
        ));
    }
    Ok(())
}

/// A route to one of a machine's several ways out is a route to the
/// internet, and its traffic leaves by whichever is taken (Q-272): when the
/// first fails, by the next. A network routed to one and not to another is
/// cut off the moment the other is taken -- one routing table, one default
/// route -- so a route out names every way out, or none.
fn a_route_out_crosses_every_way_out(path: &str, config: &Config) -> Result<(), Error> {
    let ways = config.ways_out();
    if ways.len() < 2 {
        return Ok(());
    }
    for route in &config.firewall.routes {
        if !ways.iter().any(|way| way.name.value == route.to.value) {
            continue;
        }
        let Some(missing) = ways.iter().find(|way| {
            !config.firewall.routes.iter().any(|other| {
                other.from.value == route.from.value && other.to.value == way.name.value
            })
        }) else {
            continue;
        };
        return Err(pair(
            path,
            format!(
                "a route from {:?} to {:?}, one of the machine's ways out, and none to {:?}",
                route.from.value, route.to.value, missing.name.value
            ),
            (
                location(&route.to),
                "firewall.routes.to",
                format!("routes {:?} out by {:?}", route.from.value, route.to.value),
            ),
            Some((
                location(&missing.name),
                "networks.name",
                format!(
                    "{:?}, the way out taken when {:?} is not",
                    missing.name.value, route.to.value
                ),
            )),
            "a route out is a route to the internet, and leaves by whichever way out is taken: \
             route the network to each of them alike, or to none",
        ));
    }
    Ok(())
}

/// The internet reaches services, never ports, and never a network
/// (Q-336): a route from a network the internet reaches into would forward
/// what anybody on the internet starts into every host of the network
/// behind, for a whole network at once. A service is named for the internet
/// one by one, and said; a route from it is refused (found by the audit of
/// the configuration's principles, M3.27).
fn no_route_comes_from_the_internet(path: &str, config: &Config) -> Result<(), Error> {
    for route in &config.firewall.routes {
        let Some(exposed) = config
            .networks
            .iter()
            .filter(|network| network.name.value == route.from.value)
            .find_map(|network| network.marked_exposed())
        else {
            continue;
        };
        return Err(pair(
            path,
            format!(
                "a route goes from {:?}, which is a network the internet reaches into, to {:?}",
                route.from.value, route.to.value
            ),
            (
                location(&route.from),
                "firewall.routes.from",
                format!("forwards what starts on {:?}", route.from.value),
            ),
            Some((
                location(exposed),
                "networks.internet",
                "exposed: the internet reaches in here".to_owned(),
            )),
            "the internet reaches services, never a network: name the service's \
             `reachable_from` for it, or reach the network from outside through a WireGuard \
             access, and route the access's network to it. What the \
             network behind starts towards the internet, and the answers to it, need no \
             route from the internet's side: write the route the other way",
        ));
    }
    Ok(())
}

fn routes_name_declared_groups(path: &str, config: &Config) -> Result<(), Error> {
    for route in &config.firewall.routes {
        for named in &route.client_groups {
            if config
                .firewall
                .client_groups
                .iter()
                .any(|g| g.name.value == named.value)
            {
                continue;
            }
            let known: Vec<&str> = config
                .firewall
                .client_groups
                .iter()
                .map(|g| g.name.value.as_str())
                .collect();
            return Err(pair(
                path,
                format!(
                    "a route is limited to {:?}, which is not a group",
                    named.value
                ),
                (
                    location(named),
                    "firewall.routes.client_groups",
                    format!("names {:?}", named.value),
                ),
                None,
                &if known.is_empty() {
                    "no groups are declared at all".to_owned()
                } else {
                    format!("the declared groups are: {}", known.join(", "))
                },
            ));
        }
    }
    Ok(())
}

/// The first rate a route, a group or a client is held to, and its field
/// under `at`.
fn held<'a>(rated: Rated<'a>, at: &str) -> Option<(&'a Spanned<Rate>, String)> {
    Way::BOTH
        .into_iter()
        .find_map(|way| Some((rated.way(way)?, rated.field(at, way))))
}

/// A group's rates, and its clients', limit the routes narrowed to the group.
///
/// So a rate on a group no route lists in `groups` limits nothing, and is the
/// same kind of sentence as a group with nobody in it: written as though it
/// did something (Q-089). The group itself is not refused -- a client with a
/// `mac` gets its DHCP reservation from it -- only the rate.
fn a_rate_has_a_route_to_limit(path: &str, config: &Config) -> Result<(), Error> {
    for group in &config.firewall.client_groups {
        let name = group.name.value.as_str();
        let narrowed = config
            .firewall
            .routes
            .iter()
            .any(|route| route.client_groups.iter().any(|only| only.value == name));
        if narrowed {
            continue;
        }
        let rates = group
            .rated()
            .and_then(|rated| held(rated, "firewall.client_groups"))
            .into_iter()
            .chain(group.clients.iter().filter_map(|client| {
                client
                    .rated()
                    .and_then(|rated| held(rated, "firewall.client_groups.clients"))
            }));
        if let Some((rate, field)) = rates.into_iter().next() {
            return Err(pair(
                path,
                format!("a rate in group {name:?}, which no route is narrowed to"),
                (
                    location(rate),
                    &field,
                    format!("{}, which limits nothing", rate.value),
                ),
                Some((
                    location(&group.name),
                    "firewall.client_groups.name",
                    "and no route lists this group in `groups`".to_owned(),
                )),
                "a group's rates apply to the routes narrowed to it with `groups`: narrow a \
                 route to the group, or take the rate out -- the group may stay for its \
                 clients' address reservations",
            ));
        }
    }
    Ok(())
}

/// A group's ceilings hold its clients' forwarded connections, which only
/// a route from their network carries -- one open to all of it, or narrowed
/// to this group. Without one the ceilings hold nothing, the same kind of
/// sentence as a rate no route applies (Q-089, Q-156).
fn a_ceiling_has_connections_to_hold(path: &str, config: &Config) -> Result<(), Error> {
    for group in &config.firewall.client_groups {
        let Some(connections) = &group.connections else {
            continue;
        };
        let name = group.name.value.as_str();
        let carried = config.firewall.routes.iter().any(|route| {
            route.from.value == group.network.value
                && (route.client_groups.is_empty()
                    || route.client_groups.iter().any(|only| only.value == name))
        });
        if carried {
            continue;
        }
        return Err(pair(
            path,
            format!("ceilings in group {name:?}, whose clients no route carries"),
            (
                location(connections),
                "firewall.client_groups.connections",
                "ceilings on forwarded connections, which hold nothing".to_owned(),
            ),
            Some((
                location(&group.network),
                "firewall.client_groups.network",
                format!(
                    "and no route from {:?} carries this group's clients",
                    group.network.value
                ),
            )),
            "a group's ceilings hold the connections its clients have forwarded: a route from \
             its network carries them, or take the ceilings out -- the group may stay for its \
             clients' address reservations",
        ));
    }
    Ok(())
}

/// A group names clients on one network. Using it to narrow a route that
/// starts somewhere else narrows nothing: none of those clients is ever the
/// source.
fn groups_are_used_from_their_own_network(path: &str, config: &Config) -> Result<(), Error> {
    // routes_name_declared_groups ran first, so every name resolves.
    let used = config.firewall.routes.iter().flat_map(|route| {
        route.client_groups.iter().filter_map(move |named| {
            let group = config
                .firewall
                .client_groups
                .iter()
                .find(|g| g.name.value == named.value)?;
            Some((route, named, group))
        })
    });

    for (route, named, group) in used {
        {
            if group.network.value == route.from.value {
                continue;
            }
            return Err(pair(
                path,
                format!(
                    "group {:?} is on {:?}, and the route comes from {:?}",
                    named.value, group.network.value, route.from.value
                ),
                (
                    location(named),
                    "firewall.routes.client_groups",
                    format!("limits the route to {:?}", named.value),
                ),
                Some((
                    location(&group.network),
                    "firewall.client_groups.network",
                    format!("but the group is on {:?}", group.network.value),
                )),
                "none of those clients is ever the source of this traffic, so the limit \
                 permits nothing while reading as though it permits something",
            ));
        }
    }
    Ok(())
}

/// The ports an entry carries, or `None` for every TCP and UDP port.
fn ports_of(route: &Route) -> Option<BTreeSet<Port>> {
    // Level one accepted every port, so each one parses.
    (!route.ports.is_empty()).then(|| {
        route
            .ports
            .iter()
            .filter_map(|port| parse_port(&port.value))
            .collect()
    })
}

/// Whether an entry carrying `wide` carries every port one carrying `narrow`
/// does.
fn carries_all_of(wide: Option<&BTreeSet<Port>>, narrow: Option<&BTreeSet<Port>>) -> bool {
    match (wide, narrow) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(wide), Some(narrow)) => narrow.is_subset(wide),
    }
}

/// Two entries for the same pair and the same clients. Harmless to enforce,
/// and a sign that a reader and a writer disagree about what the list means:
/// where one carries every port of the other it adds nothing, and otherwise
/// one entry with the ports of both says the same.
fn each_permission_is_stated_once(path: &str, config: &Config) -> Result<(), Error> {
    let mut seen: BTreeMap<(&str, &str, BTreeSet<&str>), &Route> = BTreeMap::new();
    for route in &config.firewall.routes {
        let mut carried: BTreeMap<Port, Location> = BTreeMap::new();
        // Level one accepted every port, so each one parses.
        let ports = route
            .ports
            .iter()
            .filter_map(|written| Some((parse_port(&written.value)?, written)));
        for (port, written) in ports {
            if let Some(there) = carried.insert(port, location(written)) {
                return Err(pair(
                    path,
                    format!("{} is written twice in one entry", written.value),
                    (
                        location(written),
                        "firewall.routes.ports",
                        "the same protocol and port".to_owned(),
                    ),
                    Some((there, "firewall.routes.ports", "as here".to_owned())),
                    "keep one",
                ));
            }
        }

        let only = route
            .client_groups
            .iter()
            .map(|o| o.value.as_str())
            .collect();
        let key = (route.from.value.as_str(), route.to.value.as_str(), only);
        let Some(earlier) = seen.get(&key) else {
            seen.insert(key, route);
            continue;
        };
        let (mine, theirs) = (ports_of(route), ports_of(earlier));
        let (problem, remedy) = if carries_all_of(mine.as_ref(), theirs.as_ref())
            || carries_all_of(theirs.as_ref(), mine.as_ref())
        {
            (
                "is permitted twice",
                "keep the one that carries every port the other does. Two entries that permit \
                 the same thing differ only in what a reader thinks they mean",
            )
        } else {
            (
                "is written as two entries for the same clients",
                "write one entry with the ports of both, which says the same. A route's rate \
                 counts everything that crosses the pair, so two entries' rates are two \
                 ceilings on the same traffic, and the stricter one bites first",
            )
        };
        return Err(pair(
            path,
            format!("{} to {} {problem}", route.from.value, route.to.value),
            (
                location(&route.from),
                "firewall.routes.from",
                "the same source, destination and clients as an earlier entry".to_owned(),
            ),
            Some((
                location(&earlier.from),
                "firewall.routes.from",
                "the earlier entry".to_owned(),
            )),
            remedy,
        ));
    }
    Ok(())
}

/// A pair may be open to its whole source network on some ports and narrowed
/// to groups on others -- the web for everyone, SSH for the administrators --
/// but no port may be both (Q-095).
///
/// A port in both would be permitted to everyone and also, it reads, only to
/// the groups: two answers to who may use it, and the open one is what holds,
/// so the narrowed one says something false. An open entry with no ports
/// carries every port, so any narrowed entry beside it shares one; a narrowed
/// entry with no ports is everything *else* for its groups, and shares none
/// with an open entry that names its ports.
fn no_port_is_open_and_narrowed(path: &str, config: &Config) -> Result<(), Error> {
    let mut open: BTreeMap<(&str, &str), &Route> = BTreeMap::new();
    for route in &config.firewall.routes {
        if route.client_groups.is_empty() {
            open.insert((route.from.value.as_str(), route.to.value.as_str()), route);
        }
    }
    for route in &config.firewall.routes {
        if route.client_groups.is_empty() {
            continue;
        }
        let Some(wide) = open.get(&(route.from.value.as_str(), route.to.value.as_str())) else {
            continue;
        };
        let shared = match (ports_of(wide), ports_of(route)) {
            (None, _) => None,
            (Some(_), None) => continue,
            (Some(wide), Some(narrow)) => match wide.intersection(&narrow).next() {
                Some(port) => Some(*port),
                None => continue,
            },
        };
        let problem = shared.map_or_else(
            || "is open to the whole network on every port and narrowed to groups".to_owned(),
            |port| {
                format!(
                    "has {} open to the whole network and narrowed to groups",
                    port.written()
                )
            },
        );
        return Err(pair(
            path,
            format!("{} to {} {problem}", route.from.value, route.to.value),
            (
                location(&route.client_groups[0]),
                "firewall.routes.client_groups",
                "limits the pair to these groups".to_owned(),
            ),
            Some((
                location(&wide.from),
                "firewall.routes.from",
                "and here it is open to all of it".to_owned(),
            )),
            "a port is either everyone's or the groups', and the open entry is what holds: \
             take it out of one of the two entries. A pair may be open on some ports and \
             narrowed on others",
        ));
    }
    Ok(())
}

/// A machine that runs no network of its own is not a router, and a route
/// through it would silently do nothing — or, worse, quietly make it one.
fn a_machine_that_serves_nothing_routes_nothing(path: &str, config: &Config) -> Result<(), Error> {
    if config
        .networks
        .iter()
        .any(|n| n.role.value == Role::Provider)
    {
        return Ok(());
    }
    let Some(route) = config.firewall.routes.first() else {
        return Ok(());
    };
    Err(pair(
        path,
        "this machine runs no network of its own and is asked to route".to_owned(),
        (
            location(&route.from),
            "firewall.routes.from",
            format!("{} to {}", route.from.value, route.to.value),
        ),
        None,
        "every network here is one somebody else runs, so there is nothing to route between. \
         Declare a network with `role: provider` if this machine is meant to be a router",
    ))
}

/// The networks the configuration declares, as the sentence a refusal ends
/// with: the one place a mistyped network name is told what it could have
/// been, here and in `wireguard`'s refusals alike.
pub(super) fn known_networks(config: &Config) -> String {
    let known: Vec<&str> = config
        .networks
        .iter()
        .map(|n| n.name.value.as_str())
        .collect();
    if known.is_empty() {
        "no networks are declared at all; add them under `networks`".to_owned()
    } else {
        format!("the declared networks are: {}", known.join(", "))
    }
}

fn pair(
    path: &str,
    problem: String,
    here: (Location, &str, String),
    there: Option<(Location, &str, String)>,
    remedy: &str,
) -> Error {
    Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            location: here.0,
            field: here.1.to_owned(),
            note: here.2,
        },
        related: there.map_or_default(|(location, field, note)| {
            vec![Anchor {
                location,
                field: field.to_owned(),
                note,
            }]
        }),
        remedy: remedy.to_owned(),
    }
    .at()
}
