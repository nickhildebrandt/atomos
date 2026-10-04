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
//! together: dnsmasq is one process on several interfaces, not a resolver per
//! network, so a client on A reaches the resolver serving B exactly when A to
//! B is permitted. That is derived as an expectation
//! ([`crate::expectations`]) rather than forbidden here, because it is a
//! consequence of the configuration rather than a mistake in it.

use std::collections::BTreeMap;

use super::{Anchor, Contradiction, location};
use crate::error::{ConfigError, Location};
use crate::schema::{
    Config, Role, networks::parse_cidr, networks::parse_octets, networks::parse_range,
};

/// Every firewall check.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    groups_are_named_once(path, config)?;
    a_group_names_somebody(path, config)?;
    groups_sit_on_a_declared_network(path, config)?;
    clients_sit_inside_their_network(path, config)?;
    a_client_nobody_reserved_is_outside_the_pool(path, config)?;
    routes_name_declared_networks(path, config)?;
    routes_have_two_ends(path, config)?;
    routes_name_declared_groups(path, config)?;
    groups_are_used_from_their_own_network(path, config)?;
    each_permission_is_stated_once(path, config)?;
    a_pair_is_either_open_or_narrowed(path, config)?;
    a_machine_that_serves_nothing_routes_nothing(path, config)?;
    Ok(())
}

fn groups_are_named_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for group in &config.firewall.groups {
        let name = group.name.value.as_str();
        if let Some(there) = seen.get(name) {
            return Err(pair(
                path,
                format!("two groups are both called {name:?}"),
                (
                    location(&group.name),
                    "firewall.groups.name",
                    format!("declares {name:?}"),
                ),
                Some((
                    *there,
                    "firewall.groups.name",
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
fn a_group_names_somebody(path: &str, config: &Config) -> Result<(), ConfigError> {
    for group in &config.firewall.groups {
        if !group.clients.is_empty() {
            continue;
        }
        return Err(pair(
            path,
            format!("group {:?} has no clients in it", group.name.value),
            (
                location(&group.name),
                "firewall.groups.clients",
                "names nobody".to_owned(),
            ),
            None,
            "a route narrowed to this group would permit nothing; name the clients, or \
             delete the group and the routes that use it",
        ));
    }
    Ok(())
}

fn groups_sit_on_a_declared_network(path: &str, config: &Config) -> Result<(), ConfigError> {
    for group in &config.firewall.groups {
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
                "firewall.groups.network",
                format!("names {:?}", group.network.value),
            ),
            None,
            &known_networks(config),
        ));
    }
    Ok(())
}

/// A client outside its own network is a rule that never matches.
fn clients_sit_inside_their_network(path: &str, config: &Config) -> Result<(), ConfigError> {
    // Groups whose network exists and has a static address. The existence is
    // guaranteed by groups_sit_on_a_declared_network above; a network without
    // a static address has no range to be outside of, so there is nothing to
    // check there.
    let scoped = config.firewall.groups.iter().filter_map(|group| {
        let network = config
            .networks
            .iter()
            .find(|n| n.name.value == group.network.value)?;
        let cidr = parse_cidr(&network.address.value)?;
        Some((group, network, cidr))
    });

    for (group, network, (octets, prefix)) in scoped {
        let mask = u32::MAX << (32 - u32::from(prefix));
        let base = u32::from_be_bytes(octets) & mask;

        // Level one accepted every address, so each one parses.
        let clients = group
            .clients
            .iter()
            .filter_map(|client| parse_octets(&client.ip.value).map(|a| (client, a)));

        for (client, address) in clients {
            if u32::from_be_bytes(address) & mask == base {
                continue;
            }
            return Err(pair(
                path,
                format!("{} is not on {:?}", client.ip.value, group.network.value),
                (
                    location(&client.ip),
                    "firewall.groups.clients.ip",
                    client.ip.value.clone(),
                ),
                Some((
                    location(&network.address),
                    "networks.address",
                    format!("{:?} is {}", network.name.value, network.address.value),
                )),
                "a rule about an address that cannot appear on that network is a rule that \
                 never matches, and it looks like it does",
            ));
        }
    }
    Ok(())
}

/// An address the pool may hand out is not one a rule can be about — unless it
/// is reserved.
///
/// A client written with its `mac` gets a reservation, and dnsmasq hands a
/// reserved address to nobody else. One written with only its address does
/// not: inside the pool, DHCP may give that address to another machine, and
/// the rule written for the first one then applies to the second.
fn a_client_nobody_reserved_is_outside_the_pool(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
    // Every client without a hardware address, with the pool of its network
    // where there is one. That the network exists and that every address and
    // range parses was settled by the checks before this one.
    let unreserved = config.firewall.groups.iter().flat_map(|group| {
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
            .filter_map(move |client| Some((group, client, pool?, parse_octets(&client.ip.value)?)))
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
            client.ip.value, network.name.value
        ),
        (
            location(&client.ip),
            "firewall.groups.clients.ip",
            format!(
                "{} in group {:?}, with no mac",
                client.ip.value, group.name.value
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

fn routes_name_declared_networks(path: &str, config: &Config) -> Result<(), ConfigError> {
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

fn routes_have_two_ends(path: &str, config: &Config) -> Result<(), ConfigError> {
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

fn routes_name_declared_groups(path: &str, config: &Config) -> Result<(), ConfigError> {
    for route in &config.firewall.routes {
        for named in &route.only {
            if config
                .firewall
                .groups
                .iter()
                .any(|g| g.name.value == named.value)
            {
                continue;
            }
            let known: Vec<&str> = config
                .firewall
                .groups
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
                    "firewall.routes.only",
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

/// A group names clients on one network. Using it to narrow a route that
/// starts somewhere else narrows nothing: none of those clients is ever the
/// source.
fn groups_are_used_from_their_own_network(path: &str, config: &Config) -> Result<(), ConfigError> {
    // routes_name_declared_groups ran first, so every name resolves.
    let used = config.firewall.routes.iter().flat_map(|route| {
        route.only.iter().filter_map(move |named| {
            let group = config
                .firewall
                .groups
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
                    "firewall.routes.only",
                    format!("limits the route to {:?}", named.value),
                ),
                Some((
                    location(&group.network),
                    "firewall.groups.network",
                    format!("but the group is on {:?}", group.network.value),
                )),
                "none of those clients is ever the source of this traffic, so the limit \
                 permits nothing while reading as though it permits something",
            ));
        }
    }
    Ok(())
}

/// The same permission written twice. Harmless to enforce, and a sign that a
/// reader and a writer disagree about what the list means.
fn each_permission_is_stated_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<(String, String, Vec<String>), Location> = BTreeMap::new();
    for route in &config.firewall.routes {
        let mut only: Vec<String> = route.only.iter().map(|o| o.value.clone()).collect();
        only.sort();
        let key = (route.from.value.clone(), route.to.value.clone(), only);
        if let Some(there) = seen.get(&key) {
            return Err(pair(
                path,
                format!(
                    "{} to {} is permitted twice",
                    route.from.value, route.to.value
                ),
                (
                    location(&route.from),
                    "firewall.routes.from",
                    "the same source, destination and limit".to_owned(),
                ),
                Some((
                    *there,
                    "firewall.routes.from",
                    "already permitted here".to_owned(),
                )),
                "keep one. Two entries that permit the same thing differ only in what a \
                 reader thinks they mean",
            ));
        }
        seen.insert(key, location(&route.from));
    }
    Ok(())
}

/// One entry for a pair without `only` already permits the whole network, so a
/// second entry narrowing the same pair permits nothing extra and reads as
/// though it restricts something.
fn a_pair_is_either_open_or_narrowed(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut wide: BTreeMap<(&str, &str), Location> = BTreeMap::new();
    for route in &config.firewall.routes {
        if route.only.is_empty() {
            wide.insert(
                (route.from.value.as_str(), route.to.value.as_str()),
                location(&route.from),
            );
        }
    }
    for route in &config.firewall.routes {
        if route.only.is_empty() {
            continue;
        }
        let Some(there) = wide.get(&(route.from.value.as_str(), route.to.value.as_str())) else {
            continue;
        };
        return Err(pair(
            path,
            format!(
                "{} to {} is permitted for everyone and also for named groups",
                route.from.value, route.to.value
            ),
            (
                location(&route.only[0]),
                "firewall.routes.only",
                "limits the pair to these groups".to_owned(),
            ),
            Some((
                *there,
                "firewall.routes.from",
                "and here it is open to all of it".to_owned(),
            )),
            "the open entry already permits everything the narrow one does. Remove whichever \
             is not meant, because together they read as a restriction that is not one",
        ));
    }
    Ok(())
}

/// A machine that runs no network of its own is not a router, and a route
/// through it would silently do nothing — or, worse, quietly make it one.
fn a_machine_that_serves_nothing_routes_nothing(
    path: &str,
    config: &Config,
) -> Result<(), ConfigError> {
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

fn known_networks(config: &Config) -> String {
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
) -> ConfigError {
    Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            location: here.0,
            field: here.1.to_owned(),
            note: here.2,
        },
        related: there
            .map(|(location, field, note)| {
                vec![Anchor {
                    location,
                    field: field.to_owned(),
                    note,
                }]
            })
            .unwrap_or_default(),
        remedy: remedy.to_owned(),
    }
    .at()
}
