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
//! that is not a property of a user's route. One exception since roadmap
//! M5.61: from a network whose names the machine serves, every question to
//! port 53 is the machine's resolver's and nothing crosses on 853, so a
//! route from it that names either says what the firewall does not do.
//!
//! Their reachability follows from the network role and from this matrix
//! together: Unbound is one process on several addresses, not a resolver per
//! network, so a client on A reaches the resolver serving B exactly when A to
//! B is permitted. That is derived as an expectation
//! ([`crate::expectations`]) rather than forbidden here, because it is a
//! consequence of the configuration rather than a mistake in it.

use std::collections::{BTreeMap, BTreeSet};

use atomos_port::Port;

use super::{Anchor, Contradiction, location};
use crate::error::{Error, Location};
use crate::schema::Config;
use crate::schema::firewall::{Route, Way};
use crate::schema::networks::{Isolation, Network, Role};

/// Every firewall check.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    routes_name_declared_networks(path, config)?;
    routes_have_two_ends(path, config)?;
    no_route_comes_from_the_internet(path, config)?;
    a_route_out_crosses_every_way_out(path, config)?;
    each_permission_is_stated_once(path, config)?;
    a_machine_that_serves_nothing_routes_nothing(path, config)?;
    a_network_s_rate_has_a_route_to_limit(path, config)?;
    no_route_names_a_question_the_machine_answers(path, config)?;
    Ok(())
}

/// A route from a network whose names this machine serves never names DNS's
/// port, 53, nor DNS over TLS's or QUIC's, 853 (roadmap M5.61): the
/// firewall answers every question its clients send to 53 with the
/// machine's own resolver, and lets nothing cross on 853, so such a route
/// would be written as though it let something through that it does not
/// ([`crate::egress`]). A network whose clients are to ask a resolver of
/// their own leaves its names out of the machine's (`without: [dns, ntp]`,
/// as the clock is asked by name).
fn no_route_names_a_question_the_machine_answers(path: &str, config: &Config) -> Result<(), Error> {
    let closed = crate::egress::closed_dns(config);
    for route in &config.firewall.routes {
        if !closed
            .iter()
            .any(|network| network.name.value == route.from.value)
        {
            continue;
        }
        let answered = [crate::egress::DNS, crate::egress::ENCRYPTED_DNS];
        if let Some(written) = route.ports.iter().find(|written| {
            Port::read(&written.value).is_some_and(|port| answered.contains(&port.number.get()))
        }) {
            return Err(pair(
                path,
                format!(
                    "the route from {} names {}, which this machine answers itself or lets \
                     nothing cross on",
                    route.from.value, written.value
                ),
                (
                    location(written),
                    "firewall.routes.ports",
                    format!(
                        "{}'s questions to any resolver are answered by this machine's (roadmap \
                         M5.61)",
                        route.from.value
                    ),
                ),
                None,
                "take the port out of the route; for the network's clients to ask a resolver \
                 of their own, leave its names out of this machine's (`without: [dns, ntp]` on \
                 the project's network)",
            ));
        }
    }
    Ok(())
}

/// A network's rate counts what the routes from it carry, and nothing else
/// (roadmap M5.64): what its clients reach of each other, and what comes to
/// it by another network's route, is no traffic of its clients' starting
/// through a route. So a rate on a network no route leaves limits nothing,
/// and is the same kind of sentence as a route to nowhere: written as though
/// it did something (Q-089).
fn a_network_s_rate_has_a_route_to_limit(path: &str, config: &Config) -> Result<(), Error> {
    for network in &config.networks {
        let Some(rated) = network.rated() else {
            continue;
        };
        let name = network.name.value.as_str();
        if config
            .firewall
            .routes
            .iter()
            .any(|route| route.from.value == name)
        {
            continue;
        }
        // Said at the first way it holds.
        for way in Way::BOTH {
            let Some(rate) = rated.way(way) else {
                continue;
            };
            return Err(pair(
                path,
                format!("a rate on {name:?}, which no route leaves"),
                (
                    location(rate),
                    &rated.field("networks", way),
                    format!("{}, which limits nothing", rate.value),
                ),
                None,
                "a network's rate holds what every route from it carries, taken together: \
                 write a route from the network, or take the rate out",
            ));
        }
    }
    Ok(())
}

/// A network's ceilings hold the connections its clients start through
/// this machine (roadmap M5.64): through a route from it, to each other --
/// all of them where it keeps them together (Q-199), and where it keeps them
/// apart to what a machine of the project there opens (Q-492) -- or over a
/// link between sites it sends across (Q-274). Where none of these carries
/// anything of theirs, the ceilings hold nothing, the same kind of sentence
/// as a rate no route applies (Q-089, Q-156). Asked once the project is
/// assembled, as what the machines there open is the project's to tell
/// ([`crate::project::Neighbour::openings`]).
///
/// # Errors
///
/// [`Error::Contradiction`] at the first network's ceilings that hold nothing.
pub(crate) fn a_network_s_ceilings_have_connections_to_hold(
    path: &str,
    config: &Config,
) -> Result<(), Error> {
    for network in &config.networks {
        let Some(connections) = &network.connections else {
            continue;
        };
        if forwards_from(config, network) {
            continue;
        }
        return Err(pair(
            path,
            format!(
                "ceilings on {:?}, whose clients start nothing through this machine",
                network.name.value
            ),
            (
                location(connections),
                "networks.connections",
                "ceilings on forwarded connections, which hold nothing".to_owned(),
            ),
            None,
            "a network's ceilings hold the connections its clients have forwarded: a route \
             from the network, its clients reaching each other through this machine, or a \
             link that names it to cross carries them -- or take the ceilings out",
        ));
    }
    Ok(())
}

/// Whether this machine forwards anything a client of `network` starts: a
/// route from it, its clients reaching each other through it -- all of
/// them, or, kept apart, a machine of the project there on what it opens
/// (Q-492) -- or a link between sites that names it to cross (Q-274,
/// realuse-r12-1), which only its provider ends.
fn forwards_from(config: &Config, network: &Network) -> bool {
    let name = network.name.value.as_str();
    let provides = network.role.value == Role::Provider;
    config
        .firewall
        .routes
        .iter()
        .any(|route| route.from.value == name)
        || (provides && network.isolation_or_default() == Isolation::None)
        || crate::openings::hairpins(config)
            .iter()
            .any(|hairpin| hairpin.network == name)
        || (provides
            && config
                .links
                .iter()
                .any(|link| link.sends.iter().any(|sent| sent == name)))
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
                &super::declared_networks(config, &end.value),
            ));
        }
    }
    Ok(())
}

/// A route goes from one network to another: what passes within one is
/// its own. A route from a network to itself is refused, with the reason
/// that holds of that network on this machine ([`within_one_network`]).
fn routes_have_two_ends(path: &str, config: &Config) -> Result<(), Error> {
    for route in &config.firewall.routes {
        if route.from.value != route.to.value {
            continue;
        }
        let network = config
            .networks
            .iter()
            .find(|network| network.name.value == route.from.value);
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
            within_one_network(network),
        ));
    }
    Ok(())
}

/// Why a route within `network` -- as this machine declares it, where it
/// does -- is refused: where the machine keeps the network's clients apart
/// (Q-492), what one sends another passes through it and is dropped but for
/// what a machine of the project opens there, and a route within one
/// network is not built (M5.67, whose peer paths decide whether this
/// refusal stays); where it provides the network and keeps nothing apart,
/// its clients reach each other already; and on a network it does not
/// provide, what its hosts send each other never passes through it.
fn within_one_network(network: Option<&Network>) -> &'static str {
    match network {
        Some(network) if network.keeps_clients_apart() => {
            "what one of the network's clients sends another passes through this host and is dropped, \
             but for what a machine of the project opens on the network (Q-492); a route within \
             one network is not built (Q-492's second half, roadmap M5.67)"
        }
        Some(network) if network.role.value == Role::Provider => {
            "the network's clients reach each other already, as its `isolation: none` says, so \
             the route has no effect -- and reads as though it does"
        }
        _ => {
            "traffic within a network this host does not provide does not pass through it, so \
             the route has no effect -- and reads as though it does"
        }
    }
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

/// The ports an entry carries, or `None` for every TCP and UDP port.
fn ports_of(route: &Route) -> Option<BTreeSet<Port>> {
    // Level one accepted every port, so each one parses.
    (!route.ports.is_empty()).then(|| {
        route
            .ports
            .iter()
            .filter_map(|port| Port::read(&port.value))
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

/// Two entries for the same pair. Harmless to enforce, and a sign that a
/// reader and a writer disagree about what the list means: where one carries
/// every port of the other it adds nothing, and otherwise one entry with the
/// ports of both says the same.
fn each_permission_is_stated_once(path: &str, config: &Config) -> Result<(), Error> {
    let mut seen: BTreeMap<(&str, &str), &Route> = BTreeMap::new();
    for route in &config.firewall.routes {
        let mut carried: BTreeMap<Port, Location> = BTreeMap::new();
        // Level one accepted every port, so each one parses.
        let ports = route
            .ports
            .iter()
            .filter_map(|written| Some((Port::read(&written.value)?, written)));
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

        let key = (route.from.value.as_str(), route.to.value.as_str());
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
                "is written as two entries",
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
                "the same source and destination as an earlier entry".to_owned(),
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

/// A machine that runs no network of its own is not a router, and a route
/// through it would silently do nothing — or, worse, quietly make it one.
fn a_machine_that_serves_nothing_routes_nothing(path: &str, config: &Config) -> Result<(), Error> {
    if config.provides_a_network() {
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
            file: None,
            location: here.0,
            field: here.1.to_owned(),
            note: here.2,
        },
        related: there.map_or_default(|(location, field, note)| {
            vec![Anchor {
                file: None,
                location,
                field: field.to_owned(),
                note,
            }]
        }),
        remedy: remedy.to_owned(),
    }
    .at()
}
