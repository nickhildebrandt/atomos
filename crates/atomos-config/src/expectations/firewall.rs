// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `firewall` block.
//!
//! Almost all of these are negative, and that is the point. "Everything not
//! written is denied" is a sentence until something checks it, and checking it
//! means trying every ordered pair of networks the file declares — not only
//! the ones a route mentions.
//!
//! Three networks make six ordered pairs, of which typically one or two are
//! permitted. The other four or five are what catch a ruleset that grew a
//! hole.
//!
//! atomos's own resolver, DHCP server and time service get claims of their
//! own, and they follow the matrix rather than overriding it. dnsmasq is one
//! process on several interfaces, not a resolver per network, so a client on
//! `A` reaches the resolver serving `B` exactly when `A` to `B` is permitted.
//!
//! That is the whole rule, and it is derived in both directions: where the
//! matrix permits, the service answers; where it does not, it must not. The
//! port number itself is protected by nothing, because a number is not a
//! service — a user is free to run their own on 53.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{
    Config, Group, Port, Role, Route, bound_set, firewall::parse_port, group_set, nft_limit,
    nft_saddr,
};

/// The services atomos runs on a network it provides.
///
/// DHCP is deliberately absent from the cross-network half: it is not routed
/// at all, by anybody, so "reachable from another network" is not a state it
/// can be in and a claim about it would be noise.
const CORE_SERVICES: &[(&str, u16)] = &[("resolver", 53), ("ntp", 123)];

/// DHCP's server port.
const DHCP: u16 = 67;

/// One claim per ordered pair, plus the narrowings and the standing promises.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();

    for from in &config.networks {
        for to in &config.networks {
            if from.name.value == to.name.value {
                continue;
            }
            out.push(routing(config, &from.name.value, &to.name.value));
        }
    }

    // A pair may have several entries, and two of them naming the same port
    // or the same group make the same claim, which is claimed once -- from
    // the first entry that makes it.
    for route in &config.firewall.routes {
        for claim in narrowing(config, route) {
            if !out
                .iter()
                .any(|kept| kept.id == claim.id && kept.check == claim.check)
            {
                out.push(claim);
            }
        }
    }
    out.extend(narrowed(config));
    out.extend(groups(config));
    out.extend(core_services(config));
    out
}

/// Whether this pair passes traffic, and where the answer came from.
fn routing(config: &Config, from: &str, to: &str) -> Expectation {
    let route = config
        .firewall
        .routes
        .iter()
        .find(|r| r.from.value == from && r.to.value == to);

    let origin = route.map_or_else(
        // No entry at all: the claim comes from the default, which is closed.
        || Origin::defaulted("firewall.routes"),
        |r| Origin::declared("firewall.routes.from", r.from.defined.line()),
    );

    Expectation {
        id: format!(
            "firewall:{}/{from}->{to}",
            if route.is_some() { "routes" } else { "closed" }
        ),
        level: Level::Four,
        origin,
        check: if route.is_some() {
            Check::RoutesFrom {
                from: from.to_owned(),
                to: to.to_owned(),
            }
        } else {
            Check::DoesNotRouteFrom {
                from: from.to_owned(),
                to: to.to_owned(),
            }
        },
    }
}

/// What a route restricts itself to, when it restricts itself.
fn narrowing(config: &Config, route: &Route) -> Vec<Expectation> {
    let mut out = Vec::new();
    let pair = format!("{}->{}", route.from.value, route.to.value);

    // Level one accepted every port, so each one parses.
    let ports = route
        .ports
        .iter()
        .filter_map(|declared| parse_port(&declared.value).map(|port| (declared, port)));

    for (declared, port) in ports {
        out.push(Expectation {
            id: format!("firewall:port/{pair}/{}", declared.value),
            level: Level::Four,
            origin: Origin::declared("firewall.routes.ports", declared.defined.line()),
            // Forwarded: approached from one network, answered on the other.
            check: Check::PortReachableFrom {
                network: route.from.value.clone(),
                on: route.to.value.clone(),
                port,
            },
        });
    }

    // The pair, as every rule about it begins in what nftables lists.
    let between = format!(
        "iifname \"{}\" oifname \"{}\"",
        route.from.value, route.to.value
    );

    // Every group a route names exists: the check step refused the rest.
    let named = route.only.iter().filter_map(|named| {
        let group = config
            .firewall
            .groups
            .iter()
            .find(|group| group.name.value == named.value)?;
        Some((named, group))
    });
    for (named, group) in named {
        out.push(Expectation {
            id: format!("firewall:only/{pair}/{}", named.value),
            level: Level::Two,
            origin: Origin::declared("firewall.routes.only", named.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: format!("{between} {} ", matched(group)),
            },
        });
    }
    if let Some((rate, limit)) = route
        .rate
        .as_ref()
        .and_then(|rate| Some((rate, nft_limit(&rate.value)?)))
    {
        out.push(Expectation {
            // An entry's own: a pair may have one for each set of groups, and
            // the check step refuses two for the same set.
            id: if route.only.is_empty() {
                format!("firewall:rate/{pair}")
            } else {
                let mut groups: Vec<&str> = route.only.iter().map(|g| g.value.as_str()).collect();
                groups.sort_unstable();
                format!("firewall:rate/{pair}/{}", groups.join(","))
            },
            level: Level::Two,
            origin: Origin::declared("firewall.routes.rate", rate.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: format!("{between} {limit} drop"),
            },
        });
    }

    out
}

/// The half that makes a narrowing one: nothing crosses a narrowed pair
/// without a group.
///
/// Claimed of the pair rather than of each entry, and of every shape a rule
/// that matches no group can take -- a TCP port, a UDP port, any protocol --
/// because the check step refuses an entry open to the whole network beside
/// one narrowed to groups, so on such a pair there is no such rule at all.
fn narrowed(config: &Config) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = Vec::new();
    for route in &config.firewall.routes {
        let Some(first) = route.only.first() else {
            continue;
        };
        let (from, to) = (&route.from.value, &route.to.value);
        let id = format!("firewall:narrowed/{from}->{to}");
        if out.iter().any(|claim| claim.id == id) {
            continue;
        }
        // grep says 1 for nothing found and 2 for an error, which is not an
        // answer; nor is a ruleset nft could not list.
        let unnarrowed =
            format!("iifname \"{from}\" oifname \"{to}\" (tcp dport|udp dport|meta l4proto)");
        out.push(Expectation {
            id,
            level: Level::Two,
            origin: Origin::declared("firewall.routes.only", first.defined.line()),
            check: Check::CommandSucceeds {
                argv: shell(&format!(
                    "rules=$(nft list ruleset) || exit 2; printf '%s\\n' \"$rules\" | \
                     grep -Eq '{unnarrowed}'; [ $? -eq 1 ]"
                )),
            },
        });
    }
    out
}

/// A group becomes a named set in the ruleset; its members become entries.
///
/// Membership is asked with `nft get element`, which answers for the one
/// element asked about: a needle in the listed set would let `192.168.10.5`
/// pass on `192.168.10.50`, and nftables wraps a long list over several lines.
fn groups(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for group in &config.firewall.groups {
        let name = &group.name.value;
        let network = &group.network.value;
        // A limit is written into the rules of the routes that narrow to the
        // group; a group no route uses has none to claim.
        let routed = config
            .firewall
            .routes
            .iter()
            .any(|route| route.only.iter().any(|named| named.value == *name));
        let served = config
            .networks
            .iter()
            .any(|n| n.name.value == *network && n.role.value == Role::Provider);

        out.push(Expectation {
            id: format!("firewall:group/{name}"),
            level: Level::Two,
            origin: Origin::declared("firewall.groups.name", group.name.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: format!("set {} {{", set_of(group)),
            },
        });

        for client in &group.clients {
            let ip = &client.ip.value;
            let (set, element) = match &client.mac {
                None => (group_set(name), ip.clone()),
                Some(mac) => (bound_set(name), format!("{} . {ip}", mac.value)),
            };
            out.push(Expectation {
                id: format!("firewall:member/{name}/{ip}"),
                level: Level::Two,
                origin: Origin::declared("firewall.groups.clients.ip", client.ip.defined.line()),
                check: Check::CommandOutputContains {
                    argv: nft_element(&set, &element),
                    needle: format!("elements = {{ {element} }}"),
                },
            });

            if let Some(mac) = &client.mac {
                out.push(bound_only(group, ip, mac));
                // And the address is kept for it on the network the group is
                // on, where this machine hands addresses out.
                if served {
                    out.push(Expectation {
                        id: format!("firewall:reserved/{name}/{ip}"),
                        level: Level::One,
                        origin: Origin::declared(
                            "firewall.groups.network",
                            group.network.defined.line(),
                        ),
                        check: Check::FileContains {
                            path: format!("/etc/dnsmasq.d/10-{network}.conf"),
                            needle: format!("dhcp-host={},{ip}\n", mac.value),
                        },
                    });
                }
            }

            if let Some((rate, limit)) = client
                .rate
                .as_ref()
                .filter(|_| routed)
                .and_then(|rate| Some((rate, nft_limit(&rate.value)?)))
            {
                out.push(Expectation {
                    id: format!("firewall:member_rate/{name}/{ip}"),
                    level: Level::Two,
                    origin: Origin::declared("firewall.groups.clients.rate", rate.defined.line()),
                    check: Check::CommandOutputContains {
                        argv: nft_ruleset(),
                        needle: format!("iifname \"{network}\" ip saddr {ip} {limit} drop"),
                    },
                });
            }
        }

        if let Some((rate, limit)) = group
            .rate
            .as_ref()
            .filter(|_| routed)
            .and_then(|rate| Some((rate, nft_limit(&rate.value)?)))
        {
            out.push(Expectation {
                id: format!("firewall:group_rate/{name}"),
                level: Level::Two,
                origin: Origin::declared("firewall.groups.rate", rate.defined.line()),
                check: Check::CommandOutputContains {
                    argv: nft_ruleset(),
                    needle: format!(
                        "iifname \"{network}\" {} {limit} drop",
                        nft_saddr(group.clients.iter().map(|client| client.ip.value.as_str()))
                    ),
                },
            });
        }
    }
    out
}

/// The set a rule names for a group: the plain one when any client is named
/// by address alone, the hardware-bound one when every client is bound.
fn set_of(group: &Group) -> String {
    if group.clients.iter().any(|client| client.mac.is_none()) {
        group_set(&group.name.value)
    } else {
        bound_set(&group.name.value)
    }
}

/// How a rule matches a group's clients, as nftables lists it.
fn matched(group: &Group) -> String {
    if group.clients.iter().any(|client| client.mac.is_none()) {
        format!("ip saddr @{}", group_set(&group.name.value))
    } else {
        format!("ether saddr . ip saddr @{}", bound_set(&group.name.value))
    }
}

/// atomos's own services, claimed in whichever direction the matrix decided.
///
/// Where a network may reach the one being served, the service answers there;
/// where it may not, it does not. Both halves are derived, because a resolver
/// that answers where nothing routes is as much a fault as one that does not
/// answer where something does.
fn core_services(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for served in &config.networks {
        if served.role.value != Role::Provider {
            continue;
        }
        let target = &served.name.value;

        // DHCP is not routed by anyone, so the only claim worth making is
        // about the network it would serve: it answers there when there is a
        // pool to hand out, and does not when there is none.
        out.push(match &served.dhcp {
            Some(dhcp) => Expectation {
                id: format!("services:dhcp/{target}"),
                level: Level::Four,
                origin: Origin::declared("networks.dhcp", dhcp.range.defined.line()),
                check: Check::PortReachableFrom {
                    network: target.clone(),
                    on: target.clone(),
                    port: Port::udp(DHCP),
                },
            },
            None => Expectation {
                id: format!("services:dhcp_closed/{target}"),
                level: Level::Four,
                origin: Origin::defaulted("networks.dhcp"),
                check: Check::PortNotReachableFrom {
                    network: target.clone(),
                    on: target.clone(),
                    port: Port::udp(DHCP),
                },
            },
        });

        for (service, port) in CORE_SERVICES {
            for from in &config.networks {
                if from.name.value == *target {
                    // On the network it serves, the service answers.
                    out.push(Expectation {
                        id: format!("services:{service}/{target}"),
                        level: Level::Four,
                        origin: Origin::declared("networks.role", served.role.defined.line()),
                        check: Check::PortReachableFrom {
                            network: target.clone(),
                            on: target.clone(),
                            port: Port::udp(*port),
                        },
                    });
                    continue;
                }

                // On the served network's address, from another network:
                // closed, whatever the routes say. A route forwards between
                // two networks; it does not make this machine's address on
                // one an address for the other, and the baseline drops a
                // packet for one of this machine's addresses that arrives on
                // another network's interface. A client there has the
                // service on its own network's address.
                out.push(Expectation {
                    id: format!(
                        "services:{service}_closed/{target}/from/{}",
                        from.name.value
                    ),
                    level: Level::Four,
                    origin: Origin::defaulted("firewall"),
                    check: Check::PortNotReachableFrom {
                        network: from.name.value.clone(),
                        on: target.clone(),
                        port: Port::udp(*port),
                    },
                });
            }
        }
    }
    out
}

fn nft_ruleset() -> Vec<String> {
    vec!["nft".to_owned(), "list".to_owned(), "ruleset".to_owned()]
}

/// Ask nftables about one element of one of atomos's sets.
/// Bound means only from that hardware: the address is not also in the set
/// that does not ask -- or there is no such set, when every client of the
/// group is bound. Asked as a yes or no, with the bound set there first: a
/// command that fails because nothing is loaded has not said the address is
/// absent.
fn bound_only(group: &Group, ip: &str, mac: &serde_saphyr::Spanned<String>) -> Expectation {
    let name = &group.name.value;
    let loose = group_set(name);
    let bound = bound_set(name);
    let absent = if group.clients.iter().any(|client| client.mac.is_none()) {
        format!("! nft get element inet atomos {loose} '{{ {ip} }}' >/dev/null 2>&1")
    } else {
        format!("! nft list set inet atomos {loose} >/dev/null 2>&1")
    };
    Expectation {
        id: format!("firewall:member_mac/{name}/{ip}"),
        level: Level::Two,
        origin: Origin::declared("firewall.groups.clients.mac", mac.defined.line()),
        check: Check::CommandSucceeds {
            argv: shell(&format!(
                "nft list set inet atomos {bound} >/dev/null && {absent}"
            )),
        },
    }
}

/// A script, for a claim whose question is the yes or no of a pipeline. Every
/// value put into one has been held to a name's or an address's characters.
fn shell(script: &str) -> Vec<String> {
    vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
}

fn nft_element(set: &str, element: &str) -> Vec<String> {
    ["nft", "get", "element", "inet", "atomos", set]
        .map(str::to_owned)
        .into_iter()
        .chain([format!("{{ {element} }}")])
        .collect()
}
