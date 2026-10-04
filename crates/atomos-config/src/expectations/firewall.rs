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
use crate::schema::{Config, Role, Route, firewall::parse_port};

/// The services atomos runs on a network it provides.
///
/// DHCP is deliberately absent from the cross-network half: it is not routed
/// at all, by anybody, so "reachable from another network" is not a state it
/// can be in and a claim about it would be noise.
const CORE_SERVICES: &[(&str, u16)] = &[("resolver", 53), ("ntp", 123)];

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

    for route in &config.firewall.routes {
        out.extend(narrowing(route));
    }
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
fn narrowing(route: &Route) -> Vec<Expectation> {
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
                port: port.number,
            },
        });
    }

    for named in &route.only {
        out.push(Expectation {
            id: format!("firewall:only/{pair}/{}", named.value),
            level: Level::Two,
            origin: Origin::declared("firewall.routes.only", named.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: format!("@{}", named.value),
            },
        });
    }

    if let Some(rate) = &route.rate {
        out.push(Expectation {
            id: format!("firewall:rate/{pair}"),
            level: Level::Two,
            origin: Origin::declared("firewall.routes.rate", rate.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: "limit rate".to_owned(),
            },
        });
    }

    out
}

/// A group becomes a named set in the ruleset; its members become entries.
fn groups(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for group in &config.firewall.groups {
        let name = &group.name.value;

        out.push(Expectation {
            id: format!("firewall:group/{name}"),
            level: Level::Two,
            origin: Origin::declared("firewall.groups.name", group.name.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: format!("set {name}"),
            },
        });

        out.push(Expectation {
            id: format!("firewall:group_network/{name}"),
            level: Level::Two,
            origin: Origin::declared("firewall.groups.network", group.network.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: group.network.value.clone(),
            },
        });

        for client in &group.clients {
            out.push(Expectation {
                id: format!("firewall:member/{name}/{}", client.ip.value),
                level: Level::Two,
                origin: Origin::declared("firewall.groups.clients.ip", client.ip.defined.line()),
                check: Check::CommandOutputContains {
                    argv: nft_ruleset(),
                    needle: client.ip.value.clone(),
                },
            });

            if let Some(rate) = &client.rate {
                out.push(Expectation {
                    id: format!("firewall:member_rate/{name}/{}", client.ip.value),
                    level: Level::Two,
                    origin: Origin::declared("firewall.groups.clients.rate", rate.defined.line()),
                    check: Check::CommandOutputContains {
                        argv: nft_ruleset(),
                        needle: "limit rate".to_owned(),
                    },
                });
            }

            if let Some(mac) = &client.mac {
                out.push(Expectation {
                    id: format!("firewall:member_mac/{name}/{}", client.ip.value),
                    level: Level::Two,
                    origin: Origin::declared("firewall.groups.clients.mac", mac.defined.line()),
                    check: Check::CommandOutputContains {
                        argv: nft_ruleset(),
                        needle: mac.value.clone(),
                    },
                });
            }
        }

        if let Some(rate) = &group.rate {
            out.push(Expectation {
                id: format!("firewall:group_rate/{name}"),
                level: Level::Two,
                origin: Origin::declared("firewall.groups.rate", rate.defined.line()),
                check: Check::CommandOutputContains {
                    argv: nft_ruleset(),
                    needle: "limit rate".to_owned(),
                },
            });
        }
    }
    out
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
                    port: 67,
                },
            },
            None => Expectation {
                id: format!("services:dhcp_closed/{target}"),
                level: Level::Four,
                origin: Origin::defaulted("networks.dhcp"),
                check: Check::PortNotReachableFrom {
                    network: target.clone(),
                    on: target.clone(),
                    port: 67,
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
                            port: *port,
                        },
                    });
                    continue;
                }

                let permitted = config
                    .firewall
                    .routes
                    .iter()
                    .any(|r| r.from.value == from.name.value && r.to.value == *target);

                out.push(Expectation {
                    id: format!(
                        "services:{service}_{}/{target}/from/{}",
                        if permitted { "reachable" } else { "closed" },
                        from.name.value
                    ),
                    level: Level::Four,
                    origin: if permitted {
                        Origin::declared("firewall.routes", served.role.defined.line())
                    } else {
                        Origin::defaulted("firewall.routes")
                    },
                    // On the served network's address, from the other one:
                    // what a client there would have to reach to use it.
                    check: if permitted {
                        Check::PortReachableFrom {
                            network: from.name.value.clone(),
                            on: target.clone(),
                            port: *port,
                        }
                    } else {
                        Check::PortNotReachableFrom {
                            network: from.name.value.clone(),
                            on: target.clone(),
                            port: *port,
                        }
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
