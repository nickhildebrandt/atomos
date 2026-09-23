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
//! DNS, DHCP and NTP get claims of their own, derived from the networks rather
//! than from anything the file asks for: the configuration **cannot** ask for
//! them to be exposed, so the claim is that they are not.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Config, Role, Route, firewall::parse_port};

/// The ports that answer only on the network they serve.
const INFRASTRUCTURE: &[(&str, u16)] = &[("dns", 53), ("dhcp", 67), ("ntp", 123)];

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
    out.extend(infrastructure(config));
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
            check: Check::PortReachableFrom {
                network: route.from.value.clone(),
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

/// DNS, DHCP and NTP answer on the network they serve and nowhere else.
fn infrastructure(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for network in &config.networks {
        if network.role.value != Role::Provider {
            continue;
        }
        let served = &network.name.value;
        for (service, port) in INFRASTRUCTURE {
            for other in &config.networks {
                if other.name.value == *served {
                    continue;
                }
                out.push(Expectation {
                    id: format!(
                        "firewall:{service}_closed/{served}/from/{}",
                        other.name.value
                    ),
                    level: Level::Four,
                    origin: Origin::defaulted("networks.role"),
                    check: Check::PortNotReachableFrom {
                        network: other.name.value.clone(),
                        port: *port,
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
