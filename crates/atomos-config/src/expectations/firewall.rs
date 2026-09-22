// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `firewall` block.
//!
//! Almost all of these are negative, and that is the point. "Everything not
//! written is denied" is a sentence until something checks it, and checking it
//! means trying every ordered pair of networks the file declares — not only
//! the ones a rule mentions.
//!
//! A configuration with three networks makes six routing claims, of which
//! typically one or two are positive. The other four or five are what catch a
//! ruleset that grew a hole.
//!
//! The infrastructure services get their own claims on top, because master
//! prompt section 12 says DNS, DHCP and NTP can never be reachable from
//! outside the network they serve. That is a standing promise rather than
//! something the file asks for, so it is derived from the networks alone.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Allow, Config, Role};

/// DNS, DHCP and NTP. The ports a provider network serves and no other
/// network may reach.
const INFRASTRUCTURE: &[(&str, u16)] = &[("dns", 53), ("dhcp", 67), ("ntp", 123)];

/// One claim per ordered pair of networks, plus the infrastructure promises.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();

    for from in &config.networks {
        for to in &config.networks {
            if from.name.value == to.name.value {
                continue;
            }
            out.push(routing_claim(config, &from.name.value, &to.name.value));
        }
    }

    out.extend(infrastructure_claims(config));
    out
}

/// Whether this pair routes, and where the answer came from.
fn routing_claim(config: &Config, from: &str, to: &str) -> Expectation {
    let rule = config
        .firewall
        .iter()
        .find(|r| r.from.value == from && r.to.value == to);

    let permitted = rule.is_some_and(|r| r.allow.value == Allow::All);
    let origin = rule.map_or_else(
        // No rule at all: the claim comes from the default, which is closed.
        || Origin::defaulted("firewall"),
        |r| Origin::declared("firewall.allow", r.allow.defined.line()),
    );

    Expectation {
        id: format!(
            "firewall:{}/{from}->{to}",
            if permitted { "routes" } else { "closed" }
        ),
        level: Level::Four,
        origin,
        check: if permitted {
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

/// DNS, DHCP and NTP answer on the network they serve and nowhere else.
///
/// Not derived from a declaration, because there is none to derive it from:
/// the configuration cannot ask for these to be exposed, so the claim is that
/// they are not. A promise the file cannot weaken is still a promise, and an
/// unchecked one is just a sentence in a document.
fn infrastructure_claims(config: &Config) -> Vec<Expectation> {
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
