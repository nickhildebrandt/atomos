// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `dns` block, and from what the machine does
//! about its own names.
//!
//! Two claims per resolver and one about the machine as a whole. The per-
//! resolver ones are ordinary — the configuration says where to ask, and the
//! running system asks there. The third is the one that matters: **the machine
//! asks nowhere else**. A resolver list that is added to by whatever the
//! network handed out is a machine that talks to a resolver nobody chose, and
//! nothing about it looks wrong.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Config, Role};

/// Where this machine asks, and where it does not.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = itself(config);
    let Some(dns) = config.dns.as_ref() else {
        return out;
    };
    out.reserve(dns.upstream.len() * 2 + 2);

    for resolver in &dns.upstream {
        let address = &resolver.value;
        let origin = Origin::declared("dns.upstream", resolver.defined.line());

        out.push(Expectation {
            id: format!("dns:upstream/{address}"),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/dnsmasq.d/00-upstream.conf".to_owned(),
                needle: format!("server={address}"),
            },
        });

        // The live half: the resolver was not merely written down, it is one
        // this machine can use. Level four, from the network, because "can
        // this machine reach that resolver" is a question about the machine's
        // own network and not about the one the build ran on.
        out.push(Expectation {
            id: format!("dns:reaches/{address}"),
            level: Level::Four,
            origin,
            check: Check::CommandOutputContains {
                argv: vec![
                    "dig".to_owned(),
                    "+time=3".to_owned(),
                    "+tries=1".to_owned(),
                    "+short".to_owned(),
                    format!("@{address}"),
                    "a.root-servers.net".to_owned(),
                ],
                needle: "198.41.0.4".to_owned(),
            },
        });
    }

    // Asked nowhere else: `no-resolv` is what stops dnsmasq adding whatever
    // /etc/resolv.conf happens to say, which on a machine with a DHCP uplink
    // is a resolver somebody else chose.
    out.push(Expectation {
        id: "dns:asks_nowhere_else".to_owned(),
        level: Level::One,
        // The block as a whole rather than one line of it: what is claimed is
        // that this is the only place the machine's resolvers come from.
        origin: Origin::defaulted("dns"),
        check: Check::FileContains {
            path: "/etc/dnsmasq.d/00-upstream.conf".to_owned(),
            needle: "no-resolv".to_owned(),
        },
    });

    // And the one that catches the whole thing from the other side: a query
    // for a name nobody here serves is answered, which is only true if the
    // forwarding works end to end.
    out.push(Expectation {
        id: "dns:answers_for_the_world".to_owned(),
        level: Level::Four,
        origin: Origin::defaulted("dns.upstream"),
        check: Check::CommandOutputContains {
            argv: vec![
                "dig".to_owned(),
                "+time=3".to_owned(),
                "+tries=1".to_owned(),
                "+short".to_owned(),
                "a.root-servers.net".to_owned(),
            ],
            needle: "198.41.0.4".to_owned(),
        },
    });

    out
}

/// How **this machine** resolves a name, which follows from the roles and from
/// nothing else ([Q-053](../../../../docs/QUESTIONS.md)).
///
/// Two machines, two right answers. One that provides a network runs the
/// resolver and asks it on the loopback; one that only joins takes what DHCP or
/// `PPPoE` named, which is `NetworkManager`'s to write. Both claims are a real
/// lookup on the running machine, because a file that says where to ask proves
/// nothing about whether anybody answers (§7).
fn itself(config: &Config) -> Vec<Expectation> {
    if config.networks.is_empty() {
        return Vec::new();
    }
    let serves = config
        .networks
        .iter()
        .any(|network| network.role.value == Role::Provider);

    if !serves {
        // A real resolution and nothing smaller: on a machine with no resolver
        // of its own there is nothing to look at but the answer. It needs the
        // network the machine joined, which is the whole point of the claim.
        let Some(domain) = &config.domain else {
            return Vec::new();
        };
        return vec![Expectation {
            id: "dns:the_machine_asks_whoever_answers".to_owned(),
            level: Level::Four,
            origin: Origin::defaulted("networks.role"),
            check: Check::CommandOutputContains {
                argv: vec![
                    "getent".to_owned(),
                    "hosts".to_owned(),
                    domain.value.clone(),
                ],
                needle: domain.value.clone(),
            },
        }];
    }

    vec![
        Expectation {
            id: "dns:the_machine_asks_itself".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("networks.role"),
            check: Check::FileContains {
                path: "/etc/resolv.conf".to_owned(),
                needle: "nameserver 127.0.0.1".to_owned(),
            },
        },
        Expectation {
            id: "dns:answers_on_the_loopback".to_owned(),
            level: Level::One,
            origin: Origin::defaulted("networks.role"),
            check: Check::FileContains {
                path: "/etc/dnsmasq.d/01-the-machine-itself.conf".to_owned(),
                needle: "interface=lo".to_owned(),
            },
        },
        // And the one that settles it: a name asked the way every program on the
        // machine asks, answered by the resolver this machine runs. `localhost`
        // rather than something of its own, because the answer then depends on
        // nothing but the chain being whole -- /etc/resolv.conf, dnsmasq
        // listening on the loopback, and /etc/hosts behind it.
        //
        // The needle is the status line and **not the address**, which is the
        // trap this claim fell into first: `dig` prints
        // `communications error to 127.0.0.1#53` when nothing answers, so
        // looking for `127.0.0.1` passed on a machine where the resolver was not
        // running at all. A needle that appears in the failure is a claim that
        // proves nothing.
        Expectation {
            id: "dns:resolves_through_itself".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("networks.role"),
            check: Check::CommandOutputContains {
                argv: vec![
                    "dig".to_owned(),
                    "+time=3".to_owned(),
                    "+tries=1".to_owned(),
                    "localhost".to_owned(),
                ],
                needle: "status: NOERROR".to_owned(),
            },
        },
    ]
}
