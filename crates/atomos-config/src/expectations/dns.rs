// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `dns` block, and from what the machine does
//! about its own names.
//!
//! Two claims per resolver and two about the machine as a whole. The per-
//! resolver ones are ordinary — the configuration says where to ask, and the
//! running system asks there. Of the two about the machine, one is that it
//! answers for names in the world, and the other is the one that matters:
//! **the machine asks nowhere else**. A resolver list that is added to by whatever the
//! network handed out is a machine that talks to a resolver nobody chose, and
//! nothing about it looks wrong.

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Config, Role};

/// The most `systemd-analyze security` may score the resolver at, in tenths:
/// what the drop-in this project lays over Debian's dnsmasq unit has to keep
/// it under (Q-091). Debian's unit alone scores 9.4; the drop-in brings it to
/// 2.6, and 3.0 leaves the room a systemd update moving a weight needs without
/// letting a lost directive through.
pub const RESOLVER_EXPOSURE: u32 = 30;

/// Where this machine asks, and where it does not.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = itself(config);
    let Some(dns) = config.dns.as_ref().map(|dns| &dns.value) else {
        return out;
    };
    out.reserve(dns.upstream.len() * 2 + 2);
    // The block as a whole has no line of its own; the list it holds does,
    // and the block exists for it. Never empty: the check step asks for two.
    let block = Origin::written(
        "dns.upstream",
        dns.upstream.first().map(|first| first.defined.line()),
    );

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
        // The block as a whole rather than one resolver: what is claimed is
        // that this is the only place the machine's resolvers come from.
        origin: block.clone(),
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
        origin: block,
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
    // Decided by the roles: the first network this machine runs, when it runs
    // one, and otherwise the first it joins.
    let Some(decided_by) = config
        .networks
        .iter()
        .find(|network| network.role.value == Role::Provider)
        .or_else(|| config.networks.first())
    else {
        return Vec::new();
    };
    let origin = Origin::declared("networks.role", decided_by.role.defined.line());

    if decided_by.role.value != Role::Provider {
        // A real resolution and nothing smaller: on a machine with no resolver
        // of its own there is nothing to look at but the answer. It needs the
        // network the machine joined, which is the whole point of the claim.
        let Some(domain) = &config.domain else {
            return Vec::new();
        };
        return vec![Expectation {
            id: "dns:the_machine_asks_whoever_answers".to_owned(),
            level: Level::Four,
            origin,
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
            // The file this module wrote, read back: what makes it true is
            // the claim below.
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/resolv.conf".to_owned(),
                needle: "nameserver 127.0.0.1".to_owned(),
            },
        },
        Expectation {
            id: "dns:answers_on_the_loopback".to_owned(),
            level: Level::One,
            origin: origin.clone(),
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
        // The resolver answers strangers on every network this machine serves,
        // and runs confined: systemd's own measure of what the unit may do,
        // held under a ceiling, on the running machine (Q-091).
        Expectation {
            id: "dns:resolver_confined".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "systemd-analyze".to_owned(),
                    "security".to_owned(),
                    format!("--threshold={RESOLVER_EXPOSURE}"),
                    "dnsmasq.service".to_owned(),
                ],
            },
        },
        Expectation {
            id: "dns:resolves_through_itself".to_owned(),
            level: Level::Three,
            origin,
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
