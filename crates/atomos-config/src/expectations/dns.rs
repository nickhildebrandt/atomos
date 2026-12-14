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

use super::{
    Breaker, Check, Expectation, Level, Origin, RESOLVER, dropped_on_the_way_out,
    dropped_on_the_way_out_and, told_the_resolver, world,
};
use crate::schema::Config;
use crate::schema::networks::Role;

/// The names the world answers, by what each is for.
const REACHED: &str = world::REACHED.0;
const REBINDING: &str = world::REBINDING.0;
const FORGED: &str = world::FORGED.0;

/// What the world answers the first two with, as `dig` prints it.
fn answered((_, address): (&str, [u8; 4])) -> String {
    std::net::Ipv4Addr::from(address).to_string()
}

/// The resolver's configuration, the machine's half of it: written by the
/// unbound module, with where it forwards and what it checks.
const CONFIGURATION: &str = "/etc/unbound/unbound.conf";

/// The port a resolver is asked on over TLS (RFC 7858).
const TLS_PORT: u16 = 853;

/// Where this machine asks, and where it does not.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = itself(config);
    let Some(dns) = config.dns.as_ref().map(|dns| &dns.value) else {
        out.extend(alone(config));
        return out;
    };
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
            breaker: Breaker::OfItsKind,
            id: format!("dns:upstream/{address}"),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                // Over TLS, the port and the name the resolver proves follow.
                needle: format!(
                    "forward-addr: {address}{}\n",
                    dns.tls_name
                        .as_ref()
                        .map_or_else(String::new, |name| format!("@{TLS_PORT}#{}", name.value))
                ),
            },
        });

        // The live half: the resolver was not merely written down, it is one
        // this machine can use -- every one is one it has a way to, or the
        // file was refused (Q-268). Level four, from the network, because
        // "can this machine reach that resolver" is a question about the
        // machine's own network and not about the one the build ran on.
        // Over TLS, as the resolver asks it: on port 853, its certificate
        // checked against the machine's trust store for the name it proves.
        out.push(Expectation {
            breaker: dropped_on_the_way_out(&format!(
                "ip daddr {address} {}",
                if dns.tls_name.is_some() {
                    format!("tcp dport {TLS_PORT}")
                } else {
                    "udp dport 53".to_owned()
                }
            )),
            id: format!("dns:reaches/{address}"),
            level: Level::Four,
            origin,
            check: Check::CommandOutputContains {
                argv: dns.tls_name.as_ref().map_or_else(
                    || {
                        vec![
                            "dig".to_owned(),
                            "+time=3".to_owned(),
                            "+tries=1".to_owned(),
                            "+short".to_owned(),
                            format!("@{address}"),
                            REACHED.to_owned(),
                        ]
                    },
                    |name| {
                        vec![
                            "dig".to_owned(),
                            "+time=3".to_owned(),
                            "+tries=1".to_owned(),
                            "+short".to_owned(),
                            "+tls".to_owned(),
                            "+tls-ca".to_owned(),
                            format!("+tls-hostname={}", name.value),
                            format!("@{address}"),
                            REACHED.to_owned(),
                        ]
                    },
                ),
                needle: answered(world::REACHED),
            },
        });
    }

    // Asked nowhere else: forwarded, and never resolved from the root by the
    // resolver itself when the resolvers named do not answer -- which would
    // be a resolver nobody chose, asking servers nobody named.
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "dns:asks_nowhere_else".to_owned(),
        level: Level::One,
        // The block as a whole rather than one resolver: what is claimed is
        // that this is the only place the machine's resolvers come from.
        origin: block.clone(),
        check: Check::FileContains {
            path: CONFIGURATION.to_owned(),
            needle: "forward-first: no\n".to_owned(),
        },
    });

    out.extend(over_tls(dns));
    out.extend(of_the_world(dns, block));
    out
}

/// Over TLS (`dns.tls_name`), nothing in the clear: every question to a resolver
/// goes to port 853, over TLS 1.3 alone.
fn over_tls(dns: &crate::schema::dns::Dns) -> Vec<Expectation> {
    let Some(name) = &dns.tls_name else {
        return Vec::new();
    };
    let written = |id: &str, needle: &str| Expectation {
        breaker: Breaker::OfItsKind,
        id: id.to_owned(),
        level: Level::One,
        origin: Origin::declared("dns.tls_name", name.defined.line()),
        check: Check::FileContains {
            path: CONFIGURATION.to_owned(),
            needle: needle.to_owned(),
        },
    };
    vec![
        written("dns:over_tls", "forward-tls-upstream: yes\n"),
        // And TLS 1.3 alone, as the cryptography standard has every client
        // of atomos's: a resolver that offers less is not asked.
        written("dns:tls_protocol", "tls-protocols: \"TLSv1.3\"\n"),
    ]
}

/// What a machine that serves networks and has no way out answers (Q-268):
/// its own name, and no other -- refused at once, which a client is told
/// while it still waits, rather than after every resolver it could ask has
/// timed out.
fn alone(config: &Config) -> Vec<Expectation> {
    let serves = config
        .networks
        .iter()
        .any(|network| network.role.value == crate::schema::networks::Role::Provider);
    if !serves
        || config
            .networks
            .iter()
            .any(|n| n.reaches_internet().is_some())
    {
        return Vec::new();
    }
    let name = config.hostname_or_default();
    // Every pattern a line of what dig said, which a failure prints none of.
    let asked = |name: &str, said: &[&str]| Check::CommandSucceeds {
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            said.iter().fold(
                "said=$(dig +time=1 +tries=1 \"$0\")".to_owned(),
                |line, pattern| {
                    format!("{line} && printf '%s\\n' \"$said\" | grep -qE '{pattern}'")
                },
            ),
            name.to_owned(),
        ],
    };
    vec![
        Expectation {
            // Nobody to answer it.
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {RESOLVER}"),
                mends: super::started(RESOLVER),
            },
            id: "dns:answers_its_own_name".to_owned(),
            level: Level::Three,
            origin: Origin::declared("name", config.name.defined.line()),
            check: asked(name, &["status: NOERROR", "ANSWER: [1-9]"]),
        },
        Expectation {
            // The name let out of the refusal for a moment, forwarded to
            // the loopback -- which Unbound asks nothing of
            // (`do-not-query-localhost`), so that the name fails at once,
            // SERVFAIL, rather than waiting on anybody: answered, and not
            // refused.
            breaker: told_the_resolver(&[
                "server:",
                &format!("    local-zone: \"{REACHED}.\" transparent"),
                "forward-zone:",
                &format!("    name: \"{REACHED}.\""),
                "    forward-addr: 127.0.0.1@9",
            ]),
            id: "dns:refuses_the_world_at_once".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("dns"),
            check: asked(REACHED, &["status: REFUSED"]),
        },
    ]
}

/// What the resolver does with the world, asked of it: a name nobody here
/// serves answered, an address of a private network not passed on where it
/// asks only the internet, and the answers' signatures checked.
fn of_the_world(dns: &crate::schema::dns::Dns, block: Origin) -> Vec<Expectation> {
    let mut out = Vec::new();
    // What it does not pass on: where every resolver is on the internet, an
    // answer naming an address of a private network is refused (the unbound
    // module's page). The world the prober stands for answers
    // `rebinding.example` with one; what comes out is an answer -- the world
    // was asked, which a resolver that reaches nothing could not say -- with
    // nothing of the address in it. The real internet says the name does not
    // exist, which is an answer from the world too.
    if dns.asks_only_the_internet() {
        out.push(Expectation {
            // The name let through as one the resolver may rebind, read
            // after what atomos wrote.
            breaker: told_the_resolver(&[
                "server:",
                &format!("    private-domain: \"{REBINDING}\""),
            ]),
            id: "dns:refuses_rebinding".to_owned(),
            level: Level::Four,
            origin: block.clone(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "said=$(dig +time=3 +tries=1 {REBINDING}) && \
                         printf '%s\\n' \"$said\" | grep -qE 'status: (NOERROR|NXDOMAIN)' && \
                         ! printf '%s\\n' \"$said\" | grep -qF '{}'",
                        answered(world::REBINDING)
                    ),
                ],
            },
        });
    }

    // And the one that catches the whole thing from the other side: a query
    // for a name nobody here serves is answered, which is only true if the
    // forwarding works end to end.
    let reload = format!("systemctl reload {RESOLVER}");
    out.push(Expectation {
        // Nothing asked beyond the machine reaches anyone, and what the
        // resolver remembers forgotten.
        breaker: dropped_on_the_way_out_and(
            &if dns.tls_name.is_some() {
                format!("oifname != \"lo\" tcp dport {TLS_PORT}")
            } else {
                "oifname != \"lo\" udp dport 53".to_owned()
            },
            Some(&reload),
        ),
        id: "dns:answers_for_the_world".to_owned(),
        level: Level::Four,
        origin: block.clone(),
        check: Check::CommandOutputContains {
            argv: vec![
                "dig".to_owned(),
                "+time=3".to_owned(),
                "+tries=1".to_owned(),
                "+short".to_owned(),
                REACHED.to_owned(),
            ],
            needle: answered(world::REACHED),
        },
    });

    out.extend(checked(dns, block));
    out
}

/// What the resolver checks, unless the configuration says otherwise in so
/// many words (Q-151): where `dns.dnssec` says it does, the claims point
/// there; where it says not, nothing is claimed of the answers' signatures,
/// and the build says what that costs (the warning `dns-without-dnssec`).
fn checked(dns: &crate::schema::dns::Dns, block: Origin) -> Vec<Expectation> {
    match &dns.dnssec {
        Some(dnssec) if !dnssec.value => Vec::new(),
        Some(dnssec) => validated(Origin::declared("dns.dnssec", dnssec.defined.line())),
        None => validated(block),
    }
}

/// What the machine's resolver checks before it passes an answer on (Q-151,
/// Q-234), asked of the world the prober serves: an answer it checked says
/// so -- `dig` prints `ad` among its flags -- and the name the world serves
/// with a broken signature is refused, which only a resolver that checks
/// can do. Broken by taking the resolver's checking away, for a moment: its
/// validator left out of the modules it runs.
fn validated(block: Origin) -> Vec<Expectation> {
    let breaker = || told_the_resolver(&["server:", "    module-config: \"iterator\""]);
    let asked = |script: String| Check::CommandSucceeds {
        argv: vec!["sh".to_owned(), "-c".to_owned(), script],
    };
    vec![
        Expectation {
            breaker: breaker(),
            id: "dns:validates".to_owned(),
            level: Level::Four,
            origin: block.clone(),
            check: asked(format!(
                "said=$(dig +dnssec +time=3 +tries=1 {REACHED}) && printf '%s\\n' \"$said\" | \
                 grep -q 'status: NOERROR' && printf '%s\\n' \"$said\" | grep -qE \
                 'flags:[a-z ]* ad[ ;]'"
            )),
        },
        Expectation {
            breaker: breaker(),
            id: "dns:refuses_forgeries".to_owned(),
            level: Level::Four,
            origin: block,
            check: asked(format!(
                "dig +time=3 +tries=1 {FORGED} | grep -q 'status: SERVFAIL'"
            )),
        },
    ]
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
        // Told where to ask, by whoever runs the network it joined, in the
        // file NetworkManager writes under /run -- readable by every program,
        // which is why its confinement lifts the baseline's umask (Q-091).
        // That whoever answers there does answer is the clock's to show: its
        // servers are names, looked up there before it can follow one
        // (`time:synchronised`). The instance's own domain is no name to ask
        // for: nothing but `dyndns` publishes it, whose claim asks the
        // provider (`dyndns:kept`).
        return vec![
            Expectation {
                breaker: Breaker::OfItsKind,
                id: "dns:the_machine_is_told_where_to_ask".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::FileContains {
                    path: "/etc/resolv.conf".to_owned(),
                    needle: "nameserver ".to_owned(),
                },
            },
            Expectation {
                breaker: Breaker::OfItsKind,
                id: "dns:everybody_may_read_where_to_ask".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::FileMode {
                    path: "/etc/resolv.conf".to_owned(),
                    bits: 0o644,
                },
            },
        ];
    }

    vec![
        Expectation {
            breaker: Breaker::OfItsKind,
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
            breaker: Breaker::OfItsKind,
            id: "dns:answers_on_the_loopback".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                needle: "interface: 127.0.0.1\n".to_owned(),
            },
        },
        // And the one that settles it: a name asked the way every program on the
        // machine asks, answered by the resolver this machine runs. `localhost`
        // rather than something of its own, because the answer then depends on
        // nothing but the chain being whole -- /etc/resolv.conf, and Unbound
        // listening on the loopback, which answers it itself.
        //
        // The needle is the status line and **not the address**, which is the
        // trap this claim fell into first: `dig` prints
        // `communications error to 127.0.0.1#53` when nothing answers, so
        // looking for `127.0.0.1` passed on a machine where the resolver was not
        // running at all. A needle that appears in the failure is a claim that
        // proves nothing.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {RESOLVER}"),
                mends: super::started(RESOLVER),
            },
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
