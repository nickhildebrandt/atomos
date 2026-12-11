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
    BROKEN_DNSMASQ, Breaker, Check, Expectation, Level, Origin, dropped_on_the_way_out,
    dropped_on_the_way_out_and, world,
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

/// What makes the machine's resolver validate (Q-151): written by the
/// dnsmasq module beside the upstream resolvers.
const VALIDATING: &str = "/etc/dnsmasq.d/02-validating.conf";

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
                path: "/etc/dnsmasq.d/00-upstream.conf".to_owned(),
                needle: format!("server={address}"),
            },
        });

        // The live half: the resolver was not merely written down, it is one
        // this machine can use -- every one is one it has a way to, or the
        // file was refused (Q-268). Level four, from the network, because
        // "can this machine reach that resolver" is a question about the
        // machine's own network and not about the one the build ran on.
        out.push(Expectation {
            breaker: dropped_on_the_way_out(&format!("ip daddr {address} udp dport 53")),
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
                    REACHED.to_owned(),
                ],
                needle: answered(world::REACHED),
            },
        });
    }

    // Asked nowhere else: `no-resolv` is what stops dnsmasq adding whatever
    // /etc/resolv.conf happens to say, which on a machine with a DHCP uplink
    // is a resolver somebody else chose.
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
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

    out.extend(of_the_world(dns, block));
    out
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
    let restarted = |written: &str| Breaker::Commands {
        breaks: format!(
            "printf '{written}\\n' > {BROKEN_DNSMASQ} && systemctl reset-failed \
             dnsmasq.service && systemctl restart dnsmasq.service"
        ),
        mends: format!(
            "rm {BROKEN_DNSMASQ} && systemctl reset-failed dnsmasq.service && systemctl \
             restart dnsmasq.service"
        ),
    };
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
                breaks: "systemctl stop dnsmasq.service".to_owned(),
                mends: super::started("dnsmasq.service"),
            },
            id: "dns:answers_its_own_name".to_owned(),
            level: Level::Three,
            origin: Origin::declared("name", config.name.defined.line()),
            check: asked(name, &["status: NOERROR", "ANSWER: [1-9]"]),
        },
        Expectation {
            // A resolver to ask after all, which never answers: the query
            // waits for it, and dig gives up before an answer. On the
            // machine itself, on a port nothing listens on, where the
            // kernel's word that nothing does is not passed to dnsmasq --
            // an address it has no route to, a router alone has none to
            // any, is refused at once, and dnsmasq refuses the query.
            breaker: restarted("server=127.0.0.1#9"),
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
    // answer naming an address of a private network is refused (the dnsmasq
    // module's page). The world the prober stands for answers
    // `rebinding.example` with one; what comes out is an answer -- the world
    // was asked, which a resolver that reaches nothing could not say -- with
    // nothing of the address in it. The real internet says the name does not
    // exist, which is an answer from the world too.
    if dns.asks_only_the_internet() {
        out.push(Expectation {
            // The name let through as one the resolver may rebind, read
            // after what atomos wrote.
            breaker: Breaker::Commands {
                breaks: format!(
                    "printf 'rebind-domain-ok=/{REBINDING}/\\n' > {BROKEN_DNSMASQ} && systemctl \
                     reset-failed dnsmasq.service && systemctl restart dnsmasq.service"
                ),
                mends: format!(
                    "rm {BROKEN_DNSMASQ} && systemctl reset-failed dnsmasq.service && systemctl \
                     restart dnsmasq.service"
                ),
            },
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
    out.push(Expectation {
        // Nothing asked beyond the machine reaches anyone, and what the
        // resolver remembers forgotten.
        breaker: dropped_on_the_way_out_and(
            "oifname != \"lo\" udp dport 53",
            Some("systemctl kill --signal=HUP dnsmasq.service"),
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
/// can do. Broken by taking the resolver's checking away, for a moment; each
/// restart forgets the ones before it, which systemd would otherwise count
/// against dnsmasq's starts and refuse the next.
fn validated(block: Origin) -> Vec<Expectation> {
    let breaker = || Breaker::Commands {
        breaks: format!(
            "mv {VALIDATING} /run/atomos-validating.conf && systemctl reset-failed \
             dnsmasq.service && systemctl restart dnsmasq.service"
        ),
        mends: format!(
            "mv /run/atomos-validating.conf {VALIDATING} && systemctl reset-failed \
             dnsmasq.service && systemctl restart dnsmasq.service"
        ),
    };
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
            breaker: Breaker::Commands {
                breaks: "systemctl stop dnsmasq.service".to_owned(),
                mends: super::started("dnsmasq.service"),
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
