// SPDX-License-Identifier: Apache-2.0

//! The reader held to nftables' language: every production of the subset
//! atomos writes read to the data it means, and every departure from it
//! refused at its line with what was found and what belongs there.

use std::collections::{BTreeMap, BTreeSet};

use atomos_ruleset::rules::{
    AddressKind, Base, ChainKind, Comparison, Field, Hook, Interval, Key, Level, Match, Meter, Per,
    Policy, Rate, Statement, Synproxy, Term, TimedProtocol, TimedState, Unit, Values, Verdict,
    elements, read,
};

/// The terms of `rule`, read as the one rule of a chain.
fn terms(rule: &str) -> Vec<Term> {
    let ruleset = read(&in_chain(rule))
        .unwrap_or_else(|error| panic!("{rule}: {}", atomos_error::said(&error)));
    let rules = &ruleset.tables[0].chains[0].rules;
    assert_eq!(rules.len(), 1, "{rule}");
    rules[0].terms.clone()
}

/// `rule` in a chain of a table, on line 3.
fn in_chain(rule: &str) -> String {
    format!("table inet t {{\n\tchain c {{\n\t\t{rule}\n\t}}\n}}\n")
}

/// Why `text` is refused, as said.
fn unread(text: &str) -> String {
    match read(text) {
        Ok(read) => panic!("{text} was read: {read:?}"),
        Err(error) => error.to_string(),
    }
}

fn names(names: &[&str]) -> Values {
    Values::Names(names.iter().map(|name| (*name).to_owned()).collect())
}

fn numbers(numbers: &[(u128, u128)]) -> Values {
    Values::Intervals(
        numbers
            .iter()
            .map(|(first, last)| Interval {
                first: *first,
                last: *last,
            })
            .collect(),
    )
}

fn field(field: Field, negated: bool, values: Values) -> Term {
    Term::Match(Match::Field {
        field,
        negated,
        values,
    })
}

const ACCEPT: Term = Term::Verdict(Verdict::Accept);
const DROP: Term = Term::Verdict(Verdict::Drop);

/// A whole file of the subset, every production around the rules once.
const WHOLE: &str = "#!/usr/sbin/nft -f\n# The whole of atomos's tables:\n# one.\n\n\
        table inet atomos {\n\
        \t# Its sets.\n\
        \tset fixed {\n\t\ttype ipv4_addr\n\t\tflags constant, interval\n\
        \t\telements = { 10.0.0.0/8, 192.0.2.1-192.0.2.3, 198.51.100.7 }\n\t}\n\
        \tset seen {\n\t\ttype ipv6_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\
        \t\ttimeout 10m\n\t\tgc-interval 1m\n\t\telements = { fd00::/8 }\n\t}\n\
        \tset clients { type ether_addr; timeout 1h; }\n\
        \tset written { type ipv4_addr; flags dynamic; }\n\
        \tlimit gentle {\n\t\trate over 10/second burst 20 packets\n\t}\n\
        \tlimit kind { rate 1/minute; }\n\
        \tcounter dropped {\n\t}\n\
        \tct timeout short {\n\t\tprotocol tcp\n\t\tpolicy = { established: 120 }\n\t}\n\
        \tchain fragments {\n\t\ttype filter hook prerouting priority -450; policy accept;\n\t}\n\
        \tchain early { type filter hook prerouting priority raw; policy accept; }\n\
        \tchain marks { type route hook output priority mangle; policy accept; }\n\
        \tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\
        \t\tct state established,related accept\t# answers\n\
        \t\tdrop; accept\n\t}\n\
        \tchain forward { type filter hook forward priority security; policy drop; accept }\n\
        \tchain translation { type nat hook postrouting priority srcnat; policy accept; }\n\
        \tchain unnamed { type nat hook postrouting priority dstnat; policy accept; }\n\
        \tchain jumped {\n\t}\n\
        }\n";

/// A timeout policy as a test compares it: its name, line, protocol and
/// states' timeouts.
type Timed<'a> = (&'a str, usize, TimedProtocol, &'a [(TimedState, u32)]);

/// What a set is read to: its name, line, key, whether it is constant
/// and its elements.
type Declared<'s> = (&'s str, usize, Key, bool, Option<Values>);

/// Verifies: REQ-FIREWALL-1. Technique: syntax, every declaration of a
/// file once. Oracle: specification (nftables' grammar and atomos's
/// golden rulesets).
#[test]
fn a_whole_file_reads_to_its_sets() {
    let ruleset = read(WHOLE).expect("the file reads");
    let table = &ruleset.tables[0];
    assert_eq!((table.name.as_str(), table.line), ("atomos", 5));
    let sets: Vec<Declared<'_>> = table
        .sets
        .iter()
        .map(|set| {
            (
                set.name.as_str(),
                set.line,
                set.key,
                set.constant,
                set.elements.clone(),
            )
        })
        .collect();
    assert_eq!(
        sets,
        vec![
            (
                "fixed",
                7,
                Key::Ipv4,
                true,
                Some(Values::Intervals(vec![
                    Interval {
                        first: 0x0a00_0000,
                        last: 0x0aff_ffff
                    },
                    Interval {
                        first: 0xc000_0201,
                        last: 0xc000_0203
                    },
                    Interval::of(0xc633_6407),
                ]))
            ),
            (
                "seen",
                12,
                Key::Ipv6,
                false,
                Some(Values::Intervals(vec![Interval {
                    first: 0xfd00_u128 << 112,
                    last: (0xfe00_u128 << 112) - 1
                }]))
            ),
            ("clients", 20, Key::Ether, false, None),
            ("written", 21, Key::Ipv4, false, None),
        ]
    );
    let seen = &table.sets[1];
    assert_eq!(
        (seen.dynamic, seen.timeout, seen.sweep, seen.size),
        (true, Some(600_000), Some(60_000), Some(65_535))
    );
    assert_eq!(
        (table.sets[0].interval, table.sets[2].timeout),
        (true, Some(3_600_000))
    );
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, every declaration of a
/// file once -- its limits, counters and timeout policies. Oracle:
/// specification (nftables' grammar and atomos's golden rulesets).
#[test]
fn a_whole_file_reads_to_its_limits_counters_and_timeouts() {
    let ruleset = read(WHOLE).expect("the file reads");
    let table = &ruleset.tables[0];
    let limits: Vec<(&str, usize, Rate)> = table
        .limits
        .iter()
        .map(|limit| (limit.name.as_str(), limit.line, limit.rate))
        .collect();
    assert_eq!(
        limits,
        vec![
            (
                "gentle",
                22,
                Rate {
                    over: true,
                    count: 10,
                    unit: Unit::Packets,
                    per: Per::Second,
                    burst: Some(20)
                }
            ),
            (
                "kind",
                25,
                Rate {
                    over: false,
                    count: 1,
                    unit: Unit::Packets,
                    per: Per::Minute,
                    burst: None
                }
            )
        ]
    );
    let counters: Vec<(&str, usize)> = table
        .counters
        .iter()
        .map(|counter| (counter.name.as_str(), counter.line))
        .collect();
    assert_eq!(counters, vec![("dropped", 26)]);
    let timeouts: Vec<Timed<'_>> = table
        .timeouts
        .iter()
        .map(|timeout| {
            (
                timeout.name.as_str(),
                timeout.line,
                timeout.protocol,
                timeout.policy.as_slice(),
            )
        })
        .collect();
    assert_eq!(
        timeouts,
        vec![(
            "short",
            28,
            TimedProtocol::Tcp,
            &[(TimedState::Established, 120)][..]
        )]
    );
}

/// Verifies: REQ-FIREWALL-1, REQ-FIREWALL-159. Technique: syntax, a set
/// of interfaces with its names, quoted or not, and one without, each
/// looked up by either interface; the boundary's rule, the IPv6 fragment's
/// test and the hop limit. Oracle: specification (nftables' grammar, the
/// `firewall` module's golden rulesets).
#[test]
fn a_set_of_interfaces_reads_to_their_names() {
    let ruleset = read(
        "table inet atomos {\n\tset ipv6.links {\n\t\ttype ifname\n\t\telements = { \"home\", wan }\n\t}\n\
         \tset none { type ifname; flags constant; }\n}\n",
    )
    .expect("the sets read");
    let sets: Vec<Declared<'_>> = ruleset.tables[0]
        .sets
        .iter()
        .map(|set| {
            (
                set.name.as_str(),
                set.line,
                set.key,
                set.constant,
                set.elements.clone(),
            )
        })
        .collect();
    assert_eq!(
        sets,
        vec![
            (
                "ipv6.links",
                2,
                Key::Interface,
                false,
                Some(names(&["home", "wan"]))
            ),
            ("none", 6, Key::Interface, true, None),
        ]
    );
    assert_eq!(
        terms("meta nfproto ipv6 iifname != @ipv6.links counter drop"),
        vec![
            field(Field::Family, false, numbers(&[(10, 10)])),
            Term::Match(Match::Member {
                field: Field::InputInterface,
                port: None,
                negated: true,
                set: "ipv6.links".to_owned(),
            }),
            Term::Statement(Statement::Counter(None)),
            DROP,
        ]
    );
    assert_eq!(
        terms("oifname @ipv6.links accept"),
        vec![
            Term::Match(Match::Member {
                field: Field::OutputInterface,
                port: None,
                negated: false,
                set: "ipv6.links".to_owned(),
            }),
            ACCEPT,
        ]
    );
    assert_eq!(
        terms("iifname { \"home\" } exthdr frag exists fib daddr type local counter drop")[1],
        Term::Match(Match::Ipv6Fragment)
    );
    assert_eq!(
        terms("icmpv6 type nd-router-advert ip6 hoplimit 255 ip6 saddr fe80::/10 accept")[1],
        field(Field::Ipv6HopLimit, false, numbers(&[(255, 255)]))
    );
    assert_eq!(
        terms("ip6 hoplimit != 2-254 drop")[0],
        field(Field::Ipv6HopLimit, true, numbers(&[(2, 254)]))
    );
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, every chain's head and
/// every end of a rule once. Oracle: specification (nftables' grammar).
#[test]
fn a_whole_file_reads_to_its_chains_and_their_rules() {
    let ruleset = read(WHOLE).expect("the file reads");
    let table = &ruleset.tables[0];
    let chains: Vec<(&str, usize, Option<Base>, usize)> = table
        .chains
        .iter()
        .map(|chain| {
            (
                chain.name.as_str(),
                chain.line,
                chain.base,
                chain.rules.len(),
            )
        })
        .collect();
    let base = |kind, hook, priority, policy| {
        Some(Base {
            kind,
            hook,
            priority,
            policy,
        })
    };
    assert_eq!(
        chains,
        vec![
            (
                "fragments",
                32,
                base(ChainKind::Filter, Hook::Prerouting, -450, Policy::Accept),
                0
            ),
            (
                "early",
                35,
                base(ChainKind::Filter, Hook::Prerouting, -300, Policy::Accept),
                0
            ),
            (
                "marks",
                36,
                base(ChainKind::Route, Hook::Output, -150, Policy::Accept),
                0
            ),
            (
                "input",
                37,
                base(ChainKind::Filter, Hook::Input, 0, Policy::Drop),
                3
            ),
            (
                "forward",
                42,
                base(ChainKind::Filter, Hook::Forward, 50, Policy::Drop),
                1
            ),
            (
                "translation",
                43,
                base(ChainKind::Nat, Hook::Postrouting, 100, Policy::Accept),
                0
            ),
            (
                "unnamed",
                44,
                base(ChainKind::Nat, Hook::Postrouting, -100, Policy::Accept),
                0
            ),
            ("jumped", 45, None, 0),
        ]
    );
    let input = &table.chains[3].rules;
    assert_eq!(
        (input[0].line, input[0].text(), input[0].comment.as_deref()),
        (
            39,
            "ct state { established, related } accept".to_owned(),
            Some("answers")
        )
    );
    assert_eq!(
        (input[1].text(), input[2].text(), input[2].line),
        ("drop".to_owned(), "accept".to_owned(), 40)
    );
    assert_eq!(table.chains[4].rules[0].terms, vec![ACCEPT]);
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, every verdict and
/// statement once. Oracle: specification (nftables' grammar).
#[test]
fn every_verdict_and_statement_reads_to_its_term() {
    let cases: Vec<(&str, Vec<Term>)> = vec![
        ("accept", vec![ACCEPT]),
        ("drop", vec![DROP]),
        ("reject with tcp reset", vec![Term::Verdict(Verdict::Reset)]),
        (
            "synproxy mss 1460 wscale 7 timestamp sack-perm",
            vec![Term::Verdict(Verdict::Synproxy(Synproxy {
                mss: 1460,
                window_scale: 7,
                timestamp: true,
                selective: true,
            }))],
        ),
        (
            "synproxy mss 536 wscale 0",
            vec![Term::Verdict(Verdict::Synproxy(Synproxy {
                mss: 536,
                window_scale: 0,
                timestamp: false,
                selective: false,
            }))],
        ),
        ("redirect", vec![Term::Verdict(Verdict::Redirect)]),
        (
            "counter accept",
            vec![Term::Statement(Statement::Counter(None)), ACCEPT],
        ),
        (
            "counter name \"dropped\" drop",
            vec![
                Term::Statement(Statement::Counter(Some("dropped".to_owned()))),
                DROP,
            ],
        ),
        (
            "log prefix \"seen: \" level warn",
            vec![Term::Statement(Statement::Log {
                prefix: "seen: ".to_owned(),
                level: Level::Warning,
            })],
        ),
        ("notrack", vec![Term::Statement(Statement::Notrack)]),
        ("masquerade", vec![Term::Statement(Statement::Masquerade)]),
        ("meta mark set 7", vec![Term::Statement(Statement::Mark(7))]),
        (
            "meta mark set 0x10",
            vec![Term::Statement(Statement::Mark(16))],
        ),
        (
            "meta mark set iifname map { \"a\" : 1, \"b\" : 0x2 }",
            vec![Term::Statement(Statement::MarkByInterface(vec![
                ("a".to_owned(), 1),
                ("b".to_owned(), 2),
            ]))],
        ),
        (
            "ct timeout set \"short\"",
            vec![Term::Statement(Statement::Timeout("short".to_owned()))],
        ),
        (
            "tcp option maxseg size set rt mtu",
            vec![Term::Statement(Statement::ClampSegment)],
        ),
        (
            "tcp window set 1",
            vec![Term::Statement(Statement::Window(1))],
        ),
        // A test of the window, then its write, in one rule.
        (
            "tcp window 0 notrack tcp window set 65535",
            vec![
                Term::Match(Match::Field {
                    field: Field::TcpWindow,
                    negated: false,
                    values: Values::Intervals(vec![Interval::of(0)]),
                }),
                Term::Statement(Statement::Notrack),
                Term::Statement(Statement::Window(65_535)),
            ],
        ),
        ("reject with tcp reset", vec![Term::Verdict(Verdict::Reset)]),
        (
            "counter reject with tcp reset",
            vec![
                Term::Statement(Statement::Counter(None)),
                Term::Verdict(Verdict::Reset),
            ],
        ),
        (
            "ct mark set ct mark | 0x40000000",
            vec![Term::Statement(Statement::ConnectionMark(0x4000_0000))],
        ),
        (
            "ct mark set ct mark | 0x1 accept",
            vec![Term::Statement(Statement::ConnectionMark(1)), ACCEPT],
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax and boundary values, a test
/// of the connection's mark under one bit, several, every one and the
/// lowest, its value all, none or some of the mask, as nftables 1.1.3 prints
/// it back. Oracle: specification (nftables' grammar, `nft list ruleset`'s
/// output).
#[test]
fn every_test_of_the_connection_s_mark_reads_to_its_mask_and_value() {
    let marked = |mask, value| Term::Match(Match::ConnectionMark { mask, value });
    let cases: Vec<(&str, Vec<Term>)> = vec![
        (
            "ct mark & 0x40000000 == 0x00000000",
            vec![marked(0x4000_0000, 0)],
        ),
        (
            "ct mark & 0x80000000 == 0x80000000 drop",
            vec![marked(0x8000_0000, 0x8000_0000), DROP],
        ),
        (
            "ct mark & 0xc0000000 == 0x40000000",
            vec![marked(0xc000_0000, 0x4000_0000)],
        ),
        ("ct mark & 0xffffffff == 0x0", vec![marked(u32::MAX, 0)]),
        ("ct mark & 0x1 == 0x1", vec![marked(1, 1)]),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, the firewall's rules for a
/// way in, of either family, as nftables 1.1.3 prints them back (an IPv6
/// key's mask after `&`, a log of the default level without it): a new
/// connection's address counted and the guard's bit set past its meter, the
/// guard's bit logged and dropped, the refused bit dropped, and an
/// established connection counted, refused with a reset past its ceiling.
/// Oracle: specification (nftables' grammar, `nft list ruleset`'s output).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "each rule of a way in's guard and count read once, of both families, beside its terms"
)]
fn the_firewall_s_guard_and_count_of_a_way_in_read_to_their_terms() {
    let marked = |mask, value| Term::Match(Match::ConnectionMark { mask, value });
    let over = |count, per, burst| Rate {
        over: true,
        count,
        unit: Unit::Packets,
        per,
        burst: Some(burst),
    };
    let update = |set: &str, key: Field, rate: Rate| {
        Term::Match(Match::Update {
            renews: true,
            set: set.to_owned(),
            key,
            port: None,
            prefix: (key == Field::Ipv6Source).then_some(64),
            meter: Some(Meter::Rate(rate)),
            counted: false,
        })
    };
    let guard = Term::Statement(Statement::ConnectionMark(0x2000_0000));
    let guarded = marked(0x2000_0000, 0x2000_0000);
    let way = "iifname \"private\" tcp dport 22";
    for (key, set, field) in [
        ("ip saddr", "ssh.private", Field::Ipv4Source),
        (
            "ip6 saddr & ffff:ffff:ffff:ffff::",
            "ssh.private.6",
            Field::Ipv6Source,
        ),
    ] {
        let begun = terms(&format!(
            "{way} ct state new update @{set}.begun {{ {key} limit rate over 68/second burst \
             1024 packets }} ct mark set ct mark | 0x20000000"
        ));
        assert_eq!(begun.len(), 5, "{begun:?}");
        assert_eq!(
            begun[3..],
            [
                update(&format!("{set}.begun"), field, over(68, Per::Second, 1_024)),
                guard.clone()
            ]
        );
        let family = if field == Field::Ipv4Source {
            "ipv4"
        } else {
            "ipv6"
        };
        let counted = terms(&format!(
            "{way} meta nfproto {family} ct state established ct direction original ct \
             expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000 \
             update @{set} {{ {key} limit rate over 30/minute burst 5 packets }} ct mark set ct \
             mark | 0x80000000 reject with tcp reset"
        ));
        assert_eq!(counted.len(), 11, "{counted:?}");
        assert_eq!(
            counted[5..],
            [
                Term::Match(Match::Expiration {
                    comparison: Comparison::Greater,
                    milliseconds: 60_000,
                }),
                marked(0x4000_0000, 0),
                Term::Statement(Statement::ConnectionMark(0x4000_0000)),
                update(set, field, over(30, Per::Minute, 5)),
                Term::Statement(Statement::ConnectionMark(0x8000_0000)),
                Term::Verdict(Verdict::Reset),
            ]
        );
    }
    // Its log as written and as printed back, the level the default.
    for level in [" level warn", ""] {
        let logged = terms(&format!(
            "{way} ct mark & 0x20000000 == 0x20000000 limit rate 10/second burst 20 packets log \
             prefix \"atomos-forged private tcp/22: \"{level}"
        ));
        assert_eq!(
            logged[2..],
            [
                guarded.clone(),
                Term::Match(Match::Limit(Rate {
                    over: false,
                    count: 10,
                    unit: Unit::Packets,
                    per: Per::Second,
                    burst: Some(20),
                })),
                Term::Statement(Statement::Log {
                    prefix: "atomos-forged private tcp/22: ".to_owned(),
                    level: Level::Warning,
                }),
            ]
        );
    }
    let dropped = terms(&format!(
        "{way} ct mark & 0x20000000 == 0x20000000 counter name \"forged.ssh.private\" drop"
    ));
    assert_eq!(
        dropped[2..],
        [
            guarded,
            Term::Statement(Statement::Counter(Some("forged.ssh.private".to_owned()))),
            DROP
        ]
    );
    let refused = terms(&format!("{way} ct mark & 0x80000000 == 0x80000000 drop"));
    assert_eq!(refused[2..], [marked(0x8000_0000, 0x8000_0000), DROP]);
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, every limit and every
/// update of a set once, each option of it. Oracle: specification
/// (nftables' grammar).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "every limit and every update of a set read once, each option of it, beside its match"
)]
fn every_limit_and_update_reads_to_its_match() {
    let update = |renews, set: &str, key, meter| {
        Term::Match(Match::Update {
            renews,
            set: set.to_owned(),
            key,
            port: None,
            prefix: None,
            meter,
            counted: false,
        })
    };
    let rate = |over, packets, per, burst| Rate {
        over,
        count: packets,
        unit: Unit::Packets,
        per,
        burst,
    };
    let cases: Vec<(&str, Vec<Term>)> = vec![
        (
            "limit rate 10/second accept",
            vec![
                Term::Match(Match::Limit(rate(false, 10, Per::Second, None))),
                ACCEPT,
            ],
        ),
        (
            "limit rate over 10/second burst 5 packets drop",
            vec![
                Term::Match(Match::Limit(rate(true, 10, Per::Second, Some(5)))),
                DROP,
            ],
        ),
        (
            "limit name \"gentle\" drop",
            vec![Term::Match(Match::NamedLimit("gentle".to_owned())), DROP],
        ),
        (
            "update @s { ip saddr limit rate over 30/minute burst 5 packets } drop",
            vec![
                update(
                    true,
                    "s",
                    Field::Ipv4Source,
                    Some(Meter::Rate(rate(true, 30, Per::Minute, Some(5)))),
                ),
                DROP,
            ],
        ),
        (
            "add @s { ip daddr limit rate 1/hour }",
            vec![update(
                false,
                "s",
                Field::Ipv4Destination,
                Some(Meter::Rate(rate(false, 1, Per::Hour, None))),
            )],
        ),
        (
            "add @s { ip saddr ct count over 8 } drop",
            vec![
                update(false, "s", Field::Ipv4Source, Some(Meter::CountOver(8))),
                DROP,
            ],
        ),
        (
            "update @s { ip6 saddr } accept",
            vec![update(true, "s", Field::Ipv6Source, None), ACCEPT],
        ),
        // A destination's prefix, as atomos writes it and as nftables
        // prints it back; and a destination of IPv4, an answer's.
        (
            "update @s { ip6 daddr and ffff:ffff:ffff:ffff:: }",
            vec![Term::Match(Match::Update {
                renews: true,
                set: "s".to_owned(),
                key: Field::Ipv6Destination,
                port: None,
                prefix: Some(64),
                meter: None,
                counted: false,
            })],
        ),
        (
            "update @s { ip6 daddr & ffff:ffff:ffff:ffff:: limit rate over 1/second } drop",
            vec![
                Term::Match(Match::Update {
                    renews: true,
                    set: "s".to_owned(),
                    key: Field::Ipv6Destination,
                    port: None,
                    prefix: Some(64),
                    meter: Some(Meter::Rate(rate(true, 1, Per::Second, None))),
                    counted: false,
                }),
                DROP,
            ],
        ),
        (
            "update @wireguard.vpn.answered { ip daddr }",
            vec![update(
                true,
                "wireguard.vpn.answered",
                Field::Ipv4Destination,
                None,
            )],
        ),
        (
            "update @s { ether saddr limit rate over 60/day } drop",
            vec![
                update(
                    true,
                    "s",
                    Field::HardwareSource,
                    Some(Meter::Rate(rate(true, 60, Per::Day, None))),
                ),
                DROP,
            ],
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, an update of a set by a
/// prefix and with a counter of its own, and what the transport header
/// carries. Oracle: specification (nftables' grammar).
#[test]
fn an_update_s_prefix_and_counter_and_the_transport_header_read_to_their_match() {
    let cases: Vec<(&str, Vec<Term>)> = vec![
        (
            "update @s { ip6 saddr and ffff:ffff:ffff:ffff:: } accept",
            vec![
                Term::Match(Match::Update {
                    renews: true,
                    set: "s".to_owned(),
                    key: Field::Ipv6Source,
                    port: None,
                    prefix: Some(64),
                    meter: None,
                    counted: false,
                }),
                ACCEPT,
            ],
        ),
        // A counter of the element's own decides nothing.
        (
            "update @s { ip saddr counter } drop",
            vec![
                Term::Match(Match::Update {
                    renews: true,
                    set: "s".to_owned(),
                    key: Field::Ipv4Source,
                    port: None,
                    prefix: None,
                    meter: None,
                    counted: true,
                }),
                DROP,
            ],
        ),
        // What the transport header carries: WireGuard's initiation, the
        // first word after the UDP header, in hexadecimal and in decimal.
        (
            "@th,64,32 0x1000000 drop",
            vec![
                Term::Match(Match::Carried {
                    offset: 64,
                    length: 32,
                    value: 0x0100_0000,
                }),
                DROP,
            ],
        ),
        (
            "@th,0,128 7 accept",
            vec![
                Term::Match(Match::Carried {
                    offset: 0,
                    length: 128,
                    value: 7,
                }),
                ACCEPT,
            ],
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, every route lookup, flag
/// test and fragment test once, each option of it. Oracle: specification
/// (nftables' grammar).
#[test]
fn every_route_lookup_and_flag_test_reads_to_its_match() {
    let cases: Vec<(&str, Vec<Term>)> = vec![
        (
            "fib saddr . mark . iif oif missing drop",
            vec![
                Term::Match(Match::ReversePathMissing { strict: true }),
                DROP,
            ],
        ),
        (
            "fib saddr oif missing drop",
            vec![
                Term::Match(Match::ReversePathMissing { strict: false }),
                DROP,
            ],
        ),
        (
            "fib saddr type local",
            vec![Term::Match(Match::Source {
                negated: false,
                kinds: vec![AddressKind::Local],
            })],
        ),
        (
            "fib daddr type != { local, broadcast, multicast, unicast } drop",
            vec![
                Term::Match(Match::Destination {
                    per_interface: false,
                    negated: true,
                    kinds: vec![
                        AddressKind::Local,
                        AddressKind::Broadcast,
                        AddressKind::Multicast,
                        AddressKind::Unicast,
                    ],
                }),
                DROP,
            ],
        ),
        (
            "fib daddr . iif type local",
            vec![Term::Match(Match::Destination {
                per_interface: true,
                negated: false,
                kinds: vec![AddressKind::Local],
            })],
        ),
        (
            "tcp flags syn",
            vec![Term::Match(Match::Flags {
                mask: 2,
                value: 0,
                negated: true,
            })],
        ),
        (
            "tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0",
            vec![Term::Match(Match::Flags {
                mask: 63,
                value: 0,
                negated: false,
            })],
        ),
        (
            "tcp flags & syn != syn",
            vec![Term::Match(Match::Flags {
                mask: 2,
                value: 2,
                negated: true,
            })],
        ),
        (
            "ip frag-off & 0x3fff != 0",
            vec![Term::Match(Match::Fragment)],
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax and equivalence classes,
/// every interface, family and address field with each form of value:
/// one, a set, a list, a range, a prefix. Oracle: specification
/// (nftables' grammar).
#[test]
fn every_comparison_of_interfaces_families_and_addresses_reads_to_its_values() {
    let cases: Vec<(&str, Term)> = vec![
        (
            "iif \"a\"",
            field(Field::InputInterface, false, names(&["a"])),
        ),
        (
            "iifname { \"a\", b }",
            field(Field::InputInterface, false, names(&["a", "b"])),
        ),
        ("oif x", field(Field::OutputInterface, false, names(&["x"]))),
        (
            "oifname != \"y\"",
            field(Field::OutputInterface, true, names(&["y"])),
        ),
        (
            "meta skuid \"unbound\"",
            field(Field::SocketUser, false, names(&["unbound"])),
        ),
        (
            "meta skuid != { root, \"unbound\" }",
            field(Field::SocketUser, true, names(&["root", "unbound"])),
        ),
        (
            "meta skuid { _apt, \"systemd-network\" }",
            field(
                Field::SocketUser,
                false,
                names(&["_apt", "systemd-network"]),
            ),
        ),
        (
            "meta nfproto ipv4",
            field(Field::Family, false, numbers(&[(2, 2)])),
        ),
        (
            "meta nfproto ipv6",
            field(Field::Family, false, numbers(&[(10, 10)])),
        ),
        (
            "meta l4proto { icmp, tcp, udp, icmpv6, 47 }",
            field(
                Field::Protocol,
                false,
                numbers(&[(1, 1), (6, 6), (17, 17), (58, 58), (47, 47)]),
            ),
        ),
        (
            "ip saddr 10.0.0.0/8",
            field(
                Field::Ipv4Source,
                false,
                numbers(&[(0x0a00_0000, 0x0aff_ffff)]),
            ),
        ),
        (
            "ip saddr 0.0.0.0/0",
            field(Field::Ipv4Source, false, numbers(&[(0, 0xffff_ffff)])),
        ),
        (
            "ip daddr 10.0.0.1-10.0.0.3,10.0.0.9",
            field(
                Field::Ipv4Destination,
                false,
                numbers(&[(0x0a00_0001, 0x0a00_0003), (0x0a00_0009, 0x0a00_0009)]),
            ),
        ),
        (
            "ip6 saddr ::/0",
            field(Field::Ipv6Source, false, numbers(&[(0, u128::MAX)])),
        ),
        (
            "ip6 daddr ::1-::3",
            field(Field::Ipv6Destination, false, numbers(&[(1, 3)])),
        ),
        (
            "ip6 daddr != ::1",
            field(Field::Ipv6Destination, true, numbers(&[(1, 1)])),
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), vec![expected], "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax and equivalence classes,
/// every port, type, state field and set lookup with each form of value.
/// Oracle: specification (nftables' grammar, RFC 792's and RFC 4443's
/// type numbers, the kernel's state bits).
#[test]
fn every_comparison_of_ports_types_states_and_sets_reads_to_its_values() {
    let cases: Vec<(&str, Term)> = vec![
        (
            "tcp sport 1",
            field(Field::TcpSourcePort, false, numbers(&[(1, 1)])),
        ),
        (
            "tcp dport 22-23",
            field(Field::TcpDestinationPort, false, numbers(&[(22, 23)])),
        ),
        (
            "udp sport 68",
            field(Field::UdpSourcePort, false, numbers(&[(68, 68)])),
        ),
        (
            "udp dport 53",
            field(Field::UdpDestinationPort, false, numbers(&[(53, 53)])),
        ),
        (
            "th dport 65535",
            field(
                Field::TransportDestinationPort,
                false,
                numbers(&[(65_535, 65_535)]),
            ),
        ),
        (
            "icmp type { echo-request, 3 }",
            field(Field::IcmpType, false, numbers(&[(8, 8), (3, 3)])),
        ),
        (
            "icmpv6 type { nd-router-advert, mld-listener-reduction, 1 }",
            field(
                Field::Icmpv6Type,
                false,
                numbers(&[(134, 134), (132, 132), (1, 1)]),
            ),
        ),
        (
            "ct state { invalid, established, related, new, untracked }",
            field(
                Field::ConnectionState,
                false,
                numbers(&[(1, 1), (2, 2), (4, 4), (8, 8), (64, 64)]),
            ),
        ),
        (
            "ct direction original",
            field(Field::ConnectionDirection, false, numbers(&[(0, 0)])),
        ),
        (
            "ct direction reply",
            field(Field::ConnectionDirection, false, numbers(&[(1, 1)])),
        ),
        (
            "ct original proto-dst 80",
            field(Field::OriginalDestinationPort, false, numbers(&[(80, 80)])),
        ),
        (
            "ip saddr != @blocked",
            Term::Match(Match::Member {
                field: Field::Ipv4Source,
                port: None,
                negated: true,
                set: "blocked".to_owned(),
            }),
        ),
        (
            "iifname . meta l4proto . th dport != { \"a\" . tcp . 22, b . udp . 53 }",
            Term::Match(Match::Concatenation {
                fields: vec![
                    Field::InputInterface,
                    Field::Protocol,
                    Field::TransportDestinationPort,
                ],
                negated: true,
                tuples: vec![
                    vec![names(&["a"]), numbers(&[(6, 6)]), numbers(&[(22, 22)])],
                    vec![names(&["b"]), numbers(&[(17, 17)]), numbers(&[(53, 53)])],
                ],
            }),
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), vec![expected], "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, each field's spelling.
/// Oracle: specification (nftables' grammar), each spelling read back.
#[test]
fn every_field_spells_as_nftables_spells_it_and_reads_back() {
    let fields = [
        (Field::InputInterface, "\"a\""),
        (Field::OutputInterface, "\"a\""),
        (Field::Family, "ipv4"),
        (Field::Protocol, "tcp"),
        (Field::Ipv4Source, "10.0.0.1"),
        (Field::Ipv4Destination, "10.0.0.1"),
        (Field::Ipv6Source, "::1"),
        (Field::Ipv6Destination, "::1"),
        (Field::Ipv6HopLimit, "255"),
        (Field::TcpSourcePort, "1"),
        (Field::TcpDestinationPort, "1"),
        (Field::TcpWindow, "0"),
        (Field::UdpSourcePort, "1"),
        (Field::UdpDestinationPort, "1"),
        (Field::TransportDestinationPort, "1"),
        (Field::IcmpType, "1"),
        (Field::Icmpv6Type, "1"),
        (Field::ConnectionState, "new"),
        (Field::ConnectionDirection, "reply"),
        (Field::OriginalDestinationPort, "1"),
        (Field::SocketUser, "\"unbound\""),
    ];
    for (expected, value) in fields {
        let rule = format!("{} {value}", expected.word());
        match &terms(&rule)[..] {
            [Term::Match(Match::Field { field, .. })] => assert_eq!(*field, expected, "{rule}"),
            other => panic!("{rule}: {other:?}"),
        }
    }
    assert_eq!(Field::HardwareSource.word(), "ether saddr");
    assert_eq!(
        terms("update @s { ether saddr }"),
        vec![Term::Match(Match::Update {
            renews: true,
            set: "s".to_owned(),
            key: Field::HardwareSource,
            port: None,
            prefix: None,
            meter: None,
            counted: false,
        })]
    );
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, each way the file
/// around its tables departs from the subset, at its line. Oracle:
/// specification.
#[test]
fn a_departure_around_the_tables_is_refused_at_its_line() {
    let cases: Vec<(String, &str)> = vec![
        ("a\n!b".to_owned(), "line 2: `!` where `!=` belongs"),
        (
            "\"x".to_owned(),
            "line 1: a quoted string the line ends inside",
        ),
        // What atomos loads is its own tables, never the ruleset whole:
        // nothing flushes, and nothing is included.
        (
            "table inet t {}\nflush ruleset".to_owned(),
            "line 2: `flush`, which the proof does not model",
        ),
        (
            "add rule inet t c accept".to_owned(),
            "line 1: `add`, which the proof does not model",
        ),
        ("{".to_owned(), "line 1: `{` where a word belongs"),
        (
            "table".to_owned(),
            "the text ends where the table's family belongs",
        ),
        (
            "table ip t {}".to_owned(),
            "line 1: a table of the family `ip`, which the proof does not model",
        ),
        (
            "table inet\nt {}".to_owned(),
            "line 1: the end of the line where the table's name belongs",
        ),
        (
            "table inet t # why".to_owned(),
            "line 1: a comment where `{` belongs",
        ),
        (
            "table inet t {".to_owned(),
            "the text ends where the end of the table t belongs",
        ),
        (
            "table inet t { { }".to_owned(),
            "line 1: `{` where a word belongs",
        ),
        (
            "include \"/etc/a.nft\"".to_owned(),
            "line 1: `include`, which the proof does not model",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(unread(&text), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: equivalence classes, a set
/// declared again as it was and declared again otherwise. Oracle:
/// specification (nftables adds what exists already as it is).
#[test]
fn a_set_declared_again_as_it_was_is_the_one_set() {
    let text = "table inet t {\n\tset s {\n\t\ttype ipv4_addr\n\t}\n\tset s {\n\t\ttype \
                ipv4_addr\n\t}\n}\n";
    let ruleset = read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let sets = &ruleset.tables[0].sets;
    assert_eq!(sets.len(), 1, "{sets:?}");
    assert_eq!((sets[0].name.as_str(), sets[0].line), ("s", 2));
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, each way a table's
/// names and sets depart from the subset, at its line. Oracle:
/// specification.
#[test]
fn a_departure_in_a_table_s_sets_is_refused_at_its_line() {
    let table = |body: &str| format!("table inet t {{\n{body}\n}}\n");
    let cases: Vec<(String, &str)> = vec![
        (
            table("chain c {\n}\nchain c {\n}"),
            "line 4: c is declared twice in its table",
        ),
        (
            table("set s { type ipv4_addr; }\nlimit s { rate 1/second; }"),
            "line 3: s is declared twice in its table",
        ),
        (
            table("limit s { rate 1/second; }\nset s { type ipv4_addr; }"),
            "line 3: s is declared twice in its table",
        ),
        (
            table("set s { type ipv4_addr; }\nset s { type ipv6_addr; }"),
            "line 3: s is declared twice in its table",
        ),
        (
            table("ct helper h {\n}"),
            "line 2: `helper` where `timeout` belongs",
        ),
        (
            table("flowtable f {\n}"),
            "line 2: `flowtable`, which the proof does not model",
        ),
        (
            table("counter c { x }"),
            "line 2: `x` where the end of the counter belongs",
        ),
        (
            "table inet t { counter c {".to_owned(),
            "the text ends where the end of the counter belongs",
        ),
        (
            "table inet t { ct timeout x { {".to_owned(),
            "line 1: `{` where a word belongs",
        ),
        (
            "table inet t { set s {".to_owned(),
            "the text ends where the end of the set s belongs",
        ),
        (
            table("set s { type inet_service; }"),
            "line 2: a set of `inet_service`, which the proof does not model",
        ),
        (
            table("set s { type ipv4_addr; flags interval,eval; }"),
            "line 2: the set flag `eval`, which the proof does not model",
        ),
        (
            table("set s { elements = { 10.0.0.1 } }"),
            "line 2: `elements` where the set's type first belongs",
        ),
        (
            table("set s { type ether_addr; elements = { 0:0:0:0:0:1 } }"),
            "line 2: the elements of a set of hardware addresses, which the proof does not model",
        ),
        (
            table("set s { type ipv4_addr; elements = { 10.0.0.1/40 } }"),
            "line 2: \"10.0.0.1/40\" is no IPv4 address",
        ),
        (
            table("set s { type ipv4_addr; policy memory; }"),
            "line 2: `policy`, which the proof does not model",
        ),
        (
            table("set s { type ifname; flags interval; elements = { \"veth*\" } }"),
            "line 2: the interfaces' pattern `veth*` among a set's elements, which the proof \
             does not model",
        ),
        (
            table("set s { type ifname; elements = { \"a*b\" } }"),
            "line 2: the interfaces' pattern `a*b`, which the proof does not model",
        ),
        (
            table("set s { type ifname; elements = { { \"a\" } } }"),
            "line 2: `{` where an interface's name belongs",
        ),
        (
            table("set s { flags interval; }"),
            "line 2: the set s without a type where `type` belongs",
        ),
        (
            table("set s { type ipv4_addr size 1 }"),
            "line 2: `size` where the end of the statement belongs",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(unread(&text), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, each way a table's
/// limits and chains depart from the subset, at its line. Oracle:
/// specification.
#[test]
fn a_departure_in_a_table_s_limits_and_chains_is_refused_at_its_line() {
    let table = |body: &str| format!("table inet t {{\n{body}\n}}\n");
    let cases: Vec<(String, &str)> = vec![
        (
            "table inet t { limit l {".to_owned(),
            "the text ends where the limit's rate belongs",
        ),
        (
            table("limit l { burst 5 }"),
            "line 2: `burst` where `rate` belongs",
        ),
        (
            table("limit l { rate fast }"),
            "line 2: \"fast\" is no rate",
        ),
        (
            table("limit l { rate 10 parsecs/second }"),
            "line 2: \"10 parsecs/second\" is no rate",
        ),
        (
            table("limit l { rate 10/fortnight }"),
            "line 2: \"10/fortnight\" is no rate",
        ),
        (
            table("limit l { rate x/second }"),
            "line 2: \"x/second\" is no rate",
        ),
        (
            table("limit l { rate 10/second; rate 1/second }"),
            "line 2: `rate` where the end of the limit belongs",
        ),
        (
            "table inet t { chain c {".to_owned(),
            "the text ends where the end of the chain c belongs",
        ),
        (
            table(
                "chain c {\ntype filter hook input priority 0; policy drop;\ntype filter hook input priority 0; policy drop;\n}",
            ),
            "line 4: the type of the chain c is declared twice in its table",
        ),
        (
            table("chain c { type mangle hook input priority 0; policy drop; }"),
            "line 2: `type mangle`, which the proof does not model",
        ),
        (
            table("chain c { type filter hook ingress priority 0; policy drop; }"),
            "line 2: `hook ingress`, which the proof does not model",
        ),
        (
            table("chain c { type filter hook input priority high; policy drop; }"),
            "line 2: \"high\" is no priority",
        ),
        (
            table("chain c { type filter hook input priority 0; policy continue; }"),
            "line 2: `policy continue`, which the proof does not model",
        ),
        (
            table("chain c { type filter hook input priority 0 policy drop; }"),
            "line 2: `policy` where `;` belongs",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(unread(&text), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, each way a rule's
/// terms depart from the subset, at its line. Oracle: specification.
#[test]
fn a_departure_in_a_rule_s_terms_is_refused_at_its_line() {
    let cases: Vec<(&str, &str)> = vec![
        (
            "accept counter",
            "line 3: a term after the verdict where the end of the rule belongs",
        ),
        ("{ accept", "line 3: `{` where a term of the rule belongs"),
        (
            "update s { ip saddr }",
            "line 3: \"s\" is no set, `@<name>`",
        ),
        (
            "update @s { tcp dport }",
            "line 3: a set keyed by that field, which the proof does not model",
        ),
        (
            "fib x type local",
            "line 3: `fib x`, which the proof does not model",
        ),
        (
            "fib saddr . oif type local",
            "line 3: `fib saddr . oif`, which the proof does not model",
        ),
        (
            "fib saddr . iif type local",
            "line 3: `fib saddr . iif type`, which the proof does not model",
        ),
        (
            "fib daddr oif missing",
            "line 3: `fib daddr oif`, which the proof does not model",
        ),
        (
            "fib daddr type anycast",
            "line 3: the address kind `anycast`, which the proof does not model",
        ),
        ("meta mark set x", "line 3: \"x\" is no mark"),
        ("tcp window set 65536", "line 3: \"65536\" is no window"),
        (
            "tcp window set",
            "line 3: the end of the line where a window belongs",
        ),
        (
            "meta mark set iifname map { \"a\" 1 }",
            "line 3: `1` where `:` belongs",
        ),
        ("tcp flags & syn syn", "line 3: `syn` where `==` belongs"),
        (
            "tcp flags & (syn|foo) == syn",
            "line 3: \"foo\" is no TCP flag",
        ),
        (
            "meta foo 1",
            "line 3: `meta foo`, which the proof does not model",
        ),
        (
            "ether daddr 1",
            "line 3: `ether daddr`, which the proof does not model",
        ),
        (
            "th sport 1",
            "line 3: `th sport`, which the proof does not model",
        ),
        (
            "ct foo 1",
            "line 3: `ct foo`, which the proof does not model",
        ),
        ("jump x", "line 3: `jump`, which the proof does not model"),
        // To a port of its own: a translation of the port.
        (
            "redirect to :5353",
            "line 3: `redirect to`, which the proof does not model",
        ),
        (
            "exthdr hbh exists",
            "line 3: `exthdr hbh`, which the proof does not model",
        ),
        (
            "exthdr frag missing",
            "line 3: `exthdr frag missing`, which the proof does not model",
        ),
        ("ip6 hoplimit 256", "line 3: \"256\" is no hop limit"),
        (
            "ip6 flowlabel 1",
            "line 3: `ip6 flowlabel`, which the proof does not model",
        ),
        (
            "reject with icmpx port-unreachable",
            "line 3: a `reject` other than `reject with tcp reset`, which the proof does not \
             model",
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(unread(&in_chain(rule)), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, each way a socket's
/// owner departs from an account's name -- a number as nftables reads one,
/// a range, a name Debian makes no account of, none at all -- at its line.
/// Oracle: specification (nft(8), `meta skuid`: a name, or a number).
#[test]
fn a_socket_s_owner_but_by_an_account_s_name_is_refused_at_its_line() {
    let cases: Vec<(&str, &str)> = vec![
        (
            "meta skuid 105 drop",
            "line 3: a socket's owner by its number, `105`, which the proof does not model",
        ),
        (
            "meta skuid { \"unbound\", \"0\" } drop",
            "line 3: a socket's owner by its number, `0`, which the proof does not model",
        ),
        (
            "meta skuid 0x0 drop",
            "line 3: a socket's owner by its number, `0x0`, which the proof does not model",
        ),
        (
            "meta skuid \"0-999\" drop",
            "line 3: a socket's owner by its number, `0-999`, which the proof does not model",
        ),
        (
            "meta skuid Root drop",
            "line 3: a socket's owner by no account's name, `Root`, which the proof does not \
             model",
        ),
        (
            "meta skuid { }",
            "line 3: `}` where an account's name belongs",
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(unread(&in_chain(rule)), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, each way a value
/// departs from what its field holds, at its line. Oracle: specification.
#[test]
fn a_departure_in_a_value_is_refused_at_its_line() {
    let cases: Vec<(&str, &str)> = vec![
        (
            "iifname { }",
            "line 3: `}` where an interface's name belongs",
        ),
        (
            "iifname \"p*i\" drop",
            "line 3: the interfaces' pattern `p*i`, which the proof does not model",
        ),
        (
            "iifname \"*\" drop",
            "line 3: the interfaces' pattern `*`, which the proof does not model",
        ),
        (
            "oifname { \"a\", \"b\\\\*\" } drop",
            "line 3: the interfaces' pattern `b\\\\*`, which the proof does not model",
        ),
        ("ip saddr \"x\"", "line 3: `\"x\"` where a value belongs"),
        ("meta nfproto arp", "line 3: \"arp\" is no address family"),
        (
            "meta l4proto sctpx",
            "line 3: \"sctpx\" is no transport protocol",
        ),
        (
            "ip saddr 10.0.0.1/33",
            "line 3: \"10.0.0.1/33\" is no IPv4 address",
        ),
        (
            "ip saddr 10.0.0.2-10.0.0.1",
            "line 3: \"10.0.0.2-10.0.0.1\" is no IPv4 address",
        ),
        ("ip saddr 10.0.0", "line 3: \"10.0.0\" is no IPv4 address"),
        ("ip6 saddr ::/129", "line 3: \"::/129\" is no IPv6 address"),
        (
            "ip6 saddr ::3-::1",
            "line 3: \"::3-::1\" is no IPv6 address",
        ),
        ("ip6 saddr x", "line 3: \"x\" is no IPv6 address"),
        (
            "ether saddr 00:11:22:33:44:55",
            "line 3: `ether saddr` compared with a value, which the proof does not model",
        ),
        ("tcp dport 70000", "line 3: \"70000\" is no port"),
        ("@th,x,32 1", "line 3: \"x\" is no bit offset"),
        (
            "@th,64,0 1",
            "line 3: \"0\" is no number of bits from 1 to 128",
        ),
        (
            "@th,64,129 1",
            "line 3: \"129\" is no number of bits from 1 to 128",
        ),
        (
            "@th,64,32 0xg",
            "line 3: \"0xg\" is no value in decimal or `0x` hexadecimal",
        ),
        ("tcp dport 30-20", "line 3: \"30-20\" is no port"),
        ("tcp dport 1-x", "line 3: \"1-x\" is no port"),
        ("icmp type nonsense", "line 3: \"nonsense\" is no ICMP type"),
        (
            "icmpv6 type nonsense",
            "line 3: \"nonsense\" is no ICMPv6 type",
        ),
        ("ct state lost", "line 3: \"lost\" is no connection state"),
        (
            "ct direction sideways",
            "line 3: \"sideways\" is no connection direction",
        ),
        (
            "iifname . oifname { \"a\" \"b\" }",
            "line 3: `\"b\"` where `.` belongs",
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(unread(&in_chain(rule)), expected, "{rule}");
    }
    assert_eq!(
        unread("table inet t { chain c { accept"),
        "the text ends where the end of the chain c belongs"
    );
    assert_eq!(
        unread("table inet t { chain c { accept # why\n} x"),
        "line 2: `x` where the end of the statement belongs"
    );
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, a variable, a
/// redefinition and a limit named by a variable. Oracle: specification
/// (decision 0309 as amended 2026-12-30: the value names each limit itself;
/// a variable is text between two programs, which the value has none of).
#[test]
fn a_variable_is_refused_at_its_line() {
    let table = |body: &str| format!("table inet t {{\n{body}\n}}\n");
    for (text, expected) in [
        (
            table("define l = \"a\""),
            "line 2: `define`, which the proof does not model",
        ),
        (
            table("redefine l = \"a\""),
            "line 2: `redefine`, which the proof does not model",
        ),
        (
            in_chain("limit name $l drop"),
            "line 3: `$l` where the limit's name belongs",
        ),
        (
            in_chain("limit name { drop"),
            "line 3: `{` where the limit's name belongs",
        ),
    ] {
        assert_eq!(unread(&text), expected, "{text}");
    }
}

/// A ruleset that declares a set of IPv4 addresses, `pods_own`, one of
/// IPv6 addresses, one of hardware addresses and one of interfaces' names,
/// in the table `atomos`.
const DECLARING: &str = "table inet atomos {\n\
                         \tset pods_own {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n\
                         \tset six {\n\t\ttype ipv6_addr\n\t}\n\
                         \tset cards {\n\t\ttype ether_addr\n\t}\n\
                         \tset joined {\n\t\ttype ifname\n\t}\n\
                         }\n";

/// Each set's elements by its table and name.
type Held = BTreeMap<(String, String), Vec<Interval>>;

/// What `text`, a file of run time's elements, leaves each set of
/// [`DECLARING`] holding after `before`, and the sets it names; or why it
/// is refused, as said.
fn filled(
    text: &str,
    before: &[((&str, &str), Interval)],
) -> Result<(Held, BTreeSet<(String, String)>), String> {
    let ruleset = read(DECLARING).expect("the ruleset");
    let mut held = Held::new();
    for ((table, set), interval) in before {
        held.entry(((*table).to_owned(), (*set).to_owned()))
            .or_default()
            .push(*interval);
    }
    elements(text, &ruleset, &mut held)
        .map(|named| (held, named))
        .map_err(|error| atomos_error::said(&error))
}

/// Verifies: REQ-NET-703. Technique: partition (a set emptied then filled,
/// added to, emptied after; one element, several; IPv4 and IPv6; a prefix
/// and an address). Oracle: specification (nft(8): `flush set` empties a
/// set, `add element` adds to it, in the order the file says them; the file
/// atomos-node writes for a member's pods).
#[test]
fn a_file_of_run_time_s_elements_fills_the_sets_it_names_in_its_order() {
    let pods = ("atomos".to_owned(), "pods_own".to_owned());
    let stale = (("atomos", "pods_own"), Interval::of(0x0a2a_0100));
    // As atomos-node writes it: what an earlier start left emptied first.
    let (held, named) = filled(
        "# Written by atomos-node.\nflush set inet atomos pods_own\n\
         add element inet atomos pods_own { 10.42.2.0/24 }\n",
        &[stale],
    )
    .expect("read");
    assert_eq!(
        held[&pods],
        [Interval {
            first: 0x0a2a_0200,
            last: 0x0a2a_02ff,
        }]
    );
    assert_eq!(named, BTreeSet::from([pods.clone()]));
    // Added to what it held, an address and a list; another family's set.
    let (held, named) = filled(
        "add element inet atomos pods_own { 10.42.3.7, 10.42.4.0/31 }\n\
         add element inet atomos six { 2001:db8::1 }",
        &[stale],
    )
    .expect("read");
    assert_eq!(
        held[&pods],
        [
            Interval::of(0x0a2a_0100),
            Interval::of(0x0a2a_0307),
            Interval {
                first: 0x0a2a_0400,
                last: 0x0a2a_0401,
            }
        ]
    );
    assert_eq!(
        held[&("atomos".to_owned(), "six".to_owned())],
        [Interval::of(0x2001_0db8_0000_0000_0000_0000_0000_0001)]
    );
    assert_eq!(named.len(), 2);
    // Emptied last: it holds nothing, and is named all the same.
    let (held, named) = filled(
        "add element inet atomos pods_own { 10.42.3.7 }; flush set inet atomos pods_own",
        &[],
    )
    .expect("read");
    assert_eq!(held[&pods], []);
    assert_eq!(named, BTreeSet::from([pods]));
    // Nothing at all: nothing named.
    let (held, named) = filled("# nothing yet\n", &[]).expect("read");
    assert!(held.is_empty() && named.is_empty());
}

/// Verifies: REQ-NET-703. Technique: partition (each way a file departs
/// from the two statements). Oracle: specification (a file the explanation
/// cannot read wholly is refused at its line, never read in part).
#[test]
fn a_file_of_run_time_s_elements_that_says_anything_else_is_refused_at_its_line() {
    for (text, expected) in [
        (
            "add rule inet atomos early accept",
            "line 1: `rule` where `element` belongs",
        ),
        ("flush ruleset", "line 1: `ruleset` where `set` belongs"),
        (
            "\ndelete element inet atomos pods_own { 10.0.0.1 }",
            "line 2: `delete`, which the proof does not model",
        ),
        (
            "add element ip atomos pods_own { 10.0.0.1 }",
            "line 1: a set of the family `ip`, which the proof does not model",
        ),
        (
            "add element inet other pods_own { 10.0.0.1 }",
            "line 1: the set pods_own of the table other where a set the ruleset declares \
             belongs",
        ),
        (
            "flush set inet atomos nowhere",
            "line 1: the set nowhere of the table atomos where a set the ruleset declares \
             belongs",
        ),
        (
            "add element inet atomos cards { 02:00:00:00:00:01 }",
            "line 1: the elements of a set of hardware addresses, which the proof does not \
             model",
        ),
        (
            "add element inet atomos joined { \"veth0\" }",
            "line 1: the elements of a set of interfaces' names, which the proof does not \
             model",
        ),
        (
            "add element inet atomos pods_own { 10.42.2.0/33 }",
            "line 1: \"10.42.2.0/33\" is no IPv4 address",
        ),
        (
            "add element inet atomos pods_own { 10.42.2.0/24 } accept",
            "line 1: `accept` where the end of the statement belongs",
        ),
        (
            "add element inet atomos pods_own {",
            "the text ends where a value belongs",
        ),
    ] {
        assert_eq!(
            filled(text, &[]).map(|_| ()),
            Err(expected.to_owned()),
            "{text}"
        );
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: partition and boundary values, each
/// way a test or statement of the connection's mark departs from what
/// nftables prints -- no `==`, bits after the statement's, a set of
/// values, a number not in `0x` hexadecimal or wider than 32 bits, a value
/// outside its mask -- at its line. Oracle: specification (nftables 1.1.3's
/// `nft list ruleset`).
#[test]
fn a_departure_in_a_connection_s_mark_is_refused_at_its_line() {
    let cases: Vec<(&str, &str)> = vec![
        ("ct mark & 0x1 0x1", "line 3: `0x1` where `==` belongs"),
        (
            "ct mark set ct mark | 0x1 | 0x2",
            "line 3: `|` where a term of the rule belongs",
        ),
        (
            "ct mark & { 0x1 } == 0x1",
            "line 3: `{` where bits of a mark belongs",
        ),
        // A connection's mark in `0x` hexadecimal of up to 32 bits alone,
        // as nftables prints it, and a value within its mask.
        (
            "ct mark & 1 == 0x1",
            "line 3: \"1\" is no mark of up to 32 bits in `0x` hexadecimal",
        ),
        (
            "ct mark & 0x100000000 == 0x0",
            "line 3: \"0x100000000\" is no mark of up to 32 bits in `0x` hexadecimal",
        ),
        (
            "ct mark & 0x == 0x0",
            "line 3: \"0x\" is no mark of up to 32 bits in `0x` hexadecimal",
        ),
        (
            "ct mark set ct mark | 0x+1",
            "line 3: \"0x+1\" is no mark of up to 32 bits in `0x` hexadecimal",
        ),
        (
            "ct mark & 0x1 == 0xg",
            "line 3: \"0xg\" is no mark of up to 32 bits in `0x` hexadecimal",
        ),
        (
            "ct mark & 0x1 == 0x3",
            "line 3: \"0x00000003\" is no value within its mask",
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(unread(&in_chain(rule)), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax and boundary values, a test
/// of the time a connection has left by every comparison nftables writes,
/// none written among them, and every unit of a time, alone and joined.
/// Oracle: specification (nftables' grammar, `nft list ruleset`'s output).
#[test]
fn every_test_of_a_connection_s_time_left_reads_to_its_comparison_and_time() {
    let left = |comparison, milliseconds| {
        vec![Term::Match(Match::Expiration {
            comparison,
            milliseconds,
        })]
    };
    let cases: Vec<(&str, Vec<Term>)> = vec![
        ("ct expiration > 2m", left(Comparison::Greater, 120_000)),
        (
            "ct expiration >= 1h30m",
            left(Comparison::GreaterOrEqual, 5_400_000),
        ),
        ("ct expiration < 500ms", left(Comparison::Less, 500)),
        (
            "ct expiration <= 1d",
            left(Comparison::LessOrEqual, 86_400_000),
        ),
        ("ct expiration == 30s", left(Comparison::Equal, 30_000)),
        ("ct expiration != 2m", left(Comparison::NotEqual, 120_000)),
        ("ct expiration 0s", left(Comparison::Equal, 0)),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, each way a test of the
/// time a connection has left departs from a time nftables writes -- no
/// unit, no number, a unit it has not, a time past 64 bits of
/// milliseconds, `>` and `=` apart, nothing at all -- at its line. Oracle:
/// specification.
#[test]
fn a_departure_in_a_connection_s_time_left_is_refused_at_its_line() {
    let no_time = |written: &str| {
        format!(
            "line 3: \"{written}\" is no time in days, hours, minutes, seconds and milliseconds"
        )
    };
    for written in ["120", "m", "2x", "2m30", "999999999999999999d"] {
        assert_eq!(
            unread(&in_chain(&format!("ct expiration > {written}"))),
            no_time(written),
            "{written}"
        );
    }
    assert_eq!(
        unread(&in_chain("ct expiration > = 2m")),
        "line 3: `=` where a time belongs"
    );
    assert_eq!(
        unread(&in_chain("ct expiration")),
        "line 3: the end of the line where a time belongs"
    );
}

/// `body` in a table, from line 2.
fn in_table(body: &str) -> String {
    format!("table inet t {{\n{body}\n}}\n")
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, each way a timeout
/// policy departs from the subset, at its line, and a state written apart
/// from its `:`. Oracle: specification (nftables' grammar, `ct timeout`).
#[test]
fn a_departure_in_a_timeout_policy_is_refused_at_its_line() {
    let cases: Vec<(String, &str)> = vec![
        (
            "table inet t { ct timeout x {".to_owned(),
            "the text ends where the end of the timeout policy x belongs",
        ),
        (
            in_table("ct timeout x { protocol sctp; }"),
            "line 2: `protocol sctp`, which the proof does not model",
        ),
        (
            in_table("ct timeout x { protocol tcp; l3proto ip6; }"),
            "line 2: `l3proto ip6`, which the proof does not model",
        ),
        (
            in_table("ct timeout x { protocol tcp; policy = { lost: 1 } }"),
            "line 2: `the state lost`, which the proof does not model",
        ),
        (
            in_table("ct timeout x { protocol tcp; policy = { established: soon } }"),
            "line 2: \"soon\" is no number of seconds",
        ),
        (
            in_table("ct timeout x { helper y; }"),
            "line 2: `helper`, which the proof does not model",
        ),
        (
            in_table("ct timeout x { protocol udp; policy = { established: 1 } }"),
            "line 2: `a state of another protocol`, which the proof does not model",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(unread(&text), expected, "{text}");
    }
    // A state and its `:` written apart are the one state.
    let text = in_table("ct timeout x { protocol tcp; policy = { established : 120 } }");
    let ruleset = read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        ruleset.tables[0].timeouts[0].policy,
        vec![(TimedState::Established, 120)]
    );
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, a set's size, its
/// timeout and its elements each departing from the subset, at its line;
/// and a timeout of seconds without a unit. Oracle: specification
/// (nftables' grammar: a duration's number alone is seconds).
#[test]
fn a_departure_in_a_set_s_size_timeout_or_elements_is_refused_at_its_line() {
    let cases: Vec<(String, &str)> = vec![
        (
            in_table("set s { type ipv4_addr; size many; }"),
            "line 2: \"many\" is no size",
        ),
        (
            in_table("set s { type ipv4_addr; flags timeout; }"),
            "line 2: the flag `timeout` without a timeout, which the proof does not model",
        ),
        (
            in_table("set s { type ipv4_addr; timeout ; }"),
            "line 2: `;` where a duration belongs",
        ),
        (
            in_table("set s { type ipv4_addr; timeout 12xms; }"),
            "line 2: \"12xms\" is no duration",
        ),
        (
            in_table("set s { type ipv4_addr; timeout 10w; }"),
            "line 2: \"10w\" is no duration",
        ),
        (
            in_table("set s { type ipv4_addr . inet_service; elements = { 10.0.0.1 } }"),
            "line 2: the elements of a set of addresses and ports, which the proof does not \
             model",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(unread(&text), expected, "{text}");
    }
    let text = in_table("set s { type ipv4_addr; flags timeout; timeout 90; }");
    let ruleset = read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ruleset.tables[0].sets[0].timeout, Some(90_000));
}

/// Verifies: REQ-FIREWALL-1. Technique: syntax, a rate in bytes and in
/// megabytes, and a log's level `notice`. Oracle: specification
/// (nftables' grammar: `bytes`, `kbytes`, `mbytes`, 1,024 apart; syslog's
/// levels).
#[test]
fn a_rate_of_bytes_and_a_log_s_level_read_to_their_terms() {
    let bytes = |over, count| Rate {
        over,
        count,
        unit: Unit::Bytes,
        per: Per::Second,
        burst: None,
    };
    let cases: Vec<(&str, Vec<Term>)> = vec![
        (
            "limit rate 10 bytes/second accept",
            vec![Term::Match(Match::Limit(bytes(false, 10))), ACCEPT],
        ),
        (
            "limit rate over 2 mbytes/second drop",
            vec![Term::Match(Match::Limit(bytes(true, 2_097_152))), DROP],
        ),
        (
            "log prefix \"x\" level notice",
            vec![Term::Statement(Statement::Log {
                prefix: "x".to_owned(),
                level: Level::Notice,
            })],
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(terms(rule), expected, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: partition, a burst of bytes on a
/// rate of packets, a level syslog has but the subset does not, a mask of
/// no leading bits and a count that is no number, at their line. Oracle:
/// specification.
#[test]
fn a_departure_in_a_burst_level_mask_or_count_is_refused_at_its_line() {
    let cases: Vec<(&str, &str)> = vec![
        (
            "limit rate 10/second burst 5 bytes drop",
            "line 3: \"5 bytes\" is no burst in the rate's unit",
        ),
        (
            "log prefix \"x\" level debug",
            "line 3: `level debug`, which the proof does not model",
        ),
        (
            "update @s { ip6 saddr and ffff:0:ffff:: } drop",
            "line 3: \"ffff:0:ffff::\" is no mask of leading bits",
        ),
        (
            "add @s { ip saddr ct count over many } drop",
            "line 3: \"many\" is no count",
        ),
    ];
    for (rule, expected) in cases {
        assert_eq!(unread(&in_chain(rule)), expected, "{rule}");
    }
}
