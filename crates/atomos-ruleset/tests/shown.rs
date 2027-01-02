// SPDX-License-Identifier: Apache-2.0

//! What a person is shown held to the value it shows: the text read back
//! is the value, each part at the line the value was laid out at, and the
//! value travels as itself, its file read back equal.

use atomos_ruleset::rules::{
    self, AddressKind, Chain, Counter, Level, Limit, Per, Rate, Rule, Ruleset, Set, Sized, Table,
    Term, Timeout, Unit, Verdict, read, threshold,
};

/// Every production of the value once: each declaration with each of its
/// parts, and each term.
const EVERY: &str = "table inet atomos {\n\
    \tset fixed {\n\t\ttype ipv4_addr\n\t\tflags constant, interval\n\
    \t\telements = { 10.0.0.0/8, 192.0.2.1-192.0.2.3, 198.51.100.7 }\n\t}\n\
    \tset seen {\n\t\ttype ipv6_addr\n\t\tflags dynamic, timeout\n\t\tsize 65535\n\
    \t\ttimeout 10m\n\t\tgc-interval 1m\n\t\telements = { fd00::/8, ::1 }\n\t}\n\
    \tset links {\n\t\ttype ifname\n\t\tflags constant\n\t\telements = { \"home\", \"wan\" }\n\t}\n\
    \tset hardware {\n\t\ttype ether_addr\n\t\tflags dynamic\n\t}\n\
    \tset own {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\tsize 16\n\t\ttimeout 5d\n\t}\n\
    \tlimit gentle {\n\t\trate over 10/second burst 20 packets\n\t}\n\
    \tlimit slow {\n\t\trate 1/hour\n\t}\n\
    \tcounter dropped {\n\t}\n\
    \tct timeout translated {\n\t\tprotocol tcp\n\t\tl3proto ip\n\t\tpolicy = { established: 7440 }\n\t}\n\
    \tct timeout flows {\n\t\tprotocol udp\n\t\tl3proto ip\n\t\tpolicy = { unreplied: 30, replied: 180 }\n\t}\n\
    \tchain early {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\
    \t\tiifname \"lo\" accept\n\
    \t\tip saddr { 127.0.0.0/8, 224.0.0.0/3 } counter drop\n\
    \t\tip saddr 0.0.0.0/8 ip daddr != { 224.0.0.0/24, 255.255.255.255 } counter drop\n\
    \t\ttcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop\n\
    \t\ttcp flags & (fin|syn) == fin|syn counter drop\n\
    \t\tmeta nfproto ipv4 fib saddr . mark . iif oif missing counter drop\n\
    \t\tmeta nfproto ipv4 fib saddr oif missing counter drop\n\
    \t\tiifname \"wan\" tcp dport 80 fib daddr . iif type local limit name \"gentle\" notrack\n\
    \t\tiifname \"home\" meta mark set iifname map { \"home\" : 1, \"wan\" : 2 }\n\
    \t\tmeta mark set 0\n\
    \t\tmeta nfproto ipv6 iifname != @links counter drop\n\t}\n\
    \tchain fragments {\n\t\ttype filter hook prerouting priority -450; policy accept;\n\
    \t\tiifname { \"home\", \"wan\" } ip frag-off & 0x3fff != 0 fib daddr type local counter drop\n\
    \t\texthdr frag exists fib daddr type local counter drop\n\t}\n\
    \tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\
    \t\tct state { new, untracked } iifname . meta l4proto . th dport != { \"home\" . tcp . 22 } ip saddr @fixed counter name \"dropped\" drop\n\
    \t\tiifname \"home\" tcp dport 22 ct state new update @seen { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 30/minute burst 5 packets } drop\t# attempts\n\
    \t\tiifname \"home\" udp dport 67 update @hardware { ether saddr limit rate over 60/minute burst 5 packets } drop\n\
    \t\tct state { established, related } accept\n\
    \t\tct state invalid drop\n\
    \t\tfib daddr . iif type != { local, broadcast, multicast } drop\n\
    \n\t\t# Echoes, and\n\t\t# nothing else.\n\
    \t\ticmp type echo-request limit rate 10/second accept\n\
    \t\ticmpv6 type nd-router-advert ip6 hoplimit 255 ip6 saddr fe80::/10 accept\n\
    \t\tiifname \"lo\" tcp dport 80 ct state new fib saddr type != local update @fixed { ip saddr counter } drop\n\
    \t\tiifname \"wan\" tcp dport 80 fib daddr . iif type local ct state { invalid, untracked } synproxy mss 1380 wscale 7 timestamp sack-perm\n\
    \t\tiifname \"home\" tcp dport 22 ct state established ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000 reject with tcp reset\n\
    \t\tct state established ct expiration <= 1500ms ct mark & 0x80000000 == 0x80000000 drop\n\
    \t\tudp dport 51820 @th,64,32 0x1000000 accept\n\t}\n\
    \tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\
    \t\tct state new add @own { ip saddr ct count over 8192 } counter drop\n\
    \t\tct state new add @own { ip saddr limit rate over 256/second burst 1024 packets } counter drop\n\
    \t\tip daddr @fixed limit rate 10/second burst 20 packets log prefix \"atomos-blocked feodo: \" level warn\n\
    \t\toifname \"wan\" tcp flags syn tcp option maxseg size set rt mtu\n\
    \t\tiifname \"wan\" oifname \"home\" ct direction reply meta l4proto tcp ct original proto-dst { 80, 443 } accept\n\
    \t\tip daddr 192.0.2.0/24 tcp sport 1024-65535 tcp window 0 accept\n\t}\n\
    \tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n\
    \t\tmeta skuid \"unbound\" oifname \"wan\" meta l4proto { tcp, udp } th dport 53 counter drop\n\
    \t\toifname \"wan\" udp sport 123 notrack\n\
    \t\toifname \"wan\" tcp sport 443 tcp window set 1\n\t}\n\
    \tchain redirection {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\
    \t\tiifname \"home\" meta l4proto { tcp, udp } th dport 53 redirect\n\t}\n\
    \tchain translation {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\
    \t\toifname \"wan\" ct timeout set \"translated\"\n\
    \t\toifname \"wan\" masquerade\n\t}\n\
    \tchain marks {\n\t\ttype route hook output priority mangle; policy accept;\n\t}\n\
    }\n";

/// `ruleset` without what the text keeps beside the value: the comments
/// above a declaration or a chain's rules, which the reader passes over.
fn bare(mut ruleset: Ruleset) -> Ruleset {
    for table in &mut ruleset.tables {
        for set in &mut table.sets {
            set.comment = None;
        }
        for limit in &mut table.limits {
            limit.comment = None;
        }
        for counter in &mut table.counters {
            counter.comment = None;
        }
        for timeout in &mut table.timeouts {
            timeout.comment = None;
        }
        for chain in &mut table.chains {
            chain.comment = None;
            for rule in &mut chain.rules {
                rule.heading = None;
            }
        }
    }
    ruleset
}

/// Verifies: REQ-FIREWALL-1. Technique: round trip, every production of
/// the value written and read back. Oracle: the reader (what the text says
/// is what the value is).
#[test]
fn what_a_person_is_shown_reads_back_to_the_value() {
    let mut value = read(EVERY).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Each part at the line it is shown at, as the text read back has it.
    value.lay_out();
    let shown = value.to_string();
    let again =
        read(&shown).unwrap_or_else(|error| panic!("{shown}: {}", atomos_error::said(&error)));
    assert_eq!(bare(again.clone()), bare(value.clone()), "{shown}");
    // Written again, it is the same text: one form for each part.
    assert_eq!(again.to_string(), shown);
    // Every term of the fixture is in it, as it was written.
    for line in EVERY.lines().filter(|line| line.starts_with("\t\t")) {
        let line = line.trim_start_matches('\t');
        let said = line.split('\t').next().unwrap_or_default();
        if !said.starts_with('#') {
            assert!(shown.contains(said), "{said} is not shown in\n{shown}");
        }
    }
}

/// A value built as the firewall module builds one: each part with its
/// comment, no line known.
fn built() -> Ruleset {
    let rate = Rate {
        over: true,
        count: 68,
        unit: Unit::Packets,
        per: Per::Second,
        burst: None,
    };
    let accept = Rule {
        line: 0,
        heading: Some("What may be reached.".to_owned()),
        comment: Some("ssh".to_owned()),
        terms: vec![Term::Verdict(Verdict::Accept)],
    };
    Ruleset {
        tables: vec![Table {
            name: "atomos".to_owned(),
            line: 0,
            sets: vec![Set {
                name: "links".to_owned(),
                line: 0,
                comment: Some("The links IPv6 is taken on.\nEmpty, none.".to_owned()),
                key: rules::Key::Interface,
                constant: true,
                interval: false,
                dynamic: false,
                timeout: None,
                sweep: None,
                size: None,
                elements: None,
            }],
            limits: vec![Limit {
                name: "handshakes".to_owned(),
                line: 0,
                comment: Some("The SYN proxy's threshold.".to_owned()),
                rate,
                sized: Some(Sized { openings: 1 }),
            }],
            counters: vec![Counter {
                name: "clear".to_owned(),
                line: 0,
                comment: None,
            }],
            timeouts: vec![Timeout {
                name: "translated".to_owned(),
                line: 0,
                comment: None,
                protocol: rules::TimedProtocol::Tcp,
                policy: vec![(rules::TimedState::Established, 7_440)],
            }],
            chains: vec![Chain {
                name: "input".to_owned(),
                line: 0,
                comment: Some("What reaches the machine.".to_owned()),
                base: Some(rules::Base {
                    kind: rules::ChainKind::Filter,
                    hook: rules::Hook::Input,
                    priority: 0,
                    policy: rules::Policy::Drop,
                }),
                rules: vec![
                    Rule {
                        line: 0,
                        heading: None,
                        comment: None,
                        terms: vec![
                            Term::Match(rules::Match::NamedLimit("handshakes".to_owned())),
                            Term::Verdict(Verdict::Drop),
                        ],
                    },
                    accept,
                ],
            }],
        }],
    }
}

/// Verifies: REQ-FIREWALL-1. Technique: specification, a value built
/// with a comment on every part. Oracle: specification (nftables' language,
/// `nft --check` taking it; decision 0309 as amended 2026-12-30: the text
/// is what a person is shown, each part with why it is there).
#[test]
fn a_built_value_is_shown_with_its_comments_each_part_at_its_line() {
    let mut value = built();
    let shown = value.to_string();
    assert_eq!(
        shown,
        "table inet atomos {\n\
         \t# The links IPv6 is taken on.\n\t# Empty, none.\n\
         \tset links {\n\t\ttype ifname\n\t\tflags constant\n\t}\n\n\
         \t# The SYN proxy's threshold.\n\
         \tlimit handshakes {\n\t\trate over 68/second\n\t}\n\n\
         \tcounter clear {\n\t}\n\n\
         \tct timeout translated {\n\t\tprotocol tcp\n\t\tl3proto ip\n\
         \t\tpolicy = { established: 7440 }\n\t}\n\n\
         \tchain input {\n\t\t# What reaches the machine.\n\
         \t\ttype filter hook input priority filter; policy drop;\n\
         \t\tlimit name \"handshakes\" drop\n\n\
         \t\t# What may be reached.\n\t\taccept\t# ssh\n\t}\n}\n"
    );
    value.lay_out();
    let table = &value.tables[0];
    let chain = &table.chains[0];
    assert_eq!(
        (
            table.line,
            table.sets[0].line,
            table.limits[0].line,
            table.counters[0].line,
            table.timeouts[0].line,
            chain.line,
            chain.rules[0].line,
            chain.rules[1].line,
        ),
        (1, 4, 10, 14, 17, 23, 26, 29)
    );
    // The lines laid out are those the text read back names.
    let read = read(&shown).expect("it reads");
    let place = &read.tables[0];
    assert_eq!(
        (
            place.sets[0].line,
            place.chains[0].line,
            place.chains[0].rules[1].line
        ),
        (4, 23, 29)
    );
    assert_eq!(chain.rules[1].text(), "accept");
}

/// Verifies: REQ-FIREWALL-1. Technique: round trip, the value through its
/// file's form. Oracle: the value itself (what the build writes is what
/// the machine reads).
#[test]
fn the_value_travels_as_itself() {
    let mut value = read(EVERY).expect("it reads");
    for (written, built) in [
        (
            atomos_json::to_string(&value).expect("written"),
            value.clone(),
        ),
        (atomos_json::to_string(&built()).expect("written"), built()),
    ] {
        let mut read: Ruleset = atomos_json::from_str(&written).expect("read");
        read.lay_out();
        let mut built = built;
        built.lay_out();
        assert_eq!(read, built);
    }
    // No line travels: the machine lays the value out as the build did.
    value.lay_out();
    let written = atomos_json::to_string(&value).expect("written");
    assert!(!written.contains("\"line\""), "{written}");
}

/// Verifies: REQ-FIREWALL-4. Technique: boundary, the least table, a
/// router's, none, and more ports than the share holds. Oracle:
/// specification (measurement 0097: a sixteenth of the table, each entry
/// held 120 seconds, shared by the ports).
#[test]
fn the_syn_proxy_s_threshold_is_the_table_s_flood_share_a_port() {
    assert_eq!(threshold(131_072, 1), 68);
    assert_eq!(threshold(131_072, 2), 34);
    assert_eq!(threshold(671_088, 1), 349);
    assert_eq!(threshold(131_072, 0), 68);
    assert_eq!(threshold(131_072, 10_000), 1);
    assert_eq!(threshold(131_072, usize::MAX), 1);
    assert_eq!(threshold(0, 1), 1);
}

/// Verifies: REQ-FIREWALL-1. Technique: specification, two tables, a
/// comment with an empty line, and a chain of no hook. Oracle: the reader
/// (the text read back is the value) and nftables' language.
#[test]
fn two_tables_an_empty_line_of_a_comment_and_a_chain_of_no_hook_are_shown() {
    let mut value = built();
    let mut other = value.tables[0].clone();
    "other".clone_into(&mut other.name);
    other.sets[0].comment = Some("First.\n\nLast.".to_owned());
    other.chains[0].base = None;
    value.tables.push(other);
    let shown = value.to_string();
    assert!(shown.contains("}\n\ntable inet other {\n"), "{shown}");
    assert!(shown.contains("\t# First.\n\t#\n\t# Last.\n"), "{shown}");
    let again = read(&shown).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(again.tables.len(), 2, "{shown}");
    assert_eq!(again.tables[1].chains[0].base, None, "{shown}");
}

/// Verifies: REQ-FIREWALL-1. Technique: exhaustive, every unit of time,
/// every kind of address and every level, and an `ICMPv6` type by its
/// number. Oracle: specification (nftables' words, syslog's levels).
#[test]
fn every_word_and_number_of_the_value_is_nftables_and_syslog_s_own() {
    let per: Vec<&str> = [Per::Second, Per::Minute, Per::Hour, Per::Day]
        .into_iter()
        .map(Per::word)
        .collect();
    assert_eq!(per, ["second", "minute", "hour", "day"]);
    let kinds: Vec<&str> = [
        AddressKind::Local,
        AddressKind::Broadcast,
        AddressKind::Multicast,
        AddressKind::Unicast,
    ]
    .into_iter()
    .map(AddressKind::word)
    .collect();
    assert_eq!(kinds, ["local", "broadcast", "multicast", "unicast"]);
    let levels: Vec<(&str, u32)> = [Level::Warning, Level::Notice, Level::Info]
        .into_iter()
        .map(|level| (level.word(), level.number()))
        .collect();
    assert_eq!(levels, [("warn", 4), ("notice", 5), ("info", 6)]);
    assert_eq!(rules::icmp::v6("nd-router-advert"), Some(134));
    assert_eq!(rules::icmp::v6("200"), Some(200));
    assert_eq!(rules::icmp::v6("nonsense"), None);
}
