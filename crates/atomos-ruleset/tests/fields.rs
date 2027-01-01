// SPDX-License-Identifier: Apache-2.0

//! Each field a rule reads, read on its dimension and with what reading it
//! implies: an IPv6 address only of an IPv6 packet, a TCP port only of a
//! TCP one -- so that a test of a field a packet does not have never holds
//! for it, `!=` or not.

use atomos_ruleset::evaluation::{Evaluation, Fate, Load};
use atomos_ruleset::rules::{self, Interval, families, protocols};
use atomos_ruleset::space::{Boundaries, Dimension};

/// The classes `rule`, alone in an input chain whose policy accepts,
/// drops: beside it a set of hardware addresses, `e`, and one of an IPv4
/// address and a port, `p`, both filled at run time.
fn dropped(rule: &str) -> (Evaluation, Vec<atomos_ruleset::space::Class>) {
    let text = format!(
        "table inet t {{\n\tset e {{ type ether_addr; flags dynamic; }}\n\tset p {{ type \
         ipv4_addr . inet_service; flags dynamic; }}\n\tchain c {{\n\t\ttype filter hook \
         input priority 0; policy accept;\n\t\t{rule}\n\t}}\n}}\n"
    );
    let ruleset =
        rules::read(&text).unwrap_or_else(|error| panic!("{rule}: {}", atomos_error::said(&error)));
    let evaluation = Evaluation::new(&ruleset, &[], &Boundaries::default())
        .unwrap_or_else(|error| panic!("{rule}: {}", atomos_error::said(&error)));
    let classes = evaluation
        .arriving(&evaluation.space().everything(), Load::Within)
        .expect("of its space")
        .into_iter()
        .filter(|outcome| matches!(outcome.fate, Fate::Dropped(_)))
        .map(|outcome| outcome.class)
        .collect();
    (evaluation, classes)
}

/// A rule, the dimension it reads with the value it reads there, and what
/// reading it implies of other dimensions.
type Read = (&'static str, Dimension, u128, &'static [(Dimension, u128)]);

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes, every field
/// once with the dimensions it implies. Oracle: specification (nftables
/// reads `ip6 saddr` of IPv6 alone, `tcp sport` and `tcp window` of TCP
/// alone, `icmp type` of ICMP over IPv4 alone, `ip6 hoplimit` of IPv6
/// alone).
#[test]
fn each_field_is_read_on_its_dimension_with_what_it_implies() {
    let cases: [Read; 11] = [
        (
            "meta nfproto ipv6 drop",
            Dimension::Family,
            families::IPV6,
            &[],
        ),
        (
            "ip6 saddr ::1 drop",
            Dimension::Ipv6Source,
            1,
            &[(Dimension::Family, families::IPV6)],
        ),
        (
            "ip6 daddr ::2 drop",
            Dimension::Ipv6Destination,
            2,
            &[(Dimension::Family, families::IPV6)],
        ),
        (
            "ip6 hoplimit 64 drop",
            Dimension::HopLimit,
            64,
            &[(Dimension::Family, families::IPV6)],
        ),
        (
            "tcp sport 1 drop",
            Dimension::SourcePort,
            1,
            &[(Dimension::Protocol, protocols::TCP)],
        ),
        (
            "tcp window 0 drop",
            Dimension::Window,
            0,
            &[(Dimension::Protocol, protocols::TCP)],
        ),
        (
            "udp sport 2 drop",
            Dimension::SourcePort,
            2,
            &[(Dimension::Protocol, protocols::UDP)],
        ),
        (
            "icmp type echo-request drop",
            Dimension::IcmpType,
            8,
            &[
                (Dimension::Family, families::IPV4),
                (Dimension::Protocol, protocols::ICMP),
            ],
        ),
        (
            "icmpv6 type 1 drop",
            Dimension::IcmpType,
            1,
            &[
                (Dimension::Family, families::IPV6),
                (Dimension::Protocol, protocols::ICMPV6),
            ],
        ),
        ("ct direction reply drop", Dimension::Direction, 1, &[]),
        (
            "ct original proto-dst 80 drop",
            Dimension::OriginalDestinationPort,
            80,
            &[],
        ),
    ];
    for (rule, dimension, value, implied) in cases {
        // One class, or several where the tracker leaves some of it
        // untracked: each of them read so.
        let (evaluation, classes) = dropped(rule);
        let space = evaluation.space();
        assert!(!classes.is_empty(), "{rule}");
        let only = |dimension, value| space.covering(dimension, &[Interval::of(value)]);
        for class in &classes {
            assert_eq!(class.atoms(dimension), &only(dimension, value), "{rule}");
            for (dimension, value) in implied {
                assert_eq!(class.atoms(*dimension), &only(*dimension, *value), "{rule}");
            }
        }
    }
    // A set keyed by hardware addresses is written for every packet that
    // arrives: below its limits it matches them all.
    let (evaluation, classes) = dropped("update @e { ether saddr } drop");
    let arriving = evaluation.space().everything();
    let families = classes
        .iter()
        .try_fold(
            evaluation.space().none(Dimension::Family),
            |families, class| families.or(class.atoms(Dimension::Family)),
        )
        .expect("of one space");
    assert_eq!(&families, arriving.atoms(Dimension::Family), "{classes:?}");
    assert!(
        classes.iter().all(
            |class| class.atoms(Dimension::Ipv4Source) == arriving.atoms(Dimension::Ipv4Source)
        ),
        "{classes:?}"
    );
}

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes, an owner
/// named, an owner refused, one in a tuple, and the packet of no process's
/// socket under each. Oracle: specification (the kernel's `meta skuid` ends the rule
/// where no process opened the socket a packet leaves by, `!=` or not).
#[test]
fn a_socket_s_owner_is_read_of_a_process_s_socket_alone() {
    use atomos_ruleset::space::{NO_SOCKET, UNNAMED_ACCOUNT};
    for (rule, owners) in [
        ("meta skuid \"u\" drop", &[2][..]),
        ("meta skuid != \"u\" drop", &[UNNAMED_ACCOUNT][..]),
        ("meta skuid { \"u\", \"v\" } drop", &[2, 3][..]),
        // And in a tuple, beside an interface.
        ("meta skuid . iifname { \"u\" . \"a\" } drop", &[2][..]),
    ] {
        // One class, or several where the tracker leaves some of it
        // untracked: each of them read so.
        let (evaluation, classes) = dropped(rule);
        let space = evaluation.space();
        assert!(!classes.is_empty(), "{rule}");
        for class in &classes {
            let dropped: Vec<usize> = class.atoms(Dimension::SocketUser).iter().collect();
            assert_eq!(dropped, owners, "{rule}");
            assert!(!dropped.contains(&NO_SOCKET), "{rule}");
        }
        assert_eq!(space.account("u"), 2, "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes, a test of the
/// connection's mark that holds, one that never does, a statement of it, a
/// test of the time it has left and a reset, each with the packets it
/// reads. Oracle: specification (the
/// kernel's `ct mark` ends the rule for a packet of no connection, `!=` or
/// not, as its statement does; a bit no rule sets is clear; nftables makes
/// `reject with tcp reset` TCP's alone).
#[test]
fn a_connection_s_mark_is_read_of_a_tracked_packet_alone_and_a_reset_answers_tcp_alone() {
    use atomos_ruleset::rules::states;
    let tracked = |space: &atomos_ruleset::space::Space| {
        space.covering(
            Dimension::State,
            &[
                Interval::of(states::NEW),
                Interval::of(states::ESTABLISHED),
                Interval::of(states::RELATED),
            ],
        )
    };
    // No rule sets the bit: clear on every connection, so the test of it
    // clear holds for every tracked packet, and of it set for none. The
    // time a connection has left is asked, and holds on one path.
    for rule in [
        "ct mark & 0x1 == 0x0 drop",
        "ct mark set ct mark | 0x2 drop",
        "ct expiration > 2m drop",
    ] {
        // In one class, or several where the tracker splits the packets
        // (an ICMPv6 message it leaves untracked): together every tracked
        // state, and no other.
        let (evaluation, classes) = dropped(rule);
        let space = evaluation.space();
        assert!(!classes.is_empty(), "{rule}");
        let read = classes
            .iter()
            .try_fold(space.none(Dimension::State), |read, class| {
                read.or(class.atoms(Dimension::State))
            })
            .expect("of the space");
        assert_eq!(read, tracked(space), "{rule}");
    }
    assert_eq!(dropped("ct mark & 0x1 == 0x1 drop").1, Vec::new());
    let (evaluation, _) = dropped("ct expiration > 2m drop");
    // Each dropped class, however the tracker split them, on that one
    // assumption.
    let assumed: std::collections::BTreeSet<Vec<String>> = evaluation
        .arriving(&evaluation.space().everything(), Load::Any)
        .expect("evaluated")
        .iter()
        .filter(|outcome| matches!(outcome.fate, Fate::Dropped(_)))
        .map(|outcome| evaluation.assumed(&outcome.trail))
        .collect();
    assert_eq!(
        assumed,
        std::collections::BTreeSet::from([vec![
            "the time the connection has left is as `ct expiration > 2m drop` compares it"
                .to_owned()
        ]])
    );
    // A reset takes TCP, of every state, and lets the rest go on.
    let text = "table inet t {\n\tchain c {\n\t\ttype filter hook input priority 0; policy \
                accept;\n\t\treject with tcp reset\n\t}\n}\n";
    let ruleset = rules::read(text).expect("reads");
    let evaluation = Evaluation::new(&ruleset, &[], &Boundaries::default()).expect("modelled");
    let space = evaluation.space();
    let tcp = space.covering(Dimension::Protocol, &[Interval::of(protocols::TCP)]);
    // What is addressed to the machine, which the input chain judges.
    let addressed = space
        .everything()
        .narrowed(
            Dimension::Destination,
            &space.covering(
                Dimension::Destination,
                &[Interval::of(atomos_ruleset::space::destination::ARRIVAL)],
            ),
        )
        .and_then(|class| {
            class.narrowed(
                Dimension::OutputInterface,
                &space.only(
                    Dimension::OutputInterface,
                    atomos_ruleset::space::NO_INTERFACE,
                ),
            )
        })
        .expect("of the space");
    let outcomes = evaluation
        .arriving(&addressed, Load::Within)
        .expect("evaluated");
    for outcome in &outcomes {
        let protocols = outcome.class.atoms(Dimension::Protocol);
        match &outcome.fate {
            Fate::Reset(place) => {
                assert_eq!(protocols, &tcp, "{outcome:?}");
                assert_eq!(
                    evaluation.decision(outcome).to_string(),
                    "refused with a reset at line 4 of the ruleset (`reject with tcp reset`)"
                );
                assert_eq!(place.rule, Some(0));
            }
            Fate::Accepted => assert!(!protocols.meets(&tcp).expect("of the space"), "{outcome:?}"),
            Fate::Dropped(_) | Fate::Proxied(_) => panic!("{outcome:?}"),
        }
    }
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome.fate, Fate::Reset(_)))
    );
}

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes, a set of an
/// address and a port looked up and written. Oracle: specification
/// (nftables reads `ip saddr . tcp dport` of TCP over IPv4 alone, whether
/// it looks the pair up or writes it).
#[test]
fn an_address_and_a_port_in_a_set_are_read_of_tcp_over_ipv4_alone() {
    for rule in [
        "ip saddr . tcp dport @p drop",
        "update @p { ip saddr . tcp dport } drop",
    ] {
        let (evaluation, classes) = dropped(rule);
        let space = evaluation.space();
        assert!(!classes.is_empty(), "{rule}");
        let only = |dimension, value| space.covering(dimension, &[Interval::of(value)]);
        for class in &classes {
            assert_eq!(
                class.atoms(Dimension::Family),
                &only(Dimension::Family, families::IPV4),
                "{rule}"
            );
            assert_eq!(
                class.atoms(Dimension::Protocol),
                &only(Dimension::Protocol, protocols::TCP),
                "{rule}"
            );
        }
    }
}
