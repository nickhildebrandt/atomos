// SPDX-License-Identifier: Apache-2.0

//! Each field a rule reads, read on its dimension and with what reading it
//! implies: an IPv6 address only of an IPv6 packet, a TCP port only of a
//! TCP one -- so that a test of a field a packet does not have never holds
//! for it, `!=` or not.

use atomos_ruleset::evaluation::{Evaluation, Fate, Included, Load};
use atomos_ruleset::rules::{self, Interval, families, protocols};
use atomos_ruleset::space::{Boundaries, Dimension};

/// The classes `rule`, alone in an input chain whose policy accepts,
/// drops.
fn dropped(rule: &str) -> (Evaluation, Vec<atomos_ruleset::space::Class>) {
    let text = format!(
        "table inet t {{\n\tset e {{ type ether_addr; flags dynamic; }}\n\tchain c {{\n\t\ttype \
         filter hook input priority 0; policy accept;\n\t\t{rule}\n\t}}\n}}\n"
    );
    let ruleset =
        rules::read(&text).unwrap_or_else(|error| panic!("{rule}: {}", atomos_error::said(&error)));
    let evaluation = Evaluation::new(
        &ruleset,
        &[] as &[(&str, Included<'_>)],
        &Boundaries::default(),
    )
    .unwrap_or_else(|error| panic!("{rule}: {}", atomos_error::said(&error)));
    let classes = evaluation
        .arriving(&evaluation.space().everything(), Load::Within)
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
/// alone, `icmp type` of ICMP over IPv4 alone).
#[test]
fn each_field_is_read_on_its_dimension_with_what_it_implies() {
    let cases: [Read; 10] = [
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
        let (evaluation, classes) = dropped(rule);
        let space = evaluation.space();
        assert_eq!(classes.len(), 1, "{rule}");
        let only = |dimension, value| space.covering(dimension, &[Interval::of(value)]);
        assert_eq!(
            classes[0].atoms(dimension),
            &only(dimension, value),
            "{rule}"
        );
        for (dimension, value) in implied {
            assert_eq!(
                classes[0].atoms(*dimension),
                &only(*dimension, *value),
                "{rule}"
            );
        }
    }
    // A set keyed by hardware addresses is written for every packet that
    // arrives: below its limits it matches them all.
    let (evaluation, classes) = dropped("update @e { ether saddr } drop");
    let arriving = evaluation.space().everything();
    assert!(
        classes.iter().any(|class| class.atoms(Dimension::Family)
            == arriving.atoms(Dimension::Family)
            && class.atoms(Dimension::Ipv4Source) == arriving.atoms(Dimension::Ipv4Source)),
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
        let (evaluation, classes) = dropped(rule);
        let space = evaluation.space();
        assert_eq!(classes.len(), 1, "{rule}");
        let dropped: Vec<usize> = classes[0].atoms(Dimension::SocketUser).iter().collect();
        assert_eq!(dropped, owners, "{rule}");
        assert!(!dropped.contains(&NO_SOCKET), "{rule}");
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
        let (evaluation, classes) = dropped(rule);
        assert_eq!(classes.len(), 1, "{rule}");
        assert_eq!(
            classes[0].atoms(Dimension::State),
            &tracked(evaluation.space()),
            "{rule}"
        );
    }
    assert_eq!(dropped("ct mark & 0x1 == 0x1 drop").1, Vec::new());
    let (evaluation, _) = dropped("ct expiration > 2m drop");
    let assumed: Vec<Vec<String>> = evaluation
        .arriving(&evaluation.space().everything(), Load::Any)
        .iter()
        .filter(|outcome| matches!(outcome.fate, Fate::Dropped(_)))
        .map(|outcome| evaluation.assumed(&outcome.trail))
        .collect();
    assert_eq!(
        assumed,
        vec![vec![
            "the time the connection has left is as `ct expiration > 2m drop` compares it"
                .to_owned()
        ]]
    );
    // A reset takes TCP, of every state, and lets the rest go on.
    let text = "table inet t {\n\tchain c {\n\t\ttype filter hook input priority 0; policy \
                accept;\n\t\treject with tcp reset\n\t}\n}\n";
    let ruleset = rules::read(text).expect("reads");
    let evaluation = Evaluation::new(
        &ruleset,
        &[] as &[(&str, Included<'_>)],
        &Boundaries::default(),
    )
    .expect("modelled");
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
        .narrowed(
            Dimension::OutputInterface,
            &atomos_ruleset::space::Atoms::only(
                space.size(Dimension::OutputInterface),
                atomos_ruleset::space::NO_INTERFACE,
            ),
        );
    let outcomes = evaluation.arriving(&addressed, Load::Within);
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
            Fate::Accepted => assert!(!protocols.meets(&tcp), "{outcome:?}"),
            Fate::Dropped(_) | Fate::Proxied(_) => panic!("{outcome:?}"),
        }
    }
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome.fate, Fate::Reset(_)))
    );
}
