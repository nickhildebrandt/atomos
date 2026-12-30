// SPDX-License-Identifier: Apache-2.0

//! What the evaluation refuses to model, each at its line, and the files a
//! ruleset includes as their writer says them: a proof never passes over a
//! construct it does not know.

use std::collections::BTreeSet;

use atomos_ruleset::evaluation::{
    Assumption, Evaluation, Fate, Included, Load, Outcome, Place, Unmodelled,
};
use atomos_ruleset::rules::{self, Interval, families, states};
use atomos_ruleset::space::{Boundaries, Dimension, NO_INTERFACE};

/// A table holding `body`, its first line the table's.
fn table(body: &str) -> String {
    format!("table inet t {{\n{body}\n}}\n")
}

/// The evaluation of `text` with `included`.
fn evaluated(text: &str, included: &[(&str, Included<'_>)]) -> Result<Evaluation, Unmodelled> {
    let ruleset =
        rules::read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)));
    Evaluation::new(&ruleset, included, &Boundaries::default())
}

/// Why `text` is not modelled, as said.
fn refused(text: &str, included: &[(&str, Included<'_>)]) -> String {
    match evaluated(text, included) {
        Ok(_) => panic!("{text} was modelled"),
        Err(error) => error.to_string(),
    }
}

/// A table of a set `s` of addresses and `e` of hardware addresses, and a
/// chain on `hook` at `priority` holding `rule`, on line 6.
fn chain(hook: &str, priority: &str, rule: &str) -> String {
    table(&format!(
        "set s {{ type ipv4_addr; }}\nset e {{ type ether_addr; }}\n\
         chain c {{\ntype filter hook {hook} priority {priority}; policy accept;\n{rule}\n}}"
    ))
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, each construct the
/// evaluation does not model, where it is. Oracle: specification (the
/// kernel's order of hooks: the connection tracker at -200 on prerouting).
#[test]
fn a_construct_the_evaluation_does_not_model_is_refused_at_its_line() {
    let cases: Vec<(String, &str)> = vec![
        (
            table("chain c {\ntype nat hook prerouting priority dstnat; policy accept;\n}"),
            "line 2: a translation of destinations, which the evaluation does not model",
        ),
        (
            chain("prerouting", "raw", "ct state new drop"),
            "line 6: a connection's field read before the connection tracker, which the \
             evaluation does not model",
        ),
        (
            chain(
                "prerouting",
                "-300",
                "iifname . ct original proto-dst { \"a\" . 22 } drop",
            ),
            "line 6: a connection's field read before the connection tracker, which the \
             evaluation does not model",
        ),
        (
            chain("prerouting", "-150", "notrack"),
            "line 6: `notrack` after the connection tracker, which the evaluation does not model",
        ),
        (
            chain("input", "0", "notrack"),
            "line 6: `notrack` after the connection tracker, which the evaluation does not model",
        ),
        (
            chain("input", "0", "ip6 saddr @s drop"),
            "line 6: a set asked about a field its elements are not, which the evaluation does \
             not model",
        ),
        (
            chain("input", "0", "ip saddr @e drop"),
            "line 6: a set asked about a field its elements are not, which the evaluation does \
             not model",
        ),
        (
            chain("input", "0", "ip saddr @nowhere drop"),
            "line 6: the set nowhere, which the table does not declare",
        ),
        (
            chain("input", "0", "update @nowhere { ip saddr } accept"),
            "line 6: the set nowhere, which the table does not declare",
        ),
        (
            chain("input", "0", "limit name \"nowhere\" drop"),
            "line 6: the limit nowhere, which the table does not declare",
        ),
        (
            chain("input", "0", "fib saddr type { local, unicast } drop"),
            "line 6: a source's kind other than local, which the evaluation does not model",
        ),
        (
            chain("output", "raw", "ct state new drop"),
            "line 6: a connection's field read before the connection tracker, which the \
             evaluation does not model",
        ),
        (
            chain("output", "0", "notrack"),
            "line 6: `notrack` after the connection tracker, which the evaluation does not model",
        ),
        (
            chain("prerouting", "raw", "ct mark & 0x1 == 0x1 drop"),
            "line 6: a connection's field read before the connection tracker, which the \
             evaluation does not model",
        ),
        (
            chain("prerouting", "-250", "ct expiration > 2m drop"),
            "line 6: a connection's field read before the connection tracker, which the \
             evaluation does not model",
        ),
        (
            chain("output", "-300", "ct mark set ct mark | 0x1"),
            "line 6: a connection's field read before the connection tracker, which the \
             evaluation does not model",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(refused(&text, &[]), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-1, REQ-FIREWALL-2. Technique: partition, each
/// form of a connection's mark and of a refusal the firewall does not write
/// beside those it does: a mark set to a value, set to itself under a mask,
/// compared without a mask or with `!=`; a refusal with no answer, with an
/// ICMP error, with half of a reset's words. Oracle: specification (what
/// the evaluation models, exactly: `ct mark & m == v`, `ct mark set ct mark
/// | b` and `reject with tcp reset` alone).
#[test]
fn a_connection_s_mark_or_a_refusal_the_evaluation_does_not_model_is_refused_at_its_line() {
    let mark_set = "line 6: a connection's mark set to anything but itself with bits added, which \
                    the proof does not model";
    let reject = "line 6: a `reject` other than `reject with tcp reset`, which the proof does not \
                  model";
    for (rule, expected) in [
        ("ct mark set 0x1", mark_set),
        ("ct mark set ct mark & 0x1", mark_set),
        ("ct mark set ct mark 0x1", mark_set),
        (
            "ct mark 0x1 drop",
            "line 6: a connection's mark compared without a mask, which the proof does not model",
        ),
        (
            "ct mark & 0x1 != 0x1 drop",
            "line 6: a connection's mark compared with `!=`, which the proof does not model",
        ),
        ("reject", reject),
        (
            "tcp dport 22 reject with icmp type port-unreachable",
            reject,
        ),
        ("reject with tcp", reject),
    ] {
        let text = chain("input", "0", rule);
        let error = rules::read(&text).expect_err("refused");
        assert_eq!(error.to_string(), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, each construct where its
/// chain hangs that the evaluation does not follow, and each way a file
/// composes its tables that it does not; what leaves the machine,
/// `a_construct_on_the_way_out_the_evaluation_does_not_follow_is_refused`.
/// Oracle: specification (netfilter: the routing decision after
/// prerouting, fragments reassembled at -400, a translation chain run for a
/// connection's first packet, the SYN proxy completing what it takes, a set
/// written and asked on one packet's way; nftables merging a table
/// declared twice); a set and a reset,
/// `a_set_or_a_reset_its_chain_does_not_let_the_evaluation_follow_is_refused`.
#[test]
fn a_construct_its_chain_does_not_let_the_evaluation_follow_is_refused() {
    let cases: Vec<(String, &str)> = vec![
        (
            chain("prerouting", "raw", "oifname \"b\" drop"),
            "line 6: the outgoing interface read before the routing decision, which the \
             evaluation does not model",
        ),
        (
            chain(
                "prerouting",
                "-450",
                "iifname . oifname { \"a\" . \"b\" } drop",
            ),
            "line 6: the outgoing interface read before the routing decision, which the \
             evaluation does not model",
        ),
        (
            chain("prerouting", "-400", "ip frag-off & 0x3fff != 0 drop"),
            "line 6: a fragment's offset read where the kernel has reassembled fragments, which \
             the evaluation does not model",
        ),
        (
            chain("input", "0", "ip frag-off & 0x3fff != 0 drop"),
            "line 6: a fragment's offset read where the kernel has reassembled fragments, which \
             the evaluation does not model",
        ),
        (
            chain("prerouting", "-400", "tcp dport 22 drop"),
            "line 6: a transport header read before the kernel reassembles fragments, which the \
             evaluation does not model",
        ),
        (
            chain("prerouting", "-400", "tcp window 0 notrack"),
            "line 6: a transport header read before the kernel reassembles fragments, which the \
             evaluation does not model",
        ),
        (
            chain(
                "prerouting",
                "-450",
                "tcp flags & (fin|syn) == fin|syn drop",
            ),
            "line 6: a transport header read before the kernel reassembles fragments, which the \
             evaluation does not model",
        ),
        (
            table("chain c {\ntype nat hook postrouting priority srcnat; policy accept;\ndrop\n}"),
            "line 4: a drop in a chain of type nat, which the evaluation does not model",
        ),
        (
            table("chain c {\ntype nat hook postrouting priority srcnat; policy drop;\n}"),
            "line 2: a drop policy in a chain of type nat, which the evaluation does not model",
        ),
        (
            chain("forward", "0", "tcp dport 22 synproxy mss 1460"),
            "line 6: the SYN proxy outside a filter chain of the input hook, which the \
             evaluation does not model",
        ),
        (
            table(
                "set s {\ntype ipv4_addr\nsize 16\nflags dynamic\n}\nchain c {\n\
                 type filter hook input priority 0; policy accept;\n\
                 update @s { ip saddr } accept\nip saddr @s drop\n}",
            ),
            "line 10: a set looked up on an arriving packet's way that a rule of a hook an \
             arriving packet meets writes, which the evaluation does not model",
        ),
        (
            "table inet t {\n}\ntable inet t {\n}\n".to_owned(),
            "line 3: a second table t, which nftables merges into the first, which the \
             evaluation does not model",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(refused(&text, &[]), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, a set written on one
/// hook of an arriving packet's way and looked up on another, and a reset
/// on each hook and type of chain the evaluation does not follow it on.
/// Oracle: specification (netfilter: a set written and asked on one
/// packet's way; a reset followed after the routing decision and before
/// the way out alone, in no chain run for a connection's first packet
/// alone).
#[test]
fn a_set_or_a_reset_its_chain_does_not_let_the_evaluation_follow_is_refused() {
    let cases: Vec<(String, &str)> = vec![
        // Written on another hook of an arriving packet's way than where it
        // is looked up, and on the output hook besides.
        (
            table(
                "set s {\ntype ipv4_addr\nsize 16\nflags dynamic\n}\nchain c {\n\
                 type filter hook input priority 0; policy accept;\n\
                 ip saddr @s drop\n}\nchain f {\n\
                 type filter hook forward priority 0; policy accept;\n\
                 update @s { ip saddr }\n}\nchain o {\n\
                 type filter hook output priority 0; policy accept;\n\
                 update @s { ip daddr }\n}",
            ),
            "line 9: a set looked up on an arriving packet's way that a rule of a hook an \
             arriving packet meets writes, which the evaluation does not model",
        ),
        (
            chain("prerouting", "0", "tcp dport 22 reject with tcp reset"),
            "line 6: a reset outside the input, forward and output hooks, or in a chain of type \
             nat, which the evaluation does not model",
        ),
        (
            chain("postrouting", "0", "reject with tcp reset"),
            "line 6: a reset outside the input, forward and output hooks, or in a chain of type \
             nat, which the evaluation does not model",
        ),
        (
            table(
                "chain c {\ntype nat hook input priority 100; policy accept;\nreject with tcp reset\n}",
            ),
            "line 4: a reset outside the input, forward and output hooks, or in a chain of type \
             nat, which the evaluation does not model",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(refused(&text, &[]), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, each construct where its
/// chain hangs on the way out of the machine that the evaluation does not
/// follow. Oracle: specification (netfilter: a translation chain on the
/// output hook run for a connection's first packet, the routing table's
/// question of the interface a packet came in on loaded on no hook it
/// leaves by, a set written and asked on one packet's way, the postrouting
/// hook after the output hook).
#[test]
fn a_construct_on_the_way_out_the_evaluation_does_not_follow_is_refused() {
    let cases: Vec<(String, &str)> = vec![
        (
            table("chain c {\ntype nat hook output priority -100; policy accept;\n}"),
            "line 2: a translation of destinations, which the evaluation does not model",
        ),
        (
            chain("output", "0", "fib daddr . iif type local drop"),
            "line 6: the routing table asked of the interface a packet came in on, on a hook it \
             leaves by, which the evaluation does not model",
        ),
        (
            chain(
                "postrouting",
                "0",
                "fib saddr . mark . iif oif missing drop",
            ),
            "line 6: the routing table asked of the interface a packet came in on, on a hook it \
             leaves by, which the evaluation does not model",
        ),
        (
            table(
                "set s {\ntype ipv4_addr\nsize 16\nflags dynamic\n}\nchain c {\n\
                 type filter hook output priority 0; policy accept;\n\
                 update @s { ip daddr } accept\nip daddr @s drop\n}",
            ),
            "line 10: a set looked up on the output hook that a rule of the output hook writes, \
             which the evaluation does not model",
        ),
        // What the machine sends meets the postrouting hook after the
        // output hook, which writes the set.
        (
            table(
                "set s {\ntype ipv4_addr\nsize 16\nflags dynamic\n}\nchain c {\n\
                 type filter hook output priority 0; policy accept;\n\
                 update @s { ip daddr }\n}\nchain l {\n\
                 type filter hook postrouting priority 0; policy accept;\n\
                 ip daddr @s drop\n}",
            ),
            "line 13: a set looked up on the postrouting hook that a rule of the output hook \
             writes, which the evaluation does not model",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(refused(&text, &[]), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, each way a file is
/// included and said. Oracle: specification (nftables reads an included
/// file in its place).
#[test]
fn an_included_file_is_what_its_writer_says_it_is_and_nothing_else() {
    let outer = "include \"/elements\"\n";
    let inner = "include \"/declarations\"\n";
    assert_eq!(
        refused(outer, &[]),
        "line 1: /elements, which the ruleset includes, is a file nobody says the content of"
    );
    assert_eq!(
        refused(&table(inner), &[]),
        "line 2: /declarations, which the ruleset includes, is a file nobody says the content of"
    );
    assert_eq!(
        refused(
            outer,
            &[(
                "/elements",
                Included::Declarations("set x { type ipv4_addr; }")
            )]
        ),
        "line 1: declarations included outside a table, /elements, which the evaluation does \
         not model"
    );
    for (text, why) in [
        (
            "chain c {\n}",
            "line 1: `chain` in an included file, which the proof does not model",
        ),
        (
            "\n\ninclude \"/more\"",
            "line 3: `include` in an included file, which the proof does not model",
        ),
        ("set x { type", "the text ends where the set's type belongs"),
        ("set \"x", "line 1: a quoted string the line ends inside"),
    ] {
        let error = evaluated(
            &table(inner),
            &[("/declarations", Included::Declarations(text))],
        )
        .err()
        .unwrap_or_else(|| panic!("{text} was modelled"));
        assert_eq!(
            error.to_string(),
            "/declarations, which the ruleset includes",
            "{text}"
        );
        let source = std::error::Error::source(&error).map(ToString::to_string);
        assert_eq!(source.as_deref(), Some(why), "{text}");
    }
    // A set the included file declares is asked about as the table's own,
    // and a set an included file fills is filled at run time, constant or
    // not: a packet from 10.0.0.1 may be dropped at the first rule and may
    // be accepted.
    let text = format!(
        "{outer}{}",
        table(&format!(
            "{inner}set listed {{ type ipv4_addr; flags constant; elements = {{ 10.0.0.1 }} }}\n\
             include \"/fed\"\nset fed {{ type ipv4_addr; flags constant; elements = {{ 10.0.0.2 }} }}\n\
             chain c {{\ntype filter hook input priority 0; policy accept;\n\
             ip saddr @declared drop\nip saddr @listed drop\nip daddr @fed drop\n}}"
        ))
    );
    let evaluation = evaluated(
        &text,
        &[
            ("/elements", Included::Elements(vec!["listed".to_owned()])),
            ("/fed", Included::Elements(vec!["fed".to_owned()])),
            (
                "/declarations",
                Included::Declarations("set declared { type ipv4_addr; }\ncounter n { }"),
            ),
        ],
    )
    .expect("modelled");
    let fates: Vec<Fate> = evaluation
        .arriving(&evaluation.space().everything(), Load::Within)
        .into_iter()
        .map(|outcome| outcome.fate)
        .collect();
    let at = |rule| Place {
        table: 0,
        chain: 0,
        rule: Some(rule),
    };
    assert!(fates.contains(&Fate::Dropped(at(0))));
    assert!(fates.contains(&Fate::Dropped(at(1))));
    assert!(fates.contains(&Fate::Dropped(at(2))));
    assert!(fates.contains(&Fate::Accepted));
    assert_eq!(
        evaluation.rule(&at(1)).map(|rule| rule.text.as_str()),
        Some("ip saddr @listed drop")
    );
    let (name, chain) = evaluation.chain(&at(1));
    assert_eq!((name, chain.name.as_str()), ("t", "c"));
    let policy = Place {
        table: 0,
        chain: 0,
        rule: None,
    };
    assert_eq!(evaluation.rule(&policy), None);
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, a set declared constant
/// with its elements, constant with none, given elements but not constant,
/// and constant but filled by an included file. Oracle: specification (the
/// kernel lets no element of a constant set be added or taken away while a
/// rule refers to it; any other set a program may fill at run time).
#[test]
fn only_a_constant_set_the_ruleset_alone_fills_is_fixed() {
    let text = table(
        "set kept { type ipv4_addr; flags constant; elements = { 10.0.0.1 } }\n\
         set empty { type ipv4_addr; flags constant; }\n\
         set seeded { type ipv4_addr; elements = { 10.0.0.2 } }\n\
         include \"/fed\"\n\
         set fed { type ipv4_addr; flags constant; elements = { 10.0.0.3 } }\n\
         chain c {\ntype filter hook input priority 0; policy accept;\n\
         ip saddr @kept drop\nip saddr @empty drop\nip saddr @seeded drop\nip saddr @fed drop\n}",
    );
    let evaluation = evaluated(
        &text,
        &[("/fed", Included::Elements(vec!["fed".to_owned()]))],
    )
    .expect("modelled");
    let space = evaluation.space();
    let outcomes = evaluation.arriving(&space.everything(), Load::Within);
    // Only the sets some program may fill are asked about.
    let asked: BTreeSet<&str> = outcomes
        .iter()
        .flat_map(|outcome| &outcome.trail.assumed)
        .filter_map(|assumption| match assumption {
            Assumption::Listed { set, .. } => Some(set.as_str()),
            Assumption::Loaded { .. }
            | Assumption::Carried { .. }
            | Assumption::Expiring { .. }
            | Assumption::Marked { .. } => None,
        })
        .collect();
    assert_eq!(asked, BTreeSet::from(["fed", "seeded"]));
    // The constant set drops its own address and no other; the empty one
    // drops nothing.
    let kept = space.covering(Dimension::Ipv4Source, &[Interval::of(0x0a00_0001)]);
    let dropped_at = |rule| {
        outcomes
            .iter()
            .filter(move |outcome| {
                outcome.fate
                    == Fate::Dropped(Place {
                        table: 0,
                        chain: 0,
                        rule: Some(rule),
                    })
            })
            .collect::<Vec<_>>()
    };
    assert_ne!(dropped_at(0), Vec::<&Outcome>::new());
    assert!(
        dropped_at(0)
            .iter()
            .all(|outcome| outcome.class.atoms(Dimension::Ipv4Source) == &kept)
    );
    assert_eq!(dropped_at(1), Vec::<&Outcome>::new());
    // The set given elements but not constant may hold any address, not
    // only its own.
    let seeded = space.covering(Dimension::Ipv4Source, &[Interval::of(0x0a00_0002)]);
    assert!(dropped_at(2).iter().any(|outcome| {
        !outcome
            .class
            .atoms(Dimension::Ipv4Source)
            .is_within(&seeded)
    }));
}

/// Verifies: REQ-FIREWALL-2. Technique: state transition, each hook a
/// packet arriving meets and the one it never does. Oracle: specification
/// (netfilter's hooks: prerouting, the routing decision, input or forward
/// and postrouting; output only for what the machine sends).
#[test]
fn a_packet_arriving_meets_the_hooks_of_its_way_and_no_other() {
    // The output chain asks a set the input chain writes, which an
    // arriving packet's way never meets: modelled.
    let text = table(
        "set own {\ntype ipv4_addr\nsize 4\nflags dynamic\n}\n\
         chain arrived {\ntype filter hook input priority 0; policy accept;\n\
         update @own { ip daddr }\n}\n\
         chain sent {\ntype route hook output priority 0; policy accept;\n\
         ip saddr @own meta mark set 1\n}\n\
         chain leaving {\ntype filter hook postrouting priority 0; policy accept;\n\
         meta mark set 2\n}\n\
         chain crossing {\ntype filter hook forward priority 0; policy drop;\n\
         log prefix \"crossing \" counter\noifname \"b\" accept\ndrop\naccept\n}\n\
         chain early {\ntype filter hook prerouting priority -300; policy accept;\n}",
    );
    let ruleset = rules::read(&text).expect("reads");
    let boundaries = Boundaries {
        names: vec!["a".to_owned(), "b".to_owned()],
        ..Boundaries::default()
    };
    let evaluation = Evaluation::new(&ruleset, &[], &boundaries).expect("modelled");
    let space = evaluation.space();
    let outcomes = evaluation.arriving(&space.everything(), Load::Any);
    let leaving = |outcome: &Outcome| {
        outcome
            .class
            .atoms(Dimension::OutputInterface)
            .contains(space.interface("b"))
    };
    let marked = |mark: u128| space.covering(Dimension::Mark, &[Interval::of(mark)]);
    // What crosses to b is accepted and marked on its way out, what
    // crosses elsewhere is dropped in the forward chain, and what is
    // addressed to the machine is accepted unmarked: the output hook's
    // chain is never met.
    for outcome in &outcomes {
        let addressed = outcome
            .class
            .atoms(Dimension::OutputInterface)
            .contains(NO_INTERFACE);
        let mark = outcome.class.atoms(Dimension::Mark);
        match &outcome.fate {
            Fate::Accepted if addressed => {
                assert!(mark != &marked(1) && mark != &marked(2), "{outcome:?}");
            }
            Fate::Accepted => {
                assert!(leaving(outcome), "{outcome:?}");
                assert_eq!(mark, &marked(2), "{outcome:?}");
            }
            Fate::Dropped(place) => {
                assert_eq!((place.chain, place.rule), (3, Some(2)), "{outcome:?}");
                assert!(!addressed && !leaving(outcome), "{outcome:?}");
            }
            Fate::Proxied(_) | Fate::Reset(_) => panic!("{outcome:?}"),
        }
    }
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome.fate, Fate::Dropped(_)))
    );
    // A class of untracked packets alone never arrives so: the tracker
    // calls a packet that, only where `notrack` kept it from the tracker.
    let untracked = space.everything().set(
        Dimension::State,
        space.covering(Dimension::State, &[Interval::of(states::UNTRACKED)]),
    );
    assert_eq!(evaluation.arriving(&untracked, Load::Any), Vec::new());
}

/// Verifies: REQ-FIREWALL-2. Technique: state transition, each hook what
/// the machine sends meets and those it never does, and a chain of type
/// `route` that marks it. Oracle: specification (netfilter's hooks for a
/// packet sent: the routing decision, output, then postrouting; a route
/// chain whose mark changes has the kernel route the packet again).
#[test]
fn what_the_machine_sends_meets_the_output_and_postrouting_hooks_alone() {
    let text = table(
        "set own {\ntype ipv4_addr\nsize 4\nflags dynamic\n}\n\
         chain arrived {\ntype filter hook input priority 0; policy drop;\n\
         update @own { ip daddr }\n}\n\
         chain sent {\ntype route hook output priority -150; policy accept;\n\
         ip saddr @own meta mark set 1\n}\n\
         chain filtered {\ntype filter hook output priority 0; policy accept;\n\
         iifname \"a\" drop\noifname \"b\" drop\n}\n\
         chain leaving {\ntype filter hook postrouting priority 0; policy accept;\n\
         meta mark set 2\n}\n\
         chain crossing {\ntype filter hook forward priority 0; policy drop;\n}",
    );
    let ruleset =
        rules::read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let boundaries = Boundaries {
        names: vec!["a".to_owned(), "b".to_owned()],
        ..Boundaries::default()
    };
    let evaluation = Evaluation::new(&ruleset, &[], &boundaries).expect("modelled");
    let space = evaluation.space();
    // Sent by a: the route chain's mark has it routed again, by any
    // interface -- b among them, where the filter drops it.
    let by_a = space
        .everything()
        .narrowed(Dimension::OutputInterface, &space.matching("a"));
    let outcomes = evaluation.sending(&by_a, Load::Any);
    let marked = |mark: u128| space.covering(Dimension::Mark, &[Interval::of(mark)]);
    let mut dropped = 0;
    for outcome in &outcomes {
        // It came in on no interface, so `iifname "a"` never held.
        assert!(
            outcome
                .class
                .atoms(Dimension::InputInterface)
                .contains(NO_INTERFACE),
            "{outcome:?}"
        );
        match &outcome.fate {
            Fate::Accepted => assert_eq!(outcome.class.atoms(Dimension::Mark), &marked(2)),
            Fate::Dropped(place) => {
                assert_eq!((place.chain, place.rule), (2, Some(1)), "{outcome:?}");
                assert!(
                    outcome
                        .class
                        .atoms(Dimension::OutputInterface)
                        .contains(space.interface("b"))
                );
                dropped += 1;
            }
            Fate::Proxied(_) | Fate::Reset(_) => panic!("{outcome:?}"),
        }
    }
    assert!(dropped > 0, "{outcomes:?}");
    // Without the route chain's mark, nothing sent by a is dropped: no
    // other chain routes it again.
    let quiet =
        rules::read(&text.replace("ip saddr @own meta mark set 1", "ip saddr @own counter"))
            .expect("reads");
    let quiet = Evaluation::new(&quiet, &[], &boundaries).expect("modelled");
    assert!(
        quiet
            .sending(&by_a, Load::Any)
            .iter()
            .all(|outcome| outcome.fate == Fate::Accepted)
    );
    // A class that leaves by no interface is nothing the machine sends.
    let nowhere = space.everything().narrowed(
        Dimension::OutputInterface,
        &atomos_ruleset::space::Atoms::only(space.size(Dimension::OutputInterface), NO_INTERFACE),
    );
    assert_eq!(evaluation.sending(&nowhere, Load::Any), Vec::new());
}

/// Verifies: REQ-FIREWALL-2. Technique: state transition, a set only the
/// output hook's rules write, declared constant with an element besides,
/// looked up twice on an arriving packet's way of IPv4, beside a constant
/// set no rule writes. Oracle: specification (an arriving packet never meets the
/// output hook, so what the machine's answers put in the set is run time's
/// to say: both answers followed, the same on one path, nothing fixed).
#[test]
fn a_set_only_the_output_hook_writes_is_filled_at_run_time_on_an_arriving_packet_s_way() {
    let text = table(
        "set answered {\ntype ipv4_addr\nflags constant\nelements = { 10.0.0.1 }\n}\n\
         set fixed {\ntype ipv4_addr\nflags constant\nelements = { 198.51.100.20 }\n}\n\
         chain sent {\ntype filter hook output priority 0; policy accept;\n\
         udp sport 51820 update @answered { ip daddr }\n}\n\
         chain arrived {\ntype filter hook input priority 0; policy drop;\n\
         ip saddr != @answered ip saddr != @fixed drop\nip saddr @answered accept\n}",
    );
    let evaluation = evaluated(&text, &[]).expect("modelled");
    let space = evaluation.space();
    // What is addressed to the machine over IPv4, which the input chain
    // judges.
    let ipv4 = space
        .everything()
        .narrowed(
            Dimension::Family,
            &space.covering(Dimension::Family, &[Interval::of(families::IPV4)]),
        )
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
                NO_INTERFACE,
            ),
        );
    let outcomes = evaluation.arriving(&ipv4, Load::Within);
    let answered = |outcome: &Outcome| {
        outcome
            .trail
            .assumed
            .iter()
            .find_map(|assumption| match assumption {
                Assumption::Listed { set, held, .. } if set == "answered" => Some(*held),
                _ => None,
            })
    };
    let place = |rule| Place {
        table: 0,
        chain: 1,
        rule,
    };
    let fixed = space.covering(Dimension::Ipv4Source, &[Interval::of(0xc633_6414)]);
    let mut met = BTreeSet::new();
    for outcome in &outcomes {
        let held = answered(outcome);
        let from_fixed = outcome.class.atoms(Dimension::Ipv4Source).is_within(&fixed);
        match &outcome.fate {
            // Not answered, and not the fixed set's address: dropped, its
            // element given no part.
            Fate::Dropped(at) if *at == place(Some(0)) => {
                assert_eq!((held, from_fixed), (Some(false), false), "{outcome:?}");
            }
            // Answered: accepted at the second rule, which asks the set
            // again and has its answer.
            Fate::Accepted => {
                assert_eq!(held, Some(true), "{outcome:?}");
                assert_eq!(outcome.trail.accepted_by, vec![place(Some(1))]);
            }
            // The fixed set's address, not answered: neither rule decides.
            Fate::Dropped(at) => {
                assert_eq!(*at, place(None), "{outcome:?}");
                assert_eq!((held, from_fixed), (Some(false), true), "{outcome:?}");
            }
            Fate::Proxied(_) | Fate::Reset(_) => panic!("{outcome:?}"),
        }
        met.insert(format!("{:?}", outcome.fate));
    }
    assert_eq!(met.len(), 3, "{outcomes:?}");
}
