// SPDX-License-Identifier: Apache-2.0

//! What the evaluation refuses to model, each at its line, and the files a
//! ruleset includes as their writer says them: a proof never passes over a
//! construct it does not know.

use std::collections::BTreeSet;

use atomos_ruleset::evaluation::{
    Additions, Assumption, Evaluation, Fate, Included, Load, Outcome, Place, UNTRACKED_ICMPV6,
    Unmodelled,
};
use atomos_ruleset::rules::{self, Interval, families, protocols, states};
use atomos_ruleset::space::{
    Atoms, Boundaries, Dimension, Inconsistent, NO_INTERFACE, destination,
};

/// Where the classes of a crossing end: whether each is addressed to the
/// machine, and the chain and rule that accepted it -- none where a chain's
/// policy did.
type Ends = BTreeSet<(bool, Option<(usize, Option<usize>)>)>;

/// A table holding `body`, its first line the table's.
fn table(body: &str) -> String {
    format!("table inet t {{\n{body}\n}}\n")
}

/// The evaluation of `text` with `included`.
fn evaluated(text: &str, included: &[(&str, Included<'_>)]) -> Result<Evaluation, Unmodelled> {
    let ruleset =
        rules::read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)));
    Evaluation::new(&ruleset, included, &[], &Boundaries::default())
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
            chain("prerouting", "0", "udp dport 53 redirect"),
            "line 6: a redirect outside a chain of type nat on the prerouting hook, which the \
             evaluation does not model",
        ),
        (
            table(
                "chain c {\ntype nat hook postrouting priority srcnat; policy accept;\n\
                 udp dport 53 redirect\n}",
            ),
            "line 4: a redirect outside a chain of type nat on the prerouting hook, which the \
             evaluation does not model",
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

/// Two chains of the table on the way of what the machine sends, the first
/// on `first` at its priority, the second on `second`: the first holds the
/// SYN proxy's answer given a window, on line 4, and `before` on line 5;
/// the second `after` on line 9.
fn written_then(first: (&str, &str), before: &str, second: (&str, &str), after: &str) -> String {
    table(&format!(
        "chain a {{\ntype filter hook {} priority {}; policy accept;\n\
         tcp sport 443 tcp window 0 notrack tcp window set 1\n{before}\n}}\n\
         chain b {{\ntype filter hook {} priority {}; policy accept;\n{after}\n}}",
        first.0, first.1, second.0, second.1
    ))
}

/// Verifies: REQ-FIREWALL-2, REQ-FIREWALL-215. Technique: partition -- a
/// read of the window after its write in the same chain, in a later chain
/// of the hook, in one of the same priority, on the postrouting hook, in
/// the write's own rule, by the window's bits read raw, and parted from the
/// write by an interface or by a port a translation may change -- and a
/// write before the reassembly or in a chain of type `nat`. Oracle: specification (the kernel runs what the machine
/// sends through the output hook's chains by their priorities, then the
/// postrouting hook's, and a payload write is what every later read of the
/// field sees; the evaluation runs none of it).
#[test]
fn a_window_read_after_its_write_on_what_the_machine_sends_is_refused_at_the_read() {
    let refusal = |line: usize, written: usize| {
        format!(
            "line {line}: the window read on the way of what the machine sends after the rule at \
             line {written} writes it, which the evaluation does not model"
        )
    };
    // The write's chain on the output hook at `raw`; the read after it in
    // the chain on `hook` at `priority`.
    let after = |hook: &str, priority: &str, read: &str| {
        written_then(("output", "raw"), "", (hook, priority), read)
    };
    let cases: Vec<(String, String)> =
        vec![
        (
            written_then(("output", "raw"), "tcp window 1 counter", ("output", "0"), ""),
            refusal(5, 4),
        ),
        (after("output", "0", "tcp window 0 counter"), refusal(9, 4)),
        (after("output", "raw", "tcp window 0 counter"), refusal(9, 4)),
        (after("postrouting", "-500", "tcp window 0 counter"), refusal(9, 4)),
        // The same port, which a packet the write changed may be; another
        // field, which does not part it; a port tested `!=`, which says
        // nothing of the ports it holds.
        (after("output", "0", "tcp sport 443 tcp window 0 counter"), refusal(9, 4)),
        (after("output", "0", "tcp dport 80 tcp window 0 counter"), refusal(9, 4)),
        (after("output", "0", "tcp sport != 80 tcp window 0 counter"), refusal(9, 4)),
        // Another interface, which a new route may give the packet the
        // write changed; another port, which a translation on the way may.
        (
            table(
                "chain a {\ntype filter hook output priority raw; policy accept;\n\
                 oifname \"a\" tcp sport 443 tcp window 0 notrack tcp window set 1\n}\n\
                 chain b {\ntype filter hook output priority 0; policy accept;\n\
                 oifname \"b\" tcp window 0 counter\n}",
            ),
            refusal(8, 4),
        ),
        (
            table(
                "chain a {\ntype filter hook output priority raw; policy accept;\n\
                 tcp sport 443 tcp window 0 notrack tcp window set 1\n}\n\
                 chain n {\ntype nat hook postrouting priority srcnat; policy accept;\n}\n\
                 chain b {\ntype filter hook postrouting priority 200; policy accept;\n\
                 tcp sport 80 tcp window 0 counter\n}",
            ),
            refusal(11, 4),
        ),
        // A translation anywhere: the kernel translates a connection's
        // packets at its own places on every hook, whatever the chain's
        // priority.
        (
            table(
                "chain a {\ntype filter hook output priority raw; policy accept;\n\
                 tcp sport 443 tcp window 0 notrack tcp window set 1\n}\n\
                 chain b {\ntype filter hook output priority 0; policy accept;\n\
                 tcp sport 80 tcp window 0 counter\n}\n\
                 chain n {\ntype nat hook postrouting priority srcnat; policy accept;\n}",
            ),
            refusal(8, 4),
        ),
        // The window's bits read raw.
        (
            after("output", "0", "tcp dport 22 @th,96,32 0x1 counter"),
            refusal(9, 4),
        ),
        (
            table(
                "chain a {\ntype filter hook output priority raw; policy accept;\n\
                 tcp window set 1 tcp window 1 counter\n}",
            ),
            refusal(4, 4),
        ),
        // A chain the kernel runs for a connection's first packet alone.
        (
            table(
                "chain n {\ntype nat hook input priority 100; policy accept;\n\
                 tcp window set 1\n}",
            ),
            "line 4: a window written in a chain of type nat, which the evaluation does not \
             model"
                .to_owned(),
        ),
        (
            chain("prerouting", "-400", "tcp window set 1"),
            "line 6: a transport header written before the kernel reassembles fragments, which \
             the evaluation does not model"
                .to_owned(),
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(refused(&text, &[]), expected, "{text}");
    }
}

/// Verifies: REQ-FIREWALL-2, REQ-FIREWALL-215. Technique: partition -- a
/// read of the window before its write in the same chain, in an output
/// chain of a lower priority, a write on the arriving way read after it,
/// and the firewall's own form, the write with nothing after it. Oracle:
/// specification (what the kernel runs before a write reads the window
/// as it came; on the arriving way the evaluation follows the write).
#[test]
fn a_window_read_before_its_write_or_where_the_evaluation_follows_it_is_modelled() {
    for text in [
        written_then(
            ("output", "raw"),
            "",
            ("output", "-400"),
            "tcp window 0 counter",
        ),
        table(
            "chain a {\ntype filter hook output priority raw; policy accept;\n\
             tcp window 0 counter\ntcp sport 443 tcp window 0 notrack tcp window set 1\n}",
        ),
        written_then(
            ("output", "raw"),
            "",
            ("output", "0"),
            "tcp sport 443 counter",
        ),
        // The firewall's own form: the proxy's answer of each port given
        // its window by a rule of its own, which no packet the other wrote
        // reaches past its port -- on a machine that translates too, as the
        // two are in one chain.
        table(
            "chain a {\ntype filter hook output priority raw; policy accept;\n\
             tcp sport 443 tcp flags & (fin|syn|rst|ack) == syn|ack tcp window 0 notrack \
             tcp window set 1\n\
             tcp sport { 80, 8000-8080 } tcp flags & (fin|syn|rst|ack) == syn|ack \
             tcp window 0 notrack tcp window set 1\n}\n\
             chain n {\ntype nat hook postrouting priority srcnat; policy accept;\n}",
        ),
        written_then(
            ("output", "raw"),
            "",
            ("postrouting", "0"),
            "oifname \"b\" tcp sport 80 tcp window 0 counter",
        ),
        chain(
            "input",
            "0",
            "tcp window set 1\ntcp window 1 counter\ntcp window 0 drop",
        ),
    ] {
        assert!(evaluated(&text, &[]).is_ok(), "{text}");
    }
    // On the arriving way the write is followed: every TCP segment leaves
    // the rule announcing the window written, so that `tcp window 0` after
    // it drops none; what is not TCP has no window to write and keeps
    // every one.
    let evaluation = evaluated(
        &chain("input", "0", "tcp window set 1\ntcp window 0 drop"),
        &[],
    )
    .expect("modelled");
    let space = evaluation.space();
    let tcp = space.covering(Dimension::Protocol, &[Interval::of(protocols::TCP)]);
    let written = space.covering(Dimension::Window, &[Interval::of(1)]);
    let outcomes = evaluation
        .arriving(&space.everything(), Load::Any)
        .expect("of its space");
    assert!(
        outcomes
            .iter()
            .any(|outcome| outcome.class.atoms(Dimension::Protocol) == &tcp),
        "{outcomes:?}"
    );
    for outcome in &outcomes {
        assert_eq!(outcome.fate, Fate::Accepted, "{outcome:?}");
        let window = outcome.class.atoms(Dimension::Window);
        if outcome.class.atoms(Dimension::Protocol) == &tcp {
            assert_eq!(window, &written, "{outcome:?}");
        } else {
            assert!(
                window.contains(
                    space
                        .covering(Dimension::Window, &[Interval::of(0)])
                        .iter()
                        .next()
                        .expect("an atom")
                ),
                "{outcome:?}"
            );
        }
    }
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, a refusal with a reset
/// of what the machine sends, to itself and elsewhere, beside the same in
/// a chain of type nat. Oracle: specification (netfilter: `reject with tcp
/// reset` ends the packet and answers its sender, on the input, forward and
/// output hooks, and in no chain of type nat).
#[test]
fn a_refusal_with_a_reset_is_modelled_on_the_output_hook_and_refused_in_nat() {
    let text = chain(
        "output",
        "0",
        "oifname \"lo\" tcp dport 8853 meta skuid \"a\" accept\n\
         oifname \"lo\" tcp dport 8853 reject with tcp reset\n\
         oifname != \"lo\" tcp dport 8853 reject with tcp reset",
    );
    let evaluation = evaluated(&text, &[]).expect("modelled");
    let fates: Vec<Fate> = evaluation
        .sending(&evaluation.space().everything(), Load::Within)
        .expect("of its space")
        .into_iter()
        .map(|outcome| outcome.fate)
        .collect();
    let at = |rule| Place {
        table: 0,
        chain: 0,
        rule: Some(rule),
    };
    assert!(fates.contains(&Fate::Reset(at(1))), "{fates:?}");
    assert!(fates.contains(&Fate::Reset(at(2))), "{fates:?}");
    assert!(fates.contains(&Fate::Accepted), "{fates:?}");
    assert!(
        !fates.iter().any(|fate| matches!(fate, Fate::Dropped(_))),
        "a reset is a fate of its own, never a drop: {fates:?}"
    );
    assert_eq!(
        refused(
            &table(
                "chain c {\ntype nat hook postrouting priority srcnat; policy accept;\n\
                 tcp dport 8853 reject with tcp reset\n}"
            ),
            &[]
        ),
        "line 4: a reset outside the input, forward and output hooks, or in a chain of type nat, \
         which the evaluation does not model"
    );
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
        .expect("of its space")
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
    let outcomes = evaluation
        .arriving(&space.everything(), Load::Within)
        .expect("of its space");
    // Only the sets some program may fill are asked about.
    let asked: BTreeSet<&str> = outcomes
        .iter()
        .flat_map(|outcome| outcome.trail.assumed.iter())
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
            .expect("of one space")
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
    let evaluation = Evaluation::new(&ruleset, &[], &[], &boundaries).expect("modelled");
    let space = evaluation.space();
    let outcomes = evaluation
        .arriving(&space.everything(), Load::Any)
        .expect("of its space");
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
    // A class of untracked packets alone arrives so only where the tracker
    // leaves them untracked itself: neighbour discovery's and multicast
    // listeners' `ICMPv6` messages. Every other it calls untracked only
    // where `notrack` kept it from the tracker.
    let untracked = space
        .everything()
        .set(
            Dimension::State,
            space.covering(Dimension::State, &[Interval::of(states::UNTRACKED)]),
        )
        .expect("of one space");
    let arrived = evaluation
        .arriving(&untracked, Load::Any)
        .expect("of its space");
    assert!(!arrived.is_empty(), "untracked ICMPv6 arrives");
    let left = space.covering(Dimension::IcmpType, &UNTRACKED_ICMPV6.map(Interval::of));
    for outcome in arrived {
        let class = &outcome.class;
        assert_eq!(
            (
                class.atoms(Dimension::Family),
                class.atoms(Dimension::Protocol),
            ),
            (
                &space.covering(Dimension::Family, &[Interval::of(families::IPV6)]),
                &space.covering(Dimension::Protocol, &[Interval::of(protocols::ICMPV6)]),
            ),
            "{outcome:?}"
        );
        assert!(
            class
                .atoms(Dimension::IcmpType)
                .is_within(&left)
                .expect("of one space"),
            "{outcome:?}"
        );
    }
}

/// Verifies: REQ-FIREWALL-176. Technique: state transition, a question to
/// port 53 crossing the machine in each state the tracker gives it, and one
/// to another port. Oracle: specification (netfilter: a nat chain on the
/// prerouting hook translates every packet of a connection whose first
/// packet it met, before the routing decision; an established or related
/// packet of a connection kept from before is not translated; an invalid
/// or untracked packet has no connection to translate by and goes on as it
/// came).
#[test]
fn a_redirect_turns_a_connection_crossing_the_machine_to_it() {
    let text = table(
        "chain redirection {\ntype nat hook prerouting priority dstnat; policy accept;\n\
         iifname \"a\" udp dport 53 redirect\n}\n\
         chain arrived {\ntype filter hook input priority 0; policy drop;\n\
         udp dport 53 accept\n}\n\
         chain crossing {\ntype filter hook forward priority 0; policy accept;\n}",
    );
    let ruleset = rules::read(&text).expect("reads");
    let boundaries = Boundaries {
        names: vec!["a".to_owned(), "b".to_owned()],
        ..Boundaries::default()
    };
    let evaluation = Evaluation::new(&ruleset, &[], &[], &boundaries).expect("modelled");
    let space = evaluation.space();
    let crossing = |port: u128, state: u128| {
        space
            .everything()
            .set(
                Dimension::InputInterface,
                space.only(Dimension::InputInterface, space.interface("a")),
            )
            .and_then(|class| {
                class.set(
                    Dimension::Protocol,
                    space.covering(Dimension::Protocol, &[Interval::of(protocols::UDP)]),
                )
            })
            .and_then(|class| {
                class.set(
                    Dimension::DestinationPort,
                    space.covering(Dimension::DestinationPort, &[Interval::of(port)]),
                )
            })
            .and_then(|class| {
                class.set(
                    Dimension::State,
                    space.covering(Dimension::State, &[Interval::of(state)]),
                )
            })
            .and_then(|class| {
                class.set(
                    Dimension::Destination,
                    space.covering(Dimension::Destination, &[Interval::of(destination::REMOTE)]),
                )
            })
            .expect("of one space")
    };
    // Where each class ends: accepted at the machine by the input chain's
    // rule, or accepted crossing to an interface by the forward chain's
    // policy.
    let ends = |port: u128, state: u128| -> Ends {
        evaluation
            .arriving(&crossing(port, state), Load::Any)
            .expect("of its space")
            .iter()
            .map(|outcome| {
                assert_eq!(outcome.fate, Fate::Accepted, "{outcome:?}");
                let addressed = outcome
                    .class
                    .atoms(Dimension::OutputInterface)
                    .contains(NO_INTERFACE);
                let by = outcome
                    .trail
                    .accepted_by
                    .last()
                    .map(|place| (place.chain, place.rule));
                (addressed, by)
            })
            .collect()
    };
    let at_the_machine = BTreeSet::from([(true, Some((1, Some(0))))]);
    let crossed = BTreeSet::from([(false, None)]);
    assert_eq!(ends(53, states::NEW), at_the_machine);
    // A connection the tracker kept from before the redirect was loaded
    // goes on untranslated: both ways are followed.
    for state in [states::ESTABLISHED, states::RELATED] {
        assert_eq!(
            ends(53, state),
            at_the_machine.union(&crossed).copied().collect(),
            "state {state}"
        );
    }
    // Untracked, it does not arrive: the tracker leaves only ICMPv6's
    // essentials so.
    assert_eq!(ends(53, states::INVALID), crossed);
    assert_eq!(ends(53, states::UNTRACKED), BTreeSet::new());
    assert_eq!(ends(54, states::NEW), crossed);
}

/// A table with the set of interfaces `links`, declared `declared`, and an
/// early chain that drops IPv6 on every interface outside it, at line 6.
fn boundary(declared: &str) -> String {
    table(&format!(
        "set links {{ type ifname; {declared} }}\nset kept {{ type ifname; flags constant; elements = \
         {{ \"a\" }} }}\nchain early {{\ntype filter hook prerouting priority raw; policy accept;\n\
         meta nfproto ipv6 iifname != @links drop\nmeta nfproto ipv4 iifname @kept drop\n}}"
    ))
}

/// The interfaces IPv6 passes the boundary on, in some state of the sets,
/// with `additions` the bound of `links`; and every one of them it asks
/// about.
fn passing(text: &str, additions: Option<Additions>) -> (Vec<String>, BTreeSet<String>) {
    let ruleset = rules::read(text).expect("reads");
    let bounded: Vec<(&str, Additions)> = additions
        .into_iter()
        .map(|bound| ("links", bound))
        .collect();
    let boundaries = Boundaries {
        names: vec!["a".to_owned(), "b".to_owned()],
        ..Boundaries::default()
    };
    let evaluation = Evaluation::new(&ruleset, &[], &bounded, &boundaries).expect("modelled");
    let space = evaluation.space();
    let ipv6 = space
        .everything()
        .narrowed(
            Dimension::Family,
            &space.covering(Dimension::Family, &[Interval::of(families::IPV6)]),
        )
        .expect("of one space");
    let outcomes = evaluation.arriving(&ipv6, Load::Any).expect("of its space");
    let named = |atoms: &Atoms| -> Vec<String> {
        atoms
            .iter()
            .map(|atom| space.interface_at(atom).to_string())
            .collect()
    };
    let mut passed = Vec::new();
    let mut asked = BTreeSet::new();
    for outcome in &outcomes {
        let on = named(outcome.class.atoms(Dimension::InputInterface));
        if !outcome.trail.assumed.is_empty() {
            asked.extend(on.iter().cloned());
        }
        if outcome.fate == Fate::Accepted {
            for interface in on {
                if !passed.contains(&interface) {
                    passed.push(interface);
                }
            }
        }
    }
    passed.sort();
    (passed, asked)
}

/// Verifies: REQ-FIREWALL-158, REQ-FIREWALL-159. Technique: decision
/// table, a set of interfaces given no element or one, declared constant,
/// or changed at run time by a writer bounded to the links joined then or
/// not bounded at all. Oracle: specification (decision 0309 as amended: a
/// set changed at run time holds at most its elements and what its writer
/// may add, and is asked of nothing else).
#[test]
fn a_set_of_interfaces_holds_its_names_and_what_its_writer_may_add() {
    let unnamed = "an interface the plan does not name".to_owned();
    let given = boundary("elements = { \"a\" }");
    assert_eq!(
        passing(&boundary("flags constant; elements = { \"a\" }"), None),
        (vec!["a".to_owned()], BTreeSet::new())
    );
    assert_eq!(
        passing(&boundary("flags constant;"), None),
        (Vec::new(), BTreeSet::new())
    );
    // Joined at run time: any interface but the plan's and the loopback.
    let (passed, asked) = passing(
        &given,
        Some(Additions::Joined(vec!["a".to_owned(), "b".to_owned()])),
    );
    assert_eq!(passed, vec!["a".to_owned(), unnamed.clone()]);
    assert_eq!(asked, BTreeSet::from(["a".to_owned(), unnamed.clone()]));
    // Asked the other way round, in the set: the same interfaces, and
    // nothing else asked.
    let accepting = table(
        "set links { type ifname; elements = { \"a\" } }\nchain early {\ntype filter hook \
         prerouting priority raw; policy drop;\nmeta nfproto ipv6 iifname @links accept\n}",
    );
    assert_eq!(
        passing(
            &accepting,
            Some(Additions::Joined(vec!["a".to_owned(), "b".to_owned()]))
        ),
        (
            vec!["a".to_owned(), unnamed.clone()],
            BTreeSet::from(["a".to_owned(), unnamed.clone()])
        )
    );
    // No bound said: any interface may be in the set, the loopback's and
    // none's among them.
    let (passed, _) = passing(&given, None);
    assert_eq!(
        passed,
        vec![
            "a".to_owned(),
            unnamed,
            "b".to_owned(),
            "lo".to_owned(),
            "none".to_owned()
        ]
    );
    // The constant set of interfaces drops IPv4 on its one name alone.
    let ruleset = rules::read(&given).expect("reads");
    let evaluation = Evaluation::new(&ruleset, &[], &[], &Boundaries::default()).expect("modelled");
    let space = evaluation.space();
    let ipv4 = space
        .everything()
        .narrowed(
            Dimension::Family,
            &space.covering(Dimension::Family, &[Interval::of(families::IPV4)]),
        )
        .expect("of one space");
    for outcome in evaluation.arriving(&ipv4, Load::Any).expect("of its space") {
        let on_a = outcome.class.atoms(Dimension::InputInterface)
            == &space.only(Dimension::InputInterface, space.interface("a"));
        assert_eq!(
            matches!(outcome.fate, Fate::Dropped(_)),
            on_a,
            "{outcome:?}"
        );
        assert!(outcome.trail.assumed.is_empty(), "{outcome:?}");
    }
}

/// Verifies: REQ-FIREWALL-158, REQ-FIREWALL-159. Technique: partition,
/// the interfaces a link joined at run time may be -- one the plan does
/// not name -- and those it may never be: the loopback, none, and each the
/// plan names. Oracle: specification (`Additions::Joined`: the obligation
/// of the set's one writer at run time, roadmap M21.19, is to add no
/// interface but one the plan does not name, and the proof holds the set
/// to it).
#[test]
fn a_joined_link_is_never_the_loopback_or_one_the_plan_names() {
    let unnamed = "an interface the plan does not name".to_owned();
    let planned = || Some(Additions::Joined(vec!["a".to_owned(), "b".to_owned()]));
    // Empty as written: only an interface the plan does not name may enter,
    // and is the only one asked about.
    assert_eq!(
        passing(&boundary(""), planned()),
        (vec![unnamed.clone()], BTreeSet::from([unnamed.clone()]))
    );
    // Asked in the set rather than outside it, the same.
    let accepting = table(
        "set links { type ifname; }\nchain early {\ntype filter hook prerouting priority raw; \
         policy drop;\nmeta nfproto ipv6 iifname @links accept\n}",
    );
    assert_eq!(
        passing(&accepting, planned()),
        (vec![unnamed.clone()], BTreeSet::from([unnamed]))
    );
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, each set a bound may
/// not be said of. Oracle: specification (a bound is what a program that
/// changes a set at run time may put into it: never of a set the kernel
/// holds fixed, one the ruleset itself writes or fills, or one of another
/// key than the interfaces it adds).
#[test]
fn a_bound_on_a_set_the_ruleset_fixes_or_fills_is_refused() {
    let bound = |body: &str, additions: Additions, included: &[(&str, Included<'_>)]| {
        let text = table(body);
        let ruleset = rules::read(&text).expect("reads");
        Evaluation::new(
            &ruleset,
            included,
            &[("x", additions)],
            &Boundaries::default(),
        )
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error))
    };
    let joined = || Additions::Joined(Vec::new());
    assert_eq!(
        bound("set y { type ifname; }", joined(), &[]),
        Err("the set x, said to be bounded at run time, which no table declares".to_owned())
    );
    assert_eq!(
        bound("set x { type ifname; flags constant; }", joined(), &[]),
        Err(
            "line 2: the set x, bounded at run time, is declared constant, which the evaluation \
             does not model"
                .to_owned()
        )
    );
    let written = "set x { type ipv4_addr; flags dynamic; }\nchain c {\ntype filter hook input \
                   priority 0; policy accept;\nupdate @x { ip saddr }\n}";
    let said = "line 2: the set x, bounded at run time, is written by a rule or an included file, \
                which the evaluation does not model"
        .to_owned();
    assert_eq!(bound(written, joined(), &[]), Err(said.clone()));
    assert_eq!(
        bound(
            "include \"/fed\"\nset x { type ifname; }",
            joined(),
            &[("/fed", Included::Elements(vec!["x".to_owned()]))]
        ),
        Err(said.replace("line 2", "line 3"))
    );
    assert_eq!(
        bound("set x { type ipv4_addr; }", joined(), &[]),
        Err(
            "line 2: the set x, bounded at run time, is given interfaces but holds no names, \
             which the evaluation does not model"
                .to_owned()
        )
    );
    assert_eq!(bound("set x { type ifname; }", joined(), &[]), Ok(()));
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, a set of interfaces
/// asked of an address, and of the interface a packet leaves by before the
/// routing decision; an IPv6 fragment's header looked for after the
/// reassembly. Oracle: specification (what is not modelled where it
/// stands is refused at its line).
#[test]
fn a_set_of_interfaces_asked_where_it_cannot_answer_is_refused() {
    let set = |rule: &str, hook: &str, priority: &str| {
        refused(
            &table(&format!(
                "set i {{ type ifname; }}\nchain c {{\ntype filter hook {hook} priority {priority}; \
                 policy accept;\n{rule}\n}}"
            )),
            &[],
        )
    };
    assert_eq!(
        set("ip saddr @i drop", "input", "0"),
        "line 5: a set asked about a field its elements are not, which the evaluation does not \
         model"
    );
    assert_eq!(
        set("oifname @i drop", "prerouting", "-300"),
        "line 5: the outgoing interface read before the routing decision, which the evaluation \
         does not model"
    );
    assert_eq!(
        set("exthdr frag exists drop", "prerouting", "-400"),
        "line 5: a fragment header looked for where the kernel has reassembled fragments, which \
         the evaluation does not model"
    );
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
    let evaluation = Evaluation::new(&ruleset, &[], &[], &boundaries).expect("modelled");
    let space = evaluation.space();
    // Sent by a: the route chain's mark has it routed again, by any
    // interface -- b among them, where the filter drops it.
    let by_a = space
        .everything()
        .narrowed(Dimension::OutputInterface, &space.matching("a"))
        .expect("of one space");
    let outcomes = evaluation.sending(&by_a, Load::Any).expect("of its space");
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
    // other chain routes it again. Asked in its own space, which one mark
    // fewer cuts.
    let quiet =
        rules::read(&text.replace("ip saddr @own meta mark set 1", "ip saddr @own counter"))
            .expect("reads");
    let quiet = Evaluation::new(&quiet, &[], &[], &boundaries).expect("modelled");
    let quiet_space = quiet.space();
    let quietly_by_a = quiet_space
        .everything()
        .narrowed(Dimension::OutputInterface, &quiet_space.matching("a"))
        .expect("of one space");
    assert!(
        quiet
            .sending(&quietly_by_a, Load::Any)
            .expect("of its space")
            .iter()
            .all(|outcome| outcome.fate == Fate::Accepted)
    );
    // A class that leaves by no interface is nothing the machine sends.
    let nowhere = space
        .everything()
        .narrowed(
            Dimension::OutputInterface,
            &space.only(Dimension::OutputInterface, NO_INTERFACE),
        )
        .expect("of one space");
    assert_eq!(
        evaluation
            .sending(&nowhere, Load::Any)
            .expect("of its space"),
        Vec::new()
    );
}

/// Verifies: REQ-FIREWALL-2. Technique: equivalence classes, a class of
/// one evaluation handed to another whose space cuts the mark otherwise --
/// four atoms against three, the route chain's mark gone -- on the way in
/// and on the way out, and to one cut alike. Oracle: specification (an
/// evaluation holds together the sets of its own space alone: another's
/// is refused by a named error before anything of it is read, never zipped
/// to the shorter set; a space cut alike is the same space).
#[test]
fn a_class_of_another_space_is_refused_by_name_and_one_cut_alike_is_taken() {
    let text = table(
        "chain sent {
type route hook output priority -150; policy accept;
         meta mark set 1
}
         chain leaving {
type filter hook postrouting priority 0; policy accept;
         meta mark set 2
}",
    );
    let marking = evaluated(&text, &[]).expect("modelled");
    let quiet = evaluated(&text.replace("meta mark set 1", "counter"), &[]).expect("modelled");
    let (space, quiet_space) = (marking.space(), quiet.space());
    assert_eq!(
        (
            space.size(Dimension::Mark),
            quiet_space.size(Dimension::Mark)
        ),
        (4, 3)
    );
    let class = space.everything();
    let refused = Inconsistent {
        held: quiet_space.of(Dimension::InputInterface),
        met: space.of(Dimension::InputInterface),
    };
    assert_eq!(quiet.sending(&class, Load::Any), Err(refused));
    assert_eq!(quiet.arriving(&class, Load::Within), Err(refused));
    let said = refused.to_string();
    assert!(
        said.starts_with("a set of atoms of the interfaces, 3 atoms, of the space ")
            && said.ends_with(": the evaluation holds together the sets of one cut alone"),
        "{said}"
    );
    // Through the error of a ruleset the evaluation cannot model, by name.
    let unmodelled = Unmodelled::from(refused);
    assert_eq!(
        unmodelled.to_string(),
        "the evaluation's own sets of packets do not hold together"
    );
    assert_eq!(
        std::error::Error::source(&unmodelled).map(ToString::to_string),
        Some(said)
    );
    // The other way round, and a set of another space's within a class.
    assert_eq!(
        marking.sending(&quiet_space.everything(), Load::Any),
        Err(Inconsistent {
            held: space.of(Dimension::InputInterface),
            met: quiet_space.of(Dimension::InputInterface),
        })
    );
    assert_eq!(
        class
            .clone()
            .set(Dimension::Mark, quiet_space.all(Dimension::Mark))
            .err(),
        Some(Inconsistent {
            held: space.of(Dimension::Mark),
            met: quiet_space.of(Dimension::Mark),
        })
    );
    // A space cut alike is one space: its classes are taken, and meet the
    // same fates.
    let again = evaluated(&text, &[]).expect("modelled");
    let sent = marking.sending(&class, Load::Any).expect("of its space");
    assert_ne!(sent, Vec::<Outcome>::new());
    assert_eq!(again.sending(&class, Load::Any), Ok(sent));
}

/// Verifies: REQ-FIREWALL-2. Technique: partition, a variable's limit as
/// the table leaves it, as a file it includes redefines it, and as nothing
/// declares it. Oracle: specification (nftables binds `limit name $x` to
/// the variable as `define` and the last `redefine` above the rule leave
/// it; measured with Debian's nft 1.1.3, block startwritesinrun).
#[test]
fn a_limit_a_variable_names_is_the_one_its_last_redefinition_names() {
    // The image's limit matches what stays within its rate, the start's
    // only what goes over it: under a load within every rate, a rule of
    // the image's limit drops, and one of the start's lets through.
    let text = table(
        "limit least { rate 1/second }\ndefine l = \"least\"\ninclude \"/sized\"\n\
         chain c {\ntype filter hook input priority 0; policy accept;\nlimit name $l drop\n}",
    );
    let fates = |sized: &str| -> Vec<Fate> {
        let evaluation = evaluated(&text, &[("/sized", Included::Declarations(sized))])
            .unwrap_or_else(|error| panic!("{sized}: {}", atomos_error::said(&error)));
        evaluation
            .arriving(&evaluation.space().everything(), Load::Within)
            .expect("of its space")
            .into_iter()
            .map(|outcome| outcome.fate)
            .collect()
    };
    let dropped = Fate::Dropped(Place {
        table: 0,
        chain: 0,
        rule: Some(0),
    });
    // What arrives for the machine meets the rule; what it forwards, which
    // no chain here judges, is accepted either way.
    assert!(fates("").contains(&dropped));
    let sized = fates("limit sized { rate over 5/second }\nredefine l = \"sized\"\n");
    assert!(!sized.contains(&dropped), "{sized:?}");
    assert!(sized.contains(&Fate::Accepted), "{sized:?}");
    assert_eq!(
        refused(
            &text,
            &[("/sized", Included::Declarations("redefine l = \"nowhere\""))]
        ),
        "line 7: the limit nowhere, which the table does not declare"
    );
    assert_eq!(
        refused(
            &text.replace("$l", "$m"),
            &[("/sized", Included::Declarations(""))]
        ),
        "line 7: the variable m, which the table does not declare"
    );
    let error = evaluated(
        &text,
        &[("/sized", Included::Declarations("redefine k = \"least\""))],
    )
    .err()
    .unwrap_or_else(|| panic!("a redefinition of nothing was modelled"));
    assert_eq!(
        std::error::Error::source(&error)
            .map(ToString::to_string)
            .as_deref(),
        Some(
            "line 1: `redefine k`, which no `define` before it names, which the proof does not model"
        )
    );
}

/// A table whose rule's limit a variable names, a limit over its rate,
/// and a file a program may write at start, `/sized`, included after it.
fn started() -> String {
    table(
        "limit least { rate over 1/second }\ndefine l = \"least\"\ninclude \"/sized\"\n\
         chain c {\ntype filter hook input priority 0; policy accept;\nlimit name $l drop\n}",
    )
}

/// Why a start's file `sized` is refused.
fn refused_start(sized: &str) -> String {
    refused(&started(), &[("/sized", Included::Redefinitions(sized))])
}

/// Verifies: REQ-FIREWALL-2. Technique: error guessing, a start's file
/// that redefines a limit to one of the other kind. Oracle: specification (a
/// file that may be written or not changes no fate: decision 0309).
#[test]
fn a_start_s_file_that_redefines_a_limit_to_the_other_kind_is_refused() {
    assert!(
        evaluated(
            &started(),
            &[(
                "/sized",
                Included::Redefinitions(
                    "limit sized { rate over 5/second }\nredefine l = \"sized\"\n"
                )
            )]
        )
        .is_ok()
    );
    assert_eq!(
        refused_start("limit sized { rate 5/second }\nredefine l = \"sized\"\n"),
        "/sized, which the ruleset includes, may redefine a limit only to one of its kind, and \
         holds $l redefined to sized, a limit of another kind than least"
    );
}

/// Verifies: REQ-FIREWALL-2. Technique: error guessing, a start's file
/// that redefines a limit to one no table declares. Oracle: specification
/// (decision 0309).
#[test]
fn a_start_s_file_that_names_an_unknown_limit_is_refused() {
    assert_eq!(
        refused_start("redefine l = \"nowhere\"\n"),
        "/sized, which the ruleset includes, may redefine a limit only to one of its kind, and \
         holds $l redefined to nowhere, a limit the table does not declare"
    );
}

/// Verifies: REQ-FIREWALL-2. Technique: error guessing, a start's file
/// that holds a set, and one that declares a limit no redefinition names.
/// Oracle: specification (decision 0309).
#[test]
fn a_start_s_file_that_holds_anything_else_is_refused() {
    assert_eq!(
        refused_start("set x { type ipv4_addr; }"),
        "/sized, which the ruleset includes, may redefine a limit only to one of its kind, and \
         holds a set, a counter or a timeout"
    );
    assert_eq!(
        refused_start("limit spare { rate over 5/second }\n"),
        "/sized, which the ruleset includes, may redefine a limit only to one of its kind, and \
         holds the limit spare, which no redefinition names"
    );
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
        .and_then(|class| {
            class.narrowed(
                Dimension::Destination,
                &space.covering(
                    Dimension::Destination,
                    &[Interval::of(atomos_ruleset::space::destination::ARRIVAL)],
                ),
            )
        })
        .and_then(|class| {
            class.narrowed(
                Dimension::OutputInterface,
                &space.only(Dimension::OutputInterface, NO_INTERFACE),
            )
        })
        .expect("of the space");
    let outcomes = evaluation.arriving(&ipv4, Load::Within).expect("evaluated");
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
        let from_fixed = outcome
            .class
            .atoms(Dimension::Ipv4Source)
            .is_within(&fixed)
            .expect("of the space");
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
