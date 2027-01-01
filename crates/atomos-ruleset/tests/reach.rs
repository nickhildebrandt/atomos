// SPDX-License-Identifier: Apache-2.0

//! Who reaches what, asked of a small router's ruleset: each verdict a
//! question can meet -- reached, depending on a set filled at run time,
//! partly, unreached -- answered with the rule or policy that decides and
//! what the path assumed; and the answers held to the containment of their
//! classes: a question narrowed never answers wider than the question it
//! narrows.

use atomos_ruleset::evaluation::{Included, Unmodelled};
use atomos_ruleset::reach::{Answer, Carrying, Question, Toward, Verdict, answers};
use atomos_ruleset::rules::{self, Interval};
use proptest::prelude::*;

/// A router's ruleset: the feeds' screen at line 9, `screen` written
/// before its set; SSH from `private` at line 10; an opening of 8080 from
/// one host of `private` at line 11; the forward chain from line 14, its
/// policy drop, with `forward` after the established.
fn screened_router(screen: &str, forward: &[&str]) -> String {
    let forward: String = forward
        .iter()
        .flat_map(|rule| ["\t\t", *rule, "\n"])
        .collect();
    format!(
        "flush ruleset\ntable inet atomos {{\n\
         \tset blocked {{ type ipv4_addr; flags interval; }}\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy drop;\n\
         \t\tiif \"lo\" accept\n\
         \t\tct state established,related accept\n\
         \t\tct state invalid drop\n\
         \t\tct state {{ new, untracked }} {screen}ip saddr @blocked drop\n\
         \t\tiifname \"private\" tcp dport 22 accept # ssh\n\
         \t\tiifname \"private\" ip saddr 192.168.10.5 tcp dport 8080 accept # a console\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy drop;\n\
         \t\tct state established,related accept\n\
         {forward}\
         \t}}\n\
         }}\n"
    )
}

/// The screen with the way in exempt from it.
const EXEMPT: &str = "iifname . meta l4proto . th dport != { \"private\" . tcp . 22 } ";

/// The route from `private` out by `uplink`, everything.
const OUT: &str =
    "iifname \"private\" oifname \"uplink\" accept # firewall.routes, private to uplink";

/// `private`'s subnet.
fn private() -> Vec<Interval> {
    vec![Interval {
        first: 0xc0a8_0a00,
        last: 0xc0a8_0aff,
    }]
}

/// A question from `private`'s subnet arriving on `from`.
fn question(from: &str, toward: Toward, carrying: Carrying) -> Question {
    Question {
        arriving_on: vec![from.to_owned()],
        toward,
        sources: private(),
        carrying,
    }
}

/// The machine at 192.168.10.1.
fn machine() -> Toward {
    Toward::Machine {
        address: Some(Interval::of(0xc0a8_0a01)),
        elsewhere: false,
    }
}

/// A host beyond the machine on `to`.
fn across(to: &str) -> Toward {
    Toward::Across {
        interfaces: vec![to.to_owned()],
        destinations: None,
    }
}

/// What `text` answers `questions`.
fn answered_by(text: &str, questions: &[Question]) -> Vec<Answer> {
    let ruleset =
        rules::read(text).unwrap_or_else(|error| panic!("{}\n{text}", atomos_error::said(&error)));
    answers(&ruleset, &[] as &[(&str, Included<'_>)], questions)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-FIREWALL-218. Technique: equivalence classes, a crossing
/// the forward chain accepts and one nothing accepts. Oracle: specification
/// (first-match semantics: the route's rule accepts, the chain's policy
/// drops the rest).
#[test]
fn a_crossing_is_reached_by_its_rule_and_another_dropped_by_the_policy() {
    let text = screened_router(EXEMPT, &[OUT]);
    let found = answered_by(
        &text,
        &[
            question("private", across("uplink"), Carrying::Tcp(443)),
            question("guests", across("private"), Carrying::Ordinary),
        ],
    );
    let out = &found[0];
    assert_eq!((out.verdict, out.certain), (Verdict::Reached, true));
    let way = out.accepted.as_ref().expect("a way accepted");
    assert_eq!(way.decided.line(), Some(16));
    assert_eq!(
        way.decided.to_string(),
        "accepted at line 16 of the ruleset (`iifname \"private\" oifname \"uplink\" accept` # \
         firewall.routes, private to uplink)"
    );
    assert!(way.assumed.is_empty() && out.refused.is_none(), "{out:?}");
    assert!(
        way.packet.contains("in on private, out on uplink"),
        "{}",
        way.packet
    );

    let closed = &found[1];
    assert_eq!(
        (closed.verdict, closed.certain),
        (Verdict::Unreached, false)
    );
    assert!(closed.accepted.is_none(), "{closed:?}");
    assert_eq!(
        closed.refused.as_ref().map(|way| way.decided.to_string()),
        Some("dropped by the policy of the chain forward of the table atomos".to_owned())
    );
}

/// Verifies: REQ-FIREWALL-218, REQ-FIREWALL-176. Technique: equivalence
/// classes, a crossing a redirect turns to the machine and one beside it.
/// Oracle: specification (netfilter: a redirect on the prerouting hook
/// addresses the packet to the machine before the routing decision, so it
/// never crosses).
#[test]
fn a_crossing_a_redirect_turns_to_the_machine_is_unreached() {
    let text = screened_router(EXEMPT, &[OUT]).replace(
        "\tchain forward {",
        "\tchain redirection {\n\
         \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
         \t\tiifname \"private\" udp dport 53 redirect\n\
         \t}\n\
         \tchain forward {",
    );
    let found = answered_by(
        &text,
        &[
            question("private", across("uplink"), Carrying::Udp(53)),
            question("private", across("uplink"), Carrying::Udp(443)),
        ],
    );
    assert_eq!(found[0].verdict, Verdict::Unreached, "{:?}", found[0]);
    assert!(found[0].accepted.is_none(), "{:?}", found[0]);
    assert_eq!(found[1].verdict, Verdict::Reached, "{:?}", found[1]);
}

/// Verifies: REQ-FIREWALL-218. Technique: equivalence classes, the way in
/// exempt from the feeds' screen, the way in behind it, and behind an
/// allow-list. Oracle: specification (a set filled at run time may hold
/// anything: behind the screen, the way in is reached in one state and
/// dropped in another, and open to a sender the screen lists not; behind
/// an allow-list, to none).
#[test]
fn a_way_in_behind_a_set_filled_at_run_time_depends_on_it() {
    let ssh = || question("private", machine(), Carrying::Tcp(22));
    let exempt = &answered_by(&screened_router(EXEMPT, &[OUT]), &[ssh()])[0];
    assert_eq!((exempt.verdict, exempt.certain), (Verdict::Reached, true));
    assert_eq!(
        exempt
            .accepted
            .as_ref()
            .map(|way| way.decided.by.to_string()),
        Some("`iifname \"private\" tcp dport 22 accept` # ssh".to_owned())
    );

    let screened = &answered_by(&screened_router("", &[OUT]), &[ssh()])[0];
    assert_eq!(
        (screened.verdict, screened.certain),
        (Verdict::Depends, false)
    );
    let accepted = screened.accepted.as_ref().expect("accepted in some state");
    assert_eq!(
        accepted.assumed,
        vec!["the set blocked, filled at run time, does not hold its ip saddr".to_owned()]
    );
    let refused = screened.refused.as_ref().expect("dropped in another");
    assert_eq!(
        refused.decided.to_string(),
        "dropped at line 9 of the ruleset (`ct state { new, untracked } ip saddr @blocked drop`)"
    );
    assert_eq!(
        refused.assumed,
        vec!["the set blocked, filled at run time, holds its ip saddr".to_owned()]
    );
    // Behind a deny-list, the opening is open to every sender it lists
    // not: accepted with the set empty. Behind an allow-list, to none.
    assert!(exempt.unlisted && screened.unlisted, "{screened:#?}");
    let deny = "ct state { new, untracked } ip saddr @blocked drop";
    let allowing = screened_router("", &[OUT]).replace(
        deny,
        "ct state { new, untracked } ip saddr != @blocked drop",
    );
    let allowed = &answered_by(&allowing, &[ssh()])[0];
    assert_eq!(
        (allowed.verdict, allowed.certain, allowed.unlisted),
        (Verdict::Depends, false, false)
    );
}

/// Verifies: REQ-FIREWALL-218. Technique: partition, the machine's address
/// on the interface a conversation arrives on and its address on another,
/// with the rule the firewall module writes for it. Oracle: specification
/// (`fib daddr . iif` answers local for the first alone, so the second is
/// dropped before every opening).
#[test]
fn the_machine_s_address_on_another_interface_is_told_apart() {
    let text = screened_router(EXEMPT, &[OUT]).replace(
        "\t\tiif \"lo\" accept\n",
        "\t\tiif \"lo\" accept\n\t\tfib daddr . iif type != { local, broadcast, multicast } drop\n",
    );
    let at = |elsewhere| {
        question(
            "private",
            Toward::Machine {
                address: Some(Interval::of(0xc0a8_0a01)),
                elsewhere,
            },
            Carrying::Tcp(22),
        )
    };
    let found = answered_by(&text, &[at(false), at(true)]);
    assert_eq!(found[0].verdict, Verdict::Reached);
    assert_eq!(found[1].verdict, Verdict::Unreached);
    assert_eq!(
        found[1].refused.as_ref().map(|way| way.decided.to_string()),
        Some(
            "dropped at line 7 of the ruleset (`fib daddr . iif type != { local, broadcast, \
             multicast } drop`)"
                .to_owned()
        )
    );
}

/// Verifies: REQ-FIREWALL-218. Technique: boundary, an opening narrowed to
/// one host of the subnet asked of, behind the feeds' screen and in a chain
/// with none. Oracle: specification (that host is accepted -- for certain
/// where no set filled at run time stands before it -- and the rest never).
#[test]
fn an_opening_narrowed_to_one_host_is_reached_partly() {
    let console_out = "iifname \"private\" ip saddr 192.168.10.5 oifname \"uplink\" tcp dport 8080 \
                       accept";
    let found = answered_by(
        &screened_router(EXEMPT, &[console_out]),
        &[
            question("private", machine(), Carrying::Tcp(8080)),
            question("private", across("uplink"), Carrying::Tcp(8080)),
        ],
    );
    let console = &found[0];
    assert_eq!((console.verdict, console.certain), (Verdict::Partly, false));
    let accepted = console.accepted.as_ref().expect("the console's host");
    assert!(
        accepted.packet.starts_with("tcp from 192.168.10.5 "),
        "{}",
        accepted.packet
    );
    assert_eq!(accepted.decided.line(), Some(11));
    assert_eq!(
        accepted.assumed,
        vec!["the set blocked, filled at run time, does not hold its ip saddr".to_owned()]
    );
    let refused = console.refused.as_ref().expect("every other host");
    assert_eq!(refused.decided.fate, "dropped");
    assert_eq!(refused.decided.line(), None);

    let crossing = &found[1];
    assert_eq!(
        (crossing.verdict, crossing.certain),
        (Verdict::Partly, true)
    );
    let accepted = crossing.accepted.as_ref().expect("the console's host");
    assert!(accepted.assumed.is_empty(), "{accepted:?}");
    assert_eq!(accepted.decided.line(), Some(16));
}

/// Verifies: REQ-FIREWALL-218. Technique: equivalence classes, what a
/// question carries: a datagram, an echo and the ordinary traffic of
/// Q-255, to the machine and across it. Oracle: specification (the input
/// chain opens TCP alone; the route carries everything).
#[test]
fn what_a_question_carries_is_asked_each_of_its_protocols() {
    let text = screened_router(EXEMPT, &[OUT]);
    let found = answered_by(
        &text,
        &[
            question("private", machine(), Carrying::Udp(53)),
            question("private", machine(), Carrying::Echo),
            question("private", across("uplink"), Carrying::Ordinary),
            question("private", across("uplink"), Carrying::Echo),
            Question {
                toward: Toward::Machine {
                    address: None,
                    elsewhere: false,
                },
                ..question("private", machine(), Carrying::Tcp(22))
            },
            Question {
                toward: Toward::Across {
                    interfaces: vec!["uplink".to_owned()],
                    destinations: Some(vec![Interval::of(0x0808_0808)]),
                },
                ..question("private", machine(), Carrying::Udp(53))
            },
        ],
    );
    let verdicts: Vec<Verdict> = found.iter().map(|answer| answer.verdict).collect();
    assert_eq!(
        verdicts,
        [
            Verdict::Unreached,
            Verdict::Unreached,
            Verdict::Reached,
            Verdict::Reached,
            Verdict::Reached,
            Verdict::Reached,
        ]
    );
    assert!(
        found[5]
            .accepted
            .as_ref()
            .is_some_and(|way| way.packet.contains("udp from 192.168.10.")
                && way.packet.contains("to 8.8.8.8 port 53")),
        "{:?}",
        found[5]
    );
}

/// Verifies: REQ-FIREWALL-218. Technique: boundary, a question of no packet
/// at all -- no source left -- and a ruleset the kernel would merge.
/// Oracle: specification (nothing asked is nothing accepted; what is not
/// the whole ruleset is not answered).
#[test]
fn nothing_asked_is_unreached_and_a_merged_ruleset_is_not_answered() {
    let empty = &answered_by(
        &screened_router(EXEMPT, &[OUT]),
        &[Question {
            sources: Vec::new(),
            ..question("private", machine(), Carrying::Tcp(22))
        }],
    )[0];
    assert_eq!(
        (
            empty.verdict,
            empty.certain,
            &empty.accepted,
            &empty.refused
        ),
        (Verdict::Unreached, false, &None, &None)
    );

    let merged = screened_router(EXEMPT, &[OUT]).replacen("flush ruleset\n", "", 1);
    let ruleset = rules::read(&merged).expect("it reads");
    let refused = answers(&ruleset, &[], &[]).expect_err("not the whole ruleset");
    assert!(
        matches!(&refused, Unmodelled::Construct { line: 1, what } if what.contains("flush ruleset")),
        "{refused:?}"
    );
}

/// Verifies: REQ-FIREWALL-218. Technique: boundary, a crossing no rule
/// accepts in a chain whose policy accepts. Oracle: specification (what no
/// rule decides meets its chain's policy).
#[test]
fn what_no_rule_decides_is_accepted_through_the_policies() {
    let open = "flush ruleset\ntable inet atomos {\n\tchain forward {\n\t\ttype filter hook \
                forward priority filter; policy accept;\n\t}\n}\n";
    let found = &answered_by(
        open,
        &[question("private", across("uplink"), Carrying::Tcp(443))],
    )[0];
    assert_eq!(found.verdict, Verdict::Reached);
    let way = found.accepted.as_ref().expect("accepted");
    assert_eq!(
        (
            way.decided.line(),
            way.decided.to_string(),
            way.decided.by.to_string()
        ),
        (
            None,
            "accepted through every chain's policy".to_owned(),
            "every chain's policy".to_owned()
        )
    );
}

/// Verifies: REQ-FIREWALL-218. Technique: equivalence classes, every
/// verdict's word. Oracle: specification (the words `atomos diff` says).
#[test]
fn every_verdict_has_its_word() {
    let words: Vec<&str> = [
        Verdict::Unreached,
        Verdict::Partly,
        Verdict::Depends,
        Verdict::Reached,
    ]
    .iter()
    .map(|verdict| verdict.word())
    .collect();
    assert_eq!(words, ["unreached", "partly", "depends", "reached"]);
}

/// A prefix of `length` bits of `private`'s subnet, at `offset` within it.
fn within_private(offset: u8, length: u32) -> Interval {
    let size = 1_u128 << (32 - length);
    let first = 0xc0a8_0a00 + (u128::from(offset) / size) * size;
    Interval {
        first,
        last: first + size - 1,
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FIREWALL-218. Technique: property (metamorphic), a
    /// question narrowed to a part of its sources, asked of rulesets with
    /// and without the screen and the forward rule, of every kind the
    /// module asks -- to the machine's address on the interface it arrives
    /// on or on another, across it to any host or to some, a TCP connection
    /// or a UDP datagram to a port the rules name or do not, an echo, or
    /// any of them. Oracle: invariant (a narrower class never answers
    /// wider: what none of the whole reaches none of a part reaches, what
    /// all of the whole reaches every part reaches, and a packet of a part
    /// reached for certain, or from a sender no set lists, is one of the
    /// whole; what is reached for certain is reached by an unlisted sender;
    /// questions asked together are answered as each alone).
    #[test]
    fn a_narrower_question_never_answers_wider(
        exempt in any::<bool>(),
        forwards in any::<bool>(),
        port in prop::sample::select(vec![22_u16, 443, 8080, 9]),
        carried in 0_u8..4,
        offset in any::<u8>(),
        length in 24_u32..=32,
        toward_kind in 0_u8..4,
    ) {
        let text = screened_router(if exempt { EXEMPT } else { "" }, if forwards { &[OUT] } else { &[] });
        let toward = match toward_kind {
            0 => machine(),
            1 => Toward::Machine { address: Some(Interval::of(0xc0a8_0a01)), elsewhere: true },
            2 => across("uplink"),
            _ => Toward::Across {
                interfaces: vec!["uplink".to_owned()],
                destinations: Some(vec![Interval { first: 0xcb00_7100, last: 0xcb00_71ff }]),
            },
        };
        let carrying = match carried {
            0 => Carrying::Tcp(port),
            1 => Carrying::Udp(port),
            2 => Carrying::Echo,
            _ => Carrying::Ordinary,
        };
        let whole = question("private", toward, carrying);
        let part = Question { sources: vec![within_private(offset, length)], ..whole.clone() };
        // And one arriving on another interface, asked in the same hull.
        let elsewhere = Question { arriving_on: vec!["uplink".to_owned()], ..whole.clone() };
        let asked = [whole, part, elsewhere];
        let found = answered_by(&text, &asked);
        // Asked together, as one class cut to each, or each alone: the same.
        for (question, together) in asked.iter().zip(&found) {
            let alone = &answered_by(&text, std::slice::from_ref(question))[0];
            prop_assert_eq!(
                (alone.verdict, alone.certain, alone.unlisted),
                (together.verdict, together.certain, together.unlisted)
            );
        }
        let (whole, part) = (&found[0], &found[1]);
        if whole.verdict == Verdict::Unreached {
            prop_assert_eq!(part.verdict, Verdict::Unreached);
        }
        if whole.verdict == Verdict::Reached {
            prop_assert_eq!(part.verdict, Verdict::Reached);
        }
        if part.certain {
            prop_assert!(whole.certain);
        }
        if part.unlisted {
            prop_assert!(whole.unlisted);
        }
        for answer in [whole, part] {
            prop_assert!(!answer.certain || answer.unlisted, "{:#?}", answer);
        }
    }
}
