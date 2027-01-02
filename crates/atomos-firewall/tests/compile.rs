// SPDX-License-Identifier: Apache-2.0

//! The compile held to nft's own: the ruleset of `atomos-netlink`'s
//! `data/nft-netlink/constructs.nft` -- a rule of every construct the
//! firewall module writes -- read into its value by the ruleset's reader,
//! compiled, and each rule's expressions compared with nft 1.1.3's compile
//! of the text (`constructs.netlink`, `nft --debug=netlink` on a VM; how it
//! was made is said in `atomos-netlink`'s `tests/nft_netlink.rs`).
//!
//! Where the fixture's text is one the reader takes otherwise, the text
//! nft compiles alike is read in its place ([`constructs::READ_AS`]);
//! where the value has no construct of the text's, the rule compiles
//! otherwise, and each such is named with why ([`OTHERWISE`]) and held to
//! compile otherwise, so that the list stays true.

use std::collections::BTreeMap;

use atomos_error::said;
use atomos_firewall::compile::{Machine, Refusal, compile};
use atomos_netlink::nftables::expressions::{Limit, Unit};
use atomos_netlink::nftables::rules::{Named, Object, Timeouts};
use atomos_ruleset::rules::{self, Field, Match, Sized, Term, Values};

use constructs::fixture;

#[path = "common/constructs.rs"]
mod constructs;

const PASSWD: &str = "root:x:0:0::/root:/bin/sh\natomos-node:x:991:991::/:/usr/sbin/nologin\n";

/// The rules of the fixture, by their numbers in it from one, whose value
/// the compile makes otherwise than nft makes the text, and why: the
/// value has no construct of the text's.
const OTHERWISE: &[(usize, &str)] = &[
    (
        2,
        "`iif lo`: the value names an interface by its name alone, and reads \
         `iif` as `iifname`",
    ),
    (
        28,
        "`ct state established,related`: the value holds several states as \
         one set, shown in braces, which nft compiles as a set of the rule's \
         own; the fixture's list without braces nft compiles as a mask",
    ),
    (37, "`iif lo`, as rule 2"),
];

fn machine(entries: Option<u64>) -> Machine<'static> {
    Machine {
        passwd: PASSWD,
        entries,
    }
}

/// Verifies: REQ-FIREWALL-206. Technique: scenario, a rule of every
/// construct. Oracle: nft 1.1.3's compile of the same text
/// (`constructs.netlink`).
/// The value of every construct compiles to the expressions nft compiles
/// its text to, register for register; those [`OTHERWISE`] names compile
/// otherwise, each as it says.
#[test]
fn the_value_of_every_construct_compiles_as_nft_compiles_its_text() {
    let compiled = compile(&constructs::value(), &machine(None)).expect("compiled");
    let printed = fixture("constructs.netlink");
    let kept: Vec<String> = printed
        .split("inet atomos ")
        .filter(|rule| !rule.is_empty())
        .map(|rule| format!("inet atomos {}", rule.trim_end()))
        .collect();
    let ours: Vec<String> = compiled
        .rules
        .iter()
        .map(|rule| format!("inet atomos {rule}"))
        .collect();
    assert_eq!(kept.len(), 57, "the fixture's rules");
    assert_eq!(ours.len(), kept.len(), "the value's rules");
    let otherwise: BTreeMap<usize, &str> = OTHERWISE.iter().copied().collect();
    let mut differing = Vec::new();
    for (index, (ours, kept)) in ours.iter().zip(&kept).enumerate() {
        let number = index + 1;
        match otherwise.get(&number) {
            Some(why) => assert_ne!(ours, kept, "rule {number} is said to differ: {why}"),
            None if ours != kept => differing.push(format!("rule {number}:\n{ours}\nnft:\n{kept}")),
            None => {}
        }
    }
    assert!(differing.is_empty(), "{}", differing.join("\n\n"));
}

/// Verifies: REQ-FIREWALL-206. Technique: scenario. Oracle: the fixture's
/// text, as nft declares it.
/// The value's chains, objects and sets are the kernel's as the fixture
/// declares them: eight chains of their hooks and priorities; a counter,
/// two limits -- of packets with nft's burst, of bytes with the one given
/// -- and two timeout policies of IPv4; ten sets, the constant ones with
/// their elements.
#[test]
fn the_value_s_chains_objects_and_sets_are_declared_as_nft_declares_them() {
    let compiled = compile(&constructs::value(), &machine(None)).expect("compiled");
    assert_eq!(compiled.table.name, "atomos");
    let chains: Vec<(String, Option<i32>)> = compiled
        .chains
        .iter()
        .map(|chain| (chain.name.clone(), chain.base.map(|base| base.priority)))
        .collect();
    assert_eq!(
        chains,
        [
            ("boundary", -500),
            ("fragments", -450),
            ("early", -300),
            ("early_output", -300),
            ("input", 0),
            ("forward", 0),
            ("output", 0),
            ("translation", 100),
        ]
        .map(|(name, priority)| (name.to_owned(), Some(priority)))
    );
    let named = |name: &str, object| Named {
        name: name.to_owned(),
        object,
    };
    assert_eq!(
        compiled.objects,
        [
            named("clear.unbound", Object::Counter),
            named(
                "handshakes.home.tcp80",
                Object::Limit(Limit {
                    rate: 68,
                    unit: Unit::Second,
                    burst: 5,
                    bytes: false,
                    over: true,
                }),
            ),
            named(
                "carried.lab",
                Object::Limit(Limit {
                    rate: 1_280_000,
                    unit: Unit::Second,
                    burst: 131_072,
                    bytes: true,
                    over: true,
                }),
            ),
            named(
                "translated",
                Object::Timeouts(Timeouts {
                    family: 2,
                    protocol: 6,
                    policy: BTreeMap::from([(3, 7_440)]),
                }),
            ),
            named(
                "translated.udp",
                Object::Timeouts(Timeouts {
                    family: 2,
                    protocol: 17,
                    policy: BTreeMap::from([(1, 30), (2, 180)]),
                }),
            ),
        ]
    );
    let sets: Vec<(&str, usize)> = compiled
        .sets
        .iter()
        .map(|(set, elements)| (set.name.as_str(), elements.len()))
        .collect();
    // An interval set holds each range as its start and the end past it,
    // the end of the last range of all the key's numbers none.
    assert_eq!(
        sets,
        [
            ("ssh.admin", 0),
            ("served.dhcp.private", 0),
            ("ssh.admin.6", 0),
            ("atomos_concurrent", 0),
            ("network.private.peer_attempts", 0),
            ("bogons", 7),
            ("bogons.6", 3),
            ("ipv6.links", 1),
            ("blocked.feodo", 0),
            ("own.external", 0),
        ]
    );
}

/// Verifies: REQ-FIREWALL-206. Technique: partition. Oracle:
/// specification (`atomos_ruleset::rules::threshold`).
/// A limit sized by the connection table takes the threshold of the table
/// in force where its size is known, and keeps the build's where not.
#[test]
fn a_sized_limit_takes_the_threshold_of_the_table_in_force() {
    let mut table = constructs::value();
    table.limits[0].sized = Some(Sized { openings: 2 });
    let rate = |entries| {
        let compiled = compile(&table, &machine(entries)).expect("compiled");
        match &compiled.objects[1].object {
            Object::Limit(limit) => limit.rate,
            other => panic!("not a limit: {other:?}"),
        }
    };
    assert_eq!(rate(None), 68);
    assert_eq!(rate(Some(1_048_576)), rules::threshold(1_048_576, 2));
    assert_eq!(rate(Some(1_048_576)), 273);
}

/// Verifies: REQ-FIREWALL-206. Technique: partition. Oracle:
/// specification.
/// An account `meta skuid` names is the number the image's passwd gives
/// it; one the image does not have refuses the compile, with the rule's
/// chain and line.
#[test]
fn an_account_the_image_does_not_have_refuses_the_compile() {
    let table = constructs::value();
    let refused = compile(
        &table,
        &Machine {
            passwd: "atomos-node:x:991:991::/:/usr/sbin/nologin\n",
            entries: None,
        },
    );
    assert!(
        matches!(&refused, Err(Refusal::Account { chain, account, .. }) if chain == "output" && account == "root"),
        "{refused:?}"
    );
    assert!(
        refused
            .expect_err("refused")
            .to_string()
            .contains("account \"root\"")
    );
}

/// Verifies: REQ-FIREWALL-206. Technique: boundary. Oracle:
/// specification.
/// A rule whose interfaces' names are none -- a set of its own that would
/// match no packet, or, negated, every one -- refuses the compile with its
/// chain and line, never sent as an empty set.
#[test]
fn an_interface_of_no_name_refuses_the_compile_at_its_rule() {
    let mut table = constructs::value();
    let mut emptied = None;
    'rules: for chain in &mut table.chains {
        for rule in &mut chain.rules {
            for term in &mut rule.terms {
                if let Term::Match(Match::Field {
                    field: Field::InputInterface,
                    values: Values::Names(names),
                    ..
                }) = term
                {
                    names.clear();
                    emptied = Some((chain.name.clone(), rule.line));
                    break 'rules;
                }
            }
        }
    }
    let (chain, line) = emptied.expect("a rule of an input interface");
    assert_eq!(
        compile(&table, &machine(None)),
        Err(Refusal::Unsupported {
            chain,
            line,
            what: "iifname of no name".to_owned(),
        })
    );
}

/// Verifies: REQ-FIREWALL-206. Technique: scenario, the scan service's
/// browse (decision 0224), which the module writes where a machine runs
/// the service. Oracle: nft 1.1.3's compile of the same text
/// (`tests/fixtures/nft-netlink/browse.netlink`, `nft --debug=netlink -f
/// tests/fixtures/nft-netlink/browse.nft` on a VM in a network namespace of its own;
/// the account `root` in place of the service's, which the VM has not).
/// A set of an address and a port is filled and looked up with the port in
/// the register after the address's: the fourth word's for IPv4, the
/// second register for IPv6; each rule as nft compiles it.
#[test]
fn the_browse_s_pairs_compile_as_nft_compiles_them() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/nft-netlink/browse.nft"
    ))
    .expect("the fixture");
    let oracle = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/nft-netlink/browse.netlink"
    ))
    .expect("the oracle");
    let ruleset =
        rules::read(&text).unwrap_or_else(|error| panic!("the fixture: {}", said(&error)));
    let table = ruleset.tables.into_iter().next().expect("its table");
    let compiled = compile(&table, &machine(None)).expect("compiled");
    let kept: Vec<String> = oracle
        .split("inet atomos ")
        .filter(|rule| !rule.is_empty())
        .map(|rule| format!("inet atomos {}", rule.trim_end()))
        .collect();
    let ours: Vec<String> = compiled
        .rules
        .iter()
        .map(|rule| format!("inet atomos {rule}"))
        .collect();
    assert_eq!(kept.len(), 4);
    assert_eq!(ours, kept);
    let sets: Vec<(&str, Option<u64>)> = compiled
        .sets
        .iter()
        .map(|(set, _)| {
            (
                set.name.as_str(),
                set.timeout
                    .map(|timeout| u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)),
            )
        })
        .collect();
    assert_eq!(
        sets,
        [("scans.asked", Some(1_500)), ("scans.asked.6", Some(1_500))]
    );
}
