// SPDX-License-Identifier: Apache-2.0

//! V1, V2 and V6 held to a small router's ruleset and to its mutants: each
//! mutant that cuts the administrators off, opens a network to another,
//! closes a crossing or lets IPv6 in where the plan does not is refuted
//! with one finding for its root cause, the rule that decided and what the
//! path assumed; the ruleset itself is proved.

use atomos_ruleset::evaluation::Included;
use atomos_ruleset::proof::{
    Carried, Crossing, Error, Essential, Finding, Intent, Ipv6, Property, Proven, WayIn, Withheld,
    prove,
};
use atomos_ruleset::rules::{self, Interval, protocols};

/// The exemption of the administrators' way in from the feeds' screen.
const EXEMPT: &str = "iifname . meta l4proto . th dport != { \"private\" . tcp . 22 } ";

/// A router's ruleset: the feeds' screen at line 13 with `screen` before
/// its set, the forward chain's policy `policy` and its rules `forward`
/// from line 20; after them the IPv6 boundary, the set of the links IPv6
/// is taken on, which the ruleset gives no element, and a chain before
/// the connection tracker that drops IPv6 on every other.
fn router(screen: &str, policy: &str, forward: &[&str]) -> String {
    let forward: String = forward
        .iter()
        .flat_map(|rule| ["\t\t", *rule, "\n"])
        .collect();
    format!(
        "flush ruleset\ntable inet atomos {{\n\
         \tset blocked {{ type ipv4_addr; flags interval; }}\n\
         \tchain early {{\n\
         \t\ttype filter hook prerouting priority raw; policy accept;\n\
         \t\tfib saddr . mark . iif oif missing drop\n\
         \t}}\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy drop;\n\
         \t\tiif \"lo\" accept\n\
         \t\tct state established,related accept\n\
         \t\tct state invalid drop\n\
         \t\tct state {{ new, untracked }} {screen}ip saddr @blocked drop\n\
         \t\tiifname \"private\" tcp dport 22 accept # ssh\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy {policy};\n\
         \t\tct state established,related accept\n\
         \t\tct state invalid drop\n\
         {forward}\
         \t}}\n\
         \tset ipv6.links {{\n\
         \t\ttype ifname\n\
         \t\tflags constant\n\
         \t}}\n\
         \tchain boundary {{\n\
         \t\ttype filter hook prerouting priority -500; policy accept;\n\
         \t\t{BOUNDARY}\n\
         \t}}\n\
         }}\n"
    )
}

/// The rule of the IPv6 boundary.
const BOUNDARY: &str = "meta nfproto ipv6 iifname != @ipv6.links counter drop";

/// The set of the links IPv6 is taken on, as the router declares it: no
/// program adds to it, the kernel holding it to its elements, none.
const EMPTY_LINKS: &str = "\tset ipv6.links {\n\t\ttype ifname\n\t\tflags constant\n\t}\n";

/// The same set, changed at run time.
const CHANGED_LINKS: &str = "\tset ipv6.links {\n\t\ttype ifname\n\t}\n";

/// The set of the links IPv6 is taken on, constant, with `elements`.
fn links(elements: &str) -> String {
    format!(
        "\tset ipv6.links {{\n\t\ttype ifname\n\t\tflags constant\n\t\telements = {{ {elements} }}\n\t}}\n"
    )
}

/// The forward rule of the one crossing the intent permits.
const OUT: &str = "iifname \"private\" oifname \"uplink\" accept";

fn prefix(first: u128, length: u32) -> Interval {
    Interval {
        first,
        last: first | (u128::from(u32::MAX) >> length),
    }
}

/// The plan: private, uplink and guests; private to uplink, everything;
/// ssh on private from its network to the machine's address there.
fn intent(crossings: Vec<Crossing>) -> Intent {
    Intent {
        interfaces: vec![
            "private".to_owned(),
            "uplink".to_owned(),
            "guests".to_owned(),
        ],
        crossings,
        ways_in: vec![WayIn {
            interface: "private".to_owned(),
            protocol: protocols::TCP,
            port: 22,
            sources: vec![prefix(0xc0a8_0a00, 24)],
            destination: Some(Interval::of(0xc0a8_0a01)),
            answered_by: Some("root".to_owned()),
            because: "ssh on private".to_owned(),
        }],
        ipv6: Ipv6 {
            interfaces: Vec::new(),
            joined: false,
            links: Some("ipv6.links".to_owned()),
            essentials: vec![Essential {
                types: vec![135, 136],
                hop_limit: 255,
                link_local_source: false,
            }],
        },
    }
}

fn crossing(from: &str, to: &str, carried: Carried) -> Crossing {
    Crossing {
        from: from.to_owned(),
        to: to.to_owned(),
        carried,
        sources: None,
        destinations: None,
        withheld: Vec::new(),
        because: format!("the route from {from} to {to}"),
    }
}

fn out() -> Vec<Crossing> {
    vec![crossing("private", "uplink", Carried::Everything)]
}

/// The proof of `text` against `intent`.
fn proved(text: &str, intent: &Intent) -> Result<Proven, Error> {
    let ruleset =
        rules::read(text).unwrap_or_else(|error| panic!("{}\n{text}", atomos_error::said(&error)));
    prove(&ruleset, &[] as &[(&str, Included<'_>)], intent, &[])
}

/// The findings of `text` against `intent`, which must refute it.
fn findings(text: &str, intent: &Intent) -> Vec<Finding> {
    match proved(text, intent) {
        Err(Error::Refuted(findings)) => findings,
        other => panic!("{other:?}\n{text}"),
    }
}

/// Verifies: REQ-FIREWALL-3, REQ-FIREWALL-4. Technique: scenario, the
/// router as written. Oracle: specification (the plan's crossings and its
/// way in).
#[test]
fn the_router_as_written_is_proved() {
    let intent = intent(out());
    let proven = proved(&router(EXEMPT, "drop", &[OUT]), &intent).expect("proved");
    assert_eq!((proven.pairs, proven.ways_in), (1, 1));
    // IPv6 off on each of the plan's three interfaces and every other.
    assert_eq!(proven.ipv6_off, 4);
    assert!(proven.classes > 0);
    // Where the plan does not fix the machine's address there, a packet to
    // any of its addresses on the network.
    let mut unfixed = intent;
    unfixed.ways_in[0].destination = None;
    proved(&router(EXEMPT, "drop", &[OUT]), &unfixed).expect("proved");
}

/// Verifies: REQ-FIREWALL-4, REQ-FIREWALL-5. Technique: mutation, the
/// exemption of the way in from the feeds' screen dropped. Oracle:
/// specification (V2: no set filled at run time may cut the
/// administrators off).
#[test]
fn a_feed_that_may_cut_the_administrators_off_is_refuted_once() {
    let found = findings(&router("", "drop", &[OUT]), &intent(out()));
    assert_eq!(found.len(), 1, "{found:?}");
    let finding = &found[0];
    assert_eq!(finding.property, Property::WayIn);
    assert_eq!(
        finding.what,
        "its first packet of ssh on private is not accepted"
    );
    assert_eq!(
        finding.decided,
        "dropped at line 13 of the ruleset (`ct state { new, untracked } ip saddr @blocked drop`)"
    );
    assert_eq!(
        finding.assumed,
        vec!["the set blocked, filled at run time, holds its ip saddr".to_owned()]
    );
    assert!(
        finding.packet.starts_with("tcp from 192.168.10."),
        "{}",
        finding.packet
    );
    assert!(
        finding
            .packet
            .contains("to 192.168.10.1 port 22 (new, flags syn), in on private"),
        "{}",
        finding.packet
    );
    let said = Error::Refuted(found.clone()).to_string();
    assert_eq!(
        said,
        format!(
            "the ruleset breaks 1 of the plan's properties:\nV2, the administrators' way in: its \
             first packet of ssh on private is not accepted -- {}, dropped at line 13 of the \
             ruleset (`ct state {{ new, untracked }} ip saddr @blocked drop`), when the set \
             blocked, filled at run time, holds its ip saddr",
            finding.packet
        )
    );
}

/// Verifies: REQ-FIREWALL-4. Technique: mutation, the way in's own rule
/// dropped, then made a SYN proxy's. Oracle: specification (V2).
#[test]
fn a_way_in_the_ruleset_closes_or_proxies_is_refuted_with_its_place() {
    let closed = router(EXEMPT, "drop", &[OUT]).replace(
        "\t\tiifname \"private\" tcp dport 22 accept # ssh\n",
        "\t\tiifname \"private\" tcp dport 2222 accept # ssh\n",
    );
    let found = findings(&closed, &intent(out()));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].decided,
        "dropped by the policy of the chain input of the table atomos"
    );
    // The way in is exempt from the feeds' screen: nothing was assumed.
    assert_eq!(found[0].assumed, Vec::<String>::new());
    let proxied = router(EXEMPT, "drop", &[OUT]).replace(
        "\t\tiifname \"private\" tcp dport 22 accept # ssh\n",
        "\t\tiifname \"private\" tcp dport 22 ct state new synproxy mss 1460 # ssh\n",
    );
    let found = findings(&proxied, &intent(out()));
    assert_eq!(
        found[0].decided,
        "taken by the SYN proxy at line 14 of the ruleset (`iifname \"private\" tcp dport 22 ct \
         state new synproxy mss 1460` # ssh)"
    );
}

/// Verifies: REQ-FIREWALL-3. Technique: mutation, a forward rule added
/// that opens guests to private. Oracle: specification (V1: nothing
/// crosses where no crossing permits it).
#[test]
fn a_network_opened_to_another_is_refuted_once_for_its_pair() {
    let found = findings(
        &router(
            EXEMPT,
            "drop",
            &[OUT, "iifname \"guests\" oifname \"private\" accept"],
        ),
        &intent(out()),
    );
    assert_eq!(found.len(), 1, "{found:?}");
    let finding = &found[0];
    assert_eq!(finding.property, Property::Isolation);
    assert_eq!(
        finding.what,
        "a new conversation from guests to private, which no crossing of the plan permits, is \
         accepted"
    );
    assert_eq!(
        finding.decided,
        "accepted at line 21 of the ruleset (`iifname \"guests\" oifname \"private\" accept`)"
    );
    assert_eq!(finding.assumed, Vec::<String>::new());
    assert_eq!(
        finding.to_string(),
        format!(
            "V1, the isolation matrix: {} -- {}, {}",
            finding.what, finding.packet, finding.decided
        )
    );
    // A crossing the plan permits in part, opened whole: its pieces beyond
    // the part are one finding.
    let mut narrow = out();
    narrow.push(crossing(
        "guests",
        "private",
        Carried::Ports {
            tcp: vec![443],
            udp: Vec::new(),
        },
    ));
    let found = findings(
        &router(
            EXEMPT,
            "drop",
            &[OUT, "iifname \"guests\" oifname \"private\" accept"],
        ),
        &intent(narrow),
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].what,
        "a new conversation from guests to private, which no crossing of the plan permits, is \
         accepted"
    );
}

/// Verifies: REQ-FIREWALL-3. Technique: mutation, the crossing's rule
/// dropped, then shadowed by a drop of a part. Oracle: specification (V1:
/// what a crossing permits is accepted below the limits).
#[test]
fn a_crossing_the_ruleset_never_lets_through_is_refuted() {
    let found = findings(&router(EXEMPT, "drop", &[]), &intent(out()));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].what,
        "a new conversation the route from private to uplink permits is never accepted"
    );
    assert_eq!(
        found[0].decided,
        "dropped by the policy of the chain forward of the table atomos"
    );
    let found = findings(
        &router(
            EXEMPT,
            "drop",
            &[
                "iifname \"private\" oifname \"uplink\" tcp dport 22 drop",
                OUT,
            ],
        ),
        &intent(out()),
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].decided,
        "dropped at line 20 of the ruleset (`iifname \"private\" oifname \"uplink\" tcp dport \
         22 drop`)"
    );
}

/// Verifies: REQ-FIREWALL-3, REQ-FIREWALL-73, REQ-FIREWALL-176,
/// REQ-FIREWALL-232. Technique: mutation, a crossing that withholds a port
/// and the addresses no router forwards, proved where the ruleset drops
/// them or redirects them to the machine and refuted where it lets them
/// through. Oracle: specification (V1: what a crossing carries, less what
/// it withholds, is accepted, and nothing else; a redirect to the machine
/// crosses nothing).
#[test]
fn what_a_crossing_withholds_is_dropped_or_refuted() {
    let withheld = vec![
        Withheld::Ports {
            protocol: protocols::TCP,
            ports: vec![25],
        },
        Withheld::Addresses(vec![prefix(0xa9fe_0000, 16)]),
    ];
    let mut crossings = out();
    crossings[0].withheld = withheld;
    let planned = intent(crossings);
    let port = "iifname \"private\" oifname \"uplink\" tcp dport 25 drop";
    let (from, to) = (
        "ip saddr 169.254.0.0/16 drop",
        "ip daddr 169.254.0.0/16 drop",
    );
    proved(&router(EXEMPT, "drop", &[port, from, to, OUT]), &planned).expect("proved");
    let found = findings(&router(EXEMPT, "drop", &[from, to, OUT]), &planned);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].what,
        "a new conversation from private to uplink, which no crossing of the plan permits, is \
         accepted"
    );
    assert_eq!(
        found[0].decided,
        "accepted at line 22 of the ruleset (`iifname \"private\" oifname \"uplink\" accept`)"
    );
    let found = findings(&router(EXEMPT, "drop", &[port, OUT]), &planned);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].decided,
        "accepted at line 21 of the ruleset (`iifname \"private\" oifname \"uplink\" accept`)"
    );
    // A question to port 53 withheld and turned to the machine by a
    // redirect crosses nothing: the input chain judges it.
    let mut crossings = out();
    crossings[0].withheld = vec![Withheld::Ports {
        protocol: protocols::UDP,
        ports: vec![53],
    }];
    let planned = intent(crossings);
    let redirected = router(EXEMPT, "drop", &[OUT]).replace(
        "\tset ipv6.links {",
        "\tchain redirection {\n\
         \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
         \t\tiifname \"private\" udp dport 53 redirect\n\
         \t}\n\
         \tset ipv6.links {",
    );
    proved(&redirected, &planned).expect("proved");
    let found = findings(&router(EXEMPT, "drop", &[OUT]), &planned);
    assert_eq!(found.len(), 1, "{found:?}");
    // And where the crossing withholds nothing, the redirect keeps what it
    // carries from crossing: never accepted across.
    let found = findings(&redirected, &intent(out()));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].what,
        "a new conversation the route from private to uplink permits is never accepted"
    );
}

/// Verifies: REQ-FIREWALL-3. Technique: equivalence classes, each run-time
/// assumption a finding says: a limit that matches or not, a set that
/// holds or not, what a packet carries; and a policy that lets through. Oracle: specification
/// (V1 under every run-time state).
#[test]
fn a_finding_says_what_its_path_assumed_of_run_time() {
    let every = |forward: &[&str], policy: &str| -> Vec<Finding> {
        findings(&router(EXEMPT, policy, forward), &intent(out()))
    };
    // Four interfaces each way, the loopback aside: 16 pairs, one of them
    // permitted, the 15 others opened by one rule, one root cause.
    let found = every(
        &[
            "limit rate over 10/second drop",
            "ip saddr != @blocked accept",
        ],
        "drop",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].what.starts_with("new conversations from ")
            && found[0]
                .what
                .ends_with(", which no crossing of the plan permits, are accepted"),
        "{}",
        found[0].what
    );
    assert_eq!(
        found[0].what.matches("from ").count(),
        15,
        "{}",
        found[0].what
    );
    assert!(!found[0].what.contains("from private to uplink"));
    for finding in &found {
        assert_eq!(
            finding.assumed,
            vec![
                "the limit of `limit rate over 10/second drop` does not match".to_owned(),
                "the set blocked, filled at run time, does not hold its ip saddr".to_owned(),
            ]
        );
    }
    assert!(found.iter().any(|finding| {
        finding
            .what
            .contains("from an interface the plan does not name to uplink")
    }));
    let found = every(&["ip saddr @blocked limit rate 5/second accept"], "drop");
    assert_eq!(
        found[0].assumed,
        vec![
            "the set blocked, filled at run time, holds its ip saddr".to_owned(),
            "the limit of `ip saddr @blocked limit rate 5/second accept` matches".to_owned(),
        ]
    );
    // What a packet carries is asked both ways: the one where it is the
    // value accepts.
    let found = every(&["@th,64,32 0x1000000 accept"], "drop");
    assert_eq!(
        found[0].assumed,
        vec![
            "what the packet carries is the value `@th,64,32 0x1000000 accept` compares it with"
                .to_owned()
        ]
    );
    let found = every(&["@th,64,32 0x1000000 drop"], "accept");
    assert_eq!(
        found[0].assumed,
        vec![
            "what the packet carries is not the value `@th,64,32 0x1000000 drop` compares it with"
                .to_owned()
        ]
    );
    let found = every(&[], "accept");
    assert_eq!(found[0].decided, "accepted through every chain's policy");
}

/// Verifies: REQ-FIREWALL-3. Technique: equivalence classes, each kind of
/// crossing: ordinary, some ports, some addresses, and one of martians
/// alone. Oracle: specification (Q-255's ordinary crossing; RFC 1122's
/// martians, which no crossing carries).
#[test]
fn each_kind_of_crossing_is_proved_where_the_ruleset_carries_it() {
    let ordinary = vec![crossing("private", "uplink", Carried::Ordinary)];
    proved(
        &router(
            EXEMPT,
            "drop",
            &[
                "iifname \"private\" oifname \"uplink\" meta l4proto { tcp, udp } accept",
                "iifname \"private\" oifname \"uplink\" icmp type echo-request accept",
            ],
        ),
        &intent(ordinary.clone()),
    )
    .expect("an ordinary crossing proved");
    let found = findings(&router(EXEMPT, "drop", &[OUT]), &intent(ordinary));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].what,
        "a new conversation from private to uplink, which no crossing of the plan permits, is \
         accepted"
    );
    let mut some = crossing(
        "private",
        "uplink",
        Carried::Ports {
            tcp: vec![443],
            udp: Vec::new(),
        },
    );
    some.sources = Some(vec![prefix(0xc0a8_0a00, 24)]);
    some.destinations = Some(vec![prefix(0x0a00_0000, 8)]);
    let mut martians = crossing("guests", "uplink", Carried::Everything);
    martians.sources = Some(vec![prefix(0x7f00_0000, 8)]);
    proved(
        &router(
            EXEMPT,
            "drop",
            &[
                "iifname \"private\" oifname \"uplink\" ip saddr 192.168.10.0/24 ip daddr \
                 10.0.0.0/8 tcp dport 443 accept",
                "iifname \"guests\" oifname \"uplink\" ip saddr 127.0.0.0/8 accept",
            ],
        ),
        &intent(vec![some, martians]),
    )
    .expect("ports and addresses proved");
    let mut nowhere = intent(out());
    nowhere.ways_in[0].sources = vec![prefix(0x7f00_0000, 8)];
    // Nothing to prove is no proof.
    let found = findings(&router("", "drop", &[OUT]), &nowhere);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].to_string(),
        "V2, the administrators' way in: ssh on private has no address an administrator may \
         come from but martians and the machine's own -- none of ssh on private, by the plan's \
         addresses"
    );
}

/// Verifies: REQ-FIREWALL-2. Technique: error guessing, a ruleset the
/// evaluation does not model. Oracle: specification (refused, never
/// passed over).
#[test]
fn a_ruleset_the_evaluation_does_not_model_is_not_proved() {
    // Loaded over what the kernel holds, it is not the whole of it.
    let merged = router(EXEMPT, "drop", &[OUT]).replace("flush ruleset\n", "");
    let error = proved(&merged, &intent(out())).expect_err("unmodelled");
    assert_eq!(
        std::error::Error::source(&error).map(ToString::to_string),
        Some(
            "line 1: a ruleset that does not begin with `flush ruleset`, which the kernel merges \
             with the one it holds, which the evaluation does not model"
                .to_owned()
        )
    );
    let text = router(EXEMPT, "drop", &[OUT]).replace(
        "fib saddr . mark . iif oif missing drop",
        "ct state invalid drop",
    );
    let error = proved(&text, &intent(out())).expect_err("unmodelled");
    assert_eq!(error.to_string(), "the ruleset cannot be evaluated");
    assert_eq!(
        std::error::Error::source(&error).map(ToString::to_string),
        Some(
            "line 6: a connection's field read before the connection tracker, which the \
             evaluation does not model"
                .to_owned()
        )
    );
    assert_eq!(Property::Isolation.to_string(), "V1, the isolation matrix");
    assert_eq!(Property::Ipv6.to_string(), "V6, the IPv6 boundary");
}

/// The findings of V6 alone among `found`.
fn ipv6(found: &[Finding]) -> Vec<&Finding> {
    found
        .iter()
        .filter(|finding| finding.property == Property::Ipv6)
        .collect()
}

/// Verifies: REQ-FIREWALL-159. Technique: mutation, the boundary's drop
/// left out, then its comparison turned round. Oracle: specification (V6:
/// on a machine whose plan lets IPv6 be on no link, every IPv6 packet is
/// dropped before the kernel reassembles fragments).
#[test]
fn a_boundary_left_out_or_turned_round_lets_ipv6_in_and_is_refuted() {
    let written = router(EXEMPT, "drop", &[OUT]);
    assert!(written.contains(BOUNDARY), "{written}");
    let every = "an interface the plan does not name, private, uplink, guests";
    for mutant in [
        written.replace(BOUNDARY, ""),
        written.replace(BOUNDARY, &BOUNDARY.replace("!= ", "")),
    ] {
        let found = findings(&mutant, &intent(out()));
        let found = ipv6(&found);
        assert!(!found.is_empty(), "{mutant}");
        // An established IPv6 conversation is accepted in the input chain,
        // one root cause for every interface.
        let accepted = found
            .iter()
            .find(|finding| finding.decided.starts_with("accepted at line 11"))
            .unwrap_or_else(|| panic!("{found:?}"));
        assert_eq!(
            accepted.what,
            format!(
                "IPv6 in on {every}, where the plan does not let it be on, is not dropped before \
                 the kernel reassembles fragments"
            )
        );
        assert!(
            accepted.packet.contains("(established") && accepted.packet.contains("hop limit"),
            "{}",
            accepted.packet
        );
        // What the input chain's policy drops is dropped after the tracker
        // all the same.
        assert!(
            found.iter().any(|finding| finding.decided
                == "dropped by the policy of the chain input of the table atomos"),
            "{found:?}"
        );
    }
}

/// Verifies: REQ-FIREWALL-159. Technique: boundary, the boundary's chain
/// just below the kernel's reassembly of fragments, at it, and above it
/// at raw. Oracle: specification (V6: a fragment from a link IPv6 is off
/// is dropped before the reassembly holds it, Linux
/// `nf_defrag_ipv6`'s priority -400).
#[test]
fn a_boundary_after_the_reassembly_is_refuted_where_it_drops() {
    let written = router(EXEMPT, "drop", &[OUT]);
    let below = "priority -500; policy accept;\n\t\t";
    assert!(written.contains(&format!("{below}{BOUNDARY}")), "{written}");
    proved(
        &written.replace(below, "priority -401; policy accept;\n\t\t"),
        &intent(out()),
    )
    .expect("proved");
    for above in ["-400", "raw"] {
        let mutant = written.replace(below, &format!("priority {above}; policy accept;\n\t\t"));
        let found = findings(&mutant, &intent(out()));
        let found = ipv6(&found);
        // Every place that drops it does so after the reassembly: the
        // boundary itself, and at raw the early chain beside it, which may
        // run first.
        assert!(
            found.iter().all(|finding| finding.what.ends_with(
                "where the plan does not let it be on, is not dropped before the kernel \
                 reassembles fragments"
            )),
            "{above}: {found:?}"
        );
        assert!(
            found
                .iter()
                .any(|finding| finding.decided.contains(BOUNDARY)),
            "{above}: {found:?}"
        );
    }
}

/// Verifies: REQ-FIREWALL-158, REQ-FIREWALL-159. Technique: mutation, a
/// link too many in the set. Oracle: specification (V6: the set holds what
/// the plan lets IPv6 be on and nothing more).
#[test]
fn a_link_too_many_in_the_set_is_refuted_with_that_link_alone() {
    let mutant = router(EXEMPT, "drop", &[OUT]).replace(EMPTY_LINKS, &links("\"guests\""));
    let found = findings(&mutant, &intent(out()));
    let found = ipv6(&found);
    assert!(!found.is_empty(), "{mutant}");
    for finding in &found {
        assert!(
            finding.what.starts_with("IPv6 in on guests, where"),
            "{}",
            finding.what
        );
        // The set is constant: nothing asked of it.
        assert!(
            finding
                .assumed
                .iter()
                .all(|assumed| !assumed.contains("ipv6.links")),
            "{finding:?}"
        );
    }
    // Where the plan lets IPv6 be on guests, the same set is proved.
    let mut permitted = intent(out());
    permitted.ipv6.interfaces = vec!["guests".to_owned()];
    let proven = proved(&mutant, &permitted).expect("proved");
    assert_eq!(proven.ipv6_off, 3);
}

/// Verifies: REQ-FIREWALL-158. Technique: equivalence classes, a set
/// changed at run time on a machine that joins no link then, no writer
/// bounding it; one a link joined at run time may enter; and a constant
/// one where links are joined. Oracle: specification (V6: a set changed at
/// run time is judged by what may be put into it).
#[test]
fn a_set_changed_at_run_time_is_judged_by_what_may_enter_it() {
    let written = router(EXEMPT, "drop", &[OUT]).replace(EMPTY_LINKS, CHANGED_LINKS);
    // Not constant where nothing adds to it: the set may hold any
    // interface, the boundary none.
    let found = findings(&written, &intent(out()));
    let found = ipv6(&found);
    assert!(
        found.iter().all(|finding| finding
            .assumed
            .first()
            .is_some_and(|first| first.starts_with("the set ipv6.links, filled at run time,"))),
        "{found:?}"
    );
    assert!(!found.is_empty(), "{written}");
    // A link the machine joins at run time may enter it: every interface
    // the plan does not name may take IPv6, the plan's own still may not.
    let mut joined = intent(out());
    joined.ipv6.joined = true;
    let proven = proved(&written, &joined).expect("proved");
    assert_eq!(proven.ipv6_off, 3);
    // The same, with an element of the plan's added to the set: refuted.
    let mutant = written.replace(
        CHANGED_LINKS,
        "\tset ipv6.links {\n\t\ttype ifname\n\t\telements = { \"uplink\" }\n\t}\n",
    );
    let found = findings(&mutant, &joined);
    assert!(
        ipv6(&found).iter().all(|finding| finding.what.starts_with(
            "IPv6 in on uplink, where the plan does not let it be on, is not dropped"
        )),
        "{found:?}"
    );
    assert!(!ipv6(&found).is_empty(), "{mutant}");
    // Declared constant where links are joined at run time: no writer could
    // add one, which the plan says one does.
    let error = proved(&router(EXEMPT, "drop", &[OUT]), &joined).expect_err("unmodelled");
    let said = std::error::Error::source(&error).map(ToString::to_string);
    assert!(
        said.as_deref().is_some_and(|said| said.ends_with(
            ": the set ipv6.links, bounded at run time, is declared constant, which the \
             evaluation does not model"
        )),
        "{said:?}"
    );
}

/// Verifies: REQ-FIREWALL-3, REQ-FIREWALL-158. Technique: scenario, IPv6
/// on two of the plan's interfaces, crossing between them by a rule of
/// either family. Oracle: specification (V1: a crossing of the plan is
/// IPv4's alone).
#[test]
fn an_ipv6_conversation_crossing_the_machine_is_refuted_by_v1() {
    let both =
        router(EXEMPT, "drop", &[OUT]).replace(EMPTY_LINKS, &links("\"private\", \"uplink\""));
    let mut permitted = intent(out());
    permitted.ipv6.interfaces = vec!["private".to_owned(), "uplink".to_owned()];
    let found = findings(&both, &permitted);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].property, Property::Isolation);
    assert_eq!(
        found[0].what,
        "a new conversation from private to uplink, which no crossing of the plan permits, is \
         accepted"
    );
    assert!(found[0].packet.contains("hop limit"), "{}", found[0].packet);
    // Held to IPv4, the same crossing is proved.
    let held = both.replace(
        OUT,
        "iifname \"private\" oifname \"uplink\" meta nfproto ipv4 accept",
    );
    proved(&held, &permitted).expect("proved");
}

/// The router with IPv6 on `private`, in the set, its crossing out held to
/// IPv4; `input` added to the input chain after the way in.
fn private_over_ipv6(input: &[&str]) -> String {
    let added: String = input
        .iter()
        .flat_map(|rule| ["\t\t", *rule, "\n"])
        .collect();
    router(
        EXEMPT,
        "drop",
        &["iifname \"private\" oifname \"uplink\" meta nfproto ipv4 accept"],
    )
    .replace(EMPTY_LINKS, &links("\"private\""))
    .replace(
        "\t\tiifname \"private\" tcp dport 22 accept # ssh\n",
        &format!("\t\tiifname \"private\" tcp dport 22 accept # ssh\n{added}"),
    )
}

/// Verifies: REQ-FIREWALL-158. Technique: decision table, over IPv6 on a
/// link IPv6 is on: an essential from the link, the same essential from
/// beyond it, an echo, the way in IPv4 has and a port IPv4 does not open.
/// Oracle: specification (V6: IPv4's default deny over IPv6 too, RFC 4890
/// 4.4's essentials beside it).
#[test]
fn over_ipv6_the_machine_opens_what_it_opens_over_ipv4_and_the_essentials() {
    let mut on = intent(out());
    on.ipv6.interfaces = vec!["private".to_owned()];
    let solicited =
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept";
    let proven = proved(&private_over_ipv6(&[solicited]), &on).expect("proved");
    assert_eq!(proven.ipv6_off, 3);
    for (rule, packet) in [
        (
            "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
            "(untracked, hop limit ",
        ),
        (
            "icmpv6 type echo-request accept",
            " type 128 (new, hop limit",
        ),
        (
            "iifname \"private\" ip6 saddr fe80::/10 tcp dport 8080 accept",
            " port 8080 (new, flags",
        ),
    ] {
        let found = findings(&private_over_ipv6(&[rule]), &on);
        assert_eq!(found.len(), 1, "{rule}: {found:?}");
        assert_eq!(found[0].property, Property::Ipv6);
        assert_eq!(
            found[0].what,
            "a new IPv6 conversation to the machine in on private, which is neither an essential \
             of ICMPv6 from the link nor accepted over IPv4 there, is accepted",
            "{rule}"
        );
        assert!(
            found[0].packet.contains(packet),
            "{rule}: {}",
            found[0].packet
        );
        assert!(
            found[0].decided.contains(rule),
            "{rule}: {}",
            found[0].decided
        );
    }
    // The way in over IPv6 is the way in IPv4 has: accepted, as IPv4 is.
    proved(
        &private_over_ipv6(&["iifname \"private\" ip6 saddr fe80::/10 tcp dport 22 accept"]),
        &on,
    )
    .expect("proved");
}

/// Verifies: REQ-FIREWALL-3, REQ-FIREWALL-159. Technique: mutation, a
/// forward rule added that lets what the tracker leaves untracked cross,
/// on a machine IPv6 is on two links of. Oracle: specification (V1: the
/// neighbours' and listeners' `ICMPv6`, which the kernel's tracker leaves
/// untracked, crosses where no crossing permits it only as a finding).
#[test]
fn untracked_icmpv6_crossing_the_machine_is_refuted_by_v1() {
    let held = "iifname \"private\" oifname \"uplink\" meta nfproto ipv4 accept";
    let both = |forward: &[&str]| {
        router(EXEMPT, "drop", forward).replace(EMPTY_LINKS, &links("\"private\", \"uplink\""))
    };
    let mut permitted = intent(out());
    permitted.ipv6.interfaces = vec!["private".to_owned(), "uplink".to_owned()];
    proved(&both(&[held]), &permitted).expect("proved");
    let found = findings(&both(&[held, "ct state untracked accept"]), &permitted);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].property, Property::Isolation);
    assert!(
        found[0].what.contains("from private to uplink"),
        "{}",
        found[0].what
    );
    assert!(
        found[0].packet.contains("(untracked"),
        "{}",
        found[0].packet
    );
    assert!(
        found[0].decided.contains("ct state untracked accept"),
        "{}",
        found[0].decided
    );
}

/// Verifies: REQ-FIREWALL-158. Technique: decision table, an opening
/// narrowed over IPv4 to a site's sources and over IPv6 to the link's, to
/// none, or to the internet's; and one IPv4 opens to the internet too.
/// Oracle: specification (V6: the same opening over IPv6, with the same
/// narrowing, Q-330, A-6).
#[test]
fn over_ipv6_an_opening_is_narrowed_as_it_is_over_ipv4() {
    let mut on = intent(out());
    on.ipv6.interfaces = vec!["private".to_owned()];
    let narrowed = "iifname \"private\" ip saddr 192.168.10.0/24 tcp dport 8080 accept";
    let linked = "iifname \"private\" ip6 saddr fe80::/10 tcp dport 8080 accept";
    proved(&private_over_ipv6(&[narrowed, linked]), &on).expect("proved");
    for unnarrowed in [
        "iifname \"private\" meta nfproto ipv6 tcp dport 8080 accept",
        "iifname \"private\" ip6 saddr 2001:db8::/32 tcp dport 8080 accept",
    ] {
        let found = findings(&private_over_ipv6(&[narrowed, unnarrowed]), &on);
        assert_eq!(found.len(), 1, "{unnarrowed}: {found:?}");
        assert_eq!(found[0].property, Property::Ipv6);
        assert!(
            found[0].packet.contains(" port 8080 (new"),
            "{unnarrowed}: {}",
            found[0].packet
        );
        assert!(
            found[0].decided.contains(unnarrowed),
            "{}",
            found[0].decided
        );
    }
    proved(
        &private_over_ipv6(&["iifname \"private\" tcp dport 8080 accept"]),
        &on,
    )
    .expect("proved");
}

/// The firewall's rules for SSH on private (decision 0309, amended
/// 2026-12-29 and 2026-12-30): a new connection's address counted, of
/// either family, its guard's bit set past its meter alone; the guard's bit
/// logged and dropped; the refused bit dropped; and an established
/// connection's first packet after its handshake, while its counted bit is
/// clear, marked counted, its client's count taken, and past its ceiling
/// the refused bit set and the packet refused with a reset, of either
/// family.
const GUARDED: [&str; 7] = [
    "iifname \"private\" tcp dport 22 ct state new update @ssh.private.begun { ip saddr limit \
     rate over 68/second burst 1024 packets } ct mark set ct mark | 0x20000000",
    "iifname \"private\" tcp dport 22 ct state new update @ssh.private.6.begun { ip6 saddr and \
     ffff:ffff:ffff:ffff:: limit rate over 68/second burst 1024 packets } ct mark set ct mark | \
     0x20000000",
    "iifname \"private\" tcp dport 22 ct mark & 0x20000000 == 0x20000000 limit rate 10/second \
     burst 20 packets log prefix \"atomos-forged private tcp/22: \" level warn",
    GUARD,
    REFUSED,
    "iifname \"private\" tcp dport 22 meta nfproto ipv4 ct state established ct direction \
     original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | \
     0x40000000 update @ssh.private { ip saddr limit rate over 30/minute burst 5 packets } ct \
     mark set ct mark | 0x80000000 reject with tcp reset",
    "iifname \"private\" tcp dport 22 meta nfproto ipv6 ct state established ct direction \
     original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | \
     0x40000000 update @ssh.private.6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over \
     30/minute burst 5 packets } ct mark set ct mark | 0x80000000 reject with tcp reset",
];

/// The guard's drop of a connection whose mark has its bit set.
const GUARD: &str = "iifname \"private\" tcp dport 22 ct mark & 0x20000000 == 0x20000000 counter \
                     name \"forged.ssh.private\" drop";

/// The drop of a connection whose mark has the refused bit set.
const REFUSED: &str = "iifname \"private\" tcp dport 22 ct mark & 0x80000000 == 0x80000000 drop";

/// The router with [`GUARDED`] before its input chain's answers, and the
/// sets and the counter they name.
fn counted() -> String {
    let set = |name: &str, kind: &str| {
        format!("\tset {name} {{ type {kind}; size 65535; flags dynamic,timeout; timeout 1m; }}\n")
    };
    let rules: String = GUARDED
        .iter()
        .flat_map(|rule| ["\t\t", *rule, "\n"])
        .collect();
    router(EXEMPT, "drop", &[OUT])
        .replace(
            "\tset blocked { type ipv4_addr; flags interval; }\n",
            &format!(
                "\tset blocked {{ type ipv4_addr; flags interval; }}\n{}{}{}{}\
                 \tcounter forged.ssh.private {{ }}\n",
                set("ssh.private", "ipv4_addr"),
                set("ssh.private.6", "ipv6_addr"),
                set("ssh.private.begun", "ipv4_addr"),
                set("ssh.private.6.begun", "ipv6_addr"),
            ),
        )
        .replace(
            "\t\tiif \"lo\" accept\n",
            &format!("\t\tiif \"lo\" accept\n{rules}"),
        )
}

/// The line of `text` that holds `rule` alone.
fn line_of(text: &str, rule: &str) -> usize {
    1 + text
        .lines()
        .position(|line| line.trim() == rule)
        .unwrap_or_else(|| panic!("{rule}\n{text}"))
}

/// Verifies: REQ-FIREWALL-4. Technique: state-transition, the firewall's
/// guard and count of a way in under either load. Oracle: specification (V2
/// below the limits: a bit statements set past a meter going over alone is
/// clear on every connection; above them, the guard drops, the refused bit
/// drops and the ceiling refuses with a reset).
#[test]
fn the_firewall_s_guard_and_count_keep_the_way_in_and_act_above_the_limits_alone() {
    use atomos_ruleset::evaluation::{Evaluation, Fate, Load};
    let text = counted();
    proved(&text, &intent(out())).expect("proved below the limits");
    let ruleset = rules::read(&text).expect("reads");
    let evaluation = Evaluation::new(
        &ruleset,
        &[],
        &[],
        &atomos_ruleset::space::Boundaries::default(),
    )
    .expect("modelled");
    let decided = |load, line: usize, reset: bool| {
        evaluation
            .arriving(&evaluation.space().everything(), load)
            .expect("of its space")
            .iter()
            .any(|outcome| {
                let fate = if reset {
                    matches!(&outcome.fate, Fate::Reset(_))
                } else {
                    matches!(&outcome.fate, Fate::Dropped(_))
                };
                fate && evaluation.decision(outcome).line() == Some(line)
            })
    };
    for (rule, reset) in [(GUARD, false), (REFUSED, false), (GUARDED[5], true)] {
        let line = line_of(&text, rule);
        assert!(decided(Load::Any, line, reset), "{rule}");
        assert!(!decided(Load::Within, line, reset), "{rule}");
    }
}

/// Verifies: REQ-FIREWALL-4. Technique: mutation, the guard's bit set on
/// every new connection, its meter taken away. Oracle: specification (V2:
/// a bit a statement within the limits sets is set where the path sets it,
/// and read so later in the chain).
#[test]
fn the_guard_s_bit_set_without_its_meter_is_refuted() {
    let mutant = counted().replace(
        "update @ssh.private.begun { ip saddr limit rate over 68/second burst 1024 packets } ",
        "",
    );
    assert_ne!(mutant, counted());
    let found = findings(&mutant, &intent(out()));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].property, Property::WayIn);
    assert_eq!(
        found[0].what,
        "its first packet of ssh on private is not accepted"
    );
    assert_eq!(
        found[0].decided,
        format!(
            "dropped at line {} of the ruleset (`{GUARD}`)",
            line_of(&mutant, GUARD)
        )
    );
    assert_eq!(found[0].assumed, Vec::<String>::new());
}

/// Verifies: REQ-FIREWALL-4. Technique: mutation, the refused bit of the
/// connection's mark set before the client's meter rather than past it.
/// Oracle: specification (V2 below the limits: a bit a statement sets
/// unconditionally may be set on a connection that comes back).
#[test]
fn the_refused_bit_set_before_its_meter_is_refuted() {
    let mutant = counted().replacen(
        "0x40000000 update @ssh.private {",
        "0x40000000 ct mark set ct mark | 0x80000000 update @ssh.private {",
        1,
    );
    assert_ne!(mutant, counted());
    let found = findings(&mutant, &intent(out()));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].property, Property::WayIn);
    assert_eq!(
        found[0].what,
        "its first packet of ssh on private is not accepted"
    );
    assert_eq!(
        found[0].decided,
        format!(
            "dropped at line {} of the ruleset (`{REFUSED}`)",
            line_of(&mutant, REFUSED)
        )
    );
    assert_eq!(
        found[0].assumed,
        vec![
            "the connection's mark, as earlier packets left it, has the bit 0x80000000 set"
                .to_owned()
        ]
    );
}
