// SPDX-License-Identifier: Apache-2.0

//! The firewall against the networks it names.

use indoc::indoc;

use super::accepts_on;
use crate::common::refusals::{expect_contradiction, expect_contradiction_on};

/// The project: a network the machine runs, `private`; one it dials,
/// `external`; and the internet's, `wan`.
const PROJECT: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: private
        range: 192.168.10.0/24
        vlan: 170
      - name: external
        internet: none
      - name: wan
        internet: exposed
"};

const LAN_AND_UPLINK: &str = indoc! {"
    networks:
      - network: private
        role: provider
      - network: external
        pppoe:
          username: ISP-user
          password: vault:pppoe-isp
      - network: wan
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
"};

/// Wraps a firewall body in the surrounding blocks. The body is dedented and
/// re-indented here so that a fixture written with `indoc!` and one written as
/// a plain literal end up the same -- getting that right per fixture is how
/// the last three of these tests failed.
fn fw(body: &str) -> String {
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    let common = lines
        .iter()
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    let mut indented = String::new();
    for line in lines {
        indented.push_str("  ");
        indented.push_str(&line[common..]);
        indented.push('\n');
    }
    format!("{LAN_AND_UPLINK}firewall:\n{indented}")
}

/// Verifies: REQ-FIREWALL-59, REQ-FIREWALL-61. Technique: partition. Oracle: specification.
#[test]
fn a_plain_route_is_accepted() {
    accepts_on(
        PROJECT,
        &fw("  routes:\n    - from: private\n      to: external\n"),
    );
}

/// Verifies: REQ-FIREWALL-59. Technique: partition. Oracle: specification.
#[test]
fn a_route_naming_an_undeclared_network_is_refused() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw("  routes:\n    - from: private\n      to: guest\n"),
    );
    assert_eq!(c.primary.field, "firewall.routes.to");
    assert!(c.remedy.contains("private, external"), "{}", c.remedy);
}

/// Verifies: REQ-FIREWALL-60. Technique: partition. Oracle: specification.
#[test]
fn a_route_from_a_network_the_internet_reaches_into_is_refused() {
    // The internet reaches services, never a network (Q-336): a route
    // from `wan`, exposed, would forward what anybody starts there.
    let c = expect_contradiction_on(
        PROJECT,
        &fw("  routes:\n    - from: wan\n      to: private\n"),
    );
    assert_eq!(
        (
            c.primary.field.as_str(),
            c.related[0].file.as_deref(),
            c.related[0].field.as_str()
        ),
        (
            "firewall.routes.from",
            Some("atomos.project.yaml"),
            "networks.internet"
        )
    );
    assert!(
        c.problem.contains("the internet reaches into"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("WireGuard"), "{}", c.remedy);
    // The other way is the ordinary way out.
    accepts_on(
        PROJECT,
        &fw("  routes:\n    - from: private\n      to: wan\n"),
    );
}

/// The project of a router with two ways out: a network it runs, `lan`,
/// fibre the internet reaches into and LTE it is behind.
const TWO_WAYS: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
                        vlan: 170\n  - name: fibre\n    internet: exposed\n  - name: lte\n    \
                        internet: outbound\n";

/// A router that goes out by fibre first and LTE next (Q-272), with `routes`.
fn routed_out_by_two_ways(routes: &str) -> String {
    format!(
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  \
         - network: fibre\n    priority: 1\n  - network: lte\n    priority: 2\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n{routes}"
    )
}

/// Verifies: REQ-FIREWALL-63. Technique: decision-table. Oracle: specification.
#[test]
fn a_route_out_by_one_of_several_ways_out_and_not_the_next_is_refused() {
    // Its traffic leaves by whichever way out is taken: routed to the fibre
    // alone, the network is cut off the moment LTE is (Q-272).
    let c = expect_contradiction_on(
        TWO_WAYS,
        &routed_out_by_two_ways("    - from: lan\n      to: fibre\n"),
    );
    assert_eq!(
        c.problem,
        "a route from \"lan\" to \"fibre\", one of the machine's ways out, and none to \"lte\""
    );
    assert_eq!(
        (c.primary.field.as_str(), c.related[0].field.as_str()),
        ("firewall.routes.to", "networks.name")
    );
    assert!(c.remedy.contains("to each of them alike"), "{}", c.remedy);
    // To each alike; and a route between two networks of its own is no
    // route out, whatever ways out the machine has.
    accepts_on(
        TWO_WAYS,
        &routed_out_by_two_ways(
            "    - from: lan\n      to: fibre\n    - from: lan\n      to: lte\n",
        ),
    );
    let beside = routed_out_by_two_ways("    - from: guests\n      to: lan\n").replace(
        "networks:\n",
        "networks:\n  - network: guests\n    role: provider\n",
    );
    accepts_on(
        &format!("{TWO_WAYS}  - name: guests\n    range: 192.168.20.0/24\n    vlan: 180\n"),
        &beside,
    );
}

/// Verifies: REQ-FIREWALL-61. Technique: partition. Oracle: specification.
#[test]
fn a_route_to_itself_is_refused_with_what_holds_within_its_network() {
    // Verifies: Q-492 (a network's clients kept apart by default), the
    // firewall page's "a route from a network to itself is refused".
    // Technique: equivalence partitioning of the network a route goes from
    // and to -- one the machine provides and keeps its clients apart on,
    // one it provides with `isolation: none`, one it is a client of; each
    // reason a golden. Oracle: the ruleset's own words (atomos-modules'
    // firewall: a kept-apart network's clients reach each other through
    // this machine only on a project machine's openings, a network of
    // `isolation: none` accepts its own clients' traffic, and what a
    // wire's switch carries never comes here).
    let refused = |project: &str, network: &str| {
        let c = expect_contradiction_on(
            project,
            &fw(&format!(
                "  routes:\n    - from: {network}\n      to: {network}\n"
            )),
        );
        assert_eq!(
            c.problem,
            format!("a route goes from {network:?} to itself")
        );
        c.remedy
    };
    assert_eq!(
        refused(PROJECT, "private"),
        "what one of the network's clients sends another passes through this host and is \
         dropped, but for what a machine of the project opens on the network (Q-492); a route \
         within one network is not built (Q-492's second half, roadmap M5.67)"
    );
    let open = PROJECT.replace("    vlan: 170\n", "    vlan: 170\n    isolation: none\n");
    assert_eq!(
        refused(&open, "private"),
        "the network's clients reach each other already, as its `isolation: none` says, so the \
         route has no effect -- and reads as though it does"
    );
    assert_eq!(
        refused(PROJECT, "external"),
        "traffic within a network this host does not provide does not pass through it, so the \
         route has no effect -- and reads as though it does"
    );
}

/// Verifies: REQ-FIREWALL-61. Technique: partition. Oracle: specification.
#[test]
fn the_same_permission_twice_is_refused() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
          routes:
            - from: private
              to: external
            - from: private
              to: external
    "}),
    );
    assert!(c.problem.contains("permitted twice"), "{}", c.problem);
}

/// Verifies: REQ-FIREWALL-61. Technique: partition. Oracle: specification.
#[test]
fn a_port_twice_in_one_entry_is_refused() {
    // Written differently, the same port: nftables would carry it once, and
    // the reader of the file would wonder which of the two was meant.
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
          routes:
            - from: private
              to: external
              ports: [tcp/443, udp/443, tcp/0443]
    "}),
    );
    assert_eq!(c.primary.field, "firewall.routes.ports");
    assert!(
        c.problem.contains("tcp/0443 is written twice"),
        "{}",
        c.problem
    );
}

/// Verifies: REQ-FIREWALL-61. Technique: partition. Oracle: specification.
#[test]
fn an_entry_that_carries_every_port_of_another_is_the_same_permission_twice() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
          routes:
            - from: private
              to: external
              ports: [tcp/80, tcp/443]
            - from: private
              to: external
              ports: [tcp/443]
    "}),
    );
    assert!(c.problem.contains("permitted twice"), "{}", c.problem);
    assert!(c.remedy.contains("every port"), "{}", c.remedy);
}

#[test]
fn the_same_pair_on_other_ports_is_one_entry_and_said_to_be() {
    // Not "permitted twice": neither entry permits what the other does. One
    // entry with both ports says the same, and the remedy says so.
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
          routes:
            - from: private
              to: external
              ports: [tcp/80]
            - from: private
              to: external
              ports: [tcp/443]
              rate: 100/s
    "}),
    );
    assert!(
        c.problem.contains("is written as two entries"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("ports of both"), "{}", c.remedy);
    assert!(!c.problem.contains("twice"), "{}", c.problem);
}

/// Verifies: REQ-FIREWALL-61. Technique: decision-table. Oracle: specification.
#[test]
fn an_entry_for_every_port_beside_one_for_some_permits_them_twice() {
    // The same pair twice, once on every port and once on one: the one
    // with every port already carries it, whichever is written first.
    for (first, second) in [
        ("\n      ports: [tcp/22]", ""),
        ("", "\n      ports: [tcp/22]"),
    ] {
        let c = expect_contradiction_on(
            PROJECT,
            &fw(&format!(
                "  routes:\n    - from: private\n      to: external{first}\n    \
             - from: private\n      to: external{second}\n"
            )),
        );
        assert!(c.problem.contains("is permitted twice"), "{}", c.problem);
    }
}

#[test]
fn a_port_number_is_just_a_number() {
    // There used to be a blanket refusal of 53, 67, 68 and 123 here, and it
    // was too blunt: a user may run their own service on any of them. What
    // needs protecting is atomos's own resolver and time service, and that
    // follows from the network role and the matrix rather than from a rule
    // about numbers -- see the derived service claims.
    for port in ["udp/53", "udp/67", "udp/123", "tcp/53"] {
        accepts_on(
            PROJECT,
            &fw(&format!(
                "routes:\n  - from: private\n    to: external\n    ports: [{port:?}]\n"
            )),
        );
    }
}

/// Verifies: REQ-FIREWALL-62. Technique: partition. Oracle: specification.
#[test]
fn a_machine_that_runs_no_network_cannot_route() {
    let c = expect_contradiction_on(
        "networks:\n  - name: office\n    internet: none\n  - name: home\n    internet: none\n",
        indoc! {"
        networks:
          - network: office
          - network: home
        firewall:
          routes:
            - from: office
              to: home
    "},
    );
    assert!(
        c.problem.contains("runs no network of its own"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("role: provider"), "{}", c.remedy);
}

/// Verifies: REQ-FIREWALL-60, REQ-FIREWALL-62. Technique: partition. Oracle: specification.
#[test]
fn a_full_router_configuration_is_accepted() {
    let project = indoc! {"
        domain: office.example.com
        networks:
          - name: private
            range: 192.168.10.0/24
            subdomain: lan
            vlan: 10
            dhcp: 192.168.10.100-192.168.10.200
          - name: external
            internet: exposed
    "};
    accepts_on(
        project,
        indoc! {"
        networks:
          - network: private
            role: provider
          - network: external
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
        firewall:
          routes:
            - from: private
              to: external
              ports: [tcp/443, tcp/80]
              rate: 1000/s
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "},
    );
}

/// Verifies: REQ-FIREWALL-59. Technique: partition. Oracle: specification.
#[test]
fn a_firewall_route_with_no_networks_at_all_says_so() {
    let c = expect_contradiction(indoc! {"
        firewall:
          routes:
            - from: private
              to: external
    "});
    assert!(
        c.remedy.contains("no networks are declared at all"),
        "{}",
        c.remedy
    );
}

// --- a network's own limits (roadmap M5.64) --------------------------------

/// [`PROJECT`], its network `private` saying `lines` of its own.
fn private_says(lines: &str) -> String {
    PROJECT.replace("    vlan: 170\n", &format!("    vlan: 170\n{lines}"))
}

/// The machine's file with a route from private out, for a network's limits
/// to hold.
fn routed_out() -> String {
    fw("routes:\n  - from: private\n    to: external\n")
}

/// Verifies: REQ-FIREWALL-52. Technique: decision-table. Oracle: specification.
#[test]
fn a_network_s_rate_holds_what_the_routes_from_it_carry() {
    for (lines, field) in [
        ("    rate: 1MiB/s\n", "networks.rate"),
        ("    download: 1MiB/s\n", "networks.download"),
    ] {
        // No route leaves it: the rate limits nothing (Q-089).
        let refused = expect_contradiction_on(&private_says(lines), LAN_AND_UPLINK);
        assert_eq!(refused.primary.field, field, "{lines}");
        assert!(
            refused
                .problem
                .contains("\"private\", which no route leaves"),
            "{}",
            refused.problem
        );
        assert!(
            refused.primary.note.contains("limits nothing"),
            "{refused:?}"
        );
        assert!(
            refused.remedy.contains("write a route from the network"),
            "{refused:?}"
        );
        // A route from it, and it holds.
        let config = accepts_on(&private_says(lines), &routed_out());
        assert!(config.networks[0].rated().is_some(), "{lines}");
    }
}

/// Verifies: REQ-FIREWALL-54. Technique: decision-table. Oracle: specification.
#[test]
fn a_network_s_ceilings_hold_what_its_clients_start_through_this_machine() {
    let ceilings = "    connections:\n      concurrent: 64\n";
    // Kept apart, the standard (Q-492), no route from it, and no machine of
    // the project there to reach: its clients start nothing here.
    let refused = expect_contradiction_on(&private_says(ceilings), LAN_AND_UPLINK);
    assert_eq!(refused.primary.field, "networks.connections");
    assert!(
        refused
            .problem
            .contains("whose clients start nothing through this machine"),
        "{}",
        refused.problem
    );
    // Its clients reaching each other through it, `isolation: none`: that
    // is forwarded, and held.
    let together = accepts_on(
        &private_says(&format!("    isolation: none\n{ceilings}")),
        LAN_AND_UPLINK,
    );
    assert!(together.networks[0].connections.is_some());
    // Kept apart, a route from it carries what they start.
    accepts_on(&private_says(ceilings), &routed_out());
}
