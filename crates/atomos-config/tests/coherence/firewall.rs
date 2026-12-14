// SPDX-License-Identifier: Apache-2.0

//! The firewall against the networks, the groups and the clients it names.

use indoc::indoc;

use super::{accepts_on, gateway, providing};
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

#[test]
fn a_plain_route_is_accepted() {
    accepts_on(
        PROJECT,
        &fw("  routes:\n    - from: private\n      to: external\n"),
    );
}

#[test]
fn a_route_naming_an_undeclared_network_is_refused() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw("  routes:\n    - from: private\n      to: guest\n"),
    );
    assert_eq!(c.primary.field, "firewall.routes.to");
    assert!(c.remedy.contains("private, external"), "{}", c.remedy);
}

#[test]
fn a_route_from_a_network_the_internet_reaches_into_is_refused() {
    // The internet reaches services, never a network (Q-336): a route
    // from `wan`, exposed, would forward what anybody starts there.
    let c = expect_contradiction_on(
        PROJECT,
        &fw("  routes:\n    - from: wan\n      to: private\n"),
    );
    assert_eq!(
        (c.primary.field.as_str(), c.related[0].field.as_str()),
        (
            "firewall.routes.from",
            "atomos.project.yaml: networks.internet"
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

#[test]
fn a_route_to_itself_is_refused() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw("  routes:\n    - from: private\n      to: private\n"),
    );
    assert!(c.problem.contains("to itself"), "{}", c.problem);
}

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
fn the_same_clients_on_other_ports_are_one_entry_and_said_to_be() {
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
        c.problem.contains("two entries for the same clients"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("ports of both"), "{}", c.remedy);
    assert!(!c.problem.contains("twice"), "{}", c.problem);
}

#[test]
fn a_port_open_to_everyone_and_narrowed_to_groups_is_refused() {
    // Q-095: two answers to who may use one port, and the open one is what
    // holds. An open entry with no ports carries every port.
    let groups = "  client_groups:\n    - name: printers\n      network: private\n      clients:\n        \
                  - address: 192.168.10.50\n";
    for (open, narrowed, port) in [
        ("", "\n      ports: [tcp/22]", None),
        (
            "\n      ports: [tcp/80, tcp/22]",
            "\n      ports: [tcp/22]",
            Some("tcp/22"),
        ),
        ("", "", None),
    ] {
        let c = expect_contradiction_on(
            PROJECT,
            &fw(&format!(
                "{groups}  routes:\n    - from: private\n      to: external{open}\n    \
             - from: private\n      to: external\n      client_groups: [printers]{narrowed}\n"
            )),
        );
        assert_eq!(c.primary.field, "firewall.routes.client_groups");
        match port {
            Some(port) => assert!(c.problem.contains(port), "{}", c.problem),
            None => assert!(c.problem.contains("every port"), "{}", c.problem),
        }
        assert!(
            c.remedy.contains("either everyone's or the groups'"),
            "{}",
            c.remedy
        );
    }
}

#[test]
fn an_entry_for_every_port_beside_one_for_some_permits_them_twice() {
    // The same clients twice, once on every port and once on one: the one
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
fn a_pair_may_be_open_on_some_ports_and_narrowed_on_others() {
    // Q-095: the web for everyone and SSH for the administrators -- and
    // everything else for the administrators, beside the web for everyone.
    for narrowed in ["\n      ports: [tcp/22]", ""] {
        accepts_on(
            PROJECT,
            &fw(&format!(
                "  client_groups:\n    - name: admins\n      network: private\n      clients:\n        \
             - address: 192.168.10.50\n  routes:\n    - from: private\n      to: external\n      \
             ports: [tcp/80]\n    - from: private\n      to: external\n      client_groups: [admins]\
             {narrowed}\n"
            )),
        );
    }
}

#[test]
fn a_group_with_nobody_in_it_is_refused() {
    // The built version works and does nothing: the route exists, the set
    // exists, and nothing ever crosses. That is the shape of a file somebody
    // edited halfway, and it is worth saying rather than building.
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
          client_groups:
            - name: printers
              network: private
              clients: []
          routes:
            - from: private
              to: external
              client_groups: [printers]
    "}),
    );
    assert_eq!(c.primary.field, "firewall.client_groups.clients");
    assert!(c.remedy.contains("permit nothing"), "{}", c.remedy);
}

#[test]
fn ceilings_no_route_carries_are_refused_and_ones_a_route_carries_are_kept() {
    // A group's ceilings hold its clients' forwarded connections; with no
    // route from their network, or only one narrowed to somebody else, they
    // hold nothing (Q-156).
    let group = |connections: &str| {
        format!(
            "  client_groups:\n    - name: printers\n      network: private\n      clients:\n        \
             - address: 192.168.10.50\n      connections: {connections}\n    - name: admins\n      \
             network: private\n      clients:\n        - address: 192.168.10.60\n"
        )
    };
    for routes in [
        String::new(),
        "  routes:\n    - from: private\n      to: external\n      client_groups: [admins]\n"
            .to_owned(),
    ] {
        let c = expect_contradiction_on(
            PROJECT,
            &fw(&format!("{}{routes}", group("{concurrent: 20000}"))),
        );
        assert_eq!(c.primary.field, "firewall.client_groups.connections");
        assert!(
            c.remedy.contains("a route from its network"),
            "{}",
            c.remedy
        );
        assert!(c.remedy.contains("the group may stay"), "{}", c.remedy);
    }
    for (connections, only) in [
        ("{concurrent: 1}", ""),
        ("{concurrent: 131072}", "      client_groups: [printers]\n"),
        ("{new: 1/s}", "      client_groups: [admins, printers]\n"),
        ("{new: 65535/s}", ""),
        ("{concurrent: 20000, new: 1000/s}", ""),
    ] {
        accepts_on(
            PROJECT,
            &fw(&format!(
                "{}  routes:\n    - from: private\n      to: external\n{only}",
                group(connections)
            )),
        );
    }
}

#[test]
fn a_rate_no_route_applies_is_refused_and_the_group_stays_allowed() {
    // A group's rates limit the routes narrowed to it; with none, the rate is
    // a line that does nothing (Q-089) -- on the group or on a client in it.
    for (rated, field) in [
        (
            "      rate: 100/min\n      clients:\n        - address: 192.168.10.50\n",
            "firewall.client_groups.rate",
        ),
        (
            "      clients:\n        - address: 192.168.10.50\n          rate: 10/s\n",
            "firewall.client_groups.clients.rate",
        ),
    ] {
        let c = expect_contradiction_on(
            PROJECT,
            &fw(&format!(
                "  client_groups:\n    - name: printers\n      network: private\n{rated}"
            )),
        );
        assert_eq!(c.primary.field, field);
        assert!(c.remedy.contains("routes narrowed to it"), "{}", c.remedy);
        assert!(c.remedy.contains("the group may stay"), "{}", c.remedy);
    }

    // Without a rate it is a group for its reservations, and stays.
    accepts_on(
        PROJECT,
        &fw(
            "  client_groups:\n    - name: printers\n      network: private\n      clients:\n        \
         - address: 192.168.10.50\n          mac: \"52:54:00:12:34:56\"\n",
        ),
    );
    // And with a route narrowed to it, its rates limit that route.
    accepts_on(
        PROJECT,
        &fw(
            "  client_groups:\n    - name: printers\n      network: private\n      rate: 100/min\n      \
         clients:\n        - address: 192.168.10.50\n  routes:\n    - from: private\n      \
         to: external\n      client_groups: [printers]\n",
        ),
    );
}

#[test]
fn a_route_limited_to_an_unknown_group_is_refused() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw(
            "  routes:\n    - from: private\n      to: external\n      client_groups: [printers]\n",
        ),
    );
    assert_eq!(c.primary.field, "firewall.routes.client_groups");
    assert!(c.remedy.contains("no groups are declared"), "{}", c.remedy);
}

#[test]
fn a_group_used_from_the_wrong_network_is_refused() {
    // None of those clients is ever the source of that traffic, so the limit
    // permits nothing while reading as though it permits something.
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
          client_groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.50
          routes:
            - from: external
              to: private
              client_groups: [printers]
    "}),
    );
    assert!(
        c.problem.contains("and the route comes from"),
        "{}",
        c.problem
    );
}

#[test]
fn a_client_outside_its_own_network_is_refused() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
          client_groups:
            - name: printers
              network: private
              clients:
                - address: 10.0.0.5
          routes:
            - from: private
              to: external
              client_groups: [printers]
    "}),
    );
    assert_eq!(c.primary.field, "firewall.client_groups.clients.address");
    assert!(c.remedy.contains("never matches"), "{}", c.remedy);
}

#[test]
fn a_client_is_another_host_on_its_network() {
    // On the network by its mask, and still not a client: this machine, or an
    // address no host answers from.
    for (address, expected) in [
        ("192.168.10.1", "this machine's own address"),
        ("192.168.10.0", "network or broadcast address"),
        ("192.168.10.255", "network or broadcast address"),
    ] {
        let c = expect_contradiction_on(
            PROJECT,
            &fw(&format!(
                "client_groups:\n  - name: printers\n    network: private\n    clients:\n      \
             - address: {address}\nroutes:\n  - from: private\n    to: external\n    \
             client_groups: [printers]\n"
            )),
        );
        assert_eq!(c.primary.field, "firewall.client_groups.clients.address");
        assert!(c.problem.contains(expected), "for {address}: {}", c.problem);
    }
}

/// A served network with a pool.
fn pool_project() -> String {
    gateway(170).replace(
        "vlan: 170\n",
        "vlan: 170\n    dhcp: 192.168.10.100-192.168.10.200\n",
    )
}

/// The machine that serves it, and a group of one client on it.
fn pool_client(client: &str) -> String {
    providing(&format!(
        "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  client_groups:\n    \
         - name: printers\n      network: private\n      clients:\n{client}"
    ))
}

#[test]
fn a_client_in_the_pool_that_nothing_reserves_is_refused() {
    // DHCP may hand its address to another machine, and the rule written for
    // this one then applies to that one.
    for address in ["192.168.10.100", "192.168.10.150", "192.168.10.200"] {
        let c = expect_contradiction_on(
            &pool_project(),
            &pool_client(&format!("        - address: {address}\n")),
        );
        assert_eq!(
            c.primary.field, "firewall.client_groups.clients.address",
            "{address}"
        );
        assert_eq!(c.related[0].field, "atomos.project.yaml: networks.dhcp");
        assert!(c.remedy.contains("mac"), "{}", c.remedy);
    }
}

#[test]
fn a_client_outside_the_pool_or_reserved_in_it_is_accepted() {
    // The edges just outside, and an address inside that a reservation keeps
    // for the machine it was written for.
    accepts_on(
        &pool_project(),
        &pool_client("        - address: 192.168.10.99\n"),
    );
    accepts_on(
        &pool_project(),
        &pool_client("        - address: 192.168.10.201\n"),
    );
    accepts_on(
        &pool_project(),
        &pool_client("        - address: 192.168.10.150\n          mac: \"aa:bb:cc:dd:ee:ff\"\n"),
    );
}

#[test]
fn a_mac_rule_used_across_a_boundary_is_refused() {
    // Refused by the rule that a group is only usable from its own network,
    // which subsumes this: once a packet has been routed the MAC is the
    // router's, and a group can never be used on routed traffic.
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
          client_groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.50
                  mac: \"aa:bb:cc:dd:ee:ff\"
          routes:
            - from: external
              to: private
              client_groups: [printers]
    "}),
    );
    assert_eq!(c.primary.field, "firewall.routes.client_groups");
    assert!(
        c.problem.contains("and the route comes from"),
        "{}",
        c.problem
    );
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
          client_groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.50
                  mac: \"aa:bb:cc:dd:ee:ff\"
              rate: 100/min
          routes:
            - from: private
              to: external
              ports: [tcp/443, tcp/80]
              rate: 1000/s
            - from: private
              to: external
              client_groups: [printers]
              ports: [tcp/631]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "},
    );
}

#[test]
fn two_groups_under_one_name_are_refused() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
        client_groups:
          - name: printers
            network: private
            clients:
              - address: 192.168.10.50
          - name: printers
            network: private
            clients:
              - address: 192.168.10.51
    "}),
    );
    assert_eq!(c.primary.field, "firewall.client_groups.name");
    assert_eq!(c.related.len(), 1);
}

#[test]
fn a_group_on_an_undeclared_network_is_refused() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
        client_groups:
          - name: printers
            network: guest
            clients:
              - address: 192.168.10.50
    "}),
    );
    assert_eq!(c.primary.field, "firewall.client_groups.network");
    assert!(c.remedy.contains("private, external"), "{}", c.remedy);
}

#[test]
fn a_group_on_a_network_with_no_fixed_range_is_accepted() {
    // There is no range for a client to be outside of, so there is nothing to
    // check -- and inventing a check would mean inventing an answer.
    accepts_on(
        PROJECT,
        &fw(indoc! {"
        client_groups:
          - name: laptops
            network: external
            clients:
              - address: 10.0.0.5
        routes:
          - from: external
            to: private
            client_groups: [laptops]
    "}),
    );
}

#[test]
fn a_route_naming_the_wrong_group_lists_the_groups_that_exist() {
    let c = expect_contradiction_on(
        PROJECT,
        &fw(indoc! {"
        client_groups:
          - name: printers
            network: private
            clients:
              - address: 192.168.10.50
        routes:
          - from: private
            to: external
            client_groups: [scanners]
    "}),
    );
    assert!(c.remedy.contains("printers"), "{}", c.remedy);
}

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

#[test]
fn a_reserved_address_is_one_machine_s_in_every_group_it_is_in() {
    // A machine in two groups is one reservation; two machines on one
    // address, or one machine on two, are a contradiction Kea would not
    // start with.
    let groups = |first: (&str, &str), second: (&str, &str)| {
        providing(&format!(
            "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             firewall:\n  client_groups:\n    - name: admins\n      network: private\n      clients:\n\
             \x20       - address: {}\n          mac: \"{}\"\n    - name: backup\n      network: \
             private\n      clients:\n        - address: {}\n          mac: \"{}\"\n",
            first.0, first.1, second.0, second.1
        ))
    };
    let laptop = ("192.168.10.5", "aa:bb:cc:dd:ee:ff");
    accepts_on(&gateway(20), &groups(laptop, laptop));
    let c = expect_contradiction_on(
        &gateway(20),
        &groups(laptop, ("192.168.10.5", "aa:bb:cc:dd:ee:00")),
    );
    assert!(
        c.problem.contains("reserved for two machines"),
        "{}",
        c.problem
    );
    let c = expect_contradiction_on(
        &gateway(20),
        &groups(laptop, ("192.168.10.6", "aa:bb:cc:dd:ee:ff")),
    );
    assert!(
        c.problem.contains("reserved two addresses"),
        "{}",
        c.problem
    );
}
