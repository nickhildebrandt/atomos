// SPDX-License-Identifier: Apache-2.0

//! Networks that contradict each other or the machine: names, addresses,
//! VLANs, subdomains, DHCP ranges, wireless links, and a network behind
//! somebody else's router.

use std::fmt::Write as _;

use indoc::indoc;

use super::{accepts_on, gateway, providing};
use crate::common::projects::on;
use crate::common::refusals::{expect_contradiction_on, expect_invalid_on};

/// The resolvers a machine that serves a network forwards to.
const UPSTREAM: &str = "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";

/// Verifies: S-NAME-3, S-CLASS-15.
#[test]
fn two_networks_under_one_name_are_rejected_at_the_second() {
    let refused = expect_invalid_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                range: 192.168.10.0/24
                vlan: 10
              - name: private
                range: 192.168.20.0/24
                vlan: 20
              - name: wan
                internet: exposed
        "},
        &providing(UPSTREAM),
    );
    assert_eq!(
        (
            refused.path.as_str(),
            refused.field.as_str(),
            refused.location.line
        ),
        ("atomos.project.yaml", "networks.name", 6)
    );
    assert_eq!(refused.problem, "the same network twice");
}

#[test]
fn a_provider_that_asks_for_an_address_is_rejected() {
    // By DHCP, or by a PPPoE session, which is where its address would
    // come from.
    for asks in [
        "    address: dhcp\n",
        "    pppoe:\n      username: isp\n      password: vault:pppoe-isp\n",
    ] {
        let c = expect_contradiction_on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n",
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    \
                 role: provider\n{asks}"
            ),
        );
        assert_eq!(c.primary.field, "networks.role");
        assert_eq!(c.related[0].field, "networks.address", "{asks}");
        assert!(
            c.remedy.contains("nobody else on this network to ask"),
            "{}",
            c.remedy
        );
    }
}

#[test]
fn a_consumer_may_ask_for_an_address() {
    let wan = "networks:\n  - name: wan\n    internet: none\n";
    accepts_on(wan, "networks:\n  - network: wan\n    address: dhcp\n");
    // Which is what it does where nothing is written.
    let config = accepts_on(wan, "networks:\n  - network: wan\n");
    assert_eq!(
        config.networks[0].address.value,
        atomos_config::schema::networks::Addressing::Dhcp
    );
}

#[test]
fn no_interface_sits_on_an_address_no_host_holds() {
    // Whatever the role: a consumer on its network's broadcast address
    // answers every ARP query for the whole segment, and a provider there
    // has clients looking for it at an address nobody can answer from.
    for (project, role) in [
        (
            "networks:\n  - name: lan\n    vlan: 20\n",
            "    role: provider\n",
        ),
        ("networks:\n  - name: lan\n    internet: none\n", ""),
    ] {
        for (address, expected) in [
            ("192.168.10.0/24", "network's own address"),
            ("192.168.10.255/24", "broadcast address"),
            ("127.0.0.1/8", "loopback"),
            ("224.0.0.5/24", "multicast"),
            ("255.255.255.255/24", "reserved"),
            ("0.1.2.3/24", "0.0.0.0/8"),
            // A /0 is a mask of nothing, not a shift past the width of the
            // number: refused, and without a panic.
            ("10.0.0.5/0", "a /0"),
        ] {
            let invalid = expect_invalid_on(
                project,
                &format!("networks:\n  - network: lan\n{role}    address: {address}\n"),
            );
            assert_eq!(invalid.field, "networks.address", "for {address}");
            assert!(
                invalid.problem.contains(expected),
                "for {address}: {}",
                invalid.problem
            );
        }
    }
    // The two ends of a point-to-point link, and one address alone.
    for address in ["100.64.0.0/31", "100.64.0.1/31", "100.64.0.7/32"] {
        accepts_on(
            "networks:\n  - name: wan\n    internet: none\n",
            &format!("networks:\n  - network: wan\n    address: {address}\n"),
        );
    }
}

#[test]
fn an_upstream_resolver_cannot_be_this_machine() {
    // Forwarding to ourselves is the loop the loopback refusal is about, by
    // another address: every query waits for itself and times out. The
    // machine's own is the first host of its network's range.
    for (resolver, expected) in [
        ("192.168.10.1", "this machine's own address"),
        ("192.168.10.255", "broadcast address"),
    ] {
        let c = expect_contradiction_on(
            &gateway(20),
            &providing(&format!(
                "dns:\n  upstream: [9.9.9.9, {resolver}]\n  tls_name: none\n"
            )),
        );
        assert!(
            c.problem.contains(expected),
            "for {resolver}: {}",
            c.problem
        );
        assert_eq!(c.primary.field, "dns.upstream");
        assert_eq!(
            (c.related[0].file.as_deref(), c.related[0].field.as_str()),
            (Some("atomos.project.yaml"), "networks.range")
        );
    }
}

#[test]
fn the_far_end_of_a_point_to_point_link_may_be_the_resolver() {
    // A /31 has no broadcast address: 100.64.0.1 is the provider's router
    // across the link from 100.64.0.0, and often its resolver too.
    let file = |resolver: &str| {
        format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
             role: provider\n  - network: wan\n    address: 100.64.0.0/31\n    \
             gateway: 100.64.0.1\ndns:\n  upstream: [{resolver}, 9.9.9.9]\n  \
             tls_name: none\n"
        )
    };
    accepts_on(&gateway(20), &file("100.64.0.1"));
    let c = expect_contradiction_on(&gateway(20), &file("100.64.0.0"));
    assert!(c.problem.contains("own address"), "{}", c.problem);
}

#[test]
fn a_provider_needs_room_to_hand_out_addresses() {
    for address in ["192.168.10.1/31", "192.168.10.1/32"] {
        let c = expect_contradiction_on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 30\n",
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    \
                 role: provider\n    address: {address}\n"
            ),
        );
        assert!(
            c.primary.note.contains("no room"),
            "for {address}: {}",
            c.primary.note
        );
    }
}

#[test]
fn a_subnet_inside_another_network_is_an_overlap() {
    // The case a naive mask comparison misses: the second is contained in the
    // first, and they have different prefix lengths.
    let c = expect_contradiction_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                range: 192.168.10.0/24
                vlan: 30
              - name: guest
                range: 192.168.10.128/25
                vlan: 40
              - name: wan
                internet: exposed
        "},
        &providing("  - network: guest\n    role: provider\ndns:\n  upstream: [9.9.9.9]\n"),
    );
    assert!(c.problem.contains("same addresses"), "{}", c.problem);
    assert_eq!(c.path, "atomos.project.yaml");
    assert_eq!(c.primary.location.line, 7);
    assert_eq!(c.related[0].location.line, 4);
}

/// A project of two networks the machine runs, `private` and `guest`, each
/// on VLAN `vlans`, the internet's, `wan`, and `more` after them.
fn two_served(vlans: (u16, u16), more: &str) -> String {
    format!(
        "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
         vlan: {}\n  - name: guest\n    range: 192.168.20.0/24\n    vlan: {}\n  - name: wan\n    \
         internet: exposed\n{more}",
        vlans.0, vlans.1
    )
}

/// The machine that runs both, with `more` among its networks.
fn serving_two(more: &str) -> String {
    providing(&format!(
        "  - network: guest\n    role: provider\n{more}{UPSTREAM}"
    ))
}

#[test]
fn networks_that_do_not_overlap_are_accepted() {
    accepts_on(
        &two_served((50, 60), "  - name: external\n    internet: none\n"),
        &serving_two(
            "  - network: external\n    pppoe:\n      username: ISP-user\n      \
             password: vault:pppoe-isp\n",
        ),
    );
}

#[test]
fn two_networks_on_one_vlan_are_refused() {
    let c = expect_contradiction_on(&two_served((10, 10), ""), &serving_two(""));
    assert_eq!(c.primary.field, "networks.vlan");
    assert!(c.remedy.contains("one broadcast domain"), "{}", c.remedy);
}

#[test]
fn two_networks_the_internet_reaches_into_say_which_is_taken_first() {
    // Two places a public address comes from, and no priority (Q-272):
    // which one an opening or a peer's endpoint means is nobody's choice.
    let c = expect_contradiction_on(
        "networks:\n  - name: wan-a\n    internet: exposed\n  - name: wan-b\n    \
         internet: exposed\n",
        "networks:\n  - network: wan-a\n  - network: wan-b\n    priority: 2\n",
    );
    assert!(
        c.problem.contains(
            "two networks the internet reaches into, and no priority says which one the machine \
             goes out by first"
        ),
        "{}",
        c.problem
    );
    assert_eq!(c.path, "atomos.project.yaml");
    assert_eq!(c.primary.field, "networks.internet");
    assert_eq!(
        (c.primary.location.line, c.related[0].location.line),
        (5, 3)
    );
    assert!(
        c.remedy.contains("write `priority:` on each"),
        "{}",
        c.remedy
    );
}

/// The project of a machine with two ways out: fibre the internet reaches
/// into, and LTE it is behind.
const TWO_WAYS: &str = "networks:\n  - name: fibre\n    internet: exposed\n  - name: lte\n    \
                        internet: outbound\n";

/// A machine with two ways out: `first` and `second` are what it says on
/// each.
fn two_ways_out(first: &str, second: &str) -> String {
    format!("networks:\n  - network: fibre\n{first}  - network: lte\n{second}")
}

#[test]
fn several_ways_out_each_with_its_own_place_are_multi_wan() {
    accepts_on(
        TWO_WAYS,
        &two_ways_out("    priority: 1\n", "    priority: 2\n"),
    );
    // Two the internet reaches into, ordered.
    accepts_on(
        "networks:\n  - name: fibre\n    internet: exposed\n  - name: dsl\n    \
         internet: exposed\n",
        indoc! {"
            networks:
              - network: fibre
                priority: 1
              - network: dsl
                priority: 2
                pppoe:
                  username: isp-user
                  password: vault:pppoe-isp
            vault:
              unlock: passphrase
        "},
    );
}

#[test]
fn a_way_out_among_several_with_no_priority_is_refused_naming_both() {
    let c = expect_contradiction_on(TWO_WAYS, &two_ways_out("    priority: 1\n", ""));
    assert_eq!(
        c.problem,
        "2 ways out, and no priority says which one the machine goes out by first"
    );
    assert_eq!(c.primary.field, "networks.name");
    assert_eq!(c.primary.note, "\"lte\", a way out with no priority");
    assert_eq!(c.related[0].note, "and \"fibre\"");
}

#[test]
fn two_ways_out_at_one_place_are_refused_naming_both() {
    let c = expect_contradiction_on(
        TWO_WAYS,
        &two_ways_out("    priority: 1\n", "    priority: 1\n"),
    );
    assert_eq!(c.problem, "two ways out at priority 1");
    assert_eq!(c.path, "gw.atomos.yaml");
    assert_eq!(c.primary.field, "networks.priority");
    assert_eq!(
        (c.primary.location.line, c.related[0].location.line),
        (5, 3)
    );
    assert!(
        c.remedy.contains("the default route is one"),
        "{}",
        c.remedy
    );
}

#[test]
fn a_priority_where_there_is_nothing_to_order_is_refused_at_its_line() {
    // On the one way out.
    let one = expect_invalid_on(
        "networks:\n  - name: fibre\n    internet: exposed\n",
        "networks:\n  - network: fibre\n    priority: 1\n",
    );
    assert_eq!(one.field, "networks.priority");
    assert_eq!(
        (one.path.as_str(), one.location.line),
        ("gw.atomos.yaml", 3)
    );
    assert!(
        one.problem.contains("the machine's one way out"),
        "{}",
        one.problem
    );
    // On a network the internet is not behind.
    let none = expect_invalid_on(
        &format!("{TWO_WAYS}  - name: office\n    internet: none\n"),
        &two_ways_out(
            "    priority: 1\n",
            "    priority: 2\n  - network: office\n    priority: 3\n",
        ),
    );
    assert!(
        none.problem.contains("\"office\", which is no way out"),
        "{}",
        none.problem
    );
    // And at 0, which is no place.
    let zero = expect_invalid_on(
        TWO_WAYS,
        &two_ways_out("    priority: 0\n", "    priority: 1\n"),
    );
    assert_eq!(zero.problem, "priority 0 on \"fibre\"");
    assert!(zero.remedy.contains("count from 1"), "{}", zero.remedy);
}

#[test]
fn the_internet_is_behind_no_network_this_machine_runs_reaching_in_or_not() {
    for internet in ["exposed", "outbound"] {
        let c = expect_contradiction_on(
            &format!(
                "networks:\n  - name: private\n    range: 192.168.10.0/24\n    vlan: 180\n    \
                 internet: {internet}\n"
            ),
            &format!("networks:\n  - network: private\n    role: provider\n{UPSTREAM}"),
        );
        assert_eq!(c.primary.field, "networks.role");
        assert!(
            c.remedy.contains("the network somebody else runs"),
            "{}",
            c.remedy
        );
        assert_eq!(
            c.related[0].note,
            format!("{internet}: and this machine would go out by it")
        );
    }
}

#[test]
fn a_subdomain_needs_a_domain() {
    // Said of the subdomain, in the project's file, whether a machine runs
    // the network yet or not.
    let refused = expect_invalid_on(
        "networks:\n  - name: private\n    range: 192.168.10.0/24\n    vlan: 190\n    \
         subdomain: lan\n  - name: wan\n    internet: exposed\n",
        &providing(UPSTREAM),
    );
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        refused.field, "networks.subdomain",
        "said of the subdomain, not of the network served"
    );
    assert!(refused.problem.contains("no domain"), "{}", refused.problem);
}

/// Verifies: S-NAME-4.
#[test]
fn a_machine_that_serves_a_network_needs_the_instance_s_domain() {
    // Q-278: the names it hands out there -- its own, its clients' -- and the
    // certificates the internal CA issues for them are under the instance's
    // domain; a name made up beside it would be one nobody owns.
    let networks = "networks:\n  - name: wan\n    internet: exposed\n  - name: private\n    \
                    range: 192.168.10.0/24\n    vlan: 10\n";
    let machine = format!(
        "networks:\n  - network: wan\n  - network: private\n    role: provider\n{UPSTREAM}"
    );
    let c = expect_contradiction_on(networks, &machine);
    assert_eq!(c.primary.field, "networks.role");
    assert_eq!(
        (c.path.as_str(), c.primary.location.line),
        ("gw.atomos.yaml", 4),
        "the role of the network served"
    );
    assert!(c.related.is_empty(), "{:?}", c.related);
    assert_eq!(
        c.problem,
        "this machine serves \"private\", and the instance has no domain"
    );
    assert!(
        c.remedy.contains("`domain:`") && c.remedy.contains("`home.arpa` (RFC 8375)"),
        "{}",
        c.remedy
    );
    // With the domain, and the vault its CA's root is read from, it holds.
    accepts_on(
        &format!("domain: home.arpa\n{networks}"),
        &format!("vault:\n  unlock: passphrase\n{machine}"),
    );
}

/// Verifies: S-NAME-4.
#[test]
fn a_machine_that_only_joins_networks_needs_no_domain() {
    // Somebody else's names on each: nothing of the instance's is handed out.
    accepts_on(
        "networks:\n  - name: office\n    internet: outbound\n  - name: lab\n    \
         internet: none\n",
        "networks:\n  - network: office\n  - network: lab\n    address: 10.0.0.5/24\n",
    );
}

#[test]
fn two_networks_cannot_answer_under_one_subdomain() {
    let c = expect_contradiction_on(
        &two_served((200, 210), "")
            .replace("domain: home.arpa", "domain: office.example.com")
            .replace("vlan: 200\n", "vlan: 200\n    subdomain: lan\n")
            .replace("vlan: 210\n", "vlan: 210\n    subdomain: lan\n"),
        &serving_two(""),
    );
    assert_eq!(c.path, "atomos.project.yaml");
    assert_eq!(c.primary.field, "networks.subdomain");
}

#[test]
fn a_network_that_hands_addresses_out_answers_under_its_name() {
    // Decision 0076: private declares no subdomain and hands addresses out,
    // so its clients are named under private -- which guest declares too,
    // before it or after it.
    let private = "  - name: private\n    range: 192.168.10.0/24\n    vlan: 200\n    \
                   dhcp: 192.168.10.100-192.168.10.200\n";
    let guest = "  - name: guest\n    range: 192.168.20.0/24\n    vlan: 210\n    \
                 subdomain: private\n";
    let with = |networks: &str| {
        format!(
            "domain: office.example.com\nnetworks:\n{networks}  - name: wan\n    \
             internet: exposed\n"
        )
    };
    let after = expect_contradiction_on(&with(&format!("{private}{guest}")), &serving_two(""));
    assert_eq!(
        after.problem,
        "two networks answer under \"private\": \"private\" and \"guest\""
    );
    assert_eq!(
        (after.primary.field.as_str(), after.primary.location.line),
        ("networks.subdomain", 10)
    );
    assert_eq!(
        (
            after.related[0].field.as_str(),
            after.related[0].location.line
        ),
        ("networks.name", 3)
    );
    assert!(after.remedy.contains("answers under its name"), "{after}");
    let before = expect_contradiction_on(&with(&format!("{guest}{private}")), &serving_two(""));
    assert_eq!(
        (before.primary.field.as_str(), before.primary.location.line),
        ("networks.name", 7)
    );
    assert_eq!(before.related[0].field, "networks.subdomain");
}

/// A project whose network `private` this machine runs hands out `dhcp`
/// from its range, written as `range`.
fn handing_out(range: &str, dhcp: &str) -> String {
    format!(
        "domain: home.arpa\nnetworks:\n  - name: private\n    range: {range}\n    vlan: 220\n    \
         dhcp: {dhcp}\n  - name: wan\n    internet: exposed\n"
    )
}

#[test]
fn a_dhcp_range_outside_its_own_network_is_refused() {
    // Wholly outside, or reaching out of it at either end: refused in the
    // project's file, which says both.
    for dhcp in [
        "192.168.99.100-192.168.99.200",
        "192.168.10.100-192.168.11.20",
        "192.168.9.250-192.168.10.20",
    ] {
        let refused =
            expect_invalid_on(&handing_out("192.168.10.0/24", dhcp), &providing(UPSTREAM));
        assert_eq!(
            (refused.path.as_str(), refused.field.as_str()),
            ("atomos.project.yaml", "networks.dhcp"),
            "{dhcp}"
        );
        assert_eq!(
            refused.problem, "addresses handed out that are not the network's",
            "{dhcp}"
        );
        assert!(refused.found.contains(dhcp), "{}", refused.found);
    }
}

#[test]
fn a_dhcp_range_containing_the_gateway_is_refused() {
    // Some client would be handed the gateway's own address, and the network
    // would work until it did not -- at either end of the range as anywhere
    // in it.
    for (address, dhcp) in [
        ("", "192.168.10.1-192.168.10.200"),
        (
            "    address: 192.168.10.254\n",
            "192.168.10.100-192.168.10.254",
        ),
        (
            "    address: 192.168.10.150\n",
            "192.168.10.100-192.168.10.200",
        ),
    ] {
        let c = expect_contradiction_on(
            &handing_out("192.168.10.0/24", dhcp),
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
                 role: provider\n{address}  - network: wan\n{UPSTREAM}"
            ),
        );
        assert!(c.problem.contains("own address"), "{dhcp}: {}", c.problem);
    }
}

#[test]
fn a_dhcp_range_holds_no_network_or_broadcast_address() {
    // Inside the network by its mask, and still nobody's to be handed.
    for dhcp in [
        "192.168.10.0-192.168.10.200",
        "192.168.10.100-192.168.10.255",
    ] {
        let refused =
            expect_invalid_on(&handing_out("192.168.10.0/24", dhcp), &providing(UPSTREAM));
        assert_eq!(refused.field, "networks.dhcp", "{dhcp}");
        assert_eq!(
            refused.expected, "a run of host addresses inside the network's range",
            "{dhcp}"
        );
    }
    accepts_on(
        &handing_out("192.168.10.0/24", "192.168.10.2-192.168.10.254"),
        &providing(UPSTREAM),
    );
}

#[test]
fn being_a_wireless_access_point_is_refused_rather_than_ignored() {
    let c = expect_contradiction_on(
        &gateway(240).replace(
            "vlan: 240\n",
            "vlan: 240\n    wifi:\n      ssid: OfficeNet\n      passphrase: vault:office-wifi\n",
        ),
        &providing(UPSTREAM),
    );
    assert!(c.remedy.contains("does not run one"), "{}", c.remedy);
}

/// The project of a machine that joins a wireless network, `office`.
const WIRELESS: &str = indoc! {"
    networks:
      - name: office
        internet: none
        wifi:
          ssid: OfficeNet
          passphrase: vault:office-wifi
    sites:
      - name: office
        timezone: Europe/Vienna
"};

#[test]
fn joining_a_wireless_network_is_accepted() {
    accepts_on(
        WIRELESS,
        "hardware: [wifi]\nnetworks:\n  - network: office\nvault:\n  unlock: passphrase\n",
    );
}

#[test]
fn a_wireless_network_needs_the_machine_to_say_it_has_a_wireless_card() {
    // Q-096: the hardware a machine has is something the configuration says.
    // Without `wifi` nothing installs the firmware, what authenticates, or the
    // table of where a card may transmit.
    let wifi = "networks:\n  - network: office\nvault:\n  unlock: passphrase\n";

    // With other hardware named, that line is pointed at as the one to add to.
    let refused = expect_contradiction_on(WIRELESS, &format!("hardware: [audio]\n{wifi}"));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(refused.primary.field, "networks.wifi.ssid");
    assert_eq!(refused.primary.location.line, 5);
    assert!(
        refused.problem.contains("\"office\""),
        "{}",
        refused.problem
    );
    assert!(refused.remedy.contains("`wifi`"), "{}", refused.remedy);
    assert_eq!(refused.related.len(), 1);
    assert_eq!(
        (
            refused.related[0].file.as_deref(),
            refused.related[0].field.as_str()
        ),
        (Some("gw.atomos.yaml"), "hardware")
    );
    assert_eq!(refused.related[0].location.line, 1);

    // With no `hardware` at all, there is no line to point at but the network.
    let refused = expect_contradiction_on(WIRELESS, wifi);
    assert_eq!(refused.primary.field, "networks.wifi.ssid");
    assert_eq!(refused.related, []);
}

/// A desk behind somebody else's router, answering SSH there (Q-330): the
/// network `home`, as the project says it, and what the desk says on it.
fn behind(home: &str, on_it: &str) -> (String, String) {
    (
        format!("networks:\n  - name: home\n{home}"),
        format!(
            "networks:\n  - network: home\n{on_it}users:\n  - name: nick\n    service: \
             false\nssh:\n  \
             reachable_from: [home]\n  users:\n    - user: nick\n      keys:\n        \
             - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host\n"
        ),
    )
}

#[test]
fn a_fixed_address_on_a_way_out_nobody_tells_a_resolver_says_its_own() {
    // Behind somebody else's router at a fixed address: no DHCP server and
    // no provider of the project tells it a resolver, so it writes them.
    let home = "networks:\n  - name: home\n    internet: outbound\n";
    let fixed = "networks:\n  - network: home\n    address: 192.168.1.20/24\n    \
                 gateway: 192.168.1.1\n";
    let c = expect_contradiction_on(home, fixed);
    assert_eq!(c.problem, "nothing tells this machine a resolver to ask");
    assert_eq!(
        (
            c.path.as_str(),
            c.primary.field.as_str(),
            c.primary.location.line
        ),
        ("gw.atomos.yaml", "networks.address", 3)
    );
    assert!(c.remedy.contains("`dns.upstream`"), "{}", c.remedy);
    accepts_on(
        home,
        &format!("{fixed}dns:\n  upstream: [192.168.1.1, 9.9.9.9]\n  tls_name: none\n"),
    );
    // A fixed address with no way out asks nothing beyond its network.
    accepts_on(
        "networks:\n  - name: storage\n    internet: none\n",
        "networks:\n  - network: storage\n    address: 10.0.0.2/24\n",
    );
}

#[test]
fn ssh_behind_somebody_else_s_router_is_accepted_from_a_subnet_that_is_written() {
    // An inward network: SSH answers there, from the network's own subnet.
    for (home, on_it) in [
        ("    internet: outbound\n    range: 192.168.1.0/24\n", ""),
        (
            "    internet: outbound\n",
            "    address: 192.168.1.20/24\n    gateway: 192.168.1.1\ndns:\n  \
             upstream: [192.168.1.1, 9.9.9.9]\n  tls_name: none\n",
        ),
        // Where the internet is not behind it, the interface is enough.
        ("    internet: none\n", ""),
    ] {
        let (project, machine) = behind(home, on_it);
        accepts_on(&project, &machine);
    }
    let (project, machine) = behind("    internet: outbound\n", "");
    let c = expect_contradiction_on(&project, &machine);
    assert_eq!(
        c.problem,
        "\"home\", which the internet is behind, opens tcp/22 -- ssh, which this file asked for \
         -- and nothing says the subnet it is accepted from"
    );
    assert_eq!(c.path, "atomos.project.yaml");
    assert_eq!(
        (c.primary.field.as_str(), c.primary.location.line),
        ("networks.internet", 3)
    );
    assert_eq!(
        (
            c.related[0].file.as_deref(),
            c.related[0].field.as_str(),
            c.related[0].location.line
        ),
        (Some("gw.atomos.yaml"), "networks.address", 2)
    );
    assert!(
        c.remedy
            .starts_with("write the network's range, e.g. `range: 192.168.1.0/24`"),
        "{}",
        c.remedy
    );
}

#[test]
fn a_network_behind_somebody_else_s_router_with_nothing_inward_needs_no_range() {
    accepts_on(
        "networks:\n  - name: home\n    internet: outbound\n",
        "networks:\n  - network: home\n",
    );
}

#[test]
fn an_address_written_beside_a_session_is_refused() {
    // A PPPoE session hands the machine its address: a second source of it
    // is a field somebody will later believe.
    let c = expect_contradiction_on(
        "networks:\n  - name: wan\n    internet: none\n",
        indoc! {"
            networks:
              - network: wan
                address: dhcp
                pppoe:
                  username: ISP-user
                  password: vault:pppoe-isp
            vault:
              unlock: passphrase
        "},
    );
    assert_eq!(c.problem, "two sources of the address on \"wan\"");
    assert_eq!(
        (c.primary.field.as_str(), c.primary.location.line),
        ("networks.address", 3)
    );
    assert_eq!(c.related[0].field, "networks.pppoe");
    assert!(c.remedy.contains("take `address` out"), "{}", c.remedy);
}

#[test]
fn a_pppoe_connection_with_its_credentials_is_accepted() {
    accepts_on(
        "networks:\n  - name: wan\n    vlan: 7\n    internet: none\n",
        indoc! {"
            networks:
              - network: wan
                pppoe:
                  username: ISP-user-12345
                  password: vault:pppoe-isp
            vault:
              unlock: passphrase
        "},
    );
}

#[test]
fn a_device_a_session_runs_over_is_named_apart_from_every_network() {
    // Q-112: the port and the VLAN device of a PPPoE session have names of
    // their own, and a name is one device's. No network's name has the
    // underscore they end in; two sessions whose names are cut alike to fit
    // the kernel's fifteen characters would still share one.
    let project = "networks:\n  - name: uplink-office-a\n    internet: exposed\n  \
                   - name: uplink-office-b\n    internet: none\n";
    let source = "networks:\n  - network: uplink-office-a\n    pppoe:\n      username: isp\n      \
                  password: vault:isp\n  - network: uplink-office-b\n    pppoe:\n      \
                  username: isp\n      password: vault:isp\nvault:\n  unlock: passphrase\n";
    let error = on(project, source).expect_err("one name, two devices");
    let said = error.to_string();
    assert!(
        said.contains("the PPPoE session \"uplink-office-b\" runs over \"uplink-off_port\""),
        "{said}"
    );
    accepts_on(
        &project.replace("uplink-office-b", "branch"),
        &source.replace("uplink-office-b", "branch"),
    );
}

#[test]
fn whether_clients_reach_each_other_is_said_where_this_machine_runs_the_network() {
    // Q-199 as changed by Q-492, equivalence partitions of `isolation`:
    // absent, the standard -- its clients kept apart; `none`, the weakening,
    // read; `clients`, the standard written, refused at its line (decision
    // 0100), as `dnssec: true` is.
    let on = |written: &str| gateway(10).replace("vlan: 10\n", &format!("vlan: 10\n{written}"));
    for (written, said) in [
        ("", atomos_config::schema::networks::Isolation::Clients),
        (
            "    isolation: none\n",
            atomos_config::schema::networks::Isolation::None,
        ),
    ] {
        let machine = accepts_on(&on(written), &providing(UPSTREAM));
        assert_eq!(
            machine.networks[0].isolation_or_default(),
            said,
            "{written:?}"
        );
    }
    let refused = expect_invalid_on(&on("    isolation: clients\n"), &providing(UPSTREAM));
    assert_eq!(refused.field, "networks.isolation", "{refused}");
    assert_eq!(refused.found, "isolation: clients", "{refused}");
    assert!(
        refused.problem.contains("the standard written"),
        "{refused}"
    );
    assert!(refused.remedy.contains("Q-492"), "{refused}");
}

/// A project under `office.example.com` whose router hands addresses out on
/// `lan`, a network named so and declaring `subdomain` where that is
/// written.
fn naming_project(lan: &str, subdomain: &str) -> String {
    format!(
        "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n  \
         - name: {lan}\n    range: 192.168.10.0/24\n    vlan: 10\n{subdomain}    \
         dhcp: 192.168.10.100-192.168.10.200\n"
    )
}

/// The router that runs `lan`, with `rest` after its blocks.
fn router_of(lan: &str, rest: &str) -> String {
    format!(
        "networks:\n  - network: uplink\n  - network: {lan}\n    role: provider\n{UPSTREAM}\
         vault:\n  unlock: passphrase\n{rest}"
    )
}

/// One test of the router's, asked from `lan`.
fn testing(lan: &str, kind: &str) -> String {
    router_of(
        lan,
        &format!("tests:\n  - name: named\n    {kind}\n    from: {lan}\n"),
    )
}

#[test]
fn a_network_named_as_a_public_page_is_refused_naming_both() {
    // Decision 0076: www's clients are named under www.office.example.com,
    // which the router's own test says it serves a certificate for.
    let refused = expect_contradiction_on(
        &naming_project("www", ""),
        &testing("www", "tls: www.office.example.com"),
    );
    assert_eq!(
        refused.problem,
        "\"www\" names its clients under www.office.example.com, which is a name a test says \
         is served a certificate: www.office.example.com"
    );
    // Said of the machine's file: the network it runs, and its test.
    assert_eq!(refused.path, "gw.atomos.yaml");
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.name", 3)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("tests.tls", 11)
    );
    assert!(
        refused.remedy.contains("hidden from the network's clients")
            && refused.remedy.contains("`subdomain: lan`, or another name"),
        "{refused}"
    );
    // A network named lan is told of another subdomain than its own name.
    let lan = expect_contradiction_on(
        &naming_project("lan", ""),
        &testing("lan", "tls: lan.office.example.com"),
    );
    assert!(lan.remedy.contains("`subdomain: private`"), "{lan}");
    // A declared subdomain is the line, and the fix another one.
    let declared = expect_contradiction_on(
        &naming_project("private", "    subdomain: www\n"),
        &router_of(
            "private",
            "tests:\n  - name: named\n    tls: www.office.example.com\n    from: private\n",
        ),
    );
    assert_eq!(declared.primary.field, "networks.subdomain");
    assert!(
        declared
            .remedy
            .contains("another `subdomain`, such as `subdomain: lan`"),
        "{declared}"
    );
    // Next to it, a network named by what it is.
    accepts_on(
        &naming_project("private", ""),
        &testing("private", "tls: www.office.example.com"),
    );
}

/// Verifies: S-NAME-5.
#[test]
fn a_name_the_machine_serves_under_a_network_s_subdomain_is_refused() {
    // Under lan.office.example.com only the clients' leases are answered:
    // a site the router serves there is hidden, or a client's to take.
    for (kind, field) in [
        ("tls: wiki.lan.office.example.com:8443", "tests.tls"),
        ("audit: wiki.lan.office.example.com", "tests.audit"),
        (
            "http: https://wiki.lan.office.example.com/health",
            "tests.http",
        ),
    ] {
        let refused = expect_contradiction_on(&naming_project("lan", ""), &testing("lan", kind));
        assert_eq!(
            refused.problem,
            "\"lan\" names its clients under lan.office.example.com, which holds {what}: \
             wiki.lan.office.example.com"
                .replace(
                    "{what}",
                    match field {
                        "tests.tls" => "a name a test says is served a certificate",
                        "tests.audit" => "a name a test has audited",
                        _ => "a page a test asks for",
                    }
                ),
            "{kind}"
        );
        assert_eq!(refused.related[0].field, field, "{kind}");
        assert_eq!(
            refused.related[0].note,
            "wiki.lan.office.example.com is under lan.office.example.com"
        );
    }
    // Its own name there is the zone's to answer, and an audit of its SSH
    // server names nothing.
    accepts_on(
        &naming_project("lan", ""),
        &testing("lan", "tls: gw.lan.office.example.com"),
    );
    accepts_on(&naming_project("lan", ""), &testing("lan", "audit: ssh"));
}

#[test]
fn a_name_the_machine_reaches_is_refused_at_a_subdomain_and_free_below_it() {
    // A name asked of the resolver is hidden where it is the zone ...
    let refused = expect_contradiction_on(
        &naming_project("www", ""),
        &testing("www", "resolves: WWW.office.example.com."),
    );
    assert_eq!(refused.related[0].field, "tests.resolves");
    assert!(
        refused
            .problem
            .ends_with("which is a name a test asks the resolver for: www.office.example.com"),
        "{refused}"
    );
    // ... and a client's lease below it, which is what the zone answers.
    accepts_on(
        &naming_project("www", ""),
        &testing("www", "resolves: laptop.www.office.example.com"),
    );
    // A test that holds where the name is not answered names none in use.
    accepts_on(
        &naming_project("www", ""),
        &testing("www", "resolves: www.office.example.com\n    holds: false"),
    );
}

#[test]
fn a_network_named_as_the_machine_is_refused() {
    // A name is one thing's (Q-331): never a machine's and a network's.
    let named_alike = expect_contradiction_on(&naming_project("gw", ""), &router_of("gw", ""));
    assert_eq!(named_alike.problem, "\"gw\" names a machine and a network");
    assert_eq!(named_alike.primary.field, "machines.name");
    assert_eq!(named_alike.related[0].field, "networks.name");
    // Nor is the machine's name hidden under a subdomain called so.
    let hidden = expect_contradiction_on(
        &naming_project("private", "    subdomain: gw\n"),
        &router_of("private", ""),
    );
    assert_eq!(hidden.path, "atomos.project.yaml");
    assert_eq!(hidden.primary.field, "networks.subdomain");
    assert_eq!(
        (
            hidden.related[0].field.as_str(),
            hidden.related[0].location.line
        ),
        ("machines.name", 12)
    );
    assert!(
        hidden
            .problem
            .ends_with("which is this machine's name: gw.office.example.com"),
        "{hidden}"
    );
}

#[test]
fn a_network_named_as_a_server_the_machine_reaches_is_refused() {
    let kiosk = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
                 https://www.office.example.com:8443/welcome\n";
    let time = "time:\n  servers: [192.0.2.1, www.office.example.com]\n";
    let dyndns2 = "dyndns:\n  dyndns2: https://www.office.example.com/nic/update\n  username: \
                   office\n  password: vault:dyndns\n";
    let rfc2136 = "dyndns:\n  rfc2136: www.office.example.com:5353\n  key_name: office-update\n  \
                   key: vault:tsig\n";
    // The servers the project keeps time from are the project's own lines.
    for (project, rest, field) in [
        ("", kiosk, "kiosk.url"),
        (time, "", "time.servers"),
        ("", dyndns2, "dyndns.dyndns2"),
        ("", rfc2136, "dyndns.rfc2136"),
    ] {
        let refused = expect_contradiction_on(
            &format!("{}{project}", naming_project("www", "")),
            &router_of("www", rest),
        );
        assert!(refused.related[0].field.ends_with(field), "{refused}");
        accepts_on(
            &format!("{}{project}", naming_project("private", "")),
            &router_of("private", rest),
        );
    }
}

#[test]
fn two_networks_a_machine_is_on_that_cover_one_address_are_refused() {
    // A network of somebody else's says no range: the address this machine
    // writes there says its network, and that one is the one it runs.
    let refused = expect_contradiction_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: lan
                range: 192.168.10.0/24
                vlan: 10
              - name: office
                internet: none
        "},
        "networks:\n  - network: lan\n    role: provider\n  - network: office\n    address: \
         192.168.10.200/24\n",
    );
    assert_eq!(
        refused.problem,
        "networks \"lan\" and \"office\" cover the same addresses"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.address", 5)
    );
    // Apart, both are the machine's.
    on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: lan
                range: 192.168.10.0/24
                vlan: 10
              - name: office
                internet: none
        "},
        "networks:\n  - network: lan\n    role: provider\n  - network: office\n    address: \
         192.168.20.200/24\nvault:\n  unlock: passphrase\n",
    )
    .expect("two networks apart");
}

/// Verifies: REQ-NET-875. Technique: partition. Oracle: specification.
/// A range written beside `address: dhcp` on a network that is no way out
/// stands (the coordinator's answer to the study leasewayout's Q1), and shares
/// no address with another network of the machine: neither the way out's subnet
/// nor its router, which its lease's table would answer for. Inputs: a range
/// apart, one inside the way out's range, one holding the way out's router
/// beside a fixed address. Decided by: the ranges, by hand; the refusal names
/// both lines.
#[test]
fn a_side_network_s_range_stands_apart_from_every_other_network_of_the_machine() {
    let project = |side: &str, way_out: &str| {
        format!(
            "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: outbound\n{way_out}  \
             - name: storage\n    range: {side}\n    internet: none\n"
        )
    };
    let learnt = "networks:\n  - network: wan\n    address: dhcp\n  - network: storage\n    \
                  address: dhcp\n";
    // A public range beside a lease, the internet not behind it: admitted.
    let config = on(
        &project("192.0.2.0/24", "    range: 192.168.1.0/24\n"),
        learnt,
    )
    .expect("a range beside a lease on a network that is no way out");
    let storage = config
        .networks
        .iter()
        .find(|network| network.name.value == "storage")
        .expect("storage");
    assert!(!storage.is_way_out());
    assert_eq!(
        storage.range.as_ref().map(|range| range.value.as_str()),
        Some("192.0.2.0/24")
    );
    // Inside the way out's range: refused, both lines named.
    let refused = expect_contradiction_on(
        &project("192.168.1.0/25", "    range: 192.168.1.0/24\n"),
        learnt,
    );
    assert_eq!(
        refused.problem,
        "the networks \"wan\" and \"storage\" cover the same addresses"
    );
    assert_eq!(refused.primary.field, "networks.range");
    assert_eq!(refused.related[0].field, "networks.range");
    // Holding the way out's router, beside its fixed address: refused.
    let refused = expect_contradiction_on(
        &project("198.51.100.0/28", ""),
        "networks:\n  - network: wan\n    address: 198.51.100.20/24\n    gateway: \
         198.51.100.1\n  - network: storage\n    address: dhcp\n",
    );
    assert_eq!(
        refused.problem,
        "networks \"wan\" and \"storage\" cover the same addresses"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.related[0].field.as_str()
        ),
        ("networks.range", "networks.address")
    );
    // Wider than a lease's route may be: refused at the range, whatever it
    // shares with nothing else.
    for wide in ["0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/7"] {
        let refused = expect_contradiction_on(&project(wide, ""), learnt);
        assert_eq!(
            refused.problem,
            "the range of \"storage\", which is no way out, is wider than a /8"
        );
        assert_eq!(refused.primary.field, "networks.range");
    }
    on(&project("10.0.0.0/8", ""), learnt).expect("a /8 is as wide as a lease's route");
}

/// The project file of a network, `hall`, that no machine of the project
/// provides -- somebody else's router does -- with `served`, a field only
/// its provider acts on, written at line 6; `gw` joins it.
fn hall_with(served: &str) -> String {
    format!(
        "domain: home.arpa\nnetworks:\n  - name: hall\n    range: 192.168.40.0/24\n    \
         internet: outbound\n{served}"
    )
}

/// `gw`, joining `hall` and asking it for an address.
const ON_HALL: &str = "networks:\n  - network: hall\n    address: dhcp\n";

/// The refusal of `served` on `hall`: at its value, line 6 and `column`,
/// naming the field and the network, and saying who would act on it.
fn refused_on_hall(served: &str, field: &str, column: u64) {
    let refused = expect_invalid_on(&hall_with(served), ON_HALL);
    assert_eq!(
        (
            refused.path.as_str(),
            refused.field.as_str(),
            refused.location.line,
            refused.location.column
        ),
        ("atomos.project.yaml", field, 6, column),
        "{refused}"
    );
    let leaf = field.trim_start_matches("networks.");
    assert_eq!(refused.found, format!("`{leaf}` on \"hall\""), "{refused}");
    assert!(
        refused.remedy.contains("its provider is somebody else"),
        "{refused}"
    );
    // Where gw provides the network -- on its VLAN, the internet beyond
    // `wan` -- the field is the provider's own and is read.
    let provider = accepts_on(
        &format!(
            "domain: home.arpa\nnetworks:\n  - name: hall\n    range: 192.168.40.0/24\n    \
             vlan: 40\n{served}  - name: wan\n    internet: exposed\n"
        ),
        &format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: hall\n    role: provider\n  \
             - network: wan\n{UPSTREAM}firewall:\n  routes:\n    - from: hall\n      to: wan\n"
        ),
    );
    let hall = &provider.networks[0];
    let read = match leaf {
        "subdomain" => hall.subdomain.is_some(),
        "isolation" => hall.isolation.is_some(),
        "rate" => hall.rate.is_some(),
        "upload" => hall.upload.is_some(),
        "download" => hall.download.is_some(),
        "connections" => hall.connections.is_some(),
        _ => hall.dhcp.is_some(),
    };
    assert!(read, "{leaf} read where gw provides hall");
}

#[test]
fn a_subdomain_on_a_network_nobody_of_the_project_provides_is_refused() {
    // Its names are served by its provider, which is nobody here: the
    // subdomain would name nothing.
    refused_on_hall("    subdomain: hall\n", "networks.subdomain", 16);
}

#[test]
fn clients_isolated_on_a_network_nobody_of_the_project_provides_is_refused() {
    // Only its provider keeps its clients apart, or lets them reach each
    // other: `isolation: none` here would say what somebody else decides.
    refused_on_hall("    isolation: none\n", "networks.isolation", 16);
}

#[test]
fn a_rate_or_ceilings_on_a_network_nobody_of_the_project_provides_are_refused() {
    // What its clients start is held where they start it, at its provider,
    // which is nobody here: each would be read and dropped (roadmap M5.64).
    refused_on_hall("    rate: 1MiB/s\n", "networks.rate", 11);
    refused_on_hall("    upload: 1MiB/s\n", "networks.upload", 13);
    refused_on_hall("    download: 1MiB/s\n", "networks.download", 15);
    refused_on_hall(
        "    connections: { concurrent: 64 }\n",
        "networks.connections",
        18,
    );
}

#[test]
fn a_network_s_rate_and_ceilings_are_its_provider_s_alone() {
    // A machine that joins the network a project's router provides holds
    // nothing of its clients: the fields reach the provider, as isolation
    // does, and nobody else.
    let project = "domain: home.arpa\nnetworks:\n  - name: hall\n    range: 192.168.40.0/24\n    \
                   vlan: 40\n    rate: 1MiB/s\n    connections: { concurrent: 64 }\n  - name: \
                   wan\n    internet: exposed\nname: gw\nmachines:\n  - name: gw\n    instances: \
                   one\n  - name: desk\n    instances: one\n";
    let gw = format!(
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: hall\n    role: provider\n  - \
         network: wan\n{UPSTREAM}firewall:\n  routes:\n    - from: hall\n      to: wan\n"
    );
    let assembled = atomos_config::recommended::by_name(
        project,
        &[
            ("gw", gw.as_str()),
            ("desk", "networks:\n  - network: hall\n"),
        ],
    )
    .unwrap_or_else(|error| panic!("accepted: {}", atomos_error::said(&error)));
    let of = |name: &str| {
        assembled
            .iter()
            .find(|config| config.name.value == name)
            .expect("assembled")
    };
    let provider = of("gw");
    assert!(provider.networks[0].rate.is_some());
    assert!(provider.networks[0].connections.is_some());
    let desk = of("desk");
    assert!(desk.networks[0].rated().is_none());
    assert!(desk.networks[0].connections.is_none());
}

#[test]
fn a_dhcp_run_on_a_network_nobody_of_the_project_provides_is_refused() {
    // Its addresses are handed out by its provider, not by a machine of
    // the project.
    refused_on_hall(
        "    dhcp: 192.168.40.100-192.168.40.200\n",
        "networks.dhcp",
        11,
    );
}

/// A project of `count` networks on VLANs 1 to `count`, and the machine
/// that joins each of them -- tagged on the bond `trunk` of `cards` cards,
/// where there are any, the first untagged -- with `more` after them.
fn joining(count: u16, cards: usize, more: &str) -> (String, String) {
    let project = (1..=count).fold(String::new(), |mut text, number| {
        write!(
            text,
            "  - name: n{number}\n    vlan: {number}\n    internet: none\n"
        )
        .expect("a string takes what is written");
        text
    });
    let socket = |number: u16| {
        if cards == 0 {
            String::new()
        } else {
            format!("    socket: trunk\n    tagged: {}\n", number > 1)
        }
    };
    let machine = (1..=count).fold(String::new(), |mut text, number| {
        write!(text, "  - network: n{number}\n{}", socket(number))
            .expect("a string takes what is written");
        text
    });
    let bonds = if cards == 0 {
        String::new()
    } else {
        let sockets: Vec<String> = (0..cards)
            .map(|card| format!("pci-0000:03:00.{card}"))
            .collect();
        format!(
            "bonds:\n  - name: trunk\n    mode: lacp\n    sockets: [{}]\n",
            sockets.join(", ")
        )
    };
    (
        format!("networks:\n{project}"),
        format!("networks:\n{machine}{more}{bonds}"),
    )
}

#[test]
fn the_ingress_program_protects_as_many_networks_as_its_table_holds_and_no_more() {
    // A configuration whose networks the XDP ingress program
    // would judge at more places than its table of interfaces holds is
    // refused before the build, naming the number and the limit (decision
    // 0086; archreview-r39 R39-10). Technique: boundary (256 and 257
    // networks of one port each); oracle: specification -- the 256 entries
    // of the program's `interfaces` table (`ingress.c`).
    let (project, machine) = joining(256, 0, "");
    let config = accepts_on(&project, &machine);
    assert_eq!(atomos_config::ingress::attachments(&config).len(), 256);
    let (project, machine) = joining(257, 0, "");
    let c = expect_contradiction_on(&project, &machine);
    assert_eq!(
        c.problem,
        "the XDP ingress program would judge this machine's networks at 257 places -- a port or \
         a bond's card, each with its VLAN -- and its table holds 256"
    );
    assert_eq!(
        (
            c.primary.field.as_str(),
            c.primary.location.line,
            c.primary.note.as_str()
        ),
        (
            "networks.name",
            258,
            "\"n257\": its places run past the 256 the table holds"
        )
    );
    assert_eq!(
        (c.related[0].location.line, c.related[0].note.as_str()),
        (257, "\"n256\": the last network the table has room for")
    );
    assert!(
        c.remedy.contains("give the networks past it"),
        "{}",
        c.remedy
    );
}

#[test]
fn each_card_of_a_bond_is_a_place_the_ingress_program_judges_its_networks_at() {
    // A network on a bond is judged on each of the bond's
    // cards, an entry each (decision 0086), so the table's room is counted
    // in cards. Technique: boundary (128 and 129 networks on a bond of two
    // cards, 256 and 258 places); oracle: specification.
    let (project, machine) = joining(128, 2, "");
    accepts_on(&project, &machine);
    let (project, machine) = joining(129, 2, "");
    let c = expect_contradiction_on(&project, &machine);
    assert!(c.problem.contains(" at 258 places "), "{}", c.problem);
    assert_eq!(
        (c.primary.note.as_str(), c.related[0].note.as_str()),
        (
            "\"n129\": its places run past the 256 the table holds",
            "\"n128\": the last network the table has room for"
        )
    );
}

#[test]
fn a_session_past_the_ingress_program_s_networks_is_none_of_them() {
    // The program is attached for no PPPoE session, which
    // carries no hardware address, so one does not count against its table
    // (decision 0086). Technique: partition (a session as the 257th
    // network); oracle: specification.
    let session = "  - network: wan\n    pppoe:\n      username: ISP-user\n      \
                   password: vault:pppoe-isp\nvault:\n  unlock: passphrase\n";
    let (mut project, machine) = joining(256, 0, session);
    project.push_str("  - name: wan\n    vlan: 4000\n    internet: none\n");
    let config = accepts_on(&project, &machine);
    assert_eq!(config.networks.len(), 257);
    assert_eq!(atomos_config::ingress::attachments(&config).len(), 256);
}
