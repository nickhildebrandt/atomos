// SPDX-License-Identifier: Apache-2.0

//! Networks that contradict each other or the machine: names, addresses,
//! VLANs, subdomains, DHCP ranges, wireless links, and a network behind
//! somebody else's router.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::{expect_contradiction, expect_invalid};

#[test]
fn two_networks_under_one_name_are_rejected_naming_both() {
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 10
            address: 192.168.10.1/24
          - name: private
            role: provider
            vlan: 20
            address: 192.168.20.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.location.line, 10);
    assert_eq!(
        c.related[0].location.line, 6,
        "the first one must be named too"
    );
}

#[test]
fn a_provider_that_asks_for_an_address_is_rejected() {
    for address in ["dhcp", "pppoe"] {
        let c = expect_contradiction(&format!(
            "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
             networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    address: {address}\n"
        ));
        assert_eq!(c.primary.field, "networks.role");
        assert_eq!(c.related[0].field, "networks.address");
        assert!(
            c.remedy.contains("nobody else on this network to ask"),
            "{}",
            c.remedy
        );
    }
}

#[test]
fn a_consumer_may_ask_for_an_address() {
    accepts("name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: dhcp\n");
}

#[test]
fn no_interface_sits_on_an_address_no_host_holds() {
    // Whatever the role: a consumer on its network's broadcast address
    // answers every ARP query for the whole segment, and a provider there
    // has clients looking for it at an address nobody can answer from.
    for role in ["role: provider\n    vlan: 20", "role: consumer"] {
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
            let invalid = expect_invalid(&format!(
                "name: gw\nnetworks:\n  - name: lan\n    {role}\n    address: {address}\n"
            ));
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
        accepts(&format!(
            "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: {address}\n"
        ));
    }
}

#[test]
fn an_upstream_resolver_cannot_be_this_machine() {
    // Forwarding to ourselves is the loop the loopback refusal is about, by
    // another address: every query waits for itself and times out.
    for (resolver, expected) in [
        ("192.168.10.1", "this machine's own address"),
        ("192.168.10.255", "broadcast address"),
    ] {
        let c = expect_contradiction(&format!(
            "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
             networks:\n  - name: lan\n    role: provider\n    vlan: 20\n    \
             address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  upstream: [9.9.9.9, {resolver}]\n"
        ));
        assert!(
            c.problem.contains(expected),
            "for {resolver}: {}",
            c.problem
        );
        assert_eq!(c.primary.field, "dns.upstream");
        assert_eq!(c.related[0].field, "networks.address");
    }
}

#[test]
fn the_far_end_of_a_point_to_point_link_may_be_the_resolver() {
    // A /31 has no broadcast address: 100.64.0.1 is the provider's router
    // across the link from 100.64.0.0, and often its resolver too.
    let file = |resolver: &str| {
        format!(
            "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
             networks:\n  - name: lan\n    role: provider\n    vlan: 20\n    \
             address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    \
             address: 100.64.0.0/31\n    internet: exposed\n    gateway: 100.64.0.1\ndns:\n  upstream: [{resolver}, 9.9.9.9]\n"
        )
    };
    accepts(&file("100.64.0.1"));
    let c = expect_contradiction(&file("100.64.0.0"));
    assert!(c.problem.contains("own address"), "{}", c.problem);
}

#[test]
fn a_provider_needs_room_to_hand_out_addresses() {
    for address in ["192.168.10.1/31", "192.168.10.1/32"] {
        let c = expect_contradiction(&format!(
            "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
             networks:\n  - name: lan\n    role: provider\n    vlan: 30\n    address: {address}\n"
        ));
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
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 30
            address: 192.168.10.1/24
          - name: guest
            role: provider
            vlan: 40
            address: 192.168.10.129/25
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert!(c.problem.contains("same addresses"), "{}", c.problem);
    assert_eq!(c.primary.location.line, 13);
    assert_eq!(c.related[0].location.line, 9);
}

#[test]
fn networks_that_do_not_overlap_are_accepted() {
    accepts(indoc! {"
        name: gw
        domain: home.arpa
        networks:
          - name: private
            role: provider
            vlan: 50
            address: 192.168.10.1/24
          - name: guest
            role: provider
            vlan: 60
            address: 192.168.20.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "});
}

fn nets(body: &str) -> String {
    format!("name: gw\n{body}")
}

/// The same, on a machine that serves a network, which needs the instance's
/// domain (Q-278) -- and with it the vault its CA's root is in.
fn under_the_domain(body: &str) -> String {
    format!("name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n{body}")
}

#[test]
fn two_networks_on_one_vlan_are_refused() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
            vlan: 10
          - name: guest
            role: provider
            address: 192.168.20.1/24
            vlan: 10
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    assert_eq!(c.primary.field, "networks.vlan");
    assert!(c.remedy.contains("one broadcast domain"), "{}", c.remedy);
}

#[test]
fn two_networks_the_internet_reaches_into_say_which_is_taken_first() {
    // Two places a public address comes from, and no priority (Q-272):
    // which one an opening or a peer's endpoint means is nobody's choice.
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: wan-a
            role: consumer
            address: dhcp
            internet: exposed
          - name: wan-b
            role: consumer
            address: dhcp
            internet: exposed
            priority: 2
    "}));
    assert!(
        c.problem.contains(
            "two networks the internet reaches into, and no priority says which one the machine \
             goes out by first"
        ),
        "{}",
        c.problem
    );
    assert_eq!(c.primary.field, "networks.internet");
    assert_eq!(
        (c.primary.location.line, c.related[0].location.line),
        (10, 6)
    );
    assert!(
        c.remedy.contains("write `priority:` on each"),
        "{}",
        c.remedy
    );
}

/// A machine with two ways out: `first` and `second` are what each says
/// beside its address.
fn two_ways_out(first: &str, second: &str) -> String {
    nets(&format!(
        "networks:\n  - name: fibre\n    role: consumer\n    address: dhcp\n    \
         internet: exposed\n{first}  - name: lte\n    role: consumer\n    address: dhcp\n    \
         internet: outbound\n{second}"
    ))
}

#[test]
fn several_ways_out_each_with_its_own_place_are_multi_wan() {
    accepts(&two_ways_out("    priority: 1\n", "    priority: 2\n"));
    // Two the internet reaches into, ordered.
    accepts(&nets(indoc! {"
        networks:
          - name: fibre
            role: consumer
            address: dhcp
            internet: exposed
            priority: 1
          - name: dsl
            role: consumer
            address: pppoe
            internet: exposed
            priority: 2
            pppoe:
              username: isp-user
              password: vault:pppoe-isp
        vault:
          unlock: passphrase
    "}));
}

#[test]
fn a_way_out_among_several_with_no_priority_is_refused_naming_both() {
    let c = expect_contradiction(&two_ways_out("    priority: 1\n", ""));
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
    let c = expect_contradiction(&two_ways_out("    priority: 1\n", "    priority: 1\n"));
    assert_eq!(c.problem, "two ways out at priority 1");
    assert_eq!(c.primary.field, "networks.priority");
    assert_eq!(
        (c.primary.location.line, c.related[0].location.line),
        (12, 7)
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
    let one = expect_invalid(&nets(indoc! {"
        networks:
          - name: fibre
            role: consumer
            address: dhcp
            internet: exposed
            priority: 1
    "}));
    assert_eq!(one.field, "networks.priority");
    assert_eq!(one.location.line, 7);
    assert!(
        one.problem.contains("the machine's one way out"),
        "{}",
        one.problem
    );
    // On a network the internet is not behind.
    let none = expect_invalid(&two_ways_out(
        "    priority: 1\n",
        "    priority: 2\n  - name: office\n    role: consumer\n    address: dhcp\n    \
         priority: 3\n",
    ));
    assert!(
        none.problem.contains("\"office\", which is no way out"),
        "{}",
        none.problem
    );
    // And at 0, which is no place.
    let zero = expect_invalid(&two_ways_out("    priority: 0\n", "    priority: 1\n"));
    assert_eq!(zero.problem, "priority 0 on \"fibre\"");
    assert!(zero.remedy.contains("count from 1"), "{}", zero.remedy);
}

#[test]
fn the_internet_is_never_behind_a_network_we_run() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: private
            role: provider
            vlan: 180
            address: 192.168.10.1/24
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    assert_eq!(c.primary.field, "networks.role");
    assert!(
        c.remedy.contains("the network somebody else runs"),
        "{}",
        c.remedy
    );
}

#[test]
fn a_subdomain_needs_a_network_we_run_and_a_domain() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            subdomain: lan
    "}));
    assert_eq!(
        c.related[0].note,
        "consumer: somebody else answers DNS here"
    );

    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: private
            role: provider
            vlan: 190
            address: 192.168.10.1/24
            subdomain: lan
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    assert!(c.problem.contains("no domain"), "{}", c.problem);
    assert_eq!(
        c.primary.field, "networks.subdomain",
        "said of the subdomain, not of the network served"
    );
}

#[test]
fn a_machine_that_serves_a_network_needs_the_instance_s_domain() {
    // Q-278: the names it hands out there -- its own, its clients' -- and the
    // certificates the internal CA issues for them are under the instance's
    // domain; a name made up beside it would be one nobody owns.
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
          - name: private
            role: provider
            vlan: 10
            address: 192.168.10.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.field, "networks.role");
    assert_eq!(c.primary.location.line, 8, "the role of the network served");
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
    accepts(&under_the_domain(
        "networks:\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: \
         exposed\n  - name: private\n    role: provider\n    vlan: 10\n    address: \
         192.168.10.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    ));
}

#[test]
fn a_machine_that_only_joins_networks_needs_no_domain() {
    // Somebody else's names on each: nothing of the instance's is handed out.
    accepts(indoc! {"
        name: desk
        networks:
          - name: office
            role: consumer
            address: dhcp
            internet: outbound
          - name: lab
            role: consumer
            address: 10.0.0.5/24
    "});
}

#[test]
fn two_networks_cannot_answer_under_one_subdomain() {
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: office.example.com
        networks:
          - name: private
            role: provider
            vlan: 200
            address: 192.168.10.1/24
            subdomain: lan
          - name: guest
            role: provider
            vlan: 210
            address: 192.168.20.1/24
            subdomain: lan
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.field, "networks.subdomain");
}

#[test]
fn a_network_that_hands_addresses_out_answers_under_its_name() {
    // Decision 0076: private declares no subdomain and hands addresses out,
    // so its clients are named under private -- which guest declares too,
    // before it or after it.
    let private = "  - name: private\n    role: provider\n    vlan: 200\n    \
                   address: 192.168.10.1/24\n    dhcp:\n      \
                   range: 192.168.10.100-192.168.10.200\n";
    let guest = "  - name: guest\n    role: provider\n    vlan: 210\n    \
                 address: 192.168.20.1/24\n    subdomain: private\n";
    let wan = "  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n";
    let with = |networks: &str| {
        format!(
            "name: gw\ndomain: office.example.com\nnetworks:\n{networks}{wan}dns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\n"
        )
    };
    let after = expect_contradiction(&with(&format!("{private}{guest}")));
    assert_eq!(after.problem, "two networks answer under \"private\"");
    assert_eq!(
        (after.primary.field.as_str(), after.primary.location.line),
        ("networks.subdomain", 14)
    );
    assert_eq!(
        (
            after.related[0].field.as_str(),
            after.related[0].location.line
        ),
        ("networks.name", 4)
    );
    assert!(after.remedy.contains("answers under its name"), "{after}");
    let before = expect_contradiction(&with(&format!("{guest}{private}")));
    assert_eq!(
        (before.primary.field.as_str(), before.primary.location.line),
        ("networks.name", 9)
    );
    assert_eq!(before.related[0].field, "networks.subdomain");
}

#[test]
fn we_do_not_hand_out_addresses_on_somebody_elses_network() {
    let c = expect_contradiction(&nets(indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            dhcp:
              range: 192.168.1.100-192.168.1.200
    "}));
    assert!(c.remedy.contains("two DHCP servers"), "{}", c.remedy);
}

#[test]
fn a_dhcp_range_outside_its_own_network_is_refused() {
    // Wholly outside, or reaching out of it at either end.
    for range in [
        "192.168.99.100-192.168.99.200",
        "192.168.10.100-192.168.11.20",
        "192.168.9.250-192.168.10.20",
    ] {
        let c = expect_contradiction(&under_the_domain(&format!(
            "networks:\n  - name: private\n    role: provider\n    vlan: 220\n    \
             address: 192.168.10.1/24\n    dhcp:\n      range: {range}\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        )));
        assert!(
            c.problem.contains("not inside it"),
            "{range}: {}",
            c.problem
        );
        assert!(
            c.remedy.contains("cannot reach its gateway"),
            "{}",
            c.remedy
        );
    }
}

#[test]
fn a_dhcp_range_containing_the_gateway_is_refused() {
    // Some client would be handed the gateway's own address, and the network
    // would work until it did not -- at either end of the range as anywhere
    // in it.
    for (address, range) in [
        ("192.168.10.1", "192.168.10.1-192.168.10.200"),
        ("192.168.10.254", "192.168.10.100-192.168.10.254"),
        ("192.168.10.150", "192.168.10.100-192.168.10.200"),
    ] {
        let c = expect_contradiction(&under_the_domain(&format!(
            "networks:\n  - name: private\n    role: provider\n    vlan: 230\n    \
             address: {address}/24\n    dhcp:\n      range: {range}\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        )));
        assert!(c.problem.contains("own address"), "{range}: {}", c.problem);
    }
}

#[test]
fn a_dhcp_range_holds_no_network_or_broadcast_address() {
    // Inside the network by its mask, and still nobody's to be handed.
    for (range, expected) in [
        (
            "192.168.10.0-192.168.10.200",
            "starts at the network's own address",
        ),
        (
            "192.168.10.100-192.168.10.255",
            "ends at the network's broadcast address",
        ),
    ] {
        let c = expect_contradiction(&under_the_domain(&format!(
            "networks:\n  - name: private\n    role: provider\n    vlan: 230\n    \
             address: 192.168.10.1/24\n    dhcp:\n      range: {range}\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        )));
        assert!(c.problem.contains(expected), "for {range}: {}", c.problem);
        assert_eq!(c.primary.field, "networks.dhcp.range");
    }
    accepts(&under_the_domain(
        "networks:\n  - name: private\n    role: provider\n    vlan: 230\n    \
         address: 192.168.10.1/24\n    dhcp:\n      range: 192.168.10.2-192.168.10.254\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    ));
}

#[test]
fn being_a_wireless_access_point_is_refused_rather_than_ignored() {
    let c = expect_contradiction(&under_the_domain(indoc! {"
        networks:
          - name: private
            role: provider
            vlan: 240
            address: 192.168.10.1/24
            wifi:
              ssid: OfficeNet
              passphrase: vault:office-wifi
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    assert!(c.remedy.contains("does not run one"), "{}", c.remedy);
}

#[test]
fn joining_a_wireless_network_is_accepted() {
    accepts(&nets(indoc! {"
        drivers: [wifi]
        networks:
          - name: office
            role: consumer
            address: dhcp
            wifi:
              ssid: OfficeNet
              passphrase: vault:office-wifi
        vault:
          unlock: passphrase
    "}));
}

#[test]
fn a_wireless_network_needs_the_machine_to_say_it_has_a_wireless_card() {
    // Q-096: the hardware a machine has is something the configuration says.
    // Without `wifi` nothing installs the firmware, what authenticates, or the
    // table of where a card may transmit.
    let wifi = indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            wifi:
              ssid: OfficeNet
              passphrase: vault:office-wifi
        vault:
          unlock: passphrase
    "};

    // With other hardware named, that line is pointed at as the one to add to.
    let refused = expect_contradiction(&nets(&format!("drivers: [audio]\n{wifi}")));
    assert_eq!(refused.primary.field, "networks.wifi.ssid");
    assert_eq!(refused.primary.location.line, 8);
    assert!(
        refused.problem.contains("\"office\""),
        "{}",
        refused.problem
    );
    assert!(refused.remedy.contains("`wifi`"), "{}", refused.remedy);
    assert_eq!(refused.related.len(), 1);
    assert_eq!(refused.related[0].field, "drivers");
    assert_eq!(refused.related[0].location.line, 2);

    // With no `drivers` at all, there is no line to point at but the network.
    let refused = expect_contradiction(&nets(wifi));
    assert_eq!(refused.primary.field, "networks.wifi.ssid");
    assert_eq!(refused.related, []);
}

/// A desk behind somebody else's router, answering SSH there (Q-330).
fn behind(network: &str) -> String {
    format!(
        "name: desk\nnetworks:\n  - name: home\n    role: consumer\n{network}users:\n  - name: \
         nick\nssh:\n  reachable_from: [home]\n  users:\n    - user: nick\n      keys:\n        \
         - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host\n"
    )
}

#[test]
fn a_fixed_address_on_a_way_out_nobody_tells_a_resolver_says_its_own() {
    // Behind somebody else's router at a fixed address: no DHCP server and
    // no provider of the project tells it a resolver, so it writes them.
    let fixed = "name: files\nnetworks:\n  - name: home\n    role: consumer\n    address: \
                 192.168.1.20/24\n    gateway: 192.168.1.1\n    internet: outbound\n";
    let c = expect_contradiction(fixed);
    assert_eq!(c.problem, "nothing tells this machine a resolver to ask");
    assert_eq!(
        (c.primary.field.as_str(), c.primary.location.line),
        ("networks.address", 5)
    );
    assert!(c.remedy.contains("`dns.upstream`"), "{}", c.remedy);
    accepts(&format!(
        "{fixed}dns:\n  upstream: [192.168.1.1, 9.9.9.9]\n"
    ));
    // A fixed address with no way out asks nothing beyond its network.
    accepts(
        "name: files\nnetworks:\n  - name: storage\n    role: consumer\n    address: \
         10.0.0.2/24\n",
    );
}

#[test]
fn ssh_behind_somebody_else_s_router_is_accepted_from_a_subnet_that_is_written() {
    // An inward network: SSH answers there, from the network's own subnet.
    for network in [
        "    address: dhcp\n    internet: outbound\n    range: 192.168.1.0/24\n",
        "    address: 192.168.1.20/24\n    internet: outbound\n    gateway: 192.168.1.1\ndns:\n  \
         upstream: [192.168.1.1, 9.9.9.9]\n",
        // Where the internet is not behind it, the interface is enough.
        "    address: dhcp\n",
    ] {
        accepts(&behind(network));
    }
    let c = expect_contradiction(&behind("    address: dhcp\n    internet: outbound\n"));
    assert_eq!(
        c.problem,
        "\"home\", which the internet is behind, opens tcp/22 -- ssh, which this file asked for \
         -- and nothing says the subnet it is accepted from"
    );
    assert_eq!(
        (c.primary.field.as_str(), c.primary.location.line),
        ("networks.internet", 6)
    );
    assert_eq!(
        (c.related[0].field.as_str(), c.related[0].location.line),
        ("networks.address", 5)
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
    accepts(
        "name: desk\nnetworks:\n  - name: home\n    role: consumer\n    address: dhcp\n    \
         internet: outbound\n",
    );
}

#[test]
fn the_internet_is_behind_no_network_this_machine_runs_reaching_in_or_not() {
    for internet in ["exposed", "outbound"] {
        let c = expect_contradiction(&nets(&format!(
            "networks:\n  - name: private\n    role: provider\n    vlan: 180\n    address: \
             192.168.10.1/24\n    internet: {internet}\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\n"
        )));
        assert_eq!(c.primary.field, "networks.role");
        assert_eq!(
            c.related[0].note,
            format!("{internet}: and this machine would go out by it")
        );
    }
}

#[test]
fn dialling_pppoe_without_saying_who_is_logging_in_is_refused() {
    // A session that cannot log in, and nothing finds out until the machine is
    // on somebody's desk.
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: pppoe
    "});
    assert_eq!(c.primary.field, "networks.address");
    assert!(
        c.problem.contains("does not say who is logging in"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("vault:"), "{}", c.remedy);
}

#[test]
fn saying_who_is_logging_in_without_dialling_is_refused_too() {
    // Two fields nothing reads are two fields somebody will later believe.
    let c = expect_contradiction(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: dhcp
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
        vault:
          unlock: passphrase
    "});
    assert_eq!(c.primary.field, "networks.pppoe.username");
    assert_eq!(c.related[0].field, "networks.address");
    assert!(c.related[0].note.contains("dhcp"), "{}", c.related[0].note);
}

#[test]
fn a_pppoe_connection_with_its_credentials_is_accepted() {
    accepts(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: pppoe
            vlan: 7
            pppoe:
              username: ISP-user-12345
              password: vault:pppoe-isp
              authentication: ms_chap_v2
        vault:
          unlock: passphrase
    "});
}

#[test]
fn a_device_a_session_runs_over_is_named_apart_from_every_network() {
    // Q-112: the port and the VLAN device of a PPPoE session have names of
    // their own, and a name is one device's. No network's name has the
    // underscore they end in; two sessions whose names are cut alike to fit
    // the kernel's fifteen characters would still share one.
    let source = "name: gw\nnetworks:\n  - name: uplink-office-a\n    role: consumer\n    \
                  address: pppoe\n    pppoe:\n      username: isp\n      password: vault:isp\n    \
                  internet: exposed\n  - name: uplink-office-b\n    role: consumer\n    address: \
                  pppoe\n    pppoe:\n      username: isp\n      password: vault:isp\n\
                  vault:\n  unlock: passphrase\n";
    let error = atomos_config::read("gw.yaml", source).expect_err("one name, two devices");
    let said = error.to_string();
    assert!(
        said.contains("the PPPoE session \"uplink-office-b\" runs over \"uplink-off_port\""),
        "{said}"
    );
    atomos_config::read("gw.yaml", &source.replace("uplink-office-b", "branch"))
        .expect("named apart");
}

#[test]
fn whether_clients_reach_each_other_is_said_where_this_machine_runs_the_network() {
    // Q-199: a property of a network this machine runs; on one it only joins,
    // nothing between its clients passes here.
    let joined = expect_contradiction(
        "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
         clients: isolated\n",
    );
    assert_eq!(joined.primary.field, "networks.clients");
    assert!(joined.problem.contains("we do not run it"), "{joined:?}");
    for clients in ["together", "isolated"] {
        accepts(&format!(
            "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
             networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\n    clients: {clients}\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        ));
    }
}

/// A router under `office.example.com` that hands addresses out on `lan`,
/// a network named so and declaring `subdomain` where that is written, with
/// `rest` after its blocks.
fn naming(lan: &str, subdomain: &str, rest: &str) -> String {
    format!(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
         consumer\n    address: dhcp\n    internet: exposed\n  - name: {lan}\n    role: \
         provider\n    vlan: 10\n    address: 192.168.10.1/24\n{subdomain}    dhcp:\n      \
         range: 192.168.10.100-192.168.10.200\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\nvault:\n  unlock: passphrase\n{rest}"
    )
}

/// One test of the router's, asked from `lan`.
fn testing(lan: &str, kind: &str) -> String {
    naming(
        lan,
        "",
        &format!("tests:\n  - name: named\n    {kind}\n    from: {lan}\n"),
    )
}

#[test]
fn a_network_named_as_a_public_page_is_refused_naming_both() {
    // Decision 0076: www's clients are named under www.office.example.com,
    // which the router's own test says it serves a certificate for.
    let refused = expect_contradiction(&testing("www", "tls: www.office.example.com"));
    assert_eq!(
        refused.problem,
        "\"www\" names its clients under www.office.example.com, which is a name a test says \
         is served a certificate: www.office.example.com"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.name", 8)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("tests.tls", 20)
    );
    assert!(
        refused.remedy.contains("hidden from the network's clients")
            && refused.remedy.contains("`subdomain: lan`, or another name"),
        "{refused}"
    );
    // A network named lan is told of another subdomain than its own name.
    let lan = expect_contradiction(&testing("lan", "tls: lan.office.example.com"));
    assert!(lan.remedy.contains("`subdomain: private`"), "{lan}");
    // A declared subdomain is the line, and the fix another one.
    let declared = expect_contradiction(&naming(
        "private",
        "    subdomain: www\n",
        "tests:\n  - name: named\n    tls: www.office.example.com\n    from: private\n",
    ));
    assert_eq!(declared.primary.field, "networks.subdomain");
    assert!(
        declared
            .remedy
            .contains("another `subdomain`, such as `subdomain: lan`"),
        "{declared}"
    );
    // Next to it, a network named by what it is.
    accepts(&testing("private", "tls: www.office.example.com"));
}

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
        let refused = expect_contradiction(&testing("lan", kind));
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
    accepts(&testing("lan", "tls: gw.lan.office.example.com"));
    accepts(&testing("lan", "audit: ssh"));
}

#[test]
fn a_name_the_machine_reaches_is_refused_at_a_subdomain_and_free_below_it() {
    // A name asked of the resolver is hidden where it is the zone ...
    let refused = expect_contradiction(&testing("www", "resolves: WWW.office.example.com."));
    assert_eq!(refused.related[0].field, "tests.resolves");
    assert!(
        refused
            .problem
            .ends_with("which is a name a test asks the resolver for: www.office.example.com"),
        "{refused}"
    );
    // ... and a client's lease below it, which is what the zone answers.
    accepts(&testing("www", "resolves: laptop.www.office.example.com"));
    // A test that holds where the name is not answered names none in use.
    accepts(&testing(
        "www",
        "resolves: www.office.example.com\n    holds: false",
    ));
}

#[test]
fn a_network_named_as_the_machine_is_refused() {
    let named = expect_contradiction(&naming("gw", "", ""));
    assert_eq!(
        (
            named.related[0].field.as_str(),
            named.related[0].location.line
        ),
        ("name", 1)
    );
    assert!(
        named
            .problem
            .ends_with("which is this machine's name: gw.office.example.com"),
        "{named}"
    );
    let hostname = expect_contradiction(&naming("www", "", "system:\n  hostname: www\n"));
    assert_eq!(hostname.related[0].field, "system.hostname");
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
    for (rest, field) in [
        (kiosk, "kiosk.url"),
        (time, "time.servers"),
        (dyndns2, "dyndns.dyndns2"),
        (rfc2136, "dyndns.rfc2136"),
    ] {
        let refused = expect_contradiction(&naming("www", "", rest));
        assert_eq!(refused.related[0].field, field, "{refused}");
        accepts(&naming("private", "", rest));
    }
}
