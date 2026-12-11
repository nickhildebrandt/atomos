// SPDX-License-Identifier: Apache-2.0

//! Where a machine asks, against what it serves and where it can reach.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn a_machine_that_serves_a_network_has_to_say_where_it_asks() {
    // Its clients are told to ask it, and it would have nowhere to forward to.
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 270
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: dhcp
            internet: exposed
    "});
    assert_eq!(c.primary.field, "networks.role");
    assert_eq!(c.related[0].field, "networks.name");
    assert!(
        c.remedy.contains("your network and your contract"),
        "{}",
        c.remedy
    );
}

#[test]
fn a_machine_with_no_way_out_asks_nobody_and_names_no_resolver_it_cannot_reach() {
    // Q-268: it answers its own names and refuses every other at once.
    let alone = indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 270
            address: 192.168.10.1/24
    "};
    accepts(alone);
    // A resolver on a network of its own is one it reaches.
    accepts(&format!(
        "{alone}dns:\n  upstream: [192.168.10.53, 192.168.10.54]\n"
    ));
    // One on the internet is not, without a way out to it.
    let c = expect_contradiction(&format!(
        "{alone}dns:\n  upstream: [192.168.10.53, 9.9.9.9]\n"
    ));
    assert_eq!(c.primary.field, "dns.upstream");
    assert_eq!(c.primary.location.line, 11);
    assert!(c.problem.contains("\"9.9.9.9\""), "{}", c.problem);
    assert!(c.remedy.contains("take the block out"), "{}", c.remedy);
}

#[test]
fn a_machine_that_serves_nothing_has_nothing_to_forward() {
    // §11b: a field that does nothing is a field somebody will believe in.
    let c = expect_contradiction(indoc! {"
        name: laptop
        networks:
          - name: office
            role: consumer
            address: dhcp
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(c.primary.field, "dns.upstream");
    assert!(c.remedy.contains("take the block out"), "{}", c.remedy);
}

#[test]
fn the_same_resolver_twice_is_not_two_resolvers() {
    // A list of length two and a single point of failure, which is the thing
    // two resolvers are for.
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 280
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 9.9.9.9]
    "});
    assert_eq!(c.primary.field, "dns.upstream");
    assert_eq!(c.related[0].note, "already named here");
}

#[test]
fn two_different_resolvers_on_a_machine_that_serves_are_accepted() {
    accepts(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 290
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
}
