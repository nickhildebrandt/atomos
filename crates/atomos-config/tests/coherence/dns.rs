// SPDX-License-Identifier: Apache-2.0

//! Where a machine asks, against what it serves and where it can reach.

use super::{accepts_on, gateway, providing};
use crate::common::refusals::expect_contradiction_on;

#[test]
fn a_machine_that_serves_a_network_has_to_say_where_it_asks() {
    // Its clients are told to ask it, and it would have nowhere to forward to.
    let c = expect_contradiction_on(&gateway(270), &providing(""));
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
    let blocks = concat!(
        "domain: home.arpa\n",
        "networks:\n",
        "  - name: private\n",
        "    range: 192.168.10.0/24\n",
        "    vlan: 270\n",
    );
    let alone = concat!(
        "vault:\n",
        "  unlock: passphrase\n",
        "networks:\n",
        "  - network: private\n",
        "    role: provider\n",
    );
    accepts_on(blocks, alone);
    // A resolver on a network of its own is one it reaches.
    accepts_on(
        blocks,
        &format!("{alone}dns:\n  upstream: [192.168.10.53, 192.168.10.54]\n  tls_name: none\n"),
    );
    // One on the internet is not, without a way out to it.
    let c = expect_contradiction_on(
        blocks,
        &format!("{alone}dns:\n  upstream: [192.168.10.53, 9.9.9.9]\n  tls_name: none\n"),
    );
    assert_eq!(c.primary.field, "dns.upstream");
    assert_eq!(
        (c.path.as_str(), c.primary.location.line),
        ("gw.atomos.yaml", 7)
    );
    assert!(c.problem.contains("\"9.9.9.9\""), "{}", c.problem);
    assert!(c.remedy.contains("take the block out"), "{}", c.remedy);
}

#[test]
fn a_machine_that_serves_nothing_has_nothing_to_forward() {
    // §11b: a field that does nothing is a field somebody will believe in.
    let c = expect_contradiction_on(
        "networks:\n  - name: office\n    internet: none\n",
        "networks:\n  - network: office\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    );
    assert_eq!(c.primary.field, "dns.upstream");
    assert!(c.remedy.contains("take the block out"), "{}", c.remedy);
}

#[test]
fn the_same_resolver_twice_is_not_two_resolvers() {
    // A list of length two and a single point of failure, which is the thing
    // two resolvers are for.
    let c = expect_contradiction_on(
        &gateway(280),
        &providing("dns:\n  upstream: [9.9.9.9, 9.9.9.9]\n"),
    );
    assert_eq!(c.primary.field, "dns.upstream");
    assert_eq!(c.related[0].note, "already named here");
}

#[test]
fn two_different_resolvers_on_a_machine_that_serves_are_accepted() {
    accepts_on(
        &gateway(290),
        &providing("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"),
    );
}
