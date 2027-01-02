// SPDX-License-Identifier: Apache-2.0

//! What a link between sites lets cross it: the networks it names at its
//! two ends, both ways, by address, and nothing else (Q-274,
//! realuse-r12-1).

use crate::common;
use crate::common::files::rules;

/// Verifies: REQ-NET-852, REQ-FIREWALL-3. Technique: scenario, an end
/// running a network the link names and one it does not. Oracle:
/// specification (Q-274; the coordinator's ruling of 2026-12-30 on
/// realuse-r12-1: nothing crosses that is not named) -- the named networks
/// cross both ways by address, the other end asks whether the link
/// carries, and the network not named is forwarded to nothing of the
/// link's, either way.
#[test]
fn a_link_s_named_networks_cross_it_both_ways_and_its_other_end_asks_whether_it_carries() {
    // Q-274: Berlin's router, an end of the link `ber-ham`, whose other end
    // runs 192.168.20.0/24 at 192.168.20.1; and Berlin's administrators'
    // network beside, which the link does not name.
    let written = rules(
        &common::built_assembled(common::linked_router_beside(
            "  - name: mgmt-ber\n    range: 192.168.11.0/28\n    vlan: 11\n",
            "  - network: mgmt-ber\n    role: provider\n",
        ))
        .image,
    );
    for line in [
        // Its port, the one `ber-ham` leads to, from its public network,
        // counted as an access's is.
        "iifname \"uplink-ber\" udp dport 64505 accept\t# WireGuard link ber-ham to \
         gw-hamburg",
        // The networks it names, both ways, by address, and nothing else.
        "# The link ber-ham to gw-hamburg: the networks it names, both ways, and nothing else.",
        "iifname \"lan-ber\" oifname \"ber-ham\" ip daddr 192.168.20.0/24 accept",
        "iifname \"ber-ham\" oifname \"lan-ber\" ip saddr 192.168.20.0/24 accept",
        // The other end's echo, from its address there to this end's alone.
        "iifname \"ber-ham\" ip saddr 192.168.20.1 ip daddr 192.168.10.1 icmp type echo-request \
         accept",
        // The tunnel has this end's address on lan-ber: asked together.
        "iifname != { \"lan-ber\", \"ber-ham\" } fib daddr . iif type != { local, broadcast, \
         multicast } drop",
        "iifname { \"lan-ber\", \"ber-ham\" } fib daddr type local ip daddr != 192.168.10.1 drop",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    // The link's accepting rules are those two alone: the administrators'
    // network is forwarded to the link, and from it, by none. (What the
    // link carries is dropped on every other way out by a rule of its own,
    // which accepts nothing.)
    let of_the_link: Vec<&str> = written
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.contains("\"ber-ham\"") && line.contains("oifname") && line.ends_with(" accept")
        })
        .collect();
    assert_eq!(
        of_the_link,
        [
            "iifname \"lan-ber\" oifname \"ber-ham\" ip daddr 192.168.20.0/24 accept",
            "iifname \"ber-ham\" oifname \"lan-ber\" ip saddr 192.168.20.0/24 accept",
        ],
        "{written}"
    );
    // Nor is it let through anywhere else: no rule accepts it out of, or
    // into, another interface. A rule that would let it through without
    // naming the interface it leaves by is the proof's to refuse
    // (`firewall::reach`'s mutants).
    assert!(
        !written.lines().any(|line| line.contains("\"mgmt-ber\"")
            && line.contains("oifname")
            && line.contains(" accept")),
        "{written}"
    );
    // Nothing of the link is masqueraded: the other site sees this one's
    // addresses as they are.
    assert!(
        !written.contains("oifname \"ber-ham\" masquerade"),
        "{written}"
    );
}
