// SPDX-License-Identifier: Apache-2.0

//! The scan service's browse in the ruleset (decision 0224): the sets of
//! the address and port each browse asked from, the output chain's rules
//! that fill them, and the input chain's rules that let the answers in.

use std::fmt::Write as _;

use super::SIXTY_FOUR;

/// How often the kernel collects the scan service's browse's expired
/// elements, in seconds. An expired element matches nothing whenever it is
/// collected; collected every ten seconds, the two sets wake the kernel
/// once in ten seconds each, never every second as its own interval would.
const BROWSE_COLLECTED: usize = 10;

/// The most elements a set of the scan service's browse holds: each the
/// address and port a datagram of queries left from, one at most for each,
/// of which the process's browses send at most
/// `atomos_mdns::browse::QUERIES_A_SECOND` a second, kept until it is
/// collected -- its window and a collection's interval, under two seconds
/// and ten -- and twice that, so that no browse finds its set full.
const BROWSE_HELD: usize = 2 * atomos_mdns::browse::QUERIES_A_SECOND * (BROWSE_COLLECTED + 2);

/// The scan service's browse in the ruleset (decision 0224): its sets, what
/// it asks, and its answers let in.
#[derive(Debug, PartialEq, Eq, Default)]
pub(super) struct Browse {
    /// The sets of the address and port each browse asked from.
    pub(super) sets: String,
    /// The output chain's rules that put them there.
    pub(super) asked: String,
    /// The input chain's rules that let their answers in.
    pub(super) answers: String,
}

/// The scan service's browse in the ruleset, where the machine `runs` the
/// service (`atomos_config::schema::desktop::scans`); nothing on any other.
///
/// A browse asks the multicast DNS groups from a port of its own, and each
/// responder answers by unicast from its own address to that port (RFC 6762
/// section 6.7): the connection tracker, which saw a question sent to a
/// group, ties no answer to it, so every answer is new to it and the input
/// chain's policy would drop it. As the service asks, the output chain keeps
/// the address and port it asked from, for the browse's window -- a
/// question of the service's account's own, as the kernel names the socket
/// a packet leaves -- and the input chain lets in what comes to that address
/// and port from port 5353 of the local networks, and nothing else.
///
/// The account by its name, which nftables reads as a uid from the
/// machine's own account database as the ruleset loads: the image's, which
/// the desktop's step makes the account in -- no uid the plan would have to
/// know before the account is made. Not by the socket's control group:
/// nftables resolves a group's path to its number as the ruleset loads,
/// where the service, which its socket starts, has none yet -- `cgroupv2
/// path fails`, and the whole ruleset with it -- and a group made again at
/// the service's next start is another number.
pub(super) fn browse(runs: bool) -> Browse {
    if !runs {
        return Browse::default();
    }
    let account = crate::desktop::SCAN_SERVICE;
    let port = atomos_mdns::browse::PORT;
    let window = atomos_mdns::browse::WINDOW.as_millis();
    let mut browse = Browse::default();
    // IPv4's, then IPv6's: each family's networks and group from the
    // service's own lists, told apart by the family of each one's address.
    for (six, family, kind, suffix) in [
        (false, "ip", "ipv4_addr", ""),
        (true, "ip6", "ipv6_addr", SIXTY_FOUR),
    ] {
        let networks: Vec<String> = atomos_scand::found::LOCAL_NETWORKS
            .iter()
            .filter(|network| network.address().is_ipv6() == six)
            .map(ToString::to_string)
            .collect();
        let groups = atomos_scand::found::MDNS_GROUPS
            .into_iter()
            .filter(|group| group.address().is_ipv6() == six);
        let set = format!("{BROWSE_SET}{suffix}");
        let _ = writeln!(
            browse.sets,
            "\tset {set} {{\n\t\ttype {kind} . inet_service\n\t\tsize {BROWSE_HELD}\n\
             \t\tflags dynamic,timeout\n\t\ttimeout {window}ms\n\t\tgc-interval {BROWSE_COLLECTED}s\n\t}}\n"
        );
        for group in groups {
            let _ = writeln!(
                browse.asked,
                "\t\tmeta skuid \"{account}\" {family} daddr {group} udp dport {port} update \
                 @{set} {{ {family} saddr . udp sport }}"
            );
        }
        let _ = writeln!(
            browse.answers,
            "\t\tudp sport {port} {family} saddr {{ {} }} {family} daddr . udp dport @{set} accept",
            networks.join(", ")
        );
    }
    browse.sets.insert_str(
        0,
        "\t# The address and port each browse of the scan service asked the\n\
         \t# local networks from, by multicast DNS, kept for its window\n\
         \t# (decision 0224).\n",
    );
    browse.asked.insert_str(
        0,
        "\t\t# The scan service's browse, asked from a port of its own: where\n\
         \t\t# its answers come back to.\n",
    );
    browse.answers.insert_str(
        0,
        "\n\t\t# The answers to the scan service's browse, each by unicast from a\n\
         \t\t# responder of the local networks to the port the browse asked from\n\
         \t\t# (RFC 6762 section 6.7), which the tracker ties to no question sent\n\
         \t\t# to a group (decision 0224).\n",
    );
    browse
}

/// The sets of the scan service's browse, by name: IPv4's, and IPv6's with
/// the suffix every set of IPv6 has.
const BROWSE_SET: &str = "scans.asked";
