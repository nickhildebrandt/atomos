// SPDX-License-Identifier: Apache-2.0

//! The scan service's browse in the ruleset (decision 0224): the sets of
//! the address and port each browse asked from, the output chain's rules
//! that fill them, and the input chain's rules that let the answers in --
//! parts of the value ([`atomos_ruleset::rules`]).

use core::net::IpAddr;

use atomos_modulekit::module::Error;
use atomos_ruleset::rules::make::{self, ACCEPT};
use atomos_ruleset::rules::{Field, Interval, Key, Rule, Set};

use super::SIXTY_FOUR;
use super::tunnels::addresses;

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
    pub(super) sets: Vec<Set>,
    /// The output chain's rules that put them there.
    pub(super) asked: Vec<Rule>,
    /// The input chain's rules that let their answers in.
    pub(super) answers: Vec<Rule>,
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
/// The account by its name, which the loader makes its number from the
/// machine's own account database: the image's, which the desktop's step
/// makes the account in -- no uid the plan would have to know before the
/// account is made. Not by the socket's control group: a group's path is
/// its number only while the group is there, where the service, which its
/// socket starts, has none yet, and a group made again at the service's
/// next start is another number.
///
/// # Errors
///
/// [`Error::Unsupported`] where the browse's window, its sets' size or
/// their collection's interval is more than a set holds: a defect of the
/// constants, never of a configuration.
pub(super) fn browse(runs: bool) -> Result<Browse, Error> {
    if !runs {
        return Ok(Browse::default());
    }
    let account = crate::desktop::SCAN_SERVICE;
    let port = atomos_mdns::browse::PORT;
    let window = held(
        "the browse's window",
        atomos_mdns::browse::WINDOW.as_millis(),
    )?;
    let size = held("the browse's sets' size", BROWSE_HELD)?;
    let sweep = held(
        "the browse's collection's interval",
        BROWSE_COLLECTED.saturating_mul(1_000),
    )?;
    let mut browse = Browse::default();
    // IPv4's, then IPv6's: each family's networks and group from the
    // service's own lists, told apart by the family of each one's address.
    for (six, key, suffix, source, destination) in [
        (
            false,
            Key::Ipv4AndPort,
            "",
            Field::Ipv4Source,
            Field::Ipv4Destination,
        ),
        (
            true,
            Key::Ipv6AndPort,
            SIXTY_FOUR,
            Field::Ipv6Source,
            Field::Ipv6Destination,
        ),
    ] {
        let networks: Vec<Interval> = atomos_scand::found::LOCAL_NETWORKS
            .iter()
            .filter(|network| network.address().is_ipv6() == six)
            .map(|network| addresses(*network))
            .collect();
        let groups = atomos_scand::found::MDNS_GROUPS
            .into_iter()
            .map(atomos_program_manifest::Group::address)
            .filter(|group| group.is_ipv6() == six);
        let name = format!("{BROWSE_SET}{suffix}");
        let mut set = Set::new(name.clone(), key);
        set.size = Some(size);
        set.dynamic = true;
        set.timeout = Some(window);
        set.sweep = Some(sweep);
        // What is said of each part is said once, above IPv4's, the first.
        if !six {
            set.comment = Some(
                "The address and port each browse of the scan service asked the\n\
                 local networks from, by multicast DNS, kept for its window\n\
                 (decision 0224)."
                    .to_owned(),
            );
        }
        browse.sets.push(set);
        for group in groups {
            let mut asked = Rule::of(vec![
                make::names(Field::SocketUser, &[account]),
                make::is(destination, &[Interval::of(number(group))]),
                make::port(Field::UdpDestinationPort, port),
                make::update_pair(name.clone(), source, Field::UdpSourcePort),
            ]);
            if browse.asked.is_empty() {
                asked.heading = Some(
                    "The scan service's browse, asked from a port of its own: where\n\
                     its answers come back to."
                        .to_owned(),
                );
            }
            browse.asked.push(asked);
        }
        let mut answers = Rule::of(vec![
            make::port(Field::UdpSourcePort, port),
            make::is(source, &networks),
            make::pair_member(destination, Field::UdpDestinationPort, name),
            ACCEPT,
        ]);
        if !six {
            answers.heading = Some(
                "The answers to the scan service's browse, each by unicast from a\n\
                 responder of the local networks to the port the browse asked from\n\
                 (RFC 6762 section 6.7), which the tracker ties to no question sent\n\
                 to a group (decision 0224)."
                    .to_owned(),
            );
        }
        browse.answers.push(answers);
    }
    Ok(browse)
}

/// `value`, `what` of the browse's sets, as the number a set holds it by.
fn held(what: &str, value: impl TryInto<u32>) -> Result<u32, Error> {
    value.try_into().map_err(|_| Error::Unsupported {
        module: super::ID,
        problem: format!("{what} is more than a set of nftables holds"),
    })
}

/// An address as the number the value holds it by.
fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u32::from(address).into(),
        IpAddr::V6(address) => u128::from(address),
    }
}

/// The sets of the scan service's browse, by name: IPv4's, and IPv6's with
/// the suffix every set of IPv6 has.
const BROWSE_SET: &str = "scans.asked";

#[cfg(test)]
mod tests {
    use atomos_ruleset::rules::Rule;

    use super::{Browse, browse, held};

    #[test]
    fn a_machine_that_runs_no_scan_service_has_no_browse() {
        assert_eq!(browse(false).ok(), Some(Browse::default()));
    }

    /// Verifies: REQ-FIREWALL-206. Technique: boundary -- the largest
    /// number a set holds and the one above it. Oracle: specification (a
    /// constant past a set's 32 bits is refused, said, never cut).
    #[test]
    fn a_number_past_what_a_set_holds_is_refused_naming_it() {
        assert_eq!(held("the window", u64::from(u32::MAX)).ok(), Some(u32::MAX));
        let error = held("the window", u64::from(u32::MAX) + 1).expect_err("past 32 bits");
        let said = atomos_error::said(&error);
        assert!(
            said.contains("the window is more than a set of nftables holds"),
            "{said}"
        );
    }

    #[test]
    fn what_is_said_of_each_part_is_said_once_above_ipv4_s() {
        let browse = browse(true).expect("the browse");
        let said = |comments: Vec<Option<&String>>| -> Vec<bool> {
            comments.into_iter().map(|said| said.is_some()).collect()
        };
        assert_eq!(
            said(browse.sets.iter().map(|set| set.comment.as_ref()).collect()),
            [true, false]
        );
        assert_eq!(
            said(
                browse
                    .asked
                    .iter()
                    .map(|rule| rule.heading.as_ref())
                    .collect()
            ),
            [true, false]
        );
        assert_eq!(
            said(
                browse
                    .answers
                    .iter()
                    .map(|rule| rule.heading.as_ref())
                    .collect()
            ),
            [true, false]
        );
    }

    #[test]
    fn the_browse_keeps_each_question_s_address_and_port_and_lets_in_only_their_answers() {
        let browse = browse(true).expect("the browse");
        let names: Vec<&str> = browse.sets.iter().map(|set| set.name.as_str()).collect();
        assert_eq!(names, ["scans.asked", "scans.asked.6"]);
        assert!(
            browse
                .sets
                .iter()
                .all(|set| set.dynamic && set.timeout == Some(1_500) && set.size == Some(240))
        );
        let asked: Vec<String> = browse.asked.iter().map(Rule::text).collect();
        assert_eq!(
            asked,
            [
                "meta skuid \"atomos-scand\" ip daddr 224.0.0.251 udp dport 5353 \
                 update @scans.asked { ip saddr . udp sport }",
                "meta skuid \"atomos-scand\" ip6 daddr ff02::fb udp dport 5353 \
                 update @scans.asked.6 { ip6 saddr . udp sport }",
            ]
        );
        let answers: Vec<String> = browse.answers.iter().map(Rule::text).collect();
        assert_eq!(
            answers,
            [
                "udp sport 5353 ip saddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, \
                 172.16.0.0/12, 192.168.0.0/16 } ip daddr . udp dport @scans.asked accept",
                "udp sport 5353 ip6 saddr { fc00::/7, fe80::/10 } ip6 daddr . udp dport \
                 @scans.asked.6 accept",
            ]
        );
    }
}
