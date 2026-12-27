// SPDX-License-Identifier: Apache-2.0

//! Where IPv6 may be on a machine, and what the firewall takes of it there:
//! one derivation from the configuration, which the ruleset is written from
//! and the per-link switch of the atomos Network Manager is to follow
//! (CONTRIBUTING.md 11c: two writers of one decision would be two
//! decisions).
//!
//! **The boundary** (Q-570, as amended 2026-12-20): atomos speaks IPv4 alone
//! on every network it serves, switches or routes, inside and outside (F06,
//! the owner, 2026-12-15) -- a router's uplink to its provider among them,
//! which is "outside" (the coordinator's answer to F-A2, 2026-12-22, from
//! Q-570 and F06). IPv6 is to be supported in full where a machine joins,
//! as a client, a network atomos does not manage (A-6, the owner, 2026-12-18:
//! "IPv6 in foreign networks fully, with privacy addresses; the firewall
//! covers v6 like v4"). So IPv6 may be on a network ([`permitted`]) where
//!
//! - somebody else runs it (`role: consumer`), and no other machine of the
//!   project does: a network this machine or its project provides is one
//!   atomos serves;
//! - no route of this machine's leads from it or to it: a network a route
//!   names is one atomos routes, and a way out a route leads to is a
//!   router's uplink;
//! - the internet does not reach into it (`internet: exposed`): what a
//!   machine is reached on from the internet is F06's "outside", which a
//!   line without a public IPv4 address cannot serve (Q-570's DS-Lite
//!   limit);
//! - and it is no `PPPoE` session with a provider, whose client never opens
//!   IPv6 on the line (Q-547).
//!
//! Whether it *is* on is to be decided at run time, by whose network the
//! link is on (`atomos_dhcp::privacy::Standing`, the owner's rule of
//! 2026-12-18: a network is the project's own only by a cryptographic
//! proof, or by the plan on a machine that does not move, Q-539): on a
//! foreign network the reconciler is to write the link's own
//! `disable_ipv6 = 0` (roadmap M21.28, not built yet), everywhere else it
//! stays at the image's 1. The firewall holds the boundary on its own,
//! beside that switch: IPv6 on any link outside the set [`LINKS`] is
//! dropped before the connection tracker looks at it. The set's elements
//! written into the image are [`networks`]; a link the machine joins at
//! run time on a network the configuration does not name (layer U,
//! decision 0245) is to be added to it while it is on it, by the standing
//! the switch follows, through the firewall owner's socket (roadmap M21.19,
//! M21.31) -- the one writer that can, as the tables are the owner's. Only
//! a machine with a desktop joins a link so (layer U); on every other the
//! set is declared constant, and the kernel holds it to the image's. So
//! "is IPv6 on this link" has one answer at run time: whether the link is
//! an element of [`LINKS`], which the advertisement engine (42-ipv6ra)
//! asks of the same standing.
//!
//! **What the firewall takes** where IPv6 is on is what it takes of IPv4
//! there -- the same default deny, the same openings with the same
//! narrowing -- and what a host needs of `ICMPv6` to take part in an IPv6
//! network at all ([`ESSENTIALS`], RFC 4890 4.4), and the sources no
//! internet sender has ([`BOGONS`]). The sources no packet has on a wire,
//! the loopback's address (RFC 4291 2.5.3) and multicast (2.7), have no
//! rule of the firewall's, as they have over IPv4
//! ([`crate::filtering::MARTIANS`]): Linux drops both as it takes a packet
//! in (`ip6_rcv_core`), before any hook of the firewall's -- measured in
//! the firewall's IPv6 oracle by the kernel's own count of them
//! (`Ip6InHdrErrors`).
//! An echo is not answered, as over IPv4 on a network the machine does not
//! serve (Q-255): RFC 4890 4.4.1 lists the echo among what a node should
//! not drop, and A-6's "v4 = v6" decides against it.

use std::net::Ipv6Addr;

use crate::schema::Config;
use crate::schema::networks::{Internet, Network, Role};

/// Whether IPv6 may be on `network` of this machine: a network somebody
/// else runs -- neither this machine nor another of its project, which
/// serve IPv4 alone --, which no route of this machine's leads from or to,
/// which the internet does not reach into, and which is no session with a
/// provider (the module's boundary).
#[must_use]
pub fn permitted(config: &Config, network: &Network) -> bool {
    let name = network.name.value.as_str();
    network.role.value == Role::Consumer
        && !provided_in_the_project(config, name)
        && network.internet() != Internet::Exposed
        && !network.dials()
        && !config
            .firewall
            .routes
            .iter()
            .any(|route| route.from.value == name || route.to.value == name)
}

/// Whether a machine of this machine's project runs the network named
/// `name`: as the project's machines are assembled, each is told the one
/// that runs a network it is on, on the first such network, and the others
/// that one runs beside it ([`Network::named_by`]).
fn provided_in_the_project(config: &Config, name: &str) -> bool {
    config.networks.iter().any(|network| {
        network.named_by.as_ref().is_some_and(|runs| {
            network.name.value == name || runs.also.iter().any(|also| also == name)
        })
    })
}

/// The networks of this machine IPv6 may be on ([`permitted`]), in the
/// order the configuration names them: the elements the image writes into
/// the firewall's set [`LINKS`] -- the interfaces it takes IPv6 on until a
/// link is added at run time.
#[must_use]
pub fn networks(config: &Config) -> Vec<&str> {
    config
        .networks
        .iter()
        .filter(|network| permitted(config, network))
        .map(|network| network.name.value.as_str())
        .collect()
}

/// Whether the machine joins links at run time that may take IPv6: one
/// with a desktop session, where a person joins networks nobody named
/// (layer U, decision 0245). Only there is the set [`LINKS`] changed at run
/// time; everywhere else it is declared constant.
#[must_use]
pub fn joins_at_run_time(config: &Config) -> bool {
    config.has_a_desktop()
}

/// Whether any link of this machine may ever take IPv6: a network of it
/// IPv6 may be on ([`networks`]), or a link it joins at run time
/// ([`joins_at_run_time`]). Where none may, the set [`LINKS`] is constant
/// and empty, and the firewall writes the boundary alone -- no rule of
/// IPv6's past it, no opening and no counting path (REQ-FIREWALL-159).
#[must_use]
pub fn taken_anywhere(config: &Config) -> bool {
    joins_at_run_time(config) || !networks(config).is_empty()
}

/// Whether IPv6 may be on the network named `name` ([`permitted`]): false
/// for a name no network of this machine has.
#[must_use]
pub fn permitted_on(config: &Config, name: &str) -> bool {
    config
        .networks
        .iter()
        .any(|network| network.name.value == name && permitted(config, network))
}

/// Where a packet from the unspecified address `::` may go: the link-scope
/// multicast a node's duplicate address detection asks at (RFC 4861 7.1.1,
/// RFC 4862 5.4.2) and its listener reports go to before it has an address
/// (RFC 3810 5.2.13).
pub const UNSPECIFIED_SOURCE_TO: &str = "ff02::/16";

/// The firewall's set of the links IPv6 is taken on, an `ifname` set of
/// the `inet atomos` table: written with [`networks`], and the only place
/// the boundary is decided at run time -- on a machine with a desktop, an
/// element added or taken away through the firewall owner's socket
/// (roadmap M21.19), never another set's or a rule's; on every other,
/// declared constant. Empty, IPv6 is taken nowhere.
pub const LINKS: &str = "ipv6.links";

/// IPv6's link-local addresses: the neighbours on one link, which no router
/// forwards (RFC 4291 2.5.6).
pub const LINK_LOCAL: &str = "fe80::/10";

/// The global unicast space, `2000::/3`, which IANA's IPv6 Address Space
/// registry allocates as such (RFC 4291 2.4, RFC 3587): every address
/// outside it is special-purpose or reserved by the IETF.
pub const GLOBAL_UNICAST: (Ipv6Addr, u8) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// The IPv6 addresses no sender on the internet has, as runs of the first
/// and the last address: every block of the IANA IPv6 Special-Purpose
/// Address Registry (RFC 6890, as updated by RFC 8190) marked *globally
/// reachable: false*, and the space outside [`GLOBAL_UNICAST`] -- less the
/// blocks inside either that the registry marks true or not applicable:
/// the NAT64 prefix `64:ff9b::/96` (RFC 6052), Teredo `2001::/32` (RFC
/// 4380), whose reach is its embedded IPv4 address's, and the anycast and
/// service blocks carved out of `2001::/23`. Unique-local (RFC 4193) and
/// link-local addresses are among them, multicast too. A fixed table, never
/// a feed, as [`crate::filtering::BOGONS`]: a test holds it to a dated copy
/// of the registry (`tests/fixtures/iana/`), refreshed with it.
pub const BOGONS: &[(Ipv6Addr, Ipv6Addr)] = &[
    (
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::new(0x64, 0xff9a, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff),
    ),
    (
        Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 1, 0, 0),
        Ipv6Addr::new(
            0x1fff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ),
    ),
    (
        Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 0),
        Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 0),
    ),
    (
        Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 4),
        Ipv6Addr::new(0x2001, 2, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff),
    ),
    (
        Ipv6Addr::new(0x2001, 4, 0, 0, 0, 0, 0, 0),
        Ipv6Addr::new(0x2001, 4, 0x111, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff),
    ),
    (
        Ipv6Addr::new(0x2001, 4, 0x113, 0, 0, 0, 0, 0),
        Ipv6Addr::new(0x2001, 0x1f, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff),
    ),
    (
        Ipv6Addr::new(0x2001, 0x40, 0, 0, 0, 0, 0, 0),
        Ipv6Addr::new(
            0x2001, 0x1ff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ),
    ),
    (
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        Ipv6Addr::new(
            0x2001, 0xdb8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ),
    ),
    (
        Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
        Ipv6Addr::new(
            0x3fff, 0xfff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ),
    ),
    (
        Ipv6Addr::new(0x4000, 0, 0, 0, 0, 0, 0, 0),
        Ipv6Addr::new(
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ),
    ),
];

/// [`BOGONS`] as nftables writes an interval set's elements: a run that is
/// one prefix as the prefix -- an address alone where it is one -- and any
/// other as its first and last address.
#[must_use]
pub fn bogons() -> Vec<String> {
    BOGONS
        .iter()
        .map(|(first, last)| element(*first, *last))
        .collect()
}

/// The run from `first` to `last` as an interval set's element.
fn element(first: Ipv6Addr, last: Ipv6Addr) -> String {
    let span = u128::from(last) ^ u128::from(first);
    let one_prefix = span.count_ones() == 128 - span.leading_zeros()
        && u128::from(first) & span == 0
        && u128::from(last) & span == span;
    match (one_prefix, span) {
        (_, 0) => first.to_string(),
        (true, _) => format!("{first}/{}", span.leading_zeros()),
        (false, _) => format!("{first}-{last}"),
    }
}

/// One kind of `ICMPv6` message a host takes where IPv6 is on, as the input
/// chain accepts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Essential {
    /// The message types, as nftables names them.
    pub types: &'static [&'static str],
    /// The hop limit the message arrives with: 255 proves it was sent on
    /// this link, as a router lowers it before it forwards; 1 proves
    /// nothing alone, and is taken from a link-local source only, which no
    /// router forwards (RFC 4291 2.5.6).
    pub hop_limit: u8,
    /// Whether it comes from a link-local source alone.
    pub link_local_source: bool,
    /// Why, with the subsections of RFC 4890 and of the message's own
    /// specification that say so.
    pub because: &'static str,
}

/// What a host takes of `ICMPv6` beside the errors of its own conversations,
/// which arrive as `related` -- Destination Unreachable, Packet Too Big,
/// Time Exceeded and Parameter Problem (RFC 4890 4.4.1 and 4.4.2), Packet
/// Too Big carrying path MTU discovery (RFC 8201) -- and the replies to its
/// own echoes: a router's advertisement, the neighbour discovery address
/// resolution and duplicate address detection ask by, and a multicast
/// router's query, which the solicited-node groups SLAAC needs are reported
/// at. Everything else of `ICMPv6` is dropped. What the connection tracker
/// finds invalid, as no conversation begins with it, the state check drops
/// uncounted: a Redirect (4.4.4: the policy is atomos's, and a redirected
/// route is one a neighbour forged as easily), and what 4.4.1 lists of
/// protocols Linux does not speak -- inverse neighbour discovery, SEND's
/// certificate paths, multicast router discovery -- as well as 4.4.3's and
/// 4.4.5's, which a host ignores. The rest the catch-all drops and counts:
/// an echo (Q-255, A-6 against 4.4.1's recommendation), a Router
/// Solicitation, which a host discards (RFC 4861 6.2.6), and another host's
/// listener report, which an `MLDv2` host does not act on (RFC 3810 6).
pub const ESSENTIALS: &[Essential] = &[
    Essential {
        types: &["nd-router-advert"],
        hop_limit: 255,
        link_local_source: true,
        because: "a router's advertisement (RFC 4890 4.4.1; RFC 4861 6.1.2)",
    },
    Essential {
        types: &["nd-neighbor-solicit", "nd-neighbor-advert"],
        hop_limit: 255,
        link_local_source: false,
        because: "neighbour discovery (RFC 4890 4.4.1; RFC 4861 7.1.1, 7.1.2)",
    },
    Essential {
        types: &["mld-listener-query"],
        hop_limit: 1,
        link_local_source: true,
        because: "a multicast router's query (RFC 4890 4.4.1; RFC 3810 5, 6.2)",
    },
];

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::{BOGONS, element};

    /// Whether `address` is one the internet routes to: in none of
    /// [`BOGONS`].
    fn globally_reachable(address: Ipv6Addr) -> bool {
        let address = u128::from(address);
        !BOGONS
            .iter()
            .any(|(first, last)| (u128::from(*first)..=u128::from(*last)).contains(&address))
    }

    #[test]
    fn every_run_is_ordered_and_apart_from_the_next() {
        for pair in BOGONS.windows(2) {
            let ((first, last), (next, _)) = (pair[0], pair[1]);
            assert!(first <= last, "{first} {last}");
            assert!(u128::from(last) + 1 < u128::from(next), "{last} {next}");
        }
    }

    #[test]
    fn a_global_address_is_reachable_and_the_special_ones_are_not() {
        for (address, reachable) in [
            ("2a00:1450:4001:80b::200e", true),
            ("2001:4860:4860::8888", true),
            // Teredo, the NAT64 prefix, PCP's anycast and AS112: true or
            // not applicable in the registry.
            ("2001::1", true),
            ("64:ff9b::c000:201", true),
            ("2001:1::1", true),
            ("2001:1::3", true),
            ("2001:4:112::1", true),
            // Their neighbours are not.
            ("2001:1::", false),
            ("2001:1::4", false),
            ("64:ff9b:1::1", false),
            ("2001:4:111::1", false),
            ("::1", false),
            ("::", false),
            ("::ffff:192.0.2.1", false),
            ("fe80::1", false),
            ("fd12:3456::1", false),
            ("ff02::1", false),
            ("2001:db8::1", false),
            ("3fff::1", false),
            ("5f00::1", false),
            ("4000::1", false),
        ] {
            let parsed: Ipv6Addr = address.parse().expect("an address");
            assert_eq!(globally_reachable(parsed), reachable, "{address}");
        }
    }

    #[test]
    fn a_run_is_written_as_its_prefix_where_it_is_one_and_as_a_range_where_not() {
        let at = |text: &str| -> Ipv6Addr { text.parse().expect("an address") };
        assert_eq!(element(at("2001:1::"), at("2001:1::")), "2001:1::");
        assert_eq!(
            element(
                at("2001:db8::"),
                at("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")
            ),
            "2001:db8::/32"
        );
        assert_eq!(
            element(at("4000::"), at("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
            "4000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        );
        // A span of a prefix's length that starts off its boundary.
        assert_eq!(element(at("::1"), at("::2")), "::1-::2");
        assert_eq!(element(at("::"), at("::1")), "::/127");
    }
}
