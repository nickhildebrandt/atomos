// SPDX-License-Identifier: Apache-2.0

//! What an address is for, by IANA's registries held as data (decision
//! 0364): every block of the IPv4 and IPv6 Special-Purpose Address
//! Registries (RFC 6890, as RFC 8190 updated it), and the blocks of the
//! IPv4 and IPv6 Address Space registries that say more than "allocated" --
//! IPv4's multicast, IPv6's global unicast, its multicast and the space the
//! IETF keeps reserved ([`BLOCKS`]).
//!
//! An address is what the most specific block holding it says
//! ([`block`]): `192.0.0.9`, the Port Control Protocol's anycast, is
//! globally reachable inside `192.0.0.0/24`, which is not. Each block has
//! one [`Scope`], the word every crate of atomos says what it admits in,
//! and the registry's own verdicts on whether the internet routes to it
//! ([`Reach`]) and whether a router forwards it ([`Forwarding`]). Every
//! set of addresses a program keeps -- the local network a browse's
//! answers come from, the bogons a firewall drops, the answers a resolver
//! refuses, what a router never forwards -- is the blocks of the scopes,
//! the reach or the forwarding it names ([`blocks`], [`unforwarded`]),
//! never a list of its own.
//!
//! The registries change once in years. The table is generated from
//! dated copies of them (`data/`), and held to them, by `tests/registry.rs`
//! (`src/table.rs`, CONTRIBUTING §5d rule 7); a fixed table, never a feed,
//! since a feed that stopped updating would come to refuse newly allocated
//! space.

use std::net::IpAddr;

use crate::prefix::{Family, Prefix, cover, number};
use crate::table::BLOCKS;

/// What a block of addresses is for: one word for each purpose a program
/// of atomos admits or refuses an address by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// "This network" and the unspecified address: `0.0.0.0/8` (RFC 791,
    /// RFC 1122 section 3.2.1.3) and `::/128` (RFC 4291 section 2.5.2),
    /// a source that has no address yet, never a destination.
    Unspecified,
    /// The machine itself: `127.0.0.0/8` (RFC 1122 section 3.2.1.3) and
    /// `::1/128` (RFC 4291 section 2.5.3).
    Loopback,
    /// One link, never routed: `169.254.0.0/16` (RFC 3927) and
    /// `fe80::/10` (RFC 4291 section 2.5.6).
    LinkLocal,
    /// A network of somebody's own: RFC 1918's three and the unique local
    /// addresses, `fc00::/7` (RFC 4193).
    Private,
    /// The shared address space a carrier numbers its customers in behind
    /// its NAT, `100.64.0.0/10` (RFC 6598).
    Shared,
    /// For examples in documentation alone (RFC 5737, RFC 3849, RFC 9637).
    Documentation,
    /// For benchmarks in a laboratory (RFC 2544, RFC 5180).
    Benchmarking,
    /// Set apart for one protocol's purpose: the IETF's protocol
    /// assignments, translation between the families, anycast, tunnels,
    /// identifiers, discard -- whether the internet routes to each, its
    /// [`Reach`] says.
    Special,
    /// A multicast group: `224.0.0.0/4` (RFC 5771) and `ff00::/8` (RFC 4291
    /// section 2.7).
    Multicast,
    /// Reserved, and assigned to nobody: IPv4's `240.0.0.0/4` (RFC 1112
    /// section 4) and the IPv6 space the IETF keeps (RFC 4291), the former
    /// site-local `fec0::/10` among it (RFC 3879).
    Reserved,
    /// The limited broadcast, `255.255.255.255` (RFC 919, RFC 8190).
    Broadcast,
    /// None of the above: an address of the internet's, IPv4's unicast
    /// space and IPv6's `2000::/3` (RFC 4291 section 2.4).
    Global,
}

/// The scopes a network of somebody's own -- a home's, an office's, a
/// carrier's customers' -- is numbered from: private, shared and
/// link-local. What a device a browse finds on the local network has, and
/// what a resolver on the internet never answers with honestly.
pub const LOCAL_NETWORK: [Scope; 3] = [Scope::Private, Scope::Shared, Scope::LinkLocal];

/// Whether the internet routes to a block: the registry's *Globally
/// Reachable* (RFC 8190 section 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reach {
    /// *True*: the internet routes to it.
    Global,
    /// *False*: only within a limited domain, or not at all -- no sender
    /// on the internet has it.
    Limited,
    /// *N/A*: the question does not apply, as of 6to4's and Teredo's
    /// prefixes, which carry other addresses inside them.
    NotApplicable,
    /// Said by no column: a block the registry keeps as deprecated, with
    /// its fields empty.
    Unstated,
}

/// Whether a router may forward a datagram to or from a block between its
/// external interfaces: the registry's *Forwardable* (RFC 6890 section
/// 2.2.2; RFC 3927 section 7 for the link-local block).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Forwarding {
    /// *True*: a router may forward it.
    Forwarded,
    /// *False*: no router forwards it.
    Withheld,
    /// Said by no column: a block the special-purpose registry keeps as
    /// deprecated, with its fields empty, and every row of an address space
    /// registry, which has no such column.
    Unstated,
}

/// The registry a block is IANA's row of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Registry {
    /// The IPv4 or IPv6 Special-Purpose Address Registry (RFC 6890).
    SpecialPurpose,
    /// The IPv4 or IPv6 Address Space registry. Neither says a block's
    /// reach: a multicast group is no host's address and never a source
    /// (RFC 1112 section 4, RFC 4291 section 2.7), and the space the IETF
    /// reserves is routed to nobody, so both are held [`Reach::Limited`];
    /// IPv6's global unicast space is [`Reach::Global`].
    AddressSpace,
}

/// A block of addresses one of IANA's registries names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    /// Its network.
    pub prefix: Prefix,
    /// Its name, as the registry writes it.
    pub name: &'static str,
    /// The registry it is a row of.
    pub registry: Registry,
    /// What it is for.
    pub scope: Scope,
    /// Whether the internet routes to it.
    pub reach: Reach,
    /// Whether a router forwards it.
    pub forwarding: Forwarding,
}

/// IPv6's link-local unicast network, `fe80::/10` (RFC 4291 section
/// 2.5.6): the neighbours on one link, which no router forwards -- the one
/// block a firewall names by itself, as [`BLOCKS`] holds it.
pub const IPV6_LINK_LOCAL: Prefix = Prefix::block(
    IpAddr::V6(std::net::Ipv6Addr::from_segments([
        0xfe80, 0, 0, 0, 0, 0, 0, 0,
    ])),
    10,
);

/// IPv6's IPv4-mapped addresses, `::ffff:0:0/96` (RFC 4291 section
/// 2.5.5.2): an IPv4 address as a dual-stack socket names it, so that
/// `::ffff:192.168.1.1` is `192.168.1.1` (RFC 4038). Its row's scope is
/// [`Scope::Special`]; what a mapped address reaches is the scope of the
/// IPv4 address it holds.
pub const IPV4_MAPPED: Prefix = Prefix::block(
    IpAddr::V6(std::net::Ipv6Addr::from_segments([
        0, 0, 0, 0, 0, 0xffff, 0, 0,
    ])),
    96,
);

/// IPv6's former site-local block, `fec0::/10`, deprecated by RFC 3879
/// and reserved by the IETF since: the networks of somebody's own before
/// unique local addresses, which old equipment may still number itself in.
pub const IPV6_SITE_LOCAL: Prefix = Prefix::block(
    IpAddr::V6(std::net::Ipv6Addr::from_segments([
        0xfec0, 0, 0, 0, 0, 0, 0, 0,
    ])),
    10,
);

/// The most specific of [`BLOCKS`] that holds `address`: the longest
/// prefix, as a router chooses a route. None for an address of IPv4's
/// unicast space no registry sets apart.
#[must_use]
pub fn block(address: IpAddr) -> Option<&'static Block> {
    BLOCKS
        .iter()
        .filter(|block| block.prefix.contains(address))
        .max_by_key(|block| block.prefix.length())
}

/// What `address` is for: its most specific block's scope, or
/// [`Scope::Global`] where no block holds it.
#[must_use]
pub fn scope(address: IpAddr) -> Scope {
    block(address).map_or(Scope::Global, |block| block.scope)
}

/// Whether the internet routes to `address`: its most specific block is
/// not [`Reach::Limited`]. What a sender on the internet may have as its
/// source, and what an answer from the internet may name.
#[must_use]
pub fn globally_reachable(address: IpAddr) -> bool {
    block(address).is_none_or(|block| block.reach != Reach::Limited)
}

/// Whether `address` may number one host's interface on a network (RFC
/// 1122 section 3.2.1.3): none of "this network", the loopback, a
/// multicast group, reserved space or the limited broadcast.
#[must_use]
pub fn assignable(address: IpAddr) -> bool {
    !matches!(
        scope(address),
        Scope::Unspecified
            | Scope::Loopback
            | Scope::Multicast
            | Scope::Reserved
            | Scope::Broadcast
    )
}

/// Whether `address` is reached only with its zone named, the interface
/// its link is on (RFC 4007 section 6): an IPv6 link-local address, whose
/// zone no URI's host can carry -- RFC 9844 section 3 obsoletes RFC 6874
/// and so takes the zone identifier out of RFC 3986's URI syntax again. An
/// IPv4 link-local address has no zone in the address architecture, and
/// is reached as any other.
#[must_use]
pub fn zoned(address: IpAddr) -> bool {
    address.is_ipv6() && scope(address) == Scope::LinkLocal
}

/// The networks of somebody's own and the carriers' shared one, of
/// `family`, in order: the blocks of [`Scope::Private`] and
/// [`Scope::Shared`] -- of IPv4, RFC 1918's three and RFC 6598's
/// `100.64.0.0/10`; of IPv6, the unique local addresses. What a lease on
/// a network that is no way out may route to, and nothing beyond it (Q-330):
/// one list, which the DHCP client's policy and the rules a profile asks
/// such a lease's table by are both drawn from.
#[must_use]
pub fn private_blocks(family: Family) -> Vec<Prefix> {
    blocks(family, |scope, _| {
        matches!(scope, Scope::Private | Scope::Shared)
    })
}

/// The widest route a DHCP lease may make, and so the widest `range` a
/// network that is no way out may say: a /8. A wider route is a default in
/// disguise, whatever its server calls it; a /8 is as wide as the widest of
/// the [`private_blocks`], so that a lease on a network that is no way out
/// may route a whole private block and nothing wider. One bound, which the
/// DHCP client's policy and the configuration's check both read.
pub const WIDEST_LEASE_ROUTE: u8 = 8;

/// The fewest networks of `family` that hold exactly the addresses whose
/// most specific block `keeps` -- given its scope and reach, those of an
/// address no block holds being [`Scope::Global`] and [`Reach::Global`]
/// -- in order.
#[must_use]
pub fn blocks(family: Family, keeps: impl Fn(Scope, Reach) -> bool) -> Vec<Prefix> {
    covered(family, |held| {
        held.map_or_else(
            || keeps(Scope::Global, Reach::Global),
            |row| keeps(row.scope, row.reach),
        )
    })
}

/// Whether a router forwards a datagram to or from `address` between its
/// external interfaces: its most specific block is not
/// [`Forwarding::Withheld`] (RFC 6890 section 2.2.2).
#[must_use]
pub fn forwarded(address: IpAddr) -> bool {
    block(address).is_none_or(|block| block.forwarding != Forwarding::Withheld)
}

/// The fewest networks of `family` that hold exactly the addresses no
/// router forwards -- whose most specific block is
/// [`Forwarding::Withheld`] -- of a scope `keeps`, in order: what a router
/// drops between its interfaces (RFC 3927 section 7, RFC 6890).
#[must_use]
pub fn unforwarded(family: Family, keeps: impl Fn(Scope) -> bool) -> Vec<Prefix> {
    covered(family, |held| {
        held.is_some_and(|row| row.forwarding == Forwarding::Withheld && keeps(row.scope))
    })
}

/// The fewest networks of `family` that hold exactly the addresses whose
/// most specific block `keeps` -- given that block, none for an address no
/// block holds -- in order: one derivation for every set a program keeps
/// ([`blocks`], [`unforwarded`]).
fn covered(family: Family, keeps: impl Fn(Option<&Block>) -> bool) -> Vec<Prefix> {
    let rows: Vec<&Block> = BLOCKS
        .iter()
        .filter(|block| block.prefix.family() == family)
        .collect();
    // Where a block begins or the one before it ends, what holds an
    // address may change; between two such points it does not.
    let mut starts: Vec<u128> = vec![0];
    for row in &rows {
        starts.push(number(row.prefix.address()));
        if let Some(after) = number(row.prefix.last()).checked_add(1)
            && after <= family.last()
        {
            starts.push(after);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    let ranges = starts.iter().enumerate().filter_map(|(at, &first)| {
        let last = starts.get(at + 1).map_or(family.last(), |next| next - 1);
        let held = rows
            .iter()
            .filter(|row| row.prefix.contains(family.address(first)))
            .max_by_key(|row| row.prefix.length());
        keeps(held.copied()).then_some((first, last))
    });
    cover(family, ranges)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{
        BLOCKS, IPV4_MAPPED, IPV6_LINK_LOCAL, IPV6_SITE_LOCAL, LOCAL_NETWORK, Reach, Scope,
        WIDEST_LEASE_ROUTE, assignable, block, blocks, forwarded, globally_reachable,
        private_blocks, scope, unforwarded, zoned,
    };
    use crate::prefix::{Family, Prefix};

    /// `text` as an address, which it is.
    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// `text` as a prefix, which it is.
    fn prefix(text: &str) -> Prefix {
        text.parse().expect("a prefix")
    }

    /// Requirement: an address is what its most specific block says (RFC
    /// 6890 section 2.2.1's longest match). Technique: the nested blocks --
    /// an anycast address in a block the internet does not reach, a block
    /// in a deprecated one, IPv6 reserved space around its special rows.
    /// Oracle: the registries' rows.
    #[test]
    fn the_most_specific_block_decides() {
        assert_eq!(
            block(address("192.0.0.9")).map(|block| block.name),
            Some("Port Control Protocol Anycast")
        );
        assert!(globally_reachable(address("192.0.0.9")));
        assert!(!globally_reachable(address("192.0.0.11")));
        assert!(!globally_reachable(address("192.88.99.2")));
        assert!(globally_reachable(address("192.88.99.1")));
        assert_eq!(scope(address("::1")), Scope::Loopback);
        assert_eq!(scope(address("::2")), Scope::Reserved);
        assert_eq!(scope(address("2001:4860::1")), Scope::Global);
        assert_eq!(scope(address("8.8.8.8")), Scope::Global);
        assert_eq!(block(address("8.8.8.8")), None);
        assert!(globally_reachable(address("8.8.8.8")));
        assert!(globally_reachable(address("2001::1")), "Teredo: N/A");
        assert!(!globally_reachable(address("2001:1::4")));
        assert!(globally_reachable(address("64:ff9b::192.0.2.1")));
    }

    /// Requirement: each block the crate names by itself is a row of the
    /// table, with the scope its name says (decision 0364). Technique: one
    /// case per named block. Oracle: RFC 4291 sections 2.5.5.2 and 2.5.6,
    /// RFC 3879.
    #[test]
    fn every_named_block_is_a_row_of_the_table() {
        for (named, written, scope) in [
            (IPV6_LINK_LOCAL, "fe80::/10", Scope::LinkLocal),
            (IPV4_MAPPED, "::ffff:0:0/96", Scope::Special),
            (IPV6_SITE_LOCAL, "fec0::/10", Scope::Reserved),
        ] {
            assert_eq!(named, prefix(written));
            let row = BLOCKS
                .iter()
                .find(|row| row.prefix == named)
                .unwrap_or_else(|| panic!("{written} is no row"));
            assert_eq!(row.scope, scope, "{written}");
        }
    }

    #[test]
    fn the_anycast_of_pcp_and_turn_stays_reachable_and_their_neighbours_do_not() {
        assert!(globally_reachable(address("192.0.0.9")));
        assert!(globally_reachable(address("192.0.0.10")));
        for last in [0, 8, 11, 12, 16, 32, 64, 128, 255] {
            let neighbour = IpAddr::from([192, 0, 0, last]);
            assert!(!globally_reachable(neighbour), "{neighbour}");
        }
    }

    /// Requirement: a public address is globally reachable and an address
    /// of each block the registry marks not reachable, or of multicast, is
    /// not (RFC 6890, RFC 8190). Technique: one address of each partition,
    /// and the addresses just outside two blocks. Oracle: the registry.
    #[test]
    fn a_public_address_is_reachable_and_the_special_ones_are_not() {
        for public in [
            "9.9.9.9",
            "5.1.0.20",
            "223.255.255.255",
            "100.128.0.0",
            "172.32.0.0",
        ] {
            assert!(globally_reachable(address(public)), "{public}");
        }
        for special in [
            "0.0.0.0",
            "10.1.2.3",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "172.31.1.1",
            "192.168.1.1",
            "198.19.255.255",
            "198.51.100.20",
            "203.0.113.2",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!globally_reachable(address(special)), "{special}");
        }
    }

    /// Requirement: a host is numbered only with an address it may hold
    /// (RFC 1122 section 3.2.1.3; the usable host of archreview-r11).
    /// Technique: one address of each scope. Oracle: RFC 1122's
    /// forbidden forms and RFC 4291's.
    #[test]
    fn a_host_holds_no_address_of_this_network_the_loopback_a_group_or_the_broadcast() {
        for usable in [
            "10.0.0.1",
            "169.254.1.1",
            "8.8.8.8",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(assignable(address(usable)), "{usable}");
        }
        for unusable in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "ff02::1",
            "fec0::1",
        ] {
            assert!(!assignable(address(unusable)), "{unusable}");
        }
    }

    /// Requirement: an IPv6 link-local address needs its zone, an IPv4 one
    /// does not (RFC 4007 section 6; scand's rule, found.rs). Technique:
    /// both families' link-local addresses and a unique local one.
    /// Oracle: RFC 4007.
    #[test]
    fn only_an_ipv6_link_local_address_is_zoned() {
        assert!(zoned(address("fe80::1")));
        assert!(!zoned(address("169.254.1.1")));
        assert!(!zoned(address("fd00::1")));
        assert!(!zoned(address("ff02::1")));
    }

    /// Requirement: the local network is the private, shared and
    /// link-local blocks of both families, seven networks (M12.75, decision
    /// 0224). Technique: the derived cover against the RFCs' networks.
    /// Oracle: RFC 1918, 6598, 3927, 4193 and 4291 section 2.5.6.
    #[test]
    fn the_local_network_is_seven_networks() {
        let local = |family| blocks(family, |scope, _| LOCAL_NETWORK.contains(&scope));
        assert_eq!(
            local(Family::Ipv4),
            [
                prefix("10.0.0.0/8"),
                prefix("100.64.0.0/10"),
                prefix("169.254.0.0/16"),
                prefix("172.16.0.0/12"),
                prefix("192.168.0.0/16"),
            ]
        );
        assert_eq!(
            local(Family::Ipv6),
            [prefix("fc00::/7"), prefix("fe80::/10")]
        );
    }

    /// Requirement: the addresses no internet sender has are the
    /// registry's blocks marked not globally reachable, less those inside
    /// marked reachable or not applicable, and multicast (RFC 6890, RFC
    /// 8190) -- the firewall's bogons. Technique: the derived cover against
    /// the table the firewall held by hand, itself held to the registry.
    /// Oracle: the registry, worked by hand.
    #[test]
    fn what_no_internet_sender_has_is_twenty_one_networks() {
        let written: Vec<String> = blocks(Family::Ipv4, |_, reach| reach == Reach::Limited)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            written,
            [
                "0.0.0.0/8",
                "10.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.0.0.0/29",
                "192.0.0.8/32",
                "192.0.0.11/32",
                "192.0.0.12/30",
                "192.0.0.16/28",
                "192.0.0.32/27",
                "192.0.0.64/26",
                "192.0.0.128/25",
                "192.0.2.0/24",
                "192.88.99.2/32",
                "192.168.0.0/16",
                "198.18.0.0/15",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "224.0.0.0/3",
            ]
        );
    }

    /// Verifies: REQ-NET-872. Technique: exhaustive. Oracle: reference.
    /// The private blocks are the networks of somebody's own and the carriers'
    /// shared one, of each family, in order (RFC 1918, RFC 6598, RFC 4193;
    /// Q-330). Inputs: the whole list of each family, and the addresses just
    /// outside each IPv4 block. Decided by: the RFCs, worked by hand.
    #[test]
    fn the_private_blocks_are_rfc_1918_s_three_the_shared_one_and_ula() {
        let written = |family| -> Vec<String> {
            private_blocks(family)
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            written(Family::Ipv4),
            [
                "10.0.0.0/8",
                "100.64.0.0/10",
                "172.16.0.0/12",
                "192.168.0.0/16"
            ]
        );
        assert_eq!(written(Family::Ipv6), ["fc00::/7"]);
        let blocks = private_blocks(Family::Ipv4);
        for outside in [
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
        ] {
            assert!(
                !blocks.iter().any(|block| block.contains(address(outside))),
                "{outside}"
            );
        }
    }

    /// Verifies: REQ-NET-872, REQ-NET-875. Technique: boundary. Oracle:
    /// reference. The widest route a lease may make is as wide as the widest
    /// private block of IPv4, so that a lease on a network that is no way
    /// out may route `10.0.0.0/8` whole and nothing wider. Decided by: RFC
    /// 1918's widest block, worked by hand.
    #[test]
    fn the_widest_lease_route_is_the_widest_private_block() {
        let widest = private_blocks(Family::Ipv4)
            .into_iter()
            .map(Prefix::length)
            .min()
            .expect("blocks");
        assert_eq!((WIDEST_LEASE_ROUTE, widest), (8, 8));
    }

    /// Verifies: REQ-FIREWALL-232. Technique: decision table, the nested
    /// blocks of `192.0.0.0/24` -- its `/29`, `.9` and `.10` forwardable
    /// inside it, `.8` and `.170` not -- the link-local and reserved blocks
    /// a router once forwarded, and a private, a shared and a public
    /// address it forwards. Oracle: the registry's rows (a router forwards
    /// nothing to or from a block the registry marks not forwardable, the
    /// most specific block deciding: RFC 3927 section 7, RFC 6890 section
    /// 2.2.2; norms-r6).
    #[test]
    fn the_most_specific_block_decides_what_a_router_forwards() {
        for kept in [
            "169.254.1.1",
            "240.0.0.1",
            "192.0.0.8",
            "192.0.0.11",
            "192.0.0.170",
            "192.0.2.1",
            "255.255.255.255",
            "127.0.0.1",
            "0.1.2.3",
        ] {
            assert!(!forwarded(address(kept)), "{kept}");
        }
        for passed in [
            "10.9.9.9",
            "100.64.0.1",
            "192.0.0.1",
            "192.0.0.9",
            "192.0.0.10",
            "192.88.99.1",
            "198.18.0.1",
            "8.8.8.8",
            "224.0.0.1",
        ] {
            assert!(forwarded(address(passed)), "{passed}");
        }
    }

    /// Verifies: REQ-FIREWALL-232. Technique: equivalence classes, the
    /// derived cover of what no router forwards, the documentation's blocks
    /// aside (where `atomos test` plays the internet, docs/modules/
    /// firewall.md). Oracle: the registry, worked by hand -- its blocks
    /// marked not forwardable less those inside marked forwardable.
    #[test]
    fn what_no_router_forwards_is_eleven_networks_beside_the_documentation_s() {
        let written: Vec<String> = unforwarded(Family::Ipv4, |scope| scope != Scope::Documentation)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            written,
            [
                "0.0.0.0/8",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "192.0.0.8/32",
                "192.0.0.11/32",
                "192.0.0.12/30",
                "192.0.0.16/28",
                "192.0.0.32/27",
                "192.0.0.64/26",
                "192.0.0.128/25",
                "240.0.0.0/4",
            ]
        );
        let documentation: Vec<String> =
            unforwarded(Family::Ipv4, |scope| scope == Scope::Documentation)
                .iter()
                .map(ToString::to_string)
                .collect();
        assert_eq!(
            documentation,
            ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]
        );
    }
}
