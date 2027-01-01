// SPDX-License-Identifier: Apache-2.0

//! A prefix's arithmetic and the scope table's covers held to integer
//! range arithmetic over any address (§7): a network is the range from
//! its first address to its last, and nothing in the crate may say
//! otherwise.

use std::net::IpAddr;

use atomos_ip_address::{
    Family, Forwarding, Prefix, Reach, Scope, block, blocks, cover, forwarded, globally_reachable,
    number, scope, unforwarded,
};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

/// The first and the last address of the network of `address`'s first
/// `length` bits, as numbers: by division, not by masks.
fn range(address: IpAddr, length: u8) -> (u128, u128) {
    let bits = u32::from(Family::of(address).bits());
    let past = bits - u32::from(length);
    let value = number(address);
    if past == 128 {
        return (0, u128::MAX);
    }
    let size = 1u128 << past;
    let first = value / size * size;
    (first, first + (size - 1))
}

/// Every scope there is.
const SCOPES: [Scope; 12] = [
    Scope::Unspecified,
    Scope::Loopback,
    Scope::LinkLocal,
    Scope::Private,
    Scope::Shared,
    Scope::Documentation,
    Scope::Benchmarking,
    Scope::Special,
    Scope::Multicast,
    Scope::Reserved,
    Scope::Broadcast,
    Scope::Global,
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: a prefix holds exactly the addresses of its range
    /// (M3.237; RFC 4632 section 3.1). Technique: property over any
    /// address, length and probe of both families. Oracle: integer range
    /// arithmetic.
    #[test]
    fn a_prefix_holds_exactly_its_range(
        address in any::<IpAddr>(),
        length in 0u8..=128,
        probe in any::<IpAddr>(),
    ) {
        let Ok(prefix) = Prefix::new(address, length) else {
            prop_assert!(length > Family::of(address).bits());
            return Ok(());
        };
        let (first, last) = range(address, length);
        let inside = Family::of(probe) == Family::of(address)
            && (first..=last).contains(&number(probe));
        prop_assert_eq!(prefix.contains(probe), inside);
        prop_assert!(prefix.contains(address));
        prop_assert_eq!(number(prefix.network().address()), first);
        prop_assert_eq!(number(prefix.last()), last);
        prop_assert_eq!(prefix.network().network(), prefix.network());
        let read: Prefix = prefix.to_string().parse().expect("written, read");
        prop_assert_eq!(read, prefix);
        prop_assert_eq!(Prefix::of_mask(address, prefix.mask()), Some(prefix));
    }

    /// Requirement: one prefix covers another exactly where its range
    /// holds the other's (M3.237). Technique: property over two prefixes
    /// of one address space. Oracle: integer range arithmetic.
    #[test]
    fn a_prefix_covers_another_exactly_where_its_range_holds_the_other_s(
        address in any::<IpAddr>(),
        length in 0u8..=128,
        other in any::<u128>(),
        other_length in 0u8..=128,
    ) {
        let family = Family::of(address);
        let other = family.address(other);
        let (Ok(one), Ok(two)) = (
            Prefix::new(address, length),
            Prefix::new(other, other_length),
        ) else {
            return Ok(());
        };
        let (first, last) = range(address, length);
        let (other_first, other_last) = range(other, other_length);
        prop_assert_eq!(
            one.covers(two),
            first <= other_first && other_last <= last
        );
        prop_assert_eq!(
            one.overlaps(two),
            first <= other_last && other_first <= last
        );
    }

    /// Requirement: a cover holds every address of its ranges and no
    /// other, each network once (M3.237). Technique: property over up to
    /// four ranges of IPv4 and a probe. Oracle: integer range membership.
    #[test]
    fn a_cover_holds_exactly_the_addresses_of_its_ranges(
        ranges in proptest::collection::vec((any::<u32>(), any::<u32>()), 0..4),
        probe in any::<u32>(),
    ) {
        let ranges: Vec<(u128, u128)> = ranges
            .into_iter()
            .map(|(first, last)| (u128::from(first), u128::from(last)))
            .collect();
        let covered = cover(Family::Ipv4, ranges.iter().copied());
        let probe = u128::from(probe);
        let address = Family::Ipv4.address(probe);
        prop_assert_eq!(
            covered.iter().filter(|network| network.contains(address)).count(),
            usize::from(ranges.iter().any(|(first, last)| (first..=last).contains(&&probe)))
        );
        for pair in covered.windows(2) {
            prop_assert!(number(pair[0].last()) < number(pair[1].address()));
        }
    }

    /// Requirement: the networks of a scope are exactly the addresses whose
    /// most specific block is of it (M3.237; RFC 6890's longest match).
    /// Technique: property over any address. Oracle: the lookup of the
    /// one most specific block.
    #[test]
    fn the_networks_of_a_scope_hold_exactly_its_addresses(address in any::<IpAddr>()) {
        let family = Family::of(address);
        let of = scope(address);
        let networks = blocks(family, |scope, _| scope == of);
        prop_assert!(networks.iter().any(|network| network.contains(address)));
        // And no other scope's networks hold it: a cover that took in more
        // than its scope's addresses -- `0.0.0.0/0` for any scope -- holds
        // it under another.
        for other in SCOPES.into_iter().filter(|other| *other != of) {
            let others = blocks(family, |scope, _| scope == other);
            prop_assert!(
                !others.iter().any(|network| network.contains(address)),
                "{} is {:?}, and held by {:?}'s networks",
                address,
                of,
                other
            );
        }
        let limited = blocks(family, |_, reach| reach == Reach::Limited);
        prop_assert_eq!(
            limited.iter().any(|network| network.contains(address)),
            !globally_reachable(address)
        );
        prop_assert_eq!(
            block(address).is_none(),
            of == Scope::Global && family == Family::Ipv4
        );
    }

    /// Verifies: REQ-FIREWALL-232. Technique: property over any address:
    /// what no router forwards is exactly the addresses whose most specific
    /// block the registry marks not forwardable, of the scopes asked for
    /// (RFC 6890 section 2.2.2, RFC 3927 section 7; norms-r6). Oracle: the
    /// lookup of the one most specific block and its *Forwardable*, the
    /// registry's column as `tests/registry.rs` holds the table to it.
    #[test]
    fn what_no_router_forwards_holds_exactly_the_withheld_addresses(address in any::<IpAddr>()) {
        let family = Family::of(address);
        let withheld =
            block(address).is_some_and(|block| block.forwarding == Forwarding::Withheld);
        prop_assert_eq!(forwarded(address), !withheld);
        let every = unforwarded(family, |_| true);
        prop_assert_eq!(every.iter().any(|network| network.contains(address)), withheld);
        // Asked of its own scope alone, the same; asked of every other, never.
        let of = scope(address);
        let own = unforwarded(family, |scope| scope == of);
        prop_assert_eq!(own.iter().any(|network| network.contains(address)), withheld);
        let others = unforwarded(family, |scope| scope != of);
        prop_assert!(!others.iter().any(|network| network.contains(address)));
    }
}
