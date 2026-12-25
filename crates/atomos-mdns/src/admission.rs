// SPDX-License-Identifier: Apache-2.0

//! Which addresses a DNS-SD instance may be reached at, decided once for
//! every service that reaches what a browse found -- the scan service's
//! scanners (decision 0224) and the print service's printers (decision
//! 0249) alike (roadmap M12.75).
//!
//! A browse is answered by anybody on the network, and an answer names
//! whatever addresses its sender likes. So an instance is reached only at
//! an address of the local network ([`is_local`]): a private, shared or
//! link-local IPv4 address, or a unique local IPv6 one. A public address,
//! which no device of the local network has, would make a service that
//! reaches what a browse found a way to the internet. And never at an
//! address of this machine's own ([`is_own`]), loopback or one of its
//! interfaces', which would make it a way to the machine's own local
//! services; only a test's own admission takes those. [`admits`] is the
//! two together.
//!
//! Of an instance's admitted addresses one is reached ([`reachable`]):
//! IPv4 first, where a device has both, and never an IPv6 link-local one,
//! which needs its interface named -- a zone an `https` or `ipps` URI
//! cannot carry -- whatever an admission takes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The local network's addresses ([`is_local`]) as networks, each its
/// first address and the length of its prefix: private (RFC 1918), shared
/// (RFC 6598) and link-local (RFC 3927) IPv4, and unique local IPv6 (RFC
/// 4193) -- exactly the addresses [`is_local`] takes, and no other. What a
/// unit that reaches the local network alone holds its reach to
/// (`IPAddressAllow=`): the print service's, whose printers are reached at
/// them (decision 0249).
pub const LOCAL_NETWORKS: [(IpAddr, u8); 6] = [
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
];

/// Whether `address` is one of the local network's, as a device's that a
/// browse finds is: a private (RFC 1918), shared (RFC 6598) or link-local
/// (RFC 3927) IPv4 address, or a unique local IPv6 address (RFC 4193).
#[must_use]
pub fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            address.is_private()
                || address.is_link_local()
                // The shared address space of carrier-grade NAT, RFC 6598.
                || (first == 100 && (64..128).contains(&second))
        }
        IpAddr::V6(address) => address.is_unique_local(),
    }
}

/// Whether `address` is one of this machine's own, at the moment it is
/// asked: the kernel binds a socket only to an address of its own
/// interfaces (`EADDRNOTAVAIL` for any other), so a bind to its port 0 is
/// the kernel's word, with no list of interfaces read and kept. A machine
/// that lets a program bind any address (`ip_nonlocal_bind`, a socket's
/// `IP_FREEBIND`, neither of which a service of atomos sets) would call
/// every address its own, and nothing found would be reached: it fails
/// closed.
#[must_use]
pub fn is_own(address: IpAddr) -> bool {
    std::net::UdpSocket::bind((address, 0)).is_ok()
}

/// Whether an instance found by a browse may be reached at `address`: one
/// of the local network's ([`is_local`]), never this machine's own
/// ([`is_own`]).
#[must_use]
pub fn admits(address: IpAddr) -> bool {
    is_local(address) && !is_own(address)
}

/// The one of `addresses` an instance is reached at: of those `admits`
/// takes, an IPv4 address before an IPv6 one, the lowest of each family,
/// and never an IPv6 link-local address (`fe80::/10`), whose interface no
/// `https` or `ipps` URI can name; none where no address is left.
#[must_use]
pub fn reachable(addresses: &[IpAddr], admits: &dyn Fn(IpAddr) -> bool) -> Option<IpAddr> {
    addresses
        .iter()
        .copied()
        .filter(|address| match address {
            IpAddr::V4(_) => true,
            IpAddr::V6(address) => !address.is_unicast_link_local(),
        })
        .filter(|address| admits(*address))
        .min_by_key(|address| (address.is_ipv6(), *address))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::{any, proptest};

    use super::{LOCAL_NETWORKS, admits, is_local, reachable};

    /// Whether `address` lies in one of [`LOCAL_NETWORKS`]: its family's,
    /// and its first bits the network's.
    fn listed(address: IpAddr) -> bool {
        LOCAL_NETWORKS.iter().any(|&(network, length)| {
            let mask = |bits: u32| {
                if length == 0 {
                    0
                } else {
                    u128::MAX << (bits - u32::from(length))
                }
            };
            match (network, address) {
                (IpAddr::V4(network), IpAddr::V4(address)) => {
                    let mask = mask(32);
                    u128::from(u32::from(network)) & mask == u128::from(u32::from(address)) & mask
                }
                (IpAddr::V6(network), IpAddr::V6(address)) => {
                    let mask = mask(128);
                    u128::from(network) & mask == u128::from(address) & mask
                }
                _ => false,
            }
        })
    }

    /// Requirement: the local networks as prefixes are exactly the
    /// addresses the admission takes as the local network's -- what a unit
    /// reaching them alone (the print service's) is held to (decision
    /// 0249, the review of 2026-12-24). Technique: boundary values, each
    /// network's first and last address and the one past each end, and
    /// IPv6's link-local block, which is no local network's. Oracle:
    /// [`is_local`], the standard library's classification.
    #[test]
    fn the_local_networks_are_exactly_the_addresses_taken_as_local() {
        for (first, last) in [
            ("10.0.0.0", "10.255.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.168.0.0", "192.168.255.255"),
            ("100.64.0.0", "100.127.255.255"),
            ("169.254.0.0", "169.254.255.255"),
        ] {
            let first: Ipv4Addr = first.parse().expect("an address");
            let last: Ipv4Addr = last.parse().expect("an address");
            for inside in [first, last] {
                assert!(listed(inside.into()) && is_local(inside.into()), "{inside}");
            }
            for outside in [
                Ipv4Addr::from(u32::from(first) - 1),
                Ipv4Addr::from(u32::from(last) + 1),
            ] {
                assert!(
                    !listed(outside.into()) && !is_local(outside.into()),
                    "{outside}"
                );
            }
        }
        for (text, local) in [
            ("fc00::", true),
            ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("fe00::", false),
            ("fe80::1", false),
            ("::1", false),
        ] {
            assert_eq!(listed(address(text)), local, "{text}");
            assert_eq!(is_local(address(text)), local, "{text}");
        }
    }

    /// `text` as an address, which it is.
    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// Requirement: an instance is reached only on the local network
    /// (M12.75; decision 0224's SC-14). Technique: equivalence partitions
    /// and their boundaries -- each private, shared and link-local range,
    /// and the addresses just outside the shared one. Oracle: RFC 1918,
    /// RFC 6598, RFC 3927 and RFC 4193's ranges.
    #[test]
    fn the_local_network_is_its_private_shared_and_link_local_addresses() {
        for local in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "fd12::1",
        ] {
            assert!(is_local(address(local)), "{local}");
        }
        for far in [
            "8.8.8.8",
            "100.128.0.1",
            "100.63.0.1",
            "fe80::1",
            "2001:db8::1",
            "127.0.0.1",
            "::1",
        ] {
            assert!(!is_local(address(far)), "{far}");
        }
    }

    /// Requirement: of a device's addresses the one reached is admitted,
    /// IPv4 first, never an IPv6 link-local one (M12.75). Technique:
    /// partitions -- a public address, the machine's own, an IPv6
    /// link-local one and a private IPv4 one among one device's; then
    /// none admitted. Oracle: the rule as M12.75 states it.
    #[test]
    fn of_a_device_s_addresses_the_private_ipv4_one_is_reached() {
        let addresses = [
            address("8.8.8.8"),
            address("127.0.0.1"),
            address("fe80::20"),
            address("fd00::20"),
            address("192.168.1.20"),
        ];
        assert_eq!(
            reachable(&addresses, &admits),
            Some(address("192.168.1.20"))
        );
        assert_eq!(
            reachable(&addresses[..4], &|address| is_local(address)),
            Some(address("fd00::20")),
            "IPv6 where no IPv4 address is admitted"
        );
        assert_eq!(reachable(&addresses[..3], &admits), None);
        assert_eq!(
            reachable(&[address("fe80::20")], &|_| true),
            None,
            "a link-local IPv6 address whatever the admission takes"
        );
        assert_eq!(
            reachable(&[address("10.0.0.9"), address("10.0.0.3")], &|_| true),
            Some(address("10.0.0.3")),
            "the lowest of a family"
        );
        assert_eq!(reachable(&[], &|_| true), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: as
        /// `the_local_networks_are_exactly_the_addresses_taken_as_local`,
        /// over every address of both families. Technique: property.
        /// Oracle: [`is_local`].
        #[test]
        fn every_address_is_listed_exactly_where_it_is_taken_as_local(
            four in any::<u32>(),
            six in any::<u128>(),
        ) {
            for address in [IpAddr::V4(Ipv4Addr::from(four)), IpAddr::V6(Ipv6Addr::from(six))] {
                proptest::prop_assert_eq!(listed(address), is_local(address));
            }
        }

        /// Requirement: the address reached is one of the device's, taken
        /// by the admission, never an IPv6 link-local one, and IPv4 where
        /// any IPv4 address is taken (M12.75). Technique: property over any
        /// addresses and any admission by a mask. Oracle: the rule's
        /// invariants.
        #[test]
        fn the_address_reached_is_one_of_the_device_s_and_admitted(
            fours in proptest::collection::vec(any::<u32>(), 0..4),
            sixes in proptest::collection::vec(any::<u128>(), 0..4),
            mask in any::<u8>(),
        ) {
            let mut addresses: Vec<IpAddr> = fours
                .into_iter()
                .map(|bits| IpAddr::V4(Ipv4Addr::from(bits)))
                .collect();
            addresses.extend(sixes.into_iter().map(|bits| IpAddr::V6(Ipv6Addr::from(bits))));
            let taken = |address: IpAddr| match address {
                IpAddr::V4(address) => address.octets()[3] & mask == 0,
                IpAddr::V6(address) => address.octets()[15] & mask == 0,
            };
            let usable = |address: &IpAddr| {
                taken(*address)
                    && !matches!(address, IpAddr::V6(six) if six.is_unicast_link_local())
            };
            match reachable(&addresses, &taken) {
                Some(chosen) => {
                    proptest::prop_assert!(addresses.contains(&chosen));
                    proptest::prop_assert!(usable(&chosen));
                    proptest::prop_assert!(
                        chosen.is_ipv4() || !addresses.iter().any(|a| a.is_ipv4() && usable(a))
                    );
                }
                None => proptest::prop_assert!(!addresses.iter().any(usable)),
            }
        }
    }
}
