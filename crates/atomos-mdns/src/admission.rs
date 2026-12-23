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

use std::net::IpAddr;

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

    use super::{admits, is_local, is_own, reachable};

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

    /// Requirement: this machine's own addresses are never reached through
    /// what a browse found (M12.75). Technique: partitions -- the
    /// loopback, the address the kernel's route sends from, and
    /// documentation's addresses. Oracle: the kernel's own source address
    /// for a route out, and RFC 5737's and RFC 3849's ranges, which no
    /// machine holds.
    #[test]
    fn this_machine_s_own_addresses_are_its_own_and_no_other_is() {
        assert!(is_own(address("127.0.0.1")));
        assert!(
            is_own(address("127.0.0.2")),
            "all of 127/8 is the loopback's"
        );
        // The address this machine sends from: a datagram socket connected
        // sends nothing, and says the source the kernel's route gives it.
        let probe = std::net::UdpSocket::bind(("0.0.0.0", 0)).expect("a socket");
        probe.connect(("192.0.2.1", 9)).expect("a route out");
        let source = probe.local_addr().expect("its address").ip();
        assert!(is_own(source), "{source}");
        // Documentation's addresses (RFC 5737, RFC 3849) are nobody's.
        assert!(!is_own(address("192.0.2.1")));
        assert!(!is_own(address("2001:db8::1")));
    }

    /// Requirement: an admitted address is local and not the machine's own
    /// (M12.75). Technique: partitions -- a public address, the loopback,
    /// a local address nobody holds, and the machine's own source address.
    /// Oracle: the rule as M12.75 states it; the kernel's source address
    /// for a route out is the machine's own.
    #[test]
    fn an_address_is_admitted_where_it_is_local_and_not_the_machine_s_own() {
        assert!(!admits(address("8.8.8.8")), "public");
        assert!(!admits(address("127.0.0.1")), "the loopback");
        // The unique local range's documentation-like corner, which no
        // machine of the test's is given.
        assert!(admits(address("fd00:db8::9")), "local and nobody's");
        let probe = std::net::UdpSocket::bind(("0.0.0.0", 0)).expect("a socket");
        probe.connect(("192.0.2.1", 9)).expect("a route out");
        let source = probe.local_addr().expect("its address").ip();
        assert!(!admits(source), "the machine's own, {source}");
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
