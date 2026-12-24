// SPDX-License-Identifier: Apache-2.0

//! The reader of a feed published as a list of addresses: one a line, `#`
//! before a comment, blank lines between -- abuse.ch's plain lists.
//!
//! Every address has to be one the internet routes. A list that names an
//! address of a network of somebody's own, the loopback or a multicast group
//! is no list of servers on the internet, and refuses the whole version: an
//! answer naming such an address is how this machine's own networks answer,
//! and a feed that had them blocked would cut the machine off from itself.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Why a version is no list of addresses a feed publishes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}, {text:?}, is no address of the internet's: {why}")]
pub struct Error {
    /// Its number, from one.
    pub line: usize,
    /// What it says, cut to 80 characters.
    pub text: String,
    /// What about it.
    pub why: &'static str,
}

/// The addresses `text` lists, each once, in order.
///
/// # Errors
///
/// [`Error`] at the first line that is not one address, or names one the
/// internet does not route.
pub fn read(text: &str) -> Result<Vec<IpAddr>, Error> {
    let mut addresses = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let content = line
            .split_once('#')
            .map_or(line, |(before, _)| before)
            .trim();
        if content.is_empty() {
            continue;
        }
        let refused = |why| Error {
            line: index + 1,
            text: line.chars().take(80).collect(),
            why,
        };
        let address: IpAddr = content.parse().map_err(|_| refused("not one address"))?;
        if !routed(address) {
            return Err(refused(
                "it is of a network of somebody's own, the loopback, a multicast group or \
                 another the internet does not route",
            ));
        }
        addresses.insert(address);
    }
    Ok(addresses.into_iter().collect())
}

/// Whether the internet routes `address`: none of RFC 6890's special
/// purposes, RFC 1918's or RFC 6598's networks, the documentation's, or a
/// multicast group.
#[must_use]
pub fn routed(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => routed_v4(address),
        IpAddr::V6(address) => routed_v6(address),
    }
}

/// The networks of IPv4 the internet does not route, each an address and
/// its prefix's length: RFC 6890's special purposes -- "this network", the
/// loopback, the link's own, the IETF's protocol assignments, the
/// benchmarks', the documentation's three (RFC 5737), multicast and the
/// reserved rest with the broadcast address -- RFC 1918's private networks
/// and RFC 6598's shared address space.
pub(crate) const UNROUTED_V4: [(Ipv4Addr, u8); 14] = [
    (Ipv4Addr::UNSPECIFIED, 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

fn routed_v4(address: Ipv4Addr) -> bool {
    let address = u32::from(address);
    !UNROUTED_V4.iter().any(|&(network, length)| {
        address >> (32 - u32::from(length)) == u32::from(network) >> (32 - u32::from(length))
    })
}

fn routed_v6(address: Ipv6Addr) -> bool {
    let [first, second, ..] = address.segments();
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address.to_ipv4_mapped().is_some()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || (first & 0xffc0) == 0xfec0
        || (first == 0x2001 && second == 0x0db8)
        || (first & 0xe000) != 0x2000)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use proptest::prelude::{any, proptest};

    use super::{Error, read, routed};

    #[test]
    fn a_list_s_addresses_are_read_once_each_in_order() {
        let read = read(
            "# Feodo Tracker Botnet C2 IP Blocklist\n\
             #\n\
             203.0.114.9\n\
             \n\
             45.33.32.156 # Emotet\n\
             2a01:4f8::1\n\
             45.33.32.156\n",
        )
        .expect("a list");
        let said: Vec<String> = read.iter().map(ToString::to_string).collect();
        assert_eq!(said, ["45.33.32.156", "203.0.114.9", "2a01:4f8::1"]);
        assert_eq!(
            super::read("# empty, as Feodo's is today\n").expect("empty"),
            Vec::<IpAddr>::new()
        );
    }

    #[test]
    fn a_line_that_is_no_routed_address_refuses_the_version() {
        let refused = |text: &str| read(text).expect_err("refused");
        assert_eq!(
            refused("45.33.32.156\nevil.example\n"),
            Error {
                line: 2,
                text: "evil.example".to_owned(),
                why: "not one address",
            }
        );
        for text in [
            "192.168.10.1",
            "10.1.2.3",
            "172.16.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "192.0.0.8",
            "240.0.0.1",
            "0.1.2.3",
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:192.0.2.1",
            "4000::1",
        ] {
            assert!(
                refused(text).why.contains("does not route"),
                "{text} should be refused"
            );
        }
        assert!(
            refused("1.2.3.4 5.6.7.8")
                .to_string()
                .starts_with("line 1, \"1.2.3.4 5.6.7.8\", is no address of the internet's")
        );
    }

    #[test]
    fn each_network_the_internet_does_not_route_is_so_at_both_ends_and_no_further() {
        for (network, length) in super::UNROUTED_V4 {
            let first = u32::from(network);
            let last = first | (u32::MAX >> length);
            for address in [first, last] {
                assert!(!routed(IpAddr::V4(address.into())), "{network}/{length}");
            }
            // The address before and the one after are routed, unless
            // another such network holds them.
            for beside in [first.checked_sub(1), last.checked_add(1)]
                .into_iter()
                .flatten()
                .filter(|beside| {
                    !super::UNROUTED_V4.iter().any(|&(other, length)| {
                        beside >> (32 - u32::from(length))
                            == u32::from(other) >> (32 - u32::from(length))
                    })
                })
            {
                assert!(routed(IpAddr::V4(beside.into())), "{network}/{length}");
            }
        }
    }

    #[test]
    fn the_internet_s_addresses_are_routed() {
        for text in [
            "45.33.32.156",
            "100.63.0.1",
            "100.128.0.1",
            "198.20.0.1",
            "2a00::1",
        ] {
            assert!(
                routed(text.parse::<IpAddr>().expect("an address")),
                "{text}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_never_ends_the_reader(text in any::<String>()) {
            if let Ok(addresses) = read(&text) {
                assert!(addresses.iter().all(|address| routed(*address)));
            }
        }
    }
}
