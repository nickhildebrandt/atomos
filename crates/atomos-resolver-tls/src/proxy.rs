// SPDX-License-Identifier: Apache-2.0

//! The header a connection to Unbound begins with: version 2 of the PROXY
//! protocol (`HAProxy`'s "The PROXY protocol, Versions 1 & 2", section 2.2),
//! which says the client's address and port, and the address and port it
//! asked, so that Unbound takes the client's for the asker's
//! (`proxy-protocol-port`): its access control, its views and its limits
//! see the client, never the loopback this service asks from.
//!
//! Always the command `PROXY` over TCP: of IPv4 where both ends are IPv4 --
//! an IPv6 address that maps one taken for it -- and of IPv6 otherwise,
//! IPv4 mapped into IPv6 where the two ends differ.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// The twelve bytes every header of version 2 begins with.
pub const SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

/// Version 2, the command `PROXY`: the connection is relayed for a client.
const VERSION_PROXY: u8 = 0x21;

/// TCP over IPv4.
const TCP4: u8 = 0x11;

/// TCP over IPv6.
const TCP6: u8 = 0x21;

/// The header for a connection of `client` to `local`, the address and
/// port it asked.
#[must_use]
pub fn header(client: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNATURE.len() + 4 + 36);
    out.extend_from_slice(&SIGNATURE);
    out.push(VERSION_PROXY);
    match (client.ip().to_canonical(), local.ip().to_canonical()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            out.push(TCP4);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
        }
        (from, to) => {
            out.push(TCP6);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&six(from).octets());
            out.extend_from_slice(&six(to).octets());
        }
    }
    out.extend_from_slice(&client.port().to_be_bytes());
    out.extend_from_slice(&local.port().to_be_bytes());
    out
}

/// `address` as IPv6: itself, or the IPv6 address that maps it.
fn six(address: IpAddr) -> Ipv6Addr {
    match address {
        IpAddr::V4(four) => four.to_ipv6_mapped(),
        IpAddr::V6(six) => six,
    }
}

#[cfg(test)]
mod tests {
    //! The header held to section 2.2 of the specification, byte for byte
    //! (technique: equivalence partitioning over the families of the two
    //! ends -- both IPv4, both IPv6, an IPv6 that maps an IPv4, the two
    //! different; property: the length field says what follows).

    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{SIGNATURE, header};

    #[test]
    fn a_client_of_ipv4_is_said_in_twelve_bytes_after_the_signature() {
        let said = header(
            "192.168.20.7:49170".parse().expect("an address"),
            "192.168.20.1:853".parse().expect("an address"),
        );
        let mut expected = SIGNATURE.to_vec();
        expected.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
        expected.extend_from_slice(&[192, 168, 20, 7, 192, 168, 20, 1]);
        expected.extend_from_slice(&[0xc0, 0x12, 0x03, 0x55]);
        assert_eq!(said, expected);
    }

    #[test]
    fn a_client_of_ipv6_is_said_in_thirty_six_bytes() {
        let said = header(
            "[2001:db8::7]:1".parse().expect("an address"),
            "[2001:db8::1]:853".parse().expect("an address"),
        );
        assert_eq!(&said[12..16], [0x21, 0x21, 0x00, 0x24]);
        assert_eq!(said.len(), 16 + 36);
        assert_eq!(
            &said[16..32],
            "2001:db8::7"
                .parse::<Ipv6Addr>()
                .expect("an address")
                .octets()
        );
        assert_eq!(&said[48..], [0x00, 0x01, 0x03, 0x55]);
    }

    #[test]
    fn an_ipv6_address_that_maps_ipv4_is_said_as_ipv4_and_two_families_as_ipv6() {
        let mapped = header(
            "[::ffff:192.168.10.7]:5".parse().expect("an address"),
            "192.168.10.1:853".parse().expect("an address"),
        );
        assert_eq!(&mapped[12..16], [0x21, 0x11, 0x00, 0x0c]);
        assert_eq!(&mapped[16..20], [192, 168, 10, 7]);
        let mixed = header(
            "[2001:db8::7]:5".parse().expect("an address"),
            "192.168.10.1:853".parse().expect("an address"),
        );
        assert_eq!(&mixed[12..16], [0x21, 0x21, 0x00, 0x24]);
        assert_eq!(
            &mixed[32..48],
            Ipv4Addr::new(192, 168, 10, 1).to_ipv6_mapped().octets()
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_header_s_length_says_what_follows_it_and_ends_with_the_two_ports(
            client in any::<SocketAddrV4>(),
            local in any::<SocketAddrV6>(),
            four in any::<bool>(),
        ) {
            let local = if four {
                SocketAddr::V4(SocketAddrV4::new(*client.ip(), local.port()))
            } else {
                SocketAddr::V6(local)
            };
            let said = header(SocketAddr::V4(client), local);
            prop_assert_eq!(&said[..12], &SIGNATURE[..]);
            let length = usize::from(u16::from_be_bytes([said[14], said[15]]));
            prop_assert_eq!(said.len(), 16 + length);
            prop_assert_eq!(&said[said.len() - 4..said.len() - 2], &client.port().to_be_bytes()[..]);
            prop_assert_eq!(&said[said.len() - 2..], &local.port().to_be_bytes()[..]);
        }
    }
}
