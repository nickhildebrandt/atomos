// SPDX-License-Identifier: Apache-2.0

//! The virtual router's MAC address (RFC 9568, section 7.3) and the
//! announcement an active member broadcasts each virtual address with
//! (RFC 5227, section 2.3), read back by the one reader of a packet's
//! headers (decision 0440).

use std::net::Ipv4Addr;

use atomos_packet::arp::{self, Operation};
use atomos_packet::ethernet::{self, BROADCAST};
use atomos_vrrp::arp::{announcement, virtual_mac};
use proptest::prelude::*;

/// A virtual address.
const VIRTUAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// Verifies: REQ-NET-860. Technique: boundary. Oracle: specification (RFC
/// 9568 section 7.3: IANA's `00-00-5E-00-01-{VRID}` for IPv4).
#[test]
fn a_virtual_router_s_mac_address_is_iana_s_for_vrrp_over_ipv4() {
    assert_eq!(virtual_mac(1), [0x00, 0x00, 0x5e, 0x00, 0x01, 0x01]);
    assert_eq!(virtual_mac(255), [0x00, 0x00, 0x5e, 0x00, 0x01, 0xff]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-860. Technique: property. Oracle: specification
    /// (RFC 5227 section 2.3: an announcement is a request whose sender and
    /// target are the address; RFC 9568 section 6.4.2: broadcast, from the
    /// virtual router's MAC address).
    #[test]
    fn an_announcement_is_a_broadcast_request_for_the_address_from_the_virtual_router(
        id in 1u8..,
        address in any::<[u8; 4]>(),
    ) {
        let address = Ipv4Addr::from(address);
        let frame = announcement(id, address);
        let read = ethernet::read(&frame).expect("an Ethernet frame");
        prop_assert_eq!(read.destination, BROADCAST);
        prop_assert_eq!(read.source, virtual_mac(id));
        prop_assert_eq!(read.ethertype, ethernet::ARP);
        let packet = arp::read(read.payload).expect("an ARP packet");
        prop_assert_eq!(packet.operation, Operation::Request);
        prop_assert_eq!(packet.sender_hardware, virtual_mac(id));
        prop_assert_eq!(packet.sender_address, address);
        prop_assert_eq!(packet.target_hardware, [0; 6]);
        prop_assert_eq!(packet.target_address, address);
    }
}

/// Verifies: REQ-NET-860. Technique: partition. Oracle: specification (the
/// frame is the header and the packet alone, 42 bytes; the card pads it).
#[test]
fn an_announcement_is_forty_two_bytes_before_its_padding() {
    assert_eq!(
        announcement(10, VIRTUAL).len(),
        ethernet::HEADER + arp::LENGTH
    );
}
