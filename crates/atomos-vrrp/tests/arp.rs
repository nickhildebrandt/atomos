// SPDX-License-Identifier: Apache-2.0

//! The virtual router's MAC address (RFC 9568, section 7.3) and the
//! gratuitous ARP an active member announces an address with (RFC 5227,
//! section 3): laid out byte for byte, and read by Wireshark's dissector as
//! a gratuitous request from the virtual router.

mod common;

use atomos_vrrp::arp::{self, ANNOUNCEMENT};

use common::{ETHERNET, FIRST, dissected};

#[test]
fn a_virtual_router_s_mac_address_is_iana_s_for_vrrp_over_ipv4() {
    assert_eq!(arp::virtual_mac(1), [0x00, 0x00, 0x5e, 0x00, 0x01, 0x01]);
    assert_eq!(arp::virtual_mac(255), [0x00, 0x00, 0x5e, 0x00, 0x01, 0xff]);
}

#[test]
fn an_announcement_is_a_broadcast_request_for_the_address_from_the_virtual_router() {
    let frame = arp::announcement(7, FIRST);
    assert_eq!(frame.len(), ANNOUNCEMENT);
    let mac = arp::virtual_mac(7);
    let mut expected = vec![0xff; 6];
    expected.extend_from_slice(&mac);
    expected.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
    expected.extend_from_slice(&mac);
    expected.extend_from_slice(&FIRST.octets());
    expected.extend_from_slice(&[0; 6]);
    expected.extend_from_slice(&FIRST.octets());
    assert_eq!(frame.to_vec(), expected);
}

#[test]
#[ignore = "an oracle: needs tshark, and the mechanism stage runs it"]
fn wireshark_reads_the_announcement_as_a_gratuitous_request_of_the_virtual_router() {
    let decoded = dissected(ETHERNET, &arp::announcement(7, FIRST));
    for line in [
        "Destination: ff:ff:ff:ff:ff:ff",
        "Source: 00:00:5e:00:01:07",
        "Type: ARP (0x0806)",
        "Opcode: request (1)",
        "[Is gratuitous: True]",
        "Sender MAC address: 00:00:5e:00:01:07",
        "Sender IP address: 192.0.2.1",
        "Target MAC address: 00:00:00:00:00:00",
        "Target IP address: 192.0.2.1",
    ] {
        assert!(decoded.contains(line), "{line} in:\n{decoded}");
    }
}
