// SPDX-License-Identifier: Apache-2.0

//! ARP's packets for IPv4 over Ethernet (RFC 826), as conflict detection
//! sends and hears them (RFC 5227).

use std::net::Ipv4Addr;

use atomos_dhcp::arp::{self, Error, Operation, Packet};
use atomos_hardware_address::HardwareAddress;
use proptest::prelude::*;

/// The card that probes here.
const PROBING_CARD: HardwareAddress = HardwareAddress([0x02, 0, 0, 0, 0, 0x0a]);

/// The address it probes for.
const PROBED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 100);

#[test]
fn a_probe_asks_from_the_unspecified_address() {
    let probe = Packet::probe(PROBING_CARD, PROBED);
    assert_eq!(probe.operation, Operation::Request);
    assert_eq!(probe.sender_address, Ipv4Addr::UNSPECIFIED);
    assert_eq!(probe.target_hardware, HardwareAddress::default());
    assert_eq!(
        probe.bytes(),
        [
            0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 100
        ]
    );
    assert_eq!(arp::read(&probe.bytes()), Ok(probe));
}

#[test]
fn an_announcement_is_a_request_for_its_own_address() {
    let announcement = Packet::announcement(PROBING_CARD, PROBED);
    assert_eq!(announcement.sender_address, PROBED);
    assert_eq!(announcement.target_address, PROBED);
    assert_eq!(announcement.operation, Operation::Request);
    assert_eq!(arp::read(&announcement.bytes()), Ok(announcement));
}

#[test]
fn a_reply_is_read_and_a_frame_s_padding_left_alone() {
    let reply = Packet {
        operation: Operation::Reply,
        sender_hardware: HardwareAddress([2, 0, 0, 0, 0, 9]),
        sender_address: PROBED,
        target_hardware: PROBING_CARD,
        target_address: Ipv4Addr::new(192, 0, 2, 1),
    };
    let mut bytes = reply.bytes();
    assert_eq!(&bytes[6..8], &[0, 2]);
    bytes.extend_from_slice(&[0; 18]);
    assert_eq!(arp::read(&bytes), Ok(reply));
}

#[test]
fn every_way_bytes_are_no_packet_is_refused_and_said() {
    let good = Packet::probe(PROBING_CARD, PROBED).bytes();
    let error = arp::read(&good[..27]).expect_err("short");
    assert_eq!(error, Error::Short(27));
    assert_eq!(
        error.to_string(),
        "27 bytes are shorter than ARP's 28 for IPv4 over Ethernet"
    );
    for (at, value) in [(1, 6), (2, 0x86), (3, 0xdd), (4, 8), (5, 16)] {
        let mut other = good.clone();
        other[at] = value;
        let error = arp::read(&other).expect_err("another kind");
        assert_eq!(error, Error::Kind);
        assert_eq!(
            error.to_string(),
            "not ARP for IPv4 (0x0800) over Ethernet (1) with addresses of six and four bytes"
        );
    }
    let mut reverse = good.clone();
    reverse[7] = 3;
    let error = arp::read(&reverse).expect_err("RARP's request");
    assert_eq!(error, Error::Operation(3));
    assert_eq!(
        error.to_string(),
        "operation 3, neither a request (1) nor a reply (2)"
    );
}

#[test]
fn the_fuzzer_s_seeds_are_what_conflict_detection_hears() {
    let seed = |name: &str| {
        let bytes = std::fs::read(format!(
            "{}/../../fuzz/corpus/read_arp_packet/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("a seed");
        arp::read(&bytes).expect("a packet")
    };
    assert!(seed("probe.bin").sender_address.is_unspecified());
    let announcement = seed("announcement.bin");
    assert_eq!(announcement.sender_address, announcement.target_address);
    assert_eq!(seed("reply.bin").operation, Operation::Reply);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn an_arp_packet_written_reads_back_as_itself(
        reply in any::<bool>(),
        cards in any::<([u8; 6], [u8; 6])>(),
        addresses in any::<(u32, u32)>(),
    ) {
        let packet = Packet {
            operation: if reply { Operation::Reply } else { Operation::Request },
            sender_hardware: HardwareAddress(cards.0),
            sender_address: Ipv4Addr::from(addresses.0),
            target_hardware: HardwareAddress(cards.1),
            target_address: Ipv4Addr::from(addresses.1),
        };
        prop_assert_eq!(arp::read(&packet.bytes()), Ok(packet));
    }

    #[test]
    fn any_bytes_are_an_arp_packet_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..40),
    ) {
        if let Ok(packet) = arp::read(&bytes) {
            prop_assert_eq!(&packet.bytes()[..], &bytes[..28]);
        }
    }
}
