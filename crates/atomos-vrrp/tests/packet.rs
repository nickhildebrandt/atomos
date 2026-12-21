// SPDX-License-Identifier: Apache-2.0

//! The IPv4 packet an advertisement arrives in: every refusal of RFC
//! 9568's receiver that the packet decides -- above all a time to live
//! other than 255, which is what a packet from beyond the link has --, the
//! header's options passed over and a frame's padding left out; the reader
//! over any bytes, and the writer read back as itself.

mod common;

use std::net::Ipv4Addr;

use atomos_vrrp::advertisement::{self, GROUP};
use atomos_vrrp::packet::{self, Error, Heard};
use proptest::prelude::*;

use common::{FIRST, SECOND, advertisement};

/// The member's address the tests send from.
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

/// A packet as a member sends it.
fn sent() -> Vec<u8> {
    packet::bytes(SOURCE, &advertisement(10, 200, &[FIRST, SECOND]))
}

/// `packet` with its header's checksum computed anew.
fn mended(mut packet: Vec<u8>) -> Vec<u8> {
    let header = usize::from(packet[0] & 0x0f) * 4;
    packet[10..12].copy_from_slice(&[0, 0]);
    let mut total = 0u32;
    for pair in packet[..header].chunks(2) {
        total += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    let checksum = !u16::try_from(total).expect("folded");
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// `packet` with the byte at `at` set to `byte`, its header mended.
fn changed(at: usize, byte: u8) -> Vec<u8> {
    let mut packet = sent();
    packet[at] = byte;
    mended(packet)
}

#[test]
fn a_member_s_packet_is_read_as_who_sent_what() {
    let packet = sent();
    assert_eq!(packet.len(), 20 + 16);
    assert_eq!(packet[..2], [0x45, 0xc0]);
    assert_eq!(packet[6..10], [0x40, 0, 255, 112]);
    assert_eq!(
        packet::read(&packet),
        Ok(Heard {
            source: SOURCE,
            advertisement: advertisement(10, 200, &[FIRST, SECOND]),
        })
    );
}

#[test]
fn a_packet_from_beyond_the_link_is_refused_by_its_time_to_live() {
    // A router that forwarded it took one off; and one sent as VRRP never
    // sends.
    assert_eq!(packet::read(&changed(8, 254)), Err(Error::TimeToLive(254)));
    assert_eq!(packet::read(&changed(8, 1)), Err(Error::TimeToLive(1)));
}

#[test]
fn every_refusal_of_the_packet_is_said() {
    let good = sent();
    assert_eq!(packet::read(&[]), Err(Error::Short(0)));
    assert_eq!(packet::read(&good[..19]), Err(Error::Short(19)));
    assert_eq!(packet::read(&changed(0, 0x65)), Err(Error::Version));
    assert_eq!(packet::read(&changed(0, 0x44)), Err(Error::Version));
    // A header longer than the bytes.
    let mut deeper = good.clone();
    deeper[0] = 0x4f;
    assert_eq!(packet::read(&deeper[..36]), Err(Error::Short(36)));
    // A total length below the header's, and beyond the bytes.
    assert_eq!(packet::read(&changed(3, 19)), Err(Error::Short(36)));
    assert_eq!(packet::read(&changed(3, 37)), Err(Error::Short(36)));
    let mut spoilt = good.clone();
    spoilt[10] ^= 1;
    assert_eq!(packet::read(&spoilt), Err(Error::HeaderChecksum));
    // More fragments, and an offset.
    assert_eq!(packet::read(&changed(6, 0x60)), Err(Error::Fragment));
    assert_eq!(packet::read(&changed(7, 1)), Err(Error::Fragment));
    assert_eq!(packet::read(&changed(9, 17)), Err(Error::Protocol(17)));
    assert_eq!(
        packet::read(&changed(19, 19)),
        Err(Error::Destination(Ipv4Addr::new(224, 0, 0, 19)))
    );
    for source in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(224, 0, 0, 18),
        Ipv4Addr::BROADCAST,
        Ipv4Addr::LOCALHOST,
    ] {
        let mut packet = good.clone();
        packet[12..16].copy_from_slice(&source.octets());
        assert_eq!(packet::read(&mended(packet)), Err(Error::Source(source)));
    }
    // A header that holds and a message that does not: its checksum covers
    // the source.
    let mut packet = good;
    packet[15] = 3;
    assert_eq!(
        packet::read(&mended(packet)),
        Err(Error::Advertisement(advertisement::Error::Checksum))
    );
}

#[test]
fn every_refusal_of_the_packet_says_what_it_found() {
    for (error, said) in [
        (
            Error::Short(4),
            "4 bytes are shorter than the IPv4 header and the length it says",
        ),
        (Error::Version, "not an IPv4 header of 20 bytes or more"),
        (
            Error::HeaderChecksum,
            "the IPv4 header's checksum does not hold",
        ),
        (
            Error::Fragment,
            "a fragment, which an advertisement never is",
        ),
        (Error::Protocol(17), "protocol 17, not VRRP (112)"),
        (
            Error::TimeToLive(64),
            "a time to live of 64, where VRRP's is 255 (RFC 9568, section 7.1)",
        ),
        (
            Error::Destination(FIRST),
            "sent to 192.0.2.1, not to VRRP's group 224.0.0.18",
        ),
        (
            Error::Source(Ipv4Addr::BROADCAST),
            "sent from 255.255.255.255, which no member can have",
        ),
        (
            Error::Advertisement(advertisement::Error::Checksum),
            "its advertisement is refused",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
    assert_eq!(
        atomos_journal::said(&Error::Advertisement(advertisement::Error::Id)),
        "its advertisement is refused: a virtual router's id of 0, which is 1 to 255"
    );
}

#[test]
fn the_header_s_options_are_passed_over_and_a_frame_s_padding_left_out() {
    let good = sent();
    // A header of 24 bytes: one option of four bytes, no operation (1)
    // and the end of the list (0).
    let mut longer = vec![0x46];
    longer.extend_from_slice(&good[1..20]);
    longer.extend_from_slice(&[1, 1, 1, 0]);
    longer.extend_from_slice(&good[20..]);
    longer[2..4].copy_from_slice(&40u16.to_be_bytes());
    let longer = mended(longer);
    assert_eq!(packet::read(&longer), packet::read(&good));
    // An Ethernet frame's padding after the packet is not the packet's.
    let mut padded = good.clone();
    padded.extend_from_slice(&[0; 24]);
    assert_eq!(packet::read(&padded), packet::read(&good));
}

#[test]
fn the_group_s_destination_is_vrrp_s_own() {
    assert_eq!(GROUP, Ipv4Addr::new(224, 0, 0, 18));
    assert_eq!(sent()[16..20], [224, 0, 0, 18]);
}

proptest! {
    #[test]
    fn any_bytes_make_a_packet_or_a_refusal(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
        let _ = packet::read(&bytes);
    }

    #[test]
    fn any_packet_written_is_read_back_as_itself(
        id in 1u8..,
        priority: u8,
        addresses in proptest::collection::vec(any::<u32>().prop_map(Ipv4Addr::from_bits), 1..=255),
        source in (1u32..0x7f00_0000).prop_map(Ipv4Addr::from_bits),
    ) {
        let written = advertisement(id, priority, &addresses);
        prop_assert_eq!(
            packet::read(&packet::bytes(source, &written)),
            Ok(Heard { source, advertisement: written })
        );
    }
}
