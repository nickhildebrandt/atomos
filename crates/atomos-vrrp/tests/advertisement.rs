// SPDX-License-Identifier: Apache-2.0

//! VRRP's advertisement read and written (RFC 9568, section 5.2): every
//! refusal of section 7.1's, the checksum over the pseudo-header, the
//! reserved bits ignored; the reader over any bytes and the writer read
//! back as itself; and Wireshark's dissector, which reads what the writer
//! writes and checks its checksum on its own.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_vrrp::advertisement::{self, Advertisement, Error, GROUP, Interval};
use proptest::prelude::*;

use common::{FIRST, SECOND, advertisement, tshark};

/// The member's address the tests send from.
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

#[test]
fn an_advertisement_is_read_back_as_it_was_written() {
    let written = advertisement(10, 200, &[FIRST, SECOND]);
    let bytes = written.bytes(SOURCE, GROUP);
    assert_eq!(bytes.len(), 16);
    assert_eq!(bytes[..6], [0x31, 10, 200, 2, 0x00, 100]);
    assert_eq!(advertisement::read(&bytes, SOURCE, GROUP), Ok(written));
}

#[test]
fn the_checksum_covers_the_pseudo_header_s_addresses() {
    let bytes = advertisement(10, 200, &[FIRST]).bytes(SOURCE, GROUP);
    assert_eq!(
        advertisement::read(&bytes, Ipv4Addr::new(192, 0, 2, 3), GROUP),
        Err(Error::Checksum)
    );
    assert_eq!(
        advertisement::read(&bytes, SOURCE, Ipv4Addr::new(224, 0, 0, 19)),
        Err(Error::Checksum)
    );
}

#[test]
fn every_refusal_of_the_message_is_said() {
    let good = advertisement(10, 200, &[FIRST]).bytes(SOURCE, GROUP);
    let read = |bytes: &[u8]| advertisement::read(bytes, SOURCE, GROUP);
    assert_eq!(read(&good[..7]), Err(Error::Short(7)));
    let changed = |at: usize, byte: u8| {
        let mut bytes = good.clone();
        bytes[at] = byte;
        bytes
    };
    assert_eq!(read(&changed(0, 0x21)), Err(Error::Version(2)));
    assert_eq!(read(&changed(0, 0x32)), Err(Error::Kind(2)));
    assert_eq!(read(&changed(1, 0)), Err(Error::Id));
    assert_eq!(read(&changed(3, 0)), Err(Error::Empty));
    assert_eq!(
        read(&changed(3, 2)),
        Err(Error::Length {
            length: 12,
            count: 2,
            expected: 16
        })
    );
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(
        read(&longer),
        Err(Error::Length {
            length: 13,
            count: 1,
            expected: 12
        })
    );
    assert_eq!(read(&changed(5, 0)), Err(Error::Interval));
    assert_eq!(read(&changed(7, good[7] ^ 1)), Err(Error::Checksum));
    assert_eq!(read(&changed(11, good[11] ^ 1)), Err(Error::Checksum));
}

#[test]
fn every_refusal_says_what_it_found() {
    for (error, said) in [
        (
            Error::Short(3),
            "3 bytes are shorter than an advertisement's header of 8",
        ),
        (Error::Version(2), "version 2, not 3"),
        (Error::Kind(7), "type 7, not an advertisement (1)"),
        (Error::Id, "a virtual router's id of 0, which is 1 to 255"),
        (
            Error::Empty,
            "no address, where an advertisement carries one at least",
        ),
        (
            Error::Interval,
            "an interval of 0 centiseconds, which is 1 to 4095",
        ),
        (
            Error::Length {
                length: 13,
                count: 1,
                expected: 12,
            },
            "13 bytes, where its 1 addresses make 12",
        ),
        (Error::Checksum, "the checksum does not hold"),
    ] {
        assert_eq!(error.to_string(), said, "{}", atomos_journal::said(&error));
    }
}

#[test]
fn the_reserved_bits_are_ignored_as_section_5_2_6_asks() {
    let written = advertisement(10, 200, &[FIRST]);
    let mut bytes = written.bytes(SOURCE, GROUP);
    // The four reserved bits set, and the checksum mended for them.
    bytes[4] |= 0xf0;
    let word = u16::from_be_bytes([bytes[6], bytes[7]]);
    let mended = ones_complement_less(word, 0xf000);
    bytes[6..8].copy_from_slice(&mended.to_be_bytes());
    assert_eq!(advertisement::read(&bytes, SOURCE, GROUP), Ok(written));
}

/// `checksum` mended for `added` more in the sum (RFC 1624's incremental
/// update).
fn ones_complement_less(checksum: u16, added: u16) -> u16 {
    let total = u32::from(checksum) + u32::from(!added);
    let folded = (total & 0xffff) + (total >> 16);
    u16::try_from(folded).expect("folded once from two sixteen-bit words")
}

#[test]
fn an_interval_is_one_to_4095_centiseconds() {
    assert_eq!(Interval::new(0), None);
    assert_eq!(Interval::new(4096), None);
    assert_eq!(Interval::new(1).map(Interval::centiseconds), Some(1));
    assert_eq!(Interval::new(4095), Some(Interval::LONGEST));
    assert_eq!(Interval::SECOND.centiseconds(), 100);
    assert_eq!(Interval::SECOND.duration(), Duration::from_secs(1));
    assert_eq!(Interval::LONGEST.duration(), Duration::from_millis(40_950));
    assert_eq!(Interval::SECOND.to_string(), "1.00 s");
    assert_eq!(
        Interval::new(5).map(|five| five.to_string()).as_deref(),
        Some("0.05 s")
    );
}

#[test]
#[should_panic(expected = "a virtual router's id is 1 to 255, and nought was asked for")]
fn a_virtual_router_of_id_nought_is_never_written() {
    let _ = advertisement(0, 200, &[FIRST]).bytes(SOURCE, GROUP);
}

#[test]
#[should_panic(expected = "an advertisement holds 1 to 255 addresses, and 0 were asked for")]
fn an_advertisement_without_an_address_is_never_written() {
    let _ = advertisement(10, 200, &[]).bytes(SOURCE, GROUP);
}

#[test]
#[should_panic(expected = "an advertisement holds 1 to 255 addresses, and 256 were asked for")]
fn an_advertisement_of_more_addresses_than_its_count_holds_is_never_written() {
    let addresses: Vec<Ipv4Addr> = (0..256u32)
        .map(|n| Ipv4Addr::from_bits(0x0a00_0000 + n))
        .collect();
    let _ = advertisement(10, 200, &addresses).bytes(SOURCE, GROUP);
}

#[test]
#[ignore = "an oracle: needs tshark, and the mechanism stage runs it"]
fn wireshark_reads_the_advertisement_and_holds_its_checksum_correct() {
    let written = advertisement(42, 150, &[FIRST, SECOND]);
    let packet = atomos_vrrp::packet::bytes(SOURCE, &written);
    let decoded = tshark(&packet);
    for line in [
        "[Header checksum status: Good]",
        "Time to Live: 255",
        "Virtual Router Redundancy Protocol",
        "VRRP protocol version: 3",
        "VRRP packet type: Advertisement (1)",
        "Virtual Rtr ID: 42",
        "Priority: 150",
        "Addr Count: 2",
        "Adver Int: 100",
        "IP Address: 192.0.2.1",
        "IP Address: 192.0.2.254",
        "[Checksum Status: Good]",
    ] {
        assert!(decoded.contains(line), "{line} in:\n{decoded}");
    }
    // And a checksum spoilt, which it says is bad: the oracle checks it.
    let mut spoilt = packet;
    let last = spoilt.len() - 1;
    spoilt[last] ^= 1;
    let decoded = tshark(&spoilt);
    assert!(decoded.contains("[Checksum Status: Bad]"), "{decoded}");
}

proptest! {
    #[test]
    fn any_bytes_make_an_advertisement_or_a_refusal(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _ = advertisement::read(&bytes, SOURCE, GROUP);
    }

    #[test]
    fn any_advertisement_written_is_read_back_as_itself(
        id in 1u8..,
        priority: u8,
        interval in 1u16..=4095,
        addresses in proptest::collection::vec(any::<u32>().prop_map(Ipv4Addr::from_bits), 1..=255),
        source in any::<u32>().prop_map(Ipv4Addr::from_bits),
    ) {
        let written = Advertisement {
            id,
            priority,
            interval: Interval::new(interval).expect("in range"),
            addresses,
        };
        prop_assert_eq!(advertisement::read(&written.bytes(source, GROUP), source, GROUP), Ok(written));
    }

    #[test]
    fn any_bit_flipped_is_refused(bit in 0usize..(12 * 8)) {
        // The checksum catches every error of one bit, the reserved bits'
        // among them (RFC 1071).
        let mut bytes = advertisement(10, 200, &[FIRST]).bytes(SOURCE, GROUP);
        bytes[bit / 8] ^= 0x80 >> (bit % 8);
        let read = advertisement::read(&bytes, SOURCE, GROUP);
        prop_assert!(read.is_err(), "{read:?}");
    }
}
