// SPDX-License-Identifier: Apache-2.0

//! The Internet checksum (RFC 1071), held to the RFC's own numerical
//! example and to a header whose checksum is known, and to the properties
//! RFC 1071 section 2 derives: the sum of a message in parts is the sum of
//! the whole, and a message summed with its checksum sums to all ones.

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_packet::checksum::{Sum, checksum, ipv4_pseudo_header, ipv6_pseudo_header};
use proptest::prelude::*;

/// Verifies: REQ-NET-830. Technique: partition. Oracle: specification (RFC
/// 1071 section 3, "Numerical Example": the words 0001, f203, f4f5 and f6f7
/// sum to ddf2 once the carry 2 is added back in).
#[test]
fn the_rfc_s_numerical_example_sums_to_ddf2() {
    let bytes = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(Sum::of(&bytes).folded(), 0xddf2);
    assert_eq!(checksum(&bytes), !0xddf2);
    // In parts of any length, odd ones among them, the same sum.
    let parts = Sum::of(&bytes[..3]).then(&bytes[3..4]).then(&bytes[4..]);
    assert_eq!(parts, Sum::of(&bytes));
}

/// Verifies: REQ-NET-830. Technique: boundary. Oracle: specification (RFC
/// 1071 section 4.1: an odd last byte is the high half of a word whose low
/// half is nought); and a header whose checksum, b861, is the one widely
/// published for it (Wikipedia's "Internet checksum"), worked again by hand
/// as RFC 1071 section 1 sums.
#[test]
fn an_odd_byte_is_a_word_s_high_half_and_a_known_header_holds() {
    assert_eq!(Sum::of(&[0x12]).folded(), 0x1200);
    assert_eq!(Sum::of(&[]).folded(), 0);
    assert_eq!(checksum(&[]), 0xffff);
    // 192.168.0.1 to 192.168.0.199, UDP, 115 bytes, Don't Fragment: the
    // header with its checksum field nought, then with it.
    let mut header = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];
    assert_eq!(checksum(&header), 0xb861);
    header[10..12].copy_from_slice(&[0xb8, 0x61]);
    assert!(Sum::of(&header).holds());
    header[19] ^= 1;
    assert!(!Sum::of(&header).holds());
}

/// Verifies: REQ-NET-830. Technique: partition. Oracle: specification (RFC
/// 768's pseudo-header of IPv4: source, destination, nought, protocol,
/// length; RFC 8200 section 8.1's of IPv6: source, destination, a 32-bit
/// length, three noughts and the next header).
#[test]
fn both_pseudo_headers_sum_their_fields_as_laid_out() {
    let (from, to) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 2));
    assert_eq!(
        ipv4_pseudo_header(from, to, 17, 13),
        Sum::of(&[192, 0, 2, 1, 198, 51, 100, 2, 0, 17, 0, 13])
    );
    let (from, to): (Ipv6Addr, Ipv6Addr) = (
        "2001:db8::1".parse().expect("an address"),
        "2001:db8::2".parse().expect("an address"),
    );
    let mut laid_out = from.octets().to_vec();
    laid_out.extend(to.octets());
    laid_out.extend([0, 1, 0, 2, 0, 0, 0, 58]);
    assert_eq!(
        ipv6_pseudo_header(from, to, 58, 0x0001_0002),
        Sum::of(&laid_out)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NET-830. Technique: property. Oracle: relation (RFC
    /// 1071 section 2(B) and (C): the sum is the same however the message
    /// is split; a message with its checksum appended at an even place sums
    /// to all ones).
    #[test]
    fn a_sum_is_the_whole_s_however_split_and_a_checksum_appended_holds(
        bytes in proptest::collection::vec(any::<u8>(), 0..200),
        split in any::<prop::sample::Index>(),
    ) {
        let at = split.index(bytes.len() + 1);
        let (first, second) = bytes.split_at(at);
        prop_assert_eq!(Sum::of(first).then(second), Sum::of(&bytes));
        let mut even = bytes.clone();
        if even.len() % 2 == 1 {
            even.push(0);
        }
        let sum = checksum(&even);
        even.extend(sum.to_be_bytes());
        // All noughts sum to nought, whose complement is all ones: held.
        prop_assert!(Sum::of(&even).holds());
    }
}
