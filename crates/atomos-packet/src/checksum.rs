// SPDX-License-Identifier: Apache-2.0

//! The Internet checksum (RFC 1071): the ones' complement of the ones'
//! complement sum of a message's sixteen-bit words, big-endian, an odd last
//! byte padded with nought -- IPv4's header's (RFC 791), and UDP's, TCP's
//! and `ICMPv6`'s over their pseudo-headers (RFC 768, RFC 9293 section 3.1,
//! RFC 8200 section 8.1); ICMP's over its message (RFC 792).
//!
//! A [`Sum`] is summed over a message given in parts, as RFC 1071 section
//! 2 lets it: a part of odd length leaves its last byte the high half of a
//! word, whose low half is the next part's first byte, so that the parts'
//! sum is the sum of the bytes they make together. Summed over a message
//! that holds its own checksum, the sum is all ones ([`Sum::holds`]).

use std::net::{Ipv4Addr, Ipv6Addr};

/// The ones' complement sum of the words given so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sum {
    /// The sum, its carries added back in after every part.
    total: u16,
    /// Whether an odd number of bytes was given: the last one's word waits
    /// for its low half.
    odd: bool,
}

impl Sum {
    /// The sum of nothing.
    pub const NOTHING: Self = Self {
        total: 0,
        odd: false,
    };

    /// The sum of `bytes`.
    #[must_use]
    #[inline]
    pub fn of(bytes: &[u8]) -> Self {
        Self::NOTHING.then(bytes)
    }

    /// This sum and `bytes` after what it was given.
    #[must_use]
    #[inline]
    pub fn then(self, bytes: &[u8]) -> Self {
        // Summed a word at a time, the end-around carries left for one
        // fold at the end: ones' complement addition is associative, so
        // the folds may come in any order (RFC 1071 section 2 (B)), and a
        // sum of 65,535 words and the seventeen bits it begins with stays
        // far within 64.
        let mut total = u64::from(self.total);
        let mut rest = bytes;
        if self.odd {
            // A byte at an odd place is the low half of the word whose
            // high half the part before ended with.
            let Some((low, after)) = rest.split_first() else {
                return self;
            };
            total += u64::from(*low);
            rest = after;
        }
        let (words, last) = rest.as_chunks::<2>();
        for word in words {
            total += u64::from(u16::from_be_bytes(*word));
        }
        if let Some(high) = last.first() {
            total += u64::from(*high) << 8;
        }
        Self {
            total: fold(total),
            odd: self.odd != (bytes.len() % 2 == 1),
        }
    }

    /// The ones' complement sum, sixteen bits.
    #[must_use]
    #[inline]
    pub fn folded(self) -> u16 {
        self.total
    }

    /// The checksum the sum asks for: its ones' complement, what a header's
    /// checksum field holds.
    #[must_use]
    #[inline]
    pub fn checksum(self) -> u16 {
        !self.folded()
    }

    /// Whether the message summed holds its checksum: summed with it, all
    /// ones.
    #[must_use]
    #[inline]
    pub fn holds(self) -> bool {
        self.folded() == 0xffff
    }
}

/// `total` with its end-around carries added back in until it holds in
/// sixteen bits (RFC 1071 section 1): nought only where it was nought.
#[inline]
fn fold(mut total: u64) -> u16 {
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    let [.., high, low] = total.to_be_bytes();
    u16::from_be_bytes([high, low])
}

/// The Internet checksum of `bytes`: what a header holding them, with its
/// checksum field nought, holds in that field.
#[must_use]
pub fn checksum(bytes: &[u8]) -> u16 {
    Sum::of(bytes).checksum()
}

/// The sum of IPv4's pseudo-header (RFC 768, RFC 9293 section 3.1): the
/// source and destination addresses, a byte of nought, the protocol and
/// the transport's length, UDP's or TCP's header and data.
#[must_use]
pub fn ipv4_pseudo_header(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    length: u16,
) -> Sum {
    let [high, low] = length.to_be_bytes();
    Sum::of(&source.octets())
        .then(&destination.octets())
        .then(&[0, protocol, high, low])
}

/// The sum of IPv6's pseudo-header (RFC 8200 section 8.1): the source and
/// destination addresses, the upper-layer packet's length in 32 bits, three
/// bytes of nought and the next header, the upper layer's protocol. Its
/// carrier is the block ipv6firewall2 (coretech-r32), whose `atomos-modules`
/// test `tests/ipv6.rs` sums the pseudo-header by hand and moves onto this
/// one, whichever of the two lands second; until then the leaf's own tests
/// are its users.
#[must_use]
pub fn ipv6_pseudo_header(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next_header: u8,
    length: u32,
) -> Sum {
    Sum::of(&source.octets())
        .then(&destination.octets())
        .then(&length.to_be_bytes())
        .then(&[0, 0, 0, next_header])
}

#[cfg(test)]
mod tests {
    use super::{Sum, fold};

    /// Verifies: REQ-NET-830. Technique: boundary. Oracle: specification
    /// (RFC 1071 section 1: the end-around carry).
    #[test]
    fn a_carry_out_of_sixteen_bits_is_added_back_in() {
        assert_eq!(fold(0x1_fffe), 0xffff);
        assert_eq!(fold(0xffff), 0xffff);
        // Carries over carries: three words of all ones fold twice.
        assert_eq!(fold(0xffff_ffff_ffff), 0xffff);
        assert_eq!(fold(0), 0);
        assert_eq!(Sum::of(&[0xff, 0xff, 0x00, 0x02]).folded(), 0x0002);
        // A part of odd length waits for its word's low half; nothing after
        // it leaves it waiting, and the next byte completes it.
        let waiting = Sum::of(&[0x12]);
        assert_eq!(waiting.then(&[]), waiting);
        assert_eq!(waiting.then(&[0x34]), Sum::of(&[0x12, 0x34]));
        assert_eq!(Sum::NOTHING.folded(), 0);
        assert!(!Sum::NOTHING.holds(), "nought is no sum of all ones");
    }
}
