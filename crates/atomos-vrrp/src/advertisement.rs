// SPDX-License-Identifier: Apache-2.0

//! A VRRP version 3 advertisement for IPv4 (RFC 9568, section 5.2): the
//! message alone, from its version on, as the payload of the IPv4 packet
//! [`crate::packet`] reads around it.
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |Version| Type  | Virtual Rtr ID|   Priority    |Count IPvX Addr|
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |(rsvd) |     Max Adver Int     |          Checksum             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                       IPv4 Address(es)                        |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! The reader holds a message to what section 7.1 has a receiver check of
//! the message itself: version 3, the one type (an advertisement), the
//! whole message there -- its length exactly the eight bytes of the header
//! and the addresses it counts, at least one -- and the checksum, over the
//! message and the IPv4 pseudo-header with protocol 112 (section 5.2.8).
//! It refuses a virtual router's id of nought and an interval of nought,
//! which no sender may write (sections 5.2.3, 5.2.7) and from which the
//! timers of section 6.1 would wait no time at all. The reserved bits are
//! ignored, as section 5.2.6 asks. Whether the sender is a member, the
//! group one of this machine's and the addresses those it holds is the
//! router's to judge ([`crate::router`]), which knows them.
//!
//! IPv4 alone: atomos's networks are IPv4 inside (the owner, 2026-12-15),
//! and an advertisement's addresses are of the family of the packet that
//! carries it (section 5.2.9).

use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

/// IP's protocol number of VRRP (RFC 9568, section 5.1.1.4).
pub const PROTOCOL: u8 = 112;

/// The group every advertisement is sent to (section 5.1.1.2).
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);

/// The time to live every advertisement is sent with, and must arrive with
/// (section 5.1.1.3): a packet that crossed a router has less.
pub const TIME_TO_LIVE: u8 = 255;

/// The version this reader takes and the writer writes.
const VERSION: u8 = 3;

/// The one type of VRRP's messages: an advertisement (section 5.2.2).
const ADVERTISEMENT: u8 = 1;

/// The bytes of the header, before the addresses.
const HEADER: usize = 8;

/// The time between a virtual router's advertisements, in centiseconds,
/// as its twelve bits say it (RFC 9568, section 5.2.7): 1 to 4095.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Interval(u16);

impl Interval {
    /// A second: the protocol's default (section 6.1).
    pub const SECOND: Self = Self(100);

    /// The longest the field holds, 40.95 seconds.
    pub const LONGEST: Self = Self(0x0fff);

    /// `centiseconds`, where twelve bits hold it and it is not nought.
    #[must_use]
    pub fn new(centiseconds: u16) -> Option<Self> {
        (1..=Self::LONGEST.0)
            .contains(&centiseconds)
            .then_some(Self(centiseconds))
    }

    /// The interval in centiseconds.
    #[must_use]
    pub fn centiseconds(self) -> u16 {
        self.0
    }

    /// The interval as a duration.
    #[must_use]
    pub fn duration(self) -> Duration {
        Duration::from_millis(u64::from(self.0) * 10)
    }
}

impl fmt::Display for Interval {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{:02} s", self.0 / 100, self.0 % 100)
    }
}

/// A VRRP advertisement (RFC 9568, section 5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    /// The virtual router's id, 1 to 255.
    pub id: u8,
    /// The sender's priority: 0 where its active router leaves, 255 where
    /// it owns the addresses, the rest a backup's.
    pub priority: u8,
    /// The time between its advertisements.
    pub interval: Interval,
    /// The virtual router's addresses, at least one, in the sender's
    /// order.
    pub addresses: Vec<Ipv4Addr>,
}

impl Advertisement {
    /// The message, from `source` to `destination`, its checksum over the
    /// pseudo-header of the two.
    ///
    /// # Panics
    ///
    /// Where it holds no address, more than 255, or a virtual router's id
    /// of nought -- none a sender may write: a programming error.
    #[must_use]
    pub fn bytes(&self, source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
        assert!(
            self.id != 0,
            "a virtual router's id is 1 to 255, and nought was asked for"
        );
        let count = u8::try_from(self.addresses.len())
            .ok()
            .filter(|count| *count != 0)
            .unwrap_or_else(|| {
                panic!(
                    "an advertisement holds 1 to 255 addresses, and {} were asked for",
                    self.addresses.len()
                )
            });
        let mut message = Vec::with_capacity(HEADER + 4 * self.addresses.len());
        message.extend_from_slice(&[
            (VERSION << 4) | ADVERTISEMENT,
            self.id,
            self.priority,
            count,
        ]);
        // The reserved bits nought (section 5.2.6), the interval in the
        // twelve below them.
        message.extend_from_slice(&self.interval.0.to_be_bytes());
        message.extend_from_slice(&[0, 0]);
        for address in &self.addresses {
            message.extend_from_slice(&address.octets());
        }
        let checksum = !sum(&message, pseudo_header(source, destination, message.len()));
        message[6..8].copy_from_slice(&checksum.to_be_bytes());
        message
    }
}

/// Why bytes are no advertisement a receiver may take (RFC 9568, section
/// 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than the header.
    #[error("{0} bytes are shorter than an advertisement's header of 8")]
    Short(usize),
    /// Another version than 3.
    #[error("version {0}, not 3")]
    Version(u8),
    /// Another type than an advertisement.
    #[error("type {0}, not an advertisement (1)")]
    Kind(u8),
    /// A virtual router's id of nought.
    #[error("a virtual router's id of 0, which is 1 to 255")]
    Id,
    /// No address.
    #[error("no address, where an advertisement carries one at least")]
    Empty,
    /// An interval of nought.
    #[error("an interval of 0 centiseconds, which is 1 to 4095")]
    Interval,
    /// A length other than the header's and the addresses' it counts.
    #[error("{length} bytes, where its {count} addresses make {expected}")]
    Length {
        /// The bytes it has.
        length: usize,
        /// The addresses it counts.
        count: u8,
        /// The bytes those make with the header.
        expected: usize,
    },
    /// The checksum does not hold.
    #[error("the checksum does not hold")]
    Checksum,
}

/// The advertisement `input` holds, sent from `source` to `destination` --
/// the addresses of the IPv4 packet around it, which its checksum covers.
///
/// # Errors
///
/// Where it is none a receiver may take: see [`Error`].
pub fn read(input: &[u8], source: Ipv4Addr, destination: Ipv4Addr) -> Result<Advertisement, Error> {
    if input.len() < HEADER {
        return Err(Error::Short(input.len()));
    }
    if input[0] >> 4 != VERSION {
        return Err(Error::Version(input[0] >> 4));
    }
    if input[0] & 0x0f != ADVERTISEMENT {
        return Err(Error::Kind(input[0] & 0x0f));
    }
    if input[1] == 0 {
        return Err(Error::Id);
    }
    let count = input[3];
    if count == 0 {
        return Err(Error::Empty);
    }
    let expected = HEADER + 4 * usize::from(count);
    if input.len() != expected {
        return Err(Error::Length {
            length: input.len(),
            count,
            expected,
        });
    }
    // The reserved bits are ignored (section 5.2.6).
    let interval =
        Interval::new(u16::from_be_bytes([input[4], input[5]]) & 0x0fff).ok_or(Error::Interval)?;
    if sum(input, pseudo_header(source, destination, input.len())) != 0xffff {
        return Err(Error::Checksum);
    }
    Ok(Advertisement {
        id: input[1],
        priority: input[2],
        interval,
        addresses: input[HEADER..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|octets| Ipv4Addr::from(*octets))
            .collect(),
    })
}

/// The sum of the IPv4 pseudo-header with VRRP's protocol (RFC 9568,
/// section 5.2.8; RFC 768's form), in ones' complement, folded.
fn pseudo_header(source: Ipv4Addr, destination: Ipv4Addr, length: usize) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&source.octets());
    pseudo[4..8].copy_from_slice(&destination.octets());
    pseudo[9] = PROTOCOL;
    // A message is at most 8 bytes and 255 addresses: two bytes hold it.
    pseudo[10..].copy_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
    sum(&pseudo, 0)
}

/// The Internet checksum's sum of `bytes` and `start` (RFC 1071): ones'
/// complement over sixteen-bit words, an odd last byte padded with nought.
pub(crate) fn sum(bytes: &[u8], start: u16) -> u16 {
    let mut total = u32::from(start);
    for pair in bytes.chunks(2) {
        // A chunk holds one byte at least.
        let word = u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]);
        total += u32::from(word);
        total = (total & 0xffff) + (total >> 16);
    }
    // Folded after every word, so it fits.
    u16::try_from(total).unwrap_or(u16::MAX)
}
