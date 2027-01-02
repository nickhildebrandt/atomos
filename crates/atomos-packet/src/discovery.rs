// SPDX-License-Identifier: Apache-2.0

//! Neighbor Discovery's router advertisement (RFC 4861 section 4.2), the
//! `ICMPv6` message of type 134, and the options it carries (section 4.6):
//! its fields past the `ICMPv6` header ([`super::icmp`]), read and written,
//! and each option by its type and its bytes, the lifetimes of those that
//! give a client something for a time read as the option's own RFC places
//! them -- a prefix's (RFC 4861 section 4.6.2), a route's (RFC 4191 section
//! 2.3), a recursive DNS server's and a DNS search list's (RFC 8106
//! sections 5.1 and 5.2).
//!
//! A reader refuses only what no advertisement can be -- another type,
//! fewer bytes than its fixed part, an option whose length is nought or
//! runs past the message (section 4.6: a receiver discards such a
//! message) -- and says nothing of whether one is valid to act on (section
//! 6.1.2: a hop limit of 255, a link-local source, code nought): that is
//! its caller's, which knows from whom and by which way the message came.
//! A writer writes the fields as given.

use crate::icmp;

/// The `ICMPv6` type of a router advertisement.
pub const ROUTER_ADVERTISEMENT: u8 = 134;

/// The bytes of an advertisement's fixed part past the `ICMPv6` header:
/// its reachable time and its retransmission timer.
pub const FIXED: usize = 8;

/// An option's type: a prefix's information (RFC 4861 section 4.6.2).
pub const PREFIX_INFORMATION: u8 = 3;

/// An option's type: a route's information (RFC 4191 section 2.3).
pub const ROUTE_INFORMATION: u8 = 24;

/// An option's type: recursive DNS servers (RFC 8106 section 5.1).
pub const RECURSIVE_DNS_SERVERS: u8 = 25;

/// An option's type: a DNS search list (RFC 8106 section 5.2).
pub const DNS_SEARCH_LIST: u8 = 31;

/// An option's type: an encrypted DNS resolver (RFC 9463 section 6.1).
pub const ENCRYPTED_DNS: u8 = 144;

/// An option's type: a NAT64 prefix (RFC 8781 section 4).
pub const PREF64: u8 = 38;

/// A lifetime of all ones: for ever (RFC 4861 section 4.6.2, RFC 4191
/// section 2.3, RFC 8106 section 5.1, RFC 9463 section 6.1).
pub const INFINITE: u32 = u32::MAX;

/// What an option of a type keeps in a host that takes it, for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Something for the seconds its body's four bytes at this place say,
    /// all ones for ever.
    Seconds(usize),
    /// A NAT64 prefix for eight seconds times the thirteen high bits of
    /// its body's first two bytes, where its length is two units and its
    /// prefix length code one of the six RFC 8781 gives; a host ignores
    /// any other (sections 4 and 4.1).
    ScaledSeconds,
    /// Nothing for a time: its format, in its RFC, has no lifetime.
    Nothing,
    /// Perhaps something for a time, by a text this project does not hold
    /// -- or by none, an experiment's (RFC 3692) --: not read, so it gives
    /// no lifetime, and the reason stands here rather than nothing.
    Unread,
}

/// Every option type IANA's registry "IPv6 Neighbor Discovery Option
/// Formats" assigns (as read in 2026), in its order: what it keeps in a
/// host, and the RFC of its format.
pub const OPTIONS: [(u8, Kept, &str); 46] = [
    (1, Kept::Nothing, "RFC 4861 section 4.6.1"),
    (2, Kept::Nothing, "RFC 4861 section 4.6.1"),
    (
        PREFIX_INFORMATION,
        Kept::Seconds(2),
        "RFC 4861 section 4.6.2",
    ),
    (4, Kept::Nothing, "RFC 4861 section 4.6.3"),
    (5, Kept::Nothing, "RFC 4861 section 4.6.4"),
    (6, Kept::Unread, "RFC 2491"),
    (7, Kept::Unread, "RFC 6275"),
    (8, Kept::Unread, "RFC 6275"),
    (9, Kept::Unread, "RFC 3122"),
    (10, Kept::Unread, "RFC 3122"),
    (11, Kept::Unread, "RFC 3971"),
    (12, Kept::Unread, "RFC 3971"),
    (13, Kept::Unread, "RFC 3971"),
    (14, Kept::Unread, "RFC 3971"),
    (15, Kept::Unread, "RFC 3971"),
    (16, Kept::Unread, "RFC 3971"),
    (17, Kept::Unread, "RFC 5568"),
    (18, Kept::Unread, "RFC 4068"),
    (19, Kept::Unread, "RFC 5568"),
    (20, Kept::Unread, "RFC 5568"),
    (21, Kept::Unread, "RFC 8801"),
    (23, Kept::Unread, "RFC 4140"),
    (ROUTE_INFORMATION, Kept::Seconds(2), "RFC 4191 section 2.3"),
    (
        RECURSIVE_DNS_SERVERS,
        Kept::Seconds(2),
        "RFC 8106 section 5.1",
    ),
    (26, Kept::Unread, "RFC 5175"),
    (27, Kept::Unread, "RFC 5269"),
    (28, Kept::Unread, "RFC 5269"),
    (29, Kept::Unread, "RFC 5271"),
    (30, Kept::Unread, "RFC 5271"),
    (DNS_SEARCH_LIST, Kept::Seconds(2), "RFC 8106 section 5.2"),
    (32, Kept::Unread, "RFC 6496"),
    (33, Kept::Unread, "RFC 6775"),
    (34, Kept::Unread, "RFC 6775"),
    (35, Kept::Unread, "RFC 6775"),
    (36, Kept::Unread, "RFC 7400"),
    (37, Kept::Nothing, "RFC 8910 section 2.3"),
    (PREF64, Kept::ScaledSeconds, "RFC 8781 section 4"),
    (39, Kept::Unread, "RFC 8928"),
    (40, Kept::Unread, "RFC 8928"),
    (41, Kept::Unread, "RFC 9176"),
    (42, Kept::Nothing, "RFC 9685 section 10"),
    (138, Kept::Unread, "RFC 4065"),
    (139, Kept::Unread, "RFC 4065"),
    (ENCRYPTED_DNS, Kept::Seconds(2), "RFC 9463 section 6.1"),
    (253, Kept::Unread, "RFC 4727"),
    (254, Kept::Unread, "RFC 4727"),
];

/// What an option of type `kind` keeps in a host: [`OPTIONS`]' row, none
/// for a type the registry does not assign.
#[must_use]
pub fn kept(kind: u8) -> Option<Kept> {
    OPTIONS
        .iter()
        .find(|(assigned, _, _)| *assigned == kind)
        .map(|(_, kept, _)| *kept)
}

/// A NAT64 prefix option's body: two bytes of lifetime and length code,
/// and the prefix's highest 96 bits (RFC 8781 section 4, a length of two).
const PREF64_BODY: usize = 14;

/// The highest prefix length code RFC 8781 section 4 gives (5: 32 bits).
const PREF64_CODES: u16 = 5;

/// A router advertisement as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterAdvertisement<'a> {
    /// The hop limit it tells its hosts to send with; nought for none.
    pub hop_limit: u8,
    /// Its flags: managed address configuration (`M`), other
    /// configuration (`O`) and those later RFCs added, the router's
    /// preference among them, as the byte has them.
    pub flags: u8,
    /// How long, in seconds, its sender is a default router; nought for
    /// none (RFC 4861 section 4.2).
    pub router_lifetime: u16,
    /// Its reachable time, in milliseconds; nought for none.
    pub reachable_time: u32,
    /// Its retransmission timer, in milliseconds; nought for none.
    pub retransmission_timer: u32,
    /// Its options, as the message holds them.
    pub options: &'a [u8],
}

impl RouterAdvertisement<'_> {
    /// Its message: an `ICMPv6` header of type 134 and code nought, the
    /// checksum the caller seals over IPv6's pseudo-header
    /// ([`icmp::Header::sealed_over`]), and its body.
    #[must_use]
    pub fn write(&self) -> (icmp::Header, Vec<u8>) {
        let [high, low] = self.router_lifetime.to_be_bytes();
        let header = icmp::Header {
            kind: ROUTER_ADVERTISEMENT,
            code: 0,
            checksum: 0,
            rest: [self.hop_limit, self.flags, high, low],
        };
        let mut body = Vec::with_capacity(FIXED + self.options.len());
        body.extend(self.reachable_time.to_be_bytes());
        body.extend(self.retransmission_timer.to_be_bytes());
        body.extend(self.options);
        (header, body)
    }

    /// Its options, each as read, in their order: an option whose length
    /// is nought or runs past the message ends them with the error that
    /// says so.
    #[must_use]
    pub fn options(&self) -> Options<'_> {
        Options {
            rest: self.options,
            at: 0,
        }
    }

    /// The longest time anything it tells a host is kept, in seconds: its
    /// router lifetime and the lifetime of each option that has one,
    /// [`INFINITE`] for ever. `None` where an option does not read.
    #[must_use]
    pub fn longest_lifetime(&self) -> Option<u32> {
        self.options()
            .try_fold(u32::from(self.router_lifetime), |longest, option| {
                Some(
                    option
                        .ok()?
                        .lifetime()
                        .map_or(longest, |of| longest.max(of)),
                )
            })
    }
}

/// What is not a router advertisement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// An `ICMPv6` message of another type.
    #[error("an ICMPv6 message of type {0}, not a router advertisement's 134")]
    Type(u8),
    /// A body shorter than the fixed part.
    #[error("a router advertisement's body of {0} bytes is shorter than its fixed part of 8")]
    Short(usize),
    /// An option of length nought, at its place among the options.
    #[error("the option at byte {0} of the options has a length of nought")]
    Empty(usize),
    /// An option running past the message, at its place.
    #[error("the option at byte {0} of the options runs past the message")]
    Overrun(usize),
}

/// The router advertisement `message` is, an `ICMPv6` message read
/// ([`icmp::read`]).
///
/// # Errors
///
/// [`Malformed::Type`] for a message of another type, and
/// [`Malformed::Short`] for a body shorter than the fixed part. Its
/// options are read by [`RouterAdvertisement::options`].
pub fn read(message: icmp::Message<'_>) -> Result<RouterAdvertisement<'_>, Malformed> {
    let header = message.header;
    if header.kind != ROUTER_ADVERTISEMENT {
        return Err(Malformed::Type(header.kind));
    }
    let (fixed, options) = message
        .body
        .split_first_chunk::<FIXED>()
        .ok_or(Malformed::Short(message.body.len()))?;
    let [hop_limit, flags, high, low] = header.rest;
    let [r0, r1, r2, r3, t0, t1, t2, t3] = *fixed;
    Ok(RouterAdvertisement {
        hop_limit,
        flags,
        router_lifetime: u16::from_be_bytes([high, low]),
        reachable_time: u32::from_be_bytes([r0, r1, r2, r3]),
        retransmission_timer: u32::from_be_bytes([t0, t1, t2, t3]),
        options,
    })
}

/// One option of a Neighbor Discovery message (RFC 4861 section 4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Discovered<'a> {
    /// Its type.
    pub kind: u8,
    /// Its bytes past its type and length.
    pub body: &'a [u8],
}

impl Discovered<'_> {
    /// How long, in seconds, what it tells a host is kept, where its type
    /// has a lifetime by [`OPTIONS`] and its body holds it as a host takes
    /// it; [`INFINITE`] for ever.
    #[must_use]
    pub fn lifetime(&self) -> Option<u32> {
        match kept(self.kind)? {
            Kept::Seconds(at) => self
                .body
                .get(at..)?
                .first_chunk::<4>()
                .map(|bytes| u32::from_be_bytes(*bytes)),
            Kept::ScaledSeconds => {
                let [high, low] = *self.body.first_chunk::<2>()?;
                let field = u16::from_be_bytes([high, low]);
                (self.body.len() == PREF64_BODY && field & 0b111 <= PREF64_CODES)
                    .then(|| u32::from(field >> 3) * 8)
            }
            Kept::Nothing | Kept::Unread => None,
        }
    }

    /// The option's bytes as a message carries them: its type, its length
    /// in units of eight bytes, and its body padded with noughts to a
    /// multiple of eight with its type and length -- a body longer than
    /// the 2,038 bytes a length can say written whole, its length the
    /// largest, as a forging test may want it.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let units = (2 + self.body.len()).div_ceil(8);
        let mut bytes = Vec::with_capacity(units * 8);
        bytes.push(self.kind);
        bytes.push(u8::try_from(units).unwrap_or(u8::MAX));
        bytes.extend(self.body);
        bytes.resize(units * 8, 0);
        bytes
    }
}

/// The options of a message, each read in turn.
#[derive(Debug, Clone)]
pub struct Options<'a> {
    rest: &'a [u8],
    at: usize,
}

impl<'a> Iterator for Options<'a> {
    type Item = Result<Discovered<'a>, Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        let at = self.at;
        let [kind, units, ..] = *self.rest else {
            // Fewer than an option's two bytes: none, or an overrun.
            return (!self.rest.is_empty()).then(|| {
                self.rest = &[];
                Err(Malformed::Overrun(at))
            });
        };
        let length = usize::from(units) * 8;
        let read = if length == 0 {
            Err(Malformed::Empty(at))
        } else {
            self.rest
                .get(2..length)
                .map(|body| Discovered { kind, body })
                .ok_or(Malformed::Overrun(at))
        };
        self.rest = match read {
            Ok(_) => self.rest.get(length..).unwrap_or_default(),
            Err(_) => &[],
        };
        self.at += length;
        Some(read)
    }
}
