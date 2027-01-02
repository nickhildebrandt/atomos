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

/// A lifetime of all ones: for ever (RFC 4861 section 4.6.2, RFC 4191
/// section 2.3, RFC 8106 section 5.1).
pub const INFINITE: u32 = u32::MAX;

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

atomos_error::error! {
    /// What is not a router advertisement.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// has a lifetime and its body holds it: a prefix's valid lifetime, a
    /// route's, a recursive DNS server's or a search list's; [`INFINITE`]
    /// for ever.
    #[must_use]
    pub fn lifetime(&self) -> Option<u32> {
        // Each body past the type and length: a prefix's length and flags
        // before its valid lifetime; a route's prefix length and flags
        // before its lifetime; two reserved bytes before a DNS option's.
        let at = match self.kind {
            PREFIX_INFORMATION | ROUTE_INFORMATION | RECURSIVE_DNS_SERVERS | DNS_SEARCH_LIST => 2,
            _ => return None,
        };
        self.body
            .get(at..)?
            .first_chunk::<4>()
            .map(|bytes| u32::from_be_bytes(*bytes))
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
