// SPDX-License-Identifier: Apache-2.0

//! An address with its prefix length, the one shape atomos writes an
//! address on its network, a network, a destination or a set's element in:
//! `192.0.2.1/24`, `2001:db8::1/64`, `10.0.0.0/8` (RFC 4632 section 3.1,
//! RFC 4291 section 2.3). Its family is its address's, so no value is of a
//! family by assumption, and every computation on a prefix's bits -- its
//! network, its last address, its mask, whether it holds an address or
//! another prefix, the fewest prefixes that hold a range -- is made here,
//! once.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// An address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

impl Family {
    /// The family of an address.
    #[must_use]
    pub const fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }

    /// The longest prefix of the family: 32 bits, or 128.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Ipv4 => 32,
            Self::Ipv6 => 128,
        }
    }

    /// The address of the family whose bits, counted from its last, are
    /// `number`'s: of IPv4 the number's last 32 bits.
    #[must_use]
    pub const fn address(self, number: u128) -> IpAddr {
        match self {
            // The cast keeps the last 32 bits, the whole of an IPv4
            // address's number.
            #[expect(
                clippy::cast_possible_truncation,
                reason = "an IPv4 address's number is its last 32 bits"
            )]
            Self::Ipv4 => IpAddr::V4(std::net::Ipv4Addr::from_bits(number as u32)),
            Self::Ipv6 => IpAddr::V6(std::net::Ipv6Addr::from_bits(number)),
        }
    }

    /// The number of the family's last address: `2^32 - 1`, or `2^128 - 1`.
    #[must_use]
    pub const fn last(self) -> u128 {
        match self {
            Self::Ipv4 => u32::MAX as u128,
            Self::Ipv6 => u128::MAX,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        })
    }
}

/// `address` as a number: an IPv4 address's 32 bits, an IPv6 address's 128.
#[must_use]
pub const fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => address.to_bits() as u128,
        IpAddr::V6(address) => address.to_bits(),
    }
}

/// The bits past a prefix `length` long of an address of `bits`, as a
/// number: none past a prefix as long as the address. `length` is at most
/// `bits`.
const fn host_bits(length: u8, bits: u8) -> u128 {
    match u128::MAX.checked_shr(128 - bits as u32 + length as u32) {
        Some(host) => host,
        None => 0,
    }
}

/// The mask of a prefix `length` bits long of `family`, as a number: its
/// first `length` bits set, the family's whole width at the most --
/// `0xffff_ff00` for an IPv4 `/24`, nought for a `/0`.
#[must_use]
pub const fn mask(family: Family, length: u8) -> u128 {
    let bits = family.bits();
    let length = if length > bits { bits } else { length };
    family.last() & !host_bits(length, bits)
}

/// The mask of an IPv4 prefix `length` bits long, as IPv4's 32-bit number:
/// `0xffff_ff00` for a `/24`, nought for a `/0` -- [`mask`] of IPv4, for the
/// readers that hold an IPv4 address as its number or its octets.
#[must_use]
pub const fn ipv4_mask(length: u8) -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "an IPv4 mask's number is 32 bits"
    )]
    let mask = mask(Family::Ipv4, length) as u32;
    mask
}

/// An address and its prefix length, written `<address>/<length>`.
///
/// [`Prefix::new`] takes any address of the family with its length -- a
/// host's on its network, `192.0.2.1/24`, as an interface is numbered.
/// [`Prefix::block`] makes a network's, its first address with no bit set
/// past the prefix, and is evaluated as the program is compiled where a
/// constant is made of it, so that a wrong one is a compile error (E0080):
///
/// ```
/// use atomos_ip_address::Prefix;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// const PRIVATE: Prefix = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8);
/// assert_eq!(PRIVATE.to_string(), "10.0.0.0/8");
/// ```
///
/// ```compile_fail,E0080
/// use atomos_ip_address::Prefix;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// // A bit set past the prefix: 10.0.0.1 is no network's first address.
/// const HOST: Prefix = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8);
/// println!("{HOST}");
/// ```
///
/// ```compile_fail,E0080
/// use atomos_ip_address::Prefix;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// // Longer than an IPv4 address's 32 bits.
/// const LONG: Prefix = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 33);
/// println!("{LONG}");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

impl Prefix {
    /// The prefix of `length` bits at `address`.
    ///
    /// # Errors
    ///
    /// [`Error`] where the length is longer than the family's address.
    pub fn new(address: IpAddr, length: u8) -> Result<Self, Error> {
        if length > Family::of(address).bits() {
            return Err(Error {
                text: format!("{address}/{length}"),
            });
        }
        Ok(Self { address, length })
    }

    /// The network of `address`'s first `length` bits, `address` its first
    /// address.
    ///
    /// # Panics
    ///
    /// Where `length` is longer than the address's bits, or the address
    /// sets a bit past the prefix, which systemd and nftables would read as
    /// another network. In a constant the panic is the compiler's error.
    #[must_use]
    pub const fn block(address: IpAddr, length: u8) -> Self {
        let bits = Family::of(address).bits();
        assert!(length <= bits, "a prefix is at most as long as its address");
        assert!(
            number(address) & host_bits(length, bits) == 0,
            "a network's address sets no bit past its prefix"
        );
        Self { address, length }
    }

    /// The prefix of a single address: `/32`, or `/128`.
    #[must_use]
    pub const fn host(address: IpAddr) -> Self {
        Self {
            address,
            length: Family::of(address).bits(),
        }
    }

    /// The prefix of every address of a family: `0.0.0.0/0`, or `::/0`,
    /// a default route's destination.
    #[must_use]
    pub const fn every(family: Family) -> Self {
        Self {
            address: family.address(0),
            length: 0,
        }
    }

    /// The address, as written: a host's on its network, or a network's.
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.address
    }

    /// The prefix length, in bits.
    #[must_use]
    pub const fn length(self) -> u8 {
        self.length
    }

    /// The family.
    #[must_use]
    pub const fn family(self) -> Family {
        Family::of(self.address)
    }

    /// The bits past the prefix, as a number.
    const fn host_bits(self) -> u128 {
        host_bits(self.length, self.family().bits())
    }

    /// The network the prefix is in: its address with every bit past the
    /// prefix length cleared.
    #[must_use]
    pub const fn network(self) -> Self {
        Self {
            address: self
                .family()
                .address(number(self.address) & !self.host_bits()),
            length: self.length,
        }
    }

    /// The last address of the network: every bit past the prefix set --
    /// an IPv4 network's broadcast address, where it has one (RFC 919).
    #[must_use]
    pub const fn last(self) -> IpAddr {
        self.family()
            .address(number(self.address) | self.host_bits())
    }

    /// The mask of the prefix, as an address: `255.255.255.0` for a `/24`.
    #[must_use]
    pub const fn mask(self) -> IpAddr {
        self.family().address(mask(self.family(), self.length))
    }

    /// The prefix whose mask is `mask`, at `address`: none where the mask
    /// is of another family, or its ones are not all before its noughts.
    #[must_use]
    pub const fn of_mask(address: IpAddr, mask: IpAddr) -> Option<Self> {
        let family = Family::of(address);
        if !matches!(
            (family, Family::of(mask)),
            (Family::Ipv4, Family::Ipv4) | (Family::Ipv6, Family::Ipv6)
        ) {
            return None;
        }
        let bits = family.bits();
        // The mask's ones, from the family's first bit.
        let shifted = number(mask) << (128 - bits as u32);
        // At most the family's bits: past them the shifted number is
        // noughts.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "at most 128 ones, and a mask of IPv4 at most 32"
        )]
        let length = shifted.leading_ones() as u8;
        if number(mask) != family.last() & !host_bits(length, bits) {
            return None;
        }
        Some(Self { address, length })
    }

    /// The prefix of this one's length at `address`: another host's on the
    /// same network, or the network's own. At most as long as `address`'s
    /// family, so that an IPv6 prefix's length at an IPv4 address is a
    /// `/32`.
    #[must_use]
    pub const fn at(self, address: IpAddr) -> Self {
        let bits = Family::of(address).bits();
        Self {
            address,
            length: if self.length > bits {
                bits
            } else {
                self.length
            },
        }
    }

    /// Whether `address` is in the network of this prefix.
    #[must_use]
    pub const fn contains(self, address: IpAddr) -> bool {
        matches!(
            (self.family(), Family::of(address)),
            (Family::Ipv4, Family::Ipv4) | (Family::Ipv6, Family::Ipv6)
        ) && number(address) & !self.host_bits() == number(self.address) & !self.host_bits()
    }

    /// Whether every address of `other`'s network is in this prefix's.
    #[must_use]
    pub const fn covers(self, other: Self) -> bool {
        other.length >= self.length && self.contains(other.address)
    }

    /// Whether this prefix's network and `other`'s have an address in
    /// common: one of them covers the other, as two prefixes never
    /// overlap otherwise.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.covers(other) || other.covers(self)
    }
}

/// The fewest networks of `family` that hold every address of `ranges` --
/// each its first and its last address, as numbers ([`number`]) -- and no
/// other, in order. A range whose last address is before its first holds
/// none.
#[must_use]
pub fn cover(family: Family, ranges: impl IntoIterator<Item = (u128, u128)>) -> Vec<Prefix> {
    let bits = family.bits();
    let mut ranges: Vec<(u128, u128)> = ranges
        .into_iter()
        .map(|(first, last)| (first, last.min(family.last())))
        .filter(|(first, last)| first <= last)
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (first, last) in ranges {
        match merged.last_mut() {
            Some((_, end)) if first <= end.saturating_add(1) => *end = (*end).max(last),
            _ => merged.push((first, last)),
        }
    }
    let mut out = Vec::new();
    for (mut first, last) in merged {
        loop {
            // The longest network aligned at `first` that ends by `last`:
            // as many bits past its prefix as `first` ends in noughts.
            #[expect(
                clippy::cast_possible_truncation,
                reason = "at most 128 trailing noughts"
            )]
            let mut host = first.trailing_zeros().min(u32::from(bits)) as u8;
            while first + host_bits(bits - host, bits) > last {
                host -= 1;
            }
            out.push(Prefix {
                address: family.address(first),
                length: bits - host,
            });
            match (first + host_bits(bits - host, bits)).checked_add(1) {
                Some(next) if next <= last => first = next,
                _ => break,
            }
        }
    }
    out
}

atomos_error::error! {
    /// Why a text is no prefix.
    #[error(
        "{text:?} is no address with its prefix length: write `192.0.2.1/24` or `2001:db8::1/64`, \
         the length at most 32 for IPv4 and 128 for IPv6"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The text as it was given.
        pub text: String,
    }
}

impl FromStr for Prefix {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let refused = || Error {
            text: text.to_owned(),
        };
        let (address, length) = text.split_once('/').ok_or_else(refused)?;
        let address: IpAddr = address.parse().map_err(|_| refused())?;
        // Digits alone, as an address's length is written: no sign, no
        // leading zero a reader could take for an octal number.
        if length.is_empty()
            || !length.bytes().all(|byte| byte.is_ascii_digit())
            || (length.len() > 1 && length.starts_with('0'))
        {
            return Err(refused());
        }
        let length: u8 = length.parse().map_err(|_| refused())?;
        Self::new(address, length).map_err(|_| refused())
    }
}

impl TryFrom<String> for Prefix {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        text.parse()
    }
}

impl From<Prefix> for String {
    fn from(prefix: Prefix) -> Self {
        prefix.to_string()
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.length)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{Family, Prefix, cover, number};

    /// `text` as a prefix, which it is.
    fn prefix(text: &str) -> Prefix {
        text.parse().expect("a prefix")
    }

    /// `text` as an address, which it is.
    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// Requirement: a prefix is read and written as RFC 4632 3.1 and RFC
    /// 4291 2.3 write one, with its family. Technique: one example per
    /// family. Oracle: the RFCs' notation.
    #[test]
    fn a_prefix_is_read_and_written_with_its_family() {
        let four = prefix("192.0.2.1/24");
        assert_eq!(four.address(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(four.length(), 24);
        assert_eq!(four.family(), Family::Ipv4);
        assert_eq!(four.to_string(), "192.0.2.1/24");
        assert_eq!(String::from(four), "192.0.2.1/24");
        let six = prefix("2001:db8::1/64");
        assert_eq!(six.family(), Family::Ipv6);
        assert_eq!(six.family().bits(), 128);
        assert_eq!(four.family().to_string(), "IPv4");
        assert_eq!(six.family().to_string(), "IPv6");
        assert_eq!(six.to_string(), "2001:db8::1/64");
    }

    /// Requirement: a text that is no prefix is refused whole, naming
    /// itself. Technique: error guessing over the ways a length is
    /// miswritten. Oracle: RFC 4632 3.1's notation, decimal digits alone.
    #[test]
    fn a_text_that_is_no_prefix_is_refused_whole() {
        for bad in [
            "192.0.2.1",
            "192.0.2.1/",
            "192.0.2.1/33",
            "2001:db8::1/129",
            "192.0.2.1/+4",
            "192.0.2.1/024",
            "192.0.2/24",
            "/24",
            "192.0.2.1/2x",
            "192.0.2.1/300",
        ] {
            let refused = bad.parse::<Prefix>().expect_err(bad);
            assert_eq!(refused.text, bad);
            assert!(refused.to_string().contains("prefix length"));
        }
        assert!(Prefix::try_from("10.0.0.0/8".to_owned()).is_ok());
        assert!(Prefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33).is_err());
    }

    /// Requirement: a prefix knows its network, its last address, its mask
    /// and what is in it. Technique: boundary values of both families --
    /// a `/0`, a `/24`, a `/31`, a `/32` and a `/64`. Oracle: RFC 4632 3.1
    /// and RFC 919's broadcast address.
    #[test]
    fn a_prefix_knows_its_network_and_what_is_in_it() {
        let lan = prefix("192.168.10.1/24");
        assert_eq!(lan.network().to_string(), "192.168.10.0/24");
        assert_eq!(lan.last(), address("192.168.10.255"));
        assert_eq!(lan.mask(), address("255.255.255.0"));
        assert!(lan.contains(address("192.168.10.200")));
        assert!(!lan.contains(address("192.168.11.1")));
        assert!(!lan.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let everything = prefix("0.0.0.0/0");
        assert_eq!(Prefix::every(Family::Ipv4), everything);
        assert_eq!(everything.mask(), address("0.0.0.0"));
        assert_eq!(everything.last(), address("255.255.255.255"));
        assert_eq!(Prefix::every(Family::Ipv6).to_string(), "::/0");
        assert!(everything.contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
        let six = prefix("2001:db8::77/64");
        assert_eq!(six.network().to_string(), "2001:db8::/64");
        assert_eq!(six.last(), address("2001:db8::ffff:ffff:ffff:ffff"));
        assert_eq!(six.mask(), address("ffff:ffff:ffff:ffff::"));
        assert_eq!(prefix("10.0.0.7/31").last(), address("10.0.0.7"));
        assert_eq!(lan.at(address("192.168.10.9")), prefix("192.168.10.9/24"));
        assert_eq!(six.at(address("192.0.2.1")), prefix("192.0.2.1/32"));
        assert_eq!(prefix("10.0.0.7/32").mask(), address("255.255.255.255"));
        assert_eq!(super::ipv4_mask(24), 0xffff_ff00);
        assert_eq!(super::ipv4_mask(0), 0);
        assert_eq!(super::ipv4_mask(32), u32::MAX);
        assert_eq!(
            super::ipv4_mask(33),
            u32::MAX,
            "a length past IPv4's is all of it"
        );
        assert_eq!(
            Prefix::host(IpAddr::V6(Ipv6Addr::LOCALHOST)).to_string(),
            "::1/128"
        );
        assert_eq!(
            Prefix::host(IpAddr::V4(Ipv4Addr::LOCALHOST)).to_string(),
            "127.0.0.1/32"
        );
    }

    /// Requirement: a prefix covers another wholly inside it, and two
    /// prefixes overlap where one covers the other. Technique: the
    /// partitions inside, equal, wider, beside and of another family.
    /// Oracle: RFC 4632 3.1's networks as sets of addresses.
    #[test]
    fn a_prefix_covers_the_prefixes_inside_it() {
        let wide = prefix("10.0.0.0/8");
        assert!(wide.covers(prefix("10.1.0.0/16")));
        assert!(wide.covers(wide));
        assert!(!wide.covers(prefix("0.0.0.0/4")));
        assert!(!wide.covers(prefix("11.0.0.0/16")));
        assert!(!wide.covers(prefix("::/0")));
        assert!(wide.overlaps(prefix("0.0.0.0/4")));
        assert!(prefix("0.0.0.0/4").overlaps(wide));
        assert!(!wide.overlaps(prefix("11.0.0.0/8")));
    }

    /// Requirement: no network is made that systemd or nftables would read
    /// as another, as scand's prefixes never were (decision 0224's
    /// `IPAddressAllow=`). Technique: boundary -- one past each family's
    /// bits, and the last bit past a prefix set; then the longest and the
    /// shortest that hold. Oracle: RFC 4632 section 3.1 and RFC 4291
    /// section 2.3; in a constant the panic is the compiler's error, which
    /// the `compile_fail` examples show.
    #[test]
    fn a_network_that_would_be_read_otherwise_is_never_made() {
        for (written, length, said) in [
            ("10.0.0.0", 33, "at most as long as its address"),
            ("fc00::", 129, "at most as long as its address"),
            ("10.0.0.1", 8, "sets no bit past its prefix"),
            ("10.0.0.1", 31, "sets no bit past its prefix"),
            ("fc00::1", 7, "sets no bit past its prefix"),
        ] {
            let at = address(written);
            let refused =
                std::panic::catch_unwind(|| Prefix::block(at, length)).expect_err("no network");
            let refused = refused.downcast_ref::<&str>().copied().expect("a message");
            assert!(refused.contains(said), "{written}/{length}: {refused}");
        }
        assert_eq!(
            Prefix::block(address("10.0.0.1"), 32),
            prefix("10.0.0.1/32")
        );
        assert_eq!(Prefix::block(address("::"), 0), Prefix::every(Family::Ipv6));
    }

    /// Requirement: a mask is a prefix's only where its ones are all
    /// before its noughts (RFC 950, RFC 1878). Technique: boundary values
    /// and a gap, and a mask of the other family. Oracle: RFC 1878's table.
    #[test]
    fn a_mask_is_a_prefix_s_length_only_where_its_ones_lead() {
        let at = address("192.0.2.1");
        for (mask, length) in [
            ("0.0.0.0", 0),
            ("128.0.0.0", 1),
            ("255.255.255.0", 24),
            ("255.255.255.254", 31),
            ("255.255.255.255", 32),
        ] {
            assert_eq!(
                Prefix::of_mask(at, address(mask)).map(Prefix::length),
                Some(length),
                "{mask}"
            );
        }
        for mask in ["255.0.255.0", "0.0.0.1", "255.255.255.253"] {
            assert_eq!(Prefix::of_mask(at, address(mask)), None, "{mask}");
        }
        assert_eq!(Prefix::of_mask(at, address("ffff::")), None);
        assert_eq!(
            Prefix::of_mask(address("2001:db8::1"), address("ffff:ffff::")).map(Prefix::length),
            Some(32)
        );
    }

    /// Requirement: a range is covered by the fewest networks that hold
    /// exactly its addresses. Technique: examples at the edges of both
    /// families -- the whole family, its last address, ranges that touch
    /// and overlap, an empty one. Oracle: RFC 4632's aggregation, worked
    /// by hand.
    #[test]
    fn a_range_is_covered_by_the_fewest_networks() {
        let four = |first: &str, last: &str| (number(address(first)), number(address(last)));
        assert_eq!(
            cover(Family::Ipv4, [four("10.0.0.0", "10.0.0.255")]),
            [prefix("10.0.0.0/24")]
        );
        assert_eq!(
            cover(Family::Ipv4, [four("10.0.0.1", "10.0.0.6")]),
            [
                prefix("10.0.0.1/32"),
                prefix("10.0.0.2/31"),
                prefix("10.0.0.4/31"),
                prefix("10.0.0.6/32"),
            ]
        );
        assert_eq!(
            cover(
                Family::Ipv4,
                [
                    four("224.0.0.0", "239.255.255.255"),
                    four("240.0.0.0", "255.255.255.255"),
                    four("255.255.255.255", "255.255.255.255"),
                ]
            ),
            [prefix("224.0.0.0/3")]
        );
        assert_eq!(cover(Family::Ipv4, [(0, u128::MAX)]), [prefix("0.0.0.0/0")]);
        assert_eq!(cover(Family::Ipv6, [(0, u128::MAX)]), [prefix("::/0")]);
        assert_eq!(
            cover(Family::Ipv6, [(u128::MAX, u128::MAX)]),
            [prefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")]
        );
        assert_eq!(cover(Family::Ipv4, [(5, 4)]), []);
    }
}
