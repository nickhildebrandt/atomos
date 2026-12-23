// SPDX-License-Identifier: Apache-2.0

//! The addresses a manifest may hold a program's reach to
//! ([`crate::Network::Local`]): a network by its prefix, and a multicast
//! group, each written as systemd's `IPAddressAllow=` reads it -- and as
//! nftables does -- and each made only where it is read as what it says.
//! The scan service's local networks and the multicast DNS groups a browse
//! asks at are made of them (decision 0224), and so is the admission of an
//! address the service judges by them, one type for both.

use std::net::IpAddr;

/// A network, as a prefix: an address and how many of its leading bits
/// name the network (RFC 4632 section 3.1, RFC 4291 section 2.3). Written
/// as systemd's `IPAddressAllow=` and nftables read one, `10.0.0.0/8`.
///
/// Only [`Prefix::new`] makes one, and it makes none that would be read
/// as another network or as every address; a constant made of one is
/// evaluated as the program is compiled, so a wrong one is a compile error
/// (E0080), never a refusal at a machine's build:
///
/// ```
/// use atomos_program_manifest::Prefix;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// const PRIVATE: Prefix = Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8);
/// assert_eq!(PRIVATE.to_string(), "10.0.0.0/8");
/// ```
///
/// ```compile_fail,E0080
/// use atomos_program_manifest::Prefix;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// // A bit set past the prefix: 10.0.0.1 is no network's first address.
/// const HOST: Prefix = Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8);
/// println!("{HOST}");
/// ```
///
/// ```compile_fail,E0080
/// use atomos_program_manifest::Prefix;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// // Longer than an IPv4 address's 32 bits.
/// const LONG: Prefix = Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 33);
/// println!("{LONG}");
/// ```
///
/// ```compile_fail,E0080
/// use atomos_program_manifest::Prefix;
/// use std::net::{IpAddr, Ipv6Addr};
///
/// // Every address: the internet, and no local network.
/// const EVERY: Prefix = Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
/// println!("{EVERY}");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

impl Prefix {
    /// The network of `address`'s first `length` bits.
    ///
    /// # Panics
    ///
    /// Where `length` is nought -- every address, which a reach held to
    /// the local networks would make the internet's -- or longer than the
    /// address's bits, or the address sets a bit past the prefix, which
    /// systemd and nftables would read as another network. In a constant,
    /// as every prefix a manifest names is, the panic is the compiler's
    /// error.
    #[must_use]
    pub const fn new(address: IpAddr, length: u8) -> Self {
        let (value, bits) = numbered(address);
        assert!(
            length > 0,
            "a prefix of no bits holds every address, which is no local network"
        );
        assert!(
            length as u32 <= bits,
            "a prefix is at most as long as its address"
        );
        assert!(
            value & past(length, bits) == 0,
            "a network's address sets no bit past its prefix"
        );
        Self { address, length }
    }

    /// Its address: the first of the network, whose family is the
    /// network's.
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.address
    }

    /// Whether `address` is in the network: of its family, and its first
    /// bits the prefix's.
    #[must_use]
    pub const fn contains(self, address: IpAddr) -> bool {
        let (network, bits) = numbered(self.address);
        let (value, family) = numbered(address);
        bits == family && value & !past(self.length, bits) == network
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.address, self.length)
    }
}

/// A multicast group, by its address (RFC 5771, RFC 4291 section 2.7).
/// Only [`Group::new`] makes one, and it makes none of another address,
/// at compile time in a constant as [`Prefix::new`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group(IpAddr);

impl Group {
    /// The group at `address`.
    ///
    /// # Panics
    ///
    /// Where `address` is no multicast address, of `224.0.0.0/4` or
    /// `ff00::/8`; in a constant, the compiler's error.
    #[must_use]
    pub const fn new(address: IpAddr) -> Self {
        assert!(
            address.is_multicast(),
            "a group's address is a multicast address"
        );
        Self(address)
    }

    /// Its address, whose family is the group's.
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.0
    }
}

impl std::fmt::Display for Group {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// `address` as a number, and how many bits an address of its family has.
const fn numbered(address: IpAddr) -> (u128, u32) {
    match address {
        IpAddr::V4(address) => (address.to_bits() as u128, 32),
        IpAddr::V6(address) => (address.to_bits(), 128),
    }
}

/// The bits past a prefix `length` long of an address of `bits`, counted
/// from the address's own last one: none past a prefix as long as the
/// address. `length` is at most `bits`.
const fn past(length: u8, bits: u32) -> u128 {
    match u128::MAX.checked_shr(128 - bits + length as u32) {
        Some(past) => past,
        None => 0,
    }
}
