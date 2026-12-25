// SPDX-License-Identifier: Apache-2.0

//! The multicast groups a manifest may hold a program's reach to
//! ([`crate::Network::Local`]), each written as systemd's `IPAddressAllow=`
//! reads it -- and as nftables does -- and made only where it is read as
//! what it says. The networks beside them are the one vocabulary's prefixes
//! ([`atomos_ip_address::Prefix`], decision 0364). The multicast DNS groups
//! a browse asks at are made of them (decision 0224).

use std::net::IpAddr;

/// A multicast group, by its address (RFC 5771, RFC 4291 section 2.7).
/// Only [`Group::new`] makes one, and it makes none of another address,
/// at compile time in a constant as [`atomos_ip_address::Prefix::block`]
/// does.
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
