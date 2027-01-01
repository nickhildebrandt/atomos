// SPDX-License-Identifier: Apache-2.0

//! One vocabulary for an IP address's prefix and scope (decision 0364).
//!
//! - **A prefix** ([`Prefix`]) is an address with its prefix length, of
//!   either [`Family`], and every computation on its bits is its own: its
//!   network, its last address, its mask, whether it holds an address or
//!   another prefix, and the fewest prefixes that hold a range
//!   ([`cover`]).
//! - **A scope** ([`Scope`]) is what a block of addresses is for, from
//!   IANA's special-purpose address registries (RFC 6890) and address
//!   space registries, held as data ([`BLOCKS`]) and tested against
//!   dated copies of them. An address is what its most specific block
//!   says ([`block`], [`scope`], [`globally_reachable`], [`forwarded`]);
//!   a set of addresses a program keeps is the blocks of the scopes, the
//!   reach or the forwarding it names ([`blocks`], [`unforwarded`]), the
//!   networks of somebody's own by their name ([`private_blocks`], and
//!   the widest route a lease may make, [`WIDEST_LEASE_ROUTE`]); and two
//!   rules every reader shares are said once: which address may number a
//!   host ([`assignable`]) and which needs its zone to be reached
//!   ([`zoned`]).
//!
//! A leaf with no input or output, so that the configuration, the
//! firewall, the resolver, the DHCP and PPPoE clients, the Network
//! Manager, the threat feeds, multicast DNS, the scan and print services
//! and the test harness say "local", "private" and "routed" one way and
//! inherit nothing through it.
//!
//! A network's prefix read as a plan writes it, and what an address on it
//! is for:
//!
//! ```
//! use std::net::IpAddr;
//!
//! use atomos_ip_address::{Prefix, Scope, globally_reachable, scope};
//!
//! let home: Prefix = "192.168.1.17/24".parse()?;
//! assert_eq!(home.network().to_string(), "192.168.1.0/24");
//! assert_eq!(home.last().to_string(), "192.168.1.255");
//!
//! let printer: IpAddr = "192.168.1.200".parse()?;
//! assert!(home.contains(printer));
//! assert_eq!(scope(printer), Scope::Private);
//! assert!(!globally_reachable(printer));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod prefix;
mod scope;
mod table;

pub use prefix::{Error, Family, Prefix, cover, ipv4_mask, mask, number};
pub use scope::{
    Block, Forwarding, IPV4_MAPPED, IPV6_LINK_LOCAL, IPV6_SITE_LOCAL, LOCAL_NETWORK, Reach,
    Registry, Scope, WIDEST_LEASE_ROUTE, assignable, block, blocks, forwarded, globally_reachable,
    private_blocks, scope, unforwarded, zoned,
};
pub use table::BLOCKS;
