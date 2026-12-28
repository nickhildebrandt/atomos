// SPDX-License-Identifier: Apache-2.0

//! The names of the addresses DHCP hands out (decision 0076): one program,
//! `atomos-lease-names`, whose source of leases is Kea's files today and
//! the Network Manager's model later (roadmap M21.21), its policy and its
//! telling of the resolver the same whichever source gives the leases.
//!
//! Kea tells nobody anything; this program, a service of its own with Kea's
//! group to read its leases and Unbound's to reach its control socket and
//! nothing else, reads them and tells the resolver what they are named. In
//! three parts:
//!
//! - [`source`]: the leases served, as a snapshot and then each change, a
//!   whole lease or a tombstone -- the model's `Subscribe` (decision 0136);
//!   [`source::kea`], Kea's files followed by inotify, is the one part that
//!   goes with Kea;
//! - [`policy`]: a pure function from the leases and each network's file of
//!   names (`atomos-lease-names-definition`, its one writer and its one
//!   reader, which the build writes it by) to the names answered and the
//!   leases refused theirs;
//! - [`sink`]: the resolver told, over its control socket by atomos's own
//!   client (decision 0313), what changed -- everything again once it read
//!   its configuration again.
//!
//! [`program`] runs them, round after round, and keeps what it told
//! ([`told`]) for its next start.
//!
//! ```
//! use std::collections::BTreeMap;
//! use std::net::Ipv4Addr;
//!
//! use atomos_hardware_address::HardwareAddress;
//! use atomos_ingress_definition::leases::Lease;
//! use atomos_lease_names::policy;
//!
//! let office = atomos_lease_names_definition::read(
//!     "network 7 192.168.10.0 24 lan.example.com\n\
//!      refused wpad\n\
//!      taken gw.lan.example.com\n",
//! )?;
//! let lease = |host, hostname: &str| Lease {
//!     address: Ipv4Addr::new(192, 168, 10, host),
//!     hardware: Some(HardwareAddress([2, 0, 0, 0, 0, host])),
//!     hostname: hostname.to_owned(),
//!     subnet: 7,
//!     start: 0,
//!     end: 43_200,
//! };
//! let leases = [lease(100, "Laptop"), lease(101, "gw")];
//! let named = policy::named(&[office], &leases, &BTreeMap::new());
//! let laptop: atomos_dns::name::Name = "laptop.lan.example.com".parse()?;
//! assert_eq!(
//!     named.holders.get(&laptop).map(|holder| holder.address),
//!     Some(Ipv4Addr::new(192, 168, 10, 100))
//! );
//! assert_eq!(named.refusals.len(), 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod policy;
pub mod program;
pub mod sink;
pub mod source;
pub mod told;
