// SPDX-License-Identifier: Apache-2.0

//! DNS-SD over multicast DNS, asked once (decision 0224): how the scan
//! service finds the scanners of its network without a resident listener
//! and without Avahi.
//!
//! - [`message`]: what mDNS adds to DNS's one codec, `atomos-dns`
//!   (decision 0271): a message read as RFC 6762 reads one, a query
//!   written, and the instance names of DNS-SD. The reflector of roadmap
//!   M5.68 will read with the same codec.
//! - [`text`]: the key/value pairs of a DNS-SD TXT record.
//! - [`browse`]: the browse itself -- one-shot legacy unicast queries
//!   (RFC 6762 section 6.7) from a port of its own, sent to the groups of
//!   IPv4 and IPv6 out of every network card that carries multicast, the
//!   instances their answers describe, and the bounds of SC-15 -- with no
//!   socket left open once it returns (SC-2).
//! - [`admission`]: which addresses an instance a browse found may be
//!   reached at -- the local network's, never this machine's own --
//!   decided once for the scan and the print services (roadmap M12.75).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod admission;
pub mod browse;
pub mod message;
pub mod text;
