// SPDX-License-Identifier: Apache-2.0

//! DNS-SD over multicast DNS, asked once (decision 0224): how the scan
//! service finds the scanners of its network without a resident listener
//! and without Avahi.
//!
//! - [`message`]: an mDNS message read from any bytes and written, a
//!   general reader the reflector of roadmap M5.68 will share.
//! - [`text`]: the key/value pairs of a DNS-SD TXT record.
//! - [`browse`]: the browse itself -- one-shot legacy unicast queries
//!   (RFC 6762 section 6.7) from a port of its own, sent to the groups of
//!   IPv4 and IPv6 out of every network card that carries multicast, the
//!   instances their answers describe, and the bounds of SC-15 -- with no
//!   socket left open once it returns (SC-2).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod browse;
pub mod message;
pub mod text;
