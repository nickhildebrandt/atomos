// SPDX-License-Identifier: Apache-2.0

//! VRRP version 3 for IPv4 (RFC 9568; roadmap M21.11, decision 0151): what
//! the atomos Network Manager runs in place of keepalived to hold a router
//! pair's virtual addresses on one member at a time (decision 0128, Q-378),
//! and what a test stands in for a stranger on the link with.
//!
//! - [`advertisement`] and [`packet`]: VRRP's one message, read and
//!   written, and the IPv4 packet a raw socket hears it in -- the one
//!   reader of what anyone on the link sends.
//! - [`router`]: a member's virtual routers, held as one, a state machine
//!   that decides and does nothing: RFC 9568's, with two ways by Q-378 and
//!   a member's eligibility.
//! - [`arp`]: the virtual router's MAC address and the gratuitous ARP an
//!   active member announces its addresses with.
//!
//! ## Why it is a crate of its own, and why it does nothing
//!
//! VRRP's advertisements are untrusted input from a link: whoever is on it
//! can send one, as version 3 authenticates nothing. They are read here,
//! in one place, fuzzed, by whatever holds no capability -- the link's
//! engine, as the research's section 4.4 has it --, and the decision a
//! member makes from them is a pure function the reconciler holds, so that
//! what holds the addresses is decided by the one writer of the machine's
//! addresses and not by a second one, as keepalived would be. The crate
//! depends on nothing of this project, and reads no clock, socket or
//! randomness of its own: whoever runs it hands it what it heard and the
//! time on the boot clock, and does what it answers.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod advertisement;
pub mod arp;
pub mod packet;
pub mod router;
