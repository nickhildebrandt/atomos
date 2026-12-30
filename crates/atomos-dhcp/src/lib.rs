// SPDX-License-Identifier: Apache-2.0

//! `DHCPv4` and the IPv4 address a link learns (roadmap M21.8, decision
//! 0137): what the atomos Network Manager's engine of a link runs, what
//! `atomos-testd`'s DHCP server answers with, and what the installer's
//! probe will ask with (M8.22) -- one codec, both sides, as `atomos-pppoe`
//! is.
//!
//! - [`message`], [`option`], [`name`] and [`search`]: DHCP's messages and
//!   options (RFC 2131, 2132, 3396, 3397, 3442), read and written.
//! - [`datagram`]: the IPv4 and UDP around a message, as a packet socket
//!   carries it before the link has an address -- their headers and
//!   checksums `atomos-packet`'s, as ARP's packets that conflict detection
//!   sends and hears are (decision 0440).
//! - [`client`]: the client of one link, a state machine that decides and
//!   does nothing.
//! - [`server`]: the server of one network atomos hands addresses out on,
//!   a state machine of the same kind (roadmap M21.41, decision 0292), in
//!   place of Kea.
//! - [`dnr`]: the network's encrypted resolvers (option 162, RFC 9463),
//!   their service parameters read and written by `atomos-dns`.
//! - [`lease`]: the option policy -- what a network may tell a machine --
//!   and the lease the machine takes.
//! - [`privacy`]: what the machine tells a network about itself, by whose
//!   network it is: its own, proven cryptographically, or a foreign one,
//!   where RFC 7844's anonymity profile holds.
//! - [`acd`]: conflict detection (RFC 5227) by the authority over an
//!   address, and the one probe of an address both the client and the
//!   server send.
//! - [`link_local`]: an IPv4 link-local address (RFC 3927) where no server
//!   answers.
//!
//! The Public Suffix List, whose suffixes a lease refuses as search
//! domains, is read by `atomos-publicsuffix`, a leaf the time service
//! reads it with too.
//!
//! ## Why it is a crate of its own, and why it does nothing
//!
//! The engine that runs the client on a machine, the test daemon that
//! serves a machine under test and the installer that probes a socket are
//! three programs that do not know each other (§5d rule 28). The first
//! untrusted packet a machine parses is a DHCP message, from anyone on the
//! link; it is parsed here, in one place, fuzzed, by a process that holds
//! no capability (the research's section 4.4). The crate depends on nothing
//! of this project but `atomos-journal`, which says a refusal with its
//! causes, and reads no clock, socket or randomness of its own: the
//! engine hands it what it heard, the time on the boot clock and its
//! randomness ([`Randomness`]), and does what it answers.

#![forbid(unsafe_code)]

pub mod acd;
pub mod client;
pub mod datagram;
pub mod dnr;
pub mod lease;
pub mod link_local;
pub mod message;
pub mod name;
pub mod option;
pub mod privacy;
pub mod search;
pub mod server;

/// Where the crate's randomness comes from: transactions, the times a
/// client waits, the order a foreign network is told its options in. The
/// engine hands the operating system's (`getrandom(2)`, through
/// `atomos-cryptography`); a test, numbers of its own.
pub trait Randomness {
    /// `bytes` filled at random.
    fn fill(&mut self, bytes: &mut [u8]);
}
