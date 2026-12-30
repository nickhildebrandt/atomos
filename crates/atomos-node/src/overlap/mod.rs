// SPDX-License-Identifier: Apache-2.0

//! A way out's network that overlaps what a tunnel of the project carries
//! (attack-r7-1, the coordinator's ruling of the routeleak review's
//! finding 7): detected and said, never repaired.
//!
//! **Why it matters.** A tunnel's prefixes are asked before every route a
//! DHCP lease brings, and the firewall lets them leave by the tunnel alone,
//! so that no provider's route takes them out in the clear (`TunnelVision`,
//! CVE-2024-3661). Where the network a lease numbers a way out into
//! overlaps such a prefix -- a provider's router at `192.168.178.0/24` at
//! both sites of a link -- that part of the way out's network is reached
//! through the tunnel while it is up and nowhere while it is down: the
//! provider's router, its DNS server and the lease's renewal among it. The
//! precedence is right; the silence is not. The network is known only once
//! the lease is taken, so the build cannot refuse it.
//!
//! **The evidence is the kernel's IPv4 addresses, read without privilege**:
//! each address a way out holds, its network compared with every prefix
//! the tunnels carry ([`evidence::overlaps`]).
//!
//! **One finding per pair** (Q-338): raised once while the way out's
//! network overlaps the tunnel's prefix, cleared once it does not -- each
//! an entry of the journal's catalogue,
//! [`atomos_journal::message::node::TUNNEL_OVERLAP`] and
//! [`atomos_journal::message::node::TUNNEL_OVERLAP_CLEARED`], naming both
//! networks and what to change. Nothing on the network is changed.
//!
//! - [`settings`]: the ways out and what the tunnels carry, as the build
//!   tells the observer, in a file of its own, one format both sides.
//! - [`evidence`]: the rule and the findings it raises and clears -- pure.
//! - [`kernel`]: the addresses dumped over route netlink, and the kernel's
//!   announcements of their changes waited for.
//! - [`program`]: `atomos-node observe-overlap`, its rounds.

pub mod evidence;
pub mod kernel;
pub mod program;
pub mod settings;
