// SPDX-License-Identifier: Apache-2.0

//! The isolation leak (research network-isolation §6.1, roadmap M5.74): a
//! device on a network whose clients its provider keeps apart (Q-492) that
//! reaches this machine directly, past the provider -- which only a switch
//! or an access point that does not keep its ports apart lets happen.
//!
//! **The evidence is the kernel's neighbour table, read without
//! privilege.** On a network kept apart every frame between two clients is
//! to pass the provider: a client asking for a peer's hardware address is
//! answered by the provider (`proxy_arp_pvlan`, where it answers for its
//! clients) or by nobody (on a wire, where it does not yet), never by the
//! peer. So every neighbour this machine holds there in a state the kernel
//! confirmed resolves to a hardware address the provider answers with; a
//! confirmed neighbour under any other address proves that a frame went
//! between this machine and that device directly ([`evidence`]). A
//! neighbour still being resolved, or one that failed, proves nothing: no
//! frame of the device's was seen.
//!
//! **What the provider answers with** is what the build knows it answers
//! with -- the hardware address its socket on the network is named by
//! (Q-119) -- and is learned only where the build knows none: the hardware
//! address this machine's kernel holds for the provider's own address on
//! the network, which the build does know ([`settings`]).
//!
//! **One finding per network** (Q-338, the owner's proportionate-findings
//! rule): raised once while any such neighbour is left, naming the first,
//! and cleared once a round finds none -- never by a round that judges
//! nothing ([`evidence::Findings`]) -- each an entry of the
//! journal's catalogue -- [`atomos_journal::message::node::ISOLATION_LEAK`] and
//! [`atomos_journal::message::node::ISOLATION_LEAK_CLEARED`]. It never acts on the
//! network (research §6.2): a finding is said, and nothing is shut.
//!
//! - [`settings`]: the networks the build tells the observer of, in a file
//!   of its own, one format both sides.
//! - [`evidence`]: the rule and the findings it raises and clears -- pure.
//! - [`kernel`]: the neighbour table dumped over route netlink, and the
//!   kernel's announcements of its changes waited for.
//! - [`program`]: `atomos-node observe-isolation`, its rounds.

pub mod evidence;
pub mod kernel;
pub mod program;
pub mod settings;
