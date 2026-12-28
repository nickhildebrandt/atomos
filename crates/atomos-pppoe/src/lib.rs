// SPDX-License-Identifier: Apache-2.0

//! PPPoE and PPP, the protocol both ends of a provider's line speak
//! (roadmap M21.9, [decision
//! 0145](../../../docs/decisions/0145-the-pppoe-client.md)), written once
//! and pure: no socket, no clock, no randomness.
//!
//! - **The codec**, a module a layer, each with its `read` -- what a
//!   concentrator or anybody on the segment sends is the least trusted
//!   input a machine reads, and each reader is fuzzed (M0.17): PPPoE's
//!   [`header`], its [`discovery`] and [`session`] stages, and [`ppp`]'s
//!   packets, the control packets of LCP and the network control
//!   protocols, their options and the types of LCP's and IPCP's, PAP's
//!   and CHAP's.
//! - **The [`bounded`] fields** every writer takes: bytes held to what the
//!   field's length can say, checked once where they are made, so that no
//!   writer of the codec can be handed a length it cannot write.
//! - **The [`negotiation`] automaton** of RFC 1661 section 4, which LCP,
//!   IPCP and IPv6CP each run, its timers events and its packets actions;
//!   and the access concentrator's end of LCP and IPCP on it,
//!   [`negotiation::concentrator`], which the provider simulator runs.
//! - **The waits before a line is dialled again after a refusal**,
//!   [`redial`]: the one rule's numbers (quirk Q-11), which the one
//!   doubling backoff waits by and a provider's tests count a machine's
//!   tries by.
//!
//! The Ethernet frame both stages travel in is `atomos-packet`'s, the one
//! reader and writer of a packet's headers (decision 0440).
//!
//! ## Why it is a crate of its own
//!
//! Two ends speak it, and one is product and one is test:
//! `atomos-network-pppoe`, the client the network manager's engine runs on
//! a dialled line, and `atomos-provider-simulator`, the provider `atomos
//! test` and the acceptance tests stand in front of an image that dials
//! one. Each is built on this crate, so that neither drifts from the other
//! and no protocol code is written twice; it depends on nothing of this
//! project.

#![forbid(unsafe_code)]

pub mod bounded;
pub mod discovery;
pub mod header;
pub mod negotiation;
pub mod ppp;
pub mod redial;
pub mod session;
