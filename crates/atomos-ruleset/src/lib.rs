// SPDX-License-Identifier: Apache-2.0

//! The firewall's ruleset, as atomos writes it in nftables' language, read
//! and proved before a version exists (roadmap M21.24, the owner's A-8 (a)
//! of 2026-12-18, [decision 0309](../../../docs/decisions/0309-the-ruleset-proved-from-its-text.md)).
//!
//! The `firewall` module renders `/etc/nftables.conf` from the
//! configuration; this crate reads that text -- the file the kernel loads,
//! byte for byte -- and decides, for whole classes of packets at once, every
//! verdict it can give. Its layers, each a module:
//!
//! - [`rules`]: the ruleset as data, and [`rules::read`], its reader. The
//!   reader knows the subset of nftables' language atomos writes and refuses
//!   anything else at its line: a construct the proof cannot model is a
//!   construct the proof would otherwise pass over.
//! - [`space`]: the packet space cut into **atoms** by every boundary the
//!   ruleset and the plan name -- each prefix, port, protocol, interface
//!   name and "an interface none of them names" -- so that no rule tells two
//!   packets of one atom apart (atomic predicates, Yang and Lam, ICNP 2013;
//!   header space analysis, Kazemian et al., NSDI 2012). A [`space::Class`]
//!   is a product of sets of atoms, a cube.
//! - [`evaluation`]: a class run through the chains its packets meet, in the
//!   kernel's order, with first-match semantics, every rule splitting the
//!   class into what it matches and what it does not. What the build cannot
//!   know -- what a threat feed lists, how fast a client sends, what earlier
//!   packets left in a connection's mark -- is never guessed: a set filled
//!   at run time may hold anything -- or, where the caller bounds it, what
//!   the ruleset gives it and its one writer may add -- a limit may be over
//!   or not, a bit of the mark some rule sets may be set or not, and each
//!   path records what it assumed.
//! - [`proof`]: the properties a version's ruleset must hold against the
//!   plan's intent -- V1, the isolation matrix, V2, the administrators'
//!   way in, which no run-time set can cut, and V6, the IPv6 boundary --
//!   each refuted with a packet of the failing class, the rule that
//!   decided it and what was assumed.
//! - [`reach`]: who reaches what, asked of the same evaluation -- whether a
//!   new conversation from some addresses on an interface reaches the
//!   machine or crosses it, at a port -- answered with the rule that
//!   decides, for the claims an image is tested against and for `atomos
//!   diff` (the owner, 2026-12-24 14:34 and 14:40).
//!
//! The crate does nothing but decide: no file, no process, no clock -- it
//! names the file the kernel loads ([`FILE`]), and its callers read it. The
//! build runs it on every plan; the Network Manager's `ExplainPacket`
//! (roadmap M21.23) runs the same evaluation against the sets a machine's
//! model holds.

#![forbid(unsafe_code)]

/// The file the kernel loads the ruleset from, which the `firewall` module
/// writes and this crate reads: the build to prove it, the Network
/// Manager's `ExplainPacket` to say what becomes of a packet.
pub const FILE: &str = "/etc/nftables.conf";

pub mod evaluation;
pub mod proof;
pub mod reach;
pub mod rules;
pub mod space;
