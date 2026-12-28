// SPDX-License-Identifier: Apache-2.0

//! The capture: the sockets the reconciler hands the engine and the frames
//! read from them (roadmap M21.6's form; strand C section 3a.1 of the study
//! ownids).
//!
//! The engine holds no capability and opens no socket of its own: the
//! Network Manager's reconciler opens a packet socket (`AF_PACKET`) on each
//! served network's card -- never the WAN, a VLAN's parent or a bridge's
//! member --, binds and filters it, joins it to its fanout group by the
//! flow's hash without the kernel's defragmentation
//! (`atomos_syscall::net::packet::Fanout`), and hands it beside its one
//! call on a Varlink connection. The engine so reads every fragment as it
//! came and joins it by its target's policy (REQ-IDS-17): the kernel's
//! join would hand it the kernel's bytes, and nothing of a datagram whose
//! fragments overlap. Where one card gets several sockets, the hash stays
//! by flow, which takes a fragment by its addresses and protocol alone,
//! so that the fragments of one datagram meet in one engine. Never `AF_XDP`: a frame redirected there
//! leaves forwarding, and a card's one XDP program is `atomos-ingress`'s
//! (Q-341).
//!
//! - [`interface`]: `de.ts13.atomos.IntrusionDetection.Capture`, the call
//!   and the counts the engine answers with.
//! - [`slot`]: the fixed numbers of the engine's descriptors.
//! - [`confinement`]: its limits and its seccomp allow-list, by which a
//!   capture socket is only read from.
//! - [`reader`]: the frames read many to a call, and the kernel's counts.
//! - [`serve`]: the engine's life on its connection.

pub mod confinement;
pub mod interface;
pub mod reader;
pub mod serve;
pub mod slot;
