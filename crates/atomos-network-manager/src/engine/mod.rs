// SPDX-License-Identifier: Apache-2.0

//! A link's engine (research atomos-network-manager, section 4.4; roadmap
//! M21.6): the process that speaks the protocols of one link that learns
//! from its network, with no capability and no socket of its own, so that
//! what the link's parties send is parsed where it can reach nothing.
//!
//! One engine a link, never one a protocol: whoever is on a link controls
//! everything that link tells the machine, so a process per link separates
//! exactly the parties. systemd starts an instance for each connection the
//! reconciler makes to the engines' socket (`Accept=yes`); the reconciler
//! hands it its link's sockets, made, filtered and bound by the reconciler,
//! which alone holds the capabilities they need, and the engine places each
//! at its [`slot`], confines itself ([`confinement`]) and only then reads a
//! frame of its link.
//!
//! - [`slot`]: the fixed numbers of the engine's descriptors: a link's
//!   LLDP socket, and a PPPoE line's discovery and session sockets and its
//!   unit.
//! - [`confinement`]: its limits and its seccomp allow-list keyed by slot,
//!   by which a packet socket handed to it sends by no other card.
//! - [`interface`]: `de.ts13.atomos.NetworkManager.Engine`, the one call
//!   the reconciler makes and the facts the engine answers it with.
//! - [`serve`]: the engine's life on its connection.
//! - [`lldp`]: the reader of a neighbour's LLDP frames (IEEE 802.1AB),
//!   where the plan wants neighbours; `read_lldp_frame` is fuzzed.
//! - [`neighbours`]: the neighbours heard of, each until its time to live
//!   passes, bounded.
//! - [`line`](mod@line): a PPPoE line the link is dialled over (roadmap M21.9,
//!   decision 0145): `atomos-network-pppoe`'s client driven on the line's
//!   discovery and session sockets, its timers and its unit's idle time.
//! - [`sessions`]: a line's facts as the interface carries them, written
//!   by the engine and read by the reconciler, held to the client's bounds.

pub mod confinement;
pub mod interface;
pub mod line;
pub mod lldp;
pub mod neighbours;
pub mod serve;
pub mod sessions;
pub mod slot;
