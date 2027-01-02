// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager (decision 0121, roadmap M21): the one writer
//! of a machine's links, their addresses, routes and rules, driving the
//! kernel towards the network plan the image holds.
//!
//! - [`kernel`]: the writes made to the kernel, and the one interface they
//!   and the reading of what it has go through, [`kernel::Kernel`]; what
//!   the kernel has is said in `atomos_netlink::route`'s objects (decision
//!   0312).
//! - [`netlink`]: the kernel over route netlink -- requests, dumps and
//!   announcements, on atomos-syscall's socket, framed and read by
//!   atomos-netlink.
//! - [`enumeration`]: a card the plan names and the kernel has no link of,
//!   judged by what the hardware enumerated -- coming, or absent.
//! - [`intended`]: the intended state, a pure function of the plan and of
//!   what the machine learnt.
//! - [`reconciler`]: the comparison of the two, pure, and the passes that
//!   write the difference in the research's order.
//! - [`departure`]: what another changed of what the kernel held as
//!   planned -- said once, and never written back.
//! - [`model`]: what the service publishes -- every object by its kind and
//!   key, a generation per transaction, each naming every cause it carried
//!   -- and why each is as it is.
//! - [`explain`]: why: an object's provenance -- the layer it comes from and
//!   the chain of objects it is made from, each with the transactions that
//!   made it --, and what the firewall does with a packet, by the version's
//!   ruleset against the model's enforcement.
//! - [`support`]: the support snapshot -- the whole model as one bounded
//!   document, pseudonymised by default under a key drawn for it.
//! - [`control`]: the interface `de.ts13.atomos.NetworkManager`, and the one
//!   reader of what reaches the service on it.
//! - [`engine`]: a link's engine -- the unprivileged process that parses
//!   the link's protocols on the sockets the reconciler hands it, each at
//!   its slot, confined so that none of them sends by another card.
//! - [`hosting`]: the reconciler's side of them -- an engine started for
//!   each link that hears neighbours while it is up, its sockets made and
//!   handed beside its one call, its replies read by the one reader of
//!   them, and another started after a bounded wait where one ends.
//! - [`scope`]: who may do what on it, by the peer's uid.
//! - [`server`]: its socket -- calls answered, subscribers sent each
//!   generation's changes.
//! - [`transaction`]: the fixed change order, its barriers with the
//!   firewall's writer, coalescing and hold-downs.
//! - [`resolver`]: the resolver told when a way out is up again, so that
//!   it forgets what it learnt while the way was gone.
//! - [`snapshot`]: the model kept across a restart, in systemd's
//!   file-descriptor store.
//! - [`program`]: the service -- transactions started by announcements,
//!   calls and retries, and systemd told when the kernel holds the plan.
//! - [`profile`]: a person's profiles of the joining kinds (roadmap
//!   M21.31), their one reader and writer, what the plan leaves to a
//!   person, the directory they are kept in, and layer U of the model --
//!   the profiles joined on links, the automatic profile of a wired socket,
//!   and the checkpoints a change is taken under.
//! - [`supplicant`]: `wpa_supplicant` over a card's own control socket
//!   (roadmap M21.12, decision 0243 as amended 2027-01-02) -- its requests,
//!   the network blocks handed to it, and the one reader each of its
//!   answers, its events and the information elements it relays.
//! - [`wifi`]: a card's station -- scans, joins, passphrases, roams and
//!   losses as states -- its security policy, its address on each network,
//!   and the kernel's radio switches.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.
//! - [`renewal`]: whether and when a `PPPoE` session is renewed before its
//!   provider's deadline (roadmap M21.33) -- the deadline learnt, the
//!   endings classified, the quiet time, the moment -- and what a line
//!   learnt, kept.
//!
//! The program itself is `src/main.rs`; what is here is what its tests and
//! the fuzz targets `read_plan`, `read_control_messages`,
//! `read_model_snapshot`, `read_bss_ies`, `read_supplicant_answer`,
//! `read_supplicant_event`, `read_rfkill_event`, `read_profile`,
//! `read_lldp_frame`, `read_engine_reply` and `read_renewal_state` reach.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod control;
pub mod departure;
pub mod engine;
pub mod enumeration;
pub mod explain;
pub mod hosting;
pub mod intended;
pub mod journal;
pub mod kernel;
pub mod model;
pub mod netlink;
pub mod profile;
pub mod program;
pub mod reconciler;
pub mod renewal;
pub mod resolver;
pub mod scope;
pub mod server;
pub mod snapshot;
pub mod supplicant;
pub mod support;
pub mod transaction;
pub mod wifi;
