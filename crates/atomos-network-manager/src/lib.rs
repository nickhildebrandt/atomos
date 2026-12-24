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
//! - [`model`]: what the service publishes -- every object by its kind and
//!   key, a generation per transaction -- and why each is as it is.
//! - [`control`]: the interface `org.atomos.NetworkManager`, and the one
//!   reader of what reaches the service on it.
//! - [`scope`]: who may do what on it, by the peer's uid.
//! - [`server`]: its socket -- calls answered, subscribers sent each
//!   generation's changes.
//! - [`transaction`]: the fixed change order, its barriers with the
//!   firewall's writer, coalescing and hold-downs.
//! - [`snapshot`]: the model kept across a restart, in systemd's
//!   file-descriptor store.
//! - [`program`]: the service -- transactions started by announcements,
//!   calls and retries, and systemd told when the kernel holds the plan.
//! - [`profile`]: a person's profiles of the joining kinds (roadmap
//!   M21.31), their one reader and writer, what the plan leaves to a
//!   person, and the directory they are kept in.
//! - [`supplicant`]: `wpa_supplicant` over D-Bus (roadmap M21.12) -- its
//!   calls, the network blocks handed to it, and the one reader of its
//!   signals, its property maps and the information elements it relays.
//! - [`wifi`]: a card's station -- scans, joins, passphrases, roams and
//!   losses as states -- its security policy, its address on each network,
//!   and the kernel's radio switches.
//!
//! The program itself is `src/main.rs`; what is here is what its tests and
//! the fuzz targets `read_plan`, `read_control_messages`,
//! `read_model_snapshot`, `read_bss_ies`, `read_supplicant_properties`,
//! `read_rfkill_event` and `read_profile` reach.

#![forbid(unsafe_code)]

pub mod control;
pub mod enumeration;
pub mod intended;
pub mod kernel;
pub mod model;
pub mod netlink;
pub mod profile;
pub mod program;
pub mod reconciler;
pub mod scope;
pub mod server;
pub mod snapshot;
pub mod supplicant;
pub mod transaction;
pub mod wifi;
