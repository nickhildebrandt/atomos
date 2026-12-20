// SPDX-License-Identifier: Apache-2.0

//! The atomos Network Manager (decision 0121, roadmap M21): the one writer
//! of a machine's links, their addresses, routes and rules, driving the
//! kernel towards the network plan the image holds.
//!
//! - [`kernel`]: what the kernel has, the writes made to it, and the one
//!   interface both go through, [`kernel::Kernel`].
//! - [`netlink`]: the kernel over route netlink -- requests, dumps and
//!   announcements, on atomos-syscall's socket.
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
//!
//! The program itself is `src/main.rs`; what is here is what its tests and
//! the fuzz targets `read_plan`, `read_route_netlink`,
//! `read_control_messages` and `read_model_snapshot` reach.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod control;
pub mod intended;
pub mod kernel;
pub mod model;
pub mod netlink;
pub mod program;
pub mod reconciler;
pub mod scope;
pub mod server;
pub mod snapshot;
pub mod transaction;
