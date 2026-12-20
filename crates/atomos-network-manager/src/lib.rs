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
//! - [`program`]: the service -- passes started by announcements and
//!   retries, and systemd told when the kernel holds the plan.
//!
//! The program itself is `src/main.rs`; what is here is what its tests and
//! the fuzz target `read_plan` reach.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod intended;
pub mod kernel;
pub mod netlink;
pub mod program;
pub mod reconciler;
