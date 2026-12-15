// SPDX-License-Identifier: Apache-2.0

//! The agent on every atomos machine (Q-319), and the one process of it
//! that holds `CAP_BPF` (decision 0086). Today it does one thing: it loads
//! atomos's XDP ingress program, sets each interface's protections and the
//! budgets, and keeps the program attached while the interfaces come and
//! go. A library for what else links it: the build, which compiles the
//! program's sources ([`xdp::layout::SOURCES`]) and writes the attachments
//! the unit starts the program with ([`xdp::Attachment`]); the test daemon,
//! which asks the kernel for the program's tag; and the fuzz target of the
//! attachment reader.
//!
//! - [`xdp`]: the protections, an interface's attachment and its reader,
//!   the budgets, the program's layout -- every name and number the C
//!   program and its loader share -- and the loader.
//! - [`program`]: the program `atomos-node xdp` runs.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod program;
pub mod xdp;
