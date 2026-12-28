// SPDX-License-Identifier: Apache-2.0

//! The XDP ingress program in front of the network stack (decision 0086),
//! and the program that loads it, attaches it to each network's port, tells
//! it the clients that hold a lease, and assesses at boot what it protects.
//! Each of those is a unit of its own: the two that load and attach hold
//! `CAP_BPF` and `CAP_NET_ADMIN` only while they run, and leave what they
//! made pinned; the one that reads Kea's leases, the one long-running
//! process, holds no capability at all.
//!
//! A library for what else links it: the build, which compiles the
//! program's sources ([`xdp::layout::SOURCES`]) and writes the attachments
//! the units start the program with ([`xdp::Attachment`]); the test daemon,
//! which loads an instance of its own and asks the kernel for the
//! program's verdicts and tag; and the fuzz targets of the readers.
//!
//! - [`xdp`]: the protections, a network's attachment and its reader, the
//!   budgets, the program's layout -- every name and number the C program
//!   and its loader share, and where they are pinned -- Kea's leases, and
//!   the loader.
//! - [`program`]: `load`, `unload`, `attach` and `detach`.
//! - [`clients`]: `clients`, the clients that hold a lease written into the
//!   program's table.
//! - [`protected`]: what each network's unit states.
//! - [`assessment`]: `assess`, the boot's assessment of what the program
//!   protects, a fault of the version told from one of the hardware.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod assessment;
pub mod clients;
pub mod command_line;
pub mod program;
pub mod protected;
pub mod xdp;
