// SPDX-License-Identifier: Apache-2.0

//! The XDP ingress program in front of the network stack (decision 0086),
//! and the program that loads it, attaches it to each network's port and to
//! each card of a bond as the card appears, tells it the clients that hold a
//! lease, and assesses at boot what it protects. Each of those is a unit of
//! its own: those that load and attach hold
//! `CAP_BPF` and `CAP_NET_ADMIN` only while they run, and leave what they
//! made pinned; the one that reads Kea's leases, the one long-running
//! process, holds no capability at all.
//!
//! A library for what else links it: the test daemon, which loads an
//! instance of its own with the loader ([`xdp::loader`]) and asks the
//! kernel for the program's verdicts and tag, and finds what the boot's
//! assessment says of a network not there ([`assessment::missing`]); and
//! the fuzz target of the reader of an object ([`xdp::object`]).
//! What the build, the units and the test daemon share of the program --
//! its sources and layout, the budgets, a network's attachment and its
//! reader, Kea's leases, each network's statement and the units' names --
//! is `atomos-ingress-definition`'s, which this crate reads as they do.
//!
//! - [`xdp`]: the reader of the object, the loader on atomos-syscall's
//!   `bpf` calls, its runs, the ports a network's frames arrive on, and how
//!   the program is attached to an interface.
//! - `journal`: the messages more than one run says, each by one function.
//! - [`program`]: `load`, `unload`, `attach`, `detach`, `attach-card` and
//!   `detach-card`.
//! - [`statement`]: the statement that the program protects a network,
//!   written and withdrawn.
//! - [`clients`]: `clients`, the clients that hold a lease written into the
//!   program's table.
//! - [`assessment`]: `assess`, the boot's assessment of what the program
//!   protects, a fault of the version told from one of the hardware.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod assessment;
pub mod clients;
pub mod command_line;
mod journal;
pub mod program;
pub mod statement;
pub mod xdp;
