// SPDX-License-Identifier: Apache-2.0

//! atomos's own D-Bus broker, its core ([decision
//! 0228](../../../docs/decisions/0228-the-d-bus-broker-s-core.md); the
//! broker's design, row B2, roadmap M22.36): one bus's connections, their
//! names and match rules, every message routed, and the bus's own
//! interface, `org.freedesktop.DBus` -- on `atomos-dbus`'s codec ([decision
//! 0150](../../../docs/decisions/0150-atomos-dbus.md)), which every message
//! is read and checked by in full before anything of it goes on.
//!
//! The owner decided on 2026-12-20 that a broker of atomos's own replaces
//! `dbus-daemon` on every bus, the per-app policy inside it. The broker is
//! pure in `dbus-broker`'s sense: it reads no file and starts no process;
//! what it needs it is handed -- its listening socket, its GUID, the
//! machine's ID, who may monitor it -- by its launcher, which comes with
//! the policy (M22.37). Until then this crate is the library its program,
//! its tests, its transcripts' replay and its fuzz target link.
//!
//! - [`broker`]: the core, without a socket -- bytes in, bytes out --
//!   with the ownership policy and each connection's budget its launcher
//!   hands it ([decision
//!   0240](../../../docs/decisions/0240-the-broker-s-name-ownership-and-each-connection-s-budget.md)).
//! - [`names`]: well-known names and their queues.
//! - [`matches`](mod@matches): match rules, and whom a broadcast goes to.
//! - [`replies`]: the replies a bus waits for, bound to caller, serial
//!   and callee.
//! - [`event_loop`]: the one thread that moves bytes between the sockets
//!   and the broker.
//!
//! ## The standard
//!
//! The D-Bus Specification, version 0.43 (2024), and its message bus.
//! Where the spec leaves room, the broker follows `dbus-daemon` 1.16 and
//! `dbus-broker` 37 where they agree, and says where it chose between
//! them, or departs from both, and why.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod broker;
pub mod event_loop;
pub mod matches;
pub mod names;
pub mod replies;
