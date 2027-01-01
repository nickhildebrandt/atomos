// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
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
//! machine's ID, who may monitor it -- by its launcher, `atomos-bus-launch`
//! (M22.37), over the controller. The program is `src/main.rs`; this
//! library is what it, its launcher, the tests, the transcripts' replay,
//! the fuzz targets and the testkit's bus link.
//!
//! - [`broker`]: the core, without a socket -- bytes in, bytes out --
//!   with the policy and each connection's budget its launcher hands it
//!   ([decision
//!   0240](../../../docs/decisions/0240-the-broker-s-name-ownership-and-each-connection-s-budget.md)).
//! - The policy -- who may own which name and send and receive which
//!   message, `dbus-daemon`'s configuration read and compiled -- is
//!   [`atomos_bus_policy`]'s, which the image's build and the modules
//!   compile with too.
//! - [`names`]: well-known names and their queues.
//! - [`matches`](mod@matches): match rules, and whom a broadcast goes to.
//! - [`replies`]: the replies a bus waits for, bound to caller, serial
//!   and callee.
//! - [`event_loop`]: the one thread that moves bytes between the sockets
//!   and the broker, run by its supervisor.
//! - [`identity`]: who a connection is, judged before its `Hello` is
//!   answered.
//! - [`controller`]: what the launcher and the broker say to each other.
//! - [`program`]: the broker's program, confined, supervised by its
//!   launcher.
//! - [`launcher`]: the launcher's work, `atomos-bus-launch`'s: its command
//!   line's tree, the socket from systemd, the bus compiled, the broker
//!   started, each connection judged.
//! - [`journal`]: the messages more than one place of the launcher and the
//!   broker says, each by one function.
//! - [`command_line`]: the broker's command line's tree, by which `main`
//!   reads its words.
//!
//! ## The standard
//!
//! The D-Bus Specification, version 0.43 (2024), and its message bus.
//! Where the spec leaves room, the broker follows `dbus-daemon` and
//! `dbus-broker` where they agree, and says where it chose between
//! them, or departs from both, and why.

#![forbid(unsafe_code)]

pub mod broker;
pub mod command_line;
pub mod controller;
pub mod event_loop;
pub mod identity;
pub mod journal;
pub mod launcher;
pub mod matches;
pub mod names;
pub mod program;
pub mod replies;
