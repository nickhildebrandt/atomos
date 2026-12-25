// SPDX-License-Identifier: Apache-2.0

//! systemd's service manager as atomos asks it over D-Bus: the one client
//! of `org.freedesktop.systemd1` (the owner's "no function twice", Nick,
//! 2026-12-23 06:53; atomos stays with systemd, by its documented
//! interfaces alone, Nick, 2026-12-23 07:20).
//!
//! Every method atomos calls is a function that answers a [`Call`]: the
//! message, made to the specification (`org.freedesktop.systemd1(5)`,
//! systemd 257), and the typed reading of its answer. A call is made over
//! whatever carries it: [`Call::on`] waits for its answer on one of
//! `atomos-dbus`'s synchronous transports -- the bus, or the manager's
//! private socket --, and a program with an event loop of its own, or a
//! GLib process on GDBus (decision 0150), sends the message itself and
//! reads its answer by [`Answer::read`]. Either way the answer is read
//! once, the same way, and systemd's refusals are errors of their own
//! ([`Error::NoSuchUnit`], [`Error::AccessDenied`]).
//!
//! - [`manager`]: the manager's methods -- a unit asked for by its name or
//!   by a process's pidfd, started, stopped, restarted, frozen and thawed,
//!   listed --, its signal of a job's end, and its own properties.
//! - [`unit`](mod@unit): a unit's object, at its name escaped as systemd
//!   escapes it, what the manager says of a unit, the properties every
//!   unit has, and the change of them a wait for a unit's state hears.
//! - [`service`] and [`timer`]: the properties of a service's and a
//!   timer's own interface, and the change that says a service's main
//!   process ended.
//!
//! **Names are the client's alone.** systemd's bus name, its objects'
//! paths, its interfaces and its errors are private to this crate, so that
//! no other part of atomos declares them again; whoever asks systemd asks
//! through a function here, and a method this crate does not offer is
//! added here.
//!
//! **The system's manager.** A call goes to the name systemd holds on the
//! bus it is made on: on the system bus, where only PID 1 may own it, the
//! system's manager. A person's service manager goes with the person's own
//! units (Nick, 2026-12-23 08:22); until the programs that still ask one
//! on a session's bus move to the system's (roadmap row of 12-appunits),
//! they make the same calls over that bus, and a caller who must not
//! believe the well-known name there sends to the unique name of its
//! owner ([`manager::owner`]).

#![forbid(unsafe_code)]

mod call;
mod interface;
pub mod manager;
pub mod service;
pub mod timer;
pub mod unit;

pub use call::{Answer, Call, Error, Property, Transport};
