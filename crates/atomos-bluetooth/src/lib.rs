// SPDX-License-Identifier: Apache-2.0

//! Bluetooth as the atomos Desktop asks BlueZ for it: what Settings and
//! the shell's quick settings show and do, over BlueZ's D-Bus API on the
//! system bus and atomos's own client, `atomos-dbus` ([decision
//! 0150](../../../docs/decisions/0150-atomos-dbus.md)), in the settings
//! daemon, which links no GLib, and served to them over Varlink.
//!
//! - [`model`]: the adapters and devices BlueZ holds, read whole and kept
//!   current by its signals, and the name a person is shown of each;
//! - [`agent`]: the pairing agent, which answers questions about the one
//!   device the person chose to pair and refuses every other;
//! - [`client`]: the connection, the asks -- a radio switched, the machine
//!   made discoverable for a bounded time, a search, a device paired,
//!   connected, disconnected and forgotten -- and what happened, as
//!   events;
//! - [`service`]: the interface `org.atomos.Bluetooth`, over which the
//!   settings daemon serves the one client and its one agent to Settings
//!   and the shell.
//!
//! BlueZ itself is Debian's, confined on the machine by the drivers
//! module's drop-in, and configured by it to pair with Secure Connections
//! wherever the device has them, never discoverable unless asked ([the drivers
//! module](../../../docs/modules/README.md)). What this crate adds is the
//! policy a person's side of it keeps: why is in [decision
//! 0226](../../../docs/decisions/0226-bluetooth-pairs-only-at-the-person-s-word.md).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod agent;
pub mod client;
pub mod model;
pub mod service;
