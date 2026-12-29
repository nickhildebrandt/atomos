// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-clocks-alarms`, the Clocks' alarm service of the atomos Desktop
//! (decision 0138): started by the session bus or with the session, it
//! keeps a person's alarms and timers and rings them while Clocks is
//! closed.
//!
//! It takes no word of its own
//! ([`atomos_clocks_alarms::command_line`]): its words are read before
//! GLib sees any, and GLib is handed none.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_clocks_alarms::command_line::COMMAND_LINE;

fn main() -> glib::ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return glib::ExitCode::from(status);
    }
    atomos_clocks_alarms::program::run(atomos_gstreamer::start())
}
