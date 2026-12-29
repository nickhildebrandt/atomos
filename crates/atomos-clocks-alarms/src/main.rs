// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-clocks-alarms`, the Clocks' alarm service of the atomos Desktop
//! (decision 0138): started by the session bus or with the session, it
//! keeps a person's alarms and timers and rings them while Clocks is
//! closed.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_clocks_alarms::program::run(atomos_gstreamer::start())
}
