// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-system-monitor`, the System Monitor of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_system_monitor::application::run()
}
