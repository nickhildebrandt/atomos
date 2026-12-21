// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-system-settings`, the Settings of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_system_settings::application::run()
}
