// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-console`, the Console of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_console::application::run()
}
