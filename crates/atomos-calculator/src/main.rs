// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-calculator`, the Calculator of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_calculator::application::run()
}
