// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-clocks`, the Clocks of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_clocks::application::run(atomos_gstreamer::start())
}
