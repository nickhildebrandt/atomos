// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/main.vala`; ported to Rust, without `setlocale` and
//! `textdomain`, the libraries' messages in the journal.
//!
//! `atomos-clocks`, the Clocks of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    // What GTK and the libraries under it say, in the program's journal
    // (decision 0256).
    atomos_desktop_kit::journal::library::install(atomos_journal::Process);
    atomos_clocks::application::run(atomos_gstreamer::start())
}
