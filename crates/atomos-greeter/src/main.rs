// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The greeter of the atomos Desktop: see the library.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    // What GTK and the libraries under it say, in the program's journal
    // (decision 0256).
    atomos_desktop_kit::journal::library::install(atomos_journal::Process);
    atomos_greeter::program::run()
}
