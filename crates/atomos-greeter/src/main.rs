// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter of the atomos Desktop: see the library.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    atomos_greeter::program::run()
}
