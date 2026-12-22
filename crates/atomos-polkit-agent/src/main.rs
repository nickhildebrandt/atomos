// SPDX-License-Identifier: GPL-3.0-or-later

//! The polkit authentication agent of a person's session: see the library.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    atomos_polkit_agent::program::run()
}
