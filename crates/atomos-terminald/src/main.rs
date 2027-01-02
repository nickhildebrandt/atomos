// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-terminald`, the terminal's daemon ([`atomos_terminald`]),
//! installed as `/usr/libexec/atomos/atomos-terminald` and started for each
//! of the Console's terminals by its own unit, which hands it the
//! terminal's controlling side (`ExtraFileDescriptors=`, named
//! `controller`). It takes no word but `--version`.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    atomos_terminald::run()
}
