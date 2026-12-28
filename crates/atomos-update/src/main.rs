// SPDX-License-Identifier: Apache-2.0

//! `atomos-update`: the writer of a push, its receiver, the machine's
//! report, the checks of its boots and its minimum version, and what udev
//! links the slots by, of decisions 0067 and 0098 -- one program, which of
//! them said by its first argument ([`atomos_update::program`]).

#![forbid(unsafe_code)]

use atomos_journal::notify::{Systemd, last_words};

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068):
    // never a part's name, nor a device's, which udev hands it.
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    let status = last_words(&mut Systemd::default(), || {
        atomos_update::program::run(std::env::args_os(), std::path::Path::new("/"))
    });
    std::process::ExitCode::from(status)
}
