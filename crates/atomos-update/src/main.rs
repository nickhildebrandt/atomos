// SPDX-License-Identifier: Apache-2.0

//! `atomos-update`: the writer of a push, its receiver, the machine's
//! report, the checks of its boots and its minimum version, and what udev
//! links the slots by, of decisions 0067 and 0098 -- one program, which of
//! them said by its first argument ([`atomos_update::program`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068):
    // never a part's name, nor a device's, which udev hands it.
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::from(atomos_update::program::run(
        std::env::args_os(),
        std::path::Path::new("/"),
    ))
}
