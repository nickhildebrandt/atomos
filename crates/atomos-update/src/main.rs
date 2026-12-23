// SPDX-License-Identifier: Apache-2.0

//! `atomos-update`: the writer of a push, its receiver, the machine's
//! report, the checks of its boots and its minimum version, and what udev
//! links the slots by, of decisions 0067 and 0098 -- one program, which of
//! them said by its first argument ([`atomos_update::program`]).

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    // It ends when its work is done, often right after its last line:
    // journald learns a datagram's unit from its sender's /proc, which an
    // ended process no longer has, and a stream's as it is opened (decision
    // 0256).
    let _ = atomos_journal::keep_the_stream();
    // Which atomos made it, its one argument `--version` (decision 0068):
    // never a part's name, nor a device's, which udev hands it.
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    std::process::ExitCode::from(atomos_update::program::run(
        std::env::args_os(),
        std::path::Path::new("/"),
    ))
}
