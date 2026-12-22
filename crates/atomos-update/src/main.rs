// SPDX-License-Identifier: Apache-2.0

//! `atomos-update`: the fetcher, the writer and what starts it, and what
//! udev links the slots by, of decision 0067 -- one program, which of them
//! said by its first argument ([`atomos_update::program`]).

#![forbid(unsafe_code)]

#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> std::process::ExitCode {
    // It ends when its work is done, often right after its last line:
    // journald learns a datagram's unit from its sender's /proc, which an
    // ended process no longer has, and a stream's as it is opened (decision
    // 0256).
    let _ = atomos_journal::keep_the_stream();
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
