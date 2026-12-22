// SPDX-License-Identifier: Apache-2.0

//! `atomos-feeds`: the fetcher of the lists a machine goes by (decisions
//! 0089 and 0092), which its timer starts as `atomos-feeds fetch`, and the
//! firewall's loader, `atomos-feeds load` and `atomos-feeds settle`
//! ([`atomos_feeds::program`]).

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
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::from(atomos_feeds::program::run(
        std::env::args_os(),
        &atomos_feeds::program::Context::of_the_machine(),
        &mut atomos_journal::Process,
    ))
}
