// SPDX-License-Identifier: Apache-2.0

//! `atomos-threats`: the fetcher of a machine's DNS threat feeds (decision
//! 0089), which its timer starts as `atomos-threats fetch`
//! ([`atomos_threats::program`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::from(atomos_threats::program::run(
        std::env::args_os(),
        &atomos_threats::program::Context::of_the_machine(),
        &mut std::io::stderr().lock(),
    ))
}
