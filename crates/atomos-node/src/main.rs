// SPDX-License-Identifier: Apache-2.0

//! `atomos-node`: the agent on an atomos machine, which its unit starts as
//! `atomos-node xdp <attachment>...` ([`atomos_node::program`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::from(atomos_node::program::run(
        &words,
        &atomos_node::program::Context::of_the_machine(),
        atomos_node::xdp::loader::Loaded::new,
        &mut std::io::stderr().lock(),
    ))
}
