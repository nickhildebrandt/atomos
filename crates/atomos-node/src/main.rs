// SPDX-License-Identifier: Apache-2.0

//! `atomos-node`: the agent every machine runs (Q-366). `atomos-node
//! ship-journal` ships the machine's journal ([`atomos_node::program`]),
//! `atomos-node ship-metrics` the metrics of atomos's own programs
//! ([`atomos_node::sampling`]), each as its unit runs it.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version, its journal lines -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    match words.as_slice() {
        [command] if command == "ship-journal" => atomos_node::program::ship_journal(
            &atomos_node::program::Context::of_the_process(),
            &mut std::io::stderr(),
            None,
        ),
        [command] if command == "ship-metrics" => atomos_node::sampling::ship_metrics(
            &atomos_node::program::Context::of_the_process(),
            &mut std::io::stderr(),
            None,
        ),
        _ => {
            eprintln!("usage: atomos-node ship-journal | ship-metrics");
            ExitCode::from(2)
        }
    }
}
