// SPDX-License-Identifier: Apache-2.0

//! `atomos-node`: the agent every machine runs (Q-366). `atomos-node
//! ship-journal` ships the machine's journal, as its unit runs it
//! ([`atomos_node::program`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    match words.as_slice() {
        [command] if command == "ship-journal" => atomos_node::program::ship_journal(
            &atomos_node::program::Context::of_the_process(),
            &mut atomos_journal::Process,
            None,
        ),
        _ => {
            eprintln!("usage: atomos-node ship-journal");
            ExitCode::from(2)
        }
    }
}
