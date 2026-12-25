// SPDX-License-Identifier: Apache-2.0

//! `atomos-node`: the agent every machine runs (Q-366). `atomos-node
//! ship-journal` ships the machine's journal ([`atomos_node::program`]),
//! and `atomos-node observe-isolation` observes the networks the machine
//! is a client of whose provider keeps their clients apart
//! ([`atomos_node::isolation::program`]), each as its unit runs it.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version, its usage -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    match words.as_slice() {
        [command] if command == "ship-journal" => atomos_node::program::ship_journal(
            &atomos_node::program::Context::of_the_process(),
            &mut atomos_journal::Process,
            None,
        ),
        [command] if command == "observe-isolation" => {
            atomos_node::isolation::program::observe_isolation(
                atomos_node::isolation::program::settings_file(),
                &mut atomos_journal::Process,
                None,
            )
        }
        _ => {
            eprintln!("usage: atomos-node ship-journal | observe-isolation");
            ExitCode::from(2)
        }
    }
}
