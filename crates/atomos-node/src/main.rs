// SPDX-License-Identifier: Apache-2.0

//! `atomos-node`: the agent every machine runs (Q-366). `atomos-node
//! ship-journal` ships the machine's journal, and `atomos-node
//! ship-security` its security events to the project's security receiver,
//! each as its unit runs it ([`atomos_node::program`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    match words.as_slice() {
        [command] => match atomos_node::selection::Selection::commanded(command) {
            Some(selection) => atomos_node::program::ship(
                &atomos_node::program::Context::of_the_process(selection),
                &mut atomos_journal::Process,
                None,
            ),
            None => usage(),
        },
        _ => usage(),
    }
}

/// What the program says to a command it does not take.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version, its usage -- never a person (CONTRIBUTING.md §6b)"
)]
fn usage() -> ExitCode {
    eprintln!("usage: atomos-node ship-journal | atomos-node ship-security");
    ExitCode::from(2)
}
