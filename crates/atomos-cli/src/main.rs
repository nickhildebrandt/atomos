// SPDX-License-Identifier: Apache-2.0

//! The atomos command line: the words it was given, parsed by its grammar
//! and handed to its run, whose status it exits with
//! (`atomos_cli::program::run`, M3.40).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_cli::command_line::arguments::Cli;
use atomos_output::Output;
use clap::FromArgMatches as _;

/// The command line, parsed by the library's grammar, whose help says every
/// command's examples (`atomos_cli::examples`): as clap's own parsing, a
/// usage error, `--help` and `--version` said and exited on.
fn parsed() -> Cli {
    let mut grammar = atomos_cli::command_line::command();
    let mut matches = grammar.get_matches_mut();
    Cli::from_arg_matches_mut(&mut matches)
        .unwrap_or_else(|error| error.format(&mut grammar).exit())
}

fn main() -> ExitCode {
    let cli = parsed();
    atomos_cli::program::run(&cli, &Output::new(cli.verbose))
}
