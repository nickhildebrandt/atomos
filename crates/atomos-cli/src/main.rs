// SPDX-License-Identifier: Apache-2.0

//! The atomos command line: the words it was given, parsed by its grammar
//! and handed to its run, whose status it exits with
//! (`atomos_cli::program::run`, M3.40).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_cli::command_line::arguments::Cli;
use atomos_output::Output;
use clap::FromArgMatches as _;

/// The command line, parsed by the library's grammar: as clap's own
/// parsing, a usage error, `--help` and `--version` said and exited on. The
/// grammar whose help says every command's examples
/// (`atomos_cli::examples`) is built only where help is asked for: every
/// other run, `--version` among them, reads the words without it
/// (archreview-r181 R181-6 (d)).
fn parsed() -> Cli {
    <Cli as clap::CommandFactory>::command()
        .try_get_matches()
        .or_else(|error| {
            if atomos_cli::command_line::is_help(error.kind()) {
                atomos_cli::command_line::command().try_get_matches()
            } else {
                Err(error)
            }
        })
        .and_then(|mut matches| Cli::from_arg_matches_mut(&mut matches))
        .unwrap_or_else(|error| error.exit())
}

fn main() -> ExitCode {
    // Under the profile AppArmor lends the sandbox the user namespace under,
    // nothing but the inside of a sandbox, refused before the words are read
    // (REQ-SEC-11).
    let first = std::env::args_os().nth(1);
    atomos_cli::program::refused_unread(first.as_deref()).unwrap_or_else(|| {
        let cli = parsed();
        atomos_cli::program::run(&cli, &Output::new(cli.verbose))
    })
}
