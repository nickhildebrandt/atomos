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
    atomos_cli::command_line::command()
        .try_get_matches()
        .and_then(|mut matches| Cli::from_arg_matches_mut(&mut matches))
        .unwrap_or_else(|error| error.exit())
}

/// The process's one display is made here, at the program's entry
/// (CONTRIBUTING §6b): for a refusal before the words are read, or, once
/// they are, as verbose as they ask.
#[expect(
    clippy::disallowed_methods,
    reason = "the program's entry makes the process's one display (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
fn main() -> ExitCode {
    // Under the profile AppArmor lends the sandbox the user namespace under,
    // nothing but the inside of a sandbox, refused before the words are read
    // (REQ-SEC-11).
    let first = std::env::args_os().nth(1);
    atomos_cli::program::refused_unread(first.as_deref(), || Output::new(false)).unwrap_or_else(
        || {
            let cli = parsed();
            atomos_cli::program::run(&cli, &Output::new(cli.verbose))
        },
    )
}
