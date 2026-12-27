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

fn main() -> ExitCode {
    // Under the profile AppArmor lends the sandbox the user namespace under,
    // nothing but the inside of a sandbox, refused before the words are read
    // (REQ-SEC-11).
    let first = std::env::args_os().nth(1);
    atomos_cli::program::refused_unread(first.as_deref()).unwrap_or_else(|| {
        let cli = parsed();
        // The display's indicator thread is started with the terminal's
        // signals blocked, so that a secret's prompt waiting on them is the
        // one that takes them (atomos-tui's "The terminal put back").
        atomos_cli::program::started(&cli, atomos_tui::apart(|| Output::new(cli.verbose)))
    })
}
