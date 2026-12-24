// SPDX-License-Identifier: Apache-2.0

//! The atomos command line: the words it was given, parsed by its grammar
//! and handed to its run, whose status it exits with
//! (`atomos_cli::program::run`, M3.40).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_cli::command_line::arguments::Cli;
use atomos_output::Output;
use clap::Parser as _;

fn main() -> ExitCode {
    // Under the profile AppArmor lends the sandbox the user namespace under,
    // nothing but the inside of a sandbox, refused before the words are read
    // (REQ-SEC-11).
    let first = std::env::args_os().nth(1);
    atomos_cli::program::refused_unread(first.as_deref()).unwrap_or_else(|| {
        let cli = Cli::parse();
        atomos_cli::program::run(&cli, &Output::new(cli.verbose))
    })
}
