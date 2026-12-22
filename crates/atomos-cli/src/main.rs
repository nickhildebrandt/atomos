// SPDX-License-Identifier: Apache-2.0

//! The atomos command line: the words it was given, parsed by its grammar
//! and handed to its run, whose status it exits with
//! (`atomos_cli::program::run`, M3.40).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

use atomos_cli::command_line::arguments::Cli;
use atomos_output::Output;
use clap::Parser as _;

fn main() -> ExitCode {
    let cli = Cli::parse();
    atomos_cli::program::run(&cli, &Output::new(cli.verbose))
}
