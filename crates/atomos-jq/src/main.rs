// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `jq`: the process's standard streams, its environment and whether its
//! output is a terminal handed to the command, whose whole run is the
//! library's ([`atomos_jq::run`]).

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::IsTerminal as _;
use std::process::ExitCode;

#[expect(
    clippy::disallowed_methods,
    reason = "jq's results are data on its standard output and its errors lines on its standard error, the streams the script that runs it reads -- a channel's own streams, no display of what a tool does (CONTRIBUTING.md §6b); written as bytes, never through atomos-output's display"
)]
fn main() -> ExitCode {
    let words: Vec<OsString> = std::env::args_os().skip(1).collect();
    let environment: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let run = move || {
        let output = std::io::stdout();
        let terminal = output.is_terminal();
        let mut context = atomos_jq::Context {
            input: &mut std::io::stdin().lock(),
            output: &mut std::io::BufWriter::new(output.lock()),
            error: &mut std::io::stderr().lock(),
            terminal,
            environment: &environment,
        };
        atomos_jq::run(&words, &mut context)
    };
    // The run takes a thread of atomos_jq::STACK, which a filter nested to
    // the reader's bound fits in every build.
    ExitCode::from(atomos_jq::on_a_thread(
        atomos_jq::STACK,
        run,
        &mut std::io::stderr(),
    ))
}
