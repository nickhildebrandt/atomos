// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`: the time service (decision 0207), its role named by its
//! first argument, as each of its units runs it ([`atomos_time::program`]).

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_time::hypervisor::{self, Device};
use atomos_time::kernel::{self, Clock};
use atomos_time::program::{self, Context};

/// How it is called.
const USAGE: &str = "usage: atomos-time synchronise | steer | wait SECONDS | status | check [FILE]";

#[expect(
    clippy::disallowed_methods,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version, its status, its usage and its journal lines -- never a person (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&words) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    let context = Context::of_the_machine();
    let journal = &mut std::io::stderr();
    match words
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check"] => program::check(&context.configuration, &context.suffixes, journal),
        ["check", file] => program::check(Path::new(file), &context.suffixes, journal),
        ["status"] => program::status(&context, &mut std::io::stdout(), journal),
        ["wait", seconds] => match seconds.parse() {
            Ok(seconds) => program::wait(
                Duration::from_secs(seconds),
                &mut kernel::synchronisation,
                journal,
            ),
            Err(_) => usage(),
        },
        // systemd's socket, handed as the standard input.
        ["steer"] => program::steer_handed(
            &context,
            std::io::stdin().as_fd().try_clone_to_owned(),
            Clock,
            journal,
        ),
        ["synchronise"] => atomos_time::synchronise::synchronise(
            &context,
            atomos_cryptography::tls::NtsClient::machine(),
            &mut Device::at(Path::new(hypervisor::DEVICE)),
            journal,
            &mut || true,
        ),
        _ => usage(),
    }
}

/// The usage, said, and the exit code of a call that is not one.
#[expect(
    clippy::print_stderr,
    reason = "the usage goes to standard error, which the unit that runs the program reads (CONTRIBUTING.md §6b)"
)]
fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
