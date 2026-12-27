// SPDX-License-Identifier: Apache-2.0

//! The hardware test harness's program (decision 0263): one claim asked of
//! the machine it runs on, its record written to standard output as a JSON
//! line and said to the machine's journal. `cargo xtask hardware` copies it
//! to the machine under test for one run; no image carries it.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_hardware_harness::command::{self, Asked, WRONG};
use atomos_hardware_harness::machine::Machine;
use atomos_hardware_harness::{capture, claims, launch};

/// `record` said to `machine`'s journal and written out: the status the
/// program ends with.
#[expect(
    clippy::disallowed_methods,
    reason = "the harness answers the unit and the controller that started it: a JSON line on standard output, a word on standard error, never a person (decision 0263, CONTRIBUTING.md §6b)"
)]
fn answer(record: &atomos_hardware_harness::record::Record, machine: &Machine) -> ExitCode {
    ExitCode::from(command::answered(
        record,
        &mut std::io::stdout().lock(),
        &machine.path(atomos_journal::SOCKET),
        &mut std::io::stderr(),
    ))
}

/// The person's side: the app `identifier` asked on her session bus, as
/// the program's environment names it, `Activate` without `uris` and
/// `Open` with them; what went wrong said to `errors`. Its status.
fn opened(identifier: &str, uris: &[String], errors: &mut impl std::io::Write) -> u8 {
    let outcome = launch::session_bus(|name| std::env::var(name).ok())
        .and_then(|address| launch::asked(&address, identifier, uris));
    launch::answered(outcome, errors)
}

#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    reason = "the harness answers the unit and the controller that started it: a JSON line on standard output, a word on standard error, never a person (decision 0263, CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    match command::read(&arguments) {
        Ok(Asked::Script { settings }) => ExitCode::from(command::scripted(
            &settings,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr(),
        )),
        Ok(Asked::List) => ExitCode::from(command::listed(
            &mut std::io::stdout().lock(),
            &mut std::io::stderr(),
        )),
        Ok(Asked::Claim {
            claim,
            settings,
            root,
        }) => {
            let machine = root.map_or_else(Machine::this, Machine::under);
            answer(&claims::run(claim, &machine, &settings), &machine)
        }
        Ok(Asked::Capture {
            topic,
            settings,
            root,
        }) => {
            let machine = root.map_or_else(Machine::this, Machine::under);
            answer(&capture::run(topic, &machine, &settings), &machine)
        }
        Ok(Asked::Activate { identifier }) => {
            ExitCode::from(opened(&identifier, &[], &mut std::io::stderr()))
        }
        Ok(Asked::Open { identifier, uris }) => {
            ExitCode::from(opened(&identifier, &uris, &mut std::io::stderr()))
        }
        Ok(Asked::Launch { identifier, uris }) => {
            let outcome = launch::launched(&Machine::this(), &identifier, &uris);
            ExitCode::from(match outcome {
                Ok(status) => status,
                Err(error) => launch::answered(Err(error), &mut std::io::stderr()),
            })
        }
        Err(error) => {
            eprintln!("atomos-hardware-harness: {}", atomos_error::said(&error));
            ExitCode::from(WRONG)
        }
    }
}
