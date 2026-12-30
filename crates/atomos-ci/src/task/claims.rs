// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask __claims counted`, read by the tree and handed to the
//! program of its own that reads the claims of a run's machine tests,
//! `atomos-claims` (decision 0200, amended 2026-12-30): the build program
//! links no C library but OpenSSL.

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_arguments::{Argument, Arity, Command, Invocation, Kind, Operand};
use atomos_output::Output;

use super::{Error, Misread, grammar, operand};
use crate::process::Program;

/// `__claims counted`: the claims a run's machine tests judged, counted.
pub(crate) static COUNTED: Command = Command {
    operands: &[
        Operand::new(
            Argument::new("RECORDS", Kind::Path),
            Arity::One,
            "the run's directory of QEMU tests' records",
        ),
        Operand::new(
            Argument::new("RAN", Kind::Number).read_as::<usize>(),
            Arity::One,
            "the number of acceptance test targets the stage ran",
        ),
    ],
    exits: grammar::TASK_EXITS,
    ..Command::named(
        "counted",
        "Count the claims a run's machine tests judged, by kind",
    )
};

/// `__claims`: the effect stage's count of its claims, which the stage
/// starts and no person types (CLI-006).
pub(crate) static NOUN: Command = Command {
    shown: false,
    commands: &[&COUNTED],
    ..Command::named("__claims", "The claims a run's machine tests judged")
};

/// `cargo xtask __claims counted RECORDS RAN`, read by the tree: the same
/// words handed to `atomos-claims` ([`claims`]).
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(super) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let records: PathBuf = operand(invocation, 0)?;
    let ran: usize = operand(invocation, 1)?;
    Ok(claims(
        &[
            "counted".to_owned(),
            records.display().to_string(),
            ran.to_string(),
        ],
        output,
    ))
}

/// `cargo xtask __claims counted`: the claims a run's machine tests judged, by
/// the program of their own that reads them (`atomos-claims`), built and
/// started here with `arguments`, its status the task's. Apart, since the
/// records keep each transcript gzip-compressed, read through Debian's
/// zlib: the build program links no C library but OpenSSL (decision 0200),
/// and builds the program only where a run's records are read.
fn claims(arguments: &[String], output: &Output) -> ExitCode {
    let started = std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| crate::repository::root(&here).map_err(Error::from))
        .and_then(|root| {
            Program::cargo()
                .args([
                    "run",
                    "--quiet",
                    "--locked",
                    "--package",
                    "atomos-claims",
                    "--",
                ])
                .args(arguments)
                .current_dir(&root)
                .run_in_place()
                .map_err(Error::from)
        });
    match started {
        Ok(exit) => ExitCode::from(u8::try_from(exit.status()).unwrap_or(u8::MAX)),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}
