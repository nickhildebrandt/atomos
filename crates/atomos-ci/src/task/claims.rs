// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask claims ...` handed to the program of its own that reads the
//! claims of a run's machine tests, `atomos-claims` (decision 0200, amended
//! 2026-12-30): the build program links no C library but OpenSSL.

use std::process::ExitCode;

use atomos_output::Output;

use super::Error;
use crate::process::Program;

/// `cargo xtask claims ...`: the claims a run's machine tests judged, by
/// the program of their own that reads them (`atomos-claims`), built and
/// started here with `arguments`, its status the task's. Apart, since the
/// records keep each transcript gzip-compressed, read through Debian's
/// zlib: the build program links no C library but OpenSSL (decision 0200),
/// and builds the program only where a run's records are read.
pub(super) fn claims(arguments: &[String], output: &Output) -> ExitCode {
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
