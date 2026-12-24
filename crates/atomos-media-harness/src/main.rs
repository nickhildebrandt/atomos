// SPDX-License-Identifier: Apache-2.0

//! The media program of the hardware test harness (decision 0263, amended
//! 2026-12-24): one claim asked of the machine it runs on, its record
//! written to standard output as a JSON line and said to the machine's
//! journal, as the harness answers. `cargo xtask hardware run --program`
//! copies it to the machine under test for one run; no image carries it.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_hardware_harness::command::{WRONG, answered};
use atomos_hardware_harness::journal;
use atomos_hardware_harness::machine::Machine;
use atomos_media_harness::claims;
use atomos_media_harness::command::{self, Asked};

/// Where the claims' scratch files go on `machine`: a directory of the
/// run's own beside the program, in the harness's directory under `/run`
/// (decision 0263: root's, a memory file system a reboot empties), made
/// for the run and removed after it.
fn scratch(machine: &Machine) -> std::path::PathBuf {
    machine
        .path(atomos_hardware_harness::capture::DIRECTORY)
        .join(format!("media-{}", std::process::id()))
}

#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "the harness's programs answer the unit and the controller that started them: a JSON line on standard output, a word on standard error, never a person (decision 0263, CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&arguments) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return ExitCode::SUCCESS;
    }
    match command::read(&arguments) {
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
            let scratch = scratch(&machine);
            let record = match std::fs::create_dir_all(&scratch) {
                Ok(()) => claims::run(
                    claim,
                    &claims::Bench {
                        machine: &machine,
                        table: &atomos_media_harness::encoders::TABLE,
                        scratch: &scratch,
                    },
                    &settings,
                    atomos_media_harness::graph::started(),
                ),
                Err(error) => claims::record(
                    claim,
                    atomos_hardware_harness::record::Verdict::Invalid,
                    Vec::new(),
                    vec![format!(
                        "the scratch directory {} was not made: {}",
                        scratch.display(),
                        atomos_error::said(&error)
                    )],
                ),
            };
            let _ = std::fs::remove_dir_all(&scratch);
            ExitCode::from(answered(
                &record,
                &mut std::io::stdout().lock(),
                &machine.path(journal::SOCKET),
                &mut std::io::stderr(),
            ))
        }
        Err(error) => {
            eprintln!("atomos-media-harness: {}", atomos_error::said(&error));
            ExitCode::from(WRONG)
        }
    }
}
