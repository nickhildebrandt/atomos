// SPDX-License-Identifier: Apache-2.0

//! The hardware test harness's program (decision 0263): one claim asked of
//! the machine it runs on, its record written to standard output as a JSON
//! line and said to the machine's journal. `cargo xtask hardware` copies it
//! to the machine under test for one run; no image carries it.

#![forbid(unsafe_code)]

use std::io::Read as _;
use std::process::ExitCode;

use atomos_hardware_harness::command::{self, Asked, Listening, WRONG};
use atomos_hardware_harness::machine::Machine;
use atomos_hardware_harness::{capture, claims};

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
        Ok(Asked::Tone {
            listening,
            wake,
            root,
        }) => {
            let machine = root.map_or_else(Machine::this, Machine::under);
            let record = match listening {
                Listening::Unheard(why) => claims::tone::unheard(&why),
                Listening::Recorded { sink, volume } => {
                    let mut heard = Vec::new();
                    if let Err(error) = std::io::stdin().lock().read_to_end(&mut heard) {
                        eprintln!(
                            "atomos-hardware-harness: the monitor's samples were not read: {}",
                            atomos_error::said(&error)
                        );
                        return ExitCode::from(74);
                    }
                    let listened = claims::tone::Listened {
                        sink,
                        volume,
                        samples: claims::tone::little_endian(&heard),
                    };
                    claims::tone::run(&machine, &listened)
                }
            };
            // The held `suspend` takes the record over after it is let go,
            // so that the machine's journal and the trend say the same.
            if let Some(wake) = wake
                && let Err(error) =
                    machine.write(&claims::tone::handed(wake), &format!("{}\n", record.line()))
            {
                eprintln!(
                    "atomos-hardware-harness: the listening was not handed over: {}",
                    atomos_error::said(&error)
                );
                return ExitCode::from(74);
            }
            answer(&record, &machine)
        }
        Err(error) => {
            eprintln!("atomos-hardware-harness: {}", atomos_error::said(&error));
            ExitCode::from(WRONG)
        }
    }
}
