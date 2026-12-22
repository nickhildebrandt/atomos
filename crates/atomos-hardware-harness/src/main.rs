// SPDX-License-Identifier: Apache-2.0

//! The hardware test harness's program (decision 0263): one claim asked of
//! the machine it runs on, its record written to standard output as a JSON
//! line and said to the machine's journal. `cargo xtask hardware` copies it
//! to the machine under test for one run; no image carries it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::process::ExitCode;

use atomos_hardware_harness::command::{self, Asked, WRONG};
use atomos_hardware_harness::machine::Machine;
use atomos_hardware_harness::{claims, journal};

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
            let record = claims::run(claim, &machine, &settings);
            ExitCode::from(command::answered(
                &record,
                &mut std::io::stdout().lock(),
                &machine.path(journal::SOCKET),
                &mut std::io::stderr(),
            ))
        }
        Err(error) => {
            eprintln!("atomos-hardware-harness: {}", atomos_error::said(&error));
            ExitCode::from(WRONG)
        }
    }
}
