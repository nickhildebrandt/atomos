// SPDX-License-Identifier: Apache-2.0

//! `atomos-bus`: atomos's own D-Bus broker, the program (decision 0228,
//! roadmap M22.37), started by its launcher, `atomos-bus-launch`, and by
//! nothing else.
//!
//! It is handed its end of the controller at descriptor 3, which
//! `ATOMOS_BUS_CONTROLLER` names, and the journal's stream as standard
//! error, and reads nothing else: it takes the controller first, on its one
//! thread, while a descriptor may still be taken, makes what its
//! confinement refuses later -- its loop's wait, and a copy of the
//! controller's socket for that wait --, confines itself, and serves the
//! bus its launcher tells it ([`atomos_bus::program`]). It takes no word
//! ([`atomos_bus::command_line`]), and answers `--help` and `--version`
//! before it takes its controller.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_bus::command_line::{COMMAND_LINE, UNSTARTED};
use atomos_bus::program;
use atomos_journal::message::bus::BUS_STARTED_WRONGLY;
use atomos_journal::{Journal, Priority};

#[expect(
    clippy::disallowed_methods,
    reason = "its journal lines go to standard error, which the unit that runs it reads: the one place it speaks (CONTRIBUTING.md §6b, §5d rule 27)"
)]
fn main() -> ExitCode {
    // Read first: the reading writes only its answers and opens no
    // descriptor, so the controller is still the one to be taken.
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        return ExitCode::from(status);
    }
    // The one descriptor it is handed, taken before any other is made.
    let Ok(Some(controller)) = atomos_syscall::io::take_inherited(&[program::CONTROLLER_VARIABLE])
        .map(|mut handed| handed.named(program::CONTROLLER_VARIABLE))
    else {
        let journal: &mut dyn Journal = &mut std::io::stderr();
        journal.say(
            Priority::Error,
            &BUS_STARTED_WRONGLY,
            format_args!(
                "atomos-bus is started by its launcher, which hands it its controller at \
                 descriptor {}",
                program::CONTROLLER
            ),
        );
        return ExitCode::from(UNSTARTED.status);
    };
    // What its list of system calls will refuse, made first.
    let prepared = program::Prepared::of(controller);
    let descriptors = program::confine();
    ExitCode::from(program::serve(
        prepared,
        descriptors,
        &mut std::io::stderr(),
    ))
}
