// SPDX-License-Identifier: Apache-2.0

//! `atomos-disk-self-test short|extended`: the self-test of each disk
//! atomos holds whole, and of no other, which its timers run on their
//! schedule (roadmap M7.92); what it did said in the journal, and 1 where a
//! disk said its last self-test failed ([`atomos_disk_self_test`]). Its
//! command line is read by its tree
//! ([`atomos_disk_self_test::command_line`]), which answers `--help` and
//! `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_arguments::USAGE;
use atomos_disk_self_test::command_line::{self, COMMAND_LINE};
use atomos_disk_self_test::{self as self_test, Commands};

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    // The tree reads one kind, or refuses the command line above.
    let Some(kind) = command_line::kind(&invocation) else {
        return ExitCode::from(USAGE.status);
    };
    let places = atomos_pool_members::Places::this();
    ExitCode::from(self_test::run(
        kind,
        &|| atomos_pool_members::held::found(&places),
        &mut |held| {
            self_test::opened(&places.dev, held).map(|disk| Box::new(disk) as Box<dyn Commands>)
        },
        &mut atomos_journal::Process,
    ))
}
