// SPDX-License-Identifier: Apache-2.0

//! `atomos-connection-table`: the connection table sized for this
//! machine's memory, and the SYN proxy's thresholds for it, at every start
//! before `systemd-sysctl` applies the one and the ruleset loads the other
//! ([`atomos_connection_table`]). It takes no word of its own
//! ([`atomos_connection_table::command_line`]), answers `--help` and
//! `--version`, and refuses any other word with 2; it says the table on
//! its standard output, or why not at the journal's error level, and exits
//! 1.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_connection_table::command_line::COMMAND_LINE;

#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        std::process::exit(i32::from(status));
    }
    let sized = atomos_connection_table::asked(
        &atomos_connection_table::Places::this(),
        atomos_syscall::system::total_memory,
    );
    let (out, code) = atomos_connection_table::told(&sized, &mut atomos_journal::Process);
    print!("{out}");
    std::process::exit(code);
}
