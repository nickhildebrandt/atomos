// SPDX-License-Identifier: Apache-2.0

//! `atomos-connection-table`: the connection table sized for this
//! machine's memory, and the SYN proxy's thresholds for it, at every start
//! before `systemd-sysctl` applies the one and the ruleset loads the other
//! ([`atomos_connection_table`]). It takes no arguments, says the table on
//! its standard output, or why not at the journal's error level on its
//! standard error, and exits 1.

#![forbid(unsafe_code)]

#[expect(
    clippy::print_stdout,
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let sized = atomos_connection_table::asked(
        &arguments,
        &atomos_connection_table::Places::this(),
        atomos_syscall::system::total_memory,
    );
    let (out, said, code) = atomos_connection_table::told(&sized);
    print!("{out}");
    eprint!("{said}");
    std::process::exit(code);
}
