// SPDX-License-Identifier: Apache-2.0

//! `atomos-firewall`: the kernel owner of the packet filter, started by
//! systemd with its socket and the owner's socket it kept
//! ([`atomos_firewall::program`]).

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_firewall::command_line::COMMAND_LINE;
use atomos_firewall::program::{self, Places, Store};
use atomos_journal::notify::{Systemd, inherited};
use atomos_syscall_process::process::Signal;

fn main() -> ExitCode {
    // What systemd handed, first, on the process's one thread, before any
    // library runs (`take_inherited`): the owner's socket it kept and the
    // socket of de.ts13.atomos.Firewall. Their names read first: the take
    // removes them, a refused one too.
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let taken = atomos_syscall::io::take_inherited(&[]).map(|mut taken| taken.listening());
    // Its words read by its tree: `--help` and `--version` answered, any
    // other word refused in the journal with the usage status.
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked_with_refusals(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::command_line_refusals(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        return ExitCode::from(status);
    }
    let mut process = atomos_journal::Process;
    let journal: &mut dyn atomos_journal::Journal = &mut process;
    ExitCode::from(program::serve(
        Places::of_the_unit(
            std::env::var_os("CONFIGURATION_DIRECTORY"),
            std::env::var_os("CREDENTIALS_DIRECTORY"),
        ),
        inherited(taken, names.as_deref()),
        &Store {
            socket: std::env::var("NOTIFY_SOCKET").ok(),
        },
        &mut Systemd::of_the_process(),
        journal,
        &[Signal::TERM, Signal::INT],
    ))
}
