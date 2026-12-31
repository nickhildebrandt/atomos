// SPDX-License-Identifier: Apache-2.0

//! `atomos-firewall`: the kernel owner of the packet filter, started by
//! systemd with its socket and the owner's socket it kept
//! ([`atomos_firewall::program`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_firewall::program::{self, Places, Store};
use atomos_journal::Priority;
use atomos_journal::message::firewall::FIREWALL_NOT_SERVING;
use atomos_journal::notify::{Systemd, inherited};
use atomos_syscall_process::process::Signal;

fn main() -> ExitCode {
    // What systemd handed, first, on the process's one thread, before any
    // library runs (`take_inherited`): the owner's socket it kept and the
    // socket of de.ts13.atomos.Firewall. Their names read first: the take
    // removes them, a refused one too.
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let taken = atomos_syscall::io::take_inherited(&[]).map(|mut taken| taken.listening());
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let mut process = atomos_journal::Process;
    let journal: &mut dyn atomos_journal::Journal = &mut process;
    if !arguments.is_empty() {
        journal.say(
            Priority::Error,
            &FIREWALL_NOT_SERVING,
            format!(
                "it takes no argument but --version, and was given {}",
                arguments.join(" ")
            ),
        );
        return ExitCode::from(2);
    }
    ExitCode::from(program::serve(
        Places::of_the_unit(std::env::var_os("CONFIGURATION_DIRECTORY")),
        inherited(taken, names.as_deref()),
        &Store {
            socket: std::env::var("NOTIFY_SOCKET").ok(),
        },
        &mut Systemd::of_the_process(),
        journal,
        &[Signal::TERM, Signal::INT],
    ))
}
