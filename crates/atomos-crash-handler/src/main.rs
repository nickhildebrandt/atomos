// SPDX-License-Identifier: Apache-2.0

//! `atomos-crash-handler <process> <thread> <signal> <user> <pidfd>`: what
//! the kernel starts for every crash, `kernel.core_pattern` naming it
//! ([`atomos_crash_handler::PATTERN`]); it says the crash once in the
//! journal and keeps nothing ([`atomos_crash_handler`]).

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_crash_handler::process::Roots;
use atomos_crash_handler::program;
use atomos_crash_handler::told::{KERNEL_LOG, Told};

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(program::started(
        &words,
        &Roots::machine(),
        Told::to(
            Path::new(atomos_journal::SOCKET),
            Path::new(KERNEL_LOG),
            program::NAME,
        ),
        program::relinquished,
        program::DEADLINE,
    ))
}
