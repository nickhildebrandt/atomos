// SPDX-License-Identifier: Apache-2.0

//! `atomos-crash-handler <process> <thread> <signal> <user> <pidfd> <own
//! user> <own group>`: what the kernel starts for every crash,
//! `kernel.core_pattern` naming it ([`atomos_crash_handler::PATTERN`]); it
//! says the crash once in the journal and keeps nothing
//! ([`atomos_crash_handler`]).
//!
//! `atomos-crash-handler reading` is its reading helper, which the handler
//! starts and nothing else: it takes its descriptors, confines itself
//! before it reads a byte, parses what it is handed and answers
//! ([`atomos_crash_handler::reading`]).

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_crash_handler::process::Roots;
use atomos_crash_handler::program;
use atomos_crash_handler::reading::{self, Reader};
use atomos_crash_handler::told::{KERNEL_LOG, Told};

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if words.first().is_some_and(|word| word == reading::ARGUMENT) {
        let mut given = reading::given();
        reading::confine();
        reading::work(&mut given);
        // Its work ended, and it said why: a confined helper does not end
        // by itself (decision 0139) -- its end is a call off its list, and
        // its filter ends it there, a process no handler is handed.
        std::process::exit(0);
    }
    ExitCode::from(program::started(
        &words,
        &Roots::machine(),
        Told::to(
            Path::new(atomos_journal::SOCKET),
            Path::new(KERNEL_LOG),
            program::NAME,
        ),
        program::relinquished,
        &Reader::machine(),
        program::DEADLINE,
    ))
}
