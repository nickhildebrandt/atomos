// SPDX-License-Identifier: Apache-2.0

//! `atomos-holder`: the node agent of the volumes atomos replicates
//! (decision 0127), its role named by its first argument, as each of its
//! units runs it ([`atomos_holder::program`]).

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_holder::program;
use atomos_journal::Priority;

/// How it is called.
const USAGE: &str = "usage: atomos-holder hold SERVER | fence PODS-SLICE | stop";

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = &mut |priority: Priority, text: &str| atomos_journal::say(priority, text);
    match words
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["hold", server] => program::hold_main(
            server,
            atomos_secret::credential::directory().as_deref(),
            journal,
        ),
        // systemd's socket, handed as the standard input.
        ["fence", pods] => program::fence_main(
            Path::new(program::FENCE_SOCKET),
            Path::new(pods),
            std::io::stdin().as_fd(),
            journal,
        ),
        ["stop"] => program::stop(
            Path::new(program::GUARDED),
            &mut program::FenceSocket::new(Path::new(program::FENCE_SOCKET), program::ASKED_WITHIN),
            program::boot_clock()
                .uptime()
                .saturating_add(program::TIMING.holder_margin),
            journal,
        ),
        _ => usage(),
    }
}

/// The usage, said, and the exit code of a call that is not one.
#[expect(
    clippy::print_stderr,
    reason = "the usage goes to standard error, which the unit that runs the program reads (CONTRIBUTING.md §6b)"
)]
fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
