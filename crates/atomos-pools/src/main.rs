// SPDX-License-Identifier: Apache-2.0

//! `atomos-pools <pool> <disks> <mirrored|single> <internal|external>
//! [<guid>]` and `atomos-pools <pool> <internal|external>`: the check of a pool's members before the machine
//! creates the pool at its first start, the GUID it was created with kept,
//! and that GUID said for its import (Q-370), which the pool's units run. It
//! says `recorded <guid>`, `made <guid>` or `create <vdevs>` on its standard
//! output, or why not at the journal's error level on its standard error,
//! and exits 1 ([`atomos_pools`]).

#![forbid(unsafe_code)]

use atomos_journal::notify::{Systemd, last_words};

#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    let (out, code) = last_words(&mut Systemd::default(), || {
        let until = std::time::Instant::now() + atomos_pools::PATIENCE;
        let mut noticed = atomos_pools::Noticed::default();
        let answered = atomos_pools::answered(
            &arguments,
            &atomos_pools::Machine::this(),
            until,
            &mut noticed,
        );
        atomos_pools::told(&noticed, answered, &mut atomos_journal::Process)
    });
    print!("{out}");
    std::process::exit(code);
}
