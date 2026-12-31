// SPDX-License-Identifier: Apache-2.0

//! `atomos-pools <act> <pool> ...`: what a pool's root units ask -- its
//! creation at the machine's first start, its import, the room its
//! datasets keep, its keys, its scrub, its trim, the check of its health
//! and of its room, a backup hub's shares -- and the claims' checks of its
//! room kept and its properties ([`atomos_pools_model::acts`]) -- done through ZFS's own
//! libraries (`src/acted`), each line said at its priority in the journal
//! as it is said; it exits 1 where the act failed. `atomos-pools recorded <pool>
//! <internal|external>`: the GUID kept and the members' devices, as a
//! claim asks it, on its standard output ([`atomos_pools_model::answered`]),
//! or why not at the journal's error level, and 1. And before any pool, each
//! by a unit of its own: `atomos-pools arc`, the ARC's most written to
//! OpenZFS ([`atomos_pools_model::arc`]), and `atomos-pools hostid`, the
//! machine's host ID written to `/etc/hostid`
//! ([`atomos_pools_model::hostid`](mod@atomos_pools_model::hostid)).
//!
//! What the program decides is `atomos-pools-model`'s, which links no ZFS,
//! so that the build and the installer, which link it, link none either;
//! this crate holds the calls.

#![forbid(unsafe_code)]

mod acted;
mod journal;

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
    if let Some(act) = atomos_pools_model::acts::Act::of(&arguments) {
        // Each line in the journal as it is said: the journal has it before
        // what it announces is done, and keeps it where a stop's timeout
        // kills the act.
        let told = last_words(&mut Systemd::default(), || {
            let heard = atomos_pools_model::acts::Told::to(Box::new(atomos_journal::Process));
            acted::acted(&act, &atomos_pools_model::Machine::this(), heard)
        });
        std::process::exit(i32::from(told.failed()));
    }
    let (out, code) = last_words(&mut Systemd::default(), || {
        let answered =
            atomos_pools_model::answered(&arguments, &atomos_pools_model::Machine::this());
        atomos_pools_model::acts::told(answered, &mut atomos_journal::Process)
    });
    print!("{out}");
    std::process::exit(code);
}
