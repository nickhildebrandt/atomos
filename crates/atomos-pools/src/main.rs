// SPDX-License-Identifier: Apache-2.0

//! `atomos-pools <pool> <disks> <mirrored|single> <internal|external>
//! [<guid>]` and `atomos-pools <pool> <internal|external>`: the check of a pool's members before the machine
//! creates the pool at its first start, the GUID it was created with kept,
//! and that GUID said for its import (Q-370), which the pool's units run. It
//! says `recorded <guid>`, `made <guid>` or `create <vdevs>` on its standard
//! output, or why not at the journal's error level on its standard error,
//! and exits 1 ([`atomos_pools`]). And before any pool, each by a unit of its
//! own: `atomos-pools arc`, the ARC's most written to OpenZFS
//! ([`atomos_pools::arc`]), and `atomos-pools hostid`, the machine's host ID
//! written to `/etc/hostid` ([`atomos_pools::hostid`]).

#![forbid(unsafe_code)]

#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() {
    // It ends when its work is done, often right after its last line:
    // journald learns a datagram's unit from its sender's /proc, which an
    // ended process no longer has, and a stream's as it is opened (decision
    // 0256).
    let _ = atomos_journal::keep_the_stream();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let until = std::time::Instant::now() + atomos_pools::PATIENCE;
    let mut noticed = atomos_pools::Noticed::default();
    let answered = atomos_pools::answered(
        &arguments,
        &atomos_pools::Machine::this(),
        until,
        &mut noticed,
    );
    let (out, code) = atomos_pools::told(&noticed, answered, &mut atomos_journal::Process);
    print!("{out}");
    std::process::exit(code);
}
