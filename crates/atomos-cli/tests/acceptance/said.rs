// SPDX-License-Identifier: Apache-2.0

//! What a machine said, as the slots' and the boot checks' tests read it:
//! a wait for a line, one start's console and transcript, its updater's
//! entries on the console, and the claims its daemon held, as its
//! transcript holds them (docs/boot/testd.md, "Its transcript").

use std::time::Duration;

use atomos_testkit::qemu::{Machine, Said, Transcript};

use super::booted::{reported, tail};

/// What `machine` said once it said `marker`, within `patience` -- a
/// marker of its daemon's, which begins with `TESTD `, in the daemon's
/// transcript, any other on its console ([`Said::holds_all`]): that it did
/// is asserted. Its console in its words ([`Said::plain`]), beside the
/// transcript.
pub(crate) fn until_said(machine: &Machine, marker: &str, patience: Duration) -> Said {
    let said = machine
        .waiting_for(&format!("{marker:?}"), patience, |said| {
            said.holds_all(&[marker])
        })
        .plain();
    assert!(
        said.holds_all(&[marker]),
        "never said {marker:?}:\n{}",
        tail(&said)
    );
    said
}

/// What the machine said in `said` on one start: its console after the last
/// time it said `marker` ([`after_the_last`]), which every start says, and
/// its daemon's transcript from `from` on ([`Transcript::since`]).
pub(crate) fn of_the_start(said: &Said, marker: &str, from: usize) -> Said {
    Said::new(
        after_the_last(said, marker).to_owned(),
        said.transcript().since(from),
    )
}

/// How many times the console says a version tester pushed was written.
pub(crate) fn writes_said(said: &str) -> usize {
    entries(said, "update-written")
        .filter(|entry| entry.contains("tester"))
        .count()
}

/// The lines of `said` -- what a machine's console said -- that are entries
/// of the catalogue's message named `message`: journald forwards an entry
/// of a program that keeps its stream, as the updater does, as
/// `atomos-update[<pid>]: [<message>] <text>`. The updater's entries are
/// found by their message, never by their prose (decision 0256).
pub(crate) fn entries<'a>(said: &'a str, message: &str) -> impl Iterator<Item = &'a str> {
    let marker = format!("[{message}] ");
    said.lines().filter(move |line| line.contains(&marker))
}

/// Whether `said` holds an entry of the message named `message` that
/// names each of `data` -- a version, a signer -- as [`entries`] finds it.
pub(crate) fn has_entry(said: &str, message: &str, data: &[&str]) -> bool {
    entries(said, message).any(|entry| data.iter().all(|datum| entry.contains(datum)))
}

/// The updater's claims held, as the machine's daemon reports them in what
/// it `said`, as its transcript holds it -- its
/// writer's confinement, that the writer reaches no manager and may ask the
/// time service whether the clock is set, the receiver's confinement, as
/// its unit says it and as its sandbox finds it, that the sockets it hands
/// a connection on to are its alone, and that it listens on the interface
/// of the network its file names alone -- and each of `claims` besides.
pub(crate) fn held_with_the_updater(said: &impl AsRef<Transcript>, claims: &[&str]) {
    held(
        said,
        &[
            "updates:writer",
            "updates:writer_unreached",
            "updates:writer_alone",
            "updates:writer_dev_read_only",
            "updates:writer_clock",
            "updates:receiver",
            "updates:receiver_powerless",
            "updates:receiver_unnetworked",
            "updates:receiver_unix_alone",
            "updates:receiver_sees_its_sockets",
            "updates:receive_reached",
            "image:receiver_only_on_named_networks",
            "updates:units",
            // The ledger's anchor read from the indices atomos Setup
            // defined, each held to its Name (decision 0094).
            "updates:anchor_indices",
            // The hardware the machine has, recorded at every start for
            // the writer, which holds each version to it (decision 0099).
            "updates:hardware",
            "updates:hardware_secure_boot",
            "updates:hardware_disks",
            "updates:hardware_memory",
            "updates:hardware_confined",
        ],
    );
    held(said, claims);
}

/// Each of `claims` held, as the machine's daemon reports it in what it
/// `said`, as its transcript holds it.
pub(crate) fn held(said: &impl AsRef<Transcript>, claims: &[&str]) {
    let said = said.as_ref();
    for claim in claims {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} did not hold:\n{}",
            tail(said)
        );
    }
}

/// What a machine's console said after the last time it said `marker`: what
/// one boot said on it, of a machine started more than once. Never its
/// daemon's lines, which its transcript holds: those of one start are the
/// transcript from a length it had before that start
/// ([`Transcript::since`]).
pub(crate) fn after_the_last<'a>(said: &'a str, marker: &str) -> &'a str {
    said.rfind(marker).map_or("", |at| &said[at..])
}

/// What a machine held back from its updates fails, told to its daemon so
/// that it is not waited for: `updates:unheld` asks the one judgement,
/// which says the state the scenario makes -- a version below its floor or
/// its record, one out of tries, a pin, an older version chosen at the
/// menu (decision 0067 as amended 2026-12-30). Told only: each scenario
/// asserts what it says of the state itself.
pub(crate) const HELD: &[&str] = &["updates:unheld"];

/// `failing`, and [`HELD`] beside it: what a scenario of a version held
/// back tells its machine's daemon.
pub(crate) fn told_held<'a>(failing: &[&'a str]) -> Vec<&'a str> {
    failing.iter().chain(HELD).copied().collect()
}
