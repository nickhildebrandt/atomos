// SPDX-License-Identifier: Apache-2.0

//! The firmware's event log, the TCG PC Client profile's crypto-agile log,
//! as the hardware test harness reads it from
//! `/sys/kernel/security/tpm0/binary_bios_measurements` for the claim
//! `boot-authority` (§7: every parser boundary; decision 0263) -- what the
//! firmware wrote, and anybody root on the machine could replace. Whatever
//! the bytes, the reading ends in a log or in a message, never in a panic
//! and never in memory set aside by a size the bytes do not hold: what
//! reads holds no more data than the input; every PCR replays or is
//! unanswered; and each event's data reads as a variable -- its GUID, its
//! two lengths, its name and its data, and nothing more -- or is refused.

use std::convert::Infallible;

use atomos_cryptography::digest::sha256;
use atomos_image::event_log::{Variable, read};

/// One run: the log, PCR 0 and PCR 7 replayed, and each event's data as a
/// variable.
fn exercise(data: &[u8]) {
    let Ok(log) = read(data) else {
        return;
    };
    let total: usize = log.events.iter().map(|event| event.data.len()).sum();
    assert!(total <= data.len(), "events hold more data than the log");
    let digest = |bytes: &[u8]| Ok::<_, Infallible>(sha256(bytes));
    let _ = log.replayed(0, digest);
    let _ = log.replayed(7, digest);
    for event in &log.events {
        if let Ok(variable) = Variable::read(&event.data) {
            let name = 2 * variable.name.encode_utf16().count();
            assert!(
                32 + name + variable.data.len() == event.data.len(),
                "a variable is not its GUID, two lengths, its name and its data"
            );
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_event_log: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
