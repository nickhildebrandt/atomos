// SPDX-License-Identifier: Apache-2.0

//! A firmware's event log as atomos-attestation reads it (§7: every parser
//! boundary; archreview-r28, R28-3): the crypto-agile log of the TCG PC
//! Client Platform Firmware Profile, which a machine's firmware writes and
//! a verifier is handed by anyone -- the Specification ID event, then every
//! event, each bounded by the bytes it came in. What reads is written again
//! as the very bytes; every event's data that read as a measured variable
//! are written again as theirs; a log that replays holds to the values it
//! yields, or parts from them only by an event's digest; and, held so, PCR 7
//! predicted with nothing changed, or with each policy
//! variable changed to what the log measured of it, is the PCR 7 it
//! replays to. Its seeds are OVMF's log of a start under Secure Boot, cut
//! to its events of PCRs 0, 4 and 7 but KEK's and db's, and a small log of
//! PCR 7's policy built by the crate's writer.

use atomos_attestation::event_log::prediction::{Change, Components, Database};
use atomos_attestation::event_log::{Kind, read, variable};

/// The PCRs the PFP allots the firmware (its table 1).
const ALLOTTED: [u32; 18] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 23];

/// One run: the bytes as a log.
fn exercise(data: &[u8]) {
    let Ok(log) = read(data) else {
        return;
    };
    assert_eq!(log.bytes(), data, "what reads is written as it was read");
    for event in log.events() {
        if let Ok(measured) = variable::read(&event.data) {
            assert_eq!(measured.bytes(), event.data);
        }
    }
    let Ok(pcrs) = log.replay() else {
        return;
    };
    let read: Vec<(u32, [u8; 32])> = ALLOTTED
        .iter()
        .map(|pcr| (*pcr, pcrs.value(*pcr).expect("an allotted PCR")))
        .collect();
    let verified = match log.verify(&read) {
        Ok(verified) => verified,
        Err(disagreement) => {
            assert!(
                matches!(
                    disagreement,
                    atomos_attestation::event_log::replay::Disagreement::Digest { .. }
                ),
                "a log parts from its own values: {disagreement}"
            );
            return;
        }
    };
    assert_eq!(verified.pcrs(), &pcrs, "what verifies is what replays");
    let loaded = verified.loaded().expect("every PCR held");
    assert!(
        loaded
            .iter()
            .all(|loaded| loaded.event < log.events().len())
    );
    let pcr_7 = pcrs.value(7).expect("PCR 7 is the firmware's");
    if let Ok(predicted) = verified.predicted(&[], Components::Unknown) {
        assert_eq!(predicted, pcr_7, "nothing changed predicts what is");
    }
    let unchanged: Vec<Change> = [
        Database::PlatformKey,
        Database::KeyExchangeKeys,
        Database::Allowed,
        Database::Forbidden,
    ]
    .into_iter()
    .filter_map(|database| {
        log.events()
            .iter()
            .filter(|event| event.pcr == 7 && event.kind == Kind::VariableDriverConfiguration)
            .filter_map(|event| variable::read(&event.data).ok())
            .find(|measured| measured.is(database.vendor(), database.word()))
            .map(|measured| Change {
                database,
                content: measured.data,
            })
    })
    .collect();
    for components in [Components::Unknown, Components::Vouched] {
        if let Ok(predicted) = verified.predicted(&unchanged, components) {
            assert_eq!(
                predicted, pcr_7,
                "a variable changed to itself predicts what is"
            );
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
