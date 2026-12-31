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
//! replays to. No type is believed beyond what its digest binds: every
//! event of PCRs 2 and 4 but a separator of 0 or all ones and an action of
//! text is a component loaded, and a prediction is made only where PCR 7
//! holds no other types than a variable's, an authority's and those two,
//! and one measurement of `SecureBoot`. Its seeds are OVMF's log of a
//! start under Secure Boot, cut to its events of PCRs 0, 4 and 7 but KEK's
//! and db's, a small log of PCR 7's policy built by the crate's writer,
//! and three forged from it whose types lie: `SecureBoot` relabelled, an
//! action relabelled an authority, the option ROM's driver relabelled;
//! and the policy's log after a Startup Locality event of locality 3, as a
//! PC's firmware -- the test laptop's -- begins its log. An event of any
//! type is kept.
//!
//! Checksums: the SHA-256 digest an event of a variable, an authority, an
//! action or a separator records of its own data, which `Log::verify`
//! holds before a prediction is made -- recomputed by `recomputed`, which
//! writes a log that reads again with each such digest taken anew over its
//! event's data, so that the verifier and the prediction are reached past
//! them.

use atomos_attestation::event_log::prediction::{Change, Components, Database};
use atomos_attestation::event_log::{Event, Kind, Log, read, variable};
use atomos_cryptography::digest::{Standard, standard};
use atomos_image::pcr::SHA256_BANK;
use atomos_image::signature_list::GLOBAL_VARIABLE;

/// The PCRs the PFP allots the firmware (its table 1).
const ALLOTTED: [u32; 18] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 23];

/// Whether the digest of `event`, a separator of 0 or all ones or an
/// action of text, binds what it is.
fn inert(event: &Event) -> bool {
    match event.kind {
        Kind::Separator => matches!(&event.data[..], [0, 0, 0, 0] | [0xff, 0xff, 0xff, 0xff]),
        Kind::EfiAction => event.data.iter().all(|byte| (0x20..=0x7e).contains(byte)),
        _ => false,
    }
}

/// Whether a prediction may be made of `events` at all: every event of
/// PCR 7 a variable, an authority or [`inert`], and `SecureBoot` measured
/// once, as 0, 1 or no bytes.
fn predictable(events: &[Event]) -> bool {
    let of_pcr_7 = || events.iter().filter(|event| event.pcr == 7);
    let believed = of_pcr_7().all(|event| {
        matches!(
            event.kind,
            Kind::NoAction | Kind::VariableDriverConfiguration | Kind::VariableAuthority
        ) || inert(event)
    });
    let secure_boot: Vec<Vec<u8>> = of_pcr_7()
        .filter(|event| event.kind == Kind::VariableDriverConfiguration)
        .filter_map(|event| variable::read(&event.data).ok())
        .filter(|held| held.is(GLOBAL_VARIABLE, "SecureBoot"))
        .map(|held| held.data)
        .collect();
    believed && matches!(&secure_boot[..], [value] if matches!(&value[..], [] | [0] | [1]))
}

/// The log `data` reads as, written again with the SHA-256 digest of each
/// event that measures its own data -- a variable, an authority, an action
/// or a separator -- taken anew over it; none where it does not read.
fn recomputed(data: &[u8]) -> Option<Vec<u8>> {
    let log = read(data).ok()?;
    let mut written = Log::new(log.specification().clone()).ok()?;
    for event in log.events() {
        let mut event = event.clone();
        if matches!(
            event.kind,
            Kind::VariableDriverConfiguration
                | Kind::VariableAuthority
                | Kind::EfiAction
                | Kind::Separator
        ) {
            let digest = standard(Standard::TcgPcClientEvent, &event.data);
            for held in &mut event.digests {
                if held.algorithm == SHA256_BANK {
                    held.value = digest.to_vec();
                }
            }
        }
        written.push(event).ok()?;
    }
    Some(written.bytes())
}

/// One run: the bytes as a log, and the log they read as with its digests
/// taken anew.
fn exercise(data: &[u8]) {
    exercised(data);
    if let Some(recomputed) = recomputed(data) {
        exercised(&recomputed);
    }
}

/// The bytes `data` as a log.
fn exercised(data: &[u8]) {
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
    let components: Vec<usize> = log
        .events()
        .iter()
        .enumerate()
        .filter(|(_, event)| {
            matches!(event.pcr, 2 | 4) && event.kind != Kind::NoAction && !inert(event)
        })
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        loaded.iter().map(|loaded| loaded.event).collect::<Vec<_>>(),
        components,
        "every event of PCRs 2 and 4 whose digest binds nothing is a component"
    );
    let pcr_7 = pcrs.value(7).expect("PCR 7 is the firmware's");
    let predicted = verified.predicted(&[], Components::Unknown);
    if predicted.is_ok() {
        assert!(
            predictable(log.events()),
            "a prediction made from a type no digest binds, or Secure Boot unproven"
        );
    }
    if let Ok(predicted) = predicted {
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
