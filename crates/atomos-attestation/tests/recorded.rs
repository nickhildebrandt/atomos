// SPDX-License-Identifier: Apache-2.0

//! Two real starts as the oracle: OVMF (Debian 13's `ovmf` 2025.02, built
//! for Secure Boot) with swtpm's PC TPM, its firmware holding Microsoft's
//! certificates of 2011 beside a run's own key, started under Secure Boot;
//! then the same firmware after Microsoft's update of 2023 appended the
//! KEK 2K CA 2023 to KEK and the Windows UEFI CA 2023 and the Microsoft
//! UEFI CA 2023 to db, written by atomos's own writer of the variable
//! store (decision 0062), started again. Each start's event log and the
//! PCRs of its SHA-256 bank as its kernel read them were recorded on
//! atomos-build13, 2026-12-23, by atomos-testkit's QEMU test
//! `pcr7::pcr_7_after_the_2023_certificate_update_is_the_one_the_log_of_the_start_before_predicts`,
//! which prints them with `--nocapture` and holds the same claims on every
//! run; `tests/fixtures/ovmf/<start>.log` is the log as the kernel gave it,
//! `<start>.pcrs` each PCR and its value.
//!
//! Techniques: a recorded oracle -- the TPM's values -- for the replay; the
//! second start's PCR 7 for the prediction; and a round trip of the bytes.

use atomos_attestation::event_log::prediction::{Change, Components, Database, Error, Loaded};
use atomos_attestation::event_log::replay::Disagreement;
use atomos_attestation::event_log::variable;
use atomos_attestation::event_log::{Algorithm, Kind, Log, read};
use atomos_image::signature_list::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE};

/// The 2011 start's log.
const LOG_2011: &[u8] = include_bytes!("fixtures/ovmf/2011.log");

/// The 2023 start's log.
const LOG_2023: &[u8] = include_bytes!("fixtures/ovmf/2023.log");

/// The PCRs the 2011 start read.
const PCRS_2011: &str = include_str!("fixtures/ovmf/2011.pcrs");

/// The PCRs the 2023 start read.
const PCRS_2023: &str = include_str!("fixtures/ovmf/2023.pcrs");

/// The PCRs of a `<start>.pcrs`, each with its value.
fn pcrs(text: &str) -> Vec<(u32, [u8; 32])> {
    text.lines()
        .map(|line| {
            let (pcr, value) = line.split_once(' ').expect("a PCR and its value");
            let bytes: [u8; 32] =
                atomos_hexadecimal::decode(value).expect("32 bytes as hexadecimal");
            (pcr.parse().expect("a PCR's number"), bytes)
        })
        .collect()
}

/// PCR 7 of `read`.
fn pcr_7(read: &[(u32, [u8; 32])]) -> [u8; 32] {
    read.iter()
        .find(|(pcr, _)| *pcr == 7)
        .map(|(_, value)| *value)
        .expect("PCR 7 read")
}

/// The data of the variable `name` of `vendor` the start of `log` measured
/// in PCR 7.
fn measured(log: &Log, vendor: atomos_image::gpt::Guid, name: &str) -> Vec<u8> {
    log.events()
        .iter()
        .filter(|event| event.pcr == 7 && event.kind == Kind::VariableDriverConfiguration)
        .filter_map(|event| variable::read(&event.data).ok())
        .find(|held| held.is(vendor, name))
        .map(|held| held.data)
        .expect("a variable of the policy, measured")
}

#[test]
fn each_start_s_log_replays_to_the_pcrs_its_kernel_read() {
    for (log, read_by_the_kernel) in [(LOG_2011, PCRS_2011), (LOG_2023, PCRS_2023)] {
        let log = read(log).expect("OVMF's log");
        let read_by_the_kernel = pcrs(read_by_the_kernel);
        assert_eq!(read_by_the_kernel.len(), 17, "every PCR but 10 was read");
        let verified = log
            .verify(&read_by_the_kernel)
            .expect("the log and the TPM agree");
        for (pcr, value) in read_by_the_kernel {
            assert!(verified.held(pcr), "PCR {pcr}");
            assert_eq!(verified.pcrs().value(pcr), Some(value), "PCR {pcr}");
        }
    }
}

#[test]
fn ovmf_s_log_is_written_again_as_the_very_bytes_the_kernel_gave() {
    for bytes in [LOG_2011, LOG_2023] {
        assert_eq!(read(bytes).expect("OVMF's log").bytes(), bytes);
    }
}

#[test]
fn ovmf_declares_the_sha_256_and_sha_384_banks_of_swtpm_s_pc_tpm() {
    let log = read(LOG_2011).expect("OVMF's log");
    assert_eq!(
        log.specification().algorithms,
        vec![
            Algorithm {
                id: 0x000B,
                size: 32
            },
            Algorithm {
                id: 0x000C,
                size: 48
            },
        ]
    );
    assert_eq!(log.specification().family_major, 2);
}

#[test]
fn ovmf_measures_the_policy_s_variables_in_the_pfp_s_order_then_the_separator() {
    // PFP section 3.3.4.8: SecureBoot, PK, KEK, db, dbx, in the order
    // listed; then the separator; the authority before the image it let in.
    let log = read(LOG_2011).expect("OVMF's log");
    let of_pcr_7: Vec<(Kind, Option<String>)> = log
        .events()
        .iter()
        .filter(|event| event.pcr == 7)
        .map(|event| {
            (
                event.kind,
                variable::read(&event.data)
                    .ok()
                    .map(|held| String::from_utf16_lossy(&held.name)),
            )
        })
        .collect();
    let named = |name: &str| Some(name.to_owned());
    assert_eq!(
        of_pcr_7,
        vec![
            (Kind::VariableDriverConfiguration, named("SecureBoot")),
            (Kind::VariableDriverConfiguration, named("PK")),
            (Kind::VariableDriverConfiguration, named("KEK")),
            (Kind::VariableDriverConfiguration, named("db")),
            (Kind::VariableDriverConfiguration, named("dbx")),
            (Kind::Separator, None),
            (Kind::VariableAuthority, named("db")),
        ]
    );
    assert_eq!(measured(&log, GLOBAL_VARIABLE, "SecureBoot"), vec![1]);
    assert_eq!(
        measured(&log, IMAGE_SECURITY_DATABASE, "dbx"),
        Vec::<u8>::new()
    );
}

#[test]
fn pcr_7_after_the_2023_update_is_the_one_the_2011_start_s_log_predicts() {
    let log = read(LOG_2011).expect("OVMF's log");
    let before = log
        .verify(&pcrs(PCRS_2011))
        .expect("the log and the TPM agree");
    let after = read(LOG_2023).expect("OVMF's log");
    // The update's content, as the firmware measured it at the next start:
    // what GetVariable() gave it.
    let changes = [
        Change {
            database: Database::KeyExchangeKeys,
            content: measured(&after, GLOBAL_VARIABLE, "KEK"),
        },
        Change {
            database: Database::Allowed,
            content: measured(&after, IMAGE_SECURITY_DATABASE, "db"),
        },
    ];
    assert_eq!(
        before
            .predicted(&changes, Components::Vouched)
            .map(atomos_hexadecimal::encode),
        Ok(atomos_hexadecimal::encode(pcr_7(&pcrs(PCRS_2023))))
    );
    // Unvouched for, the update is refused: db allows more, and what the
    // firmware refused at the 2011 start is in no log.
    assert_eq!(
        before.predicted(&changes, Components::Unknown),
        Err(Error::Widened {
            database: Database::Allowed
        })
    );
    // And no change predicts the PCR 7 the 2011 start read.
    assert_eq!(
        before
            .predicted(&[], Components::Unknown)
            .map(atomos_hexadecimal::encode),
        Ok(atomos_hexadecimal::encode(pcr_7(&pcrs(PCRS_2011))))
    );
}

#[test]
fn the_2011_start_s_log_held_to_the_2023_start_s_pcr_7_parts_after_its_authority() {
    let before = read(LOG_2011).expect("OVMF's log");
    let authority = before
        .events()
        .iter()
        .rposition(|event| event.pcr == 7)
        .expect("an event of PCR 7");
    assert_eq!(before.events()[authority].kind, Kind::VariableAuthority);
    let read_2023 = pcr_7(&pcrs(PCRS_2023));
    assert_eq!(
        before.verify(&[(7, read_2023)]),
        Err(Disagreement::Value {
            pcr: 7,
            read: atomos_hexadecimal::encode(read_2023),
            replayed: atomos_hexadecimal::encode(pcr_7(&pcrs(PCRS_2011))),
            last: Some(authority),
        })
    );
}

#[test]
fn ovmf_started_one_application_from_outside_itself_and_no_option_rom() {
    let log = read(LOG_2011).expect("OVMF's log");
    let loaded = log
        .verify(&pcrs(PCRS_2011))
        .expect("the log and the TPM agree")
        .loaded()
        .expect("PCRs 2 and 4 held");
    let application = log
        .events()
        .iter()
        .position(|event| event.kind == Kind::BootServicesApplication)
        .expect("the UKI, started");
    assert_eq!(
        loaded,
        vec![Loaded {
            event: application,
            pcr: 4,
            kind: Kind::BootServicesApplication,
            authenticode: log.events()[application]
                .digest(0x000B)
                .and_then(|digest| digest.try_into().ok())
                .expect("a SHA-256 digest"),
        }]
    );
}
