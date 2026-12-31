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
//! run; `data/ovmf/<start>.log` is the log as the kernel gave it,
//! `<start>.pcrs` each PCR and its value.
//!
//! Techniques: a recorded oracle -- the TPM's values -- for the replay; the
//! second start's PCR 7 for the prediction; a round trip of the bytes; the
//! variants of the 2011 start norms-r18 measured (its report, finding
//! norms-r18-2), each built by atomos's own writer, as breakers of the
//! separator's rule and of PCR 7's gate; and a second reader, tpm2-tools'
//! `tpm2_eventlog`, which reads both starts event by event as atomos's
//! reader does.

mod common;

use atomos_attestation::event_log::prediction::{
    Change, Components, Database, Error, Identity, Loaded,
};
use atomos_attestation::event_log::replay::Disagreement;
use atomos_attestation::event_log::variable;
use atomos_attestation::event_log::{Algorithm, Digest, Event, Kind, Log, MEASUREMENT_ERROR, read};
use atomos_cryptography::digest::{Sha2, Standard, standard};
use atomos_image::signature_list::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE};

use common::{ALLOTTED, SHA256_BANK, SHA384_BANK};

/// The 2011 start's log.
const LOG_2011: &[u8] = include_bytes!("../data/ovmf/2011.log");

/// The 2023 start's log.
const LOG_2023: &[u8] = include_bytes!("../data/ovmf/2023.log");

/// The PCRs the 2011 start read.
const PCRS_2011: &str = include_str!("../data/ovmf/2011.pcrs");

/// The PCRs the 2023 start read.
const PCRS_2023: &str = include_str!("../data/ovmf/2023.pcrs");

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
fn measured(log: &Log, vendor: atomos_boot_disk::gpt::Guid, name: &str) -> Vec<u8> {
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
                id: SHA256_BANK,
                size: 32
            },
            Algorithm {
                id: SHA384_BANK,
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
                .digest(SHA256_BANK)
                .and_then(|digest| digest.try_into().ok())
                .expect("a SHA-256 digest"),
        }]
    );
}

/// The SHA-384 digest of [`MEASUREMENT_ERROR`], the error separator's in
/// that bank (by coreutils' `sha384sum`; norms-r18's probe printed the
/// same).
const MEASUREMENT_ERROR_SHA384: &str = "7210af19145ec2a8e250a7fe8e9eeeac1301e524daab82366c36be614dc35402a289101e48cad61c45337f2f32c14fdc";

/// The SHA-384 digest of [`foreign`]'s data (by Python's `hashlib`).
const FOREIGN_SHA384: &str = "644a6f9d9fa6e655b5a28737c6a6f0f7018c72cdc053a2ab9349caba0ab4a681c736247e2f3946b64835daea35296757";

/// A log of `start`'s banks and `events`, by atomos's one writer.
fn rewritten(start: &Log, events: Vec<Event>) -> Log {
    let mut log = Log::new(start.specification().clone()).expect("OVMF's banks");
    for event in events {
        log.push(event).expect("an event of OVMF's banks");
    }
    log
}

/// The index of the last event of PCR 7 of `kind` in `log`.
fn last_of_pcr_7(log: &Log, kind: Kind) -> usize {
    log.events()
        .iter()
        .rposition(|event| event.pcr == 7 && event.kind == kind)
        .expect("an event of PCR 7 of that type")
}

/// The 2011 start's events with PCR 7's separator of the data 1: its
/// digests those of the value 1 where `as_the_pfp_says`, the error form as
/// PFP table 27 has it; else kept, those of 0, which the table does not
/// allow that form.
fn error_form(start: &Log, as_the_pfp_says: bool) -> Log {
    let mut events = start.events().to_vec();
    let separator = &mut events[last_of_pcr_7(start, Kind::Separator)];
    separator.data = MEASUREMENT_ERROR.to_vec();
    if as_the_pfp_says {
        separator.digests = vec![
            Digest {
                algorithm: SHA256_BANK,
                value: standard(Standard::TcgPcClientEvent, &MEASUREMENT_ERROR).to_vec(),
            },
            Digest {
                algorithm: SHA384_BANK,
                value: atomos_hexadecimal::decode::<Vec<u8>>(MEASUREMENT_ERROR_SHA384)
                    .expect("hexadecimal"),
            },
        ];
    }
    rewritten(start, events)
}

/// The 2011 start's events with a second authority of db after its own,
/// that authority with its last byte changed -- an entry no db holds --,
/// labelled `kind`, its digests those of its data.
fn foreign(start: &Log, kind: Kind) -> Log {
    let authority = last_of_pcr_7(start, Kind::VariableAuthority);
    let mut data = start.events()[authority].data.clone();
    let last = data.len() - 1;
    data[last] ^= 0xff;
    let mut events = start.events().to_vec();
    events.insert(
        authority + 1,
        Event {
            pcr: 7,
            kind,
            digests: vec![
                Digest {
                    algorithm: SHA256_BANK,
                    value: standard(Standard::TcgPcClientEvent, &data).to_vec(),
                },
                Digest {
                    algorithm: SHA384_BANK,
                    value: atomos_hexadecimal::decode::<Vec<u8>>(FOREIGN_SHA384)
                        .expect("hexadecimal"),
                },
            ],
            data,
        },
    );
    rewritten(start, events)
}

/// The 2011 start's PCRs as its kernel read them, PCR 7 as a TPM that
/// extended `log`'s digests holds it.
fn read_with_pcr_7_of(log: &Log) -> Vec<(u32, [u8; 32])> {
    let pcr_7 = log
        .replay()
        .expect("a log of the SHA-256 bank")
        .value(7)
        .expect("PCR 7");
    pcrs(PCRS_2011)
        .into_iter()
        .map(|(pcr, value)| (pcr, if pcr == 7 { pcr_7 } else { value }))
        .collect()
}

/// Verifies: REQ-TPM-34, REQ-TPM-41. Technique: partition. Oracle:
/// recorded (OVMF 2025.02 with swtpm). Both starts' PCR 7 is believed, and
/// neither firmware measured its debug mode, a measurement error or any
/// other extra event: OVMF measures Secure Boot's policy into PCR 7 and
/// nothing else.
#[test]
fn both_starts_are_believed_and_measured_nothing_beyond_the_policy() {
    for (log, read_by_the_kernel) in [(LOG_2011, PCRS_2011), (LOG_2023, PCRS_2023)] {
        let log = read(log).expect("OVMF's log");
        let verified = log
            .verify(&pcrs(read_by_the_kernel))
            .expect("the log and the TPM agree");
        assert_eq!(verified.believed(), Ok(()));
        assert_eq!(verified.debug_mode(), Ok(None));
        assert_eq!(verified.extra_events(), Ok(Vec::new()));
        assert!(!log.events().iter().any(Event::is_measurement_error));
    }
}

/// Verifies: REQ-TPM-34. Technique: decision-table. Oracle: specification
/// (PFP section 3.3.2.2 and table 27), recorded (norms-r18's variants of
/// the 2011 start, built by atomos's writer).
#[test]
fn norms_r18_s_variants_of_the_2011_start_are_judged_as_the_pfp_says() {
    let start = read(LOG_2011).expect("OVMF's log");
    let (separator, authority) = (
        last_of_pcr_7(&start, Kind::Separator),
        last_of_pcr_7(&start, Kind::VariableAuthority),
    );
    // The error form as PFP table 27 has it: the log holds, and PCR 7
    // records the firmware's measurement error, no policy.
    let right = error_form(&start, true);
    let held = right
        .verify(&read_with_pcr_7_of(&right))
        .expect("the error form holds");
    assert_eq!(
        held.predicted(&[], Components::Unknown),
        Err(Error::MeasurementError { event: separator })
    );
    // It is PCR 7's one extra event, known by the value 1's digest.
    let extra = held.extra_events().expect("PCR 7 held");
    assert_eq!(
        extra
            .iter()
            .map(|extra| (extra.event, extra.identity))
            .collect::<Vec<_>>(),
        vec![(
            separator,
            Identity {
                kind: Kind::Separator,
                digest: standard(Standard::TcgPcClientEvent, &MEASUREMENT_ERROR),
            }
        )]
    );
    assert_eq!(held.debug_mode(), Ok(None));
    // The data of the error form, the digests of 0: no firmware's record.
    assert_eq!(
        error_form(&start, false).verify(&pcrs(PCRS_2011)),
        Err(Disagreement::Digest {
            event: separator,
            kind: "EV_SEPARATOR",
            bank: Sha2::Sha256
        })
    );
    // The error form whose SHA-256 digest is the value 1's and whose
    // SHA-384 digest is still 0's: the rule is the same in every bank.
    let mut half = right.events().to_vec();
    half[separator].digests[1] = start.events()[separator].digests[1].clone();
    assert_eq!(half[separator].digests[1].algorithm, SHA384_BANK);
    let half = rewritten(&start, half);
    assert_eq!(
        half.verify(&read_with_pcr_7_of(&half)),
        Err(Disagreement::Digest {
            event: separator,
            kind: "EV_SEPARATOR",
            bank: Sha2::Sha384
        })
    );
    // A second authority of db, an entry no db holds: the log holds and is
    // believed (the boot-authority claim fails it as foreign).
    let second = foreign(&start, Kind::VariableAuthority);
    let held = second
        .verify(&read_with_pcr_7_of(&second))
        .expect("the log holds");
    assert_eq!(held.believed(), Ok(()));
    // It names no entry of db as the log measured it, so it is PCR 7's
    // one extra event, held to a machine's record; and no debug mode was
    // measured.
    assert_eq!(
        held.extra_events().map(|extra| extra
            .iter()
            .map(|extra| (extra.event, extra.identity.kind))
            .collect::<Vec<_>>()),
        Ok(vec![(authority + 1, Kind::VariableAuthority)])
    );
    assert_eq!(held.debug_mode(), Ok(None));
    // That authority relabelled, its digests kept: a separator's are no
    // longer the PFP's; an SPDM authority's are of its data, which name db,
    // not devdb, and it is not believed.
    let pcrs = read_with_pcr_7_of(&second);
    assert_eq!(
        foreign(&start, Kind::Separator).verify(&pcrs),
        Err(Disagreement::Digest {
            event: authority + 1,
            kind: "EV_SEPARATOR",
            bank: Sha2::Sha256
        })
    );
    let relabelled = foreign(&start, Kind::SpdmDeviceAuthority);
    let held = relabelled.verify(&pcrs).expect("the replay holds");
    assert_eq!(
        held.extra_events().map(|extra| extra
            .iter()
            .map(|extra| (extra.event, extra.identity.kind))
            .collect::<Vec<_>>()),
        Ok(vec![(authority + 1, Kind::SpdmDeviceAuthority)])
    );
    assert_eq!(
        held.predicted(&[], Components::Unknown),
        Err(Error::Unbelieved {
            event: authority + 1
        })
    );
}

/// One event as `tpm2_eventlog` lists it: its PCR, its type and each
/// digest, its bank's name and its hexadecimal.
#[derive(Debug, PartialEq, Eq)]
struct Listed {
    /// Its PCR.
    pcr: u32,
    /// Its type's label.
    kind: String,
    /// Its digests.
    digests: Vec<(String, String)>,
}

/// What `tpm2_eventlog` says of a log.
struct Told {
    /// Every event after the Specification ID event, as it lists them.
    events: Vec<Listed>,
    /// Its replay of the SHA-256 bank: each PCR it lists, with its value.
    replayed: Vec<(u32, String)>,
    /// The events -- by atomos's index, the Specification ID event not
    /// counted -- whose digest it says does not match their data.
    mismatched: Vec<usize>,
}

/// What `tpm2_eventlog` printed of a log, `printed`: every event after the
/// Specification ID event, and its replay of the SHA-256 bank, each PCR
/// it lists with its value.
fn listed(printed: &str) -> (Vec<Listed>, Vec<(u32, String)>) {
    let mut events: Vec<Listed> = Vec::new();
    let mut replayed = Vec::new();
    let (mut in_pcrs, mut in_sha256) = (false, false);
    for line in printed.lines() {
        if line == "pcrs:" {
            in_pcrs = true;
        } else if in_pcrs {
            if let Some(bank) = line
                .strip_prefix("  ")
                .and_then(|rest| rest.strip_suffix(':'))
            {
                in_sha256 = bank == "sha256";
            } else if in_sha256 {
                let (pcr, value) = line.trim().split_once(" : 0x").expect("a PCR's line");
                replayed.push((pcr.trim().parse().expect("a PCR"), value.to_owned()));
            }
        } else if let Some(number) = line.strip_prefix("- EventNum: ") {
            if number != "0" {
                events.push(Listed {
                    pcr: u32::MAX,
                    kind: String::new(),
                    digests: Vec::new(),
                });
            }
        } else if let Some(listed) = events.last_mut() {
            if let Some(pcr) = line.strip_prefix("  PCRIndex: ") {
                listed.pcr = pcr.parse().expect("a PCR");
            } else if let Some(kind) = line.strip_prefix("  EventType: ") {
                kind.clone_into(&mut listed.kind);
            } else if let Some(bank) = line.strip_prefix("  - AlgorithmId: ") {
                listed.digests.push((bank.to_owned(), String::new()));
            } else if let Some(digest) = line.strip_prefix("    Digest: ")
                && let Some((_, value)) = listed.digests.last_mut()
            {
                digest.trim_matches('"').clone_into(value);
            }
        }
    }
    (events, replayed)
}

/// `log` as atomos's reader reads it, in [`Listed`]'s words.
fn listed_by_atomos(log: &Log) -> Vec<Listed> {
    log.events()
        .iter()
        .map(|event| Listed {
            pcr: event.pcr,
            kind: event.kind.word().to_owned(),
            digests: event
                .digests
                .iter()
                .map(|digest| {
                    let bank = match digest.algorithm {
                        SHA256_BANK => "sha256",
                        SHA384_BANK => "sha384",
                        other => panic!("a bank OVMF does not declare: {other:#06x}"),
                    };
                    (bank.to_owned(), atomos_hexadecimal::encode(&digest.value))
                })
                .collect(),
        })
        .collect()
}

/// What `tpm2_eventlog` says of the log at `path`. Its other words on
/// standard error are a heuristic about PCRs 8, 9, 12 and 14 alone, no
/// verdict; any other line fails.
fn told(path: &std::path::Path) -> Told {
    let output = atomos_testkit::run::command("tpm2_eventlog")
        .arg(path)
        .output()
        .expect("tpm2_eventlog runs");
    assert!(output.status.success(), "{output:?}");
    let mut mismatched = Vec::new();
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        let event = line
            .strip_prefix("WARN: Event ")
            .and_then(|rest| rest.split_once(['\'', ' ']))
            .unwrap_or_else(|| panic!("tpm2_eventlog said {line:?}"));
        match event.1 {
            "s digest does not match its payload" => {
                let number: usize = event.0.parse().expect("an event's number");
                mismatched.push(number - 1);
            }
            heuristic if heuristic.starts_with("is unexectedly not extending either PCR") => {}
            _ => panic!("tpm2_eventlog said {line:?}"),
        }
    }
    let printed = String::from_utf8(output.stdout).expect("text");
    let (events, replayed) = listed(&printed);
    Told {
        events,
        replayed,
        mismatched,
    }
}

/// Verifies: REQ-TPM-34. Technique: differential. Oracle: reference
/// (tpm2-tools' `tpm2_eventlog`
/// reads both recorded starts event by event -- type, PCR, each bank's
/// digest -- as atomos's reader does, and replays the SHA-256 bank to
/// atomos's values; and its one verdict, an event whose digest does not
/// match its data, falls on the error form whose digests are of 0 and on
/// nothing atomos holds).
#[test]
#[ignore = "an oracle: needs tpm2_eventlog, and the mechanism stage runs it"]
fn tpm2_eventlog_reads_both_starts_event_by_event_as_atomos_reads_them() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/ovmf");
    for (name, bytes) in [("2011.log", LOG_2011), ("2023.log", LOG_2023)] {
        let log = read(bytes).expect("OVMF's log");
        let Told {
            events,
            replayed,
            mismatched,
        } = told(&fixtures.join(name));
        assert_eq!(events, listed_by_atomos(&log), "{name}");
        assert_eq!(mismatched, Vec::<usize>::new(), "{name}");
        let pcrs = log.replay().expect("a log of the SHA-256 bank");
        // Each replays the same PCRs, every one atomos's events extend and
        // no other, to the same values.
        let extended: Vec<u32> = ALLOTTED
            .into_iter()
            .filter(|pcr| pcrs.last(*pcr).is_some())
            .collect();
        assert!(!extended.is_empty(), "{name}");
        assert_eq!(
            replayed.iter().map(|(pcr, _)| *pcr).collect::<Vec<_>>(),
            extended,
            "{name}"
        );
        for (pcr, value) in &replayed {
            assert_eq!(
                pcrs.value(*pcr).map(atomos_hexadecimal::encode).as_ref(),
                Some(value),
                "{name}: PCR {pcr}"
            );
        }
    }
    let directory = atomos_testkit::shallow::directory("tpm2-eventlog").expect("a directory");
    let start = read(LOG_2011).expect("OVMF's log");
    let separator = last_of_pcr_7(&start, Kind::Separator);
    for (as_the_pfp_says, mismatched) in [(true, vec![]), (false, vec![separator])] {
        let crafted = error_form(&start, as_the_pfp_says);
        let path = directory.path().join("crafted.log");
        std::fs::write(&path, crafted.bytes()).expect("written");
        let said = told(&path);
        assert_eq!(said.events, listed_by_atomos(&crafted));
        assert_eq!(said.mismatched, mismatched, "{as_the_pfp_says}");
        assert_eq!(
            crafted.verify(&read_with_pcr_7_of(&crafted)).is_ok(),
            mismatched.is_empty()
        );
    }
}
