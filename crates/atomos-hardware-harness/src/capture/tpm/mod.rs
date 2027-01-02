// SPDX-License-Identifier: Apache-2.0

//! `capture tpm`: what the machine's TPM measured and what it is -- the
//! decemberplan's #13, for M8.40's event-log fixture and seed and for
//! checking PCR 11's prediction against the real stub (M4.27, M9.19).
//!
//! - the firmware's TCG event log ([`KERNEL_LOG`]) and systemd's measure
//!   log ([`MEASURE_LOG`]), each kept under its path with every identifier
//!   of the machine written over in place ([`Check::scrubbed`]): a GPT's
//!   disk and partition GUIDs, a boot entry's partition and network
//!   address, the machine id and the file systems systemd measured. A
//!   scrub keeps every length, so each log still reads as its format
//!   lays it out. A digest of an identifier is no identifier the check can
//!   find, but it names the one machine as well -- PCR 15, which systemd
//!   extends by the machine id and the root file system's UUID, is the
//!   same on every boot of it -- so, by the coordinator's word of
//!   2027-01-02, every digest of an event whose data held an identifier --
//!   of systemd's, the string it measured -- or that is over the
//!   firmware's tables its data points to (`POINTED`) is written over
//!   with noughts by its place, each event found by the one
//!   reader of its log (atomos-attestation's for the firmware's,
//!   atomos-json for systemd's records), and so is every PCR such an event extended,
//!   in every bank: what is kept of it is whether it was nought and how
//!   many extends the logs say it had. A log that held an identifier and
//!   does not read as its format is not kept, and every PCR is written
//!   over, since which it fed cannot be told. The copy a repository holds
//!   is a generator's, which makes the digests again over what the scrub
//!   left, through the one reader of the event log (atomos-attestation's,
//!   M8.40);
//! - every PCR of every bank, as sysfs shows them
//!   (`/sys/class/tpm/tpm0/pcr-<bank>/<n>`), but those written over;
//! - the TPM's fixed properties -- its maker, family and firmware version
//!   -- by `TPM2_GetCapability` ([`identity::fixed_properties`]): its
//!   answer as it gave it, and a table of them.
//!
//! Never the endorsement key: the privacy check knows it, made again, and
//! refuses an archive that holds any piece of it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;

use atomos_attestation::event_log::{KERNEL_LOG, Kind};

use super::Captured;
use super::archive::Archive;
use super::privacy::{Check, places_said};
use crate::machine::Machine;
use crate::tpm::{DEVICE, Error, identity};

/// The TPM's directory in sysfs.
pub const CLASS: &str = "/sys/class/tpm/tpm0";

/// What systemd measured after the firmware, a JSON object a record.
pub const MEASURE_LOG: &str = "/run/log/systemd/tpm2-measure.log";

/// Where the TPM's fixed properties are kept: its answer, and the table.
pub const PROPERTIES: [&str; 2] = [
    "capture/tpm/properties-fixed.bin",
    "capture/tpm/properties-fixed.tsv",
];

/// The TPM captured.
#[must_use]
pub fn captured(machine: &Machine, check: &Check) -> Captured {
    captured_through(machine, check, crate::tpm::open)
}

/// The TPM captured, its device opened by `open`: the kernel's resource
/// manager on a machine, a test's TPM in a test.
pub fn captured_through<D: Read + Write>(
    machine: &Machine,
    check: &Check,
    open: impl FnOnce(&Path) -> Result<D, std::io::Error>,
) -> Captured {
    if !machine.path(CLASS).is_dir() {
        return Captured {
            unmet: Some("the machine has no TPM".to_owned()),
            ..Captured::default()
        };
    }
    let mut archive = Archive::default();
    let mut evidence = Vec::new();
    archive.copied_all(machine, CLASS, &["tpm_version_major"]);
    let mut fed = Fed::default();
    for (path, what) in [
        (KERNEL_LOG, "the firmware's event log"),
        (MEASURE_LOG, "systemd's measure log"),
    ] {
        evidence.push(log(machine, check, &mut archive, &mut fed, (path, what)));
    }
    let mut banks: Vec<String> = machine
        .names(CLASS)
        .into_iter()
        .filter_map(|name| name.strip_prefix("pcr-").map(str::to_owned))
        .collect();
    banks.sort();
    let mut pcrs = 0;
    let mut noughted: BTreeMap<u32, (usize, bool)> = BTreeMap::new();
    for bank in &banks {
        let directory = format!("{CLASS}/pcr-{bank}");
        for name in machine.names(&directory) {
            let path = format!("{directory}/{name}");
            let Ok(value) = std::fs::read(machine.path(&path)) else {
                continue;
            };
            pcrs += 1;
            let index = name.parse::<u32>().ok();
            let fed_it = fed.unread || index.is_some_and(|index| fed.pcrs.contains(&index));
            let value = match index.filter(|_| fed_it) {
                Some(index) => {
                    let (in_banks, moved) = noughted.entry(index).or_default();
                    *in_banks += 1;
                    *moved |= value
                        .iter()
                        .any(|byte| byte.is_ascii_hexdigit() && *byte != b'0');
                    nought(&value)
                }
                None if fed_it => nought(&value),
                None => value,
            };
            archive.put(path.trim_start_matches('/'), value);
        }
    }
    evidence.push(format!(
        "{pcrs} PCRs of {} banks ({})",
        banks.len(),
        if banks.is_empty() {
            "none".to_owned()
        } else {
            banks.join(", ")
        }
    ));
    for (index, (in_banks, moved)) in &noughted {
        evidence.push(format!(
            "PCR {index} written over with noughts in {in_banks} banks, as an identifier of the machine fed it: it was {}, and the logs extend it {} times",
            if *moved { "not nought" } else { "nought" },
            fed.extends.get(index).copied().unwrap_or_default()
        ));
    }
    match open(&machine.path(DEVICE))
        .map_err(Error::Reached)
        .and_then(|mut device| identity::fixed_properties(&mut device))
    {
        Ok(properties) => {
            evidence.push(format!(
                "{} fixed properties of the TPM",
                properties.values.len()
            ));
            archive.put(PROPERTIES[0], properties.answer.clone());
            archive.put(PROPERTIES[1], properties.table().into_bytes());
        }
        Err(error) => evidence.push(format!(
            "the TPM's fixed properties were not asked: {}",
            atomos_error::said(&error)
        )),
    }
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// What the logs say of the PCRs: each one an event extended whose data
/// held an identifier of the machine, how many extends each log says each
/// PCR had, and whether a log that held an identifier did not read, so
/// that the PCRs it fed cannot be told.
#[derive(Debug, Default)]
struct Fed {
    /// The PCRs an identifier fed.
    pcrs: BTreeSet<u32>,
    /// How many events the logs say each PCR was extended by.
    extends: BTreeMap<u32, usize>,
    /// Whether a log that held an identifier did not read.
    unread: bool,
}

/// One record of systemd's measure log, as far as it is read here: the
/// PCR it extended, its digests and what it measured.
#[derive(Debug, serde::Deserialize)]
struct Measured {
    /// The PCR.
    pcr: u32,
    /// Its digests, each of one bank.
    #[serde(default)]
    digests: Vec<MeasuredDigest>,
    /// What it measured.
    #[serde(default)]
    content: Option<MeasuredContent>,
}

/// What a record of systemd's measure log measured: the string its
/// digests are of, where it is one systemd measured as a string.
#[derive(Debug, serde::Deserialize)]
struct MeasuredContent {
    /// The string.
    #[serde(default)]
    string: Option<String>,
}

/// The kinds of the firmware's events whose digests are over what their
/// data only points to -- the firmware's tables, SMBIOS's among them
/// (TCG PFP 1.06, 10.4.3 and 10.4.5), which hold the machine's serials
/// and UUID -- so that each is taken to have held an identifier.
const POINTED: [Kind; 3] = [
    Kind::HandoffTables,
    Kind::HandoffTables2,
    Kind::TableOfDevices,
];

/// A digest of a record of systemd's measure log.
#[derive(Debug, serde::Deserialize)]
struct MeasuredDigest {
    /// Its value, in hexadecimal.
    digest: String,
}

/// `value` -- a PCR as sysfs shows it, hexadecimal and a line's end --
/// with every digit a nought, its length kept.
fn nought(value: &[u8]) -> Vec<u8> {
    value
        .iter()
        .map(|byte| {
            if byte.is_ascii_hexdigit() {
                b'0'
            } else {
                *byte
            }
        })
        .collect()
}

/// `within` with every place that holds `value` written over with noughts.
fn written_over(within: &mut [u8], value: &[u8]) {
    if value.is_empty() {
        return;
    }
    let places: Vec<usize> = memchr::memmem::find_iter(within, value).collect();
    for at in places {
        within[at..at + value.len()].fill(0);
    }
}

/// The firmware's event log `bytes`, as `scrubbed` holds it, with the
/// digests of each event whose data held an identifier written over by
/// their place; each PCR such an event extended, and each PCR's extends,
/// said to `fed`. False where the log does not read as its format.
fn firmware(bytes: &[u8], scrubbed: &mut [u8], check: &Check, fed: &mut Fed) -> bool {
    let Ok(log) = atomos_attestation::event_log::read(bytes) else {
        return false;
    };
    for event in log.events() {
        if event.kind != Kind::NoAction {
            *fed.extends.entry(event.pcr).or_default() += 1;
        }
        if POINTED.contains(&event.kind) || check.found(&event.data).is_some() {
            fed.pcrs.insert(event.pcr);
            for digest in &event.digests {
                written_over(scrubbed, &digest.value);
            }
        }
    }
    true
}

/// systemd's measure log `bytes`, JSON records each after an ASCII record
/// separator (RFC 7464), as `scrubbed` holds it, with the digests of each
/// record that held an identifier written over by their place, their text
/// made noughts; each PCR such a record extended, and each PCR's extends,
/// said to `fed`. False where a record that held an identifier does not
/// read as one.
fn measured(bytes: &[u8], scrubbed: &mut [u8], check: &Check, fed: &mut Fed) -> bool {
    let mut at = 0;
    for record in bytes.split(|byte| *byte == 0x1e) {
        let start = at;
        at += record.len() + 1;
        let text = record.trim_ascii();
        if text.is_empty() {
            continue;
        }
        let Ok(read) = atomos_json::from_slice::<Measured>(text) else {
            if check.found(record).is_some() {
                return false;
            }
            continue;
        };
        *fed.extends.entry(read.pcr).or_default() += 1;
        // What systemd measured is the string its digests are of; the
        // record's other fields -- the boot's id, a time -- are of none.
        let held = match read
            .content
            .as_ref()
            .and_then(|content| content.string.as_ref())
        {
            Some(string) => check.found(string.as_bytes()).is_some(),
            None => check.found(record).is_some(),
        };
        if held {
            fed.pcrs.insert(read.pcr);
            let Some(place) = scrubbed.get_mut(start..start + record.len()) else {
                return false;
            };
            for digest in &read.digests {
                let found: Vec<usize> =
                    memchr::memmem::find_iter(place, digest.digest.as_bytes()).collect();
                for from in found {
                    place[from..from + digest.digest.len()].fill(b'0');
                }
            }
        }
    }
    true
}

/// The log `path`, `what` it is, put into `archive` with every identifier
/// `check` knows written over, and the digests and PCRs they fed told to
/// `fed`: the sentence that says how long it is and what was taken out of
/// it, or why it is not there.
fn log(
    machine: &Machine,
    check: &Check,
    archive: &mut Archive,
    fed: &mut Fed,
    (path, what): (&str, &str),
) -> String {
    match std::fs::read(machine.path(path)) {
        Ok(bytes) => {
            let (mut scrubbed, taken) = check.scrubbed(&bytes);
            let read = if path == KERNEL_LOG {
                firmware(&bytes, &mut scrubbed, check, fed)
            } else {
                measured(&bytes, &mut scrubbed, check, fed)
            };
            let Some(places) = places_said(&taken) else {
                archive.put(path.trim_start_matches('/'), scrubbed);
                return format!(
                    "{what}: {} bytes, no identifier of the machine in it",
                    bytes.len()
                );
            };
            if !read {
                fed.unread = true;
                return format!(
                    "{what}: {} bytes, {places}; it does not read as its format, so that the digests the identifiers fed cannot be found, and it is not kept",
                    bytes.len()
                );
            }
            archive.put(path.trim_start_matches('/'), scrubbed);
            format!(
                "{what}: {} bytes, {places}; the digests of each event that held one written over with noughts",
                bytes.len()
            )
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            format!("{what} is not there")
        }
        Err(error) => format!("{what} was not read: {}", atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use atomos_attestation::event_log::KERNEL_LOG;

    use super::{CLASS, MEASURE_LOG, PROPERTIES, captured, captured_through};
    use crate::capture::privacy::{Check, Identifier, Kind, Value};
    use crate::machine::Machine;
    use crate::tpm::identity::tests::{Scripted, response};

    /// A partition's unique GUID as a GPT holds it, the machine's id as
    /// systemd writes it, and the check that knows both.
    fn known() -> ([u8; 16], &'static str, Check) {
        let uuid = [
            0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x47, 0x89, 0x8a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
            0x56, 0x78,
        ];
        let guid = [
            0xd4, 0xc3, 0xb2, 0xa1, 0xf6, 0xe5, 0x89, 0x47, 0x8a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
            0x56, 0x78,
        ];
        let machine_id = "0123456789abcdef0123456789abcdef";
        let check = Check::of(&[
            Identifier::new(Kind::PartitionUuid, Value::Uuid(uuid)).expect("an identifier"),
            Identifier::new(
                Kind::MachineId,
                Value::Bytes(
                    atomos_hexadecimal::decode::<Vec<u8>>(machine_id).expect("hexadecimal"),
                ),
            )
            .expect("an identifier"),
        ])
        .expect("searchable");
        (guid, machine_id, check)
    }

    /// A machine with a TPM under `directory`: its class directory with two
    /// banks, and `files` besides.
    fn with_a_tpm(directory: &std::path::Path, files: &[(&str, &[u8])]) -> Machine {
        let machine = Machine::under(directory);
        for (path, bytes) in [
            (format!("{CLASS}/tpm_version_major"), &b"2\n"[..]),
            (format!("{CLASS}/pcr-sha256/0"), &b"AB12\n"[..]),
            (format!("{CLASS}/pcr-sha256/7"), &b"CD34\n"[..]),
            (format!("{CLASS}/pcr-sha1/0"), &b"EF56\n"[..]),
        ]
        .iter()
        .map(|(path, bytes)| (path.as_str(), *bytes))
        .chain(files.iter().copied())
        {
            let at = machine.path(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("laid out");
            std::fs::write(at, bytes).expect("written");
        }
        machine
    }

    #[test]
    fn a_tpm_s_logs_are_kept_without_the_machine_s_identifiers_with_its_pcrs_and_properties() {
        let (guid, machine_id, check) = known();
        let mut gpt = b"EFI PART".to_vec();
        gpt.extend(guid);
        gpt.extend(b" end");
        let measured =
            format!("\x1e{{\"pcr\":15,\"content\":{{\"string\":\"machine-id:{machine_id}\"}}}}\n");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = with_a_tpm(
            directory.path(),
            &[(KERNEL_LOG, &gpt), (MEASURE_LOG, measured.as_bytes())],
        );
        let mut body = vec![0];
        body.extend(6_u32.to_be_bytes());
        body.extend(1_u32.to_be_bytes());
        body.extend(0x105_u32.to_be_bytes());
        body.extend(0x4946_5800_u32.to_be_bytes());
        let mut opened = None;
        let captured = captured_through(&machine, &check, |path| {
            opened = Some(path.to_owned());
            Ok(Scripted {
                responses: vec![response(0, &body)],
                written: Vec::new(),
            })
        });
        assert_eq!(opened, Some(machine.path("/dev/tpmrm0")));
        assert_eq!(captured.unmet, None);
        let member = |wanted: &str| {
            captured
                .archive
                .members()
                .find(|(name, _)| *name == wanted)
                .map(|(_, bytes)| bytes.to_vec())
        };
        // The firmware's log held an identifier and reads as no event log:
        // not kept, and every PCR written over.
        assert_eq!(member(KERNEL_LOG.trim_start_matches('/')), None);
        assert_eq!(
            member(MEASURE_LOG.trim_start_matches('/')),
            Some(
                format!(
                    "\x1e{{\"pcr\":15,\"content\":{{\"string\":\"machine-id:{}\"}}}}\n",
                    "0".repeat(32)
                )
                .into_bytes()
            )
        );
        assert_eq!(
            member("sys/class/tpm/tpm0/pcr-sha256/7"),
            Some(b"0000\n".to_vec())
        );
        assert_eq!(
            member("sys/class/tpm/tpm0/tpm_version_major"),
            Some(b"2\n".to_vec())
        );
        assert_eq!(member(PROPERTIES[0]), Some(body.clone()));
        assert_eq!(
            member(PROPERTIES[1]),
            Some(b"MANUFACTURER\t0x49465800\tIFX\n".to_vec())
        );
        assert_eq!(captured.archive.len(), 7);
        assert_eq!(
            captured.evidence,
            [
                "the firmware's event log: 28 bytes, written over where the check found an identifier of the machine, in 1 place: partition UUID in 1 place; it does not read as its format, so that the digests the identifiers fed cannot be found, and it is not kept",
                &format!(
                    "systemd's measure log: {} bytes, written over where the check found an identifier of the machine, in 1 place: machine id in 1 place; the digests of each event that held one written over with noughts",
                    measured.len()
                ),
                "3 PCRs of 2 banks (sha1, sha256)",
                "PCR 0 written over with noughts in 2 banks, as an identifier of the machine fed it: it was not nought, and the logs extend it 0 times",
                "PCR 7 written over with noughts in 1 banks, as an identifier of the machine fed it: it was not nought, and the logs extend it 0 times",
                "1 fixed properties of the TPM",
            ]
        );
        assert_eq!(crate::capture::found(&check, &captured.archive), Vec::new());
    }

    /// Every digest of an event whose data held an identifier is written
    /// over by its place -- the firmware's GPT event, systemd's machine id
    /// -- and so is each PCR such an event extended, in every bank; an
    /// event that held none keeps its digest, and its PCR stays.
    ///
    /// Verifies: decision 0263 (the coordinator's word of 2027-01-02: a
    /// value derived from an identifier is one). Technique: fault
    /// injection, identifiers planted in both logs, the boot's id in a
    /// record that measured none. Oracle: the logs' own
    /// layout, written by atomos's one writer of the event log.
    #[test]
    fn the_digests_and_pcrs_an_identifier_fed_are_written_over_and_the_rest_kept() {
        use atomos_attestation::event_log::{Algorithm, Digest, Event, Kind, Log, Specification};
        let (guid, machine_id, check) = known();
        let mut log = Log::new(Specification {
            platform_class: 0,
            family_minor: 0,
            family_major: 2,
            revision: 106,
            word_size: 2,
            algorithms: vec![Algorithm {
                id: 0x000b,
                size: 32,
            }],
            vendor: Vec::new(),
        })
        .expect("one bank");
        let mut gpt = b"EFI PART".to_vec();
        gpt.extend(guid);
        for (pcr, kind, digest, data) in [
            (5, Kind::GptEvent, [0x55; 32], gpt),
            (7, Kind::Separator, [0x77; 32], vec![0; 4]),
        ] {
            log.push(Event {
                pcr,
                kind,
                digests: vec![Digest {
                    algorithm: 0x000b,
                    value: digest.to_vec(),
                }],
                data,
            })
            .expect("an event of the bank");
        }
        let firmware = log.bytes();
        let fed = "ab".repeat(32);
        let kept = "cd".repeat(32);
        let measured = format!(
            "\x1e{{\"pcr\":15,\"digests\":[{{\"hashAlg\":\"sha256\",\"digest\":\"{fed}\"}}],\"content\":{{\"string\":\"machine-id:{machine_id}\"}}}}\n\x1e{{\"pcr\":11,\"digests\":[{{\"hashAlg\":\"sha256\",\"digest\":\"{kept}\"}}],\"content\":{{\"string\":\"sysinit\",\"bootId\":\"{machine_id}\"}}}}\n"
        );
        let pcrs = [5, 11, 15].map(|pcr| format!("{CLASS}/pcr-sha256/{pcr}"));
        let directory = tempfile::tempdir().expect("a directory");
        let machine = with_a_tpm(
            directory.path(),
            &[
                (KERNEL_LOG, firmware.as_slice()),
                (MEASURE_LOG, measured.as_bytes()),
                (pcrs[0].as_str(), &b"5A5A\n"[..]),
                (pcrs[1].as_str(), &b"1B1B\n"[..]),
                (pcrs[2].as_str(), &b"F0F0\n"[..]),
            ],
        );
        let captured = captured_through(&machine, &check, |_| {
            Err::<Scripted, _>(std::io::Error::from(std::io::ErrorKind::NotFound))
        });
        let member = |wanted: &str| {
            captured
                .archive
                .members()
                .find(|(name, _)| name.trim_start_matches("sys/class/tpm/tpm0/") == wanted)
                .map(|(_, bytes)| bytes.to_vec())
        };
        let written = member(KERNEL_LOG.trim_start_matches('/')).expect("the firmware's log");
        assert!(!written.windows(32).any(|window| window == [0x55; 32]));
        assert!(written.windows(32).any(|window| window == [0x77; 32]));
        assert!(!written.windows(16).any(|window| window == guid));
        let read = atomos_attestation::event_log::read(&written).expect("still a log");
        assert_eq!(read.events()[0].digests[0].value, [0; 32]);
        let written = String::from_utf8(
            member(MEASURE_LOG.trim_start_matches('/')).expect("the measure log"),
        )
        .expect("text");
        assert!(
            !written.contains(&fed) && written.contains(&kept),
            "{written}"
        );
        assert!(written.contains(&"0".repeat(64)));
        for (pcr, value) in [
            ("pcr-sha256/5", "0000\n"),
            ("pcr-sha256/15", "0000\n"),
            ("pcr-sha256/7", "CD34\n"),
            ("pcr-sha256/11", "1B1B\n"),
            ("pcr-sha1/0", "EF56\n"),
        ] {
            assert_eq!(member(pcr), Some(value.as_bytes().to_vec()), "{pcr}");
        }
        assert_eq!(
            &captured.evidence[3..5],
            [
                "PCR 5 written over with noughts in 1 banks, as an identifier of the machine fed it: it was not nought, and the logs extend it 1 times",
                "PCR 15 written over with noughts in 1 banks, as an identifier of the machine fed it: it was not nought, and the logs extend it 1 times",
            ]
        );
        assert_eq!(crate::capture::found(&check, &captured.archive), Vec::new());
    }

    #[test]
    fn a_tpm_without_logs_banks_or_an_answer_says_so_and_a_machine_without_one_is_unmet() {
        let (_, _, check) = known();
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let unmet = captured(&machine, &check);
        assert_eq!(unmet.unmet.as_deref(), Some("the machine has no TPM"));
        assert!(unmet.archive.is_empty());
        // A TPM whose firmware log is a directory, which no read takes,
        // whose measure log holds nothing of the machine, and with no bank
        // and no device.
        std::fs::create_dir_all(machine.path(CLASS)).expect("laid out");
        std::fs::create_dir_all(machine.path(KERNEL_LOG)).expect("laid out");
        std::fs::create_dir_all(machine.path("/run/log/systemd")).expect("laid out");
        machine
            .write(MEASURE_LOG, "\u{1e}{\"pcr\":11}\n")
            .expect("written");
        let said = captured(&machine, &check);
        assert_eq!(said.unmet, None);
        assert_eq!(said.evidence.len(), 4, "{:?}", said.evidence);
        assert!(
            said.evidence[0].starts_with("the firmware's event log was not read: "),
            "{:?}",
            said.evidence
        );
        assert_eq!(
            said.evidence[1],
            "systemd's measure log: 12 bytes, no identifier of the machine in it"
        );
        assert_eq!(said.evidence[2], "0 PCRs of 0 banks (none)");
        assert!(
            said.evidence[3].starts_with("the TPM's fixed properties were not asked: "),
            "{:?}",
            said.evidence
        );
        let members: Vec<&str> = said.archive.members().map(|(name, _)| name).collect();
        assert_eq!(members, ["run/log/systemd/tpm2-measure.log"]);
        // Without a measure log, it is said to be missing.
        std::fs::remove_file(machine.path(MEASURE_LOG)).expect("removed");
        assert_eq!(
            captured(&machine, &check).evidence[1],
            "systemd's measure log is not there"
        );
    }
}
