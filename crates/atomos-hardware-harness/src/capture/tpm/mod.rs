// SPDX-License-Identifier: Apache-2.0

//! `capture tpm`: what the machine's TPM measured and what it is -- the
//! decemberplan's #13, for M8.40's event-log fixture and seed and for
//! checking PCR 11's prediction against the real stub (M4.27, M9.19).
//!
//! - the firmware's TCG event log ([`FIRMWARE_LOG`]) and systemd's measure
//!   log ([`MEASURE_LOG`]), each kept under its path with every identifier
//!   of the machine written over in place ([`Check::scrubbed`]): a GPT's
//!   disk and partition GUIDs, a boot entry's partition and network
//!   address, the machine id and the file systems systemd measured. A
//!   scrub keeps every length, so each log still reads as its format
//!   lays it out; the digests the identifiers fed stay as the firmware and
//!   systemd wrote them, and so do the PCRs they extended. A digest of an
//!   identifier is no identifier the check can find, and it does not leave
//!   the private archive: the copy a repository holds is a generator's,
//!   which makes the digests again over what the scrub left, through the
//!   one reader of the event log (atomos-attestation's, M8.40);
//! - every PCR of every bank, as sysfs shows them
//!   (`/sys/class/tpm/tpm0/pcr-<bank>/<n>`);
//! - the TPM's fixed properties -- its maker, family and firmware version
//!   -- by `TPM2_GetCapability` ([`command::fixed_properties`]): its answer
//!   as it gave it, and a table of them.
//!
//! Never the endorsement key: the privacy check knows it, made again, and
//! refuses an archive that holds any piece of it.

pub mod command;

use std::io::{Read, Write};
use std::path::Path;

use self::command::{DEVICE, Error};
use super::Captured;
use super::archive::Archive;
use super::privacy::{Check, places_said};
use crate::machine::Machine;

/// The TPM's directory in sysfs.
pub const CLASS: &str = "/sys/class/tpm/tpm0";

/// The firmware's event log, as the kernel shows it.
pub const FIRMWARE_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";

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
    captured_through(machine, check, |path| {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
    })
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
    for (path, what) in [
        (FIRMWARE_LOG, "the firmware's event log"),
        (MEASURE_LOG, "systemd's measure log"),
    ] {
        evidence.push(log(machine, check, &mut archive, path, what));
    }
    let mut banks: Vec<String> = machine
        .names(CLASS)
        .into_iter()
        .filter_map(|name| name.strip_prefix("pcr-").map(str::to_owned))
        .collect();
    banks.sort();
    let mut pcrs = 0;
    for bank in &banks {
        pcrs += archive.copied_directory(machine, &format!("{CLASS}/pcr-{bank}"));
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
    match open(&machine.path(DEVICE))
        .map_err(Error::Reached)
        .and_then(|mut device| command::fixed_properties(&mut device))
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

/// The log at `path`, `what` it is, put into `archive` with every
/// identifier `check` knows written over: the sentence that says how long
/// it is and what was taken out of it, or why it is not there.
fn log(machine: &Machine, check: &Check, archive: &mut Archive, path: &str, what: &str) -> String {
    match std::fs::read(machine.path(path)) {
        Ok(bytes) => {
            let (scrubbed, taken) = check.scrubbed(&bytes);
            archive.put(path.trim_start_matches('/'), scrubbed);
            let said = places_said(&taken).map_or_else(
                || "no identifier of the machine in it".to_owned(),
                |places| {
                    format!(
                        "{places}; the digests over what was written over stay as written, for the private archive alone (accepted by the coordinator, 2026-12-23)"
                    )
                },
            );
            format!("{what}: {} bytes, {said}", bytes.len())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            format!("{what} is not there")
        }
        Err(error) => format!("{what} was not read: {}", atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use super::command::tests::{Scripted, response};
    use super::{CLASS, FIRMWARE_LOG, MEASURE_LOG, PROPERTIES, captured, captured_through};
    use crate::capture::privacy::{Check, Identifier, Kind, Value};
    use crate::machine::Machine;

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
            &[(FIRMWARE_LOG, &gpt), (MEASURE_LOG, measured.as_bytes())],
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
        let mut scrubbed = b"EFI PART".to_vec();
        scrubbed.extend([0; 16]);
        scrubbed.extend(b" end");
        assert_eq!(member(FIRMWARE_LOG.trim_start_matches('/')), Some(scrubbed));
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
            Some(b"CD34\n".to_vec())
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
        assert_eq!(captured.archive.len(), 8);
        assert_eq!(
            captured.evidence,
            [
                "the firmware's event log: 28 bytes, written over where the check found an identifier of the machine, in 1 place: partition UUID in 1 place; the digests over what was written over stay as written, for the private archive alone (accepted by the coordinator, 2026-12-23)",
                &format!(
                    "systemd's measure log: {} bytes, written over where the check found an identifier of the machine, in 1 place: machine id in 1 place; the digests over what was written over stay as written, for the private archive alone (accepted by the coordinator, 2026-12-23)",
                    measured.len()
                ),
                "3 PCRs of 2 banks (sha1, sha256)",
                "1 fixed properties of the TPM",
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
        std::fs::create_dir_all(machine.path(FIRMWARE_LOG)).expect("laid out");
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
