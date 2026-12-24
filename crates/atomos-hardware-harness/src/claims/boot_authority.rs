// SPDX-License-Identifier: Apache-2.0

//! `boot-authority`: the firmware measured into PCR 7 the `db` entry that
//! verified each image it started, never the image's signer (research
//! ms-own-keys, claim L2; roadmap M9.67; Q-489's condition as amended
//! 2026-12-20; decisions 0065 and 0263).
//!
//! The TCG PC Client Platform Firmware Profile has the firmware measure,
//! for every image it verifies under Secure Boot, the entry of `db` that
//! verified it into PCR 7 as an `EV_EFI_VARIABLE_AUTHORITY` event whose
//! variable data is the `EFI_SIGNATURE_DATA` of that entry -- its owner's
//! GUID and the certificate or hash -- once: an entry measured before is
//! not measured again. So images signed by two leaves under one `db`
//! certificate give one PCR 7, and a machine sealed to PCR 7 opens under an
//! image of either signer. Q-489 lets the Management Plane sign with its
//! own leaf only once this holds on real firmware; a firmware that measured
//! the signer's leaf instead would give each signer a PCR 7 of its own.
//!
//! The claim reads the firmware's event log
//! ([`atomos_image::event_log`]), replays PCR 7 from it and holds the
//! replay to the kernel's PCR 7 -- a log that does not replay it is not the
//! record of this boot. It takes the `db` the firmware measured
//! (`EV_EFI_VARIABLE_DRIVER_CONFIG`, read as signature lists by
//! [`atomos_image::signature_list`]) and holds every authority measured of
//! `db` to it, byte for byte. An authority of another variable -- a
//! loader's own, such as shim's -- is counted and not judged. Secure Boot
//! and setup mode are read from efivarfs. No certificate, serial or key is
//! said: an authority is said by the SHA-256 of its data. Every SHA-256 is
//! the kernel's, asked through `AF_ALG`: the harness links no cryptography
//! library of its own (decision 0263).

use atomos_image::event_log::{
    self, Event, NO_ACTION, VARIABLE_AUTHORITY, VARIABLE_DRIVER_CONFIGURATION, Variable,
};
use atomos_image::{boot_order, signature_list};

use crate::command::Settings;
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "boot-authority";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["M9.67", "Q-489", "0065", "0263"];

/// Where the kernel hands on the firmware's event log.
pub const EVENT_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";

/// Where the kernel reads PCR 7's SHA-256 bank: hexadecimal, one line.
pub const PCR_7: &str = "/sys/class/tpm/tpm0/pcr-sha256/7";

/// Where efivarfs keeps the firmware's variables.
pub const VARIABLES: &str = "/sys/firmware/efi/efivars";

/// The variable that says whether the firmware verifies what it starts.
pub const SECURE_BOOT: &str = "SecureBoot";

/// The variable that says whether the firmware takes keys unsigned.
pub const SETUP_MODE: &str = "SetupMode";

/// The PCR the firmware measures its Secure Boot policy into.
const PCR: u32 = 7;

/// Where efivarfs keeps `EFI_GLOBAL_VARIABLE`'s variable `name`.
fn global(name: &str) -> String {
    format!("{VARIABLES}/{name}-{}", boot_order::VENDOR)
}

/// A count as a measure holds it.
fn count(number: usize) -> i64 {
    i64::try_from(number).unwrap_or(i64::MAX)
}

/// The bytes of the machine's file `path`, or why not said in `evidence`.
fn file(machine: &Machine, path: &str, evidence: &mut Vec<String>) -> Option<Vec<u8>> {
    match std::fs::read(machine.path(path)) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            evidence.push(format!(
                "{path} could not be read: {}",
                atomos_error::said(&error)
            ));
            None
        }
    }
}

/// The boolean a UEFI variable `path` holds -- four bytes of attributes,
/// then one byte, 1 for on -- or why not said in `evidence`.
fn boolean(path: &str, bytes: &[u8], evidence: &mut Vec<String>) -> Result<bool, Verdict> {
    match bytes {
        [_, _, _, _, 0] => Ok(false),
        [_, _, _, _, 1] => Ok(true),
        _ => {
            evidence.push(format!(
                "{path} holds no UEFI boolean: {} bytes, where a boolean is its attributes' four and one",
                bytes.len()
            ));
            Err(Verdict::Invalid)
        }
    }
}

/// The variable `event` measures, held to the digest it extended, or why
/// not said in `evidence`. The replay proves the log's digests and the
/// claim judges its data, so the data must be what was extended: the
/// profile has a variable's event extend the SHA-256 of its
/// `UEFI_VARIABLE_DATA` (PFP section 10.4.4), and a firmware that logs one
/// thing and extends another says nothing the claim may judge.
fn variable_measured_by(
    event: &Event,
    digest: &Digest,
    evidence: &mut Vec<String>,
) -> Result<Variable, Verdict> {
    let variable = Variable::read(&event.data).map_err(|error| {
        evidence.push(format!(
            "an event of PCR 7 that measures a variable is no UEFI_VARIABLE_DATA: {}",
            atomos_error::said(&error)
        ));
        Verdict::Invalid
    })?;
    let measured = digest(&event.data).map_err(|error| unasked(&error, evidence))?;
    if event.sha256 != Some(measured) {
        evidence.push(format!(
            "the event of PCR 7 that measures {:?} under {} extended another digest than its data's: the replay proves the digests, the claim judges the data, and here they are not one",
            variable.name,
            variable.vendor.written()
        ));
        return Err(Verdict::Invalid);
    }
    Ok(variable)
}

/// The verdict where the kernel's SHA-256 could not be asked, why said in
/// `evidence`: what the claim would judge by is not known.
fn unasked(error: &std::io::Error, evidence: &mut Vec<String>) -> Verdict {
    evidence.push(format!(
        "the kernel's SHA-256 could not be asked: {}",
        atomos_error::said(error)
    ));
    Verdict::Invalid
}

/// Whether `variable` is `db`, under `EFI_IMAGE_SECURITY_DATABASE_GUID`.
fn is_database(variable: &Variable) -> bool {
    variable.name == signature_list::DATABASE
        && variable.vendor.written() == signature_list::DATABASE_VENDOR
}

/// What the claim counted of PCR 7's authorities.
#[derive(Debug, Default)]
struct Authorities {
    /// Every authority event of PCR 7.
    events: usize,
    /// The data of each authority of `db` that is an entry of the `db`
    /// measured, in the log's order.
    from_database: Vec<Vec<u8>>,
    /// Authorities of `db` that are no entry of it.
    foreign: usize,
    /// Authorities of `db` that are an entry measured before.
    repeated: usize,
    /// Authorities of another variable: a loader's own.
    of_a_loader: usize,
}

/// A SHA-256 as the claim asks it: the kernel's, in the program
/// (`atomos_syscall::net::alg::sha256`), since the harness links no
/// cryptography library of its own (decision 0263); a failing one in a
/// test.
type Digest = dyn Fn(&[u8]) -> Result<[u8; 32], std::io::Error>;

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Record {
    judged_by(machine, &atomos_syscall::net::alg::sha256)
}

/// The claim asked of the machine, its SHA-256 `digest`.
fn judged_by(machine: &Machine, digest: &Digest) -> Record {
    let mut evidence = Vec::new();
    let (verdict, measures) =
        judgement(machine, digest, &mut evidence).unwrap_or_else(|verdict| (verdict, Vec::new()));
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures,
        evidence,
    }
}

/// The verdict and the measures, each step said in `evidence`; a verdict
/// alone where the machine gave nothing to judge by.
fn judgement(
    machine: &Machine,
    digest: &Digest,
    evidence: &mut Vec<String>,
) -> Result<(Verdict, Vec<Measure>), Verdict> {
    let (secure_boot_path, setup_mode_path) = (global(SECURE_BOOT), global(SETUP_MODE));
    let files = (
        file(machine, EVENT_LOG, evidence),
        file(machine, PCR_7, evidence),
        file(machine, &secure_boot_path, evidence),
        file(machine, &setup_mode_path, evidence),
    );
    let (Some(log), Some(kernel), Some(secure_boot), Some(setup_mode)) = files else {
        evidence.push(
            "nothing to judge the firmware's measurements by: the claim needs the event log, PCR 7 and the Secure Boot variables"
                .to_owned(),
        );
        return Err(Verdict::Unmet);
    };
    let Some(kernel) = hex::decode(String::from_utf8_lossy(&kernel).trim())
        .ok()
        .and_then(|value| <[u8; 32]>::try_from(value).ok())
    else {
        evidence.push(format!("{PCR_7} holds no SHA-256 value"));
        return Err(Verdict::Invalid);
    };
    let secure_boot = boolean(&secure_boot_path, &secure_boot, evidence)?;
    let setup_mode = boolean(&setup_mode_path, &setup_mode, evidence)?;
    let log = event_log::read(&log).map_err(|error| {
        evidence.push(format!(
            "the event log is not read: {}",
            atomos_error::said(&error)
        ));
        Verdict::Invalid
    })?;
    let Some(replayed) = log
        .replayed(PCR, digest)
        .map_err(|error| unasked(&error, evidence))?
    else {
        evidence.push(
            "an event of PCR 7 gives no SHA-256 digest, so the log does not replay PCR 7"
                .to_owned(),
        );
        return Err(Verdict::Invalid);
    };
    let (replayed, kernel) = (hex::encode(replayed), hex::encode(kernel));
    if replayed != kernel {
        evidence.push(format!(
            "the event log replays PCR 7 to {replayed}, and the kernel reads {kernel}: the log is not the record of this boot, and says nothing of the firmware"
        ));
        return Err(Verdict::Invalid);
    }
    evidence.push(format!(
        "the event log replays PCR 7 to {replayed}, and the kernel reads {kernel}: the log is the record of this boot"
    ));
    let measured: Vec<&Event> = log.events.iter().filter(|event| event.pcr == PCR).collect();
    let entries = database(&measured, digest, evidence)?;
    let authorities = authorities(&measured, &entries, digest, evidence)?;
    evidence.push(format!(
        "Secure Boot is {}, setup mode {}",
        if secure_boot { "on" } else { "off" },
        if setup_mode { "on" } else { "off" }
    ));
    let verdict = verdict(secure_boot, &authorities, evidence);
    let extended = measured
        .iter()
        .filter(|event| event.kind != NO_ACTION)
        .count();
    Ok((
        verdict,
        vec![
            Measure::new(
                "authorities-from-db",
                count(authorities.from_database.len()),
                Unit::Count,
            ),
            Measure::new("authority-events", count(authorities.events), Unit::Count),
            Measure::new(
                "authorities-of-a-loader",
                count(authorities.of_a_loader),
                Unit::Count,
            ),
            Measure::new("db-entries", count(entries.len()), Unit::Count),
            Measure::new("pcr7-events", count(extended), Unit::Count),
            Measure::new("secure-boot", i64::from(secure_boot), Unit::Count),
            Measure::new("setup-mode", i64::from(setup_mode), Unit::Count),
        ],
    ))
}

/// The `EFI_SIGNATURE_DATA` of every entry of the `db` the firmware
/// measured among `measured` -- each entry's owner, then its data -- and
/// what it measured said in `evidence`.
fn database(
    measured: &[&Event],
    digest: &Digest,
    evidence: &mut Vec<String>,
) -> Result<Vec<Vec<u8>>, Verdict> {
    let mut entries = Vec::new();
    let mut found = false;
    for event in measured
        .iter()
        .filter(|event| event.kind == VARIABLE_DRIVER_CONFIGURATION)
    {
        let variable = variable_measured_by(event, digest, evidence)?;
        if is_database(&variable) {
            let lists = signature_list::read(&variable.data).map_err(|error| {
                evidence.push(format!(
                    "the db the firmware measured is no signature database: {}",
                    atomos_error::said(&error)
                ));
                Verdict::Invalid
            })?;
            found = true;
            entries.extend(lists.iter().flat_map(|list| {
                list.signatures
                    .iter()
                    .map(|signature| [&signature.owner.bytes()[..], &signature.data].concat())
            }));
        }
    }
    evidence.push(if found {
        format!(
            "the firmware measured db into PCR 7 with {} entries",
            entries.len()
        )
    } else {
        "the firmware measured no db into PCR 7".to_owned()
    });
    Ok(entries)
}

/// Every authority among `measured`, held to `entries`, each said in
/// `evidence` by the SHA-256 of its data.
fn authorities(
    measured: &[&Event],
    entries: &[Vec<u8>],
    digest: &Digest,
    evidence: &mut Vec<String>,
) -> Result<Authorities, Verdict> {
    let mut authorities = Authorities::default();
    for event in measured
        .iter()
        .filter(|event| event.kind == VARIABLE_AUTHORITY)
    {
        authorities.events += 1;
        let variable = variable_measured_by(event, digest, evidence)?;
        let sha256 = digest(&variable.data).map_err(|error| unasked(&error, evidence))?;
        let said = format!(
            "authority {}: {:?} under {}, its EFI_SIGNATURE_DATA's SHA-256 {}",
            authorities.events,
            variable.name,
            variable.vendor.written(),
            hex::encode(sha256)
        );
        if !is_database(&variable) {
            authorities.of_a_loader += 1;
            evidence.push(format!("{said}: a loader's, not judged"));
        } else if !entries.contains(&variable.data) {
            authorities.foreign += 1;
            evidence.push(format!("{said}: not from db"));
        } else if authorities.from_database.contains(&variable.data) {
            authorities.repeated += 1;
            authorities.from_database.push(variable.data);
            evidence.push(format!("{said}: from db, measured before"));
        } else {
            authorities.from_database.push(variable.data);
            evidence.push(format!("{said}: from db"));
        }
    }
    Ok(authorities)
}

/// The verdict on `authorities` with Secure Boot `secure_boot`, its reason
/// said in `evidence`.
fn verdict(secure_boot: bool, authorities: &Authorities, evidence: &mut Vec<String>) -> Verdict {
    let (verdict, why) = if authorities.foreign > 0 {
        (
            Verdict::Failed,
            "the firmware measured something other than a db entry, likely the image's signer: images of two signers would give two PCR 7 values",
        )
    } else if authorities.repeated > 0 {
        (
            Verdict::Failed,
            "the firmware measured one db entry twice, which the profile says it must not",
        )
    } else if !secure_boot {
        (
            Verdict::Unmet,
            "the firmware verifies nothing with Secure Boot off, so it measures no authority",
        )
    } else if authorities.from_database.is_empty() {
        (
            Verdict::Failed,
            "Secure Boot is on and the firmware measured no authority from db: an image was verified and no authority measured",
        )
    } else {
        (
            Verdict::Held,
            "every authority of db the firmware measured is a db entry, each once: images of two signers under one db certificate give one PCR 7",
        )
    };
    evidence.push(why.to_owned());
    verdict
}

#[cfg(test)]
mod tests {
    use atomos_image::event_log::{
        NO_ACTION, SEPARATOR, SHA256_ALGORITHM, VARIABLE_AUTHORITY, VARIABLE_DRIVER_CONFIGURATION,
    };
    use atomos_image::gpt::Guid;
    use atomos_image::signature_list::{self, List, Signature, X509};
    use proptest::prelude::*;

    use super::{EVENT_LOG, PCR_7, SECURE_BOOT, SETUP_MODE, global, judged_by, run};
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::record::{Measure, Record, Unit, Verdict};

    /// `EFI_IMAGE_SECURITY_DATABASE_GUID`, d719b2cb-3d3a-4596-a3bc-dad00e67656f,
    /// as a variable's event stores it.
    const DATABASE: [u8; 16] = [
        0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65,
        0x6f,
    ];

    /// `EFI_GLOBAL_VARIABLE`, 8be4df61-93ca-11d2-aa0d-00e098032b8c, stored.
    const GLOBAL: [u8; 16] = [
        0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b,
        0x8c,
    ];

    /// shim's vendor, 605dab50-e046-4300-abb6-3dd810dd8b23, stored: the
    /// vendor of the authorities shim measures of its own.
    const SHIM: [u8; 16] = [
        0x50, 0xab, 0x5d, 0x60, 0x46, 0xe0, 0x00, 0x43, 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b,
        0x23,
    ];

    /// `EV_EFI_BOOT_SERVICES_APPLICATION`: an image the firmware started,
    /// measured into PCR 4.
    const BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;

    /// One event as a firmware logs it: its PCR, its type and its data.
    type Logged = (u32, u32, Vec<u8>);

    /// An entry of `db`: its owner, as a UUID is written, and its
    /// certificate.
    type Entry = ([u8; 16], Vec<u8>);

    /// The SHA-256 of `bytes`, the kernel's, as the claim asks it.
    fn sha256(bytes: &[u8]) -> [u8; 32] {
        atomos_syscall::net::alg::sha256(bytes).expect("the kernel's SHA-256")
    }

    /// `n` as a `u32` field.
    fn field(n: usize) -> [u8; 4] {
        u32::try_from(n).expect("a small count").to_le_bytes()
    }

    /// The Spec ID event of a log of `algorithms` (PFP section 10.4.5.1).
    fn header(algorithms: &[(u16, u16)]) -> Vec<u8> {
        let mut body = b"Spec ID Event03\0".to_vec();
        body.extend([0, 0, 0, 0, 0, 2, 0, 2]);
        body.extend(field(algorithms.len()));
        for (identifier, size) in algorithms {
            body.extend(identifier.to_le_bytes());
            body.extend(size.to_le_bytes());
        }
        body.push(0);
        let mut log = 0u32.to_le_bytes().to_vec();
        log.extend(NO_ACTION.to_le_bytes());
        log.extend([0; 20]);
        log.extend(field(body.len()));
        log.extend(body);
        log
    }

    /// One `TCG_PCR_EVENT2` (PFP section 10.2.2).
    fn event(pcr: u32, kind: u32, digests: &[(u16, &[u8])], data: &[u8]) -> Vec<u8> {
        let mut event = pcr.to_le_bytes().to_vec();
        event.extend(kind.to_le_bytes());
        event.extend(field(digests.len()));
        for (algorithm, digest) in digests {
            event.extend(algorithm.to_le_bytes());
            event.extend(*digest);
        }
        event.extend(field(data.len()));
        event.extend(data);
        event
    }

    /// A log of the SHA-256 bank of `events`, each event's digest the
    /// SHA-256 of its data, as a firmware measures a variable (PFP section
    /// 10.4.4).
    fn log(events: &[Logged]) -> Vec<u8> {
        let mut log = header(&[(SHA256_ALGORITHM, 32)]);
        for (pcr, kind, data) in events {
            log.extend(event(
                *pcr,
                *kind,
                &[(SHA256_ALGORITHM, &sha256(data))],
                data,
            ));
        }
        log
    }

    /// PCR 7 as a TPM extends it with `events`: from noughts, each of its
    /// events but no action's, `SHA-256(old || digest)`.
    fn pcr_7(events: &[Logged]) -> [u8; 32] {
        events
            .iter()
            .filter(|(pcr, kind, _)| *pcr == 7 && *kind != NO_ACTION)
            .fold([0; 32], |value, (_, _, data)| {
                sha256(&[&value[..], &sha256(data)[..]].concat())
            })
    }

    /// A `UEFI_VARIABLE_DATA` (PFP section 10.4.4).
    fn variable(vendor: [u8; 16], name: &str, data: &[u8]) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut variable = vendor.to_vec();
        variable.extend(
            u64::try_from(units.len())
                .expect("a short name")
                .to_le_bytes(),
        );
        variable.extend(u64::try_from(data.len()).expect("short data").to_le_bytes());
        variable.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
        variable.extend(data);
        variable
    }

    /// A `db` of `entries`, a list of X.509 each, by the product's writer of
    /// signature lists.
    fn database(entries: &[Entry]) -> Vec<u8> {
        let lists: Vec<List> = entries
            .iter()
            .map(|(owner, certificate)| List {
                kind: X509,
                header: Vec::new(),
                size: 16 + certificate.len(),
                signatures: vec![Signature {
                    owner: Guid::from_uuid(*owner),
                    data: certificate.clone(),
                }],
            })
            .collect();
        signature_list::bytes(&lists)
    }

    /// An entry's `EFI_SIGNATURE_DATA`: its owner as stored, then its
    /// certificate.
    fn signature_data((owner, certificate): &Entry) -> Vec<u8> {
        [&Guid::from_uuid(*owner).bytes()[..], certificate].concat()
    }

    /// Two entries of `db`: the project's Secure Boot CA and another.
    fn entries() -> Vec<Entry> {
        vec![
            ([1; 16], b"the project's Secure Boot CA".to_vec()),
            ([2; 16], b"another vendor's CA".to_vec()),
        ]
    }

    /// A boot as the profile has a firmware log it: PCR 7's Secure Boot
    /// policy -- `SecureBoot`, `PK`, `KEK`, `db` of `entries`, `dbx` -- and
    /// its separator, then each of `authorities` measured as an authority
    /// of `db` before the image it verified is measured into PCR 4.
    fn firmware(entries: &[Entry], authorities: &[Vec<u8>]) -> Vec<Logged> {
        let configured = |vendor, name, data: &[u8]| {
            (
                7,
                VARIABLE_DRIVER_CONFIGURATION,
                variable(vendor, name, data),
            )
        };
        let mut events = vec![
            configured(GLOBAL, "SecureBoot", &[1]),
            configured(GLOBAL, "PK", b"the platform key"),
            configured(GLOBAL, "KEK", b"the key exchange keys"),
            configured(DATABASE, "db", &database(entries)),
            configured(DATABASE, "dbx", b""),
            (7, SEPARATOR, vec![0; 4]),
        ];
        for authority in authorities {
            events.push((7, VARIABLE_AUTHORITY, variable(DATABASE, "db", authority)));
            events.push((4, BOOT_SERVICES_APPLICATION, b"an image".to_vec()));
        }
        events
    }

    /// `bytes` written to the machine's file `path`, its directory made.
    fn write(machine: &Machine, path: &str, bytes: &[u8]) {
        let file = machine.path(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("laid out");
        std::fs::write(file, bytes).expect("written");
    }

    /// `machine` laid out as the kernel shows a boot that logged `log`, its
    /// PCR 7 `pcr`, with Secure Boot `secure_boot` and setup mode off.
    fn lay_out(machine: &Machine, log: &[u8], pcr: [u8; 32], secure_boot: bool) {
        write(machine, EVENT_LOG, log);
        write(
            machine,
            PCR_7,
            format!("{}\n", hex::encode_upper(pcr)).as_bytes(),
        );
        write(
            machine,
            &global(SECURE_BOOT),
            &[6, 0, 0, 0, u8::from(secure_boot)],
        );
        write(machine, &global(SETUP_MODE), &[6, 0, 0, 0, 0]);
    }

    /// The claim's record of a boot of `events`, its PCR 7 the TPM's, with
    /// Secure Boot `secure_boot`.
    fn judged(events: &[Logged], secure_boot: bool) -> Record {
        judged_after(|machine| lay_out(machine, &log(events), pcr_7(events), secure_boot))
    }

    /// The claim's record of a machine `laid` lays out.
    fn judged_after(laid: impl FnOnce(&Machine)) -> Record {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        laid(&machine);
        run(&machine, &Settings::default())
    }

    /// The record's measures, each a count.
    fn counts(record: &Record) -> Vec<(&str, i64)> {
        record
            .measures
            .iter()
            .map(|measure| {
                assert_eq!(measure.unit, Unit::Count);
                (measure.name.as_str(), measure.value)
            })
            .collect()
    }

    /// How an authority is said: its variable, its vendor and the SHA-256
    /// of its data.
    fn said(number: usize, name: &str, vendor: &str, data: &[u8]) -> String {
        format!(
            "authority {number}: {name:?} under {vendor}, its EFI_SIGNATURE_DATA's SHA-256 {}",
            hex::encode(sha256(data))
        )
    }

    /// A firmware that measured each db entry that verified an image, once,
    /// holds; a loader's own authority is counted and not judged; every
    /// authority is said by its digest, and no certificate is said.
    /// Technique: decision-table. Oracle: specification.
    #[test]
    fn a_firmware_that_measures_each_db_entry_once_holds() {
        let entries = entries();
        let mut events = firmware(
            &entries,
            &[signature_data(&entries[0]), signature_data(&entries[1])],
        );
        events.push((
            7,
            VARIABLE_AUTHORITY,
            variable(SHIM, "Shim", b"the distribution's CA"),
        ));
        let record = judged(&events, true);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "boot-authority");
        assert_eq!(record.requirements, ["M9.67", "Q-489", "0065", "0263"]);
        assert_eq!(
            counts(&record),
            [
                ("authorities-from-db", 2),
                ("authority-events", 3),
                ("authorities-of-a-loader", 1),
                ("db-entries", 2),
                ("pcr7-events", 9),
                ("secure-boot", 1),
                ("setup-mode", 0)
            ]
        );
        let pcr = hex::encode(pcr_7(&events));
        let database = signature_list::DATABASE_VENDOR;
        assert_eq!(
            record.evidence,
            [
                format!(
                    "the event log replays PCR 7 to {pcr}, and the kernel reads {pcr}: the log is the record of this boot"
                ),
                "the firmware measured db into PCR 7 with 2 entries".to_owned(),
                format!(
                    "{}: from db",
                    said(1, "db", database, &signature_data(&entries[0]))
                ),
                format!(
                    "{}: from db",
                    said(2, "db", database, &signature_data(&entries[1]))
                ),
                format!(
                    "{}: a loader's, not judged",
                    said(
                        3,
                        "Shim",
                        "605dab50-e046-4300-abb6-3dd810dd8b23",
                        b"the distribution's CA"
                    )
                ),
                "Secure Boot is on, setup mode off".to_owned(),
                "every authority of db the firmware measured is a db entry, each once: images of two signers under one db certificate give one PCR 7".to_owned(),
            ]
        );
        assert!(
            record
                .evidence
                .iter()
                .all(|line| !line.contains(" CA") && !line.contains(&hex::encode(b"CA"))),
            "no certificate is said: {record:?}"
        );
    }

    /// A machine without the event log, PCR 7 or the Secure Boot variables
    /// is unmet, saying each file it could not read, and measures nothing.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_without_the_log_or_pcr_7_is_unmet_saying_which_file() {
        let nothing = "nothing to judge the firmware's measurements by: the claim needs the event log, PCR 7 and the Secure Boot variables";
        let missing = |path: &str| {
            format!("{path} could not be read: No such file or directory (os error 2)")
        };
        let empty = judged_after(|_| {});
        assert_eq!(empty.verdict, Verdict::Unmet);
        assert_eq!(
            empty.evidence,
            [
                missing(EVENT_LOG),
                missing(PCR_7),
                missing(&global(SECURE_BOOT)),
                missing(&global(SETUP_MODE)),
                nothing.to_owned()
            ]
        );
        assert_eq!(empty.measures, Vec::<Measure>::new());
        let without_pcr = judged_after(|machine| {
            let events = firmware(&entries(), &[]);
            lay_out(machine, &log(&events), pcr_7(&events), true);
            std::fs::remove_file(machine.path(PCR_7)).expect("removed");
        });
        assert_eq!(without_pcr.verdict, Verdict::Unmet);
        assert_eq!(without_pcr.evidence, [missing(PCR_7), nothing.to_owned()]);
    }

    /// Each way the machine's files say nothing of this boot is invalid,
    /// with why, and measures nothing: PCR 7 that is no value, a variable
    /// that is no boolean, a log that is not read, an event with no
    /// SHA-256 digest, a log that does not replay the kernel's PCR 7, a
    /// variable's event that is no variable, a db that is no database, and
    /// an authority whose data is not what it extended.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn what_says_nothing_of_this_boot_is_invalid_with_why() {
        let events = firmware(&entries(), &[signature_data(&entries()[0])]);
        let invalid = |record: &Record, why: &str| {
            assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
            assert_eq!(record.evidence.last().map(String::as_str), Some(why));
            assert_eq!(record.measures, Vec::<Measure>::new(), "{record:?}");
        };
        let laid = |machine: &Machine| lay_out(machine, &log(&events), pcr_7(&events), true);
        invalid(
            &judged_after(|machine| {
                laid(machine);
                write(machine, PCR_7, b"not hexadecimal\n");
            }),
            "/sys/class/tpm/tpm0/pcr-sha256/7 holds no SHA-256 value",
        );
        invalid(
            &judged_after(|machine| {
                laid(machine);
                write(machine, &global(SECURE_BOOT), &[6, 0, 1]);
            }),
            &format!(
                "{} holds no UEFI boolean: 3 bytes, where a boolean is its attributes' four and one",
                global(SECURE_BOOT)
            ),
        );
        invalid(
            &judged_after(|machine| {
                laid(machine);
                write(machine, &global(SETUP_MODE), &[6, 0, 0, 0, 2]);
            }),
            &format!(
                "{} holds no UEFI boolean: 5 bytes, where a boolean is its attributes' four and one",
                global(SETUP_MODE)
            ),
        );
        invalid(
            &judged_after(|machine| {
                laid(machine);
                write(machine, EVENT_LOG, b"not a log");
            }),
            "the event log is not read: cut short at byte 8: the first event's SHA-1 digest runs past the end",
        );
        let unreplayed = [
            header(&[(0x0004, 20), (SHA256_ALGORITHM, 32)]),
            event(7, SEPARATOR, &[(0x0004, &[0; 20])], &[0; 4]),
        ]
        .concat();
        invalid(
            &judged_after(|machine| lay_out(machine, &unreplayed, [0; 32], true)),
            "an event of PCR 7 gives no SHA-256 digest, so the log does not replay PCR 7",
        );
        let replayed = hex::encode(pcr_7(&events));
        invalid(
            &judged_after(|machine| lay_out(machine, &log(&events), [7; 32], true)),
            &format!(
                "the event log replays PCR 7 to {replayed}, and the kernel reads {}: the log is not the record of this boot, and says nothing of the firmware",
                hex::encode([7; 32])
            ),
        );
        let no_variable = "an event of PCR 7 that measures a variable is no UEFI_VARIABLE_DATA: cut short at byte 0: the variable's GUID runs past the end";
        invalid(
            &judged(
                &[(7, VARIABLE_DRIVER_CONFIGURATION, b"a few bytes".to_vec())],
                true,
            ),
            no_variable,
        );
        invalid(
            &judged(&[(7, VARIABLE_AUTHORITY, b"a few bytes".to_vec())], true),
            no_variable,
        );
        invalid(
            &judged(
                &[(
                    7,
                    VARIABLE_DRIVER_CONFIGURATION,
                    variable(DATABASE, "db", b"no lists"),
                )],
                true,
            ),
            "the db the firmware measured is no signature database: not a UEFI signature database: at byte 0, a list is cut short of its sizes",
        );
        // The firmware extended the SHA-256 of the image's signer and logged
        // a db entry as the data: the replay holds, and the data is not
        // what PCR 7 took in.
        let leaf = variable(DATABASE, "db", b"the signer's leaf");
        let entry = variable(DATABASE, "db", &signature_data(&entries()[0]));
        let mut misled = firmware(&entries(), &[]);
        misled.push((7, VARIABLE_AUTHORITY, leaf.clone()));
        let mut logged = log(&misled[..misled.len() - 1]);
        logged.extend(event(
            7,
            VARIABLE_AUTHORITY,
            &[(SHA256_ALGORITHM, &sha256(&leaf))],
            &entry,
        ));
        invalid(
            &judged_after(|machine| lay_out(machine, &logged, pcr_7(&misled), true)),
            &format!(
                "the event of PCR 7 that measures \"db\" under {} extended another digest than its data's: the replay proves the digests, the claim judges the data, and here they are not one",
                signature_list::DATABASE_VENDOR
            ),
        );
    }

    /// A kernel that cannot be asked a SHA-256 leaves the claim invalid,
    /// saying why: for the replay, for an event's data held to its digest,
    /// and for an authority's digest.
    /// Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_sha256_the_kernel_cannot_give_is_invalid_with_why() {
        let events = firmware(&entries(), &[signature_data(&entries()[0])]);
        let asked = |digest: &super::Digest| {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = Machine::under(directory.path());
            lay_out(&machine, &log(&events), pcr_7(&events), true);
            judged_by(&machine, digest)
        };
        let unasked = "the kernel's SHA-256 could not be asked: AF_ALG is not there";
        let never = asked(&|_: &[u8]| Err(std::io::Error::other("AF_ALG is not there")));
        assert_eq!(never.verdict, Verdict::Invalid, "{never:?}");
        assert_eq!(never.evidence.last().map(String::as_str), Some(unasked));
        assert_eq!(never.measures, Vec::<Measure>::new());
        // An extend digests 64 bytes, the old value and the event's digest;
        // an authority's data is of another length.
        let extends_alone = asked(&|bytes: &[u8]| {
            if bytes.len() == 64 {
                Ok(sha256(bytes))
            } else {
                Err(std::io::Error::other("AF_ALG is not there"))
            }
        });
        assert_eq!(extends_alone.verdict, Verdict::Invalid, "{extends_alone:?}");
        assert_eq!(
            extends_alone.evidence.last().map(String::as_str),
            Some(unasked)
        );
        // Every event held to its digest, and the authority's own
        // EFI_SIGNATURE_DATA, which its evidence names by digest, not.
        let authority = signature_data(&entries()[0]);
        let all_but_the_authority = asked(&move |bytes: &[u8]| {
            if bytes == authority {
                Err(std::io::Error::other("AF_ALG is not there"))
            } else {
                Ok(sha256(bytes))
            }
        });
        assert_eq!(
            all_but_the_authority.verdict,
            Verdict::Invalid,
            "{all_but_the_authority:?}"
        );
        assert_eq!(
            all_but_the_authority.evidence.last().map(String::as_str),
            Some(unasked)
        );
        assert!(
            all_but_the_authority
                .evidence
                .iter()
                .any(|line| line.starts_with("the firmware measured db into PCR 7")),
            "{all_but_the_authority:?}"
        );
    }

    /// An authority of db that is no entry of the db measured -- the
    /// image's signing leaf -- fails.
    /// Technique: decision-table. Oracle: specification.
    #[test]
    fn an_authority_that_is_no_db_entry_fails() {
        let leaf = signature_data(&([1; 16], b"the signer's leaf".to_vec()));
        let record = judged(&firmware(&entries(), std::slice::from_ref(&leaf)), true);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record.evidence.contains(&format!(
                "{}: not from db",
                said(1, "db", signature_list::DATABASE_VENDOR, &leaf)
            )),
            "{record:?}"
        );
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "the firmware measured something other than a db entry, likely the image's signer: images of two signers would give two PCR 7 values"
            )
        );
        assert_eq!(counts(&record)[0], ("authorities-from-db", 0));
    }

    /// One db entry measured twice fails: the profile has it measured once.
    /// Technique: decision-table. Oracle: specification.
    #[test]
    fn a_db_entry_measured_twice_fails() {
        let entry = signature_data(&entries()[0]);
        let record = judged(&firmware(&entries(), &[entry.clone(), entry.clone()]), true);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record.evidence.contains(&format!(
                "{}: from db, measured before",
                said(2, "db", signature_list::DATABASE_VENDOR, &entry)
            )),
            "{record:?}"
        );
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the firmware measured one db entry twice, which the profile says it must not")
        );
        assert_eq!(counts(&record)[0], ("authorities-from-db", 2));
    }

    /// With Secure Boot off the claim is unmet, and still says that the log
    /// replays the kernel's PCR 7 and measures what it read.
    /// Technique: decision-table. Oracle: specification.
    #[test]
    fn secure_boot_off_is_unmet_and_still_says_the_replay() {
        let events = firmware(&entries(), &[]);
        let record = judged(&events, false);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        let pcr = hex::encode(pcr_7(&events));
        assert_eq!(
            record.evidence,
            [
                format!(
                    "the event log replays PCR 7 to {pcr}, and the kernel reads {pcr}: the log is the record of this boot"
                ),
                "the firmware measured db into PCR 7 with 2 entries".to_owned(),
                "Secure Boot is off, setup mode off".to_owned(),
                "the firmware verifies nothing with Secure Boot off, so it measures no authority"
                    .to_owned(),
            ]
        );
        assert_eq!(counts(&record)[5], ("secure-boot", 0));
    }

    /// With Secure Boot on and no authority of db -- no db measured, a
    /// loader's authority alone -- the claim fails.
    /// Technique: decision-table. Oracle: specification.
    #[test]
    fn secure_boot_on_without_an_authority_from_db_fails() {
        let record = judged(
            &[(
                7,
                VARIABLE_AUTHORITY,
                variable(SHIM, "MokListRT", b"a machine owner's key"),
            )],
            true,
        );
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record
                .evidence
                .contains(&"the firmware measured no db into PCR 7".to_owned())
        );
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "Secure Boot is on and the firmware measured no authority from db: an image was verified and no authority measured"
            )
        );
        assert_eq!(
            counts(&record),
            [
                ("authorities-from-db", 0),
                ("authority-events", 1),
                ("authorities-of-a-loader", 1),
                ("db-entries", 0),
                ("pcr7-events", 1),
                ("secure-boot", 1),
                ("setup-mode", 0)
            ]
        );
        assert_eq!(
            record.measures[0],
            Measure::new("authorities-from-db", 0, Unit::Count)
        );
    }

    /// Any db of one to four entries, and the entries that verified the
    /// images, in the order the firmware met them.
    fn any_boot() -> impl Strategy<Value = (Vec<Entry>, Vec<usize>)> {
        proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..48), 1..5)
            .prop_flat_map(|certificates| {
                let count = certificates.len();
                let entries: Vec<Entry> = certificates
                    .into_iter()
                    .enumerate()
                    .map(|(at, certificate)| {
                        ([u8::try_from(at).expect("a few entries"); 16], certificate)
                    })
                    .collect();
                (
                    Just(entries),
                    proptest::sample::subsequence((0..count).collect::<Vec<_>>(), 1..=count)
                        .prop_shuffle(),
                )
            })
    }

    proptest! {
        /// Any db, any of its entries measured once each as the authorities
        /// of the images they verified, holds; and the same boot with one
        /// authority replaced by a certificate no db holds -- the signer's
        /// leaf -- fails.
        /// Technique: property, metamorphic. Oracle: specification, relation.
        #[test]
        fn any_db_measured_entry_by_entry_holds_and_a_signer_in_its_place_fails(
            (entries, verified) in any_boot(),
            replaced in any::<proptest::sample::Index>(),
        ) {
            let mut authorities: Vec<Vec<u8>> = verified
                .iter()
                .map(|&at| signature_data(&entries[at]))
                .collect();
            let held = judged(&firmware(&entries, &authorities), true);
            prop_assert_eq!(held.verdict, Verdict::Held, "{:?}", held);
            prop_assert_eq!(
                &counts(&held)[..4],
                &[
                    ("authorities-from-db", i64::try_from(verified.len()).expect("a few")),
                    ("authority-events", i64::try_from(verified.len()).expect("a few")),
                    ("authorities-of-a-loader", 0),
                    ("db-entries", i64::try_from(entries.len()).expect("a few")),
                ][..]
            );
            let at = replaced.index(authorities.len());
            authorities[at] = signature_data(&([0xff; 16], b"the signer's leaf".to_vec()));
            let replaced = judged(&firmware(&entries, &authorities), true);
            prop_assert_eq!(replaced.verdict, Verdict::Failed, "{:?}", replaced);
        }
    }
}
