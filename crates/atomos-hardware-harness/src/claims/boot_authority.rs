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
//! The claim reads the firmware's event log by atomos's one reader of it
//! ([`atomos_attestation::event_log`]) and holds the log to the kernel's
//! PCR 7 by the one computation of PCR 7 atomos has
//! ([`atomos_attestation::event_log::Log::verify`]): the log replays to the
//! PCR 7 the TPM holds, and each event of PCR 7 whose digest the profile
//! says is of its data -- a variable's, an action's, an SPDM device's
//! policy's and authority's, a separator's -- extended its data's digest
//! in every SHA-2 bank the log carries -- a separator's error form the
//! value 1's.
//! A log that does not hold so is not the record of this boot, or says one
//! thing and extended another, and nothing of it is judged. PCR 7's events
//! are then believed only as the prediction believes them, by the one gate
//! of them ([`atomos_attestation::event_log::replay::Verified::believed`]):
//! an event of a type its digest does not bind to its data -- an authority
//! or `db` relabelled so, its digest kept --, or an SPDM event whose data
//! are no variable of `devdb`, fails the claim, naming it, and so does the
//! separator's error form, the firmware saying it could not measure. A
//! firmware's SPDM events of `devdb` are believed and not judged: they say
//! what validated a device, not what verified the boot's images. The
//! firmware's debug mode measured in PCR 7 is said as a warning and
//! counted, never a verdict by itself (D-20261223-0423-2). The
//! claim takes the `db` the firmware measured
//! (`EV_EFI_VARIABLE_DRIVER_CONFIG`, read as signature lists by
//! [`atomos_image::signature_list`]) and holds every authority measured of
//! `db` to it, byte for byte. An authority of another variable -- a
//! loader's own, such as shim's -- is counted and not judged. The profile
//! lets an authority's digest be of its whole variable or, in PFP 1.05's
//! form, of its entry alone, which binds the entry and not the variable it
//! names: such an authority is judged by its entry alone -- from `db` if
//! the measured `db` holds it, not from `db` if not, never a loader's -- and
//! counted as a measure of its own (the coordinator's ruling of
//! 2026-12-25). Secure Boot and setup mode are read from efivarfs. No
//! certificate, serial or key is said: an authority is said by the SHA-256
//! of its data.

use atomos_attestation::event_log::replay::{Disagreement, Verified};
use atomos_attestation::event_log::variable::{self, Variable};
use atomos_attestation::event_log::{self, Event, KERNEL_LOG, Kind};
use atomos_cryptography::digest::{Standard, content, standard};
use atomos_image::pcr::SHA256_BANK;
use atomos_image::signature_list::{self, IMAGE_SECURITY_DATABASE};
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};
use atomos_uefi_variables::{EFIVARS, Value, Variables};

use crate::command::Settings;
use crate::machine::Machine;

/// The claim's word.
pub const CLAIM: &str = "boot-authority";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["M9.67", "Q-489", "0065", "0263"];

/// Where the kernel reads PCR 7's SHA-256 bank: hexadecimal, one line.
pub const PCR_7: &str = "/sys/class/tpm/tpm0/pcr-sha256/7";

/// The PCR the firmware measures its Secure Boot policy into.
const PCR: u32 = 7;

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

/// The firmware's `variable` among `variables`, by the one reader of
/// them, or why not said in `evidence`.
fn variable_of(
    variables: &Variables,
    variable: &atomos_uefi_variables::Variable,
    evidence: &mut Vec<String>,
) -> Option<Value> {
    match variables.read(variable) {
        Ok(Some(value)) => Some(value),
        Ok(None) => {
            evidence.push(format!("{EFIVARS}/{variable} is not there"));
            None
        }
        Err(error) => {
            evidence.push(atomos_error::said(&error));
            None
        }
    }
}

/// The boolean the firmware's `variable` holds as `value` -- one byte, 1
/// for on -- or why not said in `evidence`.
fn boolean(
    variable: &atomos_uefi_variables::Variable,
    value: &Value,
    evidence: &mut Vec<String>,
) -> Result<bool, Verdict> {
    value.switch().ok_or_else(|| {
        evidence.push(format!(
            "{EFIVARS}/{variable} holds no UEFI boolean: {} bytes of data, where a boolean is one",
            value.data().len()
        ));
        Verdict::Invalid
    })
}

/// The variable `event` measures, or why not said in `evidence`. Its data
/// are what it extended: the log was held to that before.
fn variable_measured_by(event: &Event, evidence: &mut Vec<String>) -> Result<Variable, Verdict> {
    variable::read(&event.data).map_err(|error| {
        evidence.push(format!(
            "an event of PCR 7 that measures a variable is no UEFI_VARIABLE_DATA: {}",
            atomos_error::said(&error)
        ));
        Verdict::Invalid
    })
}

/// Whether `variable` is `db`, under `EFI_IMAGE_SECURITY_DATABASE_GUID`.
fn is_database(variable: &Variable) -> bool {
    variable.is(
        IMAGE_SECURITY_DATABASE,
        atomos_uefi_variables::Variable::SIGNATURES.name().as_str(),
    )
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
    /// Authorities whose digest is of their entry alone, PFP 1.05's form,
    /// judged by their entry alone.
    of_their_entry_alone: usize,
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let mut evidence = Vec::new();
    let (verdict, measures) =
        judgement(machine, &mut evidence).unwrap_or_else(|verdict| (verdict, Vec::new()));
    Conclusion {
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
    evidence: &mut Vec<String>,
) -> Result<(Verdict, Vec<Measure>), Verdict> {
    let variables = Variables::at(machine.path(EFIVARS));
    let (secure_boot_variable, setup_mode_variable) = (
        atomos_uefi_variables::Variable::SECURE_BOOT,
        atomos_uefi_variables::Variable::SETUP_MODE,
    );
    let files = (
        file(machine, KERNEL_LOG, evidence),
        file(machine, PCR_7, evidence),
        variable_of(&variables, &secure_boot_variable, evidence),
        variable_of(&variables, &setup_mode_variable, evidence),
    );
    let (Some(log), Some(kernel), Some(secure_boot), Some(setup_mode)) = files else {
        evidence.push(
            "nothing to judge the firmware's measurements by: the claim needs the event log, PCR 7 and the Secure Boot variables"
                .to_owned(),
        );
        return Err(Verdict::Unmet);
    };
    let Ok(kernel) =
        atomos_hexadecimal::decode_either_case::<[u8; 32]>(String::from_utf8_lossy(&kernel).trim())
    else {
        evidence.push(format!("{PCR_7} holds no SHA-256 value"));
        return Err(Verdict::Invalid);
    };
    let secure_boot = boolean(&secure_boot_variable, &secure_boot, evidence)?;
    let setup_mode = boolean(&setup_mode_variable, &setup_mode, evidence)?;
    let log = event_log::read(&log).map_err(|error| {
        evidence.push(format!(
            "the event log is not read: {}",
            atomos_error::said(&error)
        ));
        Verdict::Invalid
    })?;
    let verified = held_to_the_kernel(&log, kernel, evidence)?;
    let debug_mode = believed(&verified, evidence)?;
    let measured: Vec<&Event> = log
        .events()
        .iter()
        .filter(|event| event.pcr == PCR)
        .collect();
    let entries = database(&measured, evidence)?;
    let authorities = authorities(&measured, &entries, evidence)?;
    evidence.push(format!(
        "Secure Boot is {}, setup mode {}",
        if secure_boot { "on" } else { "off" },
        if setup_mode { "on" } else { "off" }
    ));
    let verdict = verdict(secure_boot, &authorities, evidence);
    let extended = measured
        .iter()
        .filter(|event| event.kind != Kind::NoAction)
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
            Measure::new(
                "authorities-of-their-entry-alone",
                count(authorities.of_their_entry_alone),
                Unit::Count,
            ),
            Measure::new("firmware-debug-mode", i64::from(debug_mode), Unit::Count),
        ],
    ))
}

/// `log` as the record of this boot -- it replays to `kernel`, the PCR 7
/// the TPM holds, and each of its events of PCR 7 extended what its data
/// say -- or why not said in `evidence`.
fn held_to_the_kernel<'a>(
    log: &'a event_log::Log,
    kernel: [u8; 32],
    evidence: &mut Vec<String>,
) -> Result<Verified<'a>, Verdict> {
    let kernel_said = atomos_hexadecimal::encode(kernel);
    match log.verify(&[(PCR, kernel)]) {
        Ok(verified) => {
            evidence.push(format!(
                "the event log replays PCR 7 to {kernel_said}, and the kernel reads {kernel_said}: the log is the record of this boot"
            ));
            Ok(verified)
        }
        Err(Disagreement::Value { replayed, .. }) => {
            evidence.push(format!(
                "the event log replays PCR 7 to {replayed}, and the kernel reads {kernel_said}: the log is not the record of this boot, and says nothing of the firmware"
            ));
            Err(Verdict::Invalid)
        }
        Err(disagreement) => {
            evidence.push(format!(
                "the event log is not held to PCR 7: {}",
                atomos_error::said(&disagreement)
            ));
            Err(Verdict::Invalid)
        }
    }
}

/// Whether the firmware measured its debug mode into PCR 7, said in
/// `evidence` as a warning where it did, once every event of `verified`'s
/// PCR 7 is believed for what its type says -- the claim failed, naming the
/// event, where one is not, or where the firmware said it could not
/// measure.
fn believed(verified: &Verified<'_>, evidence: &mut Vec<String>) -> Result<bool, Verdict> {
    let debug_mode = verified.believed().and_then(|()| verified.debug_mode());
    match debug_mode {
        Ok(None) => Ok(false),
        Ok(Some(event)) => {
            evidence.push(format!(
                "warning: event {event} of PCR 7 measured the firmware's debug mode (\"UEFI Debug Mode\", PFP section 3.3.4.8): its debugger could change what the firmware ran, and whatever is sealed to this PCR 7 is sealed to that state"
            ));
            Ok(true)
        }
        Err(error) => {
            evidence.push(format!(
                "PCR 7's events are not believed for what they say: {}",
                atomos_error::said(&error)
            ));
            Err(Verdict::Failed)
        }
    }
}

/// The `EFI_SIGNATURE_DATA` of every entry of the `db` the firmware
/// measured among `measured` -- each entry's owner, then its data -- and
/// what it measured said in `evidence`.
fn database(measured: &[&Event], evidence: &mut Vec<String>) -> Result<Vec<Vec<u8>>, Verdict> {
    let mut entries = Vec::new();
    let mut found = false;
    for event in measured
        .iter()
        .filter(|event| event.kind == Kind::VariableDriverConfiguration)
    {
        let variable = variable_measured_by(event, evidence)?;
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
/// `evidence` by the SHA-256 of its data; one whose digest is of its entry
/// alone -- PFP 1.05's form, which the log was held to before -- judged by
/// that entry alone, whatever variable it names.
fn authorities(
    measured: &[&Event],
    entries: &[Vec<u8>],
    evidence: &mut Vec<String>,
) -> Result<Authorities, Verdict> {
    let mut authorities = Authorities::default();
    for event in measured
        .iter()
        .filter(|event| event.kind == Kind::VariableAuthority)
    {
        authorities.events += 1;
        let variable = variable_measured_by(event, evidence)?;
        let entry_alone = event.digest(SHA256_BANK)
            != Some(&standard(Standard::TcgPcClientEvent, &event.data)[..]);
        let said = if entry_alone {
            authorities.of_their_entry_alone += 1;
            format!(
                "authority {}: its EFI_SIGNATURE_DATA's SHA-256 {}, its digest of its entry alone (PFP 1.05's form), which binds no variable's name: judged by its entry alone",
                authorities.events,
                atomos_hexadecimal::encode(content(&variable.data))
            )
        } else {
            format!(
                "authority {}: {:?} under {}, its EFI_SIGNATURE_DATA's SHA-256 {}",
                authorities.events,
                String::from_utf16_lossy(&variable.name),
                variable.vendor.written(),
                atomos_hexadecimal::encode(content(&variable.data))
            )
        };
        if !entry_alone && !is_database(&variable) {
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
    use atomos_attestation::event_log::variable::Variable;
    use atomos_attestation::event_log::{
        Algorithm, DEBUG_MODE, DEVICE_DATABASE, DEVICE_SECURITY_DATABASE, Digest, Event,
        KERNEL_LOG, Kind, Log, MEASUREMENT_ERROR, Specification, read,
    };
    use atomos_cryptography::digest::{Sha2, Standard, content, standard, tcg_event};
    use atomos_image::gpt::Guid;
    use atomos_image::pcr::{SHA256_BANK, extend};
    use atomos_image::signature_list::{
        self, GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, List, Signature, X509,
    };
    use atomos_test_record::{Conclusion, Measure, Unit, Verdict};
    use proptest::prelude::*;

    use super::{PCR_7, run};
    use crate::command::Settings;
    use crate::machine::Machine;

    /// Where efivarfs keeps `EFI_GLOBAL_VARIABLE`'s variable `name`.
    fn global(name: &str) -> String {
        format!("/sys/firmware/efi/efivars/{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c")
    }

    /// The variable that says whether the firmware verifies what it starts.
    const SECURE_BOOT: &str = "SecureBoot";

    /// The variable that says whether the firmware takes keys unsigned.
    const SETUP_MODE: &str = "SetupMode";

    /// `EFI_IMAGE_SECURITY_DATABASE_GUID`, as efivarfs writes it.
    const DATABASE_VENDOR: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

    /// shim's vendor, 605dab50-e046-4300-abb6-3dd810dd8b23, stored: the
    /// vendor of the authorities shim measures of its own.
    const SHIM: Guid = Guid::stored([
        0x50, 0xab, 0x5d, 0x60, 0x46, 0xe0, 0x00, 0x43, 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b,
        0x23,
    ]);

    /// `TPM_ALG_SHA1`.
    const SHA1_BANK: u16 = 0x0004;

    /// `TPM_ALG_SHA384`.
    const SHA384_BANK: u16 = 0x000C;

    /// The 2011 start of OVMF under Secure Boot, its log and the PCRs its
    /// kernel read: atomos-attestation's recorded oracle (its
    /// `tests/recorded.rs` says how they were recorded).
    const OVMF_2011: (&[u8], &str) = (
        include_bytes!("../../../atomos-attestation/data/ovmf/2011.log"),
        include_str!("../../../atomos-attestation/data/ovmf/2011.pcrs"),
    );

    /// The same firmware's start after Microsoft's update of 2023.
    const OVMF_2023: (&[u8], &str) = (
        include_bytes!("../../../atomos-attestation/data/ovmf/2023.log"),
        include_str!("../../../atomos-attestation/data/ovmf/2023.pcrs"),
    );

    /// The SHA-384 digest of [`MEASUREMENT_ERROR`], the error separator's
    /// in that bank (by coreutils' `sha384sum`).
    const MEASUREMENT_ERROR_SHA384: &str = "7210af19145ec2a8e250a7fe8e9eeeac1301e524daab82366c36be614dc35402a289101e48cad61c45337f2f32c14fdc";

    /// The SHA-384 digest of the 2011 start's authority with its last byte
    /// changed, [`foreign_authority`]'s data (by Python's `hashlib`).
    const FOREIGN_SHA384: &str = "644a6f9d9fa6e655b5a28737c6a6f0f7018c72cdc053a2ab9349caba0ab4a681c736247e2f3946b64835daea35296757";

    /// One event as a firmware logs it: its PCR, its type and its data.
    type Logged = (u32, Kind, Vec<u8>);

    /// An entry of `db`: its owner, as a UUID is written, and its
    /// certificate.
    type Entry = ([u8; 16], Vec<u8>);

    /// The Specification ID event of a firmware of PFP 1.06 with the banks
    /// `banks`, each its algorithm and digest size.
    fn specification(banks: &[(u16, u16)]) -> Specification {
        Specification {
            platform_class: 0,
            family_minor: 0,
            family_major: 2,
            revision: 106,
            word_size: 2,
            algorithms: banks
                .iter()
                .map(|&(id, size)| Algorithm { id, size })
                .collect(),
            vendor: Vec::new(),
        }
    }

    /// A log of the SHA-256 bank of `events`, each event's digest the
    /// SHA-256 of its data, as a firmware measures a variable (PFP section
    /// 10.4.4), written by atomos's one writer of it.
    fn log(events: &[Logged]) -> Vec<u8> {
        let mut log = Log::new(specification(&[(SHA256_BANK, 32)])).expect("one bank");
        for (pcr, kind, data) in events {
            log.push(Event {
                pcr: *pcr,
                kind: *kind,
                digests: vec![Digest {
                    algorithm: SHA256_BANK,
                    value: standard(Standard::TcgPcClientEvent, data).to_vec(),
                }],
                data: data.clone(),
            })
            .expect("an event of the bank");
        }
        log.bytes()
    }

    /// PCR 7 as a TPM extends it with `events`: from noughts, each of its
    /// events but no action's, `SHA-256(old || digest)`.
    fn pcr_7(events: &[Logged]) -> [u8; 32] {
        events
            .iter()
            .filter(|(pcr, kind, _)| *pcr == 7 && *kind != Kind::NoAction)
            .fold([0; 32], |value, (_, _, data)| {
                extend(&value, &standard(Standard::TcgPcClientEvent, data))
            })
    }

    /// A `UEFI_VARIABLE_DATA` (PFP section 10.4.4).
    fn variable(vendor: Guid, name: &str, data: &[u8]) -> Vec<u8> {
        Variable::new(vendor, name, data.to_vec()).bytes()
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
                Kind::VariableDriverConfiguration,
                variable(vendor, name, data),
            )
        };
        let mut events = vec![
            configured(GLOBAL_VARIABLE, "SecureBoot", &[1]),
            configured(GLOBAL_VARIABLE, "PK", b"the platform key"),
            configured(GLOBAL_VARIABLE, "KEK", b"the key exchange keys"),
            configured(IMAGE_SECURITY_DATABASE, "db", &database(entries)),
            configured(IMAGE_SECURITY_DATABASE, "dbx", b""),
            (7, Kind::Separator, vec![0; 4]),
        ];
        for authority in authorities {
            events.push((
                7,
                Kind::VariableAuthority,
                variable(IMAGE_SECURITY_DATABASE, "db", authority),
            ));
            events.push((4, Kind::BootServicesApplication, b"an image".to_vec()));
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
        write(machine, KERNEL_LOG, log);
        write(
            machine,
            PCR_7,
            format!("{}\n", atomos_hexadecimal::encode_upper(pcr)).as_bytes(),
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
    fn judged(events: &[Logged], secure_boot: bool) -> Conclusion {
        judged_after(|machine| lay_out(machine, &log(events), pcr_7(events), secure_boot))
    }

    /// The claim's record of a machine `laid` lays out.
    fn judged_after(laid: impl FnOnce(&Machine)) -> Conclusion {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        laid(&machine);
        run(&machine, &Settings::default())
    }

    /// The record's measures, each a count.
    fn counts(record: &Conclusion) -> Vec<(&str, i64)> {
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
            atomos_hexadecimal::encode(content(data))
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
            Kind::VariableAuthority,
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
                ("setup-mode", 0),
                ("authorities-of-their-entry-alone", 0),
                ("firmware-debug-mode", 0)
            ]
        );
        let pcr = atomos_hexadecimal::encode(pcr_7(&events));
        let database = DATABASE_VENDOR;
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
        let absent = |path: &str| format!("{path} is not there");
        let empty = judged_after(|_| {});
        assert_eq!(empty.verdict, Verdict::Unmet);
        assert_eq!(
            empty.evidence,
            [
                missing(KERNEL_LOG),
                missing(PCR_7),
                absent(&global(SECURE_BOOT)),
                absent(&global(SETUP_MODE)),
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
        // A variable cut short of its attributes does not read.
        let cut = judged_after(|machine| {
            let events = firmware(&entries(), &[]);
            lay_out(machine, &log(&events), pcr_7(&events), true);
            write(machine, &global(SETUP_MODE), &[6, 0, 1]);
        });
        assert_eq!(cut.verdict, Verdict::Unmet);
        let [read, said] = cut.evidence.as_slice() else {
            panic!("{cut:?}");
        };
        assert!(
            read.starts_with("reading ")
                && read.ends_with(&format!(
                    "{}: 3 bytes, fewer than a variable's four bytes of attributes",
                    global(SETUP_MODE)
                )),
            "{read}"
        );
        assert_eq!(said, nothing);
    }

    /// That `record` is invalid, measures nothing and says `why` last.
    fn invalid(record: &Conclusion, why: &str) {
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(record.evidence.last().map(String::as_str), Some(why));
        assert_eq!(record.measures, Vec::<Measure>::new(), "{record:?}");
    }

    /// Each way the machine's files say nothing of this boot is invalid,
    /// with why, and measures nothing: PCR 7 that is no value, and a
    /// variable that is no boolean.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn what_says_nothing_of_this_boot_is_invalid_with_why() {
        let events = firmware(&entries(), &[signature_data(&entries()[0])]);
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
                write(machine, &global(SECURE_BOOT), &[6, 0, 0, 0, 1, 1]);
            }),
            &format!(
                "{} holds no UEFI boolean: 2 bytes of data, where a boolean is one",
                global(SECURE_BOOT)
            ),
        );
        invalid(
            &judged_after(|machine| {
                laid(machine);
                write(machine, &global(SETUP_MODE), &[6, 0, 0, 0, 2]);
            }),
            &format!(
                "{} holds no UEFI boolean: 1 bytes of data, where a boolean is one",
                global(SETUP_MODE)
            ),
        );
    }

    /// Each way the event log says nothing of this boot is invalid, with
    /// why, and measures nothing: a log that is not read, an event of PCR 7
    /// with no SHA-256 digest, a log that does not replay the kernel's
    /// PCR 7, a variable's event that is no variable, a db that is no
    /// database, and an authority whose data is not what it extended.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn a_log_that_is_not_this_boot_s_record_is_invalid_with_why() {
        let events = firmware(&entries(), &[signature_data(&entries()[0])]);
        invalid(
            &judged_after(|machine| {
                lay_out(machine, &log(&events), pcr_7(&events), true);
                write(machine, KERNEL_LOG, b"not a log");
            }),
            "the event log is not read: not a firmware's event log: at byte 8, the log ends inside an event",
        );
        // Two banks, and PCR 7's separator measured in the SHA-1 bank alone.
        let mut unreplayed =
            Log::new(specification(&[(SHA1_BANK, 20), (SHA256_BANK, 32)])).expect("two banks");
        unreplayed
            .push(Event {
                pcr: 7,
                kind: Kind::Separator,
                digests: vec![Digest {
                    algorithm: SHA1_BANK,
                    value: vec![0; 20],
                }],
                data: vec![0; 4],
            })
            .expect("an event of a bank");
        let unreplayed = unreplayed.bytes();
        invalid(
            &judged_after(|machine| lay_out(machine, &unreplayed, [0; 32], true)),
            "the event log is not held to PCR 7: event 0 extends PCR 7 and carries no SHA-256 digest of what it measured",
        );
        let replayed = atomos_hexadecimal::encode(pcr_7(&events));
        invalid(
            &judged_after(|machine| lay_out(machine, &log(&events), [7; 32], true)),
            &format!(
                "the event log replays PCR 7 to {replayed}, and the kernel reads {}: the log is not the record of this boot, and says nothing of the firmware",
                atomos_hexadecimal::encode([7; 32])
            ),
        );
        let no_variable = "an event of PCR 7 that measures a variable is no UEFI_VARIABLE_DATA: a measured variable ends inside its GUID and lengths";
        invalid(
            &judged(
                &[(
                    7,
                    Kind::VariableDriverConfiguration,
                    b"a few bytes".to_vec(),
                )],
                true,
            ),
            no_variable,
        );
        invalid(
            &judged(
                &[(7, Kind::VariableAuthority, b"a few bytes".to_vec())],
                true,
            ),
            no_variable,
        );
        invalid(
            &judged(
                &[(
                    7,
                    Kind::VariableDriverConfiguration,
                    variable(IMAGE_SECURITY_DATABASE, "db", b"no lists"),
                )],
                true,
            ),
            "the db the firmware measured is no signature database: not a UEFI signature database: at byte 0, a list is cut short of its sizes",
        );
        // The firmware extended the SHA-256 of the image's signer and logged
        // a db entry as the data: the replay holds, and the data is not
        // what PCR 7 took in.
        let leaf = variable(IMAGE_SECURITY_DATABASE, "db", b"the signer's leaf");
        let entry = variable(
            IMAGE_SECURITY_DATABASE,
            "db",
            &signature_data(&entries()[0]),
        );
        let mut misled = firmware(&entries(), &[]);
        misled.push((7, Kind::VariableAuthority, leaf.clone()));
        let mut logged = read(&log(&misled[..misled.len() - 1])).expect("a log");
        logged
            .push(Event {
                pcr: 7,
                kind: Kind::VariableAuthority,
                digests: vec![Digest {
                    algorithm: SHA256_BANK,
                    value: standard(Standard::TcgPcClientEvent, &leaf).to_vec(),
                }],
                data: entry,
            })
            .expect("an event of the bank");
        let authority = misled.len() - 1;
        invalid(
            &judged_after(|machine| lay_out(machine, &logged.bytes(), pcr_7(&misled), true)),
            &format!(
                "the event log is not held to PCR 7: event {authority} (EV_EFI_VARIABLE_AUTHORITY) records a SHA-256 digest that is not of what the PFP says it measured: the log says another thing than was measured"
            ),
        );
    }

    /// The record of a boot of `entries` with Secure Boot on, whose one
    /// authority -- `entry`, named as `vendor`'s variable `name` -- the
    /// firmware measured in PFP 1.05's form: its digest of its entry alone.
    fn judged_with_entry_alone(
        entries: &[Entry],
        (vendor, name): (Guid, &str),
        entry: &[u8],
    ) -> Conclusion {
        let events = firmware(entries, &[]);
        let mut logged = read(&log(&events)).expect("a log");
        logged
            .push(Event {
                pcr: 7,
                kind: Kind::VariableAuthority,
                digests: vec![Digest {
                    algorithm: SHA256_BANK,
                    value: standard(Standard::TcgPcClientEvent, entry).to_vec(),
                }],
                data: variable(vendor, name, entry),
            })
            .expect("an event of the bank");
        let pcr = extend(
            &pcr_7(&events),
            &standard(Standard::TcgPcClientEvent, entry),
        );
        judged_after(|machine| lay_out(machine, &logged.bytes(), pcr, true))
    }

    /// An authority whose digest is of its entry alone -- PFP 1.05's form,
    /// which binds the entry and not the variable it names -- is judged by
    /// its entry alone: a db entry holds, whatever variable it names (a
    /// loader's here, which is not believed), and is counted in the form's
    /// measure; an entry no db holds fails, though it names db.
    /// Technique: decision-table. Oracle: specification (PFP table 27's
    /// note), the coordinator's ruling of 2026-12-25.
    #[test]
    fn an_authority_whose_digest_binds_its_entry_alone_is_judged_by_its_entry() {
        let entries = entries();
        let entry = signature_data(&entries[0]);
        let held = judged_with_entry_alone(&entries, (SHIM, "MokListRT"), &entry);
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert!(
            held.evidence.contains(&format!(
                "authority 1: its EFI_SIGNATURE_DATA's SHA-256 {}, its digest of its entry alone (PFP 1.05's form), which binds no variable's name: judged by its entry alone: from db",
                atomos_hexadecimal::encode(content(&entry))
            )),
            "{held:?}"
        );
        assert_eq!(
            counts(&held),
            [
                ("authorities-from-db", 1),
                ("authority-events", 1),
                ("authorities-of-a-loader", 0),
                ("db-entries", 2),
                ("pcr7-events", 7),
                ("secure-boot", 1),
                ("setup-mode", 0),
                ("authorities-of-their-entry-alone", 1),
                ("firmware-debug-mode", 0)
            ]
        );
        let leaf = signature_data(&([1; 16], b"the signer's leaf".to_vec()));
        let failed = judged_with_entry_alone(&entries, (IMAGE_SECURITY_DATABASE, "db"), &leaf);
        assert_eq!(failed.verdict, Verdict::Failed, "{failed:?}");
        assert!(
            failed.evidence.contains(&format!(
                "authority 1: its EFI_SIGNATURE_DATA's SHA-256 {}, its digest of its entry alone (PFP 1.05's form), which binds no variable's name: judged by its entry alone: not from db",
                atomos_hexadecimal::encode(content(&leaf))
            )),
            "{failed:?}"
        );
        assert_eq!(counts(&failed)[0], ("authorities-from-db", 0));
        assert_eq!(counts(&failed)[7], ("authorities-of-their-entry-alone", 1));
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
                said(1, "db", DATABASE_VENDOR, &leaf)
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
                said(2, "db", DATABASE_VENDOR, &entry)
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
        let pcr = atomos_hexadecimal::encode(pcr_7(&events));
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
                Kind::VariableAuthority,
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
                ("setup-mode", 0),
                ("authorities-of-their-entry-alone", 0),
                ("firmware-debug-mode", 0)
            ]
        );
        assert_eq!(
            record.measures[0],
            Measure::new("authorities-from-db", 0, Unit::Count)
        );
    }

    /// The claim's record of a boot of `events` with Secure Boot on, each
    /// event's SHA-256 digest the one `digest` gives it and PCR 7 what a TPM
    /// that extended those digests holds.
    fn judged_measuring(events: &[Logged], digest: impl Fn(&Logged) -> [u8; 32]) -> Conclusion {
        let mut log = Log::new(specification(&[(SHA256_BANK, 32)])).expect("one bank");
        let mut pcr = [0; 32];
        for logged in events {
            let (number, kind, data) = logged;
            log.push(Event {
                pcr: *number,
                kind: *kind,
                digests: vec![Digest {
                    algorithm: SHA256_BANK,
                    value: digest(logged).to_vec(),
                }],
                data: data.clone(),
            })
            .expect("an event of the bank");
            if *number == 7 {
                pcr = extend(&pcr, &digest(logged));
            }
        }
        judged_after(|machine| lay_out(machine, &log.bytes(), pcr, true))
    }

    /// That `record` failed, measures nothing and says last that PCR 7's
    /// events are not believed, `why`.
    fn unbelieved(record: &Conclusion, why: &str) {
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(format!("PCR 7's events are not believed for what they say: {why}").as_str()),
            "{record:?}"
        );
        assert_eq!(record.measures, Vec::<Measure>::new(), "{record:?}");
    }

    /// What the gate says of an event `at` of PCR 7 of a type its digest
    /// does not bind.
    fn relabelled_said(at: usize) -> String {
        format!(
            "event {at} of PCR 7 is of a type its digest does not bind to its data, or its data are not what its type says: it may be a variable of the policy or an authority, relabelled"
        )
    }

    /// What the gate says of the separator's error form at `at`.
    fn measurement_error_said(at: usize) -> String {
        format!(
            "event {at} of PCR 7 is the firmware's measurement error, the separator's error form (PFP section 3.3.2.2): the firmware could not measure, and PCR 7 records no policy"
        )
    }

    /// What verification says of an event `at` of `kind` whose digest in
    /// `bank` is not of what the PFP says.
    fn digest_said(at: usize, kind: &str, bank: &str) -> String {
        format!(
            "the event log is not held to PCR 7: event {at} ({kind}) records a {bank} digest that is not of what the PFP says it measured: the log says another thing than was measured"
        )
    }

    /// Verifies: REQ-TPM-34. Technique: decision-table. Oracle:
    /// specification (PFP table 27). An authority of a leaf no db holds,
    /// or the measurement of db, relabelled a type whose digest is of
    /// something else, or an SPDM authority, whose data name `devdb` and
    /// these name db, its data and digest kept so that the replay still
    /// holds, fails the claim naming the event -- PCR 7 is judged through
    /// the prediction's own gate --; relabelled a separator, its digest is
    /// no longer the PFP's, and the log is not the boot's record.
    #[test]
    fn an_event_of_pcr_7_relabelled_where_its_digest_still_holds_fails_naming_it() {
        let entries = entries();
        let leaf = signature_data(&([1; 16], b"the signer's leaf".to_vec()));
        let events = firmware(&entries, &[signature_data(&entries[0]), leaf]);
        let (leaf_authority, db) = (8, 3);
        assert_eq!(events[leaf_authority].1, Kind::VariableAuthority);
        assert_eq!(judged(&events, true).verdict, Verdict::Failed);
        for (at, kind) in [
            (leaf_authority, Kind::SpdmDeviceAuthority),
            (leaf_authority, Kind::Other(0x8000_00ff)),
            (db, Kind::PlatformFirmwareBlob),
        ] {
            let mut forged = events.clone();
            forged[at].1 = kind;
            assert_eq!(pcr_7(&forged), pcr_7(&events), "{kind:?}: the replay holds");
            unbelieved(&judged(&forged, true), &relabelled_said(at));
        }
        let mut separator = events;
        separator[leaf_authority].1 = Kind::Separator;
        invalid(
            &judged(&separator, true),
            &digest_said(leaf_authority, "EV_SEPARATOR", "SHA-256"),
        );
    }

    /// Verifies: REQ-TPM-34. Technique: decision-table. Oracle:
    /// specification (PFP section 3.3.2.2 and table 27). The separator's
    /// error form -- its data the firmware's word of what failed, its
    /// digest the value 1's -- fails the claim as the firmware's
    /// measurement error; the same separator whose digest is of its data
    /// is no record of the boot.
    #[test]
    fn the_separator_s_error_form_fails_the_claim_as_the_firmware_s_measurement_error() {
        let entries = entries();
        let mut events = firmware(&entries, &[signature_data(&entries[0])]);
        let separator = 5;
        assert_eq!(events[separator].1, Kind::Separator);
        events[separator].2 = b"the firmware could not measure its drivers".to_vec();
        let as_the_pfp_says = |(_, kind, data): &Logged| {
            let measured = if *kind == Kind::Separator {
                &MEASUREMENT_ERROR[..]
            } else {
                &data[..]
            };
            standard(Standard::TcgPcClientEvent, measured)
        };
        unbelieved(
            &judged_measuring(&events, as_the_pfp_says),
            &measurement_error_said(separator),
        );
        invalid(
            &judged(&events, true),
            &digest_said(separator, "EV_SEPARATOR", "SHA-256"),
        );
    }

    /// Verifies: REQ-TPM-34. Technique: decision-table. Oracle:
    /// specification (PFP section 3.3.4.8; D-20261223-0423-2). The
    /// firmware's debug mode measured in PCR 7 is said as a warning and
    /// counted, and changes no verdict.
    #[test]
    fn the_firmware_s_debug_mode_is_said_as_a_warning_and_changes_no_verdict() {
        let entries = entries();
        let mut events = firmware(&entries, &[signature_data(&entries[0])]);
        events.insert(5, (7, Kind::EfiAction, DEBUG_MODE.to_vec()));
        let record = judged(&events, true);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(
            record.evidence[1],
            "warning: event 5 of PCR 7 measured the firmware's debug mode (\"UEFI Debug Mode\", PFP section 3.3.4.8): its debugger could change what the firmware ran, and whatever is sealed to this PCR 7 is sealed to that state"
        );
        assert_eq!(counts(&record).last(), Some(&("firmware-debug-mode", 1)));
        assert_eq!(counts(&record)[4], ("pcr7-events", 8));
    }

    /// The PCRs of a recorded start, each with its value.
    fn recorded_pcrs(text: &str) -> Vec<(u32, [u8; 32])> {
        text.lines()
            .map(|line| {
                let (pcr, value) = line.split_once(' ').expect("a PCR and its value");
                let value = atomos_hexadecimal::decode::<Vec<u8>>(value).expect("hexadecimal");
                (
                    pcr.parse().expect("a PCR's number"),
                    value.try_into().expect("32 bytes"),
                )
            })
            .collect()
    }

    /// The claim's record of the start that logged `log`, its PCR 7 what
    /// `log` replays to -- a TPM's that extended its digests --, under
    /// Secure Boot.
    fn judged_replayed(log: &Log) -> Conclusion {
        let pcr = log.replay().expect("a log of the SHA-256 bank").value(7);
        let pcr = pcr.expect("PCR 7 is the firmware's");
        judged_after(|machine| lay_out(machine, &log.bytes(), pcr, true))
    }

    /// A log of `log`'s banks and `events`, by atomos's one writer.
    fn rewritten(log: &Log, events: Vec<Event>) -> Log {
        let mut rewritten = Log::new(log.specification().clone()).expect("the banks");
        for event in events {
            rewritten.push(event).expect("an event of the banks");
        }
        rewritten
    }

    /// The 2011 start's authority with its last byte changed: an entry no
    /// db holds, measured as an authority of db.
    fn foreign_authority(start: &Log, authority: usize) -> Event {
        let mut data = start.events()[authority].data.clone();
        let last = data.len() - 1;
        data[last] ^= 0xff;
        Event {
            pcr: 7,
            kind: Kind::VariableAuthority,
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
        }
    }

    /// Verifies: REQ-TPM-34. Technique: decision-table. Oracle: recorded
    /// (OVMF 2025.02 with swtpm; PFP table 27). Both recorded OVMF starts
    /// hold, with no debug mode; and norms-r18's four variants of the 2011
    /// start, each built by atomos's writer: the separator's error form as
    /// the PFP has it fails as the firmware's measurement error, the same
    /// data with the digest of 0 is no record of the boot, a second
    /// authority no db holds fails, and that authority relabelled a
    /// separator, its digests kept, is no record of the boot, and
    /// relabelled an SPDM authority fails unbelieved.
    #[test]
    fn the_recorded_ovmf_starts_hold_and_norms_r18_s_variants_do_not() {
        for (log, pcrs) in [OVMF_2011, OVMF_2023] {
            let pcr = recorded_pcrs(pcrs)
                .into_iter()
                .find(|(number, _)| *number == 7)
                .map(|(_, value)| value)
                .expect("PCR 7 read");
            let record = judged_after(|machine| lay_out(machine, log, pcr, true));
            assert_eq!(record.verdict, Verdict::Held, "{record:?}");
            assert_eq!(counts(&record)[0], ("authorities-from-db", 1));
            assert_eq!(counts(&record).last(), Some(&("firmware-debug-mode", 0)));
        }
        let start = read(OVMF_2011.0).expect("OVMF's log");
        let of_pcr_7 = |kind| {
            start
                .events()
                .iter()
                .rposition(|event| event.pcr == 7 && event.kind == kind)
                .expect("an event of PCR 7")
        };
        let (separator, authority) = (of_pcr_7(Kind::Separator), of_pcr_7(Kind::VariableAuthority));
        let mut error_form = start.events().to_vec();
        error_form[separator].data = MEASUREMENT_ERROR.to_vec();
        let wrong = rewritten(&start, error_form.clone());
        error_form[separator].digests = vec![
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
        unbelieved(
            &judged_replayed(&rewritten(&start, error_form.clone())),
            &measurement_error_said(separator),
        );
        invalid(
            &judged_replayed(&wrong),
            &digest_said(separator, "EV_SEPARATOR", "SHA-256"),
        );
        // The error form whose SHA-256 digest is the value 1's and whose
        // SHA-384 digest is still 0's: no bank is passed over.
        let mut half = error_form.clone();
        half[separator].digests[1] = start.events()[separator].digests[1].clone();
        invalid(
            &judged_replayed(&rewritten(&start, half)),
            &digest_said(separator, "EV_SEPARATOR", "SHA-384"),
        );
        let mut foreign = start.events().to_vec();
        foreign.insert(authority + 1, foreign_authority(&start, authority));
        let record = judged_replayed(&rewritten(&start, foreign.clone()));
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.ends_with(": not from db")),
            "{record:?}"
        );
        let pcr = rewritten(&start, foreign.clone())
            .replay()
            .expect("a log of the SHA-256 bank")
            .value(7)
            .expect("PCR 7");
        for (kind, judgement) in [
            (Kind::Separator, None),
            (
                Kind::SpdmDeviceAuthority,
                Some(relabelled_said(authority + 1)),
            ),
        ] {
            let mut relabelled = foreign.clone();
            relabelled[authority + 1].kind = kind;
            let relabelled = rewritten(&start, relabelled);
            let record = judged_after(|machine| lay_out(machine, &relabelled.bytes(), pcr, true));
            match judgement {
                Some(why) => unbelieved(&record, &why),
                None => invalid(
                    &record,
                    &digest_said(authority + 1, "EV_SEPARATOR", "SHA-256"),
                ),
            }
        }
    }

    /// Verifies: REQ-TPM-34. Technique: partition by the variable the
    /// events name. Oracle: specification (PFP section 3.3.4.8, items 4 and
    /// 5, and table 27; UEFI 2.11, section 32.7.2). The 2011 start with a
    /// firmware's SPDM events in PCR 7 -- devdb's policy before the
    /// separator, a device's authority after the boot's -- holds where
    /// they name devdb, believed and not judged as an image's authority;
    /// naming db, they are not what they say, and the claim fails naming
    /// the first.
    #[test]
    fn a_firmware_s_spdm_events_of_devdb_hold_and_of_another_variable_fail() {
        let start = read(OVMF_2011.0).expect("OVMF's log");
        let separator = start
            .events()
            .iter()
            .rposition(|event| event.pcr == 7 && event.kind == Kind::Separator)
            .expect("PCR 7's separator");
        let device = |kind, vendor, name: &str, data: Vec<u8>| {
            let data = Variable::new(vendor, name, data).bytes();
            Event {
                pcr: 7,
                kind,
                digests: [(SHA256_BANK, Sha2::Sha256), (SHA384_BANK, Sha2::Sha384)]
                    .into_iter()
                    .map(|(algorithm, bank)| Digest {
                        algorithm,
                        value: tcg_event(bank, &data),
                    })
                    .collect(),
                data,
            }
        };
        for ((vendor, name), judgement) in [
            ((DEVICE_SECURITY_DATABASE, DEVICE_DATABASE), None),
            (
                (IMAGE_SECURITY_DATABASE, "db"),
                Some(relabelled_said(separator)),
            ),
        ] {
            let mut events = start.events().to_vec();
            events.push(device(
                Kind::SpdmDeviceAuthority,
                vendor,
                name,
                vec![0x0d; 24],
            ));
            events.insert(
                separator,
                device(Kind::SpdmDevicePolicy, vendor, name, vec![0x0d; 40]),
            );
            let record = judged_replayed(&rewritten(&start, events));
            match judgement {
                None => {
                    assert_eq!(record.verdict, Verdict::Held, "{record:?}");
                    assert_eq!(counts(&record)[0], ("authorities-from-db", 1));
                }
                Some(why) => unbelieved(&record, &why),
            }
        }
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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
