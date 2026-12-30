// SPDX-License-Identifier: Apache-2.0

//! The device signer on a booted machine (roadmap M4.69, decision 0065 as
//! amended 2026-12-23): the journal's anchor key made and a boot's start
//! signed in the moment, by a stand-in of Setup's installation unit, which
//! alone the signer makes keys for; the same key refused once the moment
//! has ended; a unit the image admits to nothing refused, and one admitted
//! to quote refused a key's making -- under the signer's unit as it ships,
//! with its whole hardening; the TPM's device given to the signer through
//! its role; the attestation key made in the machine's TPM, its quote of
//! PCR 7 and 11 held to what the boot measured, replayed from its logs
//! (roadmap M18.4's key half, tpmkeys' deferred claim); and no key of the
//! signer's able to leave the TPM, one made able to refused at load.
//!
//! No module asks the signer yet -- the journal's sealer is the first
//! (03-sealer) --, so the test stands in for one (decision 0065's
//! amendment, the coordinator's ruling on the review of block sealerkey):
//! it runs `atomos_modules::signer::install` itself, with its callers'
//! admissions, on the image's own account files as the build wrote them,
//! the signer's account added to them as the accounts' composer adds the
//! one such a module declares (`atomos_modules::signer::declare`), and lays
//! every file that writes over the root at boot
//! ([`atomos_test_image::fitting::Laid`]) -- the signer's account among the
//! image's, its admissions, its socket and unit, decision 0065's barrier.
//! What the test lays of its own: the signer's program, built in the release
//! profile; its five callers' units, each `atomos-testd ask-signer` -- the
//! first laid as Setup's installation unit, over the image's own, which
//! starts in Setup alone; and a unit that lists the services given the
//! TPM's device. The libraries the signer is linked against the image
//! installs as the module's step would: by its configuration's `packages`;
//! and beside them `tpm2-tools`, which make the keys the signer is to
//! refuse, outside it.
//!
//! One boot answers every claim here: each test reads what it said.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::sync::OnceLock;

use atomos_config::accounts::MACHINE_PIDS;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::step::Step;
use atomos_signer::admission::{Admission, Admissions};
use atomos_signer::protocol::Operation;
use atomos_test_image::fitting::{Laid, TestFitting};
use atomos_testkit::qemu::workspace;

use crate::{
    Machine, Starting, Timeout, acceptance, around, booted_from, build_from, card,
    changed_in_its_project, described, enrolled_firmware, listed_on, machine, output, plain,
    shipped, signed_as_built, signing_keys, started_from, tail, with_ssh_forwarded,
};

/// Where the units are.
const UNITS: &str = "/etc/systemd/system";

/// The test's stand-in for Setup's installation unit, in the moment:
/// admitted to make the anchor key and sign a boot's start, and to make the
/// attestation key -- as the image may admit no other unit to make a key.
const INSTALLATION: &str = atomos_signer::admission::INSTALLATION;

/// The test's caller after the moment: admitted to check the key and sign.
const LATE: &str = "atomos-test-signer-late.service";

/// A unit of the test's the image admits to nothing.
const STRANGER: &str = "atomos-test-signer-stranger.service";

/// The test's caller of the attestation key: admitted to quote by it alone.
const ATTESTER: &str = "atomos-test-signer-attester.service";

/// The test's caller of the brake log's checkpoint key: admitted to sign a
/// checkpoint, handing the signer keys `tpm2_create` made outside it.
const EXPORTER: &str = "atomos-test-signer-exporter.service";

/// A unit of the test's that lists the units given the TPM's device.
const ROLES: &str = "atomos-test-signer-roles.service";

/// The storage parent the signer makes its keys under, which systemd puts
/// at the TCG's storage root key handle (`atomos_tpm::parent::HANDLE`).
const STORAGE_PARENT: u32 = 0x8100_0001;

/// What it says before the list.
const LISTED: &str = "SIGNER roles: every service and the devices it is allowed";

/// Where the installation's stand-in keeps the anchor key it was handed,
/// for the late caller.
const KEPT_KEY: &str = "/run/atomos-test-signer/kept";

/// Where it keeps the attestation key it was handed, for the attester.
const KEPT_ATTESTING: &str = "/run/atomos-test-signer/attesting";

/// Where the exporter's keys are made.
const EXPORTED: &str = "/run/atomos-test-signer-exporter";

/// The checkpoint key's attributes (`atomos_tpm::checkpoint::ATTRIBUTES`),
/// as `tpm2_create` names them.
const CHECKPOINT_ATTRIBUTES: &str =
    "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|sign";

/// The same less `fixedTPM` and `fixedParent`: a key the TPM may duplicate
/// out of itself (TPM 2.0 Part 1 §27.2).
const EXPORTABLE_ATTRIBUTES: &str = "sensitivedataorigin|userwithauth|noda|sign";

/// `TPMA_OBJECT`'s `fixedTPM` and `fixedParent` (TPM 2.0 Part 2 §8.3.2):
/// the attributes that keep an object in the TPM, with its parent.
const FIXED: u32 = (1 << 1) | (1 << 4);

/// The account files of the image the signer's account is added to.
const ACCOUNTS: [(&str, u32); 4] = [
    ("/etc/passwd", 0o644),
    ("/etc/group", 0o644),
    ("/etc/shadow", 0o640),
    ("/etc/gshadow", 0o640),
];

/// What the one boot said on its console, from its first line to the test
/// daemon's summary.
fn console() -> &'static str {
    static SAID: OnceLock<String> = OnceLock::new();
    SAID.get_or_init(booted_with_the_signer)
}

/// Verifies: REQ-TPM-9. Technique: partition. Oracle: specification.
///
/// On a machine, under the signer's unit as it ships: a unit the image
/// admits to nothing is refused, by name, and the units it admits are
/// answered -- which a signer that could not see its callers' processes
/// (`ProtectProc=`) or this boot (`/proc/sys`) would refuse as well.
#[test]
fn a_unit_admitted_to_nothing_is_refused_and_the_admitted_ones_answered() {
    let said = console();
    let refused = signer_line(said, "SIGNER stranger ");
    assert!(
        refused.starts_with("SIGNER stranger refused: ") && refused.contains(STRANGER),
        "{refused}\n{}",
        tail(said)
    );
    assert!(
        said.contains("SIGNER early created: "),
        "the admitted unit answered:\n{}",
        tail(said)
    );
    assert!(
        said.contains("SIGNER late checked: "),
        "the admitted unit answered:\n{}",
        tail(said)
    );
}

/// Verifies: REQ-TPM-33. Technique: scenario. Oracle: specification.
///
/// On a machine, a key is made for Setup's installation unit alone: its
/// stand-in has the anchor key and the attestation key made, and a unit
/// admitted to quote by the attestation key, asking to make one, is
/// refused, by name -- the breaker of an image that let any unit admitted
/// to an attestation key's use make one anew.
#[test]
fn a_key_is_made_for_the_installation_alone_and_another_unit_s_asking_refused() {
    let said = console();
    for made in ["SIGNER early created: ", "SIGNER attesting area "] {
        assert!(
            said.contains(made),
            "the installation's key made:\n{}",
            tail(said)
        );
    }
    let refused = signer_line(said, "SIGNER attest create refused: ");
    assert!(
        refused.contains(ATTESTER)
            && refused.contains("asked for attestation.create, and is not admitted to it"),
        "{refused}\n{}",
        tail(said)
    );
}

/// Verifies: REQ-TPM-15. Technique: scenario. Oracle: specification.
///
/// The anchor key made in the moment and this boot's start signed by it,
/// the signature the key's, before `sysinit` is measured into PCR 11.
#[test]
fn the_anchor_key_signs_the_boot_s_start_in_the_moment() {
    let said = console();
    let signed = "SIGNER early signed in the moment: the signature is the key's";
    let at = said
        .find(signed)
        .unwrap_or_else(|| panic!("{}\n{}", signer_line(said, "SIGNER early "), tail(said)));
    let measured = said
        .find("Finished systemd-pcrphase-sysinit.service")
        .unwrap_or_else(|| panic!("sysinit measured:\n{}", tail(said)));
    assert!(at < measured, "signed after the moment:\n{}", tail(said));
}

/// Verifies: REQ-TPM-16. Technique: scenario. Oracle: specification.
///
/// Once the moment has ended, the same key checked, and a boot's start
/// refused for the moment's sake -- not for the caller's or the boot's.
#[test]
fn the_anchor_key_is_refused_once_the_moment_has_ended() {
    let said = console();
    let refused = signer_line(said, "SIGNER late refused after the moment: ");
    for other in ["admit", "boot asked for", "which boot"] {
        assert!(!refused.contains(other), "{refused}\n{}", tail(said));
    }
    let at = said.find(&refused).unwrap_or_default();
    let measured = said
        .find("Finished systemd-pcrphase-sysinit.service")
        .unwrap_or_else(|| panic!("sysinit measured:\n{}", tail(said)));
    assert!(measured < at, "refused in the moment:\n{}", tail(said));
}

/// Verifies: REQ-TPM-13. Technique: partition. Oracle: specification.
///
/// On the booted machine, of every service systemd loaded: the signer's
/// unit is given `/dev/tpmrm0` and no other device, through its role; the
/// time service's steerer through its role of the clock's floor
/// (`TpmRole::ClockFloor`, decision 0207 as amended 2026-12-29), while the
/// time service's unit that talks to the network is loaded and given
/// none -- the reason the two are split; the test's callers none; and
/// every other unit given it is one decision 0065's amendment names
/// role-less -- here SSH's sealing units.
#[test]
fn the_tpm_s_device_is_given_to_the_signer_through_its_role() {
    let said = console();
    let listed = &said[said
        .find(LISTED)
        .unwrap_or_else(|| panic!("no list:\n{}", tail(said)))..];
    // Each line as the journal puts it on the console, after the program's
    // name; of each unit, `systemctl show` says the service's properties --
    // `DeviceAllow` among them -- before the unit's, `Id` among them.
    let mut allowed: Vec<String> = Vec::new();
    let mut given = Vec::new();
    let mut loaded = Vec::new();
    for line in listed.lines() {
        if let Some((_, id)) = line.split_once(": Id=") {
            loaded.push(id.trim().to_owned());
            for device in allowed.drain(..) {
                given.push((id.trim().to_owned(), device));
            }
        } else if let Some((_, device)) = line.split_once(": DeviceAllow=")
            && device.contains("/dev/tpmrm0")
        {
            allowed.push(device.trim().to_owned());
        }
    }
    eprintln!("signer: the services given /dev/tpmrm0: {given:?}");
    let head: String = listed.lines().take(12).collect::<Vec<_>>().join("\n");
    assert!(!given.is_empty(), "nothing listed:\n{head}");
    assert!(
        given.contains(&(
            "atomos-device-signer.service".to_owned(),
            "/dev/tpmrm0 rw".to_owned()
        )),
        "{given:?}"
    );
    assert!(
        given.contains(&(STEERER.to_owned(), "/dev/tpmrm0 rw".to_owned())),
        "{given:?}"
    );
    assert!(
        loaded.iter().any(|unit| unit == SYNCHRONISER),
        "{SYNCHRONISER} loaded:\n{head}"
    );
    assert!(
        given.iter().all(|(unit, _)| unit != SYNCHRONISER),
        "{SYNCHRONISER}, which talks to the network, is given the TPM: {given:?}"
    );
    for (unit, allowed) in &given {
        given_through_a_role(unit, allowed).unwrap_or_else(|why| panic!("{why}"));
    }
}

/// The time service's steerer, given the TPM in the role of the clock's
/// floor (`TpmRole::ClockFloor`).
const STEERER: &str = "atomos-time-steer.service";

/// The time service's unit that talks to the network, given no TPM.
const SYNCHRONISER: &str = "atomos-time.service";

/// Whether `unit`, given `/dev/tpmrm0` as `allowed`, is given it through a
/// role of the closed list -- the signer's, the clock's floor's, each with
/// the device read and written -- or is one decision 0065's amendment
/// names role-less; otherwise why not, naming the unit.
fn given_through_a_role(unit: &str, allowed: &str) -> Result<(), String> {
    let in_role =
        (unit == "atomos-device-signer.service" || unit == STEERER) && allowed == "/dev/tpmrm0 rw";
    if in_role || unit.starts_with("atomos-ssh-host-key-") {
        Ok(())
    } else {
        Err(format!(
            "{unit} is given {allowed}, in no role and named role-less nowhere"
        ))
    }
}

/// Verifies: REQ-TPM-13. Technique: partition. Oracle: specification.
///
/// The judge of the list above: the signer and the steerer in their roles
/// pass; the time service's unit that talks to the network, a stranger,
/// and the steerer given the device otherwise than in its role are each
/// refused by name.
#[test]
fn a_unit_outside_the_tpm_s_roles_is_refused_by_name() {
    for unit in ["atomos-device-signer.service", STEERER] {
        assert_eq!(given_through_a_role(unit, "/dev/tpmrm0 rw"), Ok(()));
    }
    for (unit, allowed) in [
        (SYNCHRONISER, "/dev/tpmrm0 rw"),
        ("atomos-time-steer-stranger.service", "/dev/tpmrm0 rw"),
        (STEERER, "/dev/tpmrm0 r"),
    ] {
        let why = given_through_a_role(unit, allowed).expect_err(unit);
        assert!(
            why.starts_with(&format!("{unit} is given {allowed},")),
            "{why}"
        );
    }
}

/// Verifies: REQ-TPM-31, REQ-TPM-27, REQ-TPM-28. Technique: scenario.
/// Oracle: specification (TPM 2.0 Part 2 §10.12.12 `TPMS_QUOTE_INFO`; the
/// firmware's log replayed, PFP §10; systemd's log of its measurements,
/// the TCG's canonical event log in JSON, replayed; tpmkeys' brief: "a
/// booted machine's swtpm yields an AK, a quote over PCR 7 and 11 that
/// verifies against the measured boot").
///
/// On the booted machine's TPM, through the signer: the attestation key
/// made under the storage key for the installation's stand-in, and its
/// quote of PCR 7 and 11 asked by another unit over the test's fresh
/// qualifying data, read by the one reader, signed by that key, carrying
/// that data, selecting PCR 7 and 11 of the SHA-256 bank, its digest the
/// one of PCR 7 as the firmware's log replays it and PCR 11 as the
/// firmware's log -- the stub's events -- and systemd's log of its
/// measurements replay it, each held to what the TPM read.
#[test]
fn the_attestation_key_quotes_pcr_7_and_11_as_the_boot_measured_them() {
    use atomos_attestation::attest::{Attest, Attested, PcrSelection, Signature};
    use atomos_attestation::public::Public;

    let said = console();
    let field = |name: &str| -> Vec<u8> {
        let line = signer_line(said, &format!("SIGNER attest {name} "));
        let value = line.rsplit(' ').next().unwrap_or_default();
        // The PCRs' lines carry what the kernel's files say, in upper case.
        atomos_hexadecimal::decode_either_case(value)
            .unwrap_or_else(|why| panic!("{name}: {why}\n{line}"))
    };
    let area = Public::read_sized(&area(said, "attesting"))
        .unwrap_or_else(|why| panic!("the key's public area: {why}"));
    let attested = field("attested");
    // What the key signed: the `TPMS_ATTEST` inside its size.
    let (attest, signed) =
        Attest::read_sized(&attested).unwrap_or_else(|why| panic!("the quote: {why}"));
    let signature = Signature::read(&field("signature"))
        .unwrap_or_else(|why| panic!("the quote's signature: {why}"));
    assert!(
        signature.verifies(&area, signed),
        "the quote is not signed by the attestation key the signer made"
    );
    assert_eq!(attest.extra_data, field("qualifying"));
    let Attested::Quote { selection, digest } = &attest.attested else {
        panic!("no quote: {:?}", attest.attested);
    };
    assert_eq!(selection, &[PcrSelection::of(0x000B, &[7, 11])]);
    // PCR 7 as the firmware's log replays it, held to the value the TPM
    // read; PCR 11 as the stub's events in that log replay it -- the UKI's
    // sections, measured before the firmware's boot services ended -- and
    // then every measurement systemd made into it from the initrd on, as
    // its own log keeps them, held to the value the TPM read too.
    let read = |pcr: u32| -> [u8; 32] {
        let value = field(&format!("pcr {pcr}"));
        <[u8; 32]>::try_from(value.as_slice()).unwrap_or_else(|_| panic!("PCR {pcr}: {value:?}"))
    };
    let log = atomos_attestation::event_log::read(&in_parts(said, "events"))
        .unwrap_or_else(|why| panic!("the firmware's log: {why}"));
    let verified = log
        .verify(&[(7, read(7))])
        .unwrap_or_else(|why| panic!("the log held to PCR 7: {why}"));
    let seven = verified.pcrs().value(7).expect("PCR 7 is the firmware's");
    let stub = verified.pcrs().value(11).expect("PCR 11 is replayed");
    let (eleven, measurements) = measured_on(stub, 11, &in_parts(said, "measures"));
    assert!(
        measurements > 0,
        "systemd's log names no measurement into PCR 11"
    );
    assert_eq!(
        atomos_hexadecimal::encode(eleven),
        atomos_hexadecimal::encode(read(11)),
        "PCR 11 replayed of the stub's events and systemd's {measurements} measurements is not \
         the one the TPM read"
    );
    let (curve, _, _) = area.point().expect("an ECC key");
    let mut values = seven.to_vec();
    values.extend_from_slice(&eleven);
    assert_eq!(
        digest,
        &curve.digest(&values),
        "the quote's digest is not the boot's PCR 7 and 11 as replayed"
    );
    eprintln!(
        "signer: the attestation key on {curve:?} quoted PCR 7 {} and 11 {}, {measurements} of \
         systemd's measurements in it",
        atomos_hexadecimal::encode(seven),
        atomos_hexadecimal::encode(eleven)
    );
}

/// Verifies: REQ-TPM-32, REQ-TPM-4, REQ-TPM-31. Technique: scenario.
/// Oracle: specification (TPM 2.0 Part 1 §27.2: an object without
/// `fixedTPM` and `fixedParent` may be duplicated out of the TPM; Part 2
/// §8.3.2). The brief's claim `signer:key-not-exported` and its breaker.
///
/// On the booted machine's TPM: the anchor key and the attestation key the
/// signer made each keep `fixedTPM` and `fixedParent`; and of two keys
/// `tpm2_create` made outside the signer to the brake log's checkpoint key's
/// template, the one made without them -- able to leave the TPM -- is
/// refused at load, naming its attributes, and the one made to it signs.
#[test]
fn no_key_of_the_signer_s_can_leave_the_tpm_and_one_made_to_is_refused_at_load() {
    use atomos_attestation::public::Public;

    let said = console();
    for (mode, key) in [("early", "anchor key"), ("attesting", "attestation key")] {
        let area = Public::read_sized(&area(said, mode))
            .unwrap_or_else(|why| panic!("the {key}'s public area: {why}"));
        assert_eq!(
            area.attributes & FIXED,
            FIXED,
            "the {key} can leave the TPM: its attributes are {:#010x}",
            area.attributes
        );
    }
    let refused = signer_line(said, "SIGNER exporter exportable refused: ");
    assert!(
        refused.contains(
            "is not the brake log's checkpoint key: its attributes are 0x00040460, not \
             0x00040472"
        ),
        "{refused}\n{}",
        tail(said)
    );
    assert!(
        said.contains("SIGNER exporter fixed signed"),
        "the key made to the template signs:\n{}",
        tail(said)
    );
}

/// The public area of the key `mode`'s unit said it was handed.
fn area(said: &str, mode: &str) -> Vec<u8> {
    let line = signer_line(said, &format!("SIGNER {mode} area "));
    let value = line.rsplit(' ').next().unwrap_or_default();
    atomos_hexadecimal::decode(value).unwrap_or_else(|why| panic!("{mode}'s area: {why}\n{line}"))
}

/// `pcr` of the SHA-256 bank from `from` on, extended by every measurement
/// into it that systemd's log of its measurements, `measures`, records --
/// records of the TCG's canonical event log in JSON, each after an ASCII
/// record separator (RFC 7464) --, and how many it records.
fn measured_on(from: [u8; 32], pcr: u64, measures: &[u8]) -> ([u8; 32], usize) {
    use atomos_json::Value;

    let mut value = from;
    let mut count = 0;
    for record in measures
        .split(|byte| *byte == 0x1e)
        .filter(|record| !record.trim_ascii().is_empty())
    {
        let record: Value = atomos_json::from_slice(record).unwrap_or_else(|why| {
            panic!(
                "a record of systemd's: {why}: {}",
                String::from_utf8_lossy(record)
            )
        });
        if record.get("pcr").and_then(Value::as_u64) != Some(pcr) {
            continue;
        }
        let digest = record
            .get("digests")
            .and_then(Value::as_array)
            .and_then(|digests| {
                digests
                    .iter()
                    .find(|digest| digest.get("hashAlg").and_then(Value::as_str) == Some("sha256"))
            })
            .and_then(|digest| digest.get("digest"))
            .and_then(Value::as_str)
            .and_then(|digest| atomos_hexadecimal::decode_either_case::<Vec<u8>>(digest).ok())
            .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
            .unwrap_or_else(|| {
                panic!("a measurement into PCR {pcr} of no SHA-256 digest: {record:?}")
            });
        value = atomos_image::pcr::extend(&value, &digest);
        count += 1;
    }
    (value, count)
}

/// The log `name` as the attester said it: its parts in order, numbered
/// from nought, as long as it said the log was.
fn in_parts(said: &str, name: &str) -> Vec<u8> {
    let part = format!("SIGNER attest {name} ");
    let length = signer_line(said, &format!("SIGNER attest {name}-length "));
    let length: usize = length
        .rsplit(' ')
        .next()
        .and_then(|length| length.parse().ok())
        .unwrap_or_else(|| panic!("no length of the log: {length}"));
    let mut log = Vec::with_capacity(length);
    for (expected, line) in said
        .lines()
        .filter_map(|line| line.find(&part).map(|at| &line[at + part.len()..]))
        .enumerate()
    {
        let (part, bytes) = line
            .split_once(' ')
            .unwrap_or_else(|| panic!("a part of {name} unnumbered: {line}"));
        assert_eq!(part, expected.to_string(), "{name}' parts out of order");
        log.extend(
            atomos_hexadecimal::decode::<Vec<u8>>(bytes)
                .unwrap_or_else(|why| panic!("{name} {part}: {why}")),
        );
    }
    assert_eq!(log.len(), length, "{name} said in part");
    log
}

/// The first line of `said` that holds `start`, from it on.
fn signer_line(said: &str, start: &str) -> String {
    said.lines()
        .find_map(|line| line.find(start).map(|at| line[at..].to_owned()))
        .unwrap_or_else(|| panic!("no line {start:?}:\n{}", tail(said)))
}

/// The machine of the sealed configuration without a pool built, its test
/// image given the signer and its callers, started once on a TPM of its
/// own, its console read until the test daemon's summary.
fn booted_with_the_signer() -> String {
    let at = workspace();
    // The libraries the signer is linked against installed, as the step of
    // the module that asks the signer installs them (`signer::LINKS`); and
    // the tools the exporter makes its keys with.
    let configuration =
        changed_in_its_project(&at, acceptance::login::BOUNDED_CONFIGURATION, |fixture| {
            let packages = atomos_modules::signer::LINKS.join("\n  - ");
            format!("{fixture}packages:\n  - {packages}\n  - tpm2-tools\n")
        });
    signing_keys(&at.join("keys"));
    build_from(&at, &configuration.display().to_string());
    // The disk it starts from again, around the test image that lays the
    // signer: the raw one the installer wrote.
    let disk = acceptance::building::its_raw_disk(&at);
    let fitted = signed_as_built(
        &at,
        &atomos_test_image::tested(
            &std::fs::read(output(&at, "efi")).expect("the UKI"),
            &TestFitting {
                laid: &laid_with_the_signer(&at),
                ..TestFitting::alone(&std::fs::read(shipped("atomos-testd")).expect("the daemon"))
            },
        )
        .unwrap_or_else(|why| panic!("the image made for the test: {why}")),
    );
    std::fs::remove_file(started_from(&at)).expect("the build's own overlay removed");
    around(
        &started_from(&at),
        &fitted,
        &listed_on(&disk),
        Starting::Disk(&disk),
    );
    let (mut machine, _) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                memory: machine::mebibytes(1024),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![card("52:54:00:00:04:05", Some(0x10), network)],
                ..described(&at)
            },
        )
    });
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    // What the run shows of the signer and its callers.
    for line in said.lines().filter(|line| {
        [
            "SIGNER",
            "atomos-device-signer",
            "atomos-test-signer",
            "atomos-setup",
            "tpm2_create",
            "pcrphase",
        ]
        .iter()
        .any(|word| line.contains(word))
    }) {
        eprintln!("signer: {line}");
    }
    said
}

/// What the test lays over the root of the image built in `at`: the
/// image's own account files with the signer's account in them; every file
/// `atomos_modules::signer::install` writes, run with the callers'
/// admissions; the signer's program; and its callers' units.
fn laid_with_the_signer(at: &Path) -> Vec<Laid> {
    let mut image = Rootfs::new();
    let read = ACCOUNTS.map(|(path, _)| read_out_of_the_system(at, path));
    for ((path, mode), text) in ACCOUNTS.into_iter().zip(with_the_signer_s_account(read)) {
        image
            .write(path, &text, mode)
            .unwrap_or_else(|why| panic!("{path}: {}", atomos_error::said(&why)));
    }
    let step = atomos_modules::apt::installing(
        Step::new(
            atomos_modules::signer::ID,
            "Install the signer",
            atomos_modules::limits::INSTALLS,
        ),
        atomos_modules::signer::LINKS.iter().copied(),
    );
    atomos_modules::signer::install(&mut image, &step, &admissions())
        .unwrap_or_else(|why| panic!("the signer written: {}", atomos_error::said(&why)));
    let mut laid: Vec<Laid> = image
        .entries()
        .iter()
        .filter_map(|(path, entry)| {
            let path = format!("/{}", path.trim_start_matches('/'));
            match &entry.content {
                Content::File(bytes) => Some(Laid::file(&path, entry.mode, bytes.clone())),
                Content::Symlink(target) => Some(Laid::link(&path, target)),
                _ => None,
            }
        })
        .collect::<Result<_, _>>()
        .unwrap_or_else(|why| panic!("{why}"));
    laid.push(
        Laid::file(
            atomos_signer::PROGRAM,
            0o755,
            std::fs::read(shipped("atomos-device-signer")).expect("the signer's program"),
        )
        .expect("a place"),
    );
    for (unit, text, target) in callers() {
        laid.push(
            Laid::file(&format!("{UNITS}/{unit}"), 0o644, text.into_bytes()).expect("a place"),
        );
        laid.push(
            Laid::link(
                &format!("{UNITS}/{target}.wants/{unit}"),
                &format!("{UNITS}/{unit}"),
            )
            .expect("a place"),
        );
    }
    laid
}

/// The image's account files `files`, in the order of [`ACCOUNTS`], with
/// the signer's account added as the accounts' composer adds one declared
/// as a service's: a user id of the services' range, from the one its name
/// leads to on, that no account of the image has nor one atomos keeps for
/// an account of its own by its name; its own group, of the same number
/// where that is free; no home, no shell and no password. No module of the
/// image declares it yet: the test stands in for the one that will
/// (`atomos_modules::signer::declare`).
fn with_the_signer_s_account(mut files: [Vec<u8>; 4]) -> [Vec<u8>; 4] {
    use atomos_config::accounts::{HANDED, SIGNER, first_free, kept_numbers, service_id};
    let ids = |text: &[u8]| -> std::collections::BTreeSet<u32> {
        String::from_utf8_lossy(text)
            .lines()
            .filter_map(|line| line.split(':').nth(2)?.parse().ok())
            .collect()
    };
    let name = SIGNER.name;
    let mut taken = ids(&files[0]);
    taken.extend(kept_numbers().into_keys());
    let uid = first_free(&taken, HANDED, service_id(name)).expect("a free user id");
    let gid = first_free(&ids(&files[1]), HANDED, uid).expect("a free group id");
    let lines = [
        format!("{name}:x:{uid}:{gid}:{name}:/nonexistent:/usr/sbin/nologin\n"),
        format!("{name}:x:{gid}:\n"),
        format!("{name}:!:::::::\n"),
        format!("{name}:!::\n"),
    ];
    for (file, line) in files.iter_mut().zip(lines) {
        if !file.is_empty() && !file.ends_with(b"\n") {
            file.push(b'\n');
        }
        file.extend_from_slice(line.as_bytes());
    }
    files
}

/// `path` as the system the build in `at` wrote holds it, read out of its
/// squashfs by squashfs-tools.
fn read_out_of_the_system(at: &Path, path: &str) -> Vec<u8> {
    let out = atomos_testkit::run::command("/usr/bin/unsquashfs")
        .args(["-cat"])
        .arg(output(at, "root.raw"))
        .arg(path.trim_start_matches('/'))
        .output()
        .expect("unsquashfs runs");
    assert!(
        out.status.success(),
        "{path}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// The callers' admissions: the installation's stand-in to make the anchor
/// key and sign, and to make the attestation key; the late one to check the
/// anchor key and sign; the attester to quote; the exporter to sign a
/// checkpoint.
fn admissions() -> Admissions {
    Admissions::of(
        [
            (INSTALLATION, Operation::CreateJournalAnchor),
            (INSTALLATION, Operation::SignBootStart),
            (INSTALLATION, Operation::CreateAttestation),
            (LATE, Operation::CheckJournalAnchor),
            (LATE, Operation::SignBootStart),
            (ATTESTER, Operation::Quote),
            (EXPORTER, Operation::SignCheckpoint),
        ]
        .into_iter()
        .map(|(unit, operation)| Admission::new(unit, operation).expect("a unit")),
    )
}

/// Each caller's unit, its text and the target that wants it: the
/// installation's stand-in before `sysinit.target`, after the signer's
/// socket and systemd's early TPM units, so in the moment; the late one,
/// the stranger, the attester and the exporter once `sysinit` is measured;
/// and the unit that lists the services given the TPM's device, after them.
/// Root's, each caller in a PID namespace of its own; on the console; each
/// caller handed the boot as the signer is.
fn callers() -> [(&'static str, String, &'static str); 6] {
    let testd = atomos_config::expectations::reading::TESTD;
    let asked = |mode: &str| format!("{testd} ask-signer {mode}");
    let early_after = std::iter::once("atomos-device-signer.socket")
        .chain(std::iter::once("tpm2.target"))
        .chain(atomos_modules::systemd::EARLY_TPM_UNITS)
        .collect::<Vec<_>>()
        .join(" ");
    [
        (
            INSTALLATION,
            caller(
                "Ask the device signer in the moment for the installation's keys, as the \
                 test's stand-in of Setup's installation unit",
                &format!(
                    "DefaultDependencies=no\nAfter={early_after}\n\
                     Before=sysinit.target systemd-pcrphase-sysinit.service\n"
                ),
                "RuntimeDirectory=atomos-test-signer\nRuntimeDirectoryPreserve=yes\n",
                &[
                    asked(&format!("early {KEPT_KEY}")),
                    asked(&format!("attesting {KEPT_ATTESTING}")),
                ],
            ),
            "sysinit.target",
        ),
        (
            LATE,
            caller(
                "Ask the device signer once the moment has ended, as a unit of the test's it \
                 admits",
                &format!(
                    "After=atomos-device-signer.socket {INSTALLATION} \
                     systemd-pcrphase-sysinit.service\n"
                ),
                "",
                &[asked(&format!("late {KEPT_KEY}"))],
            ),
            "multi-user.target",
        ),
        (
            STRANGER,
            caller(
                "Ask the device signer as a unit of the test's it admits to nothing",
                "After=atomos-device-signer.socket systemd-pcrphase-sysinit.service\n",
                "",
                &[asked("stranger")],
            ),
            "multi-user.target",
        ),
        (
            ATTESTER,
            caller(
                "Ask the device signer to make the attestation key and to quote by the \
                 installation's, as a unit of the test's it admits to quote",
                // After the image's last phase before its shutdown, "ready",
                // is measured into PCR 11: the PCR it reads is the one it
                // had quoted.
                &format!(
                    "After=atomos-device-signer.socket {INSTALLATION} systemd-pcrphase.service\n"
                ),
                "",
                &[asked(&format!("attest {KEPT_ATTESTING}"))],
            ),
            "multi-user.target",
        ),
        (
            EXPORTER,
            caller(
                "Hand the device signer keys made outside it to sign a brake log's \
                 checkpoint, as a unit of the test's it admits",
                // After systemd put the storage key at its handle.
                "After=atomos-device-signer.socket systemd-tpm2-setup.service \
                 systemd-pcrphase-sysinit.service\n",
                &format!(
                    "RuntimeDirectory={}\nEnvironment=TPM2TOOLS_TCTI=device:/dev/tpmrm0\n",
                    EXPORTED.trim_start_matches("/run/")
                ),
                &[
                    made_outside("exportable", EXPORTABLE_ATTRIBUTES),
                    made_outside("fixed", CHECKPOINT_ATTRIBUTES),
                    asked(&format!("exporter {EXPORTED}")),
                ],
            ),
            "multi-user.target",
        ),
        (ROLES, roles(), "multi-user.target"),
    ]
}

/// The unit that lists the services given the TPM's device, after the
/// callers.
fn roles() -> String {
    // Not in a PID namespace of its own: a `systemctl` that sees no PID 1 of
    // the machine's says nothing of its units.
    format!(
        "[Unit]\n\
         Description=List the services given the TPM's device, for the test\n\
         After={LATE} {STRANGER} {ATTESTER} {EXPORTER}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         {MACHINE_PIDS}=it asks systemd, the first process of the machine's namespace, of its \
         units\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         ExecStart=/bin/echo '{LISTED}'\n\
         ExecStart=/usr/bin/systemctl show --property=Id --property=DeviceAllow '*.service'\n"
    )
}

/// A caller's unit: described as `description`, ordered by `ordering`,
/// with `service`'s lines of its own, running `starts` in order. Root's, in
/// a PID namespace of its own; on the console; handed the boot as the
/// signer is.
fn caller(description: &str, ordering: &str, service: &str, starts: &[String]) -> String {
    let starts: String = starts
        .iter()
        .flat_map(|start| ["ExecStart=", start.as_str(), "\n"])
        .collect();
    format!(
        "[Unit]\n\
         Description={description}\n\
         {ordering}\
         Requires=atomos-device-signer.socket\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         PrivatePIDs=yes\n\
         {service}\
         Environment={boot}=%b\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         {starts}",
        boot = atomos_signer::BOOT,
    )
}

/// The command that makes the key `name` of `attributes` outside the
/// signer, under the storage parent, to the checkpoint key's curve and
/// scheme -- ECDSA on P-256 with SHA-256 --, its two halves written where
/// the exporter reads them.
fn made_outside(name: &str, attributes: &str) -> String {
    format!(
        "/usr/bin/tpm2_create -C {STORAGE_PARENT:#010x} -G ecc256:ecdsa-sha256 -a {attributes} \
         -u {EXPORTED}/{name}.public -r {EXPORTED}/{name}.private"
    )
}
