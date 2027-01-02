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
//! and lays every file that writes over the root at boot
//! ([`atomos_test_image::fitting::Laid`]) -- the signer's account among the
//! image's, its admissions, its socket and unit, decision 0065's barrier.
//! What the test lays of its own: the signer's program, built in the release
//! profile; its five callers' units, each `atomos-testd ask-signer` -- the
//! first laid as Setup's installation unit, over the image's own, which
//! starts in Setup alone; a unit that lists the services given the TPM's
//! device; and a unit that says PID 1's stamps of the installation's
//! stand-in and the late caller and of `sysinit`'s measurement, by which
//! the moment's tests order them ([`moment_stamps`]). The libraries the
//! signer is linked against the image installs as the module's step would:
//! by its configuration's `packages`. The keys the signer is to refuse are
//! made outside it, and outside atomos's binding of the TPM's software
//! stack, by the tests' own small program, which sends `TPM2_Create` to
//! the TPM as bytes (`created` of `tests/programs/store_handed_guest.rs`):
//! no image carries `tpm2-tools` (decision 0422).
//!
//! One boot answers every claim here: each test reads what it said.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::OnceLock;

use atomos_config::accounts::MACHINE_PIDS;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::step::Step;
use atomos_signer::admission::{Admission, Admissions};
use atomos_signer::protocol::Operation;
use atomos_test_image::fitting::{Laid, TestFitting};
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::boot_phases::{Unit, blocks, units_of};
use crate::{
    Machine, Starting, Timeout, acceptance, around, booted_from, build_from, card,
    changed_in_its_project, described, enrolled_firmware, listed_on, machine, output, plain,
    read_out_of_the_system, shipped, signed_as_built, signing_keys, started_from, tail,
    with_ssh_forwarded,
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
/// checkpoint, handing the signer keys the guest's program made outside it.
const EXPORTER: &str = "atomos-test-signer-exporter.service";

/// A unit of the test's that lists the units given the TPM's device.
const ROLES: &str = "atomos-test-signer-roles.service";

/// The storage parent the signer makes its keys under, which systemd puts
/// at the TCG's storage root key handle (`atomos_tpm::parent::HANDLE`).
const STORAGE_PARENT: u32 = 0x8100_0001;

/// The name each of its lines is said under on the console.
const ROLED: &str = "signer-roles";

/// A unit of the test's that says PID 1's stamps of the installation's
/// stand-in and the late caller and of `sysinit`'s measurement.
const STAMPS: &str = "atomos-test-signer-stamps.service";

/// The name each of its lines is said under on the console.
const STAMPED: &str = "signer-stamps";

/// The unit that measures `sysinit` into PCR 11: the moment's end.
const MEASURED: &str = "systemd-pcrphase-sysinit.service";

/// Where the installation's stand-in keeps the name of the anchor key it
/// had made, for the late caller: no key, which the TPM makes again from
/// its template at each use.
const ANCHOR_NAME: &str = "/run/atomos-test-signer/anchor-name";

/// Where it keeps the attestation key it was handed, for the attester.
const KEPT_ATTESTING: &str = "/run/atomos-test-signer/attesting";

/// Where the exporter's keys are made.
const EXPORTED: &str = "/run/atomos-test-signer-exporter";

/// The checkpoint key's attributes (`atomos_tpm::checkpoint::ATTRIBUTES`),
/// written out by their bits (TPM 2.0 Part 2 §8.3.2): `fixedTPM`,
/// `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `noDA`, `sign`.
const CHECKPOINT_ATTRIBUTES: u32 =
    (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 10) | (1 << 18);

/// The same less `fixedTPM` and `fixedParent`: a key the TPM may duplicate
/// out of itself (TPM 2.0 Part 1 §27.2).
const EXPORTABLE_ATTRIBUTES: u32 = CHECKPOINT_ATTRIBUTES & !FIXED;

/// Where the guest's program that makes the exporter's keys is laid.
const GUEST: &str = "/usr/lib/atomos-test/signer-guest";

/// `TPMA_OBJECT`'s `fixedTPM` and `fixedParent` (TPM 2.0 Part 2 §8.3.2):
/// the attributes that keep an object in the TPM, with its parent.
const FIXED: u32 = (1 << 1) | (1 << 4);

/// The account files of the image a module's account is written into.
const ACCOUNTS: [(&str, u32); 4] = [
    ("/etc/passwd", 0o644),
    ("/etc/group", 0o644),
    ("/etc/shadow", 0o640),
    ("/etc/gshadow", 0o640),
];

/// The memory the signer's machine is given, in mebibytes.
const MEMORY: NonZeroU64 = machine::mebibytes(1024);

/// The signer's one machine, declared by every test that reads what it said
/// ([`console`]): each test is a process of its own under the CI's runner,
/// and the first to ask boots it.
fn the_signer_s_machine() -> Machines {
    Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE)
}

/// What the one boot said: on its console, from its first line to the test
/// daemon's summary; and its callers' lines whole ([`said_whole_by_its_callers`]).
fn said_by_the_one_boot() -> &'static (String, String) {
    static SAID: OnceLock<(String, String)> = OnceLock::new();
    SAID.get_or_init(booted_with_the_signer)
}

/// What the one boot said on its console, from its first line to the test
/// daemon's summary.
fn console() -> &'static str {
    &said_by_the_one_boot().0
}

/// What the signer's callers said in the one boot, each line whole as the
/// machine's journal keeps it: what a value is read from. The console does
/// not keep a line whole, as the kernel writes into it -- `[ 6.602977]
/// kvm_amd: TSC scaling supported` behind `SIGNER early area`, whose last
/// word was read as the area (QA, 2027-01-02) -- and the journal, which
/// the machine hands out on a port of its own, does
/// ([`atomos_testkit::evidence::said_in_this_boot`]).
fn said_whole_by_its_callers() -> &'static str {
    &said_by_the_one_boot().1
}

/// Verifies: REQ-TPM-9. Technique: partition. Oracle: specification.
///
/// On a machine, under the signer's unit as it ships: a unit the image
/// admits to nothing is refused, by name, and the units it admits are
/// answered -- which a signer that could not see its callers' processes
/// (`ProtectProc=`) or this boot (`/proc/sys`) would refuse as well.
#[test]
fn a_unit_admitted_to_nothing_is_refused_and_the_admitted_ones_answered() {
    let _machines = qemu::declared(the_signer_s_machine());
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
    let _machines = qemu::declared(the_signer_s_machine());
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
/// the signature the key's, before `sysinit` is measured into PCR 11: the
/// installation's stand-in had ended, by PID 1's stamps, before the
/// measurement began ([`moment_stamps`]).
#[test]
fn the_anchor_key_signs_the_boot_s_start_in_the_moment() {
    let _machines = qemu::declared(the_signer_s_machine());
    let said = console();
    let signed = "SIGNER early signed in the moment: the signature is the key's";
    assert!(
        said.contains(signed),
        "{}\n{}",
        signer_line(said, "SIGNER early "),
        tail(said)
    );
    assert_eq!(
        active_before_start(&moment_stamps(said), INSTALLATION, MEASURED),
        Ok(true),
        "signed after the moment:\n{}",
        tail(said)
    );
}

/// Verifies: REQ-TPM-16. Technique: scenario. Oracle: specification.
///
/// Once the moment has ended, the same key checked by its name -- made
/// again from its template, nothing of it kept --, and a boot's start
/// refused for the moment's sake -- not for the caller's or the boot's --:
/// the late caller began, by PID 1's stamps, after `sysinit` was measured
/// ([`moment_stamps`]).
#[test]
fn the_anchor_key_is_refused_once_the_moment_has_ended() {
    let _machines = qemu::declared(the_signer_s_machine());
    let said = console();
    let refused = signer_line(said, "SIGNER late refused after the moment: ");
    for other in ["admit", "boot asked for", "which boot"] {
        assert!(!refused.contains(other), "{refused}\n{}", tail(said));
    }
    assert_eq!(
        active_before_start(&moment_stamps(said), MEASURED, LATE),
        Ok(true),
        "refused in the moment:\n{}",
        tail(said)
    );
}

/// Technique: partition. Oracle: specification.
#[test]
fn the_moment_s_order_is_read_from_pid_1_s_stamps_not_from_the_console_s_places() {
    // journald forwards a line to the console when it reads it, stamped then,
    // and reads PID 1's messages and a unit's stream apart: on a cold build
    // VM the late caller's refusal stood on the console before PID 1's
    // forwarded line that `sysinit` was measured (develop a75bfb80b52, 2 of 6
    // runs), though PID 1's own status lines, which it writes to the console
    // itself as each job ends or starts, said `Finished` of the measurement
    // before `Starting` of the late caller. PID 1's stamps order the two by
    // one clock, each taken where the unit's state changed; a line of
    // another's written into a stamp's line on the console is cut off, and a
    // unit not stamped, or stamped active before it began to start, is named.
    // The inputs: example, that run's two lines in their places, the three
    // units' stamps with a kernel's line and PID 1's status line written into
    // two of them, and a stamp cut short. Decided by: the stamps by hand.
    let said = "[   10.816583] atomos-testd[444]: SIGNER late refused after the moment: \
                the TPM refused the policy\n\
                [   11.255777] systemd[1]: Finished systemd-pcrphase-sysinit.service - TPM PCR \
                Barrier (Initialization).\n\
                [   15.101000] signer-stamps[520]: Id=atomos-setup.service\n\
                [   15.101001] signer-stamps[520]: InactiveExitTimestampMonotonic=5871903\n\
                [   15.101002] signer-stamps[520]: ActiveEnterTimestampMonotonic=8001000\
                [   15.101003] virtio_net virtio1 lan: XDP request 2 queues but max is 1.\n\
                [   15.101004] signer-stamps[520]: Id=systemd-pcrphase-sysinit.service\n\
                [   15.101005] signer-stamps[520]: InactiveExitTimestampMonotonic=8002000\n\
                [   15.101006] signer-stamps[520]: ActiveEnterTimestampMonotonic=8300000\n\
                [   15.101007] signer-stamps[520]: Id=atomos-test-signer-late.service         \
                Starting atomos-test-signer-roles.service...\n\
                [   15.101008] signer-stamps[520]: InactiveExitTimestampMonotonic=8310000\n\
                [   15.101009] signer-stamps[520]: ActiveEnterTimestampMonotonic=10900000\n";
    let refused = said.find("SIGNER late refused").expect("the refusal");
    let measured = said
        .find("Finished systemd-pcrphase-sysinit.service")
        .expect("the measurement");
    assert!(refused < measured);
    let units = moment_stamps(said);
    assert_eq!(units.len(), 3, "{units:?}");
    assert_eq!(
        active_before_start(&units, INSTALLATION, MEASURED),
        Ok(true)
    );
    assert_eq!(active_before_start(&units, MEASURED, LATE), Ok(true));
    assert_eq!(active_before_start(&units, LATE, INSTALLATION), Ok(false));
    assert_eq!(
        active_before_start(&units, STRANGER, LATE),
        Err(format!("no stamp of {STRANGER} beginning to start"))
    );
    let unfinished = said.replace(
        "ActiveEnterTimestampMonotonic=10900000",
        "ActiveEnterTimestampMonotonic=0",
    );
    assert_eq!(
        active_before_start(&moment_stamps(&unfinished), MEASURED, LATE),
        Err(format!("no stamp of {LATE} becoming active"))
    );
    assert_eq!(
        active_before_start(&units, INSTALLATION, STRANGER),
        Err(format!("no stamp of {STRANGER} beginning to start"))
    );
    let cut = said.replace(
        "ActiveEnterTimestampMonotonic=8300000",
        "ActiveEnterTimestampMonotonic=83",
    );
    assert_eq!(
        active_before_start(&moment_stamps(&cut), MEASURED, LATE),
        Err(format!(
            "{MEASURED} is stamped active at 83, before it began to start at 8002000"
        ))
    );
}

/// What the unit whose lines are said under `writer` -- its
/// `SyslogIdentifier=` -- said in `said`, the console: each line's text
/// after `writer[pid]: `, as journald forwards it, in the order the console
/// holds them.
fn said_under<'a>(said: &'a str, writer: &str) -> Vec<&'a str> {
    let marker = format!("{writer}[");
    said.lines()
        .filter_map(|line| line.split_once(marker.as_str()))
        .filter_map(|(_, rest)| rest.split_once("]: "))
        .map(|(_, text)| text)
        .collect()
}

/// What PID 1 stamped of the units [`STAMPS`] asks of, as it said them in
/// `said` -- the console -- under [`STAMPED`]: by each unit's name, when it
/// began to start and when it became active, by the kernel's monotonic
/// clock. The console interleaves its writers: each line is read up to the
/// first `[` -- where a kernel's line or one journald forwards begins -- or
/// blank -- where PID 1's status begins --, which no unit's name or stamp
/// holds. A write of another's in the middle of a stamp would leave it
/// shorter: [`active_before_start`] holds each unit's two stamps in order.
fn moment_stamps(said: &str) -> BTreeMap<String, Unit> {
    let lines: Vec<&str> = said_under(said, STAMPED)
        .into_iter()
        .filter_map(|text| text.split(|c: char| c == '[' || c.is_whitespace()).next())
        .collect();
    units_of(&blocks(&lines))
}

/// Whether `first` became active no later than `then` began to start, by
/// PID 1's stamps `units`, in microseconds of the kernel's monotonic clock;
/// which stamp is not there, where one is not, and which unit is stamped
/// active before it began to start -- a stamp cut short on the console,
/// read as a smaller number.
fn active_before_start(
    units: &BTreeMap<String, Unit>,
    first: &str,
    then: &str,
) -> Result<bool, String> {
    let stamps = |name: &str| {
        let unit = units.get(name);
        let starting = unit
            .and_then(|unit| unit.starting)
            .ok_or_else(|| format!("no stamp of {name} beginning to start"))?;
        let active = unit
            .and_then(|unit| unit.active)
            .ok_or_else(|| format!("no stamp of {name} becoming active"))?;
        if active < starting {
            return Err(format!(
                "{name} is stamped active at {}, before it began to start at {}",
                active.as_micros(),
                starting.as_micros()
            ));
        }
        Ok((starting, active))
    };
    let (_, active) = stamps(first)?;
    let (starting, _) = stamps(then)?;
    Ok(active <= starting)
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_tpm_s_device_is_given_to_the_signer_through_its_role() {
    let _machines = qemu::declared(the_signer_s_machine());
    let said = console();
    let listed = said_under(said, ROLED);
    // Of each unit, `systemctl show` says the service's properties --
    // `DeviceAllow` among them -- before the unit's, `Id` among them; the
    // list's own lines alone, by the name it says them under, so that no
    // other unit's `Id=` is read into it.
    let mut allowed: Vec<String> = Vec::new();
    let mut given = Vec::new();
    let mut loaded = Vec::new();
    for text in &listed {
        if let Some(id) = text.strip_prefix("Id=") {
            loaded.push(id.trim().to_owned());
            for device in allowed.drain(..) {
                given.push((id.trim().to_owned(), device));
            }
        } else if let Some(device) = text.strip_prefix("DeviceAllow=")
            && device.contains("/dev/tpmrm0")
        {
            allowed.push(device.trim().to_owned());
        }
    }
    eprintln!("signer: the services given /dev/tpmrm0: {given:?}");
    let head = listed
        .iter()
        .take(12)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!given.is_empty(), "nothing listed:\n{head}\n{}", tail(said));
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_attestation_key_quotes_pcr_7_and_11_as_the_boot_measured_them() {
    use atomos_attestation::attest::{Attest, Attested, PcrSelection, Signature};
    use atomos_attestation::public::Public;

    let _machines = qemu::declared(the_signer_s_machine());
    // Each value read from its line whole.
    let said = said_whole_by_its_callers();
    let field = |name: &str| -> Vec<u8> {
        let line = signer_line(said, &format!("SIGNER attest {name} "));
        let value = line.rsplit(' ').next().unwrap_or_default();
        // The PCRs' lines carry what the kernel's files say, in upper case.
        atomos_hexadecimal::decode_either_case(value)
            .unwrap_or_else(|why| panic!("{name}: {why}\n{line}"))
    };
    let area = Public::read_sized(&area("attesting"))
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
    let log = atomos_attestation::event_log::read(&in_parts("events"))
        .unwrap_or_else(|why| panic!("the firmware's log: {why}"));
    let verified = log
        .verify(&[(7, read(7))])
        .unwrap_or_else(|why| panic!("the log held to PCR 7: {why}"));
    let seven = verified.pcrs().value(7).expect("PCR 7 is the firmware's");
    let stub = verified.pcrs().value(11).expect("PCR 11 is replayed");
    let (eleven, measurements) = measured_on(stub, 11, &in_parts("measures"));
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
/// On the booted machine's TPM: the anchor key the signer made from its
/// template and the attestation key it made each keep `fixedTPM` and
/// `fixedParent`; and of two keys the guest's program made outside the
/// signer to the brake log's checkpoint key's template, the one made
/// without them -- able to leave the TPM -- is refused at load, naming its
/// attributes, and the one made to it signs.
#[test]
fn no_key_of_the_signer_s_can_leave_the_tpm_and_one_made_to_is_refused_at_load() {
    use atomos_attestation::public::Public;

    let _machines = qemu::declared(the_signer_s_machine());
    let said = console();
    for (mode, key) in [("early", "anchor key"), ("attesting", "attestation key")] {
        let area = Public::read_sized(&area(mode))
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

/// The public area of the key `mode`'s unit said it was handed, read from
/// its line whole ([`said_whole_by_its_callers`]).
fn area(mode: &str) -> Vec<u8> {
    let line = signer_line(said_whole_by_its_callers(), &format!("SIGNER {mode} area "));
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
/// from nought, as long as it said the log was, each read from its line
/// whole ([`said_whole_by_its_callers`]).
fn in_parts(name: &str) -> Vec<u8> {
    let said = said_whole_by_its_callers();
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
/// own, its console read until the test daemon's summary; and its callers'
/// lines whole, as its journal keeps what the test daemon said in that boot
/// ([`said_whole_by_its_callers`]).
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn booted_with_the_signer() -> (String, String) {
    let at = workspace();
    // The libraries the signer is linked against installed, as the step of
    // the module that asks the signer installs them (`signer::LINKS`).
    let configuration =
        changed_in_its_project(&at, acceptance::login::BOUNDED_CONFIGURATION, |fixture| {
            let packages = atomos_modules::signer::LINKS.join("\n  - ");
            format!("{fixture}packages:\n  - {packages}\n")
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
                memory: MEMORY,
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
    // The callers run the test daemon's program, which the journal names by
    // its file's name.
    let testd = Path::new(atomos_config::expectations::reading::TESTD)
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the test daemon's file name");
    let whole = atomos_testkit::evidence::said_in_this_boot(&machine.journal(), testd)
        .into_iter()
        .map(|(_, message)| message)
        .collect::<Vec<_>>()
        .join("\n");
    // What the run shows of the signer and its callers.
    for line in said.lines().filter(|line| {
        [
            "SIGNER",
            "atomos-device-signer",
            "atomos-test-signer",
            "atomos-setup",
            "CREATED",
            "pcrphase",
            STAMPED,
        ]
        .iter()
        .any(|word| line.contains(word))
    }) {
        eprintln!("signer: {line}");
    }
    (said, whole)
}

/// What the test lays over the root of the image built in `at`: every
/// file `atomos_modules::signer::install` writes, run on the image's own
/// account files with the callers' admissions; the signer's program; the
/// guest's program the exporter's keys are made by; and its callers'
/// units.
fn laid_with_the_signer(at: &Path) -> Vec<Laid> {
    let mut image = Rootfs::new();
    for (path, mode) in ACCOUNTS {
        image
            .write(path, &read_out_of_the_system(at, path), mode)
            .unwrap_or_else(|why| panic!("{path}: {}", atomos_error::said(&why)));
    }
    // A machine with no desktop: decision 0065's barrier halts it with its
    // reason on its consoles, which are on its screen.
    let step = atomos_modules::systemd::Halted::OnItsConsoles.carry(
        atomos_modules::systemd::using_the_tpm(atomos_modules::apt::installing(
            Step::new(
                atomos_modules::signer::ID,
                "Install the signer",
                atomos_modules::limits::INSTALLS,
            ),
            atomos_modules::signer::LINKS.iter().copied(),
        )),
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
    laid.push(
        Laid::file(GUEST, 0o755, crate::store_handed::store_guest_built(at)).expect("a place"),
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
/// the unit that lists the services given the TPM's device, after them; and
/// the unit that says PID 1's stamps of the installation's stand-in, the
/// late caller and the measurement, after the late one. Root's, each caller
/// in a PID namespace of its own; on the console; each caller handed the
/// boot as the signer is.
fn callers() -> [(&'static str, String, &'static str); 7] {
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
                    asked(&format!("early {ANCHOR_NAME}")),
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
                &[asked(&format!("late {ANCHOR_NAME}"))],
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
                    "RuntimeDirectory={}\n",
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
        (STAMPS, stamps_unit(), "multi-user.target"),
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
         SyslogIdentifier={ROLED}\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         ExecStart=/usr/bin/systemctl show --property=Id --property=DeviceAllow '*.service'\n"
    )
}

/// The unit that says PID 1's stamps of the installation's stand-in and the
/// late caller and of `sysinit`'s measurement, after the late caller, under
/// [`STAMPED`]: not in a PID namespace of its own, as the list's; one
/// process, so its lines come in the order it said them.
fn stamps_unit() -> String {
    format!(
        "[Unit]\n\
         Description=Say when systemd started the signer's installation and late caller \
         and measured sysinit, for the test\n\
         After={LATE}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         {MACHINE_PIDS}=it asks systemd, the first process of the machine's namespace, of \
         its units\n\
         SyslogIdentifier={STAMPED}\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         ExecStart=/usr/bin/systemctl show --property=Id \
         --property=InactiveExitTimestampMonotonic \
         --property=ActiveEnterTimestampMonotonic {INSTALLATION} {MEASURED} {LATE}\n"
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
/// scheme -- ECDSA on P-256 with SHA-256 --, by the guest's program, its
/// two halves written where the exporter reads them.
fn made_outside(name: &str, attributes: u32) -> String {
    format!(
        "{GUEST} created {STORAGE_PARENT:#010x} {attributes:#010x} {EXPORTED}/{name}.public \
         {EXPORTED}/{name}.private"
    )
}

/// Verifies: REQ-ARG-17. Technique: partition -- each caller's unit, in the
/// moment, after it and admitted to nothing. Oracle: specification (the
/// units' words; atomos-testd's own tests read the golden by its tree).
#[test]
fn each_caller_s_unit_starts_the_daemon_as_held_for_its_tree() {
    let started: Vec<Vec<String>> = callers()
        .iter()
        .flat_map(|(_, unit, _)| {
            atomos_testkit::command_line::unit_commands(unit, "ExecStart")
                .unwrap_or_else(|why| panic!("{why}"))
        })
        .filter(|(_, words)| {
            words.first().map(String::as_str) == Some(atomos_config::expectations::reading::TESTD)
        })
        .map(|(_, words)| crate::acceptance::testd_held::testd_words(&words))
        .collect();
    assert_eq!(
        started,
        [
            vec!["ask-signer", "early", ANCHOR_NAME],
            vec!["ask-signer", "attesting", KEPT_ATTESTING],
            vec!["ask-signer", "late", ANCHOR_NAME],
            vec!["ask-signer", "stranger"],
            vec!["ask-signer", "attest", KEPT_ATTESTING],
            vec!["ask-signer", "exporter", EXPORTED],
        ]
    );
    crate::acceptance::testd_held::held_by_testd("signer", &started);
}
