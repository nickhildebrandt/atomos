// SPDX-License-Identifier: Apache-2.0

//! The device signer on a booted machine (roadmap M4.69, decision 0065 as
//! amended 2026-12-23): the journal's anchor key made and a boot's start
//! signed in the moment, by a unit the image admits; the same key refused
//! once the moment has ended; a unit the image admits to nothing refused --
//! under the signer's unit as it ships, with its whole hardening; and the
//! TPM's device given to the signer through its role.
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
//! profile; its three callers' units, each `atomos-testd ask-signer`; and a
//! unit that lists the services given the TPM's device. The
//! libraries the signer is linked against the image installs as the
//! module's step would: by its configuration's `packages`.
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

/// The test's caller in the moment: admitted to make the key and sign a
/// boot's start.
const EARLY: &str = "atomos-test-signer-early.service";

/// The test's caller after the moment: admitted to check the key and sign.
const LATE: &str = "atomos-test-signer-late.service";

/// A unit of the test's the image admits to nothing.
const STRANGER: &str = "atomos-test-signer-stranger.service";

/// A unit of the test's that lists the units given the TPM's device.
const ROLES: &str = "atomos-test-signer-roles.service";

/// What it says before the list.
const LISTED: &str = "SIGNER roles: every service and the devices it is allowed";

/// Where the early caller keeps the key it was handed, for the late one.
const KEPT_KEY: &str = "/run/atomos-test-signer/kept";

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
/// test's callers none; and every other unit given it is one decision
/// 0065's amendment names role-less -- here SSH's sealing units.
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
    for line in listed.lines() {
        if let Some((_, id)) = line.split_once(": Id=") {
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
    for (unit, allowed) in &given {
        assert!(
            unit == "atomos-device-signer.service" || unit.starts_with("atomos-ssh-host-key-"),
            "{unit} is given {allowed}, in no role and named role-less nowhere"
        );
    }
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

/// The callers' admissions: the early one to make the key and sign, the
/// late one to check it and sign.
fn admissions() -> Admissions {
    Admissions::of(
        [
            (EARLY, Operation::CreateJournalAnchor),
            (EARLY, Operation::SignBootStart),
            (LATE, Operation::CheckJournalAnchor),
            (LATE, Operation::SignBootStart),
        ]
        .into_iter()
        .map(|(unit, operation)| Admission::new(unit, operation).expect("a unit")),
    )
}

/// Each caller's unit, its text and the target that wants it: the early
/// one before `sysinit.target`, after the signer's socket and systemd's
/// early TPM units, so in the moment; the late one and the stranger once
/// `sysinit` is measured; and the unit that lists the services given the
/// TPM's device, after them. Root's, each caller in a PID namespace of its
/// own; on the console; each caller handed the boot as the signer is.
fn callers() -> [(&'static str, String, &'static str); 4] {
    let testd = atomos_config::expectations::reading::TESTD;
    let unit = |description: &str, ordering: &str, service: &str, asked: &str| {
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
             ExecStart={testd} ask-signer {asked}\n",
            boot = atomos_signer::BOOT,
        )
    };
    let early_after = std::iter::once("atomos-device-signer.socket")
        .chain(std::iter::once("tpm2.target"))
        .chain(atomos_modules::systemd::EARLY_TPM_UNITS)
        .collect::<Vec<_>>()
        .join(" ");
    [
        (
            EARLY,
            unit(
                "Ask the device signer in the moment, as a unit of the test's it admits",
                &format!(
                    "DefaultDependencies=no\nAfter={early_after}\n\
                     Before=sysinit.target systemd-pcrphase-sysinit.service\n"
                ),
                "RuntimeDirectory=atomos-test-signer\nRuntimeDirectoryPreserve=yes\n",
                &format!("early {KEPT_KEY}"),
            ),
            "sysinit.target",
        ),
        (
            LATE,
            unit(
                "Ask the device signer once the moment has ended, as a unit of the test's it \
                 admits",
                &format!(
                    "After=atomos-device-signer.socket {EARLY} systemd-pcrphase-sysinit.service\n"
                ),
                "",
                &format!("late {KEPT_KEY}"),
            ),
            "multi-user.target",
        ),
        (
            STRANGER,
            unit(
                "Ask the device signer as a unit of the test's it admits to nothing",
                "After=atomos-device-signer.socket systemd-pcrphase-sysinit.service\n",
                "",
                "stranger",
            ),
            "multi-user.target",
        ),
        (
            ROLES,
            format!(
                // Not in a PID namespace of its own: a `systemctl` that sees
                // no PID 1 of the machine's says nothing of its units.
                "[Unit]\n\
                 Description=List the services given the TPM's device, for the test\n\
                 After={LATE} {STRANGER}\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 RemainAfterExit=yes\n\
                 {MACHINE_PIDS}=it asks systemd, the first process of the machine's \
                 namespace, of its units\n\
                 StandardOutput=journal+console\n\
                 StandardError=journal+console\n\
                 ExecStart=/bin/echo '{LISTED}'\n\
                 ExecStart=/usr/bin/systemctl show --property=Id --property=DeviceAllow \
                 '*.service'\n"
            ),
            "multi-user.target",
        ),
    ]
}
