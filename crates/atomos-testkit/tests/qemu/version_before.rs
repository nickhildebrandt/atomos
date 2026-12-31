// SPDX-License-Identifier: Apache-2.0

//! The version before, chosen in the boot menu where this version cannot
//! start (D-20261224-1352; the coordinator's ruling on rescuegone's review,
//! 2026-12-24, its second point): two versions of one day on one disk, both
//! marked good -- their entries count no tries -- laid out by the build's own
//! `deliver::signed_for` and signed for Secure Boot, started on OVMF by
//! Debian 13's systemd-boot, the newer by default. The newer one's line
//! names a root no disk holds, as a version whose system does not start --
//! and so does its atomos Setup, the second profile of the same UKI on the
//! same root. The version before's atomos Setup, the step the sentence of a
//! failed boot names first, starts from the menu.
//!
//! The root both start is [`super::setup_entry::root_probing_the_entries`]'s
//! probe, which reads systemd-boot's variables and the ESP back.

use std::path::Path;

use atomos_image::entries::{self, Kind, Version};
use atomos_image::initramfs::Initramfs;
use atomos_testkit::qemu::{Machine, Machines, booted_from, declared, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::{initramfs_modules, measured_line};
use super::setup::every_image_s_uki;
use super::setup_entry::{ACT, ACT_VARIABLES, root_probing_the_entries};
use super::{
    GUEST_MEMORY, LOADER_VARIABLES, Parts, VERSION, add_the_init, add_the_line, add_these_modules,
    firmware, machine, reported, slot_disk, the_image_s_line, the_shipped_init_starting, utf_16,
};

/// The newer version, of [`VERSION`]'s day, whose system is on no disk.
const NEWER: &str = "20261213t1200z";

/// The machine started from `disk` in `at`, the probe asked to do `act`,
/// systemd-boot's default entry `default`, and the entry it starts the next
/// time alone, `once`, where there is one -- as `bootctl set-default` and
/// `bootctl set-oneshot` set them, or a person in the boot menu.
fn started_by_entries(
    at: &Path,
    disk: &Path,
    act: &str,
    default: &str,
    once: Option<&str>,
) -> Machine {
    std::fs::create_dir_all(at).expect("a directory for the start");
    let firmware = firmware(at).changed(at, "fall-back.vars.fd", |store| {
        let mut set = |name: &str, guid, value: &str| {
            store
                .set(
                    name,
                    guid,
                    atomos_qemu::variables::BOOT,
                    &utf_16(&format!("{value}\0")),
                )
                .expect("room");
        };
        set(ACT, ACT_VARIABLES, act);
        set("LoaderEntryDefault", LOADER_VARIABLES, default);
        if let Some(once) = once {
            set("LoaderEntryOneShot", LOADER_VARIABLES, once);
        }
    });
    Machine::start(
        &firmware,
        at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![booted_from(disk)],
            ..described(at)
        },
    )
}

/// The ID systemd-boot knows `version`'s entry of `kind` by: a version
/// is written in small letters, so its uncounted ID is as written.
fn entry(version: &str, kind: Kind) -> String {
    entries::id(Version::new(version).expect("a version"), kind)
}

/// What the serial line of `machine` said once `until` ends, in the run's
/// log as well as in a failure's, whole.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn evidence(said: String) -> String {
    eprintln!("{said}");
    said
}

/// The disk of two versions of one day, both marked good, under `at`: the
/// version before, [`VERSION`], whose system is in slot A, and [`NEWER`],
/// the same init, its line -- the UKI's and the one its initramfs carries,
/// as one build writes both -- naming a root hash no slot's verity
/// partition hashes to; and the version before's line.
fn two_versions(parts: &Parts, at: &Path) -> (std::path::PathBuf, String) {
    let policy = atomos_engine::pcr_policy::PolicyKeys::generate().expect("keys of the run's own");
    let (archive, line, system, written) =
        the_shipped_init_starting(parts, &root_probing_the_entries(parts, &[]));
    let before = every_image_s_uki(parts, &archive, &line, &policy);
    let root_hash = written.verity.root_hash();
    let broken_line = measured_line(&the_image_s_line(&written))
        .replace(&root_hash, &"0".repeat(root_hash.len()));
    assert_ne!(broken_line, line, "the line names the root hash");
    let mut newer_archive = Initramfs::new();
    add_the_init(&mut newer_archive);
    add_these_modules(initramfs_modules(parts), &mut newer_archive);
    add_the_line(&mut newer_archive, &broken_line);
    let newer = every_image_s_uki(parts, &newer_archive, &broken_line, &policy);
    let newer_version = Version::new(NEWER).expect("a version");
    let newer_path = atomos_boot_disk::disk::boot_image(NEWER);
    let [system_path, setup_path] =
        [Kind::System, Kind::Setup].map(|kind| entries::path(newer_version, kind));
    let [system_text, setup_text] =
        [Kind::System, Kind::Setup].map(|kind| entries::installed(newer_version, kind));
    let disk = slot_disk(
        parts,
        at,
        &before,
        (&system, &written),
        &[
            atomos_fat::write::File {
                path: &newer_path,
                contents: &newer,
            },
            atomos_fat::write::File {
                path: &system_path,
                contents: system_text.as_bytes(),
            },
            atomos_fat::write::File {
                path: &setup_path,
                contents: setup_text.as_bytes(),
            },
        ],
    );
    (disk, line)
}

/// That `said` is the version before's atomos Setup started, by its own
/// entry -- its profile, its system's `line` with Setup's target after it.
fn its_setup_started(said: &str, line: &str) {
    let probe = reported(said);
    assert_eq!(probe.get("handover").copied(), Some("1"), "{said}");
    assert!(
        probe["LoaderEntrySelected"]
            .trim()
            .eq_ignore_ascii_case(&entry(VERSION, Kind::Setup)),
        "the version before's Setup was not the entry started:\n{said}"
    );
    assert_eq!(
        probe["StubProfile"].trim(),
        "1",
        "Setup did not start:\n{said}"
    );
    assert_eq!(
        probe["cmdline"].trim(),
        String::from_utf8(atomos_engine::deliver::setup_line(line.as_bytes()))
            .expect("a line of text"),
        "{said}"
    );
}

/// Verifies: REQ-BOOT-61; D-20261224-1352 as ruled on 2026-12-24, its
/// second point (where this version's root is broken, the version before's
/// atomos Setup starts from the boot menu, the step the sentence names
/// first), class P. Technique: scenario. Oracle: decision 0260 (Setup the
/// UKI's second profile, its line the system's with Setup's target after
/// it) and systemd-boot's Boot Loader Interface.
#[test]
fn the_version_before_s_setup_starts_from_the_menu_where_this_version_s_root_is_broken() {
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let (disk, line) = two_versions(&parts, &at);
    // The newer version is the default, and neither its system nor its
    // Setup finds its root; a person chooses the version before's atomos
    // Setup in the menu.
    let setup_entry = entry(VERSION, Kind::Setup);
    let mut machine = started_by_entries(
        &at.join("setup-before"),
        &disk,
        "none",
        &entry(NEWER, Kind::System),
        Some(&setup_entry),
    );
    its_setup_started(
        &evidence(plain(&machine.finished(Timeout::Boot.duration()))),
        &line,
    );
}
