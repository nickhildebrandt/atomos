// SPDX-License-Identifier: Apache-2.0

//! The hardware harness's rollback trial, stage 3 (decision 0263, M9.19,
//! Q-320): before the harness arms one on a real machine, the mechanism it
//! relies on is shown on a virtual one. A boot entry of the Boot Loader
//! Specification's first type, counted (`+1`), is written onto the ESP
//! systemd-boot starts from, from the harness's own template, and named in
//! `LoaderEntryOneShot` as the harness names it -- the ESP's `loader.conf`
//! names atomos's system entries alone as its default (roadmap M8.32);
//! systemd-boot starts it once, counting it off; atomos-init refuses the kernel's
//! command line it hands over -- the image's own and one parameter more,
//! which systemd's stub takes where Secure Boot is off (decision 0102) --
//! and, the boot being counted, starts the machine again by itself; and
//! systemd-boot then starts the image's own UKI, which comes up.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_qemu::machine;
use atomos_qemu::variables::{BOOT, Guid, SECURE_BOOT_ENABLE_DISABLE, SETTING};
use atomos_testkit::qemu::{Firmware, Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::building::{
    SIGNED_CONFIGURATION, around_with, built, enrolled_firmware, output, shipped, signed_as_built,
};
use crate::acceptance::slots::after_the_last;
use crate::acceptance::vm::changed_in_its_project;

/// The entry the harness writes, its placeholders unfilled: the harness's
/// own file, never a copy of it.
const TRIAL: &str = include_str!("../../../atomos-hardware-harness/data/rollback-trial.conf");

/// Where the harness writes the entry: counted, one try.
const ARMED: &str = "loader/entries/atomos-rollback-trial+1.conf";

/// What systemd-boot renames it to once it started it: no try left, one
/// done.
const COUNTED_OFF: &str = "loader/entries/atomos-rollback-trial+0-1.conf";

/// The parameter the entry adds to the image's own command line.
const ADDED: &str = "atomos.rollback-trial";

/// How atomos-init's one sentence of a counted boot that cannot start
/// begins (`atomos_init::boot::cannot_start`, D-20261224-1352).
const ON_TRIAL: &str = "This version of atomos cannot start: ";

/// How it ends: the version before is what comes next, nobody typing.
const NEXT: &str = "the machine starts again in a minute and, once this version's tries are used \
                    up, starts the version before.";

/// What marks the lines of the serial console the test judges by: each
/// boot's start, Secure Boot's state, the kernel's command line, what
/// atomos-init said of it, the restart, and the summary of the boot that
/// came up.
const JUDGED_BY: [&str; 7] = [
    "Linux version",
    "Secure boot",
    "Command line:",
    ON_TRIAL,
    "Restarting system",
    "atomos-init: the version is",
    "TESTD summary",
];

#[test]
fn a_counted_entry_that_cannot_start_falls_back_to_the_version_before_by_itself() {
    // Decision 0263, M9.19 and Q-320: the harness's rollback trial, the
    // mechanism alone. Decision 0102: the kernel's command line held to the
    // image's own; a counted boot that departs from it is on trial, and
    // starts the machine again after a minute, nobody typing
    // (D-20261224-1352).
    let at = workspace();
    let (disk, entry) = armed(&at);
    let started = Instant::now();
    let mut machine = Machine::start(
        &with_secure_boot_off(&at),
        &at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );

    // The first boot is the trial: the kernel started with the entry's
    // line, refused for the parameter it adds, and on trial -- counted,
    // `LoaderBootCountPath` set -- so started again, no shell.
    let said = plain(&machine.waiting_for(
        &format!("{ON_TRIAL:?}, then a restart"),
        Timeout::Boot.duration(),
        |said| {
            let said = plain(said);
            said.contains(ON_TRIAL) && after_the_last(&said, ON_TRIAL).contains("Restarting system")
        },
    ));
    refused_on_trial(&said);
    let refused = started.elapsed();

    // Then the image's own UKI, the entry out of tries: it comes up, with
    // its own command line, and the machine is not on trial again.
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {ON_TRIAL:?}"),
        Timeout::Scenario.duration(),
        |said| after_the_last(&plain(said), ON_TRIAL).contains("TESTD summary"),
    ));
    let came_up = started.elapsed();
    // What came after the trial's sentence, which names the parameter
    // itself.
    let after = after_the_last(&said, NEXT);
    assert!(
        after.contains("TESTD summary") && said.matches(ON_TRIAL).count() == 1,
        "the image's own UKI did not come up after the trial:\n{}",
        tail(&said)
    );
    assert!(
        after.matches("Linux version").count() == 1 && !after.contains(ADDED),
        "the boot after the trial was not the image's own:\n{}",
        tail(after)
    );
    // The lines judged by, read back with the run (both boots).
    for line in said
        .lines()
        .filter(|line| JUDGED_BY.iter().any(|marker| line.contains(marker)))
    {
        println!("serial: {}", line.trim_end());
    }
    println!(
        "the trial refused after {refused:?}; the image's own UKI said TESTD summary after \
         {came_up:?} from the start"
    );

    // QEMU told to quit rather than killed, and ended with its status 0:
    // what it wrote of the disk is flushed before the ESP is read.
    machine
        .quit(Timeout::Start.duration())
        .unwrap_or_else(|why| panic!("QEMU told to quit: {why}"));
    drop(machine);
    counted_off_on(&disk, &entry);
}

/// The test image of [`SIGNED_CONFIGURATION`], built into `at`, on a disk
/// around it in `at` with the trial armed on its ESP: the disk, and the
/// entry, its placeholders filled as the harness fills them from the
/// running version's system entry, the one systemd-boot starts
/// (`atomos_image::entries`, roadmap M8.32) -- its `sort-key`, and the UKI
/// its `efi` line starts -- and the image's own command line.
fn armed(at: &Path) -> (PathBuf, String) {
    let configuration = changed_in_its_project(at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(at, &configuration.display().to_string(), false, None);
    let fitted = signed_as_built(
        at,
        &atomos_test_image::tested(
            &std::fs::read(output(at, "efi")).expect("the UKI"),
            &atomos_test_image::fitting::TestFitting::alone(
                &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            ),
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    let carried = |section: atomos_image::uki::Section| {
        String::from_utf8_lossy(
            atomos_image::uki::carried(&fitted, section)
                .unwrap_or_else(|why| panic!("the test image's {}: {why}", section.word())),
        )
        .trim()
        .to_owned()
    };
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    let running = atomos_image::entries::installed(
        atomos_image::entries::Version::new(&version).expect("a version"),
        atomos_image::entries::Kind::System,
    );
    let entry = TRIAL
        .replace("@SORT_KEY@", value_of(&running, "sort-key"))
        .replace("@UKI@", value_of(&running, "efi"))
        .replace("@OPTIONS@", &carried(atomos_image::uki::Section::Cmdline));
    assert!(
        !entry.contains('@'),
        "a placeholder left unfilled:\n{entry}"
    );
    let disk = at.join("trial.qcow2");
    around_with(
        &disk,
        &fitted,
        &output(at, "efi"),
        &[atomos_image::fat::File {
            path: ARMED,
            contents: entry.as_bytes(),
        }],
    );
    (disk, entry)
}

/// The value of `key` in the entry `text`, as systemd-boot reads a line:
/// the key, white space, then the value.
fn value_of<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines()
        .find_map(|line| {
            let rest = line.strip_prefix(key)?;
            rest.starts_with([' ', '\t']).then(|| rest.trim())
        })
        .unwrap_or_else(|| panic!("an entry with a {key} line:\n{text}"))
}

/// systemd-boot's vendor GUID, which its variables are named under (the
/// Boot Loader Interface).
const LOADER_VARIABLES: Guid = Guid::new(
    0x4a67_b082,
    0x0a4c,
    0x41cf,
    [0xb6, 0xc7, 0x44, 0x0b, 0x29, 0xbb, 0x8c, 0x4f],
);

/// The firmware enrolling the build's db key in `at`, Secure Boot switched
/// off by its owner as on the test laptop: systemd's stub then takes the
/// entry's options for the kernel's command line. And the trial named for
/// the next start alone, as the harness arms it
/// (`atomos_hardware_harness::claims::rollback::ONE_SHOT`): systemd-boot
/// spends the variable as it starts the trial.
fn with_secure_boot_off(at: &Path) -> Firmware {
    use atomos_hardware_harness::claims::rollback::{ONE_SHOT, TRIAL_ID};
    enrolled_firmware(&at.join("keys"), at).changed(at, "secure-boot-off.vars.fd", |store| {
        store
            .set(
                "SecureBootEnable",
                SECURE_BOOT_ENABLE_DISABLE,
                SETTING,
                &[0],
            )
            .expect("room for the setting");
        let named: Vec<u8> = TRIAL_ID
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        store
            .set(ONE_SHOT, LOADER_VARIABLES, BOOT, &named)
            .expect("room for the variable");
    })
}

/// That `said` -- up to the machine starting again -- tells of the trial
/// alone at the first boot: Secure Boot off, the kernel's command line
/// refused for the parameter the entry adds, said in one sentence with the
/// version before as what comes next, and nothing started past atomos-init.
fn refused_on_trial(said: &str) {
    let trial = said.split(ON_TRIAL).next().unwrap_or_default();
    assert!(
        said.contains(ON_TRIAL) && trial.matches("Linux version").count() == 1,
        "the first boot was not the trial, on trial:\n{}",
        tail(said)
    );
    assert!(
        trial.contains("Secure boot disabled"),
        "the kernel did not find Secure Boot off:\n{}",
        tail(trial)
    );
    let sentence = said
        .lines()
        .find(|line| line.starts_with(ON_TRIAL))
        .unwrap_or_default();
    assert!(
        sentence.starts_with(&format!(
            "{ON_TRIAL}holding the kernel's command line to the image's own failed ("
        )) && sentence.contains(&format!("it adds {ADDED} after the image's own"))
            && sentence.ends_with(NEXT),
        "atomos-init did not refuse the entry's command line in its one sentence:\n{}",
        tail(said)
    );
    assert!(
        !trial.contains("TESTD summary"),
        "the trial went on past atomos-init:\n{}",
        tail(said)
    );
}

/// That the ESP of `disk`, the machine stopped, holds `entry` counted off by
/// systemd-boot, and no longer under its armed name.
fn counted_off_on(disk: &Path, entry: &str) {
    let esp = atomos_image::read::esp(disk).expect("the disk's ESP");
    for (name, _) in esp
        .files
        .iter()
        .filter(|(name, _)| name.starts_with("loader/"))
    {
        println!("on the ESP: {name}");
    }
    let named = |path: &str| {
        esp.files
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(path))
            .map(|(_, contents)| contents.as_slice())
    };
    assert_eq!(
        (named(COUNTED_OFF), named(ARMED)),
        (Some(entry.as_bytes()), None),
        "the entry was not counted off on the ESP: {:?}",
        esp.files.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );
}
