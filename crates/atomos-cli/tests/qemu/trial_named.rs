// SPDX-License-Identifier: Apache-2.0

//! A version on trial named to the boot loader, stage 3 (decision 0061,
//! Q-325; roadmap M9.93): a version's UKI that counts its tries is started
//! by systemd-boot where `LoaderEntryOneShot` names it -- what
//! `bootctl set-oneshot` and `systemctl reboot --boot-loader-entry=` write
//! -- though the order of names alone would start a newer one.
//!
//! systemd-boot 257 folds the case of every pattern it is told
//! (`LoaderEntryOneShot`, `LoaderEntryDefault`, `loader.conf`'s `default`;
//! src/boot/boot.c:1644-1646) and matches it case-sensitively
//! (`config_find_entry`), while it keeps the case of a counted UKI's file
//! name in that entry's ID (`boot_entry_parse_tries`, boot.c:1362): a name
//! with capitals on trial could never be named. A version is therefore
//! written in small letters (`atomos_engine::moment::versioned`), and this
//! is the boot that shows it: the same signed UKI on the ESP twice, under
//! its own version, uncounted, and under a version of a day before, counted
//! `+3-0`, with the one-shot naming the older -- which systemd-boot starts,
//! as the try it counts of it on the ESP says: systemd-boot renames the
//! counted file of the entry it starts, and of no other. atomos-init says
//! the version its image's `os-release` states, the same in both copies
//! (decision 0078, amended 2026-12-23), so its word tells only that the
//! machine started.

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Display};
use atomos_qemu::variables::{BOOT, LOADER};
use atomos_testkit::qemu::{self, Machine, Machines, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::building::{around_with, enrolled_firmware, output, signed_test_image};
use crate::acceptance::slots::days_before;

/// What atomos-init says of the version it was started as, before the
/// version itself.
const TOLD: &str = "atomos-init: the version is ";

/// The memory the machine is given, in mebibytes.
const MEMORY: NonZeroU64 = machine::mebibytes(2048);

/// Verifies: REQ-BOOT-207. Technique: scenario. Oracle: observation.
#[test]
fn a_version_on_trial_named_by_a_one_shot_is_the_one_systemd_boot_starts() {
    // Decision 0061 and Q-325: a version's UKI is named by its version, and
    // a name on trial can be named to the boot loader -- the one-shot names the
    // older, counted version, which the order of names alone would start
    // after the newer, uncounted one.
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let OneShotDisk {
        disk,
        older,
        counted,
    } = laid_twice(&at);
    let firmware =
        enrolled_firmware(&at.join("keys"), &at).changed(&at, "one-shot.vars.fd", |store| {
            store
                .set(
                    "LoaderEntryOneShot",
                    LOADER,
                    BOOT,
                    &utf16(&format!("{older}.efi")),
                )
                .expect("room for the one-shot");
        });
    let mut machine = Machine::start(
        &firmware,
        &at,
        &machine::Machine {
            memory: MEMORY,
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.waiting_for(
        "atomos-init saying the version it started",
        Timeout::Boot.duration(),
        |said| {
            plain(said)
                .split(TOLD)
                .nth(1)
                .is_some_and(|rest| rest.contains('\n'))
        },
    ));
    let started = said
        .split(TOLD)
        .nth(1)
        .and_then(|rest| rest.split([',', '\n']).next())
        .unwrap_or_default()
        .trim()
        .to_owned();
    println!("atomos-init: the version is {started}; the one-shot named {older}.efi");
    assert!(
        !started.is_empty(),
        "atomos-init said no version:\n{}",
        tail(&said)
    );

    // QEMU told to quit rather than killed: what the firmware wrote of the
    // disk is flushed before the ESP is read.
    machine
        .monitor()
        .and_then(|mut qmp| qmp.execute(r#"{"execute":"quit"}"#))
        .unwrap_or_else(|why| panic!("QEMU told to quit: {why}"));
    let _ = machine.finished(Timeout::Start.duration());
    drop(machine);
    let versions = boot_images(&disk);
    let tried = versions
        .iter()
        .filter_map(|name| atomos_init::esp::boot_count::read(name).ok())
        .find(|named| named.stem() == older)
        .unwrap_or_else(|| panic!("the older version's UKI is not on the ESP: {versions:?}"));
    assert!(
        tried.count().is_none_or(|count| count.done() >= 1) && !versions.contains(&counted),
        "systemd-boot did not start the version on trial the one-shot named -- it counted no \
         try of it: {versions:?}\n{}",
        tail(&said)
    );
}

/// The disk [`laid_twice`] lays out, and the names on it.
struct OneShotDisk {
    /// The disk.
    disk: PathBuf,
    /// The older version's UKI's name without its count or ending,
    /// `atomos_<version>`.
    older: String,
    /// The file name it is laid under, counted: `atomos_<version>+3-0.efi`.
    counted: String,
}

/// The test image ([`signed_test_image`]), built into `at`, on a disk
/// around it in `at` -- under its own version, as the build names it -- and
/// beside it the same UKI under a version of a day before, counted as an
/// update writes a version on trial.
fn laid_twice(at: &Path) -> OneShotDisk {
    let fitted = signed_test_image(at);
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    let older = atomos_image::disk::version_name(&days_before(&version, 1));
    let counted = format!("{older}+3-0.efi");
    let path = format!("{}/{counted}", atomos_image::disk::BOOT_IMAGES);
    let disk = at.join("named.qcow2");
    around_with(
        &disk,
        &fitted,
        &output(at, "efi"),
        &[atomos_fat::write::File {
            path: &path,
            contents: &fitted,
        }],
    );
    OneShotDisk {
        disk,
        older,
        counted,
    }
}

/// `text` as systemd-boot's variables hold it: UTF-16, little-endian, a
/// nought after it.
fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// The names of the UKIs on the ESP of `disk`, the machine stopped: the
/// files of [`atomos_image::disk::BOOT_IMAGES`] ending in `.efi`, in any
/// case, as FAT names them.
fn boot_images(disk: &Path) -> Vec<String> {
    let esp = atomos_image::read::esp(disk).expect("the disk's ESP");
    esp.files
        .iter()
        .filter_map(|(path, _)| {
            let (directory, name) = path.rsplit_once('/')?;
            let uki = directory.eq_ignore_ascii_case(atomos_image::disk::BOOT_IMAGES)
                && Path::new(name)
                    .extension()
                    .is_some_and(|ending| ending.eq_ignore_ascii_case("efi"));
            uki.then(|| name.to_owned())
        })
        .collect()
}
