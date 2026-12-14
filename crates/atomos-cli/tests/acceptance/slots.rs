// SPDX-License-Identifier: Apache-2.0

//! The two slots of a machine on a disk, stage 3 (decision 0061): a system
//! in its slot with bits of it flipped; an update written into the other
//! slot from a medium, the version it brings started and marked good -- or,
//! where it never starts, the version before started again -- and a machine
//! installed beside another system, whose partitions stay as they were.
//!
//! What a test boots is built here: two builds of one machine, the first on
//! a disk with its system in slot A, the second as the three files of an
//! update (`atomos_image::disk::Update`) on a disk beside it whose partition
//! is named for one. The test images alone mount it where a machine takes an
//! update from, and apply it (`atomos_engine::deliver::tested_handed_an_update`):
//! the test stands for the administrator who puts the files there, as no
//! image that ships takes an update from a medium.

use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_image::gpt::{self, Guid, Kind, Partition, Table};

use super::atomos_test::shared_with_every_test;
use super::building::{
    Starting, around, built, every_machine_keyed, machine_keys, output, shipped, signed_as_built,
};
use super::vaulted::atomos_typed;
use super::vm::as_a_project;

/// A virtual machine of nothing else, written as a disk and as its UKI,
/// whose system a test puts into a slot as it chooses.
const SLOTTED: &str = include_str!("../../data/machines/flipped.atomos.yaml");

/// A machine with no pool, installed beside another system.
const BESIDE: &str = include_str!("../../data/machines/beside.atomos.yaml");

/// What the second build adds, so that its system is another, with another
/// root hash and other partitions.
const AFTER: &str = "description: the version after\n";

/// A sector, as the medium's table counts them.
const SECTOR: u64 = 512;

/// Where a medium's partition and the other system's start: a mebibyte in.
const FIRST: u64 = 2048;

/// A machine on a disk and an update for it on a medium beside it.
pub(crate) struct Updated {
    /// The disk, its system in slot A.
    pub(crate) disk: PathBuf,
    /// The medium, the update on it.
    pub(crate) medium: PathBuf,
    /// The version on the disk.
    pub(crate) before: String,
    /// The version the update brings.
    pub(crate) after: String,
}

/// The test image of `configuration`, built into `at` -- handed an update
/// on a medium where `update` says so -- signed with the build's db key, and
/// the version its record names.
fn version_built(at: &Path, configuration: &str, update: bool) -> (Vec<u8>, String) {
    let project = as_a_project(at, configuration);
    built(at, &project.display().to_string(), false, None);
    let fitting = if update {
        atomos_engine::deliver::tested_handed_an_update
    } else {
        atomos_engine::deliver::tested
    };
    let fitted = signed_as_built(
        at,
        fitting(
            &std::fs::read(output(at, "efi")).expect("the UKI"),
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            atomos_engine::deliver::TestParts::default(),
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    (fitted, version)
}

/// The test image of [`SLOTTED`], built into `at`, and a disk around it
/// whose slot A holds the system with `spoiled` done to it: the UKI's
/// command line, signed as it shipped, names the system as built.
pub(crate) fn with_its_system_spoiled(at: &Path, spoiled: impl Fn(&mut [u8])) -> PathBuf {
    let (fitted, _) = version_built(at, SLOTTED, false);
    let beside = at.join("spoiled");
    std::fs::create_dir_all(&beside).expect("a directory for the spoiled system");
    let uki = beside.join("image.efi");
    std::fs::copy(output(at, "efi"), &uki).expect("the UKI");
    for ending in ["root-verity.raw", "loader.efi", "manifest.json"] {
        std::fs::copy(output(at, ending), uki.with_extension(ending))
            .unwrap_or_else(|why| panic!("the {ending}: {why}"));
    }
    let mut system = std::fs::read(output(at, "root.raw")).expect("the system");
    spoiled(&mut system);
    std::fs::write(uki.with_extension("root.raw"), &system).expect("the spoiled system");
    let disk = at.join("spoiled.qcow2");
    around(&disk, &fitted, b"", Starting::Built(&uki));
    disk
}

/// Two builds of one machine in `at`, by one project's db key -- the
/// first's, in `first/keys`, which the firmware enrols: the first on a disk,
/// its system in slot A; the second an update on a medium -- its system with
/// `spoiled` done to it, the UKI that starts it signed as it shipped.
pub(crate) fn updated(at: &Path, spoiled: impl Fn(&mut [u8])) -> Updated {
    let (first, second) = (at.join("first"), at.join("second"));
    let (fitted, before) = version_built(&first, SLOTTED, true);
    the_keys_of(&first, &second);
    let (update, after) = version_built(&second, &format!("{SLOTTED}{AFTER}"), true);
    assert!(
        after > before,
        "the update is no newer than what it updates, {after} after {before}: the two builds \
         were packed in the same minute"
    );
    let disk = at.join("disk.qcow2");
    around(&disk, &fitted, b"", Starting::Built(&output(&first, "efi")));

    let cmdline = String::from_utf8_lossy(
        atomos_image::uki::carried(&update, atomos_image::uki::Section::Cmdline)
            .expect("a command line"),
    )
    .into_owned();
    let verity = std::fs::read(output(&second, "root-verity.raw")).expect("the verity partition");
    let held = atomos_image::verity::named(&cmdline, &verity)
        .unwrap_or_else(|| panic!("a command line that names its system: {cmdline}"));
    let mut system = std::fs::read(output(&second, "root.raw")).expect("the system");
    spoiled(&mut system);
    let names = atomos_image::disk::Update::of(&after, &held);
    let medium = at.join("medium.raw");
    a_medium(
        &medium,
        &[
            (&names.system, &system),
            (&names.verity, &verity),
            (&names.uki, &update),
        ],
    );
    Updated {
        disk,
        medium,
        before,
        after,
    }
}

/// The db key of the build in `first` for the build in `second`, as one
/// project keeps one: a directory of the builder's alone, each file its own.
fn the_keys_of(first: &Path, second: &Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    let keys = second.join("keys");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&keys)
        .expect("a keys directory");
    for name in ["secure-boot-db.key", "secure-boot-db.crt"] {
        // A copy keeps the file's mode: the key stays the builder's alone.
        std::fs::copy(first.join("keys").join(name), keys.join(name)).expect("the project's key");
    }
}

/// A medium at `at` holding `files` on a FAT32 filesystem, in a partition
/// named as a test image looks for one with an update.
fn a_medium(at: &Path, files: &[(&str, &[u8])]) {
    let held: u64 = files.iter().map(|(_, bytes)| bytes.len() as u64).sum();
    let volume = (held + (64 << 20)).div_ceil(FIRST * SECTOR) * FIRST;
    let sectors = FIRST + volume + FIRST;
    let file = std::fs::File::create(at).expect("a medium");
    file.set_len(sectors * SECTOR).expect("its size");
    let table = gpt::write(&Table {
        guid: Guid::from_bytes(*b"an update medium"),
        sectors,
        partitions: vec![Partition {
            kind: Kind::LinuxData,
            guid: Guid::from_bytes(*b"the update on it"),
            first: FIRST,
            sectors: volume,
            name: atomos_engine::deliver::UPDATE_MEDIUM.to_owned(),
        }],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, (sectors - 33) * SECTOR)
        .expect("written");
    let files: Vec<atomos_image::fat::File<'_>> = files
        .iter()
        .map(|(path, contents)| atomos_image::fat::File { path, contents })
        .collect();
    let written = atomos_image::fat::write(&files, u32::try_from(volume).expect("under 2 TiB"))
        .expect("a FAT32 filesystem");
    for piece in &written.pieces {
        file.write_all_at(&piece.bytes, FIRST * SECTOR + piece.at)
            .expect("written");
    }
}

/// What a machine said after the last time it said `marker`: what one boot
/// said, of a machine started more than once.
pub(crate) fn after_the_last<'a>(said: &'a str, marker: &str) -> &'a str {
    said.rfind(marker).map_or("", |at| &said[at..])
}

/// A disk at `at` of `bytes` holding another system: an ESP of 1 GiB with
/// that system's boot loader on it, and its own filesystem after it, the
/// bytes of which are returned with where they start -- what an
/// installation beside it must leave as they were.
fn another_system(at: &Path, bytes: u64) -> (Vec<u8>, u64) {
    let sectors = bytes / SECTOR;
    let esp = (1u64 << 30) / SECTOR;
    let theirs_at = FIRST + esp;
    let theirs: Vec<u8> = (0..(64u64 << 20))
        .map(|n| u8::try_from((n % 251) ^ (n >> 20)).expect("a byte"))
        .collect();
    let file = std::fs::File::create(at).expect("a disk");
    file.set_len(bytes).expect("its size");
    let table = gpt::write(&Table {
        guid: Guid::from_bytes(*b"another system's"),
        sectors,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes(*b"their EFI System"),
                first: FIRST,
                sectors: esp,
                name: "EFI system partition".to_owned(),
            },
            Partition {
                kind: Kind::LinuxData,
                guid: Guid::from_bytes(*b"their filesystem"),
                first: theirs_at,
                sectors: theirs.len() as u64 / SECTOR,
                name: "their root".to_owned(),
            },
        ],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, (sectors - 33) * SECTOR)
        .expect("written");
    let loader = atomos_image::fat::File {
        path: "EFI/BOOT/BOOTX64.EFI",
        contents: b"MZ, the other system's boot loader",
    };
    let volume =
        atomos_image::fat::write(&[loader], u32::try_from(esp).expect("small")).expect("their ESP");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, FIRST * SECTOR + piece.at)
            .expect("written");
    }
    file.write_all_at(&theirs, theirs_at * SECTOR)
        .expect("written");
    (theirs, theirs_at * SECTOR)
}

/// `atomos install --beside` of [`BESIDE`] in `at`, onto a disk of 24 GiB
/// holding [`another_system`]: the disk, the keys the install signed it
/// with, and that system's partition's bytes with where they start.
pub(crate) fn installed_beside_another_system(at: &Path) -> (PathBuf, PathBuf, Vec<u8>, u64) {
    let project = as_a_project(&at.join("beside"), BESIDE);
    every_machine_keyed(&at.join("beside"));
    let settings = at.join("settings.yaml");
    std::fs::write(&settings, "hostname: beside\n").expect("the settings");
    shared_with_every_test(&at.join("cache"));
    let disk = at.join("disk.raw");
    let (theirs, theirs_at) = another_system(&disk, 24 << 30);
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "--yes".as_ref(),
        "install".as_ref(),
        project.as_os_str(),
        "--settings".as_ref(),
        settings.as_os_str(),
        "--beside".as_ref(),
        disk.as_os_str(),
    ];
    let cache = at.join("cache");
    arguments.extend(["--cache".as_ref(), cache.as_os_str()]);
    let programs: Vec<(String, PathBuf)> = ["init", "keyring", "dyndns"]
        .iter()
        .map(|program| {
            (
                format!("--{program}"),
                shipped(&format!("atomos-{program}")),
            )
        })
        .collect();
    for (flag, program) in &programs {
        arguments.extend([flag.as_ref(), program.as_os_str()]);
    }
    let said = atomos_typed(&arguments, &[]);
    assert!(said.contains("Installed"), "{said}");
    let machine = project
        .file_name()
        .and_then(|file| file.to_str())
        .and_then(|file| file.strip_suffix(".atomos.yaml"))
        .expect("a machine's file");
    let keys = machine_keys(&at.join("beside"), machine);
    (disk, keys, theirs, theirs_at)
}

/// The bytes of `disk` at `at`, as many as `like` holds.
pub(crate) fn read_at(disk: &Path, at: u64, like: &[u8]) -> Vec<u8> {
    let mut read = vec![0; like.len()];
    std::fs::File::open(disk)
        .and_then(|file| file.read_exact_at(&mut read, at))
        .expect("read");
    read
}
