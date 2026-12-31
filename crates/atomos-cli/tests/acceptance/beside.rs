// SPDX-License-Identifier: Apache-2.0

//! A machine installed beside another system, stage 3: a disk holding
//! that system's ESP, with its boot loader, and its own filesystem;
//! `atomos install --beside` onto it; and that system's partition read
//! back, which the install must leave as it was. Split from `slots.rs`,
//! whose sectors it counts by.

use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_boot_disk::gpt::{self, Guid, Kind, Partition, Table};
use atomos_boot_disk::sector::Size;

use super::atomos_test::shared_with_every_test;
use super::building::{every_machine_keyed, machine_keys};
use super::slots::{FIRST, SECTOR};
use super::vaulted::atomos_installed;
use super::vm::changed_in_its_project;

/// A machine with no pool, installed beside another system.
const BESIDE: &str = "data/machines/beside/beside.atomos.yaml";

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
        sector: Size::Bytes512,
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
    let loader = atomos_fat::write::File {
        path: "EFI/BOOT/BOOTX64.EFI",
        contents: b"MZ, the other system's boot loader",
    };
    let volume = atomos_fat::write::write(
        &[loader],
        atomos_fat::write::Layout {
            hidden: u32::try_from(FIRST).expect("small"),
            sectors: u32::try_from(esp).expect("small"),
            sector: atomos_fat::boot::Sector::Bytes512,
        },
        &atomos_fat::write::Format::ESP,
    )
    .expect("their ESP");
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
    let project = changed_in_its_project(&at.join("beside"), BESIDE, |fixture| fixture);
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
    let programs = crate::common::released::programs();
    arguments.extend(programs.iter().map(std::ffi::OsString::as_os_str));
    let said = atomos_installed(&arguments);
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
