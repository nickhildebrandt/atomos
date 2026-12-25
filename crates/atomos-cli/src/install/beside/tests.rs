// SPDX-License-Identifier: Apache-2.0

//! The tests of `atomos install --beside`: disks that hold another system,
//! what is written to their shared ESP and what is kept, and the writes and
//! settles that fail on the way; a module of its own to keep `beside` short.

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_fat::edit::Editor;
use atomos_fat::medium::{Medium, Source};
use atomos_image::gpt::{self, Guid, Kind, Partition, Table};
use atomos_image::uki::{Section, open};
use atomos_init::direct::Alignment;
use atomos_output::Output;
use atomos_uefi_variables::{Attributes, Name, Value, Variable, Vendor};

use super::{
    Entry, Files, Ours, Plan, Starting, disk, entries_of, esp_read_back, finished, installed,
    prepared, slots_read_back, table_read_back, told, written,
};
use crate::assignment::Assigned;
use crate::reading;
use crate::slot::tests::a_uki_of;

/// The version every build of these tests says.
const VERSION: &str = "20261209t0130z";

/// [`VERSION`], as an entry's name carries it.
fn version() -> atomos_image::entries::Version<'static> {
    atomos_image::entries::Version::new(VERSION).expect("a version")
}

/// The ESP's first sector and size: a gibibyte, a mebibyte in.
pub(crate) const ESP: (u64, u64) = (2048, 2_097_152);

/// The other system's partition: a mebibyte after the ESP.
pub(crate) const THEIRS: (u64, u64) = (2_099_200, 2048);

/// The disk: room after the other system's partition for the slots, and
/// a little more.
pub(crate) const SECTORS: u64 = 2_101_248 + 34_603_008 + 4096;

/// The most a test reads of a file on a volume it made itself: FAT's
/// largest, as the test knows every file there.
pub(super) const WHOLE: u32 = u32::MAX;

/// A project of the machine `laptop`, its configuration `configured`,
/// its settings naming it, in `at`.
pub(super) fn laptop(at: &Path, configured: &str) -> (reading::Place, PathBuf) {
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
         - name: laptop\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(at.join("laptop.atomos.yaml"), configured).expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    let settings = at.join("laptop.settings.yaml");
    std::fs::write(&settings, "hostname: laptop\n").expect("settings");
    let [place] = reading::places(Some(&at.join("laptop.atomos.yaml")))
        .expect("a machine")
        .try_into()
        .expect("one");
    (place, settings)
}

/// The other system's partition's bytes.
fn theirs() -> Vec<u8> {
    (0..THEIRS.1 * 512)
        .map(|byte| u8::try_from(byte % 251).expect("small"))
        .collect()
}

/// A disk at `at` that holds another system: an ESP of a gibibyte with
/// `files` on it, a partition of the other system's named `name`, and
/// free space after it.
pub(crate) fn a_disk_beside_another_system(
    at: &Path,
    files: &[atomos_fat::write::File<'_>],
    name: &str,
) {
    a_disk_beside_another_system_in(at, (files, name), atomos_image::sector::Size::Bytes512);
}

/// [`a_disk_beside_another_system`], laid out in `sector` sectors: every
/// partition at the same byte, of the same size, counted in them.
pub(crate) fn a_disk_beside_another_system_in(
    at: &Path,
    (files, name): (&[atomos_fat::write::File<'_>], &str),
    sector: atomos_image::sector::Size,
) {
    let per = sector.bytes() / 512;
    let file = File::create(at).expect("made");
    file.set_len(SECTORS * 512).expect("sized");
    let table = gpt::write(&Table {
        guid: Guid::from_bytes([9; 16]),
        sector,
        sectors: SECTORS / per,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes([1; 16]),
                first: ESP.0 / per,
                sectors: ESP.1 / per,
                name: "EFI system partition".to_owned(),
            },
            Partition {
                kind: Kind::PoolMember,
                guid: Guid::from_bytes([2; 16]),
                first: THEIRS.0 / per,
                sectors: THEIRS.1 / per,
                name: name.to_owned(),
            },
        ],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, SECTORS * 512 - table.back.len() as u64)
        .expect("written");
    let volume = atomos_fat::write::write(
        files,
        atomos_fat::write::Layout {
            hidden: u32::try_from(ESP.0 / per).expect("small"),
            sectors: u32::try_from(ESP.1 / per).expect("small"),
            sector: sector.fat(),
        },
        &atomos_fat::write::Format::ESP,
    )
    .expect("a volume");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, ESP.0 * 512 + piece.at)
            .expect("written");
    }
    file.write_all_at(&theirs(), THEIRS.0 * 512)
        .expect("written");
}

/// A build's UKI at `directory/laptop.efi`, and its system beside it,
/// with its boot loader and the record naming its version: the UKI's
/// bytes, the system image's and its verity partition's.
fn built(directory: &Path) -> (PathBuf, Vec<u8>, Vec<u8>, atomos_image::verity::Written) {
    let image = vec![7; 3 * atomos_image::verity::BLOCK];
    let written = atomos_image::verity::write(&image, [1; 32]).expect("held");
    let uki = a_uki_of(Section::Cmdline, &written.verity.cmdline());
    let path = directory.join("laptop.efi");
    std::fs::write(&path, &uki).expect("written");
    std::fs::write(directory.join("laptop.root.raw"), &image).expect("written");
    std::fs::write(directory.join("laptop.root-verity.raw"), &written.partition).expect("written");
    crate::slot::tests::booted_beside(directory, "laptop", (&uki, &written.verity));
    (path, uki, image, written)
}

/// [`built`], its UKI as large as the laptop's at a hundredth: 8.34 MB,
/// 2037 clusters of 4 KiB.
pub(super) fn built_as_the_laptop_s(
    directory: &Path,
) -> (PathBuf, Vec<u8>, Vec<u8>, atomos_image::verity::Written) {
    let (path, mut uki, image, written) = built(directory);
    uki.resize(8_340_000, 0x33);
    std::fs::write(&path, &uki).expect("written");
    (path, uki, image, written)
}

/// [`prepared`] of `place` onto the disk that is the file `disk`, of
/// 512-byte sectors, the settings `settings`, on a machine whose firmware
/// names no disk: confirmed, and ready.
pub(super) fn prepared_here(
    place: &reading::Place,
    settings: &PathBuf,
    disk: &Path,
) -> super::Prepared {
    prepared(
        assigned(place, settings),
        (disk, None),
        (true, &no_firmware(), &Output::new(false)),
    )
    .expect("prepared")
}

/// What [`prepared`] refuses of `machine` onto the disk that is the file
/// `disk`, on a machine whose firmware names no disk, said whole.
fn refusal(machine: Assigned<'_>, disk: &Path) -> String {
    format!(
        "{:#}",
        prepared(
            machine,
            (disk, None),
            (true, &no_firmware(), &Output::new(false))
        )
        .expect_err("refused")
    )
}

/// The machine `place` with its settings `settings`, as `atomos install
/// --beside` holds them to it.
fn assigned<'a>(place: &'a reading::Place, settings: &'a PathBuf) -> Assigned<'a> {
    crate::assignment::alone(place, Some(settings)).expect("its settings name it")
}

/// The ESP of the disk `file` after an installation beside another
/// system: atomos's files under its own directories, the UKI `uki`
/// under its version, and the other system's fallback, `windows`, as it
/// was.
fn atomos_s_files_and_no_others(file: &File, uki: Vec<u8>, windows: Vec<u8>) {
    let esp = Editor::open(file, ESP.0 * 512, ESP.1 * 512).expect("FAT32");
    let read = |path: &str| esp.file(path, WHOLE).expect("read");
    assert_eq!(
        read("EFI/ATOMOS/ATOMOS.EFI"),
        Some(b"MZ, systemd-boot".to_vec())
    );
    assert_eq!(read("EFI/ATOMOS/atomos_20261209t0130z.efi"), Some(uki));
    // The version's system entry, which starts it and counts no boots,
    // and no Setup entry (REQ-BOOT-240): the ESP's loader.conf is the
    // other system's.
    for (path, text) in entries_of(version()) {
        assert_eq!(read(&path), Some(text.into_bytes()), "{path}");
    }
    assert_eq!(
        read(&atomos_image::entries::path(
            version(),
            atomos_image::entries::Kind::Setup
        )),
        None,
        "a Setup entry on a shared ESP"
    );
    assert_eq!(
        read(atomos_image::entries::LOADER_CONF),
        None,
        "the other system's"
    );
    assert_eq!(read("EFI/Linux/atomos_20261209t0130z.efi"), None);
    assert_eq!(
        read("EFI/ATOMOS/SETTINGS.YML"),
        Some(b"hostname: laptop\n".to_vec())
    );
    assert_eq!(read("EFI/ATOMOS/MACHINE.ID").expect("made").len(), 33);
    // The installation's mark: its first start makes the SSH host key
    // (roadmap M4.276).
    assert_eq!(
        read(disk::HOST_KEY_TO_MAKE),
        Some(disk::HOST_KEY_TO_MAKE_SAYS.to_vec())
    );
    assert_eq!(
        read("EFI/BOOT/BOOTX64.EFI"),
        Some(windows),
        "not atomos's to write"
    );
    assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), None);
}

#[test]
fn beside_another_system_on_a_disk_of_4096_byte_sectors_everything_is_counted_in_them() {
    // Decision 0133: the same path on a disk of native 4096-byte
    // sectors (4Kn) -- its table read and written in them, the slots in
    // free space counted in them, the shared ESP's FAT edited in them --
    // and the other system's partition and files as they were.
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: ada\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    let windows = b"the other system's boot manager".to_vec();
    let large = atomos_image::sector::Size::Bytes4096;
    a_disk_beside_another_system_in(
        &disk,
        (
            &[atomos_fat::write::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: &windows,
            }],
            "Basic data partition",
        ),
        large,
    );
    let (uki_at, uki, image, _) = built(directory.path());
    let ready = prepared(
        assigned(&place, &settings),
        (&disk, Some(large)),
        (true, &no_firmware(), &Output::new(false)),
    )
    .expect("prepared");
    // A disk that is a file is another machine's: its hardware selection
    // said not detected here (decision 0133).
    assert!(
        super::super::selection_not_detected(&ready.selected, &ready.hardware, Path::new("/"))
            .is_some_and(|warning| warning.entry.id == "hardware-selection-not-detected"),
    );
    finished(
        ready,
        &uki_at,
        (true, directory.path()),
        &Output::new(false),
    )
    .expect("installed");
    let file = File::open(&disk).expect("opened");
    let mut front = vec![0u8; gpt::front_bytes(large)];
    file.read_exact_at(&mut front, 0).expect("read");
    assert!(
        gpt::read(
            &front[..gpt::front_bytes(atomos_image::sector::Size::Bytes512)],
            atomos_image::sector::Size::Bytes512
        )
        .is_err(),
        "no table in 512-byte sectors"
    );
    let held = gpt::read(&front, large).expect("a table in 4096").held();
    let names: Vec<&str> = held.iter().map(|held| held.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "EFI system partition",
            "Basic data partition",
            "atomos-a",
            "atomos-a-verity",
            "atomos-b",
            "atomos-b-verity"
        ]
    );
    assert_eq!(
        held[2].extent.first(),
        2_101_248 / 8,
        "the first free mebibyte, in 4096"
    );
    let mut slot = vec![0u8; image.len()];
    file.read_exact_at(&mut slot, held[2].extent.first() * 4096)
        .expect("read");
    assert_eq!(slot, image);
    let mut theirs_now = vec![0u8; theirs().len()];
    file.read_exact_at(&mut theirs_now, THEIRS.0 * 512)
        .expect("read");
    assert_eq!(
        theirs_now,
        theirs(),
        "the other system's partition as it was"
    );
    atomos_s_files_and_no_others(&file, uki, windows);
}

/// This machine as a test that installs onto a file stands for it: UEFI
/// did not start it, its root is on no disk, and the disk is for no
/// other machine.
pub(crate) fn no_firmware() -> super::Machine {
    super::Machine {
        firmware: super::Firmware::Absent,
        root: None,
        another: false,
    }
}

/// What an installation onto [`a_disk_beside_another_system`] at `disk`
/// says it will write, its boot entry said as `entry` and Secure Boot as
/// `secure_boot`, where it was asked.
fn to_be_written(disk: &Path, entry: &str, secure_boot: Option<&str>) -> atomos_output::Summary {
    let mut said = atomos_output::Summary::new(format!("To be written on {}", disk.display()));
    said.row([
        "Slots",
        "system A, verity A, system B, verity B: 17.7\u{a0}GB in free space, from \
         1.1\u{a0}GB (1075838976 bytes) to 18.8\u{a0}GB (18792579072 bytes)",
    ])
    .row([
        "ESP",
        "shared, at 1.0\u{a0}MB (1048576 bytes): EFI/atomos/atomos.efi (systemd-boot), \
         EFI/ATOMOS/atomos_20261209t0130z.efi, loader/entries/atomos_20261209t0130z.conf, \
         settings.yml, machine.id",
    ])
    .row(["Boot entry", entry]);
    if let Some(secure_boot) = secure_boot {
        said.row(["Secure Boot", secure_boot]);
    }
    said.row([
        "Untouched",
        "Basic data partition, 1.0\u{a0}MB at 1.1\u{a0}GB (1074790400 bytes)",
    ]);
    said
}

#[test]
fn beside_another_system_the_slots_go_into_free_space_and_nothing_of_its_is_touched() {
    // Decision 0061, M8.15: the ESP shared, atomos's files on it alone,
    // the slots in free space, the other system's partition and entry
    // byte for byte as they were.
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    let windows = b"the other system's boot manager".to_vec();
    a_disk_beside_another_system(
        &disk,
        &[atomos_fat::write::File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: &windows,
        }],
        "Basic data partition",
    );
    let mut before = vec![0u8; 34 * 512];
    File::open(&disk)
        .expect("opened")
        .read_exact_at(&mut before, 0)
        .expect("read");
    let (uki_at, uki, image, written) = built(directory.path());
    let ready = prepared_here(&place, &settings, &disk);
    let plan_said = ready
        .plan
        .said(&disk, (&ready.ours, &ready.starting), version());
    finished(
        ready,
        &uki_at,
        (true, directory.path()),
        &Output::new(false),
    )
    .expect("installed");

    let file = File::open(&disk).expect("opened");
    let mut theirs_now = vec![0u8; theirs().len()];
    file.read_exact_at(&mut theirs_now, THEIRS.0 * 512)
        .expect("read");
    assert_eq!(
        theirs_now,
        theirs(),
        "the other system's partition as it was"
    );
    let mut front = vec![0u8; 34 * 512];
    file.read_exact_at(&mut front, 0).expect("read");
    assert_eq!(front[..512], before[..512], "the protective MBR as it was");
    assert_eq!(
        front[1024..1280],
        before[1024..1280],
        "both entries as they were"
    );
    let table = gpt::read(&front, atomos_image::sector::Size::Bytes512).expect("a table");
    let held = table.held();
    let names: Vec<&str> = held.iter().map(|held| held.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "EFI system partition",
            "Basic data partition",
            "atomos-a",
            "atomos-a-verity",
            "atomos-b",
            "atomos-b-verity"
        ]
    );
    assert_eq!(
        held[2].guid,
        atomos_image::disk::slot_partitions(table.guid(), [(1, 1); 4])[0].guid,
        "identified by the disk's own and its name"
    );
    assert_eq!(
        held[2].extent.first(),
        2_101_248,
        "on the first free mebibyte"
    );
    let mut slot = vec![0u8; image.len()];
    file.read_exact_at(&mut slot, held[2].extent.first() * 512)
        .expect("read");
    assert_eq!(slot, image);
    // Its verity partition, whose top block the slot is found by.
    let mut verity = vec![0u8; written.partition.len()];
    file.read_exact_at(&mut verity, held[3].extent.first() * 512)
        .expect("read");
    assert!(verity == written.partition, "slot A's verity partition");
    atomos_s_files_and_no_others(&file, uki, windows);
    let said = to_be_written(
        &disk,
        "none written -- the disk is a file, which the firmware of the machine it is put in \
         starts, never this one's: the firmware the disk starts on needs \"atomos\" \
         HD(1,GPT,01010101-0101-4101-8101-010101010101,0x800,0x200000)/\
         File(\\EFI\\atomos\\atomos.efi) first in its boot order",
        None,
    );
    assert_eq!(plan_said, said);

    // Read back against what was not written, it says so.
    let plan = Plan::of(&file, SECTORS * 512, atomos_image::sector::Size::Bytes512).err();
    assert!(
        plan.is_some_and(|error| error.to_string().contains("slots need")),
        "no room left for another pair"
    );
}

#[test]
fn atomos_s_own_uki_at_the_fallback_path_is_kept_as_previous_and_its_machine_id_stays() {
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    let earlier = a_uki_of(Section::Claims, "[]");
    a_disk_beside_another_system(
        &disk,
        &[
            atomos_fat::write::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: &earlier,
            },
            atomos_fat::write::File {
                path: "EFI/ATOMOS/MACHINE.ID",
                contents: b"0123456789abcdef0123456789abcdef\n",
            },
        ],
        "",
    );
    let (uki_at, uki, _, _) = built(directory.path());
    let ready = prepared_here(&place, &settings, &disk);
    let ours = super::Ours::found((&ready.file, ESP.0 * 512), &ready.plan).expect("found");
    let said = ready
        .plan
        .said(&disk, (&ours, &Starting::default()), version());
    assert!(
        format!("{said:?}").contains("loader/entries/atomos_20261209t0130z.conf, settings.yml"),
        "{said:?}"
    );
    // Debug writes the no-break space between a number and its unit
    // as "\u{a0}".
    assert!(
        format!("{said:?}")
            .contains("a partition with no name, 1.0\\u{a0}MB at 1.1\\u{a0}GB (1074790400 bytes)"),
        "{said:?}"
    );
    assert!(
        format!("{said:?}").contains("EFI/BOOT/BOOTX64.EFI (systemd-boot), the one before kept as"),
        "{said:?}"
    );
    let mut expected = atomos_output::Summary::new("Installed");
    expected
        .row(["Machine", "laptop"])
        .row(["Disk", &disk.display().to_string()])
        .row(["Machine ID", "kept, as the ESP held it"])
        .row([
            "Starts from",
            "EFI/BOOT/BOOTX64.EFI, the fallback path atomos owns: systemd-boot; what was \
             there before is EFI/atomos/previous.efi",
        ]);
    assert_eq!(installed("laptop", (&ours, None, None), &disk), expected);
    let spools = directory.path().join("spools");
    let wrote = finished(ready, &uki_at, (true, &spools), &Output::new(false)).expect("installed");
    // A disk that is a file, which the command lays the build's record
    // beside, as every way of installing does.
    assert_eq!(
        (wrote.built, wrote.files),
        (uki_at.clone(), vec![disk.clone()])
    );
    let file = File::open(&disk).expect("opened");
    let esp = Editor::open(&file, ESP.0 * 512, ESP.1 * 512).expect("FAT32");
    let read = |path: &str| esp.file(path, WHOLE).expect("read");
    assert_eq!(
        read("EFI/BOOT/BOOTX64.EFI"),
        Some(b"MZ, systemd-boot".to_vec())
    );
    assert_eq!(read("EFI/ATOMOS/atomos_20261209t0130z.efi"), Some(uki));
    assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), Some(earlier));
    assert_eq!(
        read("EFI/ATOMOS/MACHINE.ID"),
        Some(b"0123456789abcdef0123456789abcdef\n".to_vec())
    );
}

#[test]
fn a_fallback_path_holding_the_boot_loader_atomos_put_beside_it_is_atomos_s() {
    // An earlier installation's systemd-boot, at the fallback path and
    // under atomos's own directory; and another system's, which is not.
    let directory = tempfile::tempdir().expect("a directory");
    let disk = directory.path().join("disk.raw");
    for (under_atomos, ours) in [(&b"MZ, systemd-boot"[..], true), (b"MZ, other", false)] {
        a_disk_beside_another_system(
            &disk,
            &[
                atomos_fat::write::File {
                    path: "EFI/BOOT/BOOTX64.EFI",
                    contents: b"MZ, systemd-boot",
                },
                atomos_fat::write::File {
                    path: "EFI/ATOMOS/ATOMOS.EFI",
                    contents: under_atomos,
                },
            ],
            "",
        );
        let file = File::open(&disk).expect("opened");
        let plan =
            Plan::of(&file, SECTORS * 512, atomos_image::sector::Size::Bytes512).expect("a plan");
        let found = super::Ours::found((&file, ESP.0 * 512), &plan).expect("found");
        assert_eq!(found.fallback, ours, "{under_atomos:?}");
        std::fs::remove_file(&disk).expect("removed");
    }
}

#[test]
fn a_table_read_back_holding_fewer_partitions_than_it_held_is_said() {
    // Boundary: a table read back holding none of the partitions the
    // one read before held -- said, not sliced past its end.
    let directory = tempfile::tempdir().expect("a directory");
    let disk = directory.path().join("disk.raw");
    a_disk_beside_another_system(&disk, &[], "Basic data partition");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&disk)
        .expect("opened");
    let plan =
        Plan::of(&file, SECTORS * 512, atomos_image::sector::Size::Bytes512).expect("a plan");
    assert!(!plan.held.is_empty(), "the other system's partitions");
    let empty = gpt::write(&Table {
        guid: Guid::from_bytes([9; 16]),
        sector: atomos_image::sector::Size::Bytes512,
        sectors: SECTORS,
        partitions: Vec::new(),
    })
    .expect("a table");
    file.write_all_at(&empty.front, 0).expect("written");
    let fewer = table_read_back(&file, &plan).expect_err("none held");
    assert_eq!(
        fewer.to_string(),
        "the partition table read back is not the one written"
    );
}

#[test]
fn what_was_written_is_read_back_and_anything_else_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let disk = directory.path().join("disk.raw");
    a_disk_beside_another_system(&disk, &[], "Basic data partition");
    let (_, uki, image, written_system) = built(directory.path());
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&disk)
        .expect("opened");
    let plan =
        Plan::of(&file, SECTORS * 512, atomos_image::sector::Size::Bytes512).expect("a plan");
    let system = atomos_image::disk::System {
        image: &image,
        verity: &written_system.partition,
        held: written_system.verity,
        version: VERSION,
        loader: b"MZ, systemd-boot",
    };
    let table = table_read_back(&file, &plan).expect_err("nothing added yet");
    assert!(
        table.to_string().contains("partition table read back"),
        "{}",
        atomos_error::said(table.as_ref())
    );
    let slot = slots_read_back(&file, &plan, system).expect_err("nothing written yet");
    assert!(
        slot.to_string().contains("slot A read back"),
        "{}",
        atomos_error::said(slot.as_ref())
    );
    let image_at = atomos_image::disk::boot_image(system.version);
    let entries = entries_of(version());
    let files = Files {
        uki: (&image_at, &uki),
        entries: &entries,
        loader: system.loader,
        settings: b"",
        id: Some("0123\n"),
        fallback: false,
    };
    let esp = (&file as &dyn Medium, ESP.0 * 512);
    written(
        &file,
        esp,
        (&plan, system),
        &files,
        spools(directory.path()),
        None,
    )
    .expect("written");
    table_read_back(&file, &plan).expect("read back");
    slots_read_back(&file, &plan, system).expect("read back");
    esp_read_back(esp, &plan, &files).expect("read back");
    // Each compared with one shorter than what the ESP holds, which is
    // read no further than that length: another.
    let another = Files {
        uki: (&image_at, b"another"),
        ..files
    };
    let other = esp_read_back(esp, &plan, &another).expect_err("another UKI");
    assert!(
        other.to_string().contains("UKI read back"),
        "{}",
        atomos_error::said(other.as_ref())
    );
    let another = Files {
        loader: b"another",
        ..files
    };
    let other = esp_read_back(esp, &plan, &another).expect_err("another loader");
    assert!(
        other.to_string().contains("boot loader read back"),
        "{}",
        atomos_error::said(other.as_ref())
    );
    for which in 0..entries.len() {
        let mut changed = entries.clone();
        changed[which].1 = "another".to_owned();
        let another = Files {
            entries: &changed,
            ..files
        };
        let other = esp_read_back(esp, &plan, &another).expect_err("another entry");
        assert!(
            other
                .to_string()
                .contains(&format!("the entry {} read back", changed[which].0)),
            "{}",
            atomos_error::said(other.as_ref())
        );
    }
}

/// Two files for what is written over, in `directory`.
fn spools(directory: &Path) -> (File, File) {
    (
        super::spooled(directory).expect("a spool"),
        super::spooled(directory).expect("a spool"),
    )
}

/// The ESP of the laptop QA installed on, its first sector and size: two
/// gibibytes, a mebibyte in.
pub(super) const LAPTOP_ESP: (u64, u64) = (2048, 4_194_304);

/// Its disk: the ESP, a partition of another system's after it, and room
/// for the slots after that.
const LAPTOP: u64 = 4_196_352 + 2048 + 34_603_008 + 4096;

/// A disk shaped like the laptop's, at a hundredth of its files' sizes:
/// an ESP of two gibibytes holding atomos's earlier UKI at the fallback
/// path, 8.34 MB, and the one before it as `EFI/atomos/previous.efi`,
/// 7.97 MB, every other cluster taken but `left` -- as the laptop's ESP
/// was, 114,309 free of 4 KiB with UKIs of 834 and 797 MB. Windows is
/// on the laptop's other disk, its ESP and its files its own
/// (docs/planning/the-laptop-desktop.md). The UKI at the fallback path.
pub(super) fn a_laptop_s_disk(at: &Path, left: u32) -> Vec<u8> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(at)
        .expect("made");
    file.set_len(LAPTOP * 512).expect("sized");
    let table = gpt::write(&Table {
        guid: Guid::from_bytes([9; 16]),
        sector: atomos_image::sector::Size::Bytes512,
        sectors: LAPTOP,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes([1; 16]),
                first: LAPTOP_ESP.0,
                sectors: LAPTOP_ESP.1,
                name: "ESP".to_owned(),
            },
            Partition {
                kind: Kind::PoolMember,
                guid: Guid::from_bytes([2; 16]),
                first: 4_196_352,
                sectors: 2048,
                name: "atomos-work".to_owned(),
            },
        ],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, (LAPTOP - 33) * 512)
        .expect("written");
    let mut fallback = a_uki_of(Section::Claims, "[]");
    fallback.resize(8_340_000, 0x11);
    let previous = vec![0x22; 7_970_000];
    let volume = atomos_fat::write::write(
        &[
            atomos_fat::write::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: &fallback,
            },
            atomos_fat::write::File {
                path: "EFI/ATOMOS/PREVIOUS.EFI",
                contents: &previous,
            },
        ],
        atomos_fat::write::Layout {
            hidden: u32::try_from(LAPTOP_ESP.0).expect("small"),
            sectors: u32::try_from(LAPTOP_ESP.1).expect("small"),
            sector: atomos_fat::boot::Sector::Bytes512,
        },
        // Unlabelled, as mkfs.fat leaves a volume it names nothing: the
        // laptop's ESP, whose label the installation leaves alone.
        &atomos_fat::write::Format {
            label: *b"NO NAME    ",
            ..atomos_fat::write::Format::ESP
        },
    )
    .expect("a volume");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, LAPTOP_ESP.0 * 512 + piece.at)
            .expect("written");
    }
    // Every free cluster but `left` taken, as files the ESP holds would
    // take them: marked bad, which no writer takes either.
    let at = LAPTOP_ESP.0 * 512;
    let mut boot = [0u8; 512];
    file.read_exact_at(&mut boot, at).expect("read");
    let word = |from: usize| {
        u32::from_le_bytes([boot[from], boot[from + 1], boot[from + 2], boot[from + 3]])
    };
    let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
    let length = u64::from(word(36)) * 512;
    let mut entries = vec![0u8; usize::try_from(length).expect("small")];
    file.read_exact_at(&mut entries, at + reserved)
        .expect("read");
    let volume = Editor::open(&file, at, LAPTOP_ESP.1 * 512).expect("FAT32");
    let mut free = volume.clusters() - volume.in_use();
    for number in 2..volume.clusters() + 2 {
        let entry = &mut entries[number as usize * 4..number as usize * 4 + 4];
        if free > left && entry == [0; 4] {
            entry.copy_from_slice(&0x0FFF_FFF7u32.to_le_bytes());
            free -= 1;
        }
    }
    for copy in 0..u64::from(boot[16]) {
        file.write_all_at(&entries, at + reserved + copy * length)
            .expect("written");
    }
    fallback
}

/// What a disk holds, by where: the SHA-256 of every block that is not
/// all noughts, with where it is -- a hole and a block of noughts the
/// same, as both read the same.
fn fingerprint(disk: &Path) -> [u8; 32] {
    use atomos_syscall::fs::SeekFrom;
    let file = File::open(disk).expect("opened");
    let end = file.metadata().expect("its size").len();
    let mut hash = atomos_cryptography::digest::Hashing::content();
    let mut at = 0;
    while let Ok(data) = atomos_syscall::fs::seek(&file, SeekFrom::Data(at)) {
        let hole = atomos_syscall::fs::seek(&file, SeekFrom::Hole(data)).expect("a hole after");
        let mut block = vec![0u8; 1 << 20];
        let mut from = data;
        while from < hole {
            let length = (hole - from).min(1 << 20);
            let block = &mut block[..usize::try_from(length).expect("small")];
            file.read_exact_at(block, from).expect("read");
            for (index, piece) in block.chunks(4096).enumerate() {
                if piece.iter().any(|byte| *byte != 0) {
                    hash.update(&(from + index as u64 * 4096).to_le_bytes());
                    hash.update(piece);
                }
            }
            from += length;
        }
        at = hole;
        if at >= end {
            break;
        }
    }
    hash.finish()
}

#[test]
fn on_the_laptop_s_esp_the_previous_uki_given_back_makes_the_room_and_it_installs() {
    // QA's laptop: an ESP whose free clusters would not hold the new
    // UKI, which the previous one's are given back for first. Put in
    // place by its clusters, the UKI before takes no new room.
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    let earlier = a_laptop_s_disk(&disk, 1143);
    let (uki_at, uki, _, _) = built_as_the_laptop_s(directory.path());
    let ready = prepared_here(&place, &settings, &disk);
    assert_eq!(ready.plan.esp, LAPTOP_ESP);
    let file = File::open(&disk).expect("opened");
    let before = Editor::open(&file, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512).expect("FAT32");
    assert_eq!(before.clusters() - before.in_use(), 1143);
    assert!(uki.len() as u64 / 4096 > 1143, "the new UKI would not fit");
    let spools = directory.path().join("spools");
    finished(ready, &uki_at, (true, &spools), &Output::new(false)).expect("installed");
    assert_eq!(
        std::fs::read_dir(&spools).expect("there").count(),
        0,
        "what was written over goes with the run"
    );
    let esp = Editor::open(&file, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512).expect("FAT32");
    let read = |path: &str| esp.file(path, WHOLE).expect("read");
    let loader = b"MZ, systemd-boot".to_vec();
    assert_eq!(read("EFI/BOOT/BOOTX64.EFI"), Some(loader.clone()));
    assert_eq!(read("EFI/ATOMOS/ATOMOS.EFI"), Some(loader));
    assert_eq!(read("EFI/ATOMOS/atomos_20261209t0130z.efi"), Some(uki));
    assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), Some(earlier));
    // An ESP of an installation before M8.32 counts as shared: nothing
    // of systemd-boot's settings or a Setup entry laid on it
    // (REQ-BOOT-240) -- the system's entry alone. Windows' entry: the
    // laptop's firmware, in `starting`'s tests.
    assert_eq!(read("loader/loader.conf"), None);
    assert_eq!(
        read("loader/entries/atomos_20261209t0130z-setup.conf"),
        None
    );
    assert!(
        read("loader/entries/atomos_20261209t0130z.conf").is_some(),
        "the system's entry"
    );
    for staged in [
        "EFI/ATOMOS/UKI.NEW",
        "loader/entries/SYSTEM.NEW",
        "EFI/ATOMOS/ATOMOS.NEW",
        "EFI/BOOT/BOOTX64.NEW",
        "EFI/ATOMOS/SETTINGS.NEW",
        "EFI/ATOMOS/MACHINE.NEW",
    ] {
        assert_eq!(read(staged), None, "{staged}");
    }
    // The previous one's 1946 clusters given back; the UKI's 2037, the
    // four other new files', the system entry's taken, and those of the
    // entries' two directories, `loader` and `loader/entries`; and the
    // installation's mark and its directory, EFI/ATOMOS/ssh.
    assert_eq!(esp.clusters() - esp.in_use(), 1143 + 1946 - 2037 - 7 - 2);
}

/// The laptop's ESP on `disk` taken out on its own into `to`, as its
/// partition's device reads, its holes kept.
fn taken_out(disk: &Path, to: &Path) {
    let (from, out) = (
        File::open(disk).expect("opened"),
        File::create(to).expect("made"),
    );
    out.set_len(LAPTOP_ESP.1 * 512).expect("sized");
    let mut block = vec![0u8; 1 << 20];
    for index in 0..LAPTOP_ESP.1 * 512 / (1 << 20) {
        from.read_exact_at(&mut block, LAPTOP_ESP.0 * 512 + index * (1 << 20))
            .expect("read");
        if block.iter().any(|byte| *byte != 0) {
            out.write_all_at(&block, index * (1 << 20))
                .expect("written");
        }
    }
}

#[test]
fn where_the_esp_has_a_device_of_its_own_it_is_written_through_that_alone() {
    // The kernel's ESP partition, opened for this alone, stands in for
    // the whole disk's stretch of it: every byte of the ESP goes
    // through it, and none through the disk.
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    let earlier = a_laptop_s_disk(&disk, 1143);
    let partition = directory.path().join("esp.part");
    taken_out(&disk, &partition);
    let (uki_at, uki, _, _) = built(directory.path());
    let mut ready = prepared_here(&place, &settings, &disk);
    ready.esp = Some((
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&partition)
            .expect("opened"),
        Alignment::CACHED,
    ));
    finished(
        ready,
        &uki_at,
        (true, directory.path()),
        &Output::new(false),
    )
    .expect("installed");
    let own = File::open(&partition).expect("opened");
    let through = Editor::open(&own, 0, LAPTOP_ESP.1 * 512).expect("FAT32");
    assert_eq!(
        through.file("EFI/BOOT/BOOTX64.EFI", WHOLE).expect("read"),
        Some(b"MZ, systemd-boot".to_vec())
    );
    assert_eq!(
        through
            .file("EFI/ATOMOS/atomos_20261209t0130z.efi", WHOLE)
            .expect("read"),
        Some(uki)
    );
    assert_eq!(
        through
            .file("EFI/ATOMOS/PREVIOUS.EFI", WHOLE)
            .expect("read"),
        Some(earlier.clone())
    );
    let whole = File::open(&disk).expect("opened");
    let untouched = Editor::open(&whole, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512).expect("FAT32");
    assert_eq!(
        untouched.file("EFI/BOOT/BOOTX64.EFI", WHOLE).expect("read"),
        Some(earlier)
    );
    assert_eq!(
        untouched
            .file("EFI/ATOMOS/ATOMOS.EFI", WHOLE)
            .expect("read"),
        None
    );
    // What is written over is kept in a file of the directory's that has
    // no name; a directory that is not there has none.
    let missing = super::spooled(&directory.path().join("missing"))
        .expect_err("no directory")
        .to_string();
    assert!(missing.starts_with("making a file in"), "{missing}");
}

#[test]
#[ignore = "an oracle: needs the pinned fsck.fat and mtools, and the mechanism stage runs it"]
fn fsck_fat_finds_the_installed_esp_clean_and_mtools_reads_what_was_put() {
    // The laptop's ESP after an installation: fsck.fat finds nothing
    // wrong -- the information sector's free count and hint among it,
    // no lost cluster, no file on another's chain -- and mtools reads
    // atomos's files where the firmware looks. dosfstools and mtools are
    // Debian's, pinned (decision 0077).
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    let earlier = a_laptop_s_disk(&disk, 1143);
    let (uki_at, uki, _, _) = built(directory.path());
    let ready = prepared_here(&place, &settings, &disk);
    let spools = directory.path().join("spools");
    finished(ready, &uki_at, (true, &spools), &Output::new(false)).expect("installed");
    let esp = directory.path().join("esp.img");
    taken_out(&disk, &esp);
    let path = esp.to_string_lossy().into_owned();
    let ran = |program: &str, arguments: &[&str]| {
        let produced = atomos_testkit::run::pinned(program)
            .args(arguments)
            .env("MTOOLS_SKIP_CHECK", "1")
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "unshare could not be run for {program}: {}",
                    atomos_error::said(&error)
                )
            });
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&produced.stdout),
            String::from_utf8_lossy(&produced.stderr)
        );
        assert!(produced.status.success(), "{program} {arguments:?}: {said}");
        (produced.stdout, said)
    };
    let (_, said) = ran("/usr/sbin/fsck.fat", &["-n", "-v", &path]);
    assert!(!said.contains("Free cluster summary"), "{said}");
    assert!(
        !said.contains("Reclaimed") && !said.contains("shared"),
        "{said}"
    );
    for loader in ["::/EFI/BOOT/BOOTX64.EFI", "::/EFI/atomos/atomos.efi"] {
        assert_eq!(ran("mtype", &["-i", &path, loader]).0, b"MZ, systemd-boot");
    }
    assert_eq!(
        ran(
            "mtype",
            &["-i", &path, "::/EFI/atomos/atomos_20261209t0130z.efi"]
        )
        .0,
        uki
    );
    // The entries under their long names, as another reader finds them.
    for (entry, text) in entries_of(version()) {
        assert_eq!(
            ran("mtype", &["-i", &path, &format!("::/{entry}")]).0,
            text.into_bytes(),
            "{entry}"
        );
    }
    assert_eq!(
        ran("mtype", &["-i", &path, "::/EFI/atomos/previous.efi"]).0,
        earlier
    );
}

#[test]
fn an_esp_too_small_even_so_is_refused_before_a_byte_is_written() {
    // Exact in clusters: the previous UKI's 1946 given back, the new
    // files take 100 more -- the UKI's 2037, four others' and the system
    // entry's, the entries' two directories, and the installation's mark
    // and its directory -- with 99 free refused, with 100 installed.
    for (left, fits) in [(99, false), (100, true)] {
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "users:\n  - name: nick\n    service: false\n",
        );
        let disk = directory.path().join("disk.raw");
        a_laptop_s_disk(&disk, left);
        let (uki_at, ..) = built_as_the_laptop_s(directory.path());
        let before = fingerprint(&disk);
        let ready = prepared_here(&place, &settings, &disk);
        let done = finished(
            ready,
            &uki_at,
            (true, directory.path()),
            &Output::new(false),
        );
        if fits {
            done.expect("installed");
            continue;
        }
        assert_eq!(
            done.expect_err("no room").to_string(),
            "the EFI System Partition has 99 free clusters of 4096 bytes, and installing \
             takes 100 more at its most -- each new file written whole before what it \
             replaces is given back, and what EFI/atomos/previous.efi held given back \
             first: nothing has been written. Make room on it, or install onto a disk of \
             its own"
        );
        assert_eq!(fingerprint(&disk), before, "not a byte written");
    }
}

/// A disk whose writes fail where `refused` counts them, from one --
/// and only there.
struct Failing<'f> {
    file: &'f File,
    writes: std::cell::Cell<usize>,
    refused: Vec<usize>,
    /// How many times it was settled, and the times that fail.
    settles: std::cell::Cell<usize>,
    unsettled: Vec<usize>,
}

impl Source for Failing<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.file.load(bytes, at)
    }
}

impl Medium for Failing<'_> {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.writes.set(self.writes.get() + 1);
        if self.refused.contains(&self.writes.get()) {
            return Err(std::io::Error::other("a write that failed"));
        }
        self.file.store(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.settles.set(self.settles.get() + 1);
        if self.unsettled.contains(&self.settles.get()) {
            return Err(std::io::Error::other("a disk that did not settle"));
        }
        self.file.settled()
    }
}

#[test]
fn no_boot_entry_is_written_before_the_disk_holds_what_it_starts() {
    // The last thing settled on the disk before the firmware is told
    // fails: the firmware is never written, and the disk put back.
    let directory = tempfile::tempdir().expect("a directory");
    let (_, uki, image, held) = built(directory.path());
    let system = atomos_image::disk::System {
        image: &image,
        verity: &held.partition,
        held: held.verity,
        version: VERSION,
        loader: b"MZ, systemd-boot",
    };
    let image_at = atomos_image::disk::boot_image(system.version);
    let entries = entries_of(version());
    let files = Files {
        uki: (&image_at, &uki),
        entries: &entries,
        loader: system.loader,
        settings: b"hostname: laptop\n",
        id: Some("0123456789abcdef0123456789abcdef\n"),
        fallback: false,
    };
    let efivars = directory.path().join("efivars");
    std::fs::create_dir(&efivars).expect("made");
    variable_written(&efivars, "BootOrder", &[0, 0]);
    let variables = variables_at(&efivars);
    let firmware = super::BootEntries::of(&variables);
    let option = atomos_s_entry();
    // Once to count how often a whole run settles, once failing the last.
    let attempt = |name: &str, unsettled: Vec<usize>, told: bool| {
        let disk = directory.path().join(name);
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let before = fingerprint(&disk);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .expect("opened");
        let plan =
            Plan::of(&file, SECTORS * 512, atomos_image::sector::Size::Bytes512).expect("a plan");
        let failing = Failing {
            file: &file,
            writes: std::cell::Cell::new(0),
            refused: Vec::new(),
            settles: std::cell::Cell::new(0),
            unsettled,
        };
        let esp = (&failing as &dyn Medium, ESP.0 * 512);
        let result = written(
            &failing,
            esp,
            (&plan, system),
            &files,
            spools(directory.path()),
            told.then_some((&firmware, &option, plan.esp_guid())),
        );
        (result, failing.settles.get(), before, fingerprint(&disk))
    };
    let (installed, settles, ..) = attempt("counted.raw", Vec::new(), false);
    assert_eq!(installed.expect("installed"), None);
    let (failed, _, before, after) = attempt("unsettled.raw", vec![settles], true);
    let said = atomos_error::said(failed.expect_err("unsettled").as_ref());
    assert!(
        said.contains("every byte written was put back as it was")
            && said.ends_with("making sure it reached the disk: a disk that did not settle"),
        "{said}"
    );
    assert_eq!(after, before, "the disk as it was");
    assert_eq!(variable(&efivars, "Boot0000"), None, "no entry written");
    assert_eq!(
        variable(&efivars, "BootOrder"),
        Some([7, 0, 0, 0, 0, 0].to_vec())
    );
    // And where what was put back does not settle either, said.
    let (failed, ..) = attempt("unsettled-twice.raw", vec![settles, settles + 1], true);
    let said = atomos_error::said(failed.expect_err("unsettled").as_ref());
    assert!(
        said.contains(
            "putting it back failed too (making sure it reached the disk: a disk \
                       that did not settle)"
        ),
        "{said}"
    );
}

#[test]
fn a_write_that_fails_anywhere_is_undone_and_the_disk_is_as_it_was() {
    let directory = tempfile::tempdir().expect("a directory");
    let disk = directory.path().join("disk.raw");
    let earlier = a_laptop_s_disk(&disk, 1143);
    let (_, uki, image, held) = built(directory.path());
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&disk)
        .expect("opened");
    let plan = Plan::of(&file, LAPTOP * 512, atomos_image::sector::Size::Bytes512).expect("a plan");
    let system = atomos_image::disk::System {
        image: &image,
        verity: &held.partition,
        held: held.verity,
        version: VERSION,
        loader: b"MZ, systemd-boot",
    };
    let image_at = atomos_image::disk::boot_image(system.version);
    let entries = entries_of(version());
    let files = Files {
        uki: (&image_at, &uki),
        entries: &entries,
        loader: system.loader,
        settings: b"hostname: laptop\n",
        id: Some("0123456789abcdef0123456789abcdef\n"),
        fallback: true,
    };
    let before = fingerprint(&disk);
    let attempt = |refused: Vec<usize>| {
        let failing = Failing {
            file: &file,
            writes: std::cell::Cell::new(0),
            refused,
            settles: std::cell::Cell::new(0),
            unsettled: Vec::new(),
        };
        let esp = (&failing as &dyn Medium, LAPTOP_ESP.0 * 512);
        written(
            &failing,
            esp,
            (&plan, system),
            &files,
            spools(directory.path()),
            None,
        )
    };
    // Every write in turn the one that fails: each time put back whole.
    let mut failed = 0;
    for at in 1.. {
        let Err(error) = attempt(vec![at]) else {
            break;
        };
        let said = atomos_error::said(error.as_ref());
        assert!(
            said.contains("every byte written was put back as it was")
                && said.ends_with("a write that failed"),
            "{at}: {said}"
        );
        if at == 1 {
            assert!(said.contains("after writing part of slot A"), "{said}");
        }
        assert_eq!(fingerprint(&disk), before, "after the write {at} failed");
        failed = at;
    }
    assert!(failed > 20, "every step has writes of its own: {failed}");
    // The run in which no write failed: installed.
    let esp = Editor::open(&file, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512).expect("FAT32");
    assert_eq!(
        esp.file("EFI/ATOMOS/PREVIOUS.EFI", WHOLE).expect("read"),
        Some(earlier)
    );
    assert_eq!(
        esp.file("EFI/BOOT/BOOTX64.EFI", WHOLE).expect("read"),
        Some(b"MZ, systemd-boot".to_vec())
    );
    assert_eq!(esp.file(&image_at, WHOLE).expect("read"), Some(uki.clone()));
    // Where putting it back fails too, said.
    // The disk installed now: its second run's third write fails, and
    // putting it back fails at once too.
    let undone = attempt(vec![3, 4]).expect_err("failed, and not put back");
    assert!(
        atomos_error::said(undone.as_ref()).contains("putting it back failed too"),
        "{}",
        atomos_error::said(undone.as_ref())
    );
}

#[test]
fn a_pool_the_test_world_and_a_disk_without_a_table_or_room_or_its_backup_are_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "pools:\n  - name: data\n    disks: 1\n    \
         datasets:\n      - name: srv\n        path: /srv\n",
    );
    let disk = directory.path().join("disk.raw");
    a_disk_beside_another_system(&disk, &[], "Basic data partition");
    let refused = |machine: Assigned<'_>| refusal(machine, &disk);
    let pool = refused(assigned(&place, &settings));
    assert!(
        pool.starts_with("the configuration declares the pool data"),
        "{pool}"
    );
    // A machine of the test world alone, never delivered (0277 §5).
    let (world, settings) = laptop(
        directory.path(),
        "target: test_world\nusers:\n  - name: nick\n    service: false\n",
    );
    let alone = refused(assigned(&world, &settings));
    assert!(
        alone.contains("laptop is of the test world alone, and installed onto no disk"),
        "{alone}"
    );
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let unsettled = refused(Assigned::unbound(&place));
    assert!(
        unsettled.contains("--settings names its file"),
        "{unsettled}"
    );
    let file = reading::Place::File(disk.clone());
    assert!(refused(Assigned::unbound(&file)).contains("is no machine of a project"));
    // A backup that is not the table's.
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .open(&disk)
        .expect("opened");
    opened
        .write_all_at(&[0xAB; 512], (SECTORS - 1) * 512)
        .expect("written");
    let backup = refused(assigned(&place, &settings));
    assert!(backup.contains("does not agree with it"), "{backup}");
    // No table at all, and a disk too small.
    opened.write_all_at(&[0; 1024], 0).expect("written");
    let none = refused(assigned(&place, &settings));
    assert!(none.contains("no GUID partition table"), "{none}");
    a_disk_beside_another_system(&disk, &[], "Basic data partition");
    opened.set_len((SECTORS - 8192) * 512).expect("shrunk");
    let table = gpt::write(&Table {
        guid: Guid::from_bytes([9; 16]),
        sector: atomos_image::sector::Size::Bytes512,
        sectors: SECTORS - 8192,
        partitions: vec![Partition {
            kind: Kind::EfiSystem,
            guid: Guid::from_bytes([1; 16]),
            first: ESP.0,
            sectors: ESP.1,
            name: "ESP".to_owned(),
        }],
    })
    .expect("a table");
    opened.write_all_at(&table.front, 0).expect("written");
    opened
        .write_all_at(&table.back, (SECTORS - 8192 - 33) * 512)
        .expect("written");
    let room = refused(assigned(&place, &settings));
    assert!(
        room.contains("the slots need 16896 MiB in one piece"),
        "{room}"
    );
    // A disk that cannot be written.
    let fixed = directory.path().join("fixed.raw");
    std::fs::write(&fixed, b"x").expect("written");
    std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .expect("read-only");
    let unwritable = format!(
        "{:#}",
        prepared(
            assigned(&place, &settings),
            (&fixed, None),
            (true, &no_firmware(), &Output::new(false))
        )
        .expect_err("read-only")
    );
    assert!(
        unwritable.starts_with(&format!("cannot write {}", fixed.display())),
        "{unwritable}"
    );
    let missing = directory.path().join("missing.raw");
    assert!(
        prepared(
            assigned(&place, &settings),
            (&missing, None),
            (true, &no_firmware(), &Output::new(false))
        )
        .expect_err("no disk")
        .to_string()
        .contains("is not there")
    );
}

#[test]
fn a_disk_holding_another_installation_s_slots_is_refused_by_their_names_and_identifiers() {
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    let refused = || {
        format!(
            "{:#}",
            prepared(
                assigned(&place, &settings),
                (&disk, None),
                (true, &no_firmware(), &Output::new(false))
            )
            .expect_err("refused")
        )
    };
    // Named as a slot is.
    a_disk_beside_another_system(&disk, &[], "atomos-a");
    let named = refused();
    assert!(
        named.contains("partition 2, \"atomos-a\", is a slot's already"),
        "{named}"
    );
    // Named otherwise, but identified as slot B of this disk would be.
    std::fs::remove_file(&disk).expect("removed");
    a_disk_beside_another_system(&disk, &[], "runner-b");
    let theirs =
        atomos_image::disk::slot_partitions(Guid::from_bytes([9; 16]), [(0, 0); 4])[2].guid;
    let table = gpt::write(&Table {
        guid: Guid::from_bytes([9; 16]),
        sector: atomos_image::sector::Size::Bytes512,
        sectors: SECTORS,
        partitions: vec![
            Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes([1; 16]),
                first: ESP.0,
                sectors: ESP.1,
                name: "ESP".to_owned(),
            },
            Partition {
                kind: Kind::Root,
                guid: theirs,
                first: THEIRS.0,
                sectors: THEIRS.1,
                name: "runner-b".to_owned(),
            },
        ],
    })
    .expect("a table");
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .open(&disk)
        .expect("opened");
    opened.write_all_at(&table.front, 0).expect("written");
    opened
        .write_all_at(&table.back, SECTORS * 512 - table.back.len() as u64)
        .expect("written");
    let identified = refused();
    assert!(
        identified.contains("partition 2, \"runner-b\", is a slot's already"),
        "{identified}"
    );
    assert!(
        identified.contains("give them new identifiers"),
        "{identified}"
    );
    // Renamed and identified anew, it is another system's, and installed
    // beside.
    std::fs::remove_file(&disk).expect("removed");
    a_disk_beside_another_system(&disk, &[], "runner-a");
    prepared(
        assigned(&place, &settings),
        (&disk, None),
        (true, &no_firmware(), &Output::new(false)),
    )
    .expect("prepared");
}

#[test]
fn a_device_is_written_only_by_someone_there_to_confirm_it() {
    // Without a terminal, as the tests run: refused before the build, and
    // after it, never written.
    let directory = tempfile::tempdir().expect("a directory");
    let disk = directory.path().join("disk.raw");
    assert!(told(true, false, "laptop", &disk).is_err());
    told(true, true, "laptop", &disk).expect("told by --yes");
    told(false, false, "laptop", &disk).expect("a file is no device");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    a_disk_beside_another_system(&disk, &[], "Basic data partition");
    let (uki_at, ..) = built(directory.path());
    let mut ready = prepared_here(&place, &settings, &disk);
    ready.device = true;
    let unconfirmed = finished(
        ready,
        &uki_at,
        (false, directory.path()),
        &Output::new(false),
    )
    .expect_err("nobody there");
    assert!(
        atomos_error::said(unconfirmed.as_ref()).contains("laptop"),
        "{}",
        atomos_error::said(unconfirmed.as_ref())
    );
    let ready = prepared_here(&place, &settings, &disk);
    let carrying = directory.path().join("carrying.efi");
    let (mut uki, opened) = open(
        &atomos_testkit::uki::stub(),
        &[] as &[atomos_image::uki::Payload<'_>],
        Section::Cmdline,
        &[],
    )
    .expect("opened");
    uki.extend_from_slice(b"quiet\0");
    std::fs::write(&carrying, opened.close(uki).expect("closed")).expect("written");
    let slotless = finished(
        ready,
        &carrying,
        (true, directory.path()),
        &Output::new(false),
    )
    .expect_err("no slot");
    assert!(
        atomos_error::said(slotless.as_ref()).contains("names no slot"),
        "{}",
        atomos_error::said(slotless.as_ref())
    );
}

/// The file of the firmware's global variable `name` in `efivars`.
fn variable_file(efivars: &Path, name: &str) -> std::path::PathBuf {
    let name = Name::new(name).expect("a variable's name");
    efivars.join(Variable::new(name, Vendor::GLOBAL).file_name())
}

/// The firmware's variable `name` in `efivars`, as efivarfs has it:
/// its attributes, then its value.
pub(super) fn variable(efivars: &Path, name: &str) -> Option<Vec<u8>> {
    std::fs::read(variable_file(efivars, name)).ok()
}

/// `value` written into `efivars` as the variable `name`.
pub(crate) fn variable_written(efivars: &Path, name: &str, value: &[u8]) {
    let value = Value::new(Attributes::PERSISTENT_RUNTIME, value.to_vec());
    std::fs::write(variable_file(efivars, name), value.bytes()).expect("written");
}

/// The firmware's variables in `efivars`, held to the kernel's rules of
/// efivarfs by its stand-in.
pub(crate) fn variables_at(efivars: &Path) -> atomos_uefi_variables::Variables {
    atomos_uefi_variables::StandIn::at(efivars).variables()
}

/// atomos's boot entry for the ESP of [`a_disk_beside_another_system`].
pub(crate) fn atomos_s_entry() -> atomos_image::load_option::LoadOption {
    atomos_image::load_option::LoadOption::atomos(
        &[],
        atomos_image::load_option::HardDrive::of_a_gpt(1, Guid::from_bytes([1; 16]), ESP.0, ESP.1),
        atomos_image::load_option::LOADER,
    )
}

/// The other system's boot entry, as its installer wrote one: its loader on
/// the ESP of [`a_disk_beside_another_system`].
pub(crate) fn their_entry() -> Vec<u8> {
    atomos_image::load_option::LoadOption {
        description: "Windows Boot Manager".to_owned(),
        path: vec![
            atomos_image::load_option::Node::HardDrive(
                atomos_image::load_option::HardDrive::of_a_gpt(
                    1,
                    Guid::from_bytes([1; 16]),
                    ESP.0,
                    ESP.1,
                ),
            ),
            atomos_image::load_option::Node::File(r"\EFI\BOOT\BOOTX64.EFI".to_owned()),
        ],
        ..atomos_s_entry()
    }
    .bytes()
    .expect("small")
}

/// This machine as UEFI started it, its variables in `efivars`.
pub(crate) fn uefi(efivars: &Path) -> super::Machine {
    super::Machine {
        firmware: super::Firmware::Variables(variables_at(efivars)),
        ..no_firmware()
    }
}

#[test]
fn on_a_disk_of_a_machine_uefi_started_the_boot_entry_goes_first_in_its_boot_order() {
    // Decision 0061: the fallback path another system's, the disk a
    // block device of this machine, and efivarfs there -- a boot entry
    // naming atomos's systemd-boot on the shared ESP, under the first
    // free number and first in the boot order, the other system's
    // entry and fallback path as they were.
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    let windows = b"the other system's boot manager".to_vec();
    a_disk_beside_another_system(
        &disk,
        &[atomos_fat::write::File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: &windows,
        }],
        "Basic data partition",
    );
    let efivars = directory.path().join("efivars");
    std::fs::create_dir(&efivars).expect("made");
    variable_written(&efivars, "Boot0000", &their_entry());
    variable_written(&efivars, "BootOrder", &[0, 0]);
    let (uki_at, uki, ..) = built(directory.path());
    let mut ready = prepared_here(&place, &settings, &disk);
    ready.device = true;
    ready.starting = super::starting::of(
        (&ready.plan, &ready.ours),
        (&disk, true, (8, 0)),
        &uefi(&efivars),
        (directory.path(), &directory.path().join("no.crt")),
    )
    .expect("this machine's");
    let entry = ready
        .starting
        .entry
        .as_ref()
        .map(|entry| format!("{entry:?}"));
    let said = ready
        .plan
        .said(&disk, (&ready.ours, &ready.starting), version());
    let expected = to_be_written(
        &disk,
        &format!(
            "{}, first in this machine's boot order -- a boot entry of its firmware names the \
             disk's ESP: the fallback path is another system's; it names the ESP's partition \
             alone, the short form, which HP's firmware deletes at its next start (decision \
             0102) -- the firmware's path to the disk is not named here: the kernel shows no \
             device at {} (No such file or directory (os error 2))",
            atomos_s_entry(),
            directory.path().join("8:0").display()
        ),
        Some(
            "off: this machine's firmware starts atomos's boot loader without checking its \
             signature",
        ),
    );
    assert_eq!(said, expected);
    finished(
        ready,
        &uki_at,
        (true, directory.path()),
        &Output::new(false),
    )
    .expect("installed");
    let mut written = 7u32.to_le_bytes().to_vec();
    written.extend(atomos_s_entry().bytes().expect("small"));
    assert_eq!(variable(&efivars, "Boot0001"), Some(written));
    assert_eq!(
        variable(&efivars, "BootOrder"),
        Some([7, 0, 0, 0, 1, 0, 0, 0].to_vec())
    );
    assert_eq!(
        variable(&efivars, "Boot0000").map(|held| held[4..].to_vec()),
        Some(their_entry())
    );
    atomos_s_files_and_no_others(&File::open(&disk).expect("opened"), uki, windows);
    let mut expected = atomos_output::Summary::new("Installed");
    expected
        .row(["Machine", "laptop"])
        .row(["Disk", &disk.display().to_string()])
        .row(["Machine ID", "made anew"])
        .row([
            "Starts from".to_owned(),
            format!(
                "EFI/atomos/atomos.efi, systemd-boot, by the boot entry Boot0001, {}, first \
                 in this machine's boot order: the fallback path is another system's and \
                 stays as it was",
                atomos_s_entry()
            ),
        ]);
    let here = Entry::Here(atomos_s_entry(), variables_at(&efivars), "a reason", Ok(0));
    assert_eq!(
        installed("laptop", (&Ours::default(), Some(&here), Some(1)), &disk),
        expected
    );
    assert!(
        entry.is_some_and(|entry| entry.starts_with("Here(")),
        "written here"
    );
}

#[test]
fn under_secure_boot_the_certificate_its_db_holds_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    a_disk_beside_another_system(&disk, &[], "Basic data partition");
    let ready = prepared_here(&place, &settings, &disk);
    // Under Secure Boot, the certificate its db holds said.
    let trusted = Starting {
        entry: None,
        secure_boot: Some(super::SecureBoot::Trusted(PathBuf::from(
            "/keys/secure-boot-db.crt",
        ))),
    };
    assert!(
        format!(
            "{:?}",
            ready.plan.said(&disk, (&ready.ours, &trusted), version())
        )
        .contains(
            "on: this machine's db holds the project's db certificate, /keys/secure-boot-db.crt"
        ),
    );
}

#[test]
fn a_boot_entry_that_cannot_be_written_undoes_the_whole_installation() {
    // The firmware's boot order no list of numbers: refused after the
    // entry was written, which is taken away again, and every byte of
    // the disk put back.
    let directory = tempfile::tempdir().expect("a directory");
    let (place, settings) = laptop(
        directory.path(),
        "users:\n  - name: nick\n    service: false\n",
    );
    let disk = directory.path().join("disk.raw");
    a_disk_beside_another_system(&disk, &[], "Basic data partition");
    let efivars = directory.path().join("efivars");
    std::fs::create_dir(&efivars).expect("made");
    variable_written(&efivars, "BootOrder", &[0, 0, 1]);
    let before = fingerprint(&disk);
    let (uki_at, ..) = built(directory.path());
    let mut ready = prepared_here(&place, &settings, &disk);
    ready.device = true;
    ready.starting.entry = Some(Entry::Here(
        atomos_s_entry(),
        variables_at(&efivars),
        "a reason",
        Ok(0),
    ));
    let failed = finished(
        ready,
        &uki_at,
        (true, directory.path()),
        &Output::new(false),
    )
    .expect_err("no boot order to put it first in");
    let said = atomos_error::said(failed.as_ref());
    assert!(
        said.contains("every byte written was put back as it was")
            && said.contains("is no list of entries"),
        "{said}"
    );
    assert_eq!(fingerprint(&disk), before, "the disk as it was");
    assert_eq!(variable(&efivars, "Boot0000"), None, "the entry taken away");
    assert_eq!(
        variable(&efivars, "BootOrder"),
        Some([7, 0, 0, 0, 0, 0, 1].to_vec())
    );
}

#[test]
fn where_atomos_owns_the_fallback_path_its_entry_is_said_beside_it() {
    // Decision 0102: the entry written all the same, and said for what
    // it is -- one that hands atomos's boot loader no load options.
    let directory = tempfile::tempdir().expect("a directory");
    let disk = directory.path().join("disk.raw");
    a_disk_beside_another_system(&disk, &[], "Basic data partition");
    let plan = Plan::of(
        &File::open(&disk).expect("opened"),
        SECTORS * 512,
        atomos_image::sector::Size::Bytes512,
    )
    .expect("a plan");
    let owned = Ours {
        fallback: true,
        ..Ours::default()
    };
    let efivars = directory.path().join("efivars");
    let starting = |named: Result<u16, &str>| Starting {
        entry: Some(Entry::Here(
            atomos_s_entry(),
            variables_at(&efivars),
            "a boot entry of its firmware names the disk's ESP",
            named.map_err(|why| atomos_installer::firmware::device_path::Unnamed(why.to_owned())),
        )),
        secure_boot: None,
    };
    // A row as a summary's `Debug` writes it, its quotes escaped.
    let row = |text: String| format!("{text:?}").trim_matches('"').to_owned();
    let named = format!(
        "{}, first in this machine's boot order -- a boot entry of its firmware names the \
         disk's ESP: it hands atomos's boot loader no load options, where the firmware's own \
         entries may hand theirs",
        atomos_s_entry()
    );
    let said_before = plan.said(&disk, (&owned, &starting(Ok(3))), version());
    assert!(
        format!("{said_before:?}").contains(&row(format!(
            "{named}; it names the disk as the firmware's own entry Boot0003 does"
        ))),
        "{said_before:?}"
    );
    // Where the disk's path is not named, the short form said, and why.
    let short = plan.said(
        &disk,
        (
            &owned,
            &starting(Err("its disk hangs off no PCI root bridge")),
        ),
        version(),
    );
    assert!(
        format!("{short:?}").contains(&row(format!(
            "{named}; it names the ESP's partition alone, the short form, which HP's \
             firmware deletes at its next start (decision 0102) -- the firmware's path to \
             the disk is not named here: its disk hangs off no PCI root bridge"
        ))),
        "{short:?}"
    );
    // Where none is written here, why.
    let unwritten = Starting {
        entry: Some(Entry::Unwritten(
            "this machine was not started by UEFI".to_owned(),
        )),
        secure_boot: None,
    };
    let none = plan.said(&disk, (&owned, &unwritten), version());
    assert!(
        format!("{none:?}").contains(
            "none written -- this machine was not started by UEFI: the firmware starts the \
             disk by its fallback path, EFI/BOOT/BOOTX64.EFI, systemd-boot"
        ),
        "{none:?}"
    );
    let here = Entry::Here(atomos_s_entry(), variables_at(&efivars), "a reason", Ok(0));
    let done = installed("laptop", (&owned, Some(&here), Some(1)), &disk);
    assert!(
        format!("{done:?}").contains(&row(format!(
            "EFI/atomos/atomos.efi, systemd-boot, by the boot entry Boot0001, {}, first in \
             this machine's boot order: the fallback path atomos owns, EFI/BOOT/BOOTX64.EFI, \
             is systemd-boot too; what was there before is EFI/atomos/previous.efi",
            atomos_s_entry()
        ))),
        "{done:?}"
    );
}

#[test]
fn an_installation_for_another_firmware_says_the_entry_it_needs() {
    let disk = Path::new("/dev/disk.raw");
    let file = Some(Entry::Elsewhere(atomos_s_entry(), super::starting::A_FILE));
    let mut expected = atomos_output::Summary::new("Installed");
    expected
        .row(["Machine", "laptop"])
        .row(["Disk", &disk.display().to_string()])
        .row(["Machine ID", "made anew"])
        .row([
            "Starts from".to_owned(),
            format!(
                "EFI/atomos/atomos.efi, systemd-boot, once the firmware the disk starts on \
                 has the boot entry {} first in its boot order -- none was written: the disk \
                 is a file, which the firmware of the machine it is put in starts, never \
                 this one's. The fallback path is another system's and stays as it was",
                atomos_s_entry()
            ),
        ]);
    assert_eq!(
        installed("laptop", (&Ours::default(), file.as_ref(), None), disk),
        expected
    );
}
