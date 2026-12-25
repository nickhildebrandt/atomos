// SPDX-License-Identifier: Apache-2.0

//! The running machine as the updater finds it, and each way it finds no
//! slot to write into: the verified root `atomos-init` makes, udev's links
//! to the slots' partitions, the kernel's block devices, and -- for udev,
//! which links them -- the disk's table and its two slots.

mod common;

use atomos_update::machine::{Error, SlotName};

use common::{Machine, RUNNING};

/// What the updater says of `machine` once `changed` is done to it.
fn said(changed: impl Fn(&Machine)) -> String {
    let machine = Machine::new(None);
    changed(&machine);
    let error = machine.updater().disk().expect_err("no slot");
    atomos_error::said(&error)
}

/// Verifies: REQ-UPDATE-16, REQ-UPDATE-14, REQ-UPDATE-11. Technique: exhaustive.
/// Oracle: specification.
#[test]
fn a_disk_of_either_sector_size_is_read_in_its_own_and_its_slots_found() {
    // The installer lays a disk out in the sectors the kernel says of it
    // (decision 0133), and the updater reads its table in those: on a disk
    // of 4096-byte sectors the header is at byte 4096, and a table read in
    // 512 would be no table.
    for sector in atomos_image::sector::Size::ALL {
        let machine = Machine::on(None, sector);
        let updater = machine.updater();
        let disk = updater.disk().expect("found");
        assert_eq!(disk.table.sector(), sector);
        assert_eq!(
            disk.slots.each_ref().map(|slot| slot.system.number),
            [2, 4],
            "{sector}"
        );
        assert_eq!(updater.free_slot().expect("found"), SlotName::B, "{sector}");
        assert_eq!(
            updater.linked("vda4").expect("linked").as_deref(),
            Some("b")
        );
    }
}

/// Verifies: REQ-UPDATE-14, REQ-UPDATE-11. Technique: partition, fault-injection.
/// Oracle: specification.
#[test]
fn the_free_slot_is_found_by_udev_s_links_and_the_slots_are_linked_by_where_they_lie() {
    let machine = Machine::new(None);
    let updater = machine.updater();
    assert_eq!(updater.version().expect("a version"), RUNNING);
    assert_eq!(
        updater.root_hash().expect("a root hash"),
        common::RUNNING_ROOT
    );
    assert_eq!(updater.settings().expect("settings").machine, "gw");
    assert_eq!(updater.administrators().expect("listed")[0].name, "nick");
    assert_eq!(updater.free_slot().expect("found"), SlotName::B);
    assert!(
        updater
            .link("b-verity")
            .ends_with("dev/disk/atomos/b-verity")
    );
    let disk = updater.disk().expect("found");
    assert!(disk.device.ends_with("dev/vda"));
    assert_eq!(disk.slots.each_ref().map(|slot| slot.system.number), [2, 4]);
    // Run from slot B, A is free.
    machine.runs_from(&["vda4", "vda5"]);
    assert_eq!(updater.free_slot().expect("found"), SlotName::A);
    // Each slot is linked by where it lies, whichever runs; the disk and
    // its ESP are not.
    for (device, link) in [
        ("vda2", Some("a")),
        ("vda3", Some("a-verity")),
        ("vda4", Some("b")),
        ("vda5", Some("b-verity")),
        ("vda", None),
        ("vda1", None),
        ("../vda2", None),
        ("", None),
        (".vda2", None),
    ] {
        assert_eq!(
            updater.linked(device).expect("linked").as_deref(),
            link,
            "{device}"
        );
    }
    // A verified root over one slot's partition and the other's, or over
    // neither slot, or over nothing the kernel shows.
    let over = |beneath: &[&str]| {
        machine.runs_from(beneath);
        atomos_error::said(&updater.free_slot().expect_err("no free slot"))
    };
    assert!(over(&["vda2", "vda5"]).contains("254:2 and 254:5, which is not one slot's"));
    assert!(over(&["vda1"]).contains("which is not one slot's"));
    assert!(over(&[]).contains("no partition beneath"));
    assert!(over(&["vdz9"]).contains("no partition beneath"));
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0")).expect("removed");
    assert!(
        atomos_error::said(&updater.free_slot().expect_err("no root"))
            .contains("no verified root, \"root\"")
    );
    machine.runs_from(&["vda3"]);
    assert_eq!(
        updater
            .free_slot()
            .expect("its verity partition is slot A's"),
        SlotName::B
    );
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0/slaves")).expect("removed");
    machine.write("sys/class/block/dm-0/slaves", "not a directory");
    assert!(atomos_error::said(&updater.free_slot().expect_err("unread")).starts_with("reading"));
    machine.runs_from(&["vda2", "vda3"]);
    // A link udev did not make, or one to a device the kernel does not show.
    std::fs::remove_dir_all(machine.path("sys/class/block/vda5")).expect("removed");
    assert!(
        atomos_error::said(&updater.free_slot().expect_err("unread"))
            .contains("sys/class/block/vda5/dev")
    );
    std::fs::remove_file(machine.path("dev/disk/atomos/a")).expect("removed");
    std::os::unix::fs::symlink("/", machine.path("dev/disk/atomos/a")).expect("linked");
    assert!(
        atomos_error::said(&updater.free_slot().expect_err("nameless"))
            .contains("dev/disk/atomos/a points at /")
    );
    // The root hash the system was verified against, as the kernel shows
    // the identifier atomos-init made the verified root with -- whatever the
    // UKIs on the ESP name, or none there. (`runs_from` made the device
    // again after it was taken away above, and without an identifier:
    // atomos-init's is given back first.)
    machine.booted(&common::RUNNING_ROOT);
    assert_eq!(updater.root_hash().expect("shown"), common::RUNNING_ROOT);
    std::fs::remove_dir_all(machine.path("efi/EFI/Linux")).expect("removed");
    assert_eq!(updater.root_hash().expect("shown"), common::RUNNING_ROOT);
    // An identifier that names none, or one that does not read.
    machine.write(common::IDENTIFIED, "xyz\n");
    assert!(matches!(updater.root_hash(), Err(Error::Unrooted { .. })));
    std::fs::remove_file(machine.path(common::IDENTIFIED)).expect("removed");
    std::fs::create_dir(machine.path(common::IDENTIFIED)).expect("a directory");
    assert!(matches!(updater.root_hash(), Err(Error::Read { .. })));
}

/// Verifies: REQ-UPDATE-186, REQ-UPDATE-142. Technique: partition, fault-injection.
/// Oracle: specification.
#[test]
fn a_machine_that_says_no_version_or_carries_no_settings_is_said() {
    let machine = Machine::new(None);
    machine.write("etc/os-release", "NAME=atomos\n");
    let updater = machine.updater();
    assert!(matches!(updater.version(), Err(Error::Unversioned)));
    std::fs::remove_file(machine.path("etc/os-release")).expect("removed");
    assert!(matches!(updater.version(), Err(Error::Read { .. })));
    machine.write(atomos_update::settings::FILE, "colour blue\n");
    assert!(matches!(updater.settings(), Err(Error::Settings(_))));
    machine.write(atomos_update::administrators::FILE, "# nobody\n");
    let nobody = updater.administrators().expect_err("nobody");
    assert!(atomos_error::said(&nobody).contains("carries no administrator"));
}

/// Verifies: REQ-UPDATE-14, REQ-UPDATE-16. Technique: partition, fault-injection.
/// Oracle: specification.
#[test]
fn a_root_read_from_no_slot_of_a_disk_is_said_by_what_was_found() {
    let over =
        |beneath: &'static [&'static str]| move |machine: &Machine| machine.runs_from(beneath);
    assert!(said(over(&[])).contains("no partition beneath"));
    assert!(said(over(&["vda"])).contains("vda is a whole disk"));
    assert!(said(over(&["vda1"])).contains("neither slot's"));
    assert!(
        said(|machine| {
            std::fs::remove_dir_all(machine.path("sys/class/block/vda/vda2")).expect("removed");
        })
        .contains("no disk vda2 is a partition of")
    );
    // Sectors of a size no disk atomos lays out has, or none the kernel
    // says in a number: the table is read in no size that is guessed.
    for size in ["1024\n", "520\n", "a lot\n"] {
        let why = said(|machine| {
            machine.write("sys/class/block/vda/queue/logical_block_size", size);
        });
        assert!(
            why.contains(&format!(
                "the kernel says vda has sectors of {} bytes",
                size.trim()
            )),
            "{why}"
        );
    }
    // A disk the kernel says is of 4096-byte sectors whose table was laid
    // out in 512: read in its own size, no table is there.
    assert!(
        said(|machine| {
            machine.write("sys/class/block/vda/queue/logical_block_size", "4096\n");
        })
        .starts_with("the table of")
    );
    assert!(
        said(|machine| {
            std::fs::remove_file(machine.path("sys/class/block/vda/queue/logical_block_size"))
                .expect("removed");
        })
        .contains("the kernel does not say the sectors of vda: No such file or directory")
    );
    assert!(
        said(|machine| {
            std::fs::remove_dir_all(machine.path("sys/class/block")).expect("removed");
        })
        .starts_with("reading ")
    );
}

#[test]
fn a_disk_whose_table_atomos_does_not_read_is_said() {
    use std::os::unix::fs::FileExt as _;
    let spoil = |at: u64| {
        move |machine: &Machine| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(machine.path("dev/vda"))
                .and_then(|disk| disk.write_all_at(&[0xff], at))
                .expect("spoiled");
        }
    };
    assert!(said(spoil(512)).starts_with("the table of"));
    let disk_bytes = |machine: &Machine| {
        std::fs::metadata(machine.path("dev/vda"))
            .expect("the disk")
            .len()
    };
    // Its backup is no concern of udev's, which reads the front alone:
    // nothing writes the table once the disk is laid out.
    let machine = Machine::new(None);
    let end = disk_bytes(&machine);
    spoil(end - 512)(&machine);
    assert!(machine.updater().disk().is_ok());
    // A disk that is not there.
    assert!(
        said(|machine| {
            std::fs::remove_file(machine.path("dev/vda")).expect("removed");
        })
        .starts_with("reading ")
    );
    assert!(
        said(|machine| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(machine.path("dev/vda"))
                .and_then(|disk| disk.set_len(1024))
                .expect("cut");
        })
        .starts_with("reading ")
    );
}

/// Verifies: REQ-UPDATE-14. Technique: partition. Oracle: specification.
#[test]
fn a_table_with_one_slot_is_no_disk_to_update() {
    use std::os::unix::fs::FileExt as _;

    use atomos_image::gpt::{Kind, Partition, Table};
    // The table written again with slot B's two partitions left out.
    let why = said(|machine| {
        let sector = atomos_image::sector::Size::Bytes512;
        let mut front = vec![0u8; atomos_image::gpt::front_bytes(sector)];
        std::fs::File::open(machine.path("dev/vda"))
            .and_then(|disk| disk.read_exact_at(&mut front, 0))
            .expect("read");
        let held = atomos_image::gpt::read(&front, sector)
            .expect("a table")
            .held();
        let kinds = [Kind::EfiSystem, Kind::Root, Kind::RootVerity];
        let partitions = held
            .iter()
            .zip(kinds)
            .map(|(held, kind)| Partition {
                kind,
                guid: held.guid,
                first: held.extent.first(),
                sectors: held.extent.sectors(),
                name: held.name.clone(),
            })
            .collect();
        let sectors = std::fs::metadata(machine.path("dev/vda"))
            .expect("the disk")
            .len()
            / 512;
        let written = atomos_image::gpt::write(&Table {
            guid: common::disk_guid(),
            sector,
            sectors,
            partitions,
        })
        .expect("a table");
        let disk = std::fs::OpenOptions::new()
            .write(true)
            .open(machine.path("dev/vda"))
            .expect("the disk");
        disk.write_all_at(&written.front, 0)
            .and_then(|()| disk.write_all_at(&written.back, (sectors - 33) * 512))
            .expect("written");
    });
    assert!(why.contains("does not hold two slots"), "{why}");
}
