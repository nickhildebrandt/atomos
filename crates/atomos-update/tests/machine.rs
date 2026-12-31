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

#[test]
fn a_disk_of_either_sector_size_is_read_in_its_own_and_its_slots_found() {
    // The installer lays a disk out in the sectors the kernel says of it
    // (decision 0133), and the updater reads its table in those: on a disk
    // of 4096-byte sectors the header is at byte 4096, and a table read in
    // 512 would be no table.
    for sector in atomos_boot_disk::sector::Size::ALL {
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
    for directory in [
        atomos_boot_disk::esp::BOOT_IMAGES,
        atomos_image::entries::ENTRIES,
    ] {
        std::fs::remove_dir_all(machine.path(&format!("efi/{directory}"))).expect("removed");
    }
    assert_eq!(updater.root_hash().expect("shown"), common::RUNNING_ROOT);
    // An identifier that names none, or one that does not read.
    machine.write(common::IDENTIFIED, "xyz\n");
    assert!(matches!(updater.root_hash(), Err(Error::Unrooted { .. })));
    std::fs::remove_file(machine.path(common::IDENTIFIED)).expect("removed");
    std::fs::create_dir(machine.path(common::IDENTIFIED)).expect("a directory");
    assert!(matches!(updater.root_hash(), Err(Error::Read { .. })));
}

/// Requirement: decision 0078, amended 2026-12-23 -- the version a machine
/// runs is the one its image says in `/usr/lib/os-release`, on the root
/// dm-verity verifies, and never a name anything else gives it: not
/// `/etc/os-release`, not the name of a UKI on the ESP. Technique: the
/// version as the build writes it, quoted, and beside another version said
/// in `/etc/os-release` and in the names of the entries and UKIs on the
/// ESP. Oracle: decision 0078 and `os-release(5)`.
#[test]
fn the_version_that_runs_is_the_one_its_image_says() {
    let machine = Machine::new(None);
    let updater = machine.updater();
    assert_eq!(updater.version().expect("said"), RUNNING);
    // Quoted, as os-release(5) allows.
    machine.says(&format!("NAME=atomos\nIMAGE_VERSION=\"{RUNNING}\"\n"));
    assert_eq!(updater.version().expect("said"), RUNNING);
    // `/etc/os-release` saying another version is not what is read.
    machine.write("etc/os-release", "IMAGE_VERSION=20261213t1200z\n");
    assert_eq!(updater.version().expect("said"), RUNNING);
    // Nor the name of an entry or a UKI on the ESP: the system entry and
    // the UKI that runs renamed to a newer version's names, counted or
    // not, or none there at all.
    let entries = machine.path(&format!("efi/{}", atomos_image::entries::ENTRIES));
    let images = machine.path(&format!("efi/{}", atomos_boot_disk::esp::BOOT_IMAGES));
    for renamed in [
        Some("atomos_20261213t1200z".to_owned()),
        Some("atomos_20261213t1200z+2-1".to_owned()),
        Some(format!("atomos_{RUNNING}+x")),
        None,
    ] {
        for directory in [&entries, &images] {
            // The versions' files alone: the machine's own lie beside the
            // UKIs too.
            for entry in std::fs::read_dir(directory).expect("listed") {
                let path = entry.expect("an entry").path();
                if path.is_file() {
                    std::fs::remove_file(path).expect("taken away");
                }
            }
        }
        if let Some(name) = &renamed {
            machine.write(
                &format!("efi/{}/{name}.conf", atomos_image::entries::ENTRIES),
                "title atomos\n",
            );
            machine.write(
                &format!("efi/{}/{name}.efi", atomos_boot_disk::esp::BOOT_IMAGES),
                common::running_uki(),
            );
        }
        assert_eq!(updater.version().expect("said"), RUNNING, "{renamed:?}");
    }
}

#[test]
fn a_machine_that_says_no_version_or_carries_no_settings_is_said() {
    let machine = Machine::new(None);
    let updater = machine.updater();
    // No version, one not written as a version is, or one in other case
    // than the build writes it: none, whatever `/etc/os-release` says.
    machine.write("etc/os-release", format!("IMAGE_VERSION={RUNNING}\n"));
    for said in [
        "NAME=atomos\n",
        "IMAGE_VERSION=\n",
        "IMAGE_VERSION=latest\n",
        "IMAGE_VERSION=20261201T0800Z\n",
        "IMAGE_VERSION=20261201t0800Z\n",
    ] {
        machine.says(said);
        let unversioned = updater.version().expect_err("no version");
        assert!(matches!(unversioned, Error::Unversioned), "{said:?}");
        assert!(
            atomos_error::said(&unversioned)
                .starts_with("/usr/lib/os-release says no IMAGE_VERSION written as a version is"),
            "{}",
            atomos_error::said(&unversioned)
        );
    }
    // No image named, or one named empty: none.
    for said in ["NAME=atomos\n", "NAME=atomos\nIMAGE_ID=\"\"\n"] {
        machine.says(said);
        assert!(matches!(updater.named(), Err(Error::Unnamed)), "{said:?}");
    }
    machine.says("NAME=atomos\nIMAGE_ID=\"gw01\"\n");
    assert_eq!(updater.named().expect("named"), "gw01");
    std::fs::remove_file(machine.path(atomos_update::release::FILE)).expect("removed");
    assert!(matches!(updater.version(), Err(Error::Read { .. })));
    assert!(matches!(updater.named(), Err(Error::Read { .. })));
    machine.write(atomos_update::settings::FILE, "colour blue\n");
    assert!(matches!(updater.settings(), Err(Error::Settings(_))));
    machine.write(atomos_update::administrators::FILE, "# nobody\n");
    let nobody = updater.administrators().expect_err("nobody");
    assert!(atomos_error::said(&nobody).contains("carries no administrator"));
}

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
    for size in ["1024\n", "2048\n"] {
        let why = said(|machine| {
            machine.write("sys/class/block/vda/queue/logical_block_size", size);
        });
        assert!(
            why.contains(&format!(
                "the kernel says vda has sectors of {} bytes, which no disk atomos lays out has",
                size.trim()
            )),
            "{why}"
        );
    }
    // Read by the hardware's one reader of the file: a size no kernel
    // writes is said as what it is.
    for size in ["520\n", "0512\n", "512", "a lot\n"] {
        let why = said(|machine| {
            machine.write("sys/class/block/vda/queue/logical_block_size", size);
        });
        assert!(
            why.contains(&format!(
                "the kernel says the sectors of vda are {size:?}, which no kernel writes"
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

#[test]
fn a_table_with_one_slot_is_no_disk_to_update() {
    use std::os::unix::fs::FileExt as _;

    use atomos_boot_disk::gpt::{Kind, Partition, Table};
    // The table written again with slot B's two partitions left out.
    let why = said(|machine| {
        let sector = atomos_boot_disk::sector::Size::Bytes512;
        let mut front = vec![0u8; atomos_boot_disk::gpt::front_bytes(sector)];
        std::fs::File::open(machine.path("dev/vda"))
            .and_then(|disk| disk.read_exact_at(&mut front, 0))
            .expect("read");
        let held = atomos_boot_disk::gpt::read(&front, sector)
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
        let written = atomos_boot_disk::gpt::write(&Table {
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

/// Requirement: decision 0078 (check 5, amended 2026-12-23) -- the root
/// hash the running system was verified against is the one the identifier
/// of the verified root's device names, as the kernel shows it; one that
/// names none is said with where it was read and why.
/// Technique: partitions of what the kernel may show -- none, another
/// subsystem's, atomos's with no digest, in capitals, cut, lengthened, not
/// one line -- and the device not there. Oracle: decision 0078 and
/// `atomos_boot_disk::verity::identifier`.
#[test]
fn an_identifier_of_the_system_that_booted_that_names_no_root_hash_is_said() {
    let machine = Machine::new(None);
    let identified = common::IDENTIFIED;
    let running = atomos_hexadecimal::encode(common::RUNNING_ROOT);
    let atomos = atomos_boot_disk::verity::identifier::PREFIX;
    // Not the identifier atomos-init makes the verified root with: refused,
    // never guessed.
    for shown in [
        String::new(),
        "\n".to_owned(),
        format!("{atomos}{running}"),
        format!("CRYPT-VERITY-{running}\n"),
        format!("{running}\n"),
        // Capitals, which atomos-init never writes.
        format!("{atomos}{}\n", "AB".repeat(32)),
        format!("{atomos}{}\n", &running[2..]),
        format!("{atomos}{running}00\n"),
        format!("{atomos}{running}\n\n"),
    ] {
        machine.write(identified, &shown);
        let unrooted = machine.updater().root_hash().expect_err("no root hash");
        assert!(
            matches!(&unrooted, Error::Unrooted { path, .. } if path.ends_with(identified)),
            "{shown:?}: {unrooted:?}"
        );
        let said = atomos_error::said(&unrooted);
        assert!(
            said.contains("names no root hash as atomos-init makes the verified root"),
            "{said}"
        );
        // And why, the identifier's own reason after it.
        let error = atomos_boot_disk::verity::identifier::read(&shown).expect_err("refused");
        assert!(said.ends_with(&error.to_string()), "{said}");
    }
    // Shown as atomos-init makes it: the root hash it names.
    machine.write(identified, format!("{atomos}{running}\n"));
    assert_eq!(
        machine.updater().root_hash().expect("named"),
        common::RUNNING_ROOT
    );
    // None shown at all -- a kernel too old to show it, or a sandbox
    // without `/sys`: said as the file that does not read.
    std::fs::remove_file(machine.path(identified)).expect("taken away");
    assert!(matches!(
        machine.updater().root_hash(),
        Err(Error::Read { .. })
    ));
    // No verified root at all: no slot, and nothing it was verified against.
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0")).expect("taken away");
    let slotless = machine.updater().root_hash().expect_err("no verified root");
    assert!(
        atomos_error::said(&slotless).starts_with("the kernel shows no verified root, \"root\""),
        "{}",
        atomos_error::said(&slotless)
    );
}

#[test]
fn a_version_s_reason_is_left_whole_readable_by_all_and_alone_of_its_two_kinds() {
    // Requirement: M9.63 -- the restart's wait, an account of its own
    // (`atomos-restart`), reads the version and the deadline the writer
    // leaves in its reason; a version pushed again with the quorum kept
    // leaves no `risked` of a push that risked it. Technique: state
    // transition -- risked, then written. Oracle: decision 0067 as amended
    // 2026-12-29, and the mode a file readable by all has.
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_update::deadline::Deadline;
    use atomos_update::machine::{RESTART, Restart, Waiting};

    let machine = Machine::new(None);
    let updater = machine.updater();
    let deadline = Some(Deadline {
        at: jiff::Timestamp::constant(1_798_761_600, 0),
    });
    updater
        .restart_into(
            Restart::Risked,
            &Waiting {
                version: "20261228t1200z".to_owned(),
                deadline: None,
            },
        )
        .expect("left");
    let written = Waiting {
        version: "20261229t1200z".to_owned(),
        deadline,
    };
    updater
        .restart_into(Restart::Written, &written)
        .expect("left");
    assert_eq!(updater.restarts().expect("read"), [Restart::Written]);
    let left =
        std::fs::metadata(updater.path(RESTART).join(Restart::Written.file())).expect("the reason");
    assert_eq!(left.permissions().mode() & 0o777, 0o644);
    assert_eq!(updater.waiting().expect("it reads"), Some(written));
    let lines = std::fs::read_to_string(updater.path(RESTART).join(Restart::Written.file()))
        .expect("the reason");
    assert_eq!(lines, "version 20261229t1200z\ndeadline 20270101t0000z\n");
}

#[test]
fn a_version_no_line_holds_is_no_reason_and_a_reason_that_does_not_read_is_said() {
    // Requirement: M9.63 -- the writer leaves no reason a line would split,
    // and the wait says a reason it cannot read rather than take it for
    // none. Technique: error guessing -- a version with a line's end, a
    // reason that is a directory. Oracle: decision 0067 as amended
    // 2026-12-29, and `read(2)`'s EISDIR on a directory.
    use atomos_update::machine::{RESTART, Restart, Waiting};

    let machine = Machine::new(None);
    let updater = machine.updater();
    let split = Waiting {
        version: "20261229t1200z\nversion 20261230t1200z".to_owned(),
        deadline: None,
    };
    assert!(matches!(
        updater.restart_into(Restart::Written, &split),
        Err(Error::Write { .. })
    ));
    std::fs::create_dir(updater.path(RESTART).join(Restart::Written.file())).expect("a directory");
    assert!(matches!(updater.waiting(), Err(Error::Read { .. })));
}
