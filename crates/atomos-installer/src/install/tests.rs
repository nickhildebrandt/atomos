// SPDX-License-Identifier: Apache-2.0

//! An installation's steps, each against what its decision says of it.

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_image::sector::Size;
use atomos_pool_members::Places;
use atomos_quantity_notation::{Notation, Rounding, Stored};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use proptest::prelude::*;

use super::{
    DEVICES, Destination, Staging, Target, Written, destination, entries_first, external,
    installed, laid_out, listed, machine_id, pools_given, read_back, targets, written,
};
use crate::declared::{Declared, Pool};
use crate::firmware::Firmware;
use crate::serial::{Identification, Reader, Sources};

/// The least a pool may be given (`atomos_config::schema::vm::MINIMUM_POOL`).
const MINIMUM_POOL: u64 = 512 << 20;

/// What an image of one pool `data` on `disks` disks declares.
fn declaring(disks: u32, external: bool) -> Declared {
    crate::declared::tests::declared(
        "runner",
        vec![Pool {
            name: "data".to_owned(),
            disks,
            least: MINIMUM_POOL,
            external,
        }],
    )
}

/// The `member`th disk of the pool `data`, a file of 64 GiB.
fn target(member: u32) -> Target {
    Target {
        pool: "data".to_owned(),
        member,
        partition: crate::layout::drawn().expect("drawn"),
        serial: format!("S{member}"),
        identification: crate::serial::Identification::BySerial,
        path: PathBuf::from(format!("/srv/images/{member}.raw")),
        // Room for the ESP, both slots and a pool (decision 0061).
        bytes: 64 << 30,
        sector: Size::Bytes512,
        device: false,
        numbers: (0, 0),
        said: String::new(),
    }
}

#[test]
fn a_pool_s_disks_are_its_numbered_members_and_exactly_as_many_as_it_declares() {
    // Requirement: Q-370, the machine creates the pool on exactly the
    // members its configuration says it has, and waits for every one.
    // Technique: boundary of the count -- as many as declared, one fewer --
    // and a pool the image does not declare. Oracle: Q-370's member names
    // `<pool>:<n>` and the GUIDs drawn.
    let declared = declaring(2, false);
    let two = [target(1), target(2)];
    let layouts = laid_out(&declared, (b"a uki", &[]), None, &two, "gw").expect("laid out");
    let names: Vec<&str> = layouts
        .iter()
        .map(|layout| layout.data[0].name.as_str())
        .collect();
    assert_eq!(names, ["data:1", "data:2"]);
    // Each member's partition of the GUID drawn for it, none the same:
    // nobody foresees them (Q-370).
    assert_eq!(layouts[0].data[0].guid, two[0].partition);
    assert_eq!(layouts[1].data[0].guid, two[1].partition);
    assert_ne!(two[0].partition, two[1].partition);
    // Every member listed for every disk's ESP, with the GUID its
    // partition is laid out with whatever the ESP holds beside the UKI.
    let guid = |layout: &atomos_image::disk::Layout<'_>| layout.data[0].guid.written();
    assert_eq!(
        listed(&declared, (&two, &Places::this(), Path::new(DEVICES)), "gw").expect("listed"),
        format!(
            "data:1 {} internal\ndata:2 {} internal\n",
            guid(&layouts[0]),
            guid(&layouts[1])
        )
    );
    let refused = laid_out(&declared, (b"a uki", &[]), None, &two[..1], "gw").expect_err("one");
    assert!(
        refused
            .to_string()
            .contains("give the pool data 1 disk, and its configuration says 2"),
        "{}",
        atomos_error::said(&refused)
    );
    let undeclared = Target {
        pool: "cache".to_owned(),
        ..target(3)
    };
    let refused = laid_out(
        &declaring(2, false),
        (b"a uki", &[]),
        None,
        &[target(1), target(2), undeclared],
        "gw",
    )
    .expect_err("undeclared");
    assert_eq!(
        refused.to_string(),
        "the settings give disks to the pool cache, and the configuration declares no pool \
         called cache"
    );
}

#[test]
fn pools_are_given_disks_each_declared_and_as_many_as_it_declares() {
    let declared = declaring(2, false);
    assert!(pools_given(&declared, &["data", "data"]).is_ok());
    assert_eq!(
        pools_given(&declared, &[])
            .expect_err("no disk")
            .to_string(),
        "the settings put no pool on a disk: an installation is its disks, each a pool's"
    );
    assert_eq!(
        pools_given(&declared, &["data", "cache", "data"])
            .expect_err("undeclared")
            .to_string(),
        "the settings give disks to the pool cache, and the configuration declares no pool \
         called cache"
    );
    for (given, disks) in [
        (&["data"][..], "1 disk"),
        (&["data", "data", "data"], "3 disks"),
    ] {
        let refused = pools_given(&declared, given).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "the settings give the pool data {disks}, and its configuration says 2: the \
                 machine creates it on exactly those it is given"
            )
        );
    }
}

/// What the layout makes of a pool of `members` disks, each declared to
/// need `least` and of `bytes`: laid out, or too small.
fn lays_out(members: u32, least: u64, bytes: u64) -> bool {
    let declared = Declared {
        pools: vec![Pool {
            least,
            ..declaring(members, false).pools[0].clone()
        }],
        ..declaring(members, false)
    };
    let disks: Vec<Target> = (1..=members)
        .map(|member| Target {
            bytes,
            ..target(member)
        })
        .collect();
    laid_out(&declared, (b"a uki", &[]), None, &disks, "gw").is_ok()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_disk_is_laid_out_exactly_where_it_holds_the_boot_region_and_the_least_member(
        members in 1u32..=4,
        least in MINIMUM_POOL..(8u64 << 30),
        spare in 0u64..(4u64 << 30),
    ) {
        // Requirement: Q-070 and decision 0061 -- every disk holds the boot
        // region (ESP, both slots) and its member at least its pool's least,
        // refused before anything is written where it does not. Technique:
        // property over (disk count, least, size), partitioned at the
        // boundary. Oracle: `atomos_image::disk::fits`, the layout's own
        // definition of what a disk must hold.
        let boot = atomos_image::disk::BOOT_DISK;
        let enough = boot + least + spare;
        prop_assert_eq!(
            lays_out(members, least, enough),
            atomos_image::disk::fits(enough, least, Size::Bytes512).is_ok()
        );
        prop_assert!(lays_out(members, least, boot + least + (1 << 20)));
        prop_assert!(!lays_out(members, least, boot + least - (1 << 20)));
    }
}

#[test]
fn a_disk_is_listed_as_carried_as_the_machine_finds_it_carried() {
    // Requirement: Q-370, a member listed as carried as the machine finds
    // it. Technique: partition -- a removable device, a fixed one, a file,
    // numbers the kernel has no name for. Oracle: the kernel's `removable`
    // as `atomos_hardware::transport` reads it.
    let directory = tempfile::tempdir().expect("a directory");
    let places = Places {
        block: directory.path().join("sys"),
        dev: directory.path().join("dev"),
        members: directory.path().join("members.id"),
        laid: directory.path().join("laid.id"),
        started_from: directory.path().join("started-from"),
    };
    // The kernel's names by the devices' numbers, as /sys/dev/block
    // links them.
    let devices = directory.path().join("devices");
    std::fs::create_dir_all(&devices).expect("made");
    for ((disk, removable), numbers) in [("sdz", "1\n"), ("nvme9n1", "0\n")]
        .into_iter()
        .zip(["8:0", "259:0"])
    {
        std::fs::create_dir_all(places.block.join(disk)).expect("made");
        std::fs::write(places.block.join(disk).join("removable"), removable).expect("written");
        std::os::unix::fs::symlink(Path::new("../sys").join(disk), devices.join(numbers))
            .expect("linked");
    }
    let on = |numbers: (u32, u32), device: bool| Target {
        // Reached by a link named for its serial, and by one named like
        // another device: what carries it is the device's, by its
        // numbers, whatever its path says.
        path: places.dev.join("disk/by-id/usb-Stick_S1"),
        device,
        numbers,
        ..target(1)
    };
    let carried = |numbers: (u32, u32), device: bool| {
        super::transport_of(&places, &on(numbers, device), &devices).word()
    };
    assert_eq!(carried((8, 0), true), "external");
    assert_eq!(
        external(&places, (true, (8, 0)), &devices),
        Some("its disk is removable")
    );
    assert_eq!(external(&places, (false, (8, 0)), &devices), None);
    assert_eq!(carried((259, 0), true), "internal");
    assert_eq!(carried((8, 0), false), "internal");
    assert_eq!(
        carried((7, 7), true),
        "internal",
        "numbers the kernel has no name for"
    );
    // Listed external only for a pool that says so: any other refused
    // before anything is written, as the machine would refuse the member.
    let stick = || on((8, 0), true);
    let refused =
        listed(&declaring(1, false), (&[stick()], &places, &devices), "gw").expect_err("refused");
    assert!(
        refused.to_string().ends_with(
            "usb-Stick_S1 is a disk anybody can take out, and the configuration of the pool data \
             keeps its members on the machine's own disks, as the machine would hold it to: \
             install it on a disk fixed in the machine, or say external: true of the pool"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let listed =
        listed(&declaring(1, true), (&[stick()], &places, &devices), "gw").expect("listed");
    assert!(listed.ends_with(" external\n"), "{listed}");
}

#[test]
fn a_machine_is_held_here_only_where_every_disk_is_fixed_in_it() {
    // Requirement: decision 0099 and 0102 -- the machine an installation
    // is for is this one only where every disk is a device fixed in it and
    // the front end does not say otherwise. Technique: partition of the
    // disks' kinds. Oracle: the decision's three cases.
    let fixed = (true, None);
    assert_eq!(destination(false, [fixed, fixed]), Destination::This);
    assert_eq!(destination(false, []), Destination::This);
    let another = |destination| match destination {
        Destination::Another(why) => why,
        Destination::This => panic!("held here"),
    };
    assert!(another(destination(true, [fixed])).contains("--for-another-machine"));
    assert!(another(destination(false, [fixed, (false, None)])).contains("a file"));
    let why = another(destination(
        false,
        [fixed, (true, Some("its disk is on USB"))],
    ));
    assert!(
        why.starts_with("its disk is on USB, and a disk anybody can take out is another"),
        "{why}"
    );
}

#[test]
fn an_installation_says_the_machine_its_id_and_each_pool_s_disk() {
    // Requirement: §6b, an installation says what it did. Technique: one
    // example with entries, one without. Oracle: the summary's rows as
    // decision 0102 words them.
    let on = |member: u32, bytes: u64| Target {
        path: PathBuf::from(format!("/dev/disk{member}")),
        bytes,
        device: true,
        numbers: (8, 16 * member),
        ..target(member)
    };
    let mut expected = atomos_output::Summary::new("Installed");
    expected
        .row(["Machine", "gw"])
        .row(["Machine ID", "0123abcd"])
        .row(["Pool data", "/dev/disk1 (S1), 8.5\u{a0}GB"])
        .row(["Pool data", "/dev/disk2 (S2), 1.6\u{a0}GB"]);
    // One entry by its disk's path, as the firmware's own Boot0005 names
    // the disk; one in the short form, and why.
    let mut written = expected.clone();
    written.row([
        "Boot entries",
        "Boot0003, Boot0000: systemd-boot at each disk's EFI/BOOT/BOOTX64.EFI, first in this \
         machine's boot order and handed no load options; Boot0003: it names the disk as the \
         firmware's own entry Boot0005 does; Boot0000: it names the ESP's partition alone, \
         the short form, which HP's firmware deletes at its next start (decision 0102) -- \
         the firmware's path to the disk is not named here: its disk hangs off no PCI root \
         bridge",
    ]);
    let targets = [on(1, 8 << 30), on(2, 3 << 29)];
    let entry = |number, named: Result<u16, &str>| Written {
        number,
        named: named.map_err(|why| crate::firmware::device_path::Unnamed(why.to_owned())),
    };
    assert_eq!(
        installed(
            "gw",
            "0123abcd\n",
            &targets,
            &Ok(vec![
                entry(3, Ok(5)),
                entry(0, Err("its disk hangs off no PCI root bridge"))
            ])
        ),
        written
    );
    expected.row([
        "Boot entries",
        "none written -- this machine was not started by UEFI: the firmware starts each disk \
         by its fallback path, EFI/BOOT/BOOTX64.EFI",
    ]);
    assert_eq!(
        installed(
            "gw",
            "0123abcd\n",
            &targets,
            &Err(super::Unwritten(
                "this machine was not started by UEFI".to_owned()
            ))
        ),
        expected
    );
}

#[test]
fn each_disk_of_its_own_is_given_a_boot_entry_first_and_with_no_load_options() {
    // Requirement: decision 0102, every disk of this machine's own
    // installation named first in its boot order, the first disk first,
    // by an entry for the systemd-boot at its fallback path that hands it
    // nothing, by the disk's path as the firmware names it where the
    // kernel shows it. Technique: state transition -- written, then
    // written again with every variable read-only. Oracle: UEFI 2.10's
    // load option and boot order encodings (`atomos_image`).
    use atomos_image::boot_order::{self, VENDOR};
    use atomos_image::load_option::{FALLBACK, HardDrive, LoadOption, Node};

    let directory = tempfile::tempdir().expect("a directory");
    let efivars = directory.path().join("efivars");
    std::fs::create_dir(&efivars).expect("made");
    let variable = |name: &str, value: &[u8]| {
        let mut whole = 7u32.to_le_bytes().to_vec();
        whole.extend(value);
        std::fs::write(efivars.join(format!("{name}-{VENDOR}")), whole).expect("written");
    };
    let read = |name: &str| {
        std::fs::read(efivars.join(format!("{name}-{VENDOR}")))
            .ok()
            .map(|held| held[4..].to_vec())
    };
    // The firmware's own entry for the first disk, the disk's path and
    // no more, marked as EDK2's boot manager marks the entries it makes,
    // first in the order.
    let (first, sectors) = atomos_image::disk::place(&[], Size::Bytes512).esp;
    let theirs = LoadOption {
        attributes: atomos_image::load_option::ACTIVE,
        description: "Disk 1".to_owned(),
        path: vec![Node::pci_root(0), Node::pci(4, 0)],
        beyond: Vec::new(),
        optional: atomos_image::load_option::MADE_BY_THE_FIRMWARE.to_vec(),
    };
    variable("Boot0000", &theirs.bytes().expect("small"));
    variable("BootOrder", &boot_order::bytes(&[0]));
    let layouts = [layout(1), layout(2)];
    // The first disk a virtio disk the kernel shows, the second one it
    // does not: the first named by its path, which the firmware's entry
    // confirms, the second by its partition alone (decision 0102).
    let sysfs = directory.path().join("sys");
    let disk = sysfs.join("devices/pci0000:00/0000:00:04.0/virtio1/block/vda");
    std::fs::create_dir_all(&disk).expect("made");
    std::fs::create_dir_all(sysfs.join("devices/pci0000:00/firmware_node")).expect("made");
    std::fs::write(sysfs.join("devices/pci0000:00/firmware_node/uid"), "0\n").expect("written");
    let devices = sysfs.join("dev/block");
    std::fs::create_dir_all(&devices).expect("made");
    std::os::unix::fs::symlink(&disk, devices.join("254:0")).expect("linked");
    let targets = [on((254, 0)), on((254, 16))];
    let disks = (&layouts[..], &targets[..]);
    let entries =
        |firmware: &Firmware, whose: &Destination| entries_first(firmware, whose, disks, &devices);
    let written =
        entries(&Firmware::Variables(efivars.clone()), &Destination::This).expect("written");
    let unnamed = format!(
        "the kernel shows no device at {} (No such file or directory (os error 2))",
        devices.join("254:16").display()
    );
    assert_eq!(
        written,
        vec![
            Written {
                number: 1,
                named: Ok(0)
            },
            Written {
                number: 2,
                named: Err(crate::firmware::device_path::Unnamed(unnamed.clone()))
            }
        ]
    );
    let ours = |disk: &[Node], last: u8| {
        LoadOption::atomos(
            disk,
            HardDrive::of_a_gpt(1, esp(last), first, sectors),
            FALLBACK,
        )
        .bytes()
        .expect("small")
    };
    // The firmware's entry as it was; atomos's beside it, the first
    // disk's by its path, first.
    assert_eq!(read("Boot0000"), Some(theirs.bytes().expect("small")));
    assert_eq!(
        read("Boot0001"),
        Some(ours(&[Node::pci_root(0), Node::pci(4, 0)], 1))
    );
    assert_eq!(read("Boot0002"), Some(ours(&[], 2)));
    assert_eq!(read("BootOrder"), Some(boot_order::bytes(&[1, 2, 0])));
    // Again: the same entries taken again, nothing written -- the
    // variables made read-only, so that any write would fail.
    for name in ["Boot0001", "Boot0002", "BootOrder"] {
        atomos_testkit::mode::set(efivars.join(format!("{name}-{VENDOR}")), 0o444).expect("a mode");
    }
    let again = entries(&Firmware::Variables(efivars.clone()), &Destination::This);
    assert_eq!(again, Ok(written));
    assert_eq!(read("BootOrder"), Some(boot_order::bytes(&[1, 2, 0])));
}

/// The ESP whose unique GUID is all `last`.
fn esp(last: u8) -> atomos_image::gpt::Guid {
    atomos_image::gpt::Guid::from_bytes([last; 16])
}

/// A disk of atomos's own whose ESP is [`esp`] `last`, as laid out.
fn layout(last: u8) -> atomos_image::disk::Layout<'static> {
    atomos_image::disk::Layout {
        sector: Size::Bytes512,
        guid: esp(9),
        esp: esp(last),
        uki: b"",
        beside: &[],
        system: None,
        data: Vec::new(),
        whole: None,
    }
}

/// A disk of a pool, the device the kernel numbers `numbers`.
fn on(numbers: (u32, u32)) -> Target {
    Target {
        partition: esp(0),
        serial: "S".to_owned(),
        identification: crate::serial::Identification::BySerial,
        path: PathBuf::from("/dev/vda"),
        bytes: 1 << 30,
        device: true,
        numbers,
        ..target(1)
    }
}

#[test]
fn where_no_boot_entry_can_be_written_why_is_said_and_none_stays() {
    // Requirement: decision 0102 -- another's firmware, or one this
    // machine cannot write, is given none and said; a boot order that is
    // no list leaves no entry written before it. Technique: partition of
    // the firmware's states, and a failure injected. Oracle: the
    // variables left, and the reasons as the decision words them.
    use atomos_image::boot_order::VENDOR;

    let directory = tempfile::tempdir().expect("a directory");
    let efivars = directory.path().join("efivars");
    std::fs::create_dir(&efivars).expect("made");
    let devices = directory.path().join("devices");
    let (layouts, targets) = ([layout(3)], [on((254, 16))]);
    let entries = |firmware: &Firmware, whose: &Destination| {
        entries_first(firmware, whose, (&layouts, &targets), &devices)
    };
    // Where none is written, why.
    for (firmware, whose, why) in [
        (
            Firmware::Absent,
            Destination::This,
            "this machine was not started by UEFI".to_owned(),
        ),
        (
            Firmware::Unmounted(efivars.clone()),
            Destination::This,
            format!(
                "this machine's firmware variables are not mounted at {}",
                efivars.display()
            ),
        ),
        (
            Firmware::Variables(efivars.clone()),
            Destination::Another("a disk is a file".to_owned()),
            "a disk is a file".to_owned(),
        ),
        (
            Firmware::Unread("no table".to_owned()),
            Destination::This,
            Firmware::unread("no table"),
        ),
        // Another machine's disks take no entry here, whatever this
        // machine's table says.
        (
            Firmware::Unread("no table".to_owned()),
            Destination::Another("a disk is a file".to_owned()),
            "a disk is a file".to_owned(),
        ),
    ] {
        assert_eq!(entries(&firmware, &whose), Err(super::Unwritten(why)));
    }
    // A boot order that is no list: the entry written before it taken
    // back, said.
    let mut order = 7u32.to_le_bytes().to_vec();
    order.extend([1, 0, 2]);
    std::fs::write(efivars.join(format!("BootOrder-{VENDOR}")), order).expect("written");
    let why = entries(&Firmware::Variables(efivars.clone()), &Destination::This)
        .expect_err("no list")
        .0;
    assert!(
        why.starts_with("writing them failed (")
            && why.ends_with("every one written was taken back"),
        "{why}"
    );
    assert!(
        !efivars.join(format!("Boot0000-{VENDOR}")).exists(),
        "an entry stayed"
    );
    // Variables that cannot be read: none written, said.
    let why = entries(
        &Firmware::Variables(directory.path().join("missing")),
        &Destination::This,
    )
    .expect_err("unreadable")
    .0;
    assert!(
        why.starts_with("writing them failed (reading the firmware's variables in "),
        "{why}"
    );
    // And where taking back failed too, what did not go back.
    let error = crate::firmware::boot_entry::Error::Taken {
        at: PathBuf::from("/sys/firmware/efi/efivars"),
    };
    assert_eq!(
        super::not_written(&error, &["taking Boot0002 away again: busy".to_owned()]),
        "writing them failed (every boot entry from Boot0000 to BootFFFF is taken in \
         /sys/firmware/efi/efivars), and taking back what was written failed too (taking \
         Boot0002 away again: busy)"
    );
}

#[test]
fn a_disk_written_as_a_file_is_read_back_and_one_with_another_uki_is_said() {
    // Requirement: §7, what the installer writes it reads back. Technique:
    // the UKI written, another asked for, and a disk that does not read.
    // Oracle: the UKI's bytes, and the disk named as not read back.
    let directory = tempfile::tempdir().expect("a directory");
    let uki = vec![0xAB; 4096];
    let layout = atomos_image::disk::Layout {
        uki: &uki,
        ..layout(2)
    };
    let bytes = atomos_image::disk::lay_out(&layout)
        .expect("laid out")
        .bytes();
    let target = Target {
        path: directory.path().join("disk.raw"),
        bytes,
        ..target(1)
    };
    std::fs::write(&target.path, b"there before").expect("a disk");
    let admitted =
        crate::admission::admitted(&target.path, &crate::admission::WholeDiskExclusive, None)
            .expect("admitted");
    let output = atomos_output::Output::new(false);
    let targets = [target];
    let staging = Staging {
        at: directory.path(),
        what: "a test's directory",
    };
    let mut written =
        written((&targets, vec![admitted.disk]), &[layout], staging, &output).expect("written");
    let again = written[0].try_clone().expect("a second descriptor");
    // Read back through what was written, never by its name: a file put at
    // the name after is never read.
    moved(
        Name::path(&targets[0].path),
        Name::path(&directory.path().join("written.raw")),
        Existing::Refused,
    )
    .expect("moved");
    std::fs::write(&targets[0].path, b"put there after").expect("written");
    read_back(&targets, std::mem::take(&mut written), &uki, "gw", &output).expect("the UKI built");
    let other = read_back(&targets, vec![again], b"another", "gw", &output).expect_err("another");
    assert!(
        other.to_string().contains("does not start what was built"),
        "{}",
        atomos_error::said(&other)
    );
    // A descriptor written through that does not read -- opened for
    // writing alone -- is a disk not read back, said as such.
    let unread = std::fs::OpenOptions::new()
        .write(true)
        .open(directory.path().join("written.raw"))
        .expect("opened for writing");
    let refused = read_back(&targets, vec![unread], &uki, "gw", &output).expect_err("unread");
    assert!(
        atomos_error::said(&refused)
            .contains(&format!("reading {} back", targets[0].path.display())),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_disk_that_reads_back_as_no_disk_is_said_by_its_path() {
    // Partition of what is read back through what was written: no disk
    // at all, here a few bytes. Oracle: every disk is read back (§7), and
    // one that does not read is said by where it is.
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("disk.raw");
    std::fs::write(&path, b"no disk").expect("written");
    let target = Target {
        path: path.clone(),
        bytes: 7,
        ..target(1)
    };
    let file = std::fs::File::open(&path).expect("opened");
    let refused = read_back(
        &[target],
        vec![file],
        b"a uki",
        "gw",
        &atomos_output::Output::new(false),
    )
    .expect_err("no disk");
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with(&format!("reading {} back: ", path.display())),
        "{said}"
    );
}

#[test]
fn a_disk_too_small_for_its_layout_is_said_by_its_path_its_serial_and_its_pool() {
    // Boundary below the least a boot disk is (decision 0061): a gibibyte
    // holds no ESP and two slots. Oracle: the refusal names the disk as
    // the settings and the command name it, before anything is written.
    let small = Target {
        bytes: 1 << 30,
        ..target(1)
    };
    let refused = laid_out(&declaring(1, false), (b"a uki", &[]), None, &[small], "gw")
        .map(drop)
        .expect_err("too small");
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with("/srv/images/1.raw (S1, of the pool data): "),
        "{said}"
    );
}

#[test]
fn a_device_s_image_larger_than_the_room_where_it_is_laid_out_is_refused_before_a_byte() {
    // Requirement: atomos Setup refuses in words, before it writes, an
    // image that does not fit the memory it lays it out in (setupinstall
    // review, finding 3; until M8.44 streams it). Technique: boundary --
    // no room, exactly the room, a file's disk, which is not laid out
    // there. Oracle: the image's stored bytes, in whole pages
    // (`Laid::stored`).
    let directory = tempfile::tempdir().expect("a directory");
    let layout = layout(2);
    let laid = crate::device::Laid::disk(&layout).expect("laid out");
    let device = Target {
        device: true,
        path: PathBuf::from("/dev/sdx"),
        ..target(1)
    };
    let staging = Staging {
        at: directory.path(),
        what: "the memory atomos Setup runs in",
    };
    let needed = laid.stored();
    assert!(needed > 0 && needed.is_multiple_of(4096), "{needed}");
    let refused = super::fits(staging, needed - 1, [(&device, &laid)].into_iter())
        .expect_err("too little room");
    assert_eq!(
        refused.to_string(),
        format!(
            "/dev/sdx is laid out in {}, the memory atomos Setup runs in, before it is written, \
             which takes {} there, and {} is left: the image does not fit, until the installer \
             writes what it lays out onto the disk itself (roadmap M8.44) -- nothing has been \
             written",
            directory.path().display(),
            Stored(needed).written_rounded(Rounding::Up, &Notation::ENGLISH),
            Stored(needed - 1).written_rounded(Rounding::Down, &Notation::ENGLISH)
        )
    );
    super::fits(staging, needed, [(&device, &laid)].into_iter()).expect("exactly the room");
    let file = target(2);
    super::fits(staging, 0, [(&file, &laid)].into_iter()).expect("a file is written in place");
    // The room measured where it is: the test's directory has a page.
    super::roomy(staging, std::iter::empty()).expect("measured");
    let under_a_file = directory.path().join("a file");
    std::fs::write(&under_a_file, b"x").expect("written");
    let unmade = super::roomy(
        Staging {
            at: &under_a_file.join("staged"),
            what: "nowhere",
        },
        std::iter::empty(),
    )
    .expect_err("no directory under a file");
    assert!(
        atomos_error::said(&unmade).starts_with(&format!(
            "the room left in {}",
            under_a_file.join("staged").display()
        )),
        "{}",
        atomos_error::said(&unmade)
    );
}

#[test]
fn every_disk_the_settings_name_is_a_target_of_its_pool_in_their_order() {
    // Requirement: the-installer.md 5a.2, the disks pool by pool as the
    // settings name them. Technique: example of two pools, and the
    // boundary of none. Oracle: the settings' order, members from one.
    let directory = tempfile::tempdir().expect("a directory");
    let named: BTreeMap<String, PathBuf> = ["S1", "S2", "S3"]
        .into_iter()
        .map(|serial| {
            let path = directory.path().join(format!("{serial}.raw"));
            std::fs::File::create(&path)
                .and_then(|file| file.set_len(1 << 20))
                .expect("a disk");
            (serial.to_owned(), path)
        })
        .collect();
    let settings = atomos_settings::Settings::read(
        "hostname: gw\npools:\n  - pool: data\n    disks: [S1, S2]\n  - pool: safe\n    disks: [S3]\n",
    )
    .expect("settings");
    let (by_id, devices) = (directory.path().join("by-id"), directory.path().join("sys"));
    let sources = Sources {
        by_id: &by_id,
        devices: &devices,
    };
    let (found, _) = targets(
        &settings,
        &named,
        Some(Size::Bytes4096),
        (&sources, Reader::Nobody),
    )
    .expect("found");
    let said: Vec<(&str, u32, &str)> = found
        .iter()
        .map(|target| (target.pool.as_str(), target.member, target.serial.as_str()))
        .collect();
    assert_eq!(
        said,
        [("data", 1, "S1"), ("data", 2, "S2"), ("safe", 1, "S3")]
    );
    assert!(found.iter().all(|target| target.sector == Size::Bytes4096));
    assert!(found.iter().all(|target| target.bytes == 1 << 20));
    // A serial nothing located: said, never taken for another disk.
    assert_eq!(
        targets(
            &settings,
            &BTreeMap::new(),
            None,
            (&sources, Reader::Nobody)
        )
        .expect_err("not located")
        .to_string(),
        "no disk was found of the serial S1"
    );
}

#[test]
fn a_machine_id_is_as_machine_id_5_writes_one() {
    // Requirement: Q-130, the machine's ID on every ESP. Technique: example
    // and two draws. Oracle: machine-id(5), a version 4 UUID's hex.
    let id = machine_id().expect("an ID");
    let digits = id.trim_end();
    assert_eq!(digits.len(), 32);
    assert!(id.ends_with('\n'));
    assert!(
        digits
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    assert_eq!(&digits[12..13], "4", "a version 4 UUID's");
    assert_ne!(machine_id().expect("another"), id);
}

#[test]
fn every_esp_carries_the_machine_s_id_its_settings_its_members_list_and_the_record() {
    // Requirement: Q-130, Q-370 and roadmap M7.92, the same files on every
    // disk's ESP. Technique: example. Oracle: the names `atomos-init` and
    // `atomos-pool-members` read them by.
    let files = super::beside("0123\n", b"hostname: gw\n", "data:1 x internal\n", "laid\n");
    let paths: Vec<&str> = files.iter().map(|file| file.path).collect();
    assert_eq!(
        paths,
        [
            "EFI/ATOMOS/MACHINE.ID",
            "EFI/ATOMOS/SETTINGS.YML",
            atomos_image::disk::MEMBERS_FILE,
            atomos_image::disk::LAID_FILE,
        ]
    );
    assert_eq!(files[3].contents, b"laid\n");
    assert!(
        super::ID_ON_THE_ESP.eq_ignore_ascii_case(atomos_init::esp::ID_FILE),
        "where atomos-init reads it"
    );
    assert_eq!(files[1].contents, b"hostname: gw\n");
}

#[test]
fn the_record_names_every_partition_the_installation_lays_on_every_disk() {
    // Requirement: roadmap M7.92 and the review's finding 6 -- the machine
    // holds a disk whole by the partitions the installer laid out, so the
    // record names each partition of each disk, and no other. Technique:
    // example -- two disks of one pool; and a refused set of disks.
    // Oracle: the slots' partitions as the table writer places them
    // (`atomos_image::disk::slot_partitions`), each disk's ESP and member
    // as laid out, the record read as `atomos_pool_members::laid` reads it.
    let declared = declaring(2, false);
    let targets = [target(1), target(2)];
    let record = super::recorded(&declared, None, &targets, "gw").expect("recorded");
    let layouts = laid_out(&declared, (b"a uki", &[]), None, &targets, "gw").expect("laid out");
    let expected: Vec<[u8; 16]> = layouts
        .iter()
        .flat_map(|layout| {
            let slots = atomos_image::disk::slot_partitions(
                layout.guid,
                atomos_image::disk::place(&layout.data, layout.sector).slots,
            );
            std::iter::once(layout.esp.bytes())
                .chain(slots.into_iter().map(|slot| slot.guid.bytes()))
                .chain(layout.data.iter().map(|data| data.guid.bytes()))
        })
        .collect();
    assert_eq!(expected.len(), 12);
    assert!(expected.contains(&targets[1].partition.bytes()));
    assert_eq!(atomos_pool_members::laid::read(&record), Ok(expected));
    assert!(super::recorded(&declared, None, &targets[..1], "gw").is_err());
}

#[test]
fn a_disk_named_for_a_serial_it_does_not_carry_is_refused_before_anything_is_written() {
    // archreview-r19 R19-7, at the admission of every disk (R12-2), by the
    // coordinator's rule (2026-12-24), in the installer every front end
    // calls. Partition over the disk: named where a link names it so; a
    // file no source shows a serial of, under either reader; a file a link
    // shows another serial of -- said to a person, refused where nobody
    // reads it (a device the kernel shows another serial of has a test of
    // its own). The oracle is the rule: the identification, the refusal's
    // text, and the bytes of both files, unchanged.
    let directory = tempfile::tempdir().expect("a directory");
    let (by_id, devices) = (directory.path().join("by-id"), directory.path().join("sys"));
    std::fs::create_dir(&by_id).expect("made");
    let sources = Sources {
        by_id: &by_id,
        devices: &devices,
    };
    let disk = |name: &str| {
        let at = directory.path().join(name);
        std::fs::write(&at, name.repeat(512)).expect("a disk standing in");
        at.canonicalize().expect("there")
    };
    let (first, second) = (disk("first.raw"), disk("second.raw"));
    std::os::unix::fs::symlink(&first, by_id.join("virtio-DISK-A")).expect("a link");
    let settings = atomos_settings::Settings::read(
        "hostname: box\npools:\n  - pool: data\n    disks: [DISK-A, DISK-B]\n",
    )
    .expect("settings");
    let named = |pairs: [(&str, &Path); 2]| -> BTreeMap<String, PathBuf> {
        pairs
            .into_iter()
            .map(|(serial, path)| (serial.to_owned(), path.to_path_buf()))
            .collect()
    };
    let identified = |named: &BTreeMap<String, PathBuf>, reader| {
        let (found, _) = targets(&settings, named, None, (&sources, reader)).expect("admitted");
        found
            .iter()
            .map(|target| (target.path.clone(), target.identification.clone()))
            .collect::<Vec<_>>()
    };
    let none = || Identification::Unidentified { shown: Vec::new() };
    // DISK-A named where a link names it so; DISK-B a file nothing shows a
    // serial of, installed as it was named under either reader.
    for reader in [Reader::Person, Reader::Nobody] {
        assert_eq!(
            identified(&named([("DISK-A", &first), ("DISK-B", &second)]), reader),
            vec![
                (first.clone(), Identification::BySerial),
                (second.clone(), none()),
            ]
        );
    }
    // Files swapped: the kernel shows no serial of either, and the link to
    // the first names DISK-A. To a person, said with it; where nobody
    // reads it, refused.
    let swapped = named([("DISK-A", &second), ("DISK-B", &first)]);
    assert_eq!(
        identified(&swapped, Reader::Person),
        vec![
            (second.clone(), none()),
            (
                first.clone(),
                Identification::Unidentified {
                    shown: vec![format!(
                        "udev names it virtio-DISK-A in {}",
                        by_id.display()
                    )],
                }
            ),
        ]
    );
    let Err(unread) = targets(&settings, &swapped, None, (&sources, Reader::Nobody)) else {
        panic!("the swapped disks were admitted where nobody reads it");
    };
    assert_eq!(
        atomos_error::said(&unread),
        format!(
            "the disk DISK-B of the pool data: {} is not shown to be the disk whose serial is \
             DISK-B -- udev names it virtio-DISK-A in {} -- and under --yes nobody reads that \
             before it is written over, so nothing has been written: name the disk whose serial \
             is DISK-B, confirm this one by the machine's name without --yes, or name it in the \
             settings by its own serial",
            first.display(),
            by_id.display()
        )
    );
    for (at, name) in [(&first, "first.raw"), (&second, "second.raw")] {
        assert_eq!(
            std::fs::read(at).expect("read"),
            name.repeat(512).into_bytes(),
            "{name} was written"
        );
    }
}

#[test]
fn a_device_the_kernel_shows_another_serial_of_is_refused_before_its_admission() {
    // R19-7's partition of a device: the kernel shows DISK-A of it as its
    // own, and it is named DISK-B -- the swap a typo makes. The oracle:
    // refused, naming the path and both serials, before its admission asks
    // for root; the file admitted beside it as it was. Every machine the
    // tests run on has a block device the kernel names.
    let directory = tempfile::tempdir().expect("a directory");
    let (by_id, devices) = (directory.path().join("by-id"), directory.path().join("sys"));
    std::fs::create_dir(&by_id).expect("made");
    let sources = Sources {
        by_id: &by_id,
        devices: &devices,
    };
    let second = directory.path().join("second.raw");
    std::fs::write(&second, "second.raw".repeat(512)).expect("a disk standing in");
    let settings = atomos_settings::Settings::read(
        "hostname: box\npools:\n  - pool: data\n    disks: [DISK-A, DISK-B]\n",
    )
    .expect("settings");
    let device = atomos_testkit::disks::a_disk_of_this_machine()
        .expect("a block device of this machine, which every test machine has");
    let crate::admission::Identity::Device(numbers) = crate::admission::Found::at(&device)
        .expect("found")
        .identity()
    else {
        panic!("{} is a block device", device.display());
    };
    let under = devices.join(format!(
        "{}:{}",
        atomos_syscall::fs::major(numbers),
        atomos_syscall::fs::minor(numbers)
    ));
    std::fs::create_dir_all(&under).expect("made");
    std::fs::write(under.join("serial"), "DISK-A\n").expect("written");
    let swapped = BTreeMap::from([
        ("DISK-A".to_owned(), second.clone()),
        ("DISK-B".to_owned(), device.clone()),
    ]);
    let Err(refused) = targets(&settings, &swapped, None, (&sources, Reader::Person)) else {
        panic!("the swapped disk was admitted");
    };
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "the disk DISK-B of the pool data: {} is not the disk whose serial is DISK-B: the \
             kernel shows the serial DISK-A -- and nothing has been written: name the disk whose \
             serial is DISK-B, or name this one in the settings by its own serial",
            device.display()
        )
    );
    assert_eq!(
        std::fs::read(&second).expect("read"),
        "second.raw".repeat(512).into_bytes(),
        "the file admitted beside it was written"
    );
}

#[test]
fn a_disk_no_serial_identifies_is_said_so_where_it_is_reported() {
    // R19-7 and the coordinator's rule: the summary says plainly that no
    // serial identifies a disk installed as `--disk` names it; a disk its
    // serial identifies is said as before. The oracle is the
    // specification's wording.
    let target = |member: u32, identification| Target {
        pool: "data".to_owned(),
        member,
        partition: atomos_image::gpt::Guid::from_bytes([0; 16]),
        serial: format!("S{member}"),
        identification,
        path: PathBuf::from(format!("/dev/vd{member}")),
        bytes: 1 << 30,
        sector: Size::Bytes512,
        device: true,
        numbers: (254, 16 * member),
        said: format!("vd{member}: 1.0\u{a0}GB, not removable"),
    };
    let targets = [
        target(1, Identification::BySerial),
        target(2, Identification::Unidentified { shown: Vec::new() }),
    ];
    let mut expected = atomos_output::Summary::new("Installed");
    expected
        .row(["Machine", "box"])
        .row(["Machine ID", "0123abcd"])
        .row(["Pool data", "/dev/vd1 (S1), 1.0\u{a0}GB"])
        .row([
            "Pool data",
            "/dev/vd2 (S2, named by --disk: no serial identifies it), 1.0\u{a0}GB",
        ])
        .row([
            "Boot entries",
            "none written -- another machine's: the firmware starts each disk by its fallback \
             path, EFI/BOOT/BOOTX64.EFI",
        ]);
    assert_eq!(
        installed(
            "box",
            "0123abcd\n",
            &targets,
            &Err(super::Unwritten("another machine's".to_owned()))
        ),
        expected
    );
}
