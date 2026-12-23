// SPDX-License-Identifier: Apache-2.0

//! An installation's steps, each against what its decision says of it.

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_image::sector::Size;
use atomos_pools::Machine;
use proptest::prelude::*;

use super::{
    DEVICES, Destination, Staging, Target, Written, destination, entries_first, external,
    installed, laid_out, listed, machine_id, opened, read_back, targets, written,
};
use crate::declared::{Declared, Pool};
use crate::firmware::Firmware;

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
        path: PathBuf::from(format!("/srv/images/{member}.raw")),
        // Room for the ESP, both slots and a pool (decision 0061).
        bytes: 64 << 30,
        sector: Size::Bytes512,
        device: false,
        numbers: (0, 0),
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
        listed(
            &declared,
            (&two, &Machine::this(), Path::new(DEVICES)),
            "gw"
        )
        .expect("listed"),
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
            .contains("give the pool data 1 disk(s), and its configuration says 2"),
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
        "/srv/images/3.raw (S3, of the pool cache): the configuration declares no pool called \
         cache"
    );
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
    let machine = Machine {
        block: directory.path().join("sys"),
        dev: directory.path().join("dev"),
        hostid: directory.path().join("hostid"),
        record: directory.path().join("pools.id"),
        members: directory.path().join("members.id"),
    };
    // The kernel's names by the devices' numbers, as /sys/dev/block
    // links them.
    let devices = directory.path().join("devices");
    std::fs::create_dir_all(&devices).expect("made");
    for ((disk, removable), numbers) in [("sdz", "1\n"), ("nvme9n1", "0\n")]
        .into_iter()
        .zip(["8:0", "259:0"])
    {
        std::fs::create_dir_all(machine.block.join(disk)).expect("made");
        std::fs::write(machine.block.join(disk).join("removable"), removable).expect("written");
        std::os::unix::fs::symlink(Path::new("../sys").join(disk), devices.join(numbers))
            .expect("linked");
    }
    let on = |numbers: (u32, u32), device: bool| Target {
        // Reached by a link named for its serial, and by one named like
        // another device: what carries it is the device's, by its
        // numbers, whatever its path says.
        path: machine.dev.join("disk/by-id/usb-Stick_S1"),
        device,
        numbers,
        ..target(1)
    };
    let carried = |numbers: (u32, u32), device: bool| {
        super::transport_of(&machine, &on(numbers, device), &devices).word()
    };
    assert_eq!(carried((8, 0), true), "external");
    assert_eq!(
        external(&machine, (true, (8, 0)), &devices),
        Some("its disk is removable")
    );
    assert_eq!(external(&machine, (false, (8, 0)), &devices), None);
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
        listed(&declaring(1, false), (&[stick()], &machine, &devices), "gw").expect_err("refused");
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
        listed(&declaring(1, true), (&[stick()], &machine, &devices), "gw").expect("listed");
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
        .row(["Pool data", "/dev/disk1 (S1), 8.0 GiB"])
        .row(["Pool data", "/dev/disk2 (S2), 1.5 GiB"]);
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
        std::fs::set_permissions(
            efivars.join(format!("{name}-{VENDOR}")),
            std::os::unix::fs::PermissionsExt::from_mode(0o444),
        )
        .expect("a mode");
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
    // the UKI written, and another asked for. Oracle: the UKI's bytes.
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
    std::fs::File::create(&target.path).expect("made");
    let output = atomos_output::Output::new(false);
    let targets = [target];
    let staging = Staging {
        at: directory.path(),
        what: "a test's directory",
    };
    written((&targets, &[layout]), staging, &output).expect("written");
    read_back(&targets, &uki, "gw", &output).expect("the UKI built");
    let other = read_back(&targets, b"another", "gw", &output).expect_err("another");
    assert!(
        other.to_string().contains("does not start what was built"),
        "{}",
        atomos_error::said(&other)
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
            super::gibibytes(needed),
            super::gibibytes(needed - 1)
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
fn a_disk_reached_by_a_link_is_measured_as_what_it_opens_never_by_the_link_s_name() {
    // Requirement: decision 0133, a disk's facts are the opened file's.
    // QA's install --beside /dev/disk/by-id/usb-...: the size read by the
    // link's name, which names no device -- or, named like one, another.
    // Technique: partition of what is at the name. Oracle: the file's
    // own size and kind.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let stand_in = at.join("stand-in.raw");
    std::fs::File::create(&stand_in)
        .and_then(|file| file.set_len(3 << 20))
        .expect("a disk");
    let by_id = at.join("disk/by-id");
    std::fs::create_dir_all(&by_id).expect("made");
    for name in [
        "usb-SanDisk_Extreme_55AE_323334-0:0",
        "sda",
        "nvme0n1",
        "dm-0",
    ] {
        let link = by_id.join(name);
        std::os::unix::fs::symlink(&stand_in, &link).expect("a link");
        let opened = opened(&link, false, None).expect("opened");
        assert_eq!(opened.bytes, 3 << 20, "{name}");
        assert!(!opened.device, "{name}");
        assert_eq!(opened.numbers, (0, 0), "{name}");
    }
    // A file stands for a disk of 512-byte sectors, or of the sectors
    // --sector-size says (decision 0133).
    assert_eq!(
        opened(&stand_in, false, None).expect("opened").sector,
        Size::Bytes512
    );
    assert_eq!(
        opened(&stand_in, false, Some(Size::Bytes4096))
            .expect("opened")
            .sector,
        Size::Bytes4096
    );
    // What is not there, empty, no disk or file, or not to be written.
    let refused = |path: &Path, write: bool| {
        atomos_error::said(&opened(path, write, None).expect_err("refused"))
    };
    assert!(refused(&at.join("missing"), false).ends_with("missing is not there"));
    let empty = at.join("empty.raw");
    std::fs::write(&empty, b"").expect("written");
    assert!(refused(&empty, false).contains("is an empty file"));
    assert!(refused(at, false).contains("is neither a disk nor a file"));
    let fifo = at.join("fifo");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &fifo,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a FIFO");
    assert!(
        refused(&fifo, false).contains("is neither a disk nor a file"),
        "not waited on"
    );
    let fixed = at.join("fixed.raw");
    std::fs::write(&fixed, b"x").expect("written");
    std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .expect("read-only");
    assert!(refused(&fixed, true).contains("cannot open"));
    assert!(refused(&fixed, true).contains("to write it"));
    std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("unreadable");
    assert!(refused(&fixed, false).contains("to read it"));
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
    let found = targets(&settings, &named, Some(Size::Bytes4096)).expect("found");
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
    let none = atomos_settings::Settings::read("hostname: gw\n").expect("settings");
    assert!(
        targets(&none, &named, None)
            .expect_err("none")
            .to_string()
            .starts_with("the settings put no pool on a disk")
    );
    // A serial nothing located: said, never taken for another disk.
    assert_eq!(
        targets(&settings, &BTreeMap::new(), None)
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
fn every_esp_carries_the_machine_s_id_its_settings_and_its_members_list() {
    // Requirement: Q-130 and Q-370, the same files on every disk's ESP.
    // Technique: example. Oracle: the names `atomos-init` and
    // `atomos-pools` read them by.
    let files = super::beside("0123\n", b"hostname: gw\n", "data:1 x internal\n");
    let paths: Vec<&str> = files.iter().map(|file| file.path).collect();
    assert_eq!(
        paths,
        [
            "EFI/ATOMOS/MACHINE.ID",
            "EFI/ATOMOS/SETTINGS.YML",
            atomos_image::disk::MEMBERS_FILE
        ]
    );
    assert!(
        super::ID_ON_THE_ESP.eq_ignore_ascii_case(atomos_init::esp::ID_FILE),
        "where atomos-init reads it"
    );
    assert_eq!(files[1].contents, b"hostname: gw\n");
}
