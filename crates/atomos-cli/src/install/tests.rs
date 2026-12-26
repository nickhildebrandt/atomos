// SPDX-License-Identifier: Apache-2.0

//! The installation's own tests: the refusals before anything is written,
//! the disks named and laid out, and what an installed machine is held to.

#![cfg(test)]

use std::collections::BTreeMap;

use atomos_syscall_process::replacement::{Existing, Name, moved};

use super::{Machine, Target, fresh_machine_id, laid_out, named_disks, raw_at, recorded_beside};

#[test]
fn a_disk_that_is_a_file_is_given_the_record_of_what_was_written_beside_it() {
    // Requirement: REQ-TESTIMAGE-11, an installed disk image held to what
    // its version keeps as a build's image is. Technique: equivalence
    // partitions -- disks named by any ending, a record that is not
    // there. Oracle: the files beside them, and the refusal's words.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let record = at.join("gw.manifest.json");
    std::fs::write(&record, "{\"packages\": []}").expect("written");
    let disks = [at.join("disk.raw"), at.join("second.img")];
    recorded_beside(&record, disks.iter().map(std::path::PathBuf::as_path)).expect("laid");
    for disk in &disks {
        assert_eq!(
            std::fs::read_to_string(disk.with_extension("manifest.json")).expect("beside"),
            "{\"packages\": []}"
        );
    }
    let gone = at.join("gone.manifest.json");
    let why = recorded_beside(&gone, std::iter::once(disks[0].as_path())).expect_err("unread");
    let said = format!("{why:#}");
    assert!(
        said.contains("gone.manifest.json, the record of the version written onto")
            && said.contains("disk.raw, beside it as")
            && said.ends_with("(os error 2)"),
        "{said}"
    );
    // A disk that is none of these lays nothing.
    recorded_beside(&gone, std::iter::empty()).expect("nothing to lay");
}

#[test]
fn a_machine_is_held_to_its_image_before_anything_is_written() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let output = atomos_output::Output::new(false);
    let config = |acknowledged: &str| {
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", acknowledged).expect("parses")
    };
    let built = at.join("gw.efi");
    let needs = atomos_config::requirements::derived(
        &config(""),
        &atomos_config::requirements::Image {
            uki: 40 << 20,
            fixed: atomos_image::disk::BOOT_DISK,
        },
    );
    let record = |requirements: &atomos_hardware::requirements::Requirements| {
        std::fs::write(
            built.with_extension("manifest.json"),
            atomos_engine::manifest::Manifest {
                requirements: requirements.clone(),
                ..crate::slot::tests::a_record_of("gw")
            }
            .json(),
        )
        .expect("written");
    };
    let here = super::Destination::This;
    let held = |config: &atomos_config::schema::Config,
                destination: &super::Destination,
                machine: &std::path::Path| {
        super::hardware_held(
            config,
            &built,
            (destination, (machine, crate::doctor::tests::processor())),
            &output,
        )
        .map_err(|error| atomos_error::said(error.as_ref()))
    };
    // No record, and one of no requirements: refused, nothing written,
    // whatever machine it is for.
    let machine = at.join("machine");
    let elsewhere = super::Destination::Another("a disk is a file".to_owned());
    let why = held(&config(""), &elsewhere, &machine).expect_err("no record");
    assert!(why.starts_with("before anything is written"), "{why}");
    let why = held(&config(""), &here, &machine).expect_err("no record");
    assert!(why.starts_with("before anything is written"), "{why}");
    std::fs::write(built.with_extension("manifest.json"), "{}").expect("written");
    let why = held(&config(""), &here, &machine).expect_err("no record");
    assert!(
        why.contains("says nothing of what the image needs"),
        "{why}"
    );
    // Four processors recommended, which the machine's one falls short
    // of.
    let needs = atomos_hardware::requirements::Requirements::new(
        &needs.minimum,
        &atomos_hardware::requirements::Level {
            cores: 4,
            ..needs.recommended.clone()
        },
    );
    record(&needs);
    // Disks written for another machine: nothing here to hold it to.
    assert_eq!(held(&config(""), &elsewhere, &machine), Ok(()));
    // Hardware that does not read.
    let why = held(&config(""), &here, &machine).expect_err("unread");
    assert!(why.starts_with("reading this machine's hardware"), "{why}");
    // Four blocks are half a gibibyte, short of the image's minimum.
    crate::doctor::tests::a_machine(&machine, 4);
    let why = held(&config(""), &here, &machine).expect_err("short");
    assert!(
        why.starts_with("this machine does not carry the image, and nothing has been written")
            && why.contains("memory:")
            && why.contains("and the machine has 512 MiB"),
        "{why}"
    );
    // Enough memory, and fewer processors than recommended: held until
    // the machine's file acknowledges it (decision 0154), and then said,
    // not refused.
    crate::doctor::tests::a_machine(&machine, 32);
    let why = held(&config(""), &here, &machine).expect_err("held");
    assert!(
        why.contains("processors: 4 processors at the recommended"),
        "{why}"
    );
    assert_eq!(
        held(
            &config(
                "acknowledge:\n  - warning: below-recommended-processors\n    because: a \
                 household's traffic, measured light enough here\n"
            ),
            &here,
            &machine
        ),
        Ok(())
    );
}

/// A disk `nvme0n1` of `bytes` under the machine `root`, as the kernel
/// lays a namespace out beneath its controller, `nvme0`, whose
/// transport is `transport`: `pcie`, or a fabric's.
fn an_nvme_disk(root: &std::path::Path, bytes: u64, transport: &str) {
    let controller = root.join("sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0");
    let disk = controller.join("nvme0n1");
    std::fs::create_dir_all(&disk).expect("made");
    let class = root.join("sys/class/nvme");
    std::fs::create_dir_all(&class).expect("made");
    let link = |target: &std::path::Path, at: std::path::PathBuf| {
        let _ = std::fs::remove_file(&at);
        std::os::unix::fs::symlink(target, at).expect("linked");
    };
    link(&class, controller.join("subsystem"));
    link(&controller, disk.join("device"));
    std::fs::write(controller.join("transport"), format!("{transport}\n")).expect("written");
    std::fs::write(disk.join("size"), format!("{}\n", bytes / 512)).expect("written");
    std::fs::write(disk.join("removable"), "0\n").expect("written");
    link(&disk, root.join("sys/block/nvme0n1"));
}

/// Verifies: REQ-PLANE-14, REQ-PLANE-15. Technique: boundary-value. Oracle: specification.
#[test]
fn a_plane_machine_below_its_floor_is_refused_before_anything_is_written() {
    // Q-513 through decision 0099, by M8.8's mechanism: the machine the
    // project's plane runs on, installed here, is held to 16 GiB and a
    // local NVMe disk of 256 GB -- refused with 8 GiB and no NVMe disk,
    // with 16 GiB and its NVMe disk lent over a fabric, and with an NVMe
    // disk of 255 GB; carried with 16 GiB and 256 GB on PCI Express.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let output = atomos_output::Output::new(false);
    let config = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        config.management,
        atomos_config::project::plane::Management::Plane { .. }
    ));
    let built = at.join("gw.efi");
    let needs = atomos_config::requirements::derived(
        &config,
        &atomos_config::requirements::Image {
            uki: 40 << 20,
            fixed: atomos_image::disk::BOOT_DISK,
        },
    );
    std::fs::write(
        built.with_extension("manifest.json"),
        atomos_engine::manifest::Manifest {
            requirements: needs,
            ..crate::slot::tests::a_record_of("gw")
        }
        .json(),
    )
    .expect("written");
    let machine = at.join("machine");
    let held = || {
        super::hardware_held(
            &config,
            &built,
            (
                &super::Destination::This,
                (&machine, crate::doctor::tests::processor()),
            ),
            &output,
        )
        .map_err(|error| atomos_error::said(error.as_ref()))
    };
    // Sixty-four blocks of 128 MiB: 8 GiB, its one disk on virtio.
    crate::doctor::tests::a_machine(&machine, 64);
    let why = held().expect_err("8 GiB");
    assert!(
        why.starts_with("this machine does not carry the image, and nothing has been written")
            && why.contains("memory: 16384 MiB at the minimum, and the machine has 8192 MiB")
            && why.contains("NVMe"),
        "{why}"
    );
    crate::doctor::tests::a_machine(&machine, 128);
    // Its one wired port, which the network it serves is on.
    let port = machine.join("sys/class/net/enp1s0");
    std::fs::create_dir_all(port.join("device")).expect("made");
    std::fs::write(port.join("type"), "1\n").expect("written");
    an_nvme_disk(&machine, 256_000_000_000, "tcp");
    let why = held().expect_err("a disk lent over a fabric");
    assert!(why.contains("NVMe") && !why.contains("memory:"), "{why}");
    an_nvme_disk(&machine, 255_000_000_000, "pcie");
    let why = held().expect_err("255 GB");
    assert!(why.contains("NVMe") && !why.contains("memory:"), "{why}");
    an_nvme_disk(&machine, 256_000_000_000, "pcie");
    assert_eq!(held(), Ok(()));
}

#[test]
fn a_machine_is_held_here_only_where_every_disk_is_fixed_in_it() {
    // Decision 0099: what the installer holds to the image is the
    // machine the disks are for, which is this one only where every disk
    // is a device fixed in it and the command does not say otherwise.
    let fixed = (true, None);
    assert_eq!(
        super::destination(false, [fixed, fixed]),
        super::Destination::This
    );
    assert_eq!(super::destination(false, []), super::Destination::This);
    let another = |destination| match destination {
        super::Destination::Another(why) => why,
        super::Destination::This => panic!("held here"),
    };
    assert!(another(super::destination(true, [fixed])).contains("--for-another-machine"));
    assert!(another(super::destination(false, [fixed, (false, None)])).contains("a file"));
    let why = another(super::destination(
        false,
        [fixed, (true, Some("its disk is on USB"))],
    ));
    assert!(
        why.starts_with("its disk is on USB, and a disk anybody can take out is another"),
        "{why}"
    );
    // A stick in this machine's USB port: its hardware never judged, the
    // note saying why and what checks it instead.
    let directory = tempfile::tempdir().expect("a directory");
    let built = directory.path().join("gw.efi");
    std::fs::write(
        built.with_extension("manifest.json"),
        crate::slot::tests::a_record_of("gw").json(),
    )
    .expect("written");
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    let nothing = directory.path().join("no hardware here");
    assert_eq!(
        super::hardware_held(
            &config,
            &built,
            (
                &super::destination(false, [(true, Some("its disk is on USB"))]),
                (&nothing, crate::doctor::tests::processor())
            ),
            &atomos_output::Output::new(false),
        )
        .map_err(|error| error.to_string()),
        Ok(())
    );
}

#[test]
fn a_pool_s_disks_are_its_numbered_members_and_exactly_as_many_as_it_declares() {
    // Q-370: the machine creates the pool on exactly the members its
    // configuration says it has, and waits for every one.
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "pools:\n  - name: data\n    disks: 2\n    \
         datasets:\n      - name: srv\n        path: /srv\n",
    )
    .expect("parses");
    let target = |member: u32| Target {
        pool: "data".to_owned(),
        member,
        partition: atomos_image::gpt::Guid::from_bytes(super::drawn().expect("drawn")),
        serial: format!("S{member}"),
        identification: super::serial::Identification::BySerial,
        path: std::path::PathBuf::from(format!("/srv/images/{member}.raw")),
        // Room for the ESP, both slots and a pool (decision 0061).
        bytes: 64 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device: false,
        numbers: (0, 0),
        said: String::new(),
    };
    let two = [target(1), target(2)];
    let layouts = laid_out(&config, (b"a uki", &[]), None, &two, "gw").expect("laid out");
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
        super::listed(
            &config,
            (&two, &Machine::this(), std::path::Path::new(super::DEVICES)),
            "gw"
        )
        .expect("listed"),
        format!(
            "data:1 {} internal\ndata:2 {} internal\n",
            guid(&layouts[0]),
            guid(&layouts[1])
        )
    );
    let refused = laid_out(&config, (b"a uki", &[]), None, &two[..1], "gw").expect_err("one");
    assert!(
        refused
            .to_string()
            .contains("give the pool data 1 disk(s), and its configuration says 2"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

#[test]
fn a_disk_is_listed_as_carried_as_the_machine_finds_it_carried() {
    // Q-370: a device as the kernel says it is carried -- removable,
    // here, or fixed -- and a file, an image written onto a disk later,
    // as one fixed in the machine.
    let directory = tempfile::tempdir().expect("a directory");
    let machine = Machine {
        block: directory.path().join("sys"),
        dev: directory.path().join("dev"),
        hostid: directory.path().join("hostid"),
        machine_id: directory.path().join("machine-id"),
        record: directory.path().join("pools.id"),
        members: directory.path().join("members.id"),
        arc_share: directory.path().join("zfs-arc-share"),
        arc_parameter: directory.path().join("zfs_arc_max"),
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
        std::os::unix::fs::symlink(
            std::path::Path::new("../sys").join(disk),
            devices.join(numbers),
        )
        .expect("linked");
    }
    let target = |numbers: (u32, u32), device: bool| Target {
        pool: "data".to_owned(),
        member: 1,
        partition: atomos_image::gpt::Guid::from_bytes([7; 16]),
        serial: "S1".to_owned(),
        identification: super::serial::Identification::BySerial,
        // Reached by a link named for its serial, and by one named like
        // another device: what carries it is the device's, by its
        // numbers, whatever its path says.
        path: machine.dev.join("disk/by-id/usb-Stick_S1"),
        bytes: 64 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device,
        numbers,
        said: String::new(),
    };
    let carried = |numbers: (u32, u32), device: bool| {
        super::transport_of(&machine, &target(numbers, device), &devices).word()
    };
    assert_eq!(carried((8, 0), true), "external");
    assert_eq!(
        super::external(&machine, (true, (8, 0)), &devices),
        Some("its disk is removable")
    );
    assert_eq!(super::external(&machine, (false, (8, 0)), &devices), None);
    assert_eq!(carried((259, 0), true), "internal");
    assert_eq!(carried((8, 0), false), "internal");
    assert_eq!(
        carried((7, 7), true),
        "internal",
        "numbers the kernel has no name for"
    );
    // Listed external only for a pool whose configuration says so: any
    // other refused before anything is written, as the machine would
    // refuse the member.
    let target = || target((8, 0), true);
    let config = |external: &str| {
        atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            &format!(
                "pools:\n  - name: data\n    disks: 1\n    \
                 mirrored: false\n{external}    datasets:\n      - name: srv\n        \
                 path: /srv\n"
            ),
        )
        .expect("parses")
    };
    let refused =
        super::listed(&config(""), (&[target()], &machine, &devices), "gw").expect_err("refused");
    assert!(
        refused.to_string().ends_with(
            "usb-Stick_S1 is a disk anybody can take out, and the configuration of the pool data \
             keeps its members on the machine's own disks, as the machine would hold it to: \
             install it on a disk fixed in the machine, or say external: true of the pool"
        ),
        "{}",
        atomos_error::said(refused.as_ref())
    );
    let listed = super::listed(
        &config("    external: true\n"),
        (&[target()], &machine, &devices),
        "gw",
    )
    .expect("listed");
    assert!(listed.ends_with(" external\n"), "{listed}");
}

#[test]
fn an_installation_says_the_machine_its_id_and_each_pool_s_disk() {
    let target = |member: u32, bytes: u64| Target {
        pool: "data".to_owned(),
        member,
        partition: atomos_image::gpt::Guid::from_bytes([0; 16]),
        serial: format!("S{member}"),
        identification: super::serial::Identification::BySerial,
        path: std::path::PathBuf::from(format!("/dev/disk{member}")),
        bytes,
        sector: atomos_image::sector::Size::Bytes512,
        device: true,
        numbers: (8, 16 * member),
        said: String::new(),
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
    let targets = [target(1, 8 << 30), target(2, 3 << 29)];
    let entry = |number, named: Result<u16, &str>| super::Written {
        number,
        named: named.map_err(str::to_owned),
    };
    assert_eq!(
        super::installed(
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
        super::installed(
            "gw",
            "0123abcd\n",
            &targets,
            &Err("this machine was not started by UEFI".to_owned())
        ),
        expected
    );
}

#[test]
fn each_disk_of_its_own_is_given_a_boot_entry_first_and_with_no_load_options() {
    // Decision 0102: every disk of this machine's own installation named
    // first in its boot order, the first disk first, by an entry for the
    // systemd-boot at its fallback path that hands it nothing, by the
    // disk's path as the firmware names it where the kernel shows it.
    use atomos_image::boot_order::{self, VENDOR};
    use atomos_image::load_option::{FALLBACK, HardDrive, LoadOption, Node};

    use super::firmware::Firmware;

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
    let (first, sectors) = atomos_image::disk::place(&[], atomos_image::sector::Size::Bytes512).esp;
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
    let entries = |firmware: &Firmware, whose: &super::Destination| {
        super::entries_first(firmware, whose, disks, &devices)
    };
    let written = entries(
        &Firmware::Variables(efivars.clone()),
        &super::Destination::This,
    )
    .expect("written");
    let unnamed = format!(
        "the kernel shows no device at {} (No such file or directory (os error 2))",
        devices.join("254:16").display()
    );
    assert_eq!(
        written,
        vec![
            super::Written {
                number: 1,
                named: Ok(0)
            },
            super::Written {
                number: 2,
                named: Err(unnamed.clone())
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
    let again = entries(
        &Firmware::Variables(efivars.clone()),
        &super::Destination::This,
    );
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
        sector: atomos_image::sector::Size::Bytes512,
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
fn on(numbers: (u32, u32)) -> super::Target {
    super::Target {
        pool: "data".to_owned(),
        member: 1,
        partition: esp(0),
        serial: "S".to_owned(),
        identification: super::serial::Identification::BySerial,
        path: std::path::PathBuf::from("/dev/vda"),
        bytes: 1 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device: true,
        numbers,
        said: String::new(),
    }
}

#[test]
fn where_no_boot_entry_can_be_written_why_is_said_and_none_stays() {
    // Another's firmware, or one this machine cannot write, given none
    // and said; a boot order that is no list, the entry written before
    // it taken back, said.
    use atomos_image::boot_order::VENDOR;

    use super::firmware::Firmware;

    let directory = tempfile::tempdir().expect("a directory");
    let efivars = directory.path().join("efivars");
    std::fs::create_dir(&efivars).expect("made");
    let devices = directory.path().join("devices");
    let (layouts, targets) = ([layout(3)], [on((254, 16))]);
    let entries = |firmware: &Firmware, whose: &super::Destination| {
        super::entries_first(firmware, whose, (&layouts, &targets), &devices)
    };
    // Where none is written, why.
    for (firmware, whose, why) in [
        (
            Firmware::Absent,
            super::Destination::This,
            "this machine was not started by UEFI".to_owned(),
        ),
        (
            Firmware::Unmounted(efivars.clone()),
            super::Destination::This,
            format!(
                "this machine's firmware variables are not mounted at {}",
                efivars.display()
            ),
        ),
        (
            Firmware::Variables(efivars.clone()),
            super::Destination::Another("a disk is a file".to_owned()),
            "a disk is a file".to_owned(),
        ),
    ] {
        assert_eq!(entries(&firmware, &whose), Err(why));
    }
    // A boot order that is no list: the entry written before it taken
    // back, said.
    let mut order = 7u32.to_le_bytes().to_vec();
    order.extend([1, 0, 2]);
    std::fs::write(efivars.join(format!("BootOrder-{VENDOR}")), order).expect("written");
    let why = entries(
        &Firmware::Variables(efivars.clone()),
        &super::Destination::This,
    )
    .expect_err("no list");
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
        &super::Destination::This,
    )
    .expect_err("unreadable");
    assert!(
        why.starts_with("writing them failed (reading the firmware's variables in "),
        "{why}"
    );
    // And where taking back failed too, what did not go back.
    let error = anyhow::anyhow!("the variable is immutable");
    assert_eq!(
        super::not_written(&error, &["taking Boot0002 away again: busy".to_owned()]),
        "writing them failed (the variable is immutable), and taking back what was written \
         failed too (taking Boot0002 away again: busy)"
    );
}

#[test]
fn an_image_is_no_machine_to_install_and_is_said_so_before_anything_is_built() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    std::fs::write(
        at.join(atomos_config::project::FILE),
        "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    let image = at.join("image.qcow2");
    std::fs::write(&image, b"QFI\xfb\0\0\0\x03").expect("an image");
    let mut asked = crate::command_line::arguments::Command::Install {
        config: Some(image.clone()),
        settings: at.join("machine.yaml"),
        disks: Vec::new(),
        programs: Vec::new(),
        manual: None,
        desktop: None,
        cache: Some(at.join("cache")),
        keys: None,
        beside: None,
        for_another_machine: false,
        image: None,
        sector_size: None,
    };
    let refused =
        super::command(&asked, true, &atomos_output::Output::new(false)).expect_err("no machine");
    assert!(
        refused.to_string().ends_with(
            "is no machine of a project: an installation is of a \
             project's machine"
        ),
        "{}",
        atomos_error::said(refused.as_ref())
    );
    // A virtual machine of a project: its disk is the installer's to
    // write into a file, and nothing is built (decision 0141).
    std::fs::write(at.join("gw.atomos.yaml"), "target: vm\n").expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    let crate::command_line::arguments::Command::Install { config, .. } = &mut asked else {
        unreachable!("an installation asked");
    };
    *config = Some(at.join("gw.atomos.yaml"));
    let refused = atomos_error::said(
        super::command(&asked, true, &atomos_output::Output::new(false))
            .expect_err("a virtual machine")
            .as_ref(),
    );
    assert!(
        refused.contains("gw is a virtual machine, which is installed onto no disk")
            && refused.contains("atomos installer write gw.img")
            && refused.contains("nothing has been built or written"),
        "{refused}"
    );
    assert!(!at.join("gw.efi").exists(), "nothing built");
    // A machine of the test world alone, which nothing delivers
    // (decision 0277 §5): refused, nothing built.
    std::fs::write(at.join("gw.atomos.yaml"), "target: test_world\n").expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    let refused = atomos_error::said(
        super::command(&asked, true, &atomos_output::Output::new(false))
            .expect_err("a machine of the test world")
            .as_ref(),
    );
    assert!(
        refused.contains("gw is of the test world alone, and installed onto no disk")
            && refused.contains("nothing has been built or written"),
        "{refused}"
    );
    assert!(!at.join("gw.efi").exists(), "nothing built");
    // A machine whose vault its TPM opens, which only atomos Setup seals
    // there as it installs it (decision 0258, M8.24): refused, nothing
    // built -- it would stop at every start.
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "target: installation\nvault:\n  unlock: tpm\npools:\n  - name: data\n    disks: \
         1\n    mirrored: false\n    encrypted: true\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    let refused = atomos_error::said(
        super::command(&asked, true, &atomos_output::Output::new(false))
            .expect_err("a vault the TPM opens")
            .as_ref(),
    );
    assert!(
        refused.contains("gw's vault is opened by its TPM, and only atomos Setup seals it there")
            && refused.contains("stop at every start")
            && refused.contains("nothing has been built or written")
            && refused.contains("`unbuilt-tpm-staging`"),
        "{refused}"
    );
    assert!(!at.join("gw.efi").exists(), "nothing built");
    // Asked for another command, it says so.
    let other = crate::command_line::arguments::Command::Completions {
        shell: crate::command_line::arguments::ShellName::Bash,
    };
    assert!(super::command(&other, true, &atomos_output::Output::new(false)).is_err());
}

#[test]
fn a_disk_written_as_a_file_is_read_back_and_one_with_another_uki_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let uki = vec![0xAB; 4096];
    let layout = atomos_image::disk::Layout {
        sector: atomos_image::sector::Size::Bytes512,
        guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
        esp: atomos_image::gpt::Guid::from_bytes([2; 16]),
        uki: &uki,
        beside: &[],
        system: None,
        data: Vec::new(),
        whole: None,
    };
    let bytes = atomos_image::disk::lay_out(&layout)
        .expect("laid out")
        .bytes();
    let target = Target {
        pool: "data".to_owned(),
        member: 1,
        partition: atomos_image::gpt::Guid::from_bytes([3; 16]),
        serial: "S1".to_owned(),
        identification: super::serial::Identification::BySerial,
        path: directory.path().join("disk.raw"),
        bytes,
        sector: atomos_image::sector::Size::Bytes512,
        device: false,
        numbers: (0, 0),
        said: String::new(),
    };
    std::fs::write(&target.path, b"there before").expect("a disk");
    let admitted = crate::admission::admitted(&target.path, &super::WholeDiskExclusive, None)
        .expect("admitted");
    let output = atomos_output::Output::new(false);
    let laid = crate::device::Laid::disk(&layout).expect("laid out");
    let written =
        super::written(&target, admitted.disk, &laid, directory.path(), &output).expect("written");
    let again = written.try_clone().expect("a second descriptor");
    let targets = [target];
    // Read back through what was written, never by its name: a file put
    // at the name after is never read.
    moved(
        Name::path(&targets[0].path),
        Name::path(&directory.path().join("written.raw")),
        Existing::Refused,
    )
    .expect("moved");
    std::fs::write(&targets[0].path, b"put there after").expect("written");
    super::read_back(&targets, vec![written], &uki, "gw", &output).expect("the UKI built");
    let other =
        super::read_back(&targets, vec![again], b"another", "gw", &output).expect_err("another");
    assert!(
        other.to_string().contains("does not start what was built"),
        "{}",
        atomos_error::said(other.as_ref())
    );
}

#[test]
fn an_installation_beside_another_system_is_refused_before_its_build_where_its_disk_is_not_there() {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    std::fs::write(
        at.join(atomos_config::project::FILE),
        "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "users:\n  - name: nick\n    service: false\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(at).expect("its choices written");
    std::fs::write(at.join("gw.settings.yaml"), "hostname: gw\n").expect("settings");
    let asked = crate::command_line::arguments::Command::Install {
        config: Some(at.join("gw.atomos.yaml")),
        settings: at.join("gw.settings.yaml"),
        disks: Vec::new(),
        programs: Vec::new(),
        manual: None,
        desktop: None,
        cache: Some(at.join("cache")),
        keys: None,
        beside: Some(at.join("missing.raw")),
        for_another_machine: false,
        image: None,
        sector_size: None,
    };
    let refused =
        super::command(&asked, true, &atomos_output::Output::new(false)).expect_err("no disk");
    assert!(
        refused.to_string().contains("is not there"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

/// The files of the project a finished build is installed from, each by
/// its name, and its text.
const FINISHED: [(&str, &str); 5] = [
    (
        atomos_config::project::FILE,
        "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
         instances: one\n  - name: laptop\n    instances: one\n",
    ),
    (
        "gw.atomos.yaml",
        "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      \
         - name: srv\n        path: /srv\n",
    ),
    (
        "gw.settings.yaml",
        "hostname: gw\npools:\n  - pool: data\n    disks: [S1]\n",
    ),
    (
        "laptop.atomos.yaml",
        "users:\n  - name: nick\n    service: false\n",
    ),
    ("laptop.settings.yaml", "hostname: laptop\n"),
];

#[test]
fn a_finished_build_is_installed_as_it_was_built_and_nothing_is_built() {
    // Root's way: built beforehand by its owner, installed by --image,
    // onto a disk of its own and beside another system.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    for (file, text) in FINISHED {
        std::fs::write(at.join(file), text).expect("written");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    let image = vec![7; 3 * atomos_image::verity::BLOCK];
    let held = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
    let uki =
        crate::slot::tests::a_uki_of(atomos_image::uki::Section::Cmdline, &held.verity.cmdline());
    let system = [
        image.as_slice(),
        held.partition.as_slice(),
        b"MZ, systemd-boot".as_slice(),
    ];
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(64 << 30))
        .expect("a disk");
    let keys = at.join("keys");
    std::fs::create_dir_all(&keys).expect("made");
    let asked = |name: &str,
                 image: std::path::PathBuf,
                 (disks, beside): (Vec<String>, Option<std::path::PathBuf>)| {
        crate::command_line::arguments::Command::Install {
            config: Some(at.join(format!("{name}.atomos.yaml"))),
            settings: at.join(format!("{name}.settings.yaml")),
            disks,
            programs: Vec::new(),
            manual: None,
            desktop: None,
            cache: Some(at.join("cache")),
            keys: Some(keys.clone()),
            beside,
            for_another_machine: false,
            image: Some(image),
            sector_size: None,
        }
    };
    let output = atomos_output::Output::new(false);
    let installed = |name: &str, image, disks| {
        super::command(&asked(name, image, disks), true, &output)
            .map_err(|error| atomos_error::said(error.as_ref()))
    };
    let gw = super::finished::tests::a_build(
        at,
        ("gw", "gw"),
        (&uki, system),
        crate::slot::tests::RECORDED,
    );
    let onto = || (vec![format!("S1={}", disk.display())], None);
    // A build whose record says nothing of what it needs of a machine:
    // refused before the disk is written.
    let record = gw.with_extension("manifest.json");
    let kept = std::fs::read_to_string(&record).expect("the record");
    let mut without: serde_json::Value = serde_json::from_str(&kept).expect("JSON");
    if let Some(fields) = without.as_object_mut() {
        fields.remove("requirements");
    }
    std::fs::write(&record, without.to_string()).expect("written");
    let why = installed("gw", gw.clone(), onto()).expect_err("no requirements");
    assert!(
        why.contains("says nothing of what the image needs"),
        "{why}"
    );
    std::fs::write(&record, kept).expect("restored");
    installed("gw", gw, onto()).expect("installed onto its disk");
    assert_eq!(atomos_image::read::image(&disk).expect("read").uki, uki);
    let beside = at.join("beside.raw");
    super::beside::tests::a_disk_beside_another_system(&beside, &[], "Basic data partition");
    let laptop = super::finished::tests::a_build(
        at,
        ("laptop", "laptop"),
        (&uki, system),
        crate::slot::tests::RECORDED,
    );
    installed("laptop", laptop, (Vec::new(), Some(beside))).expect("installed beside");
}

/// What tells whether anything was written to the file at `path`: its
/// length, the blocks it has on its file system, when it was last
/// written, and its first four kibibytes -- a sparse disk of many
/// gibibytes, which an installation that wrote anything to it would
/// change.
fn written_state(path: &std::path::Path) -> (u64, u64, i64, i64, Vec<u8>) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(path).expect("there");
    let mut start = vec![0; 4096];
    std::io::Read::read_exact(&mut std::fs::File::open(path).expect("opened"), &mut start)
        .expect("read");
    (
        metadata.len(),
        metadata.blocks(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        start,
    )
}

/// The project of the gateway `gw` in `at`, its pool `data` on two
/// disks, S1 and S2, and a finished build of it: the build's UKI, and
/// where it is.
fn a_pool_of_two(at: &std::path::Path) -> (std::path::PathBuf, Vec<u8>) {
    for (file, text) in FINISHED {
        std::fs::write(at.join(file), text).expect("written");
    }
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "pools:\n  - name: data\n    disks: 2\n    mirrored: true\n    datasets:\n      - \
         name: srv\n        path: /srv\n",
    )
    .expect("written");
    std::fs::write(
        at.join("gw.settings.yaml"),
        "hostname: gw\npools:\n  - pool: data\n    disks: [S1, S2]\n",
    )
    .expect("written");
    atomos_config::recommended::write(at).expect("its choices written");
    let image = vec![7; 3 * atomos_image::verity::BLOCK];
    let held = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
    let uki =
        crate::slot::tests::a_uki_of(atomos_image::uki::Section::Cmdline, &held.verity.cmdline());
    let system = [
        image.as_slice(),
        held.partition.as_slice(),
        b"MZ, systemd-boot".as_slice(),
    ];
    let gw = super::finished::tests::a_build(
        at,
        ("gw", "gw"),
        (&uki, system),
        crate::slot::tests::RECORDED,
    );
    std::fs::create_dir_all(at.join("keys")).expect("made");
    (gw, uki)
}

/// `atomos install` of the finished build `gw` of [`a_pool_of_two`] in
/// `at` onto `first` and `second`, as root installs one: without
/// asking, as under `--yes`.
fn installed_onto_two(
    at: &std::path::Path,
    gw: &std::path::Path,
    [first, second]: [&std::path::Path; 2],
) -> Result<(), String> {
    let asked = crate::command_line::arguments::Command::Install {
        config: Some(at.join("gw.atomos.yaml")),
        settings: at.join("gw.settings.yaml"),
        disks: vec![
            format!("S1={}", first.display()),
            format!("S2={}", second.display()),
        ],
        programs: Vec::new(),
        manual: None,
        desktop: None,
        cache: Some(at.join("cache")),
        keys: Some(at.join("keys")),
        beside: None,
        for_another_machine: false,
        image: Some(gw.to_path_buf()),
        sector_size: None,
    };
    super::command(&asked, true, &atomos_output::Output::new(false))
        .map_err(|error| atomos_error::said(error.as_ref()))
}

/// A disk of this machine that no source shows a serial of -- a loop
/// device's, a software RAID's -- which admission refuses to anyone but
/// root: a disk that shows its own serial is refused for it before
/// root is asked (`install::serial`). A machine with none fails the
/// test, saying so.
fn a_disk_no_serial_shows() -> std::path::PathBuf {
    let unidentified = |disk: &std::path::Path| {
        crate::admission::Found::at(disk).is_ok_and(|found| {
            super::serial::identified(
                "S2",
                &found,
                &super::serial::Sources::this(),
                super::serial::Reader::Nobody,
            )
            .is_ok_and(|identification| {
                identification == super::serial::Identification::Unidentified { shown: Vec::new() }
            })
        })
    };
    crate::admission::tests::disks_of_this_machine()
        .find(|disk| unidentified(disk))
        .expect(
            "a disk of this machine that shows no serial, which the refusal of root is \
             shown on: a loop device does (losetup), and this machine has none",
        )
}

#[test]
fn a_refusal_of_any_disk_comes_before_any_is_written_and_a_mended_one_is_written() {
    // State transition (decision 0133: every check before the first
    // byte; draft 0285's CLI-055: what would stop a command is checked
    // before its first step): the disks of a pool of two admitted
    // before either is written. The second refused -- by each refusal
    // of the admission's partition -- leaves the first as it was,
    // byte for byte, and the refusal names the second disk and its
    // pool; the second mended, both are written and read back.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (gw, uki) = a_pool_of_two(at);
    let a_disk = |path: &std::path::Path| {
        std::fs::File::create(path)
            .and_then(|file| {
                file.set_len(64 << 30)?;
                std::os::unix::fs::FileExt::write_all_at(&file, b"there before", 0)
            })
            .expect("a disk");
    };
    let first = at.join("first.raw");
    a_disk(&first);
    let installed = |second: &std::path::Path| installed_onto_two(at, &gw, [&first, second]);
    let before = written_state(&first);
    let second = at.join("second.raw");
    let empty = at.join("empty.raw");
    std::fs::write(&empty, b"").expect("written");
    let fifo = at.join("fifo");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &fifo,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a FIFO");
    let mut refusals = vec![
        (second.clone(), format!("{} is not there", second.display())),
        (
            empty.clone(),
            format!("{} is an empty file", empty.display()),
        ),
        (
            fifo.clone(),
            format!("{} is neither a disk nor a file", fifo.display()),
        ),
        (
            at.to_path_buf(),
            format!("{} is neither a disk nor a file", at.display()),
        ),
    ];
    // Root writes any file and any disk: only where this is not root, a
    // file of a disk's size this user may only read -- admitted to be
    // written, not to be read -- and a disk of this machine, refused
    // with root asked first. The disk is one no source shows a serial
    // of, a loop device's: a disk that shows its own is refused for
    // its serial before root is asked (install::serial).
    if !atomos_syscall::process::geteuid().is_root() {
        let fixed = at.join("fixed.raw");
        a_disk(&fixed);
        atomos_testkit::mode::set(&fixed, 0o444).expect("read-only");
        refusals.push((fixed.clone(), format!("cannot write {}", fixed.display())));
        let disk = a_disk_no_serial_shows();
        refusals.push((
            disk.clone(),
            format!("writing onto {} needs root", disk.display()),
        ));
    }
    for (second, refusal) in refusals {
        let why = installed(&second).expect_err("refused");
        assert!(
            why.starts_with(&format!("the disk S2 of the pool data: {refusal}"))
                && why.contains("nothing has been written"),
            "{why}"
        );
        assert_eq!(
            written_state(&first),
            before,
            "{} was written",
            first.display()
        );
    }
    // One disk named for both members, by its name or by another name of
    // it -- a hard link: written twice, the second would be written over
    // the first.
    let hard = at.join("hard.raw");
    std::fs::hard_link(&first, &hard).expect("a hard link");
    for second in [&first, &hard] {
        let why = installed(second).expect_err("named twice");
        assert!(
            why.starts_with(&format!(
                "{} is the disk {} is, named for both S1 and S2: a disk is one member of one \
                 pool",
                second.display(),
                first.display()
            )),
            "{why}"
        );
        assert_eq!(
            written_state(&first),
            before,
            "{} was written",
            first.display()
        );
    }
    // Mended: both written, and each holds what was built.
    a_disk(&second);
    installed(&second).expect("installed onto both disks");
    for disk in [&first, &second] {
        assert_eq!(atomos_image::read::image(disk).expect("read").uki, uki);
    }
}

#[test]
fn a_disk_named_for_a_serial_it_does_not_carry_is_refused_before_anything_is_written() {
    // archreview-r19 R19-7, at the admission of every disk (R12-2), by
    // the coordinator's rule (2026-12-24). Partition over the disk:
    // found by its serial's link; named and a link names it so; a file
    // no source shows a serial of, under either reader; a file a link
    // shows another serial of -- said to a person, refused under --yes,
    // where nobody reads it (a device the kernel shows another serial
    // of has a test of its own). The oracle is the
    // rule: the identification, the refusal's text, and the bytes of
    // both files, unchanged.
    use super::serial::{Identification, Reader, Sources};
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
    let named = |pairs: &[(&str, &std::path::Path)]| {
        named_disks(
            &pairs
                .iter()
                .map(|(serial, path)| format!("{serial}={}", path.display()))
                .collect::<Vec<_>>(),
        )
        .expect("named")
    };
    let admitted = |named: &std::collections::BTreeMap<String, std::path::PathBuf>, reader| {
        super::disks_of(&settings, named, None, (&sources, reader))
    };
    let identified = |named: &std::collections::BTreeMap<String, std::path::PathBuf>, reader| {
        let (targets, _) = admitted(named, reader).expect("admitted");
        targets
            .iter()
            .map(|target| (target.path.clone(), target.identification.clone()))
            .collect::<Vec<_>>()
    };
    let none = || Identification::Unidentified { shown: Vec::new() };
    // DISK-A found by its link, or named where a link names it so;
    // DISK-B a file nothing shows a serial of, installed as it was
    // named under either reader.
    let expected = vec![
        (first.clone(), Identification::BySerial),
        (second.clone(), none()),
    ];
    for reader in [Reader::Person, Reader::Nobody] {
        assert_eq!(identified(&named(&[("DISK-B", &second)]), reader), expected);
        assert_eq!(
            identified(&named(&[("DISK-A", &first), ("DISK-B", &second)]), reader),
            expected
        );
    }
    // Files swapped: the kernel shows no serial of either, and the
    // link to the first names DISK-A. To a person, said with it;
    // under --yes, refused, as nobody reads it.
    let swapped = named(&[("DISK-A", &second), ("DISK-B", &first)]);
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
    let Err(unread) = admitted(&swapped, Reader::Nobody) else {
        panic!("the swapped disks were admitted under --yes");
    };
    assert_eq!(
        atomos_error::said(unread.as_ref()),
        format!(
            "the disk DISK-B of the pool data: {} is not shown to be the disk whose serial is \
             DISK-B -- udev names it virtio-DISK-A in {} -- and under --yes nobody reads that \
             before it is written over, so nothing has been written: name the disk whose \
             serial is DISK-B, confirm this one by the machine's name without --yes, or name \
             it in the settings by its own serial",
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
    // R19-7's partition of a device: the kernel shows DISK-A of it as
    // its own, and it is named DISK-B -- the swap a typo makes. The
    // oracle: refused, naming the path and both serials, before its
    // admission asks for root; the file admitted beside it as it was.
    // Every machine the tests run on has a block device the kernel
    // names.
    use super::serial::{Reader, Sources};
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
    let device = crate::admission::tests::a_disk_of_this_machine()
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
    let swapped = named_disks(&[
        format!("DISK-A={}", second.display()),
        format!("DISK-B={}", device.display()),
    ])
    .expect("named");
    let Err(refused) = super::disks_of(&settings, &swapped, None, (&sources, Reader::Person))
    else {
        panic!("the swapped disk was admitted");
    };
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        format!(
            "the disk DISK-B of the pool data: {} is not the disk whose serial is DISK-B: \
             the kernel shows the serial DISK-A -- and nothing has been written: name the \
             disk whose serial is DISK-B, or name this one in the settings by its own \
             serial",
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
fn a_disk_no_serial_identifies_is_said_so_where_it_is_confirmed_and_reported() {
    // R19-7 and the coordinator's rule: the confirmation says plainly
    // that no serial identifies a disk installed as `--disk` names it,
    // with every serial shown of it; a disk its serial identifies is
    // said as before. The oracle is the specification's wording.
    use super::serial::Identification;
    let target = |member: u32, identification| Target {
        pool: "data".to_owned(),
        member,
        partition: atomos_image::gpt::Guid::from_bytes([0; 16]),
        serial: format!("S{member}"),
        identification,
        path: std::path::PathBuf::from(format!("/dev/vd{member}")),
        bytes: 1 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device: true,
        numbers: (254, 16 * member),
        said: format!("vd{member}: 1.0 GiB, not removable"),
    };
    let targets = [
        target(1, Identification::BySerial),
        target(2, Identification::Unidentified { shown: Vec::new() }),
        target(
            3,
            Identification::Unidentified {
                shown: vec![
                    "its USB bridge shows the serial B".to_owned(),
                    "udev names it ata-M_X in /dev/disk/by-id".to_owned(),
                ],
            },
        ),
    ];
    assert_eq!(
        super::overwritten("box", &targets),
        "Everything on /dev/vd1 (vd1: 1.0 GiB, not removable), the disk S1 of the pool data; \
         /dev/vd2 (vd2: 1.0 GiB, not removable), the disk S2 of the pool data; /dev/vd3 (vd3: \
         1.0 GiB, not removable), the disk S3 of the pool data will be overwritten to install \
         box. No serial identifies /dev/vd2: it is the disk S2 only as --disk names it. No \
         serial identifies /dev/vd3 as the disk S3: it is that disk only as --disk names it, \
         and its USB bridge shows the serial B; udev names it ata-M_X in /dev/disk/by-id."
    );
    let mut expected = atomos_output::Summary::new("Installed");
    expected
        .row(["Machine", "box"])
        .row(["Machine ID", "0123abcd"])
        .row(["Pool data", "/dev/vd1 (S1), 1.0 GiB"]);
    for member in [2, 3] {
        expected.row([
            "Pool data".to_owned(),
            format!(
                "/dev/vd{member} (S{member}, named by --disk: no serial identifies it), 1.0 GiB"
            ),
        ]);
    }
    expected.row([
        "Boot entries",
        "none written -- another machine's: the firmware starts each disk by its fallback \
         path, EFI/BOOT/BOOTX64.EFI",
    ]);
    assert_eq!(
        super::installed(
            "box",
            "0123abcd\n",
            &targets,
            &Err("another machine's".to_owned())
        ),
        expected
    );
}

#[test]
fn a_disk_is_named_by_its_serial_and_its_path_and_once() {
    let named = named_disks(&["S1=/tmp/a".to_owned(), "S2=/dev/sdb".to_owned()]).expect("named");
    assert_eq!(named["S1"], std::path::PathBuf::from("/tmp/a"));
    for wrong in ["S1", "=/tmp/a", "S1="] {
        assert!(named_disks(&[wrong.to_owned()]).is_err(), "{wrong}");
    }
    let twice = named_disks(&["S1=/a".to_owned(), "S1=/b".to_owned()]).expect_err("twice");
    assert!(
        twice.to_string().contains("twice"),
        "{}",
        atomos_error::said(twice.as_ref())
    );
}

#[test]
fn a_disk_is_found_by_its_serial_as_the_one_whole_disk_named_so() {
    // Partition of the names in the directory of the devices by what
    // they are: one whole disk, a partition of it, two names of one
    // disk, two disks of one serial, a name whose device is gone, none,
    // and no directory at all. Oracle: the disk is the one whole disk
    // whose name ends in the serial; anything else is said, with --disk
    // as the way to name it.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (by_id, devices) = (at.join("by-id"), at.join("sys"));
    std::fs::create_dir_all(&by_id).expect("made");
    let sources = super::serial::Sources {
        by_id: &by_id,
        devices: &devices,
    };
    let found = |serial: &str| super::serial::found(serial, &sources);
    let disk = |name: &str| {
        let path = at.join(name);
        std::fs::write(&path, b"a disk").expect("written");
        path.canonicalize().expect("there")
    };
    let named = |name: &str, to: &std::path::Path| {
        std::os::unix::fs::symlink(to, by_id.join(name)).expect("a link");
    };
    let first = disk("sda");
    named("ata-Disk_S1", &first);
    named("ata-Disk_S1-part1", &disk("sda1"));
    let second = disk("nvme0n1");
    named("nvme-Fast_S3", &second);
    named("nvme-Fast_S3_1", &second);
    named("nvme-eui.S3", &second);
    named("wwn-Fast_S3", &second);
    let (one, other) = (disk("sdb"), disk("sdc"));
    named("scsi-One_S4", &one);
    named("scsi-Two_S4", &other);
    named("ata-Gone_S5", &at.join("gone"));
    assert_eq!(found("S1").expect("one"), first);
    assert_eq!(found("S3").expect("one by two names"), second);
    let two = atomos_error::said(found("S4").expect_err("two").as_ref());
    assert_eq!(
        two,
        format!(
            "2 disks have the serial S4: {}, {}",
            one.display(),
            other.display()
        )
    );
    for serial in ["S5", "S6"] {
        let none = atomos_error::said(found(serial).expect_err("none").as_ref());
        assert_eq!(
            none,
            format!(
                "no disk attached has the serial {serial}: name it with --disk \
                 {serial}=<path>"
            )
        );
    }
    let unread = atomos_error::said(
        super::serial::found(
            "S1",
            &super::serial::Sources {
                by_id: &at.join("missing"),
                devices: &devices,
            },
        )
        .expect_err("no directory")
        .as_ref(),
    );
    assert!(
        unread.starts_with(&format!(
            "{} cannot be read, so no disk is found by its serial: name it with --disk \
             S1=<path>",
            at.join("missing").display()
        )),
        "{unread}"
    );
}

#[test]
fn the_disks_of_an_installation_are_its_pools_found_by_their_serials() {
    // Partition of the settings: no pool on a disk, refused -- an
    // installation is its disks -- and a pool's disk not named by
    // --disk, found by its serial and admitted as what it is: here a
    // file of a disk's size, its member and pool said with it.
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (by_id, devices) = (at.join("by-id"), at.join("sys"));
    std::fs::create_dir_all(&by_id).expect("made");
    let sources = super::serial::Sources {
        by_id: &by_id,
        devices: &devices,
    };
    let reader = super::serial::Reader::Nobody;
    let none = atomos_settings::Settings::read("hostname: gw\n").expect("settings");
    let refused = atomos_error::said(
        super::disks_of(&none, &BTreeMap::new(), None, (&sources, reader))
            .map(drop)
            .expect_err("no pool")
            .as_ref(),
    );
    assert_eq!(
        refused,
        "the settings put no pool on a disk: an installation is its disks, each a pool's"
    );
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(64 << 30))
        .expect("a disk");
    std::os::unix::fs::symlink(&disk, by_id.join("ata-Disk_S1")).expect("a link");
    let pooled =
        atomos_settings::Settings::read("hostname: gw\npools:\n  - pool: data\n    disks: [S1]\n")
            .expect("settings");
    let (targets, disks) =
        super::disks_of(&pooled, &BTreeMap::new(), None, (&sources, reader)).expect("found");
    assert_eq!((targets.len(), disks.len()), (1, 1));
    let target = &targets[0];
    assert_eq!(
        (
            target.pool.as_str(),
            target.member,
            target.serial.as_str(),
            target.path.clone(),
            target.bytes,
            target.device,
            target.identification.clone()
        ),
        (
            "data",
            1,
            "S1",
            disk.canonicalize().expect("there"),
            64 << 30,
            false,
            super::serial::Identification::BySerial
        )
    );
}

/// `atomos install` of the machine `config` names, bound by `settings`,
/// from the finished build `image` where one is given -- with nothing
/// else said, and under the cache `cache`.
fn an_installation(
    config: std::path::PathBuf,
    settings: std::path::PathBuf,
    cache: std::path::PathBuf,
    image: Option<std::path::PathBuf>,
) -> crate::command_line::arguments::Command {
    crate::command_line::arguments::Command::Install {
        config: Some(config),
        settings,
        disks: Vec::new(),
        programs: Vec::new(),
        manual: None,
        desktop: None,
        cache: Some(cache),
        keys: None,
        beside: None,
        for_another_machine: false,
        image,
        sector_size: None,
    }
}

#[test]
fn an_installation_is_of_one_machine_and_of_its_finished_build_as_recorded() {
    // Partition of what it is given: a project of two machines, refused
    // as more than one -- a disk is one machine's -- and one machine's
    // finished build whose record is not beside it, refused before
    // anything is written: a finished build is installed only as its
    // record names it (decision 0067's record, read as it is held).
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    for (file, text) in FINISHED {
        std::fs::write(at.join(file), text).expect("written");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    let output = atomos_output::Output::new(false);
    let both = an_installation(
        at.join(atomos_config::project::FILE),
        at.join("gw.settings.yaml"),
        at.join("cache"),
        None,
    );
    let refused = atomos_error::said(
        super::command(&both, true, &output)
            .expect_err("two machines")
            .as_ref(),
    );
    assert_eq!(
        refused,
        "an installation is of one machine, and this names 2: name the machine"
    );
    let uki = at.join("gw.efi");
    let unrecorded = an_installation(
        at.join("gw.atomos.yaml"),
        at.join("gw.settings.yaml"),
        at.join("cache"),
        Some(uki.clone()),
    );
    let refused = atomos_error::said(
        super::command(&unrecorded, true, &output)
            .expect_err("no record")
            .as_ref(),
    );
    assert!(
        refused.starts_with(&format!(
            "reading {}, the record its build wrote beside {}: a finished build is installed \
             only as its record names it",
            at.join("gw.manifest.json").display(),
            uki.display()
        )),
        "{refused}"
    );
}

#[test]
fn a_disk_too_small_for_its_layout_is_said_by_its_path_its_serial_and_its_pool() {
    // Boundary below the least a boot disk is (decision 0061): a gibibyte
    // holds no ESP and two slots. Oracle: the refusal names the disk as
    // the settings and the command name it, before anything is written.
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      - \
         name: srv\n        path: /srv\n",
    )
    .expect("parses");
    let small = Target {
        pool: "data".to_owned(),
        member: 1,
        partition: atomos_image::gpt::Guid::from_bytes([3; 16]),
        serial: "S1".to_owned(),
        identification: super::serial::Identification::BySerial,
        path: std::path::PathBuf::from("/srv/images/small.raw"),
        bytes: 1 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device: false,
        numbers: (0, 0),
        said: String::new(),
    };
    let refused = laid_out(&config, (b"a uki", &[]), None, &[small], "gw")
        .map(drop)
        .expect_err("too small");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with("/srv/images/small.raw (S1, of the pool data): "),
        "{said}"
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
        pool: "data".to_owned(),
        member: 1,
        partition: atomos_image::gpt::Guid::from_bytes([3; 16]),
        serial: "S1".to_owned(),
        identification: super::serial::Identification::BySerial,
        path: path.clone(),
        bytes: 7,
        sector: atomos_image::sector::Size::Bytes512,
        device: false,
        numbers: (0, 0),
        said: String::new(),
    };
    let file = std::fs::File::open(&path).expect("opened");
    let refused = super::read_back(
        &[target],
        vec![file],
        b"a uki",
        "gw",
        &atomos_output::Output::new(false),
    )
    .expect_err("no disk");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with(&format!("reading {} back: ", path.display())),
        "{said}"
    );
}

#[test]
fn every_disk_to_be_written_over_is_said_by_name_when_it_is_confirmed() {
    // Q-139: before a disk is written over, every one is said -- where
    // it is, what it is as a person recognises it, its serial and its
    // pool -- and the machine's name is what confirms it. Asked of a
    // person alone: with nobody there, the question is refused as it
    // was put, and --yes named as the way to confirm it in advance.
    if atomos_tui::attended() {
        return;
    }
    let disk = |path: &str, serial: &str, member: u32| Target {
        pool: "data".to_owned(),
        member,
        partition: atomos_image::gpt::Guid::from_bytes([3; 16]),
        serial: serial.to_owned(),
        identification: super::serial::Identification::BySerial,
        path: std::path::PathBuf::from(path),
        bytes: 64 << 30,
        sector: atomos_image::sector::Size::Bytes512,
        device: true,
        numbers: (8, 0),
        said: format!("{serial}: a test's, 64.0 GiB, removable"),
    };
    let refused = super::confirmed(
        "gw",
        &[disk("/dev/sdx", "S1", 1), disk("/dev/sdy", "S2", 2)],
        &atomos_output::Output::new(false),
    )
    .expect_err("nobody there");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        "Everything on /dev/sdx (S1: a test's, 64.0 GiB, removable), the disk S1 of the pool \
         data; /dev/sdy (S2: a test's, 64.0 GiB, removable), the disk S2 of the pool data \
         will be overwritten to install gw. has to be confirmed by a person, and there is no \
         terminal to ask one on: --yes confirms it in advance"
    );
}

#[test]
fn a_machine_id_is_as_machine_id_5_writes_one() {
    let id = fresh_machine_id().expect("an ID");
    let digits = id.trim_end();
    assert_eq!(digits.len(), 32);
    assert!(id.ends_with('\n'));
    assert!(
        digits
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    assert_eq!(&digits[12..13], "4", "a version 4 UUID's");
    assert_ne!(fresh_machine_id().expect("another"), id);
}

#[test]
fn an_image_of_its_own_is_made_anew_and_never_through_a_link_someone_left() {
    // Root writes it on its way onto a device: a link at its name to a
    // file of somebody's is taken away, and the file left as it was.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-install-raw-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let theirs = at.join("theirs");
    std::fs::write(&theirs, b"not to be written over").expect("written");
    let image = at.join("install-S1.raw");
    std::os::unix::fs::symlink(&theirs, &image).expect("a link");
    let uki = vec![0xAB; 4096];
    let layout = atomos_image::disk::Layout {
        sector: atomos_image::sector::Size::Bytes512,
        guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
        esp: atomos_image::gpt::Guid::from_bytes([2; 16]),
        uki: &uki,
        beside: &[],
        system: None,
        data: Vec::new(),
        whole: None,
    };
    let laid = crate::device::Laid::disk(&layout).expect("laid out");
    let bytes = laid.bytes();
    raw_at(&image, &laid).expect("written");
    assert_eq!(
        std::fs::read(&theirs).expect("theirs"),
        b"not to be written over"
    );
    let written = std::fs::symlink_metadata(&image).expect("there");
    assert!(written.is_file(), "a file of its own, not the link");
    assert_eq!(written.len(), bytes);
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&written.permissions()) & 0o777,
        0o600
    );
    // At a name nothing is at, made; at a directory, refused; somewhere
    // nothing can be made, said.
    raw_at(&at.join("install-S2.raw"), &laid).expect("made");
    std::fs::create_dir(at.join("install-S3.raw")).expect("a directory");
    let directory = raw_at(&at.join("install-S3.raw"), &laid).expect_err("a directory");
    assert!(
        atomos_error::said(directory.as_ref()).starts_with("removing "),
        "{}",
        atomos_error::said(directory.as_ref())
    );
    let nowhere = raw_at(&at.join("gone/disk.raw"), &laid).expect_err("no directory");
    assert!(
        atomos_error::said(nowhere.as_ref()).starts_with("cannot write "),
        "{}",
        atomos_error::said(nowhere.as_ref())
    );
}

/// The settings of the gateway `gw`: its private network on a bond of
/// two sockets, its uplink on a socket of its own named by its slot.
fn wired() -> atomos_settings::Settings {
    atomos_settings::Settings::read(
        "hostname: gw\nbonds:\n  - name: trunk\n    sockets: [a4:bb:6d:00:1f:02, \
         a4:bb:6d:00:1f:03]\nnetworks:\n  - network: private\n    socket: trunk\n    \
         tagged: false\n  - network: guests\n    socket: trunk\n    tagged: true\n  - \
         network: uplink\n    socket: pci-0000:04:00.0\n    tagged: false\n",
    )
    .expect("settings")
}

/// A machine's root at `root` with the network interfaces `interfaces`:
/// each its name, its hardware address and the PCI slot of its device.
fn a_root_with(root: &std::path::Path, interfaces: &[(&str, &str, &str)]) {
    for (name, address, slot) in interfaces {
        let at = root.join("sys/class/net").join(name);
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("address"), format!("{address}\n")).expect("written");
        let device = root.join("sys/devices/pci0000:00").join(slot);
        std::fs::create_dir_all(&device).expect("made");
        std::os::unix::fs::symlink(&device, at.join("device")).expect("a link");
    }
    // An interface of no device, as the loopback is.
    let lo = root.join("sys/class/net/lo");
    std::fs::create_dir_all(&lo).expect("made");
    std::fs::write(lo.join("address"), "00:00:00:00:00:00\n").expect("written");
}

#[test]
fn a_selection_that_is_not_this_machine_s_is_said_not_detected_with_what_to_check() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let settings = wired();
    // A bond's sockets each, then a socket of its own, each once.
    assert_eq!(
        super::sockets_named(&settings),
        ["a4:bb:6d:00:1f:02", "a4:bb:6d:00:1f:03", "pci-0000:04:00.0"]
    );
    // On the machine itself, every socket there, its disks fixed in it:
    // nothing to say.
    a_root_with(
        root,
        &[
            ("enp3s0f0", "a4:bb:6d:00:1f:02", "0000:03:00.0"),
            ("enp3s0f1", "a4:bb:6d:00:1f:03", "0000:03:00.1"),
            ("enp4s0", "02:00:00:00:00:04", "0000:04:00.0"),
        ],
    );
    assert_eq!(
        super::sockets_here(root),
        [
            "00:00:00:00:00:00",
            "02:00:00:00:00:04",
            "a4:bb:6d:00:1f:02",
            "a4:bb:6d:00:1f:03",
            "pci-0000:03:00.0",
            "pci-0000:03:00.1",
            "pci-0000:04:00.0",
        ]
        .map(str::to_owned)
        .into()
    );
    assert!(super::selection_not_detected(&settings, &super::Destination::This, root).is_none());
    // For another machine: said, with why and what to check there.
    let another = super::Destination::Another("a disk is a file".to_owned());
    let warning =
        super::selection_not_detected(&settings, &another, root).expect("said for another");
    assert_eq!(warning.entry.id, "hardware-selection-not-detected");
    assert_eq!(
        warning.text,
        "the hardware selection -- which socket each network is on, which disk each pool is \
         -- is gw's, as its settings name it, and was NOT DETECTED on the machine installing \
         it: the disks are for another machine: a disk is a file. Before the disks go into \
         gw and it first starts, check on gw that each socket the settings name -- \
         a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03, pci-0000:04:00.0 -- is there and that each \
         pool's disk is the one its serial names: a network bound to a socket the machine \
         does not have does not come up. `atomos doctor` on gw says whether it carries the \
         image; installed on gw itself, the selection is detected"
    );
    // On a machine without them -- the build PC -- said, naming those
    // not there, even for disks fixed in it.
    let elsewhere = directory.path().join("build-pc");
    a_root_with(&elsewhere, &[("eno1", "02:00:00:00:00:09", "0000:00:1f.6")]);
    let warning = super::selection_not_detected(&settings, &another, &elsewhere)
        .expect("said on the build PC");
    assert!(
        warning.text.contains(
            "the disks are for another machine: a disk is a file; and the sockets \
             a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03, pci-0000:04:00.0 are not on this machine"
        ),
        "{}",
        warning.text
    );
    assert!(
        super::selection_not_detected(&settings, &super::Destination::This, &elsewhere)
            .expect("said")
            .text
            .contains("NOT DETECTED on the machine installing it: the sockets"),
    );
    // Settings that bind no network: said for another machine, nothing
    // to check of sockets; nothing on the machine itself.
    let unwired = atomos_settings::Settings::read("hostname: box\n").expect("settings");
    let warning =
        super::selection_not_detected(&unwired, &another, &elsewhere).expect("said for another");
    assert!(
        warning
            .text
            .contains("check on box that each pool's disk is the one its serial names"),
        "{}",
        warning.text
    );
    assert!(
        super::selection_not_detected(&unwired, &super::Destination::This, &elsewhere).is_none()
    );
    // Said where it is, and only there.
    let output = atomos_output::Output::new(false);
    assert!(super::selection_said(&output, &settings, &another, root));
    assert!(!super::selection_said(
        &output,
        &settings,
        &super::Destination::This,
        root
    ));
    // A machine's root that has no interfaces to read, and an interface
    // whose address cannot be read.
    assert!(super::sockets_here(&directory.path().join("nothing")).is_empty());
    let unread = directory.path().join("unread");
    std::fs::create_dir_all(unread.join("sys/class/net/wwan0")).expect("made");
    assert!(super::sockets_here(&unread).is_empty());
}
