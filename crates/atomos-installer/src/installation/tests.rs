// SPDX-License-Identifier: Apache-2.0

//! The one installation, each hold against what its decision says of it,
//! and the whole of it onto a disk that is a file.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_hardware::asked::{Above, Asked};
use atomos_hardware::capability::Capability;
use atomos_hardware::cpuid::Processor;
use atomos_hardware::fitness::Running;
use atomos_hardware::judged::Acknowledged;
use atomos_hardware::requirements::Level;
use atomos_settings::Naming;

use super::{
    Admitted, Disks, FrontEnd, Here, Image, Installed, Needs, Settings, admitted, hardware_held,
    installed,
};
use crate::attached::Records;
use crate::declared::{Declared, Pool};
use crate::error::Error;
use crate::install::{Destination, Target, Unwritten};

/// A file at `at` holding `contents`, its directories made.
fn put(at: &Path, contents: &[u8]) {
    std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
    std::fs::write(at, contents).expect("written");
}

/// A UKI of the version [`system`] lays whose command line is `line`, by
/// the one maker of a test's UKIs: one systemd-boot makes an entry of, as
/// the disk's reader asks.
fn uki(line: &str) -> Vec<u8> {
    atomos_testkit::uki::of_version(VERSION, line)
}

/// A machine's kernel as it says the machine's hardware, under `root`:
/// `blocks` of memory of 128 MiB, `cores` processors, a TPM 2.0, UEFI
/// enforcing Secure Boot, and one disk of 64 GiB.
fn a_machine(root: &Path, blocks: u32, cores: u32) {
    let at = |path: &str| root.join(path);
    let online = if cores == 1 {
        "0\n".to_owned()
    } else {
        format!("0-{}\n", cores - 1)
    };
    put(&at("sys/devices/system/cpu/online"), online.as_bytes());
    put(
        &at("sys/devices/system/memory/block_size_bytes"),
        b"8000000\n",
    );
    for block in 0..blocks {
        put(
            &at(&format!("sys/devices/system/memory/memory{block}/online")),
            b"1\n",
        );
    }
    put(&at("sys/class/tpm/tpm0/tpm_version_major"), b"2\n");
    for (variable, data) in [("SecureBoot", 1), ("SetupMode", 0)] {
        put(
            &at(&format!(
                "sys/firmware/efi/efivars/{variable}-8be4df61-93ca-11d2-aa0d-00e098032b8c"
            )),
            &[6, 0, 0, 0, data],
        );
    }
    put(&at("sys/block/vda/device/vendor"), b"0x1af4\n");
    put(&at("sys/block/vda/size"), b"134217728\n");
    put(&at("sys/block/vda/removable"), b"0\n");
    atomos_testkit::disks::plain_queue(root, "sys/block/vda");
}

/// What every machine's processor answers here.
fn processor() -> Processor {
    Processor {
        capabilities: [Capability::MicroarchitectureLevel, Capability::Aes].into(),
        ..Processor::default()
    }
}

/// What a bare image asks, as a build records it: a processor, the
/// platform every device needs, a boot disk, a gibibyte to run in, and
/// the boot image's copies.
fn asked(recommended_cores: u32) -> Asked {
    let minimum = Level {
        cores: 1,
        capabilities: [
            Capability::MicroarchitectureLevel,
            Capability::Aes,
            Capability::Tpm2,
            Capability::Uefi,
            Capability::SecureBoot,
        ]
        .into(),
        disks: vec![20_000_000_000],
        memory: 1 << 30,
        ..Level::default()
    };
    Asked {
        recommended: Level {
            cores: recommended_cores,
            ..minimum.clone()
        },
        minimum,
        copies: atomos_hardware::asked::BOOT_COPIES,
        phases: Vec::new(),
        kept: Vec::new(),
        above: Above {
            from: 2 << 30,
            adds: 148_897_792,
        },
    }
}

/// The version the tests' disks hold.
const VERSION: &str = "20261223t0900z";

/// The system for slot A of [`VERSION`].
fn system<'a>(
    held: &'a atomos_image::verity::Written,
    image: &'a [u8],
) -> atomos_image::disk::System<'a> {
    atomos_image::disk::System {
        image,
        verity: &held.partition,
        held: held.verity,
        version: VERSION,
        loader: b"systemd-boot",
    }
}

#[test]
fn a_machine_is_held_to_what_its_image_needs_before_anything_is_written() {
    // Requirement: decision 0099, the installer holds the machine the disks
    // are for before it writes anything -- in atomos Setup always this
    // machine (setupinstall review, finding 1); decision 0154, below the
    // recommended level held until the configuration acknowledges it.
    // Technique: partition -- another machine's disks, hardware that does
    // not read, below the minimum, below the recommended level
    // why and acknowledged, every level met. Oracle: the
    // requirements a build records, what the configuration asks closed
    // over the boot image (`atomos_hardware::asked`), and what the hardware
    // crate judges.
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("machine");
    let output = atomos_output::Output::new(false);
    let built = uki("roothash=00");
    let held = atomos_image::verity::write(&[1; 4096], [0; 32]).expect("a block");
    let image = [1; 4096];
    let held_by = |declared: &Declared| {
        hardware_held(
            &Image {
                declared,
                needs: &Needs::declared(declared, &Level::default(), &built, Running::TheImage),
                uki: (Path::new("/srv/gw.efi"), &built),
                system: system(&held, &image),
            },
            &Destination::This,
            &Here {
                root: &root,
                processor: processor(),
                command_line: Some(&atomos_hardware::vulnerability::command_line_under(&root)),
                efivars: atomos_uefi_variables::Variables::at("/nowhere"),
                mounts: Path::new("/nowhere"),
            },
            &output,
        )
        .map_err(|error| atomos_error::said(&error))
    };
    let mut declared = crate::declared::tests::declared("gw", Vec::new());
    declared.hardware = asked(4);
    // Another machine's disks: nothing here holds its hardware.
    assert_eq!(
        hardware_held(
            &Image {
                declared: &declared,
                needs: &Needs::declared(&declared, &Level::default(), &built, Running::TheImage),
                uki: (Path::new("/srv/gw.efi"), &built),
                system: system(&held, &image),
            },
            &Destination::Another("a disk is a file".to_owned()),
            &Here {
                root: &root,
                processor: processor(),
                command_line: Some(&atomos_hardware::vulnerability::command_line_under(&root)),
                efivars: atomos_uefi_variables::Variables::at("/nowhere"),
                mounts: Path::new("/nowhere"),
            },
            &output,
        )
        .map_err(|error| atomos_error::said(&error)),
        Ok(())
    );
    let why = held_by(&declared).expect_err("no hardware to read");
    assert!(why.starts_with("reading this machine's hardware"), "{why}");
    // Eight blocks are a gibibyte: short of a gibibyte and the boot
    // image's copies, the minimum.
    a_machine(&root, 8, 1);
    let why = held_by(&declared).expect_err("short");
    assert!(
        why.starts_with("this machine does not carry the image, and nothing has been written: ")
            && why.contains("memory: 1.3\u{a0}GiB at the minimum, and the machine has 1\u{a0}GiB"),
        "{why}"
    );
    // Enough memory, one processor of the four recommended: held until the
    // configuration acknowledges it, and then said.
    a_machine(&root, 32, 1);
    let why = held_by(&declared).expect_err("unacknowledged");
    assert!(
        why.contains("processors: 4 processors at the recommended")
            && why.ends_with(
                "acknowledge in the machine's file, each with why this machine is right anyway: \
                 below-recommended-processors"
            )
            && !why.contains("warning:"),
        "{why}"
    );
    declared.acknowledged = Acknowledged::of(["below-recommended-processors"]);
    assert_eq!(held_by(&declared), Ok(()));
    // Four processors, and the acknowledgement still written: this machine
    // is known not to raise it, and it answers nothing -- refused, in atomos
    // Setup as on the command line, by the one hold (decision 0099 as
    // amended 2026-12-24).
    a_machine(&root, 32, 4);
    let why = held_by(&declared).expect_err("stale");
    assert!(
        why.contains("the configuration acknowledges what this machine is known not to raise")
            && why.contains(
                "\"below-recommended-processors\" is acknowledged, and nothing raises it"
            ),
        "{why}"
    );
    declared.acknowledged = Acknowledged::default();
    assert_eq!(held_by(&declared), Ok(()));
}

#[test]
fn a_finding_acknowledged_is_said_and_a_flaw_list_that_does_not_read_is_warned_of() {
    // Requirement: decision 0154, a finding of a rule's held until the
    // configuration acknowledges it, and then said; decision 0308, what
    // could not be read warned of, and what was not reported said once,
    // neutrally -- neither refuses the machine. Technique: partition of the
    // processor's flaws as the kernel says them -- one unmitigated, a list
    // that does not read, none reported. Oracle: the rule
    // `processor-vulnerable` (the kernel's ABI, sysfs-devices-system-cpu)
    // and what the hold refuses.
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("machine");
    let output = atomos_output::Output::new(false);
    let built = uki("roothash=00");
    let held = atomos_image::verity::write(&[1; 4096], [0; 32]).expect("a block");
    let image = [1; 4096];
    let held_by = |declared: &Declared| {
        hardware_held(
            &Image {
                declared,
                needs: &Needs::declared(declared, &Level::default(), &built, Running::TheImage),
                uki: (Path::new("/srv/gw.efi"), &built),
                system: system(&held, &image),
            },
            &Destination::This,
            &Here {
                root: &root,
                processor: processor(),
                command_line: Some(&atomos_hardware::vulnerability::command_line_under(&root)),
                efivars: atomos_uefi_variables::Variables::at("/nowhere"),
                mounts: Path::new("/nowhere"),
            },
            &output,
        )
        .map_err(|error| atomos_error::said(&error))
    };
    let mut declared = crate::declared::tests::declared("gw", Vec::new());
    declared.hardware = asked(4);
    a_machine(&root, 32, 4);
    put(
        &atomos_hardware::vulnerability::command_line_under(&root),
        b"BOOT_IMAGE=/vmlinuz quiet\n",
    );
    // One flaw unmitigated: held until acknowledged, then said.
    put(
        &root.join("sys/devices/system/cpu/vulnerabilities/spectre_v2"),
        b"Vulnerable\n",
    );
    let why = held_by(&declared).expect_err("unacknowledged");
    assert!(why.contains("processor-vulnerable"), "{why}");
    declared.acknowledged = Acknowledged::of(["processor-vulnerable"]);
    assert_eq!(held_by(&declared), Ok(()));
    // A line the kernel never writes: unread, warned of, and the machine
    // not refused for it -- nor for the acknowledgement, which a fact not
    // known never contradicts (decision 0099 as amended 2026-12-24).
    put(
        &root.join("sys/devices/system/cpu/vulnerabilities/spectre_v2"),
        b"\n",
    );
    assert_eq!(held_by(&declared), Ok(()));
    // No flaw reported, the kernel started with `mitigations=off`: said
    // once, neutrally.
    put(
        &atomos_hardware::vulnerability::command_line_under(&root),
        b"BOOT_IMAGE=/vmlinuz mitigations=off quiet\n",
    );
    assert_eq!(held_by(&declared), Ok(()));
}

/// A PCI function of the display class at `address` under the machine
/// `root`, of `vendor` and `device`, as the kernel lays its files out.
fn a_graphics_card(root: &Path, address: &str, vendor: &str, device: &str) {
    let at = root.join("sys/bus/pci/devices").join(address);
    for (file, said) in [
        ("class", "0x030000"),
        ("vendor", vendor),
        ("device", device),
    ] {
        put(&at.join(file), format!("{said}\n").as_bytes());
    }
}

/// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
#[test]
fn nvidia_s_cards_alone_are_refused_a_screen_before_anything_is_written() {
    // Decision 0407, with the coordinator's rulings on the review's
    // findings 3 and 4: an image that draws a session on the screen is
    // refused on a machine with at least one graphics card, every one of
    // them NVIDIA's, in one plain sentence naming the card by its model
    // where udev's database named it -- carried on a machine with no card
    // in PCI at all, which draws in software, and on one with another card
    // beside NVIDIA's.
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("machine");
    let output = atomos_output::Output::new(false);
    let built = uki("roothash=00");
    let held = atomos_image::verity::write(&[1; 4096], [0; 32]).expect("a block");
    let image = [1; 4096];
    let mut declared = crate::declared::tests::declared("gw", Vec::new());
    declared.hardware = asked(1);
    for level in [
        &mut declared.hardware.minimum,
        &mut declared.hardware.recommended,
    ] {
        level.capabilities.insert(Capability::Graphics);
    }
    let needs = Needs::declared(&declared, &Level::default(), &built, Running::TheImage);
    let held_here = || {
        hardware_held(
            &Image {
                declared: &declared,
                needs: &needs,
                uki: (Path::new("/srv/gw.efi"), &built),
                system: system(&held, &image),
            },
            &Destination::This,
            &Here {
                root: &root,
                processor: processor(),
                command_line: Some(&atomos_hardware::vulnerability::command_line_under(&root)),
                efivars: atomos_uefi_variables::Variables::at("/nowhere"),
                mounts: Path::new("/nowhere"),
            },
            &output,
        )
        .map_err(|error| atomos_error::said(&error))
    };
    a_machine(&root, 32, 1);
    assert_eq!(held_here(), Ok(()), "no card in PCI at all");
    a_graphics_card(&root, "0000:01:00.0", "0x10de", "0x2520");
    put(
        &root.join("run/udev/data/+pci:0000:01:00.0"),
        b"E:ID_VENDOR_FROM_DATABASE=NVIDIA Corporation\n\
          E:ID_MODEL_FROM_DATABASE=GA106M [GeForce RTX 3060 Mobile / Max-Q]\n",
    );
    assert_eq!(
        held_here(),
        Err(
            "this machine does not carry the image, and nothing has been written: This \
             computer has only an NVIDIA graphics card (GeForce RTX 3060 Mobile / Max-Q, \
             10de:2520). atomos 1.0 does not support NVIDIA cards, so it cannot show a desktop \
             or a kiosk here."
                .to_owned()
        )
    );
    a_graphics_card(&root, "0000:00:02.0", "0x8086", "0xa7a0");
    assert_eq!(held_here(), Ok(()), "Intel's beside NVIDIA's");
}

/// A disk `nvme0n1` of `bytes` under the machine `root`, as the kernel
/// lays a namespace out beneath its controller, `nvme0`, whose transport
/// is `transport`: `pcie`, or a fabric's.
fn an_nvme_disk(root: &Path, bytes: u64, transport: &str) {
    let controller = root.join("sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0");
    let disk = controller.join("nvme0n1");
    std::fs::create_dir_all(&disk).expect("made");
    let class = root.join("sys/class/nvme");
    std::fs::create_dir_all(&class).expect("made");
    let link = |target: &Path, at: PathBuf| {
        let _ = std::fs::remove_file(&at);
        std::os::unix::fs::symlink(target, at).expect("linked");
    };
    link(&class, controller.join("subsystem"));
    link(&controller, disk.join("device"));
    put(
        &controller.join("transport"),
        format!("{transport}\n").as_bytes(),
    );
    put(&disk.join("size"), format!("{}\n", bytes / 512).as_bytes());
    put(&disk.join("removable"), b"0\n");
    atomos_testkit::disks::plain_queue(&disk, "");
    link(&disk, root.join("sys/block/nvme0n1"));
}

/// Verifies: REQ-PLANE-14, REQ-PLANE-15. Technique: boundary-value. Oracle: specification.
#[test]
fn a_machine_below_the_floor_its_image_carries_is_refused_before_anything_is_written() {
    // Q-513 through decision 0099, by M8.8's mechanism, in atomos Setup as
    // in `atomos install`: the machine the project's plane runs on is held
    // to 16 GiB and a local NVMe disk of 256 GB, whatever its parts ask --
    // refused with 8 GiB and no NVMe disk, with 16 GiB and its NVMe disk
    // lent over a fabric, and with an NVMe disk of 255 GB; carried with 16
    // GiB and 256 GB on PCI Express.
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("machine");
    let output = atomos_output::Output::new(false);
    let built = uki("roothash=00");
    let held = atomos_image::verity::write(&[1; 4096], [0; 32]).expect("a block");
    let image = [1; 4096];
    let mut declared = crate::declared::tests::declared("gw", Vec::new());
    declared.hardware = asked(1);
    // The Management Plane's floor (Q-513), as the image carries it
    // (`atomos_hardware::requirements::FLOOR_IN_IMAGE`).
    let floor = Level {
        memory: 16 << 30,
        nvme: 256_000_000_000,
        ..Level::default()
    };
    let needs = Needs::declared(&declared, &floor, &built, Running::TheImage);
    assert_eq!(needs.requirements.minimum.memory, 16 << 30);
    let held_here = || {
        hardware_held(
            &Image {
                declared: &declared,
                needs: &needs,
                uki: (Path::new("/srv/gw.efi"), &built),
                system: system(&held, &image),
            },
            &Destination::This,
            &Here {
                root: &root,
                processor: processor(),
                command_line: Some(&atomos_hardware::vulnerability::command_line_under(&root)),
                efivars: atomos_uefi_variables::Variables::at("/nowhere"),
                mounts: Path::new("/nowhere"),
            },
            &output,
        )
        .map_err(|error| atomos_error::said(&error))
    };
    // Sixty-four blocks of 128 MiB: 8 GiB, its one disk on virtio.
    a_machine(&root, 64, 1);
    let why = held_here().expect_err("8 GiB");
    assert!(
        why.starts_with("this machine does not carry the image, and nothing has been written")
            && why.contains("memory: 16\u{a0}GiB at the minimum, and the machine has 8\u{a0}GiB")
            && why.contains("NVMe"),
        "{why}"
    );
    a_machine(&root, 128, 1);
    an_nvme_disk(&root, 256_000_000_000, "tcp");
    let why = held_here().expect_err("a disk lent over a fabric");
    assert!(why.contains("NVMe") && !why.contains("memory:"), "{why}");
    an_nvme_disk(&root, 255_000_000_000, "pcie");
    let why = held_here().expect_err("255 GB");
    assert!(why.contains("NVMe") && !why.contains("memory:"), "{why}");
    an_nvme_disk(&root, 256_000_000_000, "pcie");
    assert_eq!(held_here(), Ok(()));
}

/// udev's link by the serial `serial` under `root` to its disk `sdb`, as
/// udev makes one once it has handled the disk.
fn linked(root: &Path, serial: &str) {
    let by_id = root.join(crate::serial::BY_ID.trim_start_matches('/'));
    std::fs::create_dir_all(&by_id).expect("made");
    std::os::unix::fs::symlink("../../sdb", by_id.join(format!("virtio-{serial}")))
        .expect("linked");
}

/// The kernel and udev, as a test stands them in: each wait attaches the
/// disk it was given.
struct Recording {
    root: PathBuf,
    disk: Option<&'static str>,
}

impl Records for Recording {
    fn waited(&mut self, _: Duration) -> Result<(), Error> {
        if let Some(serial) = self.disk.take() {
            linked(&self.root, serial);
        }
        Ok(())
    }
}

/// A front end as a test is one: each moment counted, udev stood in for.
struct Counting {
    root: PathBuf,
    staged: PathBuf,
    late: Option<&'static str>,
    waited: Vec<String>,
    found: Vec<Destination>,
    confirmed: Vec<(String, usize)>,
}

impl FrontEnd for Counting {
    fn watching(&mut self, _: &Path) -> Result<Box<dyn Records>, Error> {
        Ok(Box::new(Recording {
            root: self.root.clone(),
            disk: self.late.take(),
        }))
    }

    fn waiting(&mut self, missing: &[&str]) -> Result<(), Error> {
        self.waited
            .extend(missing.iter().map(|serial| (*serial).to_owned()));
        Ok(())
    }

    fn found(&mut self, _: &atomos_settings::Settings, whose: &Destination) -> Result<(), Error> {
        self.found.push(whose.clone());
        Ok(())
    }

    fn confirmed(&mut self, machine: &str, targets: &[Target]) -> Result<(), Error> {
        self.confirmed.push((machine.to_owned(), targets.len()));
        Ok(())
    }

    fn staging(&mut self) -> Result<(PathBuf, &'static str), Error> {
        Ok((self.staged.clone(), "a test's directory"))
    }
}

/// A class's device `desk` under a directory of a test's: its root, its
/// one disk `LATE-1` -- a file of 24 GiB, sparse, where the kernel's node
/// would be, udev's link by its serial not made yet -- its mount table, and
/// its image.
struct Desk {
    directory: tempfile::TempDir,
    root: PathBuf,
    mounts: PathBuf,
    built: Vec<u8>,
    held: atomos_image::verity::Written,
    image: [u8; 4096],
    declared: Declared,
}

/// The settings a [`Desk`]'s ESP holds.
const DESK: &str = "pools:\n  - pool: data\n    disks: [LATE-1]\n";

impl Desk {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().join("root");
        std::fs::create_dir_all(root.join("dev")).expect("made");
        std::fs::File::create(root.join("dev/sdb"))
            .and_then(|file| file.set_len(24 << 30))
            .expect("a disk");
        let mounts = directory.path().join("mountinfo");
        put(&mounts, b"");
        Self {
            root,
            mounts,
            built: uki("roothash=00"),
            held: atomos_image::verity::write(&[1; 4096], [0; 32]).expect("a block"),
            image: [1; 4096],
            declared: Declared {
                naming: Naming::ByItsImage,
                ..crate::declared::tests::declared(
                    "desk",
                    vec![Pool {
                        name: "data".to_owned(),
                        disks: 1,
                        least: 64 << 20,
                        external: false,
                    }],
                )
            },
            directory,
        }
    }

    /// A front end that sees `late` recorded at its first wait.
    fn front(&self, late: Option<&'static str>) -> Counting {
        Counting {
            root: self.root.clone(),
            staged: self.directory.path().join("staged"),
            late,
            waited: Vec::new(),
            found: Vec::new(),
            confirmed: Vec::new(),
        }
    }

    /// Its image, declaring `declared`, installed through `front`.
    fn installed(&self, declared: &Declared, front: &mut dyn FrontEnd) -> Result<Installed, Error> {
        let output = atomos_output::Output::new(false);
        let here = Here {
            root: &self.root,
            processor: processor(),
            command_line: Some(&atomos_hardware::vulnerability::command_line_under(
                &self.root,
            )),
            efivars: atomos_uefi_variables::Variables::at(
                self.root.join("sys/firmware/efi/efivars"),
            ),
            mounts: &self.mounts,
        };
        let admitted = admitted(
            declared,
            Settings {
                at: Path::new("/efi/EFI/ATOMOS/SETTINGS.YML"),
                text: DESK,
            },
            (
                &here,
                Disks {
                    named: &BTreeMap::new(),
                    files: None,
                    another: false,
                    reader: crate::serial::Reader::Nobody,
                    signers: None,
                },
            ),
            front,
            &output,
        )?;
        installed(
            &Image {
                declared,
                needs: &Needs::declared(
                    declared,
                    &Level::default(),
                    &self.built,
                    Running::TheImage,
                ),
                uki: (Path::new("/srv/desk.efi"), &self.built),
                system: system(&self.held, &self.image),
            },
            admitted,
            &here,
            front,
            &output,
        )
    }
}

#[test]
fn a_disk_attached_late_is_waited_for_and_installed_once_it_is_found() {
    // Requirement: the disks waited for until the kernel or udev reports
    // them, then found by the one rule (setupinstall review, finding 4; the
    // ruling of 2026-12-27). Technique: example -- the disk linked at the
    // first wait. Oracle: the front end's moments, in order.
    let desk = Desk::new();
    let mut front = desk.front(Some("LATE-1"));
    let done = desk
        .installed(&desk.declared, &mut front)
        .expect("installed once found");
    assert_eq!(front.waited, ["LATE-1"]);
    assert_eq!(front.found.len(), 1, "found, and whose said");
    assert_eq!(front.confirmed, [("desk".to_owned(), 1)]);
    assert_eq!(done.targets.len(), 1);
}

#[test]
fn an_image_is_installed_onto_the_disk_its_settings_name_once_every_hold_holds() {
    // Requirement: M8.29 and M8.18, one installation behind every front
    // end (setupinstall review, finding 1): the settings held to the
    // image, the disk found by its serial, whose it is, the hold, the
    // layout, the front end's confirmation, the writing and the reading
    // back, the boot entries last. Technique: example, end to end, of a
    // disk that is a file, recorded already. Oracle: the disk read back by
    // the image crate's reader, and each of the front end's moments.
    let desk = Desk::new();
    linked(&desk.root, "LATE-1");
    let mut front = desk.front(None);
    let done = desk
        .installed(&desk.declared, &mut front)
        .expect("installed");
    assert_eq!(done.machine, "desk", "a class's device, named by its image");
    assert!(front.waited.is_empty(), "recorded already");
    let another =
        Destination::Another("a disk is a file, an image written onto a disk later".to_owned());
    assert_eq!(front.found, std::slice::from_ref(&another));
    assert_eq!(front.confirmed, [("desk".to_owned(), 1)]);
    assert_eq!(done.whose, another);
    assert!(
        matches!(&done.entries, Err(Unwritten(why)) if why.starts_with("a disk is a file")),
        "{:?}",
        done.entries
    );
    assert_eq!(
        done.summary(),
        crate::install::installed("desk", &done.id, &done.targets, &done.entries)
    );
    let written = desk.root.join("dev/sdb");
    let read = atomos_image::read::image(&written).expect("the disk read back");
    assert!(read.uki == desk.built, "the disk starts another UKI");
    let esp = atomos_image::read::esp(&written).expect("its ESP");
    let file = |path: &str| {
        esp.files
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(path))
            .map(|(_, contents)| contents.clone())
    };
    assert_eq!(
        file(crate::install::SETTINGS_ON_THE_ESP),
        Some(DESK.as_bytes().to_vec())
    );
}

#[test]
fn a_class_device_s_esp_holds_the_installer_s_files_alone_each_the_image_s_or_its_own() {
    // Requirement: what a disk taken out of a class's device gives on its
    // ESP, as the manual's "A lost or stolen device" says it
    // (realuse-r25-1): the files the installer writes and no other, each
    // the image's -- the same bytes on every device of it -- or the
    // device's own, drawn for it or given to it, and none a key. Technique:
    // example, two devices of one image installed. Oracle: each ESP read
    // back by the image crate's reader, held to the names the installer
    // writes its files by.
    let esp = || {
        let desk = Desk::new();
        linked(&desk.root, "LATE-1");
        desk.installed(&desk.declared, &mut desk.front(None))
            .expect("installed");
        atomos_image::read::esp(&desk.root.join("dev/sdb"))
            .expect("its ESP")
            .files
            .into_iter()
            .collect::<BTreeMap<String, Vec<u8>>>()
    };
    let (one, another) = (esp(), esp());
    let version = atomos_image::entries::Version::new(VERSION).expect("a moment");
    // The boot loader and its settings, the version's UKI and its two
    // entries, and the mark that the first start makes the SSH host key.
    let image = [
        atomos_image::disk::BOOT_FILE.to_owned(),
        atomos_image::entries::LOADER_CONF.to_owned(),
        atomos_image::disk::boot_image(VERSION),
        atomos_image::entries::path(version, atomos_image::entries::Kind::System),
        atomos_image::entries::path(version, atomos_image::entries::Kind::Setup),
        atomos_image::disk::HOST_KEY_TO_MAKE.to_owned(),
    ];
    // The machine's ID and its pools' members, each drawn for the device,
    // and the settings it was given.
    let own = [
        atomos_init::esp::ID_FILE,
        atomos_image::disk::MEMBERS_FILE,
        crate::install::SETTINGS_ON_THE_ESP,
    ];
    let wanted: BTreeSet<&str> = image.iter().map(String::as_str).chain(own).collect();
    for read in [&one, &another] {
        assert_eq!(
            read.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            wanted
        );
        assert_eq!(read[crate::install::SETTINGS_ON_THE_ESP], DESK.as_bytes());
        assert_eq!(
            read[atomos_image::disk::HOST_KEY_TO_MAKE],
            atomos_image::disk::HOST_KEY_TO_MAKE_SAYS
        );
    }
    for path in &image {
        assert_eq!(one[path], another[path], "{path} is the image's");
    }
    for path in [atomos_init::esp::ID_FILE, atomos_image::disk::MEMBERS_FILE] {
        assert_ne!(one[path], another[path], "{path} is drawn for each device");
    }
}

/// A front end that says nothing at any moment: where it lays a disk out,
/// and that it confirms by nothing, are all it has of its own.
struct Staged {
    at: PathBuf,
}

impl FrontEnd for Staged {
    fn confirmed(&mut self, _: &str, _: &[Target]) -> Result<(), Error> {
        Ok(())
    }

    fn staging(&mut self) -> Result<(PathBuf, &'static str), Error> {
        Ok((self.at.clone(), "a test's directory"))
    }
}

/// The blocks of Rust in the documentation of `FrontEnd`, in their order,
/// each by its fence's word -- `compile_fail`, or nothing -- and its lines
/// without the comment's marks.
fn front_end_s_examples() -> Vec<(String, Vec<String>)> {
    let source = include_str!("mod.rs");
    let documented = source
        .split("pub trait FrontEnd {")
        .next()
        .and_then(|before| before.rsplit("\n\n").next())
        .expect("the trait's documentation");
    let mut blocks = Vec::new();
    let mut open: Option<(String, Vec<String>)> = None;
    for line in documented.lines() {
        let text = line.strip_prefix("///").unwrap_or(line);
        let text = text.strip_prefix(' ').unwrap_or(text);
        match (text.strip_prefix("```"), open.take()) {
            (Some(word), None) => open = Some((word.to_owned(), Vec::new())),
            (Some(_), Some(block)) => blocks.push(block),
            (None, Some((word, mut lines))) => {
                lines.push(text.to_owned());
                open = Some((word, lines));
            }
            (None, None) => {}
        }
    }
    blocks
}

#[test]
fn a_front_end_is_refused_by_the_compiler_only_for_saying_nothing_of_how_it_confirms() {
    // Requirement: roadmap M8.50, `confirmed` has no default, so that no
    // front end installs without saying how it confirms. Technique: the
    // compiler as the test -- the documentation's `compile_fail` block --
    // held to a twin that compiles. Oracle: the two blocks, the same text
    // but for the method that says it: rustdoc passes a `compile_fail`
    // block for any error, so the twin proves that the method is the one
    // thing missing. And the twin's own front end confirms by nothing.
    let blocks = front_end_s_examples();
    let [(refused_word, refused), (twin_word, twin)] = blocks.as_slice() else {
        panic!("two examples, the refused one first: {blocks:?}");
    };
    assert_eq!(
        (refused_word.as_str(), twin_word.as_str()),
        ("compile_fail", "")
    );
    let start = twin
        .iter()
        .position(|line| line == "    fn confirmed(")
        .expect("the twin says how it confirms");
    let end = start
        + twin[start..]
            .iter()
            .position(|line| line == "    }")
            .expect("its end");
    let mut without = twin.clone();
    // The method, and the blank line after it.
    without.drain(start..=end + 1);
    assert_eq!(&without, refused);
    let mut staged = Staged {
        at: PathBuf::from("/run/staged"),
    };
    assert!(staged.confirmed("box", &[]).is_ok());
}

#[test]
fn a_front_end_of_the_defaults_installs_a_linked_disk_and_is_refused_where_udev_links_none() {
    // Requirement: a front end needs say no more than where it lays a disk
    // out (`atomos install` keeps the defaults of the moments it does not
    // use), and the wait for a disk not attached needs udev's links by
    // serial to watch (setupinstall review, finding 4). Technique: example
    // of each -- the disk linked already, and one not linked on a machine
    // with no links of udev's by serial. Oracle: the disk installed; what
    // is said.
    let desk = Desk::new();
    linked(&desk.root, "LATE-1");
    let mut front = Staged {
        at: desk.directory.path().join("staged"),
    };
    let done = desk
        .installed(&desk.declared, &mut front)
        .expect("installed");
    assert_eq!(done.targets.len(), 1);
    let unrecorded = Desk::new();
    let mut front = Staged {
        at: unrecorded.directory.path().join("staged"),
    };
    let refused = unrecorded
        .installed(&unrecorded.declared, &mut front)
        .map(|_: Installed| ())
        .expect_err("no database to watch");
    assert!(
        atomos_error::said(&refused).starts_with(&format!(
            "watching {}, udev's links by serial, for the disks attached",
            unrecorded
                .root
                .join(crate::serial::BY_ID.trim_start_matches('/'))
                .display()
        )),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_disk_of_another_machine_is_said_as_why_no_boot_entry_was_written_whatever_the_mount_table() {
    // Requirement: the reason no entry is written is the one that holds
    // first -- a disk that is a file is another machine's, whose entries
    // this machine's firmware never takes -- not this machine's mount
    // table, which matters only to its own disks (`Firmware::read` says a
    // table that does not read, setupinstall review, finding 2; the
    // self-review of fix round 1). Technique: example, the table gone and
    // the disk a file. Oracle: the reason said.
    let desk = Desk::new();
    linked(&desk.root, "LATE-1");
    std::fs::remove_file(&desk.mounts).expect("the table gone");
    let mut front = desk.front(None);
    let done = desk
        .installed(&desk.declared, &mut front)
        .expect("installed");
    assert!(
        matches!(
            &done.entries,
            Err(Unwritten(why)) if why.starts_with("a disk is a file")
        ),
        "{:?}",
        done.entries
    );
}

/// Whether `said` refuses the machine `name` as one whose vault opens at
/// boot with the device's own key, which atomos Setup does not make yet,
/// naming what builds it and that the image's key goes on no device.
fn says_setup_makes_no_key_yet(said: &str, name: &str) -> bool {
    said.starts_with(&format!(
        "{name}'s vault opens at boot with the device's own key"
    )) && said.contains("installation bundle (05-setupbundle)")
        && said.contains("only once 06-setupseals builds it")
        && said.contains("is put on no device in its place")
        && said.ends_with("nothing has been written (`unbuilt-tpm-staging`)")
}

/// What the settings `text` of an image `declared` are refused with before
/// a disk is looked for, in a root at `directory`, said whole.
fn refused_before_a_disk(directory: &Path, declared: &Declared, text: &str) -> String {
    let mut front = Counting {
        root: directory.to_path_buf(),
        staged: directory.join("staged"),
        late: None,
        waited: Vec::new(),
        found: Vec::new(),
        confirmed: Vec::new(),
    };
    let said = admitted(
        declared,
        Settings {
            at: Path::new("/efi/settings.yml"),
            text,
        },
        (
            &Here {
                root: directory,
                processor: processor(),
                command_line: Some(&atomos_hardware::vulnerability::command_line_under(
                    directory,
                )),
                efivars: atomos_uefi_variables::Variables::at("/nowhere"),
                mounts: Path::new("/nowhere"),
            },
            Disks {
                named: &BTreeMap::new(),
                files: None,
                another: false,
                reader: crate::serial::Reader::Nobody,
                signers: None,
            },
        ),
        &mut front,
        &atomos_output::Output::new(false),
    )
    .map(|_: Admitted| ())
    .expect_err("refused");
    assert!(front.found.is_empty(), "no disk looked for");
    atomos_error::said(&said)
}

/// Verifies: M19.67, REQ-STORAGE-348. Technique: partition. Oracle: reference (systemd 257.13's source, each rule's lines as atomos-hardware's serial.rs cites them).
#[test]
fn a_disk_named_by_no_serial_udev_spells_is_refused_with_each_rule_s_spelling() {
    let directory = tempfile::tempdir().expect("a directory");
    let single = crate::declared::tests::declared("gw", Vec::new());
    // A disk named by what udev spells no serial as: a kernel's name the
    // hardware record shows in brackets for a disk with no serial, and a
    // serial as its driver gives it with a space in it (the coordinator's
    // ruling of 2026-12-27, option B), and spaces alone, which udev spells
    // as nothing.
    // Each spelling said with the disks udev writes it for (roadmap M19.67).
    for (named, spelled) in [
        ("[vdb]", ": udev spells it \"_vdb_\" on every bus"),
        (
            "WD-WCC4  E1",
            ": udev spells it \"WD-WCC4__E1\" on NVMe; \"WD-WCC4_E1\" on virtio/MMC/Memory \
             Stick, SATA, USB and SAS/SCSI",
        ),
        (
            "a/b ",
            ": udev spells it \"a_b\" on NVMe, SATA, USB and SAS/SCSI",
        ),
        ("   ", ""),
    ] {
        let unspelled = refused_before_a_disk(
            directory.path(),
            &single,
            &format!("hostname: gw\npools:\n  - pool: data\n    disks: [\"{named}\"]\n"),
        );
        assert!(
            unspelled.starts_with(&format!(
                "/efi/settings.yml: the disk {named:?} of the pool data is named by no serial as \
                 udev spells one{spelled} -- "
            )),
            "{unspelled}"
        );
    }
}

#[test]
fn settings_that_do_not_fit_the_image_are_refused_before_a_disk_is_looked_for() {
    // Requirement: the settings name this image's machine as it is named,
    // and hold to the socket rule as the image declares its sessions
    // (setupinstall review, finding 1). Technique: partition -- settings
    // that do not read, a single machine's with no name, a class's with
    // one, a socket of tagged networks none of them a session -- and the
    // mount table unread, said as the boot entries' reason. Oracle:
    // `atomos_settings`' own rules and positions.
    let directory = tempfile::tempdir().expect("a directory");
    let refused =
        |declared: &Declared, text: &str| refused_before_a_disk(directory.path(), declared, text);
    let single = crate::declared::tests::declared("gw", Vec::new());
    // A vault that opens at boot, whose device's key nothing makes yet:
    // refused before the settings are read (decision 0258,
    // D-20261224-0120, roadmap M8.30).
    let keyed = refused(
        &Declared {
            keyed: true,
            ..single.clone()
        },
        "hostname: gw\n",
    );
    assert!(says_setup_makes_no_key_yet(&keyed, "gw"), "{keyed}");
    let unread = refused(&single, "hostname: [\n");
    assert!(unread.starts_with("/efi/settings.yml:1:"), "{unread}");
    let unnamed = refused(&single, "pools:\n  - pool: data\n    disks: [S1]\n");
    assert!(unnamed.contains("hostname is not written"), "{unnamed}");
    let class = Declared {
        naming: Naming::ByItsImage,
        ..single.clone()
    };
    let named = refused(&class, "hostname: desk01\n");
    assert!(
        named.starts_with("/efi/settings.yml:1:11: hostname is \"desk01\""),
        "{named}"
    );
    let tagged = "hostname: gw\nnetworks:\n  - network: guests\n    socket: a4:bb:6d:00:1f:01\n    \
                  tagged: true\n";
    let socket = refused(&single, tagged);
    assert!(
        socket.starts_with("/efi/settings.yml, for the image of gw: ")
            && socket.contains("exactly one untagged"),
        "{socket}"
    );
    let sessions = Declared {
        sessions: vec!["guests".to_owned()],
        ..single
    };
    // A session's socket fits: the settings go on to their disks, which
    // they name none of.
    let no_pool = refused(&sessions, tagged);
    assert!(
        no_pool.starts_with("the settings put no pool on a disk"),
        "{no_pool}"
    );
}
