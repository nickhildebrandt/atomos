// SPDX-License-Identifier: Apache-2.0

//! The installer as root onto block devices of its guest's own: `atomos
//! installer write` laying a medium out in each disk's sectors, 512 and
//! 4096 bytes, which then starts atomos Setup's profile of the machine
//! chosen (decision 0133, 0260); and `atomos install
//! --beside` onto a disk that holds another system, which sees what a
//! mount of the ESP wrote and leaves it clean. The disks and the builds
//! the admission tests share stay beside the root's other helpers.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{
    Machine, Machines, beside, booted_from, declared, described, plain, probe_data, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::drivers::measured_script;
use crate::{
    BEFORE, CHOICES, GUEST_MEMORY, LAPTOP, LOADER_VARIABLES, PROBE, PROJECT, Parts,
    SMALL_GUEST_MEMORY, STALE, THEIR_ESP, THEIRS, VERSION, WHOLE, add_with_its_libraries,
    add_with_their_libraries, another_system_s_disk, disk_guest, finished_builds, firmware, guid,
    one_guest, reported, uki_of, utf_16, vm_disk, with_finished_builds,
};

/// The project the medium is written of: the laptop's, and a second
/// machine, the desk, each with its system -- told apart by what it calls
/// itself -- its settings, and its entry in the medium's menu.
fn two_machines() -> String {
    format!("{PROJECT}  - name: desk\n    instances: one\n")
}

/// What the desk's system calls itself.
const DESK: &[u8] = b"atomos-desk-probe\n";

/// A disk at `at` as large as a boot disk is held to be, sparse, holding
/// [`BEFORE`] at each of [`STALE`] and nothing anywhere else.
fn a_disk_with_something_stale(at: &Path) {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::File::create(at).expect("a writable workspace");
    file.set_len(atomos_boot_disk::disk::BOOT_DISK)
        .expect("a sparse disk");
    for (offset, length) in STALE {
        file.write_all_at(&vec![BEFORE; length], offset)
            .expect("something stale on it");
    }
}

/// What PID 1 does in the guest that writes the installation medium: the
/// shipped `atomos` as root, the finished builds of the project's two
/// machines and each one's settings, onto two whole disks of its own --
/// `/dev/vdb`, of 512-byte sectors, and `/dev/vdc`, of 4096 -- each in the
/// sectors the kernel says of it, confirmed by its name under `--yes`, and
/// the sectors it says of each reported, so that a guest whose disks are
/// not of those sizes fails the test rather than passing it for the wrong
/// reason. Under `--yes` with another disk's name first: refused, nothing
/// written. The device links udev would make under `/dev/block` made by
/// hand, as nothing else here would.
fn medium_guest() -> String {
    r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
$B insmod /modules/virtio_blk.ko.xz
n=0
while { [ ! -b /dev/vdb ] || [ ! -b /dev/vdc ]; } && [ $n -lt 100 ]; do $B usleep 100000; n=$((n + 1)); done
$B mkdir -p /dev/block /cache
for device in /sys/class/block/*; do
    $B ln -s ../$($B basename $device) /dev/block/$($B cat $device/dev)
done
$B mount -t tmpfs tmpfs /cache
S="--settings laptop=/project/laptop.settings.yaml --settings desk=/project/desk.settings.yaml"
/usr/bin/atomos --yes=vdc installer write /dev/vdb /project/atomos.project.yaml \
    --images /build --cache /cache $S > /other.txt 2>&1
echo "PROBE other-name $?"
$B cat /other.txt
for disk in vdb vdc; do
    echo "PROBE $disk-sectors $($B cat /sys/block/$disk/queue/logical_block_size)"
    /usr/bin/atomos --yes=$disk installer write /dev/$disk /project/atomos.project.yaml \
        --images /build --cache /cache $S > /$disk.txt 2>&1
    echo "PROBE $disk-written $?"
    $B cat /$disk.txt
done
$B sync
echo PROBE done
$B poweroff -f
"#
    .to_owned()
}

/// The UKI of the guest that writes the installation medium: its script,
/// busybox, the shipped `atomos` and the finished builds of
/// [`two_machines`].
fn medium_guest_image(parts: &Parts) -> Vec<u8> {
    let mut fs = disk_guest(parts, &medium_guest());
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    add_with_its_libraries(
        &mut fs,
        "usr/bin/atomos",
        std::fs::read(atomos_testkit::measured::programs().join("atomos"))
            .expect("atomos is readable"),
    );
    // Each machine installed onto one disk, its boot region and its pool on
    // it, as its settings say.
    // The finding of a machine of one disk names its pool: acknowledged
    // by the digest of those facts, as its refusal says to copy.
    let pooled = format!(
        "{CHOICES}file_cache: 50%\nboot:\n  disks: 1\npools:\n  - name: data\n    disks: \
         1\n    datasets:\n      - name: srv\n        path: /srv\nacknowledge:\n  - warning: \
         single-disk-machine\n    digest: \
         3cde5c7336e674cac79d6e668357cf272a1a7f1659e48024d3dba95a40fe973f\n    because: a \
         test's machine, whose one disk is thrown away with it\n"
    );
    let mut builds = finished_builds(
        parts,
        (&two_machines(), &pooled),
        &[("laptop", PROBE), ("desk", DESK)],
    );
    for machine in ["laptop", "desk"] {
        builds.push((
            format!("project/{machine}.settings.yaml"),
            format!(
                "hostname: {machine}\nboot: [{0}-1]\npools:\n  - pool: data\n    disks: [{0}-1]\n",
                machine.to_uppercase()
            )
            .into_bytes(),
        ));
    }
    with_finished_builds(&mut fs, builds);
    // Measured in a measured run: the guest runs `atomos`.
    let line = measured_script(
        parts,
        &mut fs,
        &format!("console=ttyS0 panic=1 {}", atomos_testkit::qemu::FITTING),
    );
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// That the medium on the disk `medium`, of `sector` sectors, is laid out
/// in them -- its table's header in the second, its ESP's FAT counting in
/// them, as atomos's own reader and the shared ESP editor of the init each
/// find it -- carries both machines' UKIs, entries and settings, and that
/// each stale range is zeroes now, as `said` tells.
fn laid_out_in(medium: &Path, sector: atomos_boot_disk::sector::Size, said: &str) {
    use std::os::unix::fs::FileExt as _;
    assert_eq!(
        atomos_image::read::sector(medium).expect("a table"),
        sector,
        "{} is laid out in other sectors:\n{said}",
        medium.display()
    );
    let esp = atomos_image::read::esp(medium).expect("an ESP");
    assert_eq!(
        esp.sector, sector,
        "the ESP's FAT counts otherwise:\n{said}"
    );
    let file = std::fs::File::open(medium).expect("the medium");
    let shared = atomos_fat::edit::Editor::open(&file, esp.at, esp.size)
        .expect("FAT32 in the disk's sectors");
    for machine in ["laptop", "desk"] {
        for path in [
            atomos_image::installer::boot_image(machine, VERSION),
            atomos_image::installer::entry(machine),
            atomos_image::installer::settings(machine),
        ] {
            assert!(
                shared.file(&path, WHOLE).expect("read").is_some(),
                "{path} is not on the medium's ESP:\n{said}"
            );
        }
    }
    for (offset, length) in STALE {
        let mut stale = vec![0; length];
        file.read_exact_at(&mut stale, offset).expect("read");
        assert!(
            stale.iter().all(|byte| *byte == 0),
            "what was at {offset} on {} before is still there:\n{said}",
            medium.display()
        );
    }
}

/// The machine started from the medium on `medium`, presented in `sector`
/// sectors: the firmware starts systemd-boot from its ESP, whose menu waits
/// for a choice (`timeout menu-force`): the entry `chosen` highlighted by
/// `LoaderEntryOneShot`, as `systemctl reboot --boot-loader-entry` sets
/// it, and chosen as a person chooses it, by Enter once the menu shows it.
/// That machine's UKI in atomos Setup's profile, never its system's: the
/// init that ships, held to the image's line and Setup's target after it,
/// and the init its system, which reports itself as `expected` and the
/// line it was started with.
fn started_from_the_medium(
    at: &Path,
    medium: &Path,
    sector: atomos_boot_disk::sector::Size,
    (chosen, expected): (&str, &str),
) {
    std::fs::create_dir_all(at).expect("a directory for the start");
    let firmware = firmware(at).changed(at, "chosen.vars.fd", |store| {
        store
            .set(
                "LoaderEntryOneShot",
                LOADER_VARIABLES,
                atomos_qemu::variables::BOOT,
                &utf_16(&format!("{chosen}\0")),
            )
            .expect("room");
    });
    let mut machine = Machine::start(
        &firmware,
        at,
        &machine::Machine {
            memory: SMALL_GUEST_MEMORY,
            disks: vec![machine::Disk {
                format: machine::Format::Raw,
                written: machine::Written::Discarded,
                block: sector.block(),
                ..booted_from(medium)
            }],
            ..described(at)
        },
    );
    // The menu shows every machine and waits: Enter on the highlighted one.
    let menu = plain(&machine.until_asked(
        "Reboot Into Firmware Interface",
        &[],
        Timeout::Boot.duration(),
    ));
    // Each machine by the one form of title (REQ-BOOT-237), spelled out
    // here rather than made by the function under test; and its breaker:
    // neither the old form, `atomos Setup: <machine>`, nor any other
    // version than the medium's.
    for machine in ["laptop", "desk"] {
        let title =
            format!("atomos Setup installing {machine} over its disks, the version is {VERSION}");
        assert!(
            menu.contains(&title),
            "the menu shows no {title:?}:\n{menu}"
        );
        let old = format!("atomos Setup: {machine}");
        assert!(!menu.contains(&old), "the menu shows {old:?}:\n{menu}");
    }
    let versions: Vec<&str> = menu
        .split("the version is ")
        .skip(1)
        .map(|after| after.get(..VERSION.len()).unwrap_or(after))
        .collect();
    assert!(
        versions.len() >= 2 && versions.iter().all(|version| *version == VERSION),
        "the menu names versions {versions:?}, not {VERSION} alone:\n{menu}"
    );
    machine.press(&["ret"]).expect("Enter pressed");
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    drop(machine);
    let atomos = reported(&said);
    assert_eq!(
        atomos.get("hostname").copied(),
        Some(expected),
        "{expected} did not start from the medium on {}:\n{said}",
        medium.display()
    );
    assert!(
        atomos.contains_key("handover") && atomos.contains_key("done"),
        "{said}"
    );
    // Setup's profile, `@1`, which the stub started: its line the image's,
    // its target last (decision 0260).
    let line = atomos.get("cmdline").copied().unwrap_or_default();
    assert!(
        line.contains(&format!(
            "{}={}",
            atomos_boot_disk::boot::SETUP_PARAMETER.0,
            atomos_boot_disk::boot::SETUP_PARAMETER.1
        )),
        "{expected} was started in its system's profile, not atomos Setup's:\n{said}"
    );
}

#[test]
fn atomos_installer_write_lays_a_medium_out_in_each_disk_s_sectors_and_it_starts() {
    // Decision 0133 and Q-324, the whole way onto block devices, as root,
    // with the binary that ships: what no host test may do, since only root
    // makes a device to write onto. The guest is root and has two disks of
    // its own, files here: one of 512-byte sectors and one of 4096 -- an
    // Advanced Format 4Kn disk, which virtio answers in as a 4Kn NVMe drive
    // does. Onto each the installer writes the project's medium -- the
    // laptop and the desk, each its system beside the ESP and its entry in
    // the menu -- laid out in the sectors the kernel says of it (BLKSSZGET),
    // every hole zeroed past the page cache, confirmed by the disk's name.
    // Each medium then starts a machine's atomos Setup, presented in its
    // own sectors, chosen: the 512 one the laptop's, the 4096 one the
    // desk's.
    let _machines = declared(
        Machines::of(1, GUEST_MEMORY, machine::Display::OF_A_MACHINE).or(Machines::of(
            1,
            SMALL_GUEST_MEMORY,
            machine::Display::OF_A_MACHINE,
        )),
    );
    let at = workspace();
    let parts = Parts::fetched();
    let uki = medium_guest_image(&parts);
    let disk = vm_disk(&at, &uki, Vec::new());
    let (small, large) = (at.join("small.raw"), at.join("large.raw"));
    a_disk_with_something_stale(&small);
    a_disk_with_something_stale(&large);

    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![
                booted_from(&disk),
                beside(&small, Bus::Virtio, 0),
                machine::Disk {
                    block: atomos_boot_disk::sector::Size::Bytes4096.block(),
                    ..beside(&large, Bus::Virtio, 1)
                },
            ],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Scenario.duration()));
    // Stopped before the disks are read: the bytes are the ones a machine
    // that is no longer there left.
    drop(machine);
    let probe = reported(&said);
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    assert_eq!(
        (probe.get("vdb-sectors"), probe.get("vdc-sectors")),
        (Some(&"512"), Some(&"4096")),
        "the guest's disks are not of the sectors the test is about:\n{said}"
    );
    assert_ne!(
        probe.get("other-name").copied(),
        Some("0"),
        "--yes with another disk's name wrote:\n{said}"
    );
    assert!(
        said.contains("--yes=vdc names another disk than /dev/vdb, which is vdb"),
        "the refusal does not say the disk's own name:\n{said}"
    );
    for disk in ["vdb", "vdc"] {
        assert_eq!(
            probe.get(format!("{disk}-written").as_str()).copied(),
            Some("0"),
            "atomos installer write onto /dev/{disk} did not succeed:\n{said}"
        );
    }
    assert!(
        said.contains("Laid out in") && said.contains("4096-byte sectors"),
        "the summary does not say the sectors it laid the medium out in:\n{said}"
    );
    assert!(
        said.contains("laptop 20") && said.contains("desk 20"),
        "the summary does not name both machines:\n{said}"
    );
    laid_out_in(&small, atomos_boot_disk::sector::Size::Bytes512, &said);
    laid_out_in(&large, atomos_boot_disk::sector::Size::Bytes4096, &said);
    started_from_the_medium(
        &at.join("small"),
        &small,
        atomos_boot_disk::sector::Size::Bytes512,
        ("laptop.conf", "atomos-init-probe"),
    );
    started_from_the_medium(
        &at.join("large"),
        &large,
        atomos_boot_disk::sector::Size::Bytes4096,
        ("desk.conf", "atomos-desk-probe"),
    );
}

/// A finished build of the machine `laptop`, as `atomos build --settings`
/// leaves one, each file under `build/` by its name: the UKI that starts
/// the shipped init, whose command line names the system by its root hash,
/// the system -- a shell for an init -- its verity partition, systemd-boot,
/// each signed by [`signer`], and the record naming each by its SHA-256 and
/// what the image needs of a machine's hardware, begun as the build begins
/// it ([`atomos_engine::manifest::Manifest::of`]) -- and the project it is
/// of under `project/`, its db certificate where the project keeps the
/// machine's keys.
fn a_finished_build(parts: &Parts) -> Vec<(String, Vec<u8>)> {
    finished_builds(parts, (PROJECT, LAPTOP), &[("laptop", PROBE)])
}

/// The other system's boot entry, as its installer writes one into the
/// firmware: Windows Boot Manager's name, its loader on its ESP of
/// [`another_system_s_disk`].
fn their_entry() -> atomos_image::load_option::LoadOption {
    use atomos_image::load_option::{HardDrive, LoadOption, Node};
    LoadOption {
        description: "Windows Boot Manager".to_owned(),
        path: vec![
            Node::HardDrive(HardDrive::of_a_gpt(1, guid(11), THEIR_ESP.0, THEIR_ESP.1)),
            Node::File(r"\EFI\BOOT\BOOTX64.EFI".to_owned()),
        ],
        ..atomos_s_entry()
    }
}

/// The bytes atomos's entry for that disk ends with, whatever path names
/// the disk before them: the ESP's partition, atomos's loader, the path's
/// end, and no optional data.
fn atomos_s_tail() -> Vec<u8> {
    let entry = atomos_s_entry();
    let bytes = entry.bytes().expect("small");
    let header = 6 + (entry.description.encode_utf16().count() + 1) * 2;
    bytes[header..].to_vec()
}

/// The boot entry `atomos install --beside` writes for that disk, in the
/// short form, the partition first.
fn atomos_s_entry() -> atomos_image::load_option::LoadOption {
    atomos_image::load_option::LoadOption::atomos(
        &[],
        atomos_image::load_option::HardDrive::of_a_gpt(1, guid(11), THEIR_ESP.0, THEIR_ESP.1),
        atomos_image::load_option::LOADER,
    )
}

/// What PID 1 does in the guest that installs beside another system: as
/// root, with the disk a block device, `/dev/vdb`, and its partitions the
/// kernel's -- what no host test may have. The device links udev would make
/// under `/dev/block` made by hand, as nothing else here would; the
/// firmware's variables mounted through the kernel's own efivarfs, as
/// systemd mounts them, and the other system's boot entry written there as
/// its installer would, naming its ESP: this machine starts from the disk.
///
/// Through a mount of the ESP's own partition, a file written and another
/// deleted: what the whole disk's page cache would hold stale, had the
/// installation read through it. Mounted, the installation is refused, the
/// table's hash the same after; unmounted, it installs, the machine held to
/// what the build's record says the image needs, as a disk fixed in it is
/// this machine's (decision 0099). `fsck.fat -n` finds the ESP clean -- its
/// information sector among it -- and a mount of it finds the file written
/// there, the one deleted still gone, the UKI, and of the entries the
/// system's alone: no Setup entry and no `loader.conf` on an ESP shared
/// with another system, whose loader settings are not atomos's (roadmap
/// M8.32), and no staged name left.
/// Then atomos's boot entry is read back through efivarfs -- found by the
/// bytes it ends with, the ESP's partition and atomos's loader, as the disk's
/// path before them is the guest's to name -- every entry handed over by
/// its bytes on the probe's port (`probe_data::SEND`), the boot order's
/// first said, and the guest starts again: the firmware starts what that
/// entry names. Where it is started again into this script instead -- the
/// entry there, and it not started -- it says so and stops, as it stops
/// where the installation failed.
fn beside_guest() -> String {
    let vendor = atomos_uefi_variables::Vendor::GLOBAL.word();
    let tail = atomos_s_tail().len();
    format!(
        r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
for module in virtio_blk fat vfat nls_cp437 nls_ascii nls_utf8 efivarfs; do
    $B insmod /modules/$module.ko.xz
done
n=0
while [ ! -b /dev/vdb2 ] && [ $n -lt 100 ]; do $B usleep 100000; n=$((n + 1)); done
$B mkdir -p /dev/block /esp /cache
for device in /sys/class/block/*; do
    $B ln -s ../$($B basename $device) /dev/block/$($B cat $device/dev)
done
$B mount -t tmpfs tmpfs /cache
V=/sys/firmware/efi/efivars
$B mount -t efivarfs efivarfs $V
atomos_s() {{ $B dd if=$1 bs=1 skip=4 status=none | $B tail -c {tail} | $B cmp -s /atomos-tail -; }}
for variable in $V/Boot[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-{vendor}; do
    atomos_s $variable && echo "PROBE started the installer again" && $B poweroff -f
done
$B cat /their-entry > $V/Boot00A0-{vendor} && echo "PROBE theirs written"
table() {{ $B dd if=/dev/vdb bs=512 count=34 status=none | $B sha256sum | $B cut -d ' ' -f 1; }}
install() {{
    /usr/bin/atomos --yes install /project/laptop.atomos.yaml         --settings /project/settings.yaml --image /build/laptop.efi         --beside $1 --cache /cache
}}
$B mount -t vfat /dev/vdb1 /esp
echo written > /esp/EFI/OTHER/NEW.TXT
$B rm /esp/EFI/OTHER/OLD.TXT
$B sync
before=$(table)
install /dev/vdb > /mounted.txt 2>&1
echo "PROBE mounted $?"
$B cat /mounted.txt
$B grep -q 'the ESP of /dev/vdb is mounted at /esp' /mounted.txt && echo "PROBE refusal said"
[ "$(table)" = "$before" ] && echo "PROBE table unchanged"
$B umount /esp
install /dev/vdb > /installed.txt 2>&1
installed=$?
echo "PROBE installed $installed"
$B cat /installed.txt
$B grep -q "db holds the project's db certificate" /installed.txt && echo "PROBE secure_boot said"
[ $installed = 0 ] && ! $B grep -q "hardware is not checked here" /installed.txt \
    && echo "PROBE hardware held"
/usr/sbin/fsck.fat -n -v /dev/vdb1 > /fsck.txt 2>&1
echo "PROBE fsck $?"
$B cat /fsck.txt
$B grep -q 'Free cluster summary' /fsck.txt || echo "PROBE fsinfo clean"
$B mount -t vfat -o ro /dev/vdb1 /esp
echo "PROBE new $($B cat /esp/EFI/OTHER/NEW.TXT)"
[ -e /esp/EFI/OTHER/OLD.TXT ] || echo "PROBE old gone"
[ -e /esp/EFI/atomos/atomos_{VERSION}.efi ] && echo "PROBE uki there"
[ -e /esp/loader/entries/atomos_{VERSION}.conf ] \
    && [ ! -e /esp/loader/entries/atomos_{VERSION}-setup.conf ] \
    && [ ! -e /esp/loader/entries/SYSTEM.NEW ] \
    && [ ! -e /esp/loader/loader.conf ] && echo "PROBE entries there"
$B umount /esp
for variable in $V/Boot[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-{vendor}; do
    atomos_s $variable && echo "PROBE entry $($B basename $variable -{vendor})"
    /bin/send variable_$($B basename $variable -{vendor}) $variable
done
echo "PROBE order $($B od -An -tu2 -v $V/BootOrder-{vendor} | $B tr -s ' \n' ',')"
$B umount $V
$B sync
echo "PROBE rebooting"
[ $installed = 0 ] && $B reboot -f
$B poweroff -f
"#
    )
}

/// The laptop's project and its finished build ([`a_finished_build`]) in
/// the guest's `fs`: the project under `/project`, the build under
/// `/build`.
fn with_the_finished_build(parts: &Parts, fs: &mut Initramfs) {
    with_finished_builds(fs, a_finished_build(parts));
}

/// The UKI of the guest that installs beside another system: its script,
/// busybox, the modules of FAT and of efivarfs, `atomos` and `fsck.fat`,
/// the finished build, the other system's boot entry as efivarfs takes a
/// variable -- its attributes, then its value -- and atomos's as the
/// installation is to write it.
fn beside_guest_image(parts: &Parts) -> Vec<u8> {
    let mut fs = disk_guest(parts, &beside_guest());
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    fs.add(
        probe_data::SENDER,
        0o755,
        Entry::File(probe_data::SEND.as_bytes().to_vec()),
    )
    .unwrap();
    for module in [
        "fs/fat/fat.ko.xz",
        "fs/fat/vfat.ko.xz",
        "fs/nls/nls_cp437.ko.xz",
        "fs/nls/nls_ascii.ko.xz",
        "fs/nls/nls_utf8.ko.xz",
        "fs/efivarfs/efivarfs.ko.xz",
    ] {
        let name = module.rsplit('/').next().unwrap_or(module);
        fs.add(
            &format!("modules/{name}"),
            0o644,
            Entry::File(parts.module(module)),
        )
        .unwrap();
    }
    add_with_their_libraries(
        &mut fs,
        vec![
            (
                "usr/bin/atomos",
                std::fs::read(atomos_testkit::measured::programs().join("atomos"))
                    .expect("atomos is readable"),
            ),
            ("usr/sbin/fsck.fat", parts.fsck_fat.clone()),
        ],
    );
    with_the_finished_build(parts, &mut fs);
    let mut theirs = atomos_uefi_variables::Attributes::PERSISTENT_RUNTIME
        .bits()
        .to_le_bytes()
        .to_vec();
    theirs.extend(their_entry().bytes().expect("small"));
    fs.add("their-entry", 0o644, Entry::File(theirs)).unwrap();
    fs.add("atomos-tail", 0o644, Entry::File(atomos_s_tail()))
        .unwrap();
    // Measured in a measured run: the guest runs `atomos`.
    let line = measured_script(
        parts,
        &mut fs,
        &format!("console=ttyS0 panic=1 {}", atomos_testkit::qemu::FITTING),
    );
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// The guest that installed beside another system, which said `probe`
/// before it started again and `started` after -- all of it `said` -- and
/// handed over its boot entries as `pieces`: atomos's entry read back
/// through efivarfs by its bytes and first in the boot order, and atomos
/// started by it.
fn started_by_its_entry(
    probe: &BTreeMap<&str, &str>,
    pieces: &probe_data::Pieces,
    started: &str,
    said: &str,
) {
    // atomos's entry, by its bytes, through efivarfs, and first in the boot
    // order: as unsigned sixteen-bit numbers, the attributes' two, then its.
    let number = probe
        .get("entry")
        .and_then(|name| atomos_uefi_variables::Name::boot_entry_number(name))
        .unwrap_or_else(|| panic!("no entry holds atomos's bytes:\n{said}"));
    let order = probe.get("order").copied().unwrap_or_default();
    // Two numbers of the attributes, then the entries, first to last.
    let first = order
        .split(',')
        .filter(|number| !number.is_empty())
        .nth(2)
        .and_then(|number| number.parse::<u16>().ok());
    assert_eq!(
        first,
        Some(number),
        "atomos's entry is not first in the boot order {order}:\n{said}"
    );
    named_as_the_firmware_names_the_disk(pieces, number, said);
    // Started again, the firmware started atomos by it: systemd-boot from
    // the shared ESP, the UKI, the init the way it ships, and the system
    // from the slot the installation wrote.
    let atomos = reported(started);
    assert_eq!(
        atomos.get("hostname").copied(),
        Some("atomos-init-probe"),
        "atomos did not start from the disk:\n{started}"
    );
    assert!(
        atomos.contains_key("handover") && atomos.contains_key("done"),
        "{started}"
    );
}

/// That atomos's entry, `Boot<number>` of the entries the guest handed
/// over as `pieces` -- each variable as efivarfs reads it, its attributes
/// and then its value, as the piece `variable_Boot<number>` -- names the
/// disk by the path the firmware names it by itself (decision 0102): no
/// optional data, the disk's path before the ESP's partition -- a PCI root
/// bridge first -- and that path the whole of an entry the firmware made
/// for a device of its own.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn named_as_the_firmware_names_the_disk(pieces: &probe_data::Pieces, number: u16, said: &str) {
    use atomos_image::load_option::{self, Node};
    let entries: BTreeMap<&str, load_option::LoadOption> = pieces
        .every()
        .filter_map(|(key, bytes)| {
            let name = key.strip_prefix("variable_")?;
            let value = bytes
                .get(4..)
                .unwrap_or_else(|| panic!("{name} holds no attributes:\n{said}"));
            let entry = load_option::read(value).unwrap_or_else(|error| {
                panic!(
                    "{name} is no load option ({}):\n{said}",
                    atomos_error::said(&error)
                )
            });
            Some((name, entry))
        })
        .collect();
    // Said, for whoever reads the run: every entry as the guest read it back.
    for (name, entry) in &entries {
        eprintln!("{name}: {entry}, optional data {:02x?}", entry.optional);
    }
    let name = atomos_uefi_variables::Name::boot_entry(number);
    let ours = entries.get(name.as_str()).unwrap_or_else(|| {
        let sent: Vec<&str> = pieces.every().map(|(piece, _)| piece).collect();
        panic!("{name} was not handed over, the probe sent {sent:?}:\n{said}")
    });
    assert!(
        ours.optional.is_empty(),
        "{ours} hands load options:\n{said}"
    );
    let disk = &ours.path[..ours.path.len().saturating_sub(2)];
    assert_eq!(
        &ours.path[disk.len()..],
        atomos_s_entry().path.as_slice(),
        "{said}"
    );
    assert!(
        matches!(disk.first(), Some(node) if *node == Node::pci_root(0)),
        "{ours} names its disk by no path from the PCI root bridge:\n{said}"
    );
    let firmware_s: Vec<String> = entries
        .values()
        .filter(|entry| entry.made_by_the_firmware())
        .map(ToString::to_string)
        .collect();
    assert!(
        entries
            .values()
            .any(|entry| entry.made_by_the_firmware() && entry.path == disk),
        "{ours} names its disk otherwise than the firmware's own entries do: {firmware_s:?}\n{said}"
    );
}

#[test]
fn atomos_install_beside_as_root_sees_what_a_mount_of_the_esp_wrote_and_leaves_it_clean() {
    // Finding 8 of stage 3, on a real block device: the ESP written through
    // a mount of its own partition, then installed beside through the whole
    // disk -- whose page cache, read through it, held the FAT from before
    // the mount. As root, in a guest: a mounted ESP refused before a byte is
    // written, and an unmounted one installed onto with what the mount wrote
    // kept, fsck.fat finding nothing to say, the version's system entry
    // there and no Setup entry nor loader.conf on the shared ESP (roadmap
    // M8.32: its loader settings are the other system's, so nothing keeps
    // Setup from being started by itself). And the boot entry written
    // through the kernel's own efivarfs on OVMF under Secure Boot -- what
    // the kernel's `validate_load_option` lets through, as real firmware
    // keeps it -- read back there, first in the boot order, naming the disk
    // by the path OVMF's own entry for it names it by (decision 0102), and
    // starting atomos from the disk when the guest starts again.
    let _machines = declared(one_guest());
    let at = workspace();
    let parts = Parts::fetched();
    let booted = vm_disk(&at, &beside_guest_image(&parts), Vec::new());
    let disk = at.join("disk.raw");
    let theirs = another_system_s_disk(&disk);

    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![booted_from(&booted), beside(&disk, Bus::Virtio, 0)],
            ports: vec![probe_data::port(&at)],
            ..described(&at)
        },
    );
    // Two starts: the guest that installs, and atomos after it, which
    // powers the machine off when its init is done.
    let said = plain(&machine.finished(Timeout::Scenario.duration()));
    drop(machine);
    let (installing, started) = said
        .split_once("PROBE rebooting")
        .unwrap_or_else(|| panic!("the guest did not reach the end of its script:\n{said}"));
    let probe = reported(installing);

    assert!(
        probe.contains_key("theirs"),
        "the other system's entry was not written through efivarfs:\n{said}"
    );
    assert_ne!(
        probe.get("mounted").copied(),
        Some("0"),
        "installed beside a mounted ESP:\n{said}"
    );
    for (key, what) in [
        // The ESP's refusal, not the disk's: a disk another system's
        // partition on it is mounted from is admitted beside it
        // (SharedDiskBeside), and only the partition written beneath a
        // filesystem is refused.
        ("refusal", "the refusal does not name the ESP's mount"),
        ("table", "the table changed before the refusal"),
    ] {
        assert!(probe.contains_key(key), "{what}:\n{said}");
    }
    assert_eq!(
        probe.get("installed").copied(),
        Some("0"),
        "the installation failed:\n{said}"
    );
    assert!(
        probe.contains_key("secure_boot"),
        "the summary does not say Secure Boot:\n{said}"
    );
    assert!(
        probe.contains_key("hardware"),
        "the machine was not held to what the image needs:\n{said}"
    );
    let pieces = probe_data::received(&at)
        .unwrap_or_else(|error| panic!("the probe: {}\n{said}", atomos_error::said(&error)));
    started_by_its_entry(&probe, &pieces, started, &said);
    assert_eq!(
        probe.get("fsck").copied(),
        Some("0"),
        "fsck.fat found the ESP wanting:\n{said}"
    );
    for (key, what) in [
        (
            "fsinfo",
            "the information sector's free count is not the table's",
        ),
        ("old", "the file deleted through the mount is back"),
        ("uki", "the version's UKI is not on the ESP"),
        (
            "entries",
            "the version's system entry is not on the ESP, or a Setup entry, a staged \
             entry or a loader.conf is",
        ),
    ] {
        assert!(probe.contains_key(key), "{what}:\n{said}");
    }
    assert_eq!(
        probe.get("new").copied(),
        Some("written"),
        "the file written through the mount is gone:\n{said}"
    );
    // Read back here too: the ESP as the guest left it, and the other
    // system's filesystem as it was.
    let file = std::fs::File::open(&disk).expect("the disk");
    let esp =
        atomos_fat::edit::Editor::open(&file, THEIR_ESP.0 * 512, THEIR_ESP.1 * 512).expect("FAT32");
    let read = |path: &str| esp.file(path, WHOLE).expect("read");
    assert_eq!(read("EFI/OTHER/NEW.TXT"), Some(b"written\n".to_vec()));
    assert_eq!(read("EFI/OTHER/OLD.TXT"), None);
    // Of the entries the system's alone, and no loader settings of atomos's
    // on an ESP another system shares.
    assert!(read(&format!("loader/entries/atomos_{VERSION}.conf")).is_some());
    for absent in [
        format!("loader/entries/atomos_{VERSION}-setup.conf"),
        "loader/entries/SYSTEM.NEW".to_owned(),
        "loader/loader.conf".to_owned(),
    ] {
        assert_eq!(read(&absent), None, "{absent} on the shared ESP");
    }
    assert_eq!(
        read("EFI/BOOT/BOOTX64.EFI"),
        Some(b"MZ, the other system's boot loader".to_vec()),
        "not atomos's to write"
    );
    let mut now = vec![0; theirs.len()];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut now, THEIRS.0 * 512).expect("read");
    assert!(now == theirs, "their filesystem changed");
}
