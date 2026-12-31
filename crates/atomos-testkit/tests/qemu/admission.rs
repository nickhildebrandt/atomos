// SPDX-License-Identifier: Apache-2.0

//! `atomos install` as root onto two block devices of a guest's own, the
//! second in use (decision 0133; archreview-r12 R12-2): every disk admitted
//! before any is written, a refusal of the second leaving the first exactly
//! as it was, and the installation onto both once they are released.

use std::path::Path;

use atomos_image::initramfs::Content as Entry;
use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{
    Machine, beside, booted_from, described, plain, serial_number, workspace,
};
use atomos_testkit::timeout::Timeout;

use super::{
    BEFORE, CHOICES, PROBE, PROJECT, Parts, STALE, add_with_its_libraries, another_system_s_disk,
    disk_guest, finished_builds, firmware, measured_script, reported, uki_of, vm_disk,
    with_finished_builds,
};

/// The machine `box` of [`admitted_guest`]: [`CHOICES`], a pool mirrored
/// over two disks, which `atomos install` writes one after the other, and
/// the share of memory that caches it, which a machine with a pool chooses
/// -- its boot set of one disk, so that the second carries its member
/// alone (roadmap M19.31), the finding of it acknowledged by the digest of
/// its facts, as the refusal of it says to copy.
fn a_pool_of_two() -> String {
    format!(
        "{CHOICES}file_cache: 50%\nboot:\n  disks: 1\npools:\n  - name: data\n    disks: 2\n    \
         datasets:\n      - name: srv\n        path: /srv\nacknowledge:\n  - warning: \
         boot-without-redundancy\n    digest: \
         0fc616e9c2d89e08e401fc99a12fbd0e692175b59f742b106e4816b405336b60\n    because: a test's \
         machine, whose disks are thrown away with it\n"
    )
}

/// The disks of `box` as an installation writes them by their roles
/// (decision 0061 as amended 2026-12-20, roadmap M19.31): `boot`, of the
/// boot set, holding the UKI `built` and, after the boot region, the
/// member `data:1`; `alone` the member `data:2` from its first mebibyte,
/// and nothing else -- both members of one size, as each pool's members
/// are. `said` is the guest's, said with a failure.
fn laid_by_role(boot: &Path, alone: &Path, built: &[u8], said: &str) {
    use std::os::unix::fs::FileExt as _;
    assert_eq!(
        atomos_image::read::image(boot)
            .unwrap_or_else(|error| panic!("{}\n{said}", atomos_error::said(&error)))
            .uki,
        built,
        "{} does not hold the UKI built",
        boot.display()
    );
    let sector = atomos_boot_disk::sector::Size::Bytes512;
    let held = |at: &Path| {
        let mut front = vec![0; atomos_boot_disk::gpt::front_bytes(sector)];
        std::fs::File::open(at)
            .and_then(|file| file.read_exact_at(&mut front, 0))
            .expect("its table read");
        atomos_boot_disk::gpt::read(&front, sector)
            .unwrap_or_else(|error| {
                panic!("{}: {}\n{said}", at.display(), atomos_error::said(&error))
            })
            .held()
    };
    let (boot, alone) = (held(boot), held(alone));
    let names = |held: &[atomos_boot_disk::gpt::Held]| {
        held.iter().map(|one| one.name.clone()).collect::<Vec<_>>()
    };
    assert_eq!(
        names(&boot),
        [
            "EFI System",
            "atomos-a",
            "atomos-a-verity",
            "atomos-b",
            "atomos-b-verity",
            "data:1"
        ],
        "{said}"
    );
    assert_eq!(names(&alone), ["data:2"], "{said}");
    assert_eq!(alone[0].extent.first(), 2048, "from its first mebibyte");
    assert_eq!(
        alone[0].extent.sectors(),
        boot[5].extent.sectors(),
        "the pool's members of one size"
    );
}

/// How large each disk of [`admitted_guest`] is: room for the ESP, both
/// slots and a member of the pool (decision 0061), sparse on the host.
const ADMITTED_DISK: u64 = 24 << 30;

/// What PID 1 does in the guest that installs the machine `box` onto two
/// whole disks of its own, as root, the second in use each time: the
/// shipped `atomos`, under `--yes` as a script runs it, its finished build
/// named. `/dev/vdb` is its first disk every time; the second is `/dev/vdc`,
/// a partition of which -- another system's ESP -- is mounted, then
/// `/dev/vdd`, held by the kernel as swap, which no mount shows, then that
/// partition of `/dev/vdc` itself, named instead of its disk. The first MiB
/// of each second disk -- where an installation writes first, its table --
/// reported before and after, and both disks released: installed onto
/// `/dev/vdc` and `/dev/vdd`, the control that the command writes a disk it
/// admits. The device links udev would make under `/dev/block` made by
/// hand, as nothing else here would.
fn admitted_guest() -> String {
    r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
for module in virtio_blk fat vfat nls_cp437 nls_ascii nls_utf8; do
    $B insmod /modules/$module.ko.xz
done
n=0
while { [ ! -b /dev/vdb ] || [ ! -b /dev/vdc1 ] || [ ! -b /dev/vdd ]; } && [ $n -lt 100 ]; do
    $B usleep 100000; n=$((n + 1))
done
$B mkdir -p /dev/block /cache /theirs
for device in /sys/class/block/*; do
    $B ln -s ../$($B basename $device) /dev/block/$($B cat $device/dev)
done
$B mount -t tmpfs tmpfs /cache
start() { $B dd if=$1 bs=1048576 count=1 status=none | $B sha256sum | $B cut -d ' ' -f 1; }
install() {
    /usr/bin/atomos --yes install /project/box.atomos.yaml --settings /project/box.settings.yaml \
        --image /build/box.efi --disk ADMISSION-1=$1 --disk ADMISSION-2=$2 --cache /cache \
        --for-another-machine
}
$B mount -t vfat -o ro /dev/vdc1 /theirs && echo "PROBE vdc1-mounted"
$B mkswap /dev/vdd > /dev/null && $B swapon /dev/vdd && echo "PROBE vdd-swap"
vdc=$(start /dev/vdc)
vdd=$(start /dev/vdd)
for case in mounted:/dev/vdc held:/dev/vdd partition:/dev/vdc1; do
    install /dev/vdb ${case#*:} > /${case%%:*}.txt 2>&1
    echo "PROBE ${case%%:*} $?"
    $B cat /${case%%:*}.txt
done
[ "$(start /dev/vdc)" = "$vdc" ] && echo "PROBE vdc-unchanged"
[ "$(start /dev/vdd)" = "$vdd" ] && echo "PROBE vdd-unchanged"
$B umount /theirs
$B swapoff /dev/vdd
install /dev/vdc /dev/vdd > /installed.txt 2>&1
echo "PROBE installed $?"
$B cat /installed.txt
$B sync
echo PROBE done
$B poweroff -f
"#
    .to_owned()
}

/// The UKI of the guest that installs `box` by `script`
/// ([`admitted_guest`], [`serial_guest`]): the script, busybox, the modules
/// of FAT, the shipped `atomos`, and the project and finished build of
/// `box`, whose settings put its boot set on the disk `ADMISSION-1` and
/// its pool on it and on `ADMISSION-2`. The UKI of `box`'s build beside.
fn admitted_guest_image(parts: &Parts, script: &str) -> (Vec<u8>, Vec<u8>) {
    let mut fs = disk_guest(parts, script);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    for module in [
        "fs/fat/fat.ko.xz",
        "fs/fat/vfat.ko.xz",
        "fs/nls/nls_cp437.ko.xz",
        "fs/nls/nls_ascii.ko.xz",
        "fs/nls/nls_utf8.ko.xz",
    ] {
        let name = module.rsplit('/').next().unwrap_or(module);
        fs.add(
            &format!("modules/{name}"),
            0o644,
            Entry::File(parts.module(module)),
        )
        .unwrap();
    }
    add_with_its_libraries(
        &mut fs,
        "usr/bin/atomos",
        std::fs::read(atomos_testkit::measured::programs().join("atomos"))
            .expect("atomos is readable"),
    );
    let project = PROJECT.replace("  - name: laptop\n", "  - name: box\n");
    let mut builds = finished_builds(parts, (&project, &a_pool_of_two()), &[("box", PROBE)]);
    builds.push((
        "project/box.settings.yaml".to_owned(),
        b"hostname: box\nboot: [ADMISSION-1]\npools:\n  - pool: data\n    disks: \
          [ADMISSION-1, ADMISSION-2]\n"
            .to_vec(),
    ));
    let uki = builds
        .iter()
        .find(|(path, _)| path == "build/box.efi")
        .map(|(_, uki)| uki.clone())
        .expect("box's UKI");
    with_finished_builds(&mut fs, builds);
    // Measured in a measured run: the guest runs `atomos`.
    let line = measured_script(
        parts,
        &mut fs,
        &format!("console=ttyS0 panic=1 {}", atomos_testkit::qemu::FITTING),
    );
    (uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes()), uki)
}

/// A disk at `at` of [`ADMITTED_DISK`], sparse, holding [`BEFORE`] at each
/// of [`STALE`] and nothing anywhere else.
fn a_disk_with_something_on_it(at: &Path) {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::File::create(at).expect("a writable workspace");
    file.set_len(ADMITTED_DISK).expect("a sparse disk");
    for (offset, length) in STALE {
        file.write_all_at(&vec![BEFORE; length], offset)
            .expect("something on it");
    }
}

/// Whether the disk at `at` holds, byte for byte, what
/// [`a_disk_with_something_on_it`] made it hold: as long, [`BEFORE`] within
/// each of [`STALE`] and zeroes everywhere else. Read where its file holds
/// data, as its file system says (`SEEK_DATA`, `SEEK_HOLE`): a hole reads
/// as zeroes.
fn exactly_as_made(at: &Path) -> bool {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::File::open(at).expect("the disk");
    let length = file.metadata().expect("its size").len();
    let expected = |offset: u64| {
        if STALE
            .iter()
            .any(|(start, length)| (*start..*start + *length as u64).contains(&offset))
        {
            BEFORE
        } else {
            0
        }
    };
    let mut at = 0;
    while at < length {
        let Ok(data) = atomos_syscall::fs::seek(&file, atomos_syscall::fs::SeekFrom::Data(at))
        else {
            break;
        };
        let hole = atomos_syscall::fs::seek(&file, atomos_syscall::fs::SeekFrom::Hole(data))
            .expect("the end of what it holds");
        // A mebibyte at a time: what an installation wrote may be
        // gigabytes.
        let mut from = data;
        while from < hole {
            let mut piece = vec![0; usize::try_from((hole - from).min(1 << 20)).expect("small")];
            file.read_exact_at(&mut piece, from).expect("read");
            if (from..)
                .zip(&piece)
                .any(|(offset, byte)| *byte != expected(offset))
            {
                return false;
            }
            from += piece.len() as u64;
        }
        at = hole;
    }
    length == ADMITTED_DISK
}

#[test]
fn atomos_install_admits_every_disk_before_it_writes_any_and_a_refusal_writes_nothing() {
    // Decision 0133 (every check before the first byte, "nothing has been
    // written" said only where it is true) and draft 0285's CLI-055 (what
    // would stop a command is checked before its first step), as root onto
    // block devices, which no host test may do. A pool of two disks, the
    // second in use three ways -- a partition of it mounted, the disk held
    // by the kernel as swap, which no mount shows, a partition named for
    // the disk -- refused each time while the first disk is still exactly
    // what it was, and the refusal naming the second disk and why;
    // released, both are written (the control). Before admission came
    // first, the first disk was overwritten and only then was the second
    // refused, its message saying nothing had been written.
    let at = workspace();
    let parts = Parts::fetched();
    let (uki, built) = admitted_guest_image(&parts, &admitted_guest());
    let disk = vm_disk(&at, &uki, Vec::new());
    let (first, mounted, held) = (
        at.join("first.raw"),
        at.join("mounted.raw"),
        at.join("held.raw"),
    );
    a_disk_with_something_on_it(&first);
    assert!(exactly_as_made(&first), "the oracle holds the disk as made");
    another_system_s_disk(&mounted);
    std::fs::File::create(&held)
        .and_then(|file| file.set_len(ADMITTED_DISK))
        .expect("a sparse disk");

    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            disks: vec![
                booted_from(&disk),
                beside(&first, Bus::Virtio, 0),
                beside(&mounted, Bus::Virtio, 1),
                beside(&held, Bus::Virtio, 2),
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
    // The second disk in use as the test says, or it proves nothing.
    for state in ["vdc1-mounted", "vdd-swap"] {
        assert!(
            said.contains(&format!("PROBE {state}")),
            "the guest's second disk is not in use as the test is about ({state}):\n{said}"
        );
    }
    for (case, why) in [
        (
            "mounted",
            "the disk ADMISSION-2 of the pool data: /dev/vdc is in use -- mounted at /theirs -- \
             and nothing has been written",
        ),
        (
            "held",
            "the disk ADMISSION-2 of the pool data: /dev/vdd could not be opened for this program \
             alone -- something holds it, a swap, a RAID or a volume group -- and nothing has \
             been written",
        ),
        (
            "partition",
            "the disk ADMISSION-2 of the pool data: /dev/vdc1 is a partition, and a disk is \
             written whole",
        ),
    ] {
        assert_eq!(
            probe.get(case).copied(),
            Some("1"),
            "the installation with its second disk {case} was not refused:\n{said}"
        );
        assert!(
            said.contains(why),
            "the refusal ({case}) does not name the second disk and why:\n{said}"
        );
    }
    for unchanged in ["vdc-unchanged", "vdd-unchanged"] {
        assert!(
            said.contains(&format!("PROBE {unchanged}")),
            "a refused installation wrote its second disk:\n{said}"
        );
    }
    assert!(
        exactly_as_made(&first),
        "a refused installation wrote its first disk:\n{said}"
    );
    // The control: released, both disks written, each by its role.
    assert_eq!(
        probe.get("installed").copied(),
        Some("0"),
        "the installation onto released disks did not succeed:\n{said}"
    );
    laid_by_role(&mounted, &held, &built, &said);
}

/// What PID 1 does in the guest that installs the machine `box` onto two
/// whole disks of its own whose serials the kernel shows, `/dev/vdb`
/// carrying `ADMISSION-1` and `/dev/vdc` `ADMISSION-2`, and nothing that
/// runs udev: first with `--disk` naming each for the other's serial, the
/// swap a typo makes, then as they are -- the control that a disk its
/// serial identifies is written. The serials the kernel shows, and the
/// first MiB of each disk -- its first sector among it, where an
/// installation writes first -- reported before and after the swap.
fn serial_guest() -> String {
    r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
for module in virtio_blk fat vfat nls_cp437 nls_ascii nls_utf8; do
    $B insmod /modules/$module.ko.xz
done
n=0
while { [ ! -b /dev/vdb ] || [ ! -b /dev/vdc ]; } && [ $n -lt 100 ]; do
    $B usleep 100000; n=$((n + 1))
done
$B mkdir -p /dev/block /cache
for device in /sys/class/block/*; do
    $B ln -s ../$($B basename $device) /dev/block/$($B cat $device/dev)
done
$B mount -t tmpfs tmpfs /cache
start() { $B dd if=$1 bs=1048576 count=1 status=none | $B sha256sum | $B cut -d ' ' -f 1; }
install() {
    /usr/bin/atomos --yes install /project/box.atomos.yaml --settings /project/box.settings.yaml \
        --image /build/box.efi --disk ADMISSION-1=$1 --disk ADMISSION-2=$2 --cache /cache \
        --for-another-machine
}
echo "PROBE serials $($B cat /sys/block/vdb/serial) $($B cat /sys/block/vdc/serial)"
vdb=$(start /dev/vdb)
vdc=$(start /dev/vdc)
install /dev/vdc /dev/vdb > /swapped.txt 2>&1
echo "PROBE swapped $?"
$B cat /swapped.txt
[ "$(start /dev/vdb)" = "$vdb" ] && echo "PROBE vdb-unchanged"
[ "$(start /dev/vdc)" = "$vdc" ] && echo "PROBE vdc-unchanged"
install /dev/vdb /dev/vdc > /installed.txt 2>&1
echo "PROBE installed $?"
$B cat /installed.txt
$B sync
echo PROBE done
$B poweroff -f
"#
    .to_owned()
}

#[test]
fn atomos_install_refuses_a_disk_named_for_a_serial_it_does_not_carry_before_writing_any() {
    // archreview-r19 R19-7 on R12-2's admission, as root onto block
    // devices, which no host test may do: two virtio disks with the
    // serials `ADMISSION-1` and `ADMISSION-2` (each disk's `serial`
    // property), as the kernel shows them, named by `--disk` each for the
    // other's serial. Refused before anything is written, naming the path
    // and both serials; the first MiB of both disks the same bytes before
    // and after (the oracle). Named as they are, both are written (the
    // control): the rule refuses the wrong disk, not the right one.
    let at = workspace();
    let parts = Parts::fetched();
    let (uki, built) = admitted_guest_image(&parts, &serial_guest());
    let disk = vm_disk(&at, &uki, Vec::new());
    let (first, second) = (at.join("first.raw"), at.join("second.raw"));
    a_disk_with_something_on_it(&first);
    a_disk_with_something_on_it(&second);
    let with_serial = |file: &Path, slot: usize, serial: &str| atomos_qemu::machine::Disk {
        serial: Some(serial_number(serial)),
        ..beside(file, Bus::Virtio, slot)
    };
    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            disks: vec![
                booted_from(&disk),
                with_serial(&first, 0, "ADMISSION-1"),
                with_serial(&second, 1, "ADMISSION-2"),
            ],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Scenario.duration()));
    drop(machine);
    let probe = reported(&said);
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    // The disks carry the serials the test is about, as the kernel shows
    // them, or it proves nothing.
    assert!(
        said.contains("PROBE serials ADMISSION-1 ADMISSION-2"),
        "the guest's disks do not show the serials the test gave them:\n{said}"
    );
    assert_eq!(
        probe.get("swapped").copied(),
        Some("1"),
        "the installation onto swapped disks was not refused:\n{said}"
    );
    assert!(
        said.contains(
            "the disk ADMISSION-1 of the boot set and of the pool data: /dev/vdc is not the disk \
             whose serial is ADMISSION-1: the kernel shows the serial ADMISSION-2 -- and nothing \
             has been written"
        ),
        "the refusal does not name the path and both serials:\n{said}"
    );
    for unchanged in ["vdb-unchanged", "vdc-unchanged"] {
        assert!(
            said.contains(&format!("PROBE {unchanged}")),
            "a refused installation wrote a disk ({unchanged}):\n{said}"
        );
    }
    // The control: named as they are, both written, each said by its
    // serial and laid out by its role.
    assert_eq!(
        probe.get("installed").copied(),
        Some("0"),
        "the installation onto the disks their serials name did not succeed:\n{said}"
    );
    for named in ["/dev/vdb (ADMISSION-1), ", "/dev/vdc (ADMISSION-2), "] {
        assert!(
            said.contains(named),
            "the installation does not say {named:?} by its serial:\n{said}"
        );
    }
    laid_by_role(&first, &second, &built, &said);
}
