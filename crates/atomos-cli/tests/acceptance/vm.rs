// SPDX-License-Identifier: Apache-2.0

//! A virtual machine built as the disk it boots from: its project, its
//! filesystems and disks, and its pool.

use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_testkit::qemu::{Beside, Firmware, Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::atomos_test::broke_as_it_should;
use super::booted::tail;
use super::building::{around, shipped, tested};

/// The virtual machine example.
pub(crate) const VM_CONFIGURATION: &str = "../../examples/ci/runner.atomos.yaml";

/// The project of the example machine `example`, copied into `at`: a test
/// writes the machine's file there, changed, and builds it as a machine of
/// its project.
pub(crate) fn in_its_project(at: &Path, example: &str) {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(example)
        .with_file_name(atomos_config::project::FILE);
    std::fs::copy(&project, at.join(atomos_config::project::FILE)).expect("the project");
}

/// A configuration written whole -- a fixture, a variant, a test's own --
/// made the project of one machine it is (Q-271), in `at`: the machine's
/// file, which a command reads. A fixture keeps a machine whole, as the
/// tests compose it; booted, it is a machine of a project, as every one is
/// (`atomos_testkit::project`, which a test of `atomos-modules` holds to
/// claiming what the file claims).
pub(crate) fn as_a_project(at: &Path, single: &str) -> PathBuf {
    let (project, machine) = atomos_testkit::project::split(single);
    let name = project
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("name: "))
        .expect("the project's name, its machine's")
        .to_owned();
    std::fs::create_dir_all(at).expect("a directory for the project");
    std::fs::write(at.join(atomos_config::project::FILE), project).expect("the project");
    let file = at.join(format!("{name}.atomos.yaml"));
    std::fs::write(&file, machine).expect("the machine");
    file
}

/// The machine whose file is `machine`, assembled with the project beside
/// it as a build assembles it.
pub(crate) fn assembled(machine: &Path) -> atomos_config::schema::Config {
    use atomos_config::project;
    let at = machine.with_file_name(project::FILE);
    let read = project::read(
        &at.display().to_string(),
        &std::fs::read_to_string(&at).expect("the project"),
    )
    .expect("the project reads");
    let file = machine
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let entry = read
        .machines
        .iter()
        .find(|entry| entry.file() == file)
        .expect("the machine's entry");
    let path = machine.display().to_string();
    let own = project::machine(
        &path,
        &std::fs::read_to_string(machine).expect("the machine"),
        entry,
    )
    .expect("the machine reads");
    project::assemble(&read, &at.display().to_string(), entry, own, &path)
        .expect("the machine assembles")
}

/// The UUID of the filesystem the virtual machine mounts by its UUID.
pub(crate) const CACHE_UUID: &str = "0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b";

/// A file of 128 MiB in `at` made a filesystem by this command, which is
/// given the file last: one somebody else made, for a machine to find.
pub(crate) fn filesystem(at: &Path, name: &str, command: &[&str]) -> PathBuf {
    let file = at.join(name);
    std::fs::File::create(&file)
        .and_then(|made| made.set_len(128 << 20))
        .expect("a file for the filesystem");
    let made = Command::new(command[0])
        .args(&command[1..])
        .arg(&file)
        .output()
        .expect("the filesystem's tool runs");
    assert!(
        made.status.success(),
        "{}: {}",
        command[0],
        String::from_utf8_lossy(&made.stderr)
    );
    file
}

/// An empty raw disk of 64 MiB in `at`: one of the two beside a virtual
/// machine's own that answer for their health as real ones do (V5), a SATA
/// disk and an `NVMe` one, which smartd watches.
pub(crate) fn empty_disk(at: &Path, name: &str) -> PathBuf {
    let disk = at.join(name);
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(64 << 20))
        .expect("an empty disk");
    disk
}

/// smartd found both disks that answer SMART, under its confinement: what its
/// claim asks of each disk smartctl finds -- and here they are, so that the
/// claim did not hold over none.
pub(crate) fn smartd_watches_both(said: &str) {
    for disk in ["/dev/sda", "/dev/nvme0"] {
        assert!(
            said.lines()
                .any(|line| line.contains(&format!("Device: {disk}"))
                    && line.contains("Adding to \"monitor\" list")),
            "smartd does not watch {disk}:\n{}",
            tail(said)
        );
    }
}

/// systemd keeps the bench's watchdog, as its claim asks where there is one --
/// and here there is, so that the claim did not hold over none.
pub(crate) fn the_watchdog_is_kept(said: &str) {
    assert!(
        said.contains("Watchdog running with a hardware timeout of 1min")
            || said.contains("Watchdog running with a timeout of 1min"),
        "systemd does not keep the watchdog:\n{}",
        tail(said)
    );
}

/// What the virtual machine booted from its disk must answer, not only not
/// fail: its two filesystems somebody else made, its pool looked after (V5)
/// -- scrubbed under its confinement, its devices' error counters nought --
/// on a bench, its disks that answer SMART watched and healthy, smartd under
/// its ceiling, its memory's error counters checked, its watchdog kept, its
/// sensors watched -- and its kiosk.
pub(crate) const ANSWERED_ON_ITS_DISK: [&str; 24] = [
    "mounts:filesystem/srv/cache",
    "mounts:filesystem/var/lib/builds",
    "mounts:subvolume/var/lib/builds",
    "mounts:confined/srv/cache",
    "storage:scrubbed_monthly/data",
    "storage:scrubs/data",
    "storage:balanced_monthly/data",
    "storage:balances/data",
    "storage:trimmed/data",
    "storage:room_watched/data",
    "storage:room/data",
    "storage:errors_watched/data",
    "storage:device_errors/data",
    "health:disks_watched",
    "health:disks_healthy",
    "health:memory_errors_watched",
    "health:memory_errors",
    "health:watchdog",
    "health:sensors_watched",
    "health:sensors_within_limits",
    "hardening:confined/smartmontools.service",
    "kiosk:shows",
    "kiosk:display",
    "kiosk:hardened",
];

/// A machine built as a disk, booted once more from a disk around the image
/// made from it to break what it claims (Q-230), with the disks `beside` it:
/// each claim that held broken, asked, mended and asked again, as it should.
pub(crate) fn broken_again(file: &Path, beside: &[Beside<'_>], at: &Path) {
    let breaking = at.join("breaking.qcow2");
    around(
        &breaking,
        &atomos_engine::deliver::tested(
            &atomos_image::read::image(file)
                .unwrap_or_else(|why| panic!("the disk: {why}"))
                .uki,
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            atomos_engine::deliver::TestParts {
                shadow: None,
                breaking: true,
                short: false,
                aired: &[],
            },
        )
        .unwrap_or_else(|why| panic!("the image made from it to break it: {why}")),
    );
    let machine =
        Machine::boot_disk_on_a_bench(&Firmware::find(), tested(file, &breaking), beside, at, 2048);
    broke_as_it_should(&plain(
        &machine.until(&["TESTD broken summary"], Timeout::Scenario.duration()),
    ));
}

/// The second partition of a qcow2 disk -- a virtual machine's first pool --
/// as a file of its own, which `btrfs check` must find whole: its generation.
pub(crate) fn the_pool_on(disk: &Path, at: &Path) -> u64 {
    let raw = at.join("after.img");
    let pool = at.join("pool.img");
    let converted = Command::new("qemu-img")
        .args(["convert", "-O", "raw", "-S", "4k"])
        .arg(disk)
        .arg(&raw)
        .status()
        .expect("qemu-img runs");
    assert!(converted.success(), "qemu-img convert");
    let listed = Command::new("partx")
        .args(["-g", "-o", "START,SECTORS", "--nr", "2"])
        .arg(&raw)
        .output()
        .expect("partx runs");
    let listed = String::from_utf8_lossy(&listed.stdout);
    let mut words = listed
        .split_whitespace()
        .map(|word| word.parse::<u64>().expect("a number"));
    let (start, sectors) = (
        words.next().expect("a start"),
        words.next().expect("a length"),
    );
    {
        use std::io::{Read, Seek, SeekFrom, Write};
        let mut from = std::fs::File::open(&raw).expect("the disk");
        let mut to = std::fs::File::create(&pool).expect("the pool");
        to.set_len(sectors * 512).expect("sized");
        from.seek(SeekFrom::Start(start * 512)).expect("seek");
        // Block by block, leaving what is zero a hole.
        let mut block = vec![0u8; 1 << 20];
        let mut left = sectors * 512;
        let mut written = 0u64;
        while left > 0 {
            let take = usize::try_from(left.min(block.len() as u64)).expect("a size");
            from.read_exact(&mut block[..take]).expect("read");
            if block[..take].iter().any(|byte| *byte != 0) {
                to.seek(SeekFrom::Start(written)).expect("seek");
                to.write_all(&block[..take]).expect("write");
            }
            written += take as u64;
            left -= take as u64;
        }
    }
    let _ = std::fs::remove_file(&raw);
    let check = Command::new("btrfs")
        .args(["check", "--readonly"])
        .arg(&pool)
        .output()
        .expect("btrfs check runs");
    assert!(
        check.status.success(),
        "btrfs check of the pool after the machine ran:\n{}{}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
    let superblock = Command::new("btrfs")
        .args(["inspect-internal", "dump-super"])
        .arg(&pool)
        .output()
        .expect("btrfs runs");
    let superblock = String::from_utf8_lossy(&superblock.stdout);
    let generation = superblock
        .lines()
        .find_map(|line| line.strip_prefix("generation"))
        .and_then(|rest| rest.trim().parse().ok())
        .expect("a generation");
    let _ = std::fs::remove_file(&pool);
    generation
}
