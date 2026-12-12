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
/// fail: its two filesystems somebody else made; what a machine with a pool
/// is before its pool is there -- its host ID, its ARC, `zed` confined and
/// saying so (decision 0054), the pool itself being one nothing creates yet
/// (M19.5) -- on a bench, its disks that answer SMART watched and healthy,
/// smartd under its ceiling, its memory's error counters checked, its
/// watchdog kept, its sensors watched -- and its kiosk.
pub(crate) const ANSWERED_ON_ITS_DISK: [&str; 19] = [
    "mounts:filesystem/srv/cache",
    "mounts:filesystem/var/lib/builds",
    "mounts:subvolume/var/lib/builds",
    "mounts:confined/srv/cache",
    "storage:hostid",
    "storage:arc",
    "storage:zed_said",
    "hardening:confined/zfs-zed.service",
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

/// What the runner's boot fails, and why: the import of its pool, which
/// finds no pool on the partition the build still writes as btrfs -- the
/// machine is to create it at its first start (Q-370, M19.5) -- and its
/// mount with it.
pub(crate) const NOT_IMPORTED_YET: &[(&str, &str)] = &[
    (
        "atomos-pool-import-data.service",
        "nothing creates the pool `data` yet (M19.5)",
    ),
    ("srv-work.mount", "the same pool"),
];

/// Wait until root logs in to `machine` at `port` by `key`: once sshd
/// answers, within a boot's patience.
pub(crate) fn root_logs_in(machine: &Machine, port: u16, key: &Path) {
    let until = std::time::Instant::now() + Timeout::Boot.duration();
    while !super::login::logged_in_as("root", port, key, "true").0 {
        assert!(
            std::time::Instant::now() < until,
            "root could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

/// The common name of the certificate at `path`, as `openssl` reads it.
pub(crate) fn common_name(path: &str) -> String {
    let subject = Command::new("openssl")
        .args([
            "x509",
            "-noout",
            "-subject",
            "-nameopt",
            "multiline",
            "-in",
            path,
        ])
        .output()
        .expect("openssl runs");
    String::from_utf8_lossy(&subject.stdout)
        .lines()
        .find_map(|line| line.trim().strip_prefix("commonName"))
        .and_then(|rest| rest.split_once('='))
        .map(|(_, name)| name.trim().to_owned())
        .expect("the certificate's common name")
}

/// Root, logged in at `port` by `key` once sshd answers, makes the pool
/// `data` on its partition as the machine is to at its first start (Q-370,
/// M19.5) -- `zpool create`, each of `datasets` with `mountpoint=legacy` --
/// and exports it, then runs `then`: what it said.
pub(crate) fn root_makes_the_pool(
    machine: &Machine,
    port: u16,
    key: &Path,
    datasets: &[&str],
    then: &str,
) -> String {
    root_logs_in(machine, port, key);
    let (made, answered) = super::login::logged_in_as(
        "root",
        port,
        key,
        &format!(
            "set -e; part=$(blkid -L data); wipefs -a -q \"$part\"; \
             zpool create -o ashift=12 -O mountpoint=none -O canmount=off -O compression=lz4 \
             -O atime=off -O xattr=sa -O acltype=posixacl data \"$part\"; \
             for dataset in {}; do zfs create -o mountpoint=legacy \"data/$dataset\"; done; \
             zpool export data; {then}",
            datasets.join(" ")
        ),
    );
    assert!(
        made,
        "the pool was not made:\n{answered}\n{}",
        tail(&plain(&machine.said()))
    );
    answered
}

/// Every claim about the pool `data` with its dataset at `/srv`, the journal
/// on it, the machine's own and `zed`'s: each answered `ok` in `round`, and
/// none failed.
pub(crate) fn every_pool_claim_holds(round: &str) {
    let answers = super::booted::reported(round);
    for claim in [
        "storage:imported/data",
        "storage:disks/data",
        "storage:integrity/data",
        "storage:encrypted/data",
        "storage:mounted/srv",
        "storage:dataset/srv",
        "storage:scrubbed_monthly/data",
        "storage:scrubs/data",
        "storage:trimmed_weekly/data",
        "storage:trims/data",
        "storage:errors_watched/data",
        "storage:device_errors/data",
        "storage:room_watched/data",
        "storage:room/data",
        "storage:hostid",
        "storage:arc",
        "storage:zed_said",
        "journal:dataset",
        "journal:noexec",
        "hardening:confined/zfs-zed.service",
        "hardening:running/zfs-zed.service",
    ] {
        assert!(
            answers
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{round}"
        );
    }
    assert!(
        !answers.iter().any(|line| line.starts_with("TESTD failed ")),
        "a claim failed once the pool was there:\n{round}"
    );
}
