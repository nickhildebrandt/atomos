// SPDX-License-Identifier: Apache-2.0

//! A virtual machine, whose disk the installer writes from its build as the
//! one raw image every hypervisor imports, with the descriptor VMware reads
//! it through beside it (decision 0141 as amended, Q-427): its project, its
//! filesystems and disks, its pool, and its disk.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Disk};
use atomos_testkit::qemu::{Machine, Transcript, booted_from, described, failing, plain};
use atomos_testkit::timeout::Timeout;

use super::atomos_test::broke_as_it_should_on;
use super::booted::{every_claim_it_makes_about_itself, it_handed_over, tail};
use super::building::{
    Starting, around, built, created_on_its_member, enrolled_firmware, installer_written,
    listed_on, output, shipped, signed_as_built, signing_keys,
};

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

/// The project in `at` given its choice of whom a desktop asks where it is
/// (decision 0201): beaconDB, the recommended one, for a machine whose test
/// is not about where it is -- a project with a desktop session writes the
/// choice, or is refused, and no project chooses nobody (D-20261222-2231).
pub(crate) fn looked_up_as_recommended(at: &Path) {
    let project = at.join(atomos_config::project::FILE);
    let mut blocks = std::fs::read_to_string(&project).expect("the project");
    blocks.push_str("location:\n  lookup: beacondb\n");
    std::fs::write(&project, blocks).expect("the project's choice");
}

/// The fixture or example project whose machine's file is `machine` --
/// its path below the crate -- copied into `at`, the machine's file as
/// `changed` makes it of the fixture's own. Answers the machine's file,
/// which a command reads.
pub(crate) fn changed_in_its_project(
    at: &Path,
    machine: &str,
    changed: impl FnOnce(String) -> String,
) -> PathBuf {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(machine);
    std::fs::create_dir_all(at).expect("a directory for the project");
    in_its_project(at, machine);
    let file = at.join(fixture.file_name().expect("the machine's file's name"));
    std::fs::write(
        &file,
        changed(std::fs::read_to_string(&fixture).expect("the fixture")),
    )
    .expect("the machine");
    file
}

/// The machine's file `machine` -- its path below the crate -- that has no
/// project, as atomos's own prober has none, copied into `at` as the one
/// machine of a project that declares nothing else but the site every
/// machine stands at (decision 0100), on UTC -- the project atomos itself
/// reads such a machine in (`alone_s`) -- called as its file is named: what
/// a command is given, which never reads a machine alone.
/// Answers the machine's file.
pub(crate) fn alone_in_a_project(at: &Path, machine: &str) -> PathBuf {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(machine);
    let named = fixture.file_name().expect("the machine's file's name");
    let name = named
        .to_str()
        .and_then(|name| name.strip_suffix(".atomos.yaml"))
        .expect("a machine's file, named `<name>.atomos.yaml`");
    std::fs::create_dir_all(at).expect("a directory for the project");
    let file = at.join(named);
    std::fs::copy(&fixture, &file).expect("the machine");
    std::fs::write(
        at.join(atomos_config::project::FILE),
        // The facts a project a person wrote holds (Q-504), which the
        // project a machine is read in alone never asks for.
        format!(
            "{}organisation: Example Studio\ntitle: The tests' machine\nlanguage: en\n",
            atomos_config::project::alone_s(name)
        ),
    )
    .expect("the project");
    file
}

/// The machine whose file is `machine`, assembled with the project beside
/// it -- and every other machine of the project, each from its file -- as
/// a build assembles it.
pub(crate) fn assembled(machine: &Path) -> atomos_config::schema::Config {
    use atomos_config::project;
    let at = machine.with_file_name(project::FILE);
    let read = project::read(
        &at.display().to_string(),
        &std::fs::read_to_string(&at).expect("the project"),
    )
    .expect("the project reads");
    let files = read
        .machines
        .iter()
        .map(|entry| {
            let path = machine.with_file_name(entry.file());
            let own = project::image(
                &path.display().to_string(),
                &std::fs::read_to_string(&path).expect("the machine"),
            )
            .expect("the machine reads");
            (entry, path.display().to_string(), own)
        })
        .collect();
    let path = machine.display().to_string();
    project::assemble_every(&read, &at.display().to_string(), files)
        .expect("the machines assemble")
        .into_iter()
        .find_map(|(_, file, config)| (file == path).then_some(config))
        .expect("the machine is one of its project's")
}

/// `config` bound to its machine as `atomos test` binds it for the image
/// it builds, on the sockets its file names (the CLI's `machine::bound`):
/// each network on its socket, arriving tagged where the file says so. What
/// the image claims is derived from the configuration bound; one not bound
/// takes every network with a VLAN for tagged (`Config::tagged_vlan`), and
/// would ask for claims of tags the machine never sees. Its networks'
/// profiles, files no claim's id is derived from, are left out.
pub(crate) fn bound_as_built(
    mut config: atomos_config::schema::Config,
) -> atomos_config::schema::Config {
    let socketed: Vec<(String, String, bool)> = config
        .networks
        .iter()
        .filter_map(|network| {
            let socket = network.socket.as_ref()?;
            let tagged = network.tagged.as_ref().is_some_and(|tagged| tagged.value);
            Some((network.name.value.clone(), socket.value.clone(), tagged))
        })
        .collect();
    let hostname = config.host_name().to_owned();
    config
        .bind(atomos_config::machine::Machine {
            hostname,
            profiles: Vec::new(),
            bound: socketed.iter().map(|(name, _, _)| name.clone()).collect(),
            tagged: socketed
                .iter()
                .filter(|(_, _, tagged)| *tagged)
                .map(|(name, _, _)| name.clone())
                .collect(),
            bonds: Vec::new(),
            sockets: socketed
                .into_iter()
                .map(|(name, socket, _)| (name, socket))
                .collect(),
        })
        .expect("the machine's own name");
    config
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
    let made = atomos_testkit::run::command(command[0])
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
/// fail: its two filesystems somebody else made, and every mount it has held
/// to the machine's table of mounts; its pool, which it created
/// at this first start (Q-370), imported, and its dataset mounted; what a
/// machine with a pool is -- its host ID, its ARC, block cloning off,
/// Direct I/O off, `zed` confined, saying so and keeping its process ID
/// and state where its build placed them (decision 0054) -- on a bench,
/// its disks that answer SMART watched and healthy, smartd under its
/// ceiling, its memory's error counters checked, its watchdog kept, its
/// sensors watched, a panic's record written to the firmware's store with
/// room for it and read into the journal (decision 0250) -- and its kiosk.
pub(crate) const ANSWERED_ON_ITS_DISK: [&str; 30] = [
    "mounts:filesystem/srv/cache",
    "mounts:filesystem/var/lib/builds",
    "mounts:subvolume/var/lib/builds",
    "mounts:held",
    "storage:imported/data",
    "storage:disks/data",
    "storage:mounted/srv/work",
    "storage:owned/srv/work",
    "storage:hostid",
    "storage:arc",
    "storage:block_cloning_off",
    "storage:direct_io_off",
    "storage:zed_said",
    "storage:zed_runtime",
    "hardening:confined/zfs-zed.service",
    "health:disks_watched",
    "health:disks_healthy",
    "health:memory_errors_watched",
    "health:memory_errors",
    "health:watchdog",
    "health:sensors_watched",
    "health:sensors_within_limits",
    "health:crash_store",
    "health:crash_room",
    "health:crash_records_read",
    "health:crash_records_journalled",
    "hardening:confined/smartmontools.service",
    "kiosk:shows",
    "kiosk:display",
    "kiosk:hardened",
];

/// Claims of a machine, each with why.
type Claims<'a> = &'a [(&'a str, &'a str)];

/// A machine built as a disk, booted once more from a disk around the image
/// made from it to break what it claims (Q-230), on the hardware it was
/// booted on -- `like`, with the disks beside its own, its cards, its
/// screen and what it is taken for, a bench where it was one and a virtual
/// machine where it was that, whose hypervisor's clock is there again -- so
/// that what it claims of them is there again: each claim that held broken,
/// asked, mended and asked again, as it should -- but those `untrue` on
/// that hardware, each with why, which it tells the machine as well, and
/// those `unbreakable` there, which hold whatever their breaker takes.
pub(crate) fn broken_again(
    file: &Path,
    like: machine::Machine,
    at: &Path,
    (untrue, unbreakable): (Claims<'_>, Claims<'_>),
) {
    let breaking = at.join("breaking.qcow2");
    around(
        &breaking,
        &signed_as_built(
            at,
            &atomos_test_image::tested(
                &atomos_image::read::image(file)
                    .unwrap_or_else(|why| panic!("the disk: {why}"))
                    .uki,
                &atomos_test_image::fitting::TestFitting {
                    breaking: true,
                    ..atomos_test_image::fitting::TestFitting::alone(
                        &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
                    )
                },
            )
            .unwrap_or_else(|why| panic!("the image made from it to break it: {why}")),
        ),
        &listed_on(file),
        Starting::Disk(file),
    );
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), at),
        at,
        &machine::Machine {
            disks: [vec![booted_from(&breaking)], like.disks.clone()].concat(),
            credentials: like
                .credentials
                .iter()
                .cloned()
                .chain(failing(
                    &untrue.iter().map(|(claim, _)| *claim).collect::<Vec<_>>(),
                ))
                .collect(),
            ..like
        },
    );
    // As its holding boot is held: every claim, every unit.
    broke_as_it_should_on(
        &machine
            .until(&["TESTD broken summary"], Timeout::Scenario.duration())
            .plain(),
        &machine,
        untrue,
        unbreakable,
    );
}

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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): root's login over ssh, asked again every three seconds; the event it should wait on instead: sshd's readiness as the guest says it -- `Started ssh.service`, its unit's READY=1, on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once) -- after which the login is asked once"
        )]
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

/// The common name of the certificate at `path`, as `openssl` reads it.
pub(crate) fn common_name(path: &str) -> String {
    let subject = atomos_testkit::run::command("openssl")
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

/// Every claim about the pool `data` with its dataset at `/srv`, the journal
/// on it, the machine's own and `zed`'s: each answered `ok` in `round`, the
/// daemon's lines as its transcript holds them, and none failed. `data` is
/// one disk's and survives none, so no claim of its layout is made of it
/// (`storage:integrity`, as the storage expectations' `integrity` makes it
/// from `pools.survives`): a pool that survives nothing has nothing of the
/// kind to show.
pub(crate) fn every_pool_claim_holds(round: &impl AsRef<Transcript>) {
    let round = round.as_ref();
    let answers = super::booted::reported(round);
    for claim in [
        "storage:imported/data",
        "storage:disks/data",
        "storage:aligned/data",
        "storage:encrypted/data",
        "storage:mounted/srv",
        "storage:dataset/srv",
        "storage:owned/srv",
        "storage:owned/var/log/journal",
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
        "storage:block_cloning_off",
        "storage:direct_io_off",
        "storage:zed_said",
        "storage:zed_runtime",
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
        !answers
            .iter()
            .any(|line| line.contains(" storage:integrity/data ")),
        "a layout was claimed of a pool that survives no disk:\n{round}"
    );
    super::booted::every_failure_read(round);
    assert!(
        !answers
            .iter()
            .any(|line| super::booted::not_passed(line).is_some()),
        "a claim failed or was not judged once the pool was there:\n{round}"
    );
}

/// The memory the machine of [`written_raw_and_booted`] is started with, in
/// mebibytes, its pool's beside its system's: what a test of it declares its
/// machine at (`atomos_testkit::qemu::Machines`).
pub(crate) const MEMORY: std::num::NonZeroU64 = machine::mebibytes(2048);

/// The example virtual machine built in `at`, and its disk written from the
/// build by `atomos installer write`, laid out in `sector` sectors, as the
/// one sparse raw image every hypervisor imports and the flat VMDK
/// descriptor VMware reads it through beside it (decision 0141 as amended,
/// Q-427): the raw file measured sparse; the descriptor read by QEMU's own
/// VMDK reader, an independent one of the format, as a disk of the raw
/// file's size whose one flat extent is that file -- the disk read through
/// it the raw file, byte for byte, and what atomos reads out of it the
/// same; and a machine started from the raw disk, presented in those
/// sectors: the test image on its ESP, as `atomos test` starts a disk, the
/// pool created on the partition the installer marked as its member, and
/// every claim it makes held.
pub(crate) fn written_raw_and_booted(at: &Path, sector: atomos_image::sector::Size) {
    let configuration = at.join("runner.atomos.yaml");
    in_its_project(at, VM_CONFIGURATION);
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(VM_CONFIGURATION),
        &configuration,
    )
    .expect("the example");
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    built(at, &configuration.display().to_string(), false, None);
    let fitted = signed_as_built(
        at,
        &atomos_test_image::tested(
            &std::fs::read(output(at, "efi")).expect("the UKI"),
            &atomos_test_image::fitting::TestFitting::alone(
                &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
            ),
        )
        .unwrap_or_else(|why| panic!("the image made from it for a test: {why}")),
    );
    let disk = at.join("runner.img");
    let descriptor = at.join("runner.vmdk");
    let started = std::time::Instant::now();
    let said = installer_written(at, (&configuration, "runner"), (&disk, sector));
    let took = started.elapsed();
    // What it said, kept in the test's output: how long it took, how large
    // the disk is and what its file takes of the host's disk, its holes left
    // out (measurement 0205).
    let metadata = std::fs::metadata(&disk).expect("the disk written");
    let stored = std::os::unix::fs::MetadataExt::blocks(&metadata) * 512;
    println!("{said}");
    println!(
        "{} written by the command in {took:?}, a disk of {} bytes that takes {stored} bytes \
         of the host's disk",
        disk.display(),
        metadata.len()
    );
    assert!(
        said.contains(&format!("{sector} sectors")),
        "the installer did not say the sectors it laid {} out in:\n{said}",
        disk.display()
    );
    // Sparse, measured: the file takes what the build puts on the disk --
    // the UKI and the boot loader on its ESP, the system and its verity
    // partition in slot A -- and the tables around them, a partition
    // table and the ESP's two FATs and directories, each piece rounded to
    // the file system's block: 2.2 MB in 512-byte sectors on XFS
    // (measurement 0205), which 16 MiB more than covers; never its holes,
    // the rest of the disk, nor space the file system reserved for writes
    // past an end the file once had (`atomos_image::raw::write`).
    let held: u64 = ["efi", "loader.efi", "root.raw", "root-verity.raw"]
        .iter()
        .map(|ending| {
            std::fs::metadata(output(at, ending))
                .unwrap_or_else(|why| panic!("the build's {ending}: {why}"))
                .len()
        })
        .sum();
    println!("of which the build's files hold {held} bytes");
    assert!(
        stored <= held + (16 << 20),
        "{}: {stored} bytes stored of a disk of {}, of which the build's files hold {held}: \
         more than they and the tables take",
        disk.display(),
        metadata.len()
    );
    read_through_its_descriptor(&disk, &descriptor, metadata.len());
    assert_eq!(
        atomos_image::read::esp(&disk)
            .unwrap_or_else(|why| panic!("the ESP of {}: {why}", disk.display()))
            .sector,
        sector,
        "{}: the sectors it is laid out in",
        disk.display()
    );
    let place = at.join("started");
    std::fs::create_dir_all(&place).expect("a directory for the machine");
    let started_from = place.join("started-from.qcow2");
    around(
        &started_from,
        &fitted,
        &listed_on(&disk),
        Starting::Disk(&disk),
    );
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &place),
        &place,
        &machine::Machine {
            memory: MEMORY,
            disks: vec![Disk {
                block: sector.block(),
                ..booted_from(&started_from)
            }],
            ..described(&place)
        },
    );
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    it_handed_over(&said);
    created_on_its_member(&said, "data", &disk, "/dev/vda");
    every_claim_it_makes_about_itself(&said, &[], 30);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{}: {why}", disk.display()));
}

/// The raw disk `disk`, `length` bytes long, read through its descriptor
/// `descriptor` by QEMU's own VMDK reader, as VMware reads it: `qemu-img
/// info` finds a monolithic flat disk of that length whose one extent is
/// `disk`, flat; `qemu-img compare` finds the disk read through it and the
/// raw file identical; and the raw disk `qemu-img convert` reads out of it
/// holds what atomos reads out of the raw file itself: the UKI and what
/// starts it, the list of members on its ESP, every partition's GUID and
/// the sectors its table is laid out in.
fn read_through_its_descriptor(disk: &Path, descriptor: &Path, length: u64) {
    let qemu_img = |arguments: &[&std::ffi::OsStr]| {
        let out = atomos_testkit::run::command("qemu-img")
            .args(arguments)
            .output()
            .expect("qemu-img runs");
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (status, said) = qemu_img(&[
        "info".as_ref(),
        "--output=json".as_ref(),
        "-f".as_ref(),
        "vmdk".as_ref(),
        descriptor.as_ref(),
    ]);
    assert_eq!(status, Some(0), "{}: {said}", descriptor.display());
    for wanted in [
        format!("\"virtual-size\": {length}"),
        "\"create-type\": \"monolithicFlat\"".to_owned(),
        format!("\"filename\": \"{}\"", disk.display()),
        "\"format\": \"FLAT\"".to_owned(),
    ] {
        assert!(
            said.contains(&wanted),
            "{}: {wanted} not in:\n{said}",
            descriptor.display()
        );
    }
    let (status, said) = qemu_img(&[
        "compare".as_ref(),
        "-f".as_ref(),
        "vmdk".as_ref(),
        "-F".as_ref(),
        "raw".as_ref(),
        descriptor.as_ref(),
        disk.as_ref(),
    ]);
    assert!(
        status == Some(0) && said.contains("Images are identical"),
        "{}: {said}",
        descriptor.display()
    );
    let converted = disk.with_extension("by-qemu.raw");
    let (status, said) = qemu_img(&[
        "convert".as_ref(),
        "-f".as_ref(),
        "vmdk".as_ref(),
        "-O".as_ref(),
        "raw".as_ref(),
        descriptor.as_ref(),
        converted.as_ref(),
    ]);
    assert_eq!(status, Some(0), "{}: {said}", descriptor.display());
    let read = |path: &Path| {
        atomos_image::read::image(path).unwrap_or_else(|why| panic!("{}: {why}", path.display()))
    };
    let (by_atomos, by_qemu) = (read(disk), read(&converted));
    assert!(by_atomos.uki == by_qemu.uki, "{}: the UKI", disk.display());
    assert_eq!(
        format!("{:?}", by_atomos.started),
        format!("{:?}", by_qemu.started),
        "{}",
        disk.display()
    );
    assert_eq!(by_atomos.members, by_qemu.members, "{}", disk.display());
    assert_eq!(
        by_atomos.partitions,
        by_qemu.partitions,
        "{}",
        disk.display()
    );
    assert_eq!(
        atomos_image::read::sector(disk).expect("its table"),
        atomos_image::read::sector(&converted).expect("its table"),
        "{}",
        disk.display()
    );
    std::fs::remove_file(&converted).expect("removed");
}
