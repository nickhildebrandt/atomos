// SPDX-License-Identifier: Apache-2.0

//! A disk's serial as udev writes it into the disk's links in
//! `/dev/disk/by-id` on each way into them, and every disk it names by one
//! found by the serial the machine's hardware record writes (roadmap
//! M19.67). A guest of Debian's kernel, its disks on virtio, `NVMe`, SATA,
//! USB and SCSI (QEMU's `scsi-hd`, with a world-wide name, a serial, or
//! both), their serials holding what udev's rules treat apart -- a space
//! within, white space at either end, a tab, a slash, a character beyond
//! ASCII, a comma, nothing but spaces -- runs the build machine's own udev,
//! Debian 13's as an image ships it, over them; then reads each disk's
//! serial as the record reads it ([`atomos_hardware::serial::shown`]) and
//! finds the disks by those serials as `atomos install` and atomos Setup
//! find the disks their settings name: settings naming them read by the
//! one reader, located (`installation::located`) and each held to its
//! serial (`serial::identified`). The links in
//! `/dev/disk/by-id` udev's database holds of each disk are kept as the
//! golden `tests/golden/serial-paths/by-id.tsv`: udev's own output, each
//! disk's serial written beside it.
//!
//! The guest's first process is this very test, run again there with the
//! libraries it needs: the kernel starts it with the test named and the
//! guest's variable set, and the guest restarts once it has said what it
//! found, which ends its QEMU ([`machine::Reboot::Ends`]).

use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_hardware::serial::{Rule, Shown, spelled};
use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_qemu::machine::{self, Bus, Disk};
use atomos_syscall::mount::{MountFlags, mount};
use atomos_syscall::system::{ModuleFlags, RebootCommand, finit_module, reboot};
use atomos_testkit::qemu::{
    Machine, Machines, booted_from, declared, described, plain, serial_number, workspace,
};
use atomos_testkit::timeout::Timeout;

use super::drivers::measured_script;
use super::{Parts, add_with_their_libraries, firmware, uki_of, vm_disk};

/// Set in the guest's environment, by the kernel's command line: the test
/// runs there as the guest's part.
const GUEST: &str = "ATOMOS_TESTKIT_SERIAL_PATHS_GUEST";

/// What each of the guest's findings follows on its console.
const SAID: &str = "@@serialpaths ";

/// The test, as the guest's first process is asked to run it.
const NAME: &str =
    "serial_paths::every_disk_udev_names_by_a_serial_is_found_by_the_serial_its_record_writes";

/// The golden of udev's links of each disk, below the crate.
const GOLDEN: &str = "tests/golden/serial-paths/by-id.tsv";

/// The modules the guest loads, in their order, each after those it needs:
/// the disks' drivers -- virtio's, `NVMe`'s, the chipset's AHCI and SCSI
/// disks', a USB stick's from its xHCI controller on, and virtio's SCSI
/// controller's.
const MODULES: [&str; 16] = [
    "drivers/block/virtio_blk.ko.xz",
    "drivers/nvme/common/nvme-auth.ko.xz",
    "drivers/nvme/host/nvme-core.ko.xz",
    "drivers/nvme/host/nvme.ko.xz",
    "drivers/scsi/scsi_common.ko.xz",
    "drivers/scsi/scsi_mod.ko.xz",
    "drivers/scsi/sd_mod.ko.xz",
    "drivers/ata/libata.ko.xz",
    "drivers/ata/libahci.ko.xz",
    "drivers/ata/ahci.ko.xz",
    "drivers/usb/common/usb-common.ko.xz",
    "drivers/usb/core/usbcore.ko.xz",
    "drivers/usb/host/xhci-hcd.ko.xz",
    "drivers/usb/host/xhci-pci.ko.xz",
    "drivers/usb/storage/usb-storage.ko.xz",
    "drivers/scsi/virtio_scsi.ko.xz",
];

/// The programs of the build machine's udev the guest runs, each where
/// Debian 13 installs it: the daemon and its tool, one program, and the
/// one 60-persistent-storage.rules runs for an ATA disk and a disk behind
/// a USB bridge that does not come out, and for a SCSI disk.
const UDEV: [&str; 3] = [
    "usr/bin/udevadm",
    "usr/lib/udev/ata_id",
    "usr/lib/udev/scsi_id",
];

/// The rules that name a disk's links in `/dev/disk/by-id`, where Debian
/// 13 installs them.
const RULES: &str = "usr/lib/udev/rules.d/60-persistent-storage.rules";

/// What a disk's serial is shown as by the record's reader, as a disk of
/// [`DISKS`] is to be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    /// The disk's own serial, spelled so.
    Disk(&'static str),
    /// Its USB bridge's, spelled so: a stick QEMU says does not come out.
    Bridge(&'static str),
    /// None: udev names the disk by no serial.
    Nothing,
}

/// The disks the guest is given beside the one it starts from, each on its
/// bus with the serial it answers with, if any, and what the record's
/// reader is to show of it -- by the rule that names its link (systemd
/// 257.13): `$attr{serial}` on virtio, under `string_escape=replace` on
/// `NVMe`, `ata_id`'s on SATA, `usb_id`'s on USB, whose sticks QEMU says
/// do not come out (`removable=off`, its default), so that the record
/// counts their serial a bridge's.
const DISKS: [(Bus, Option<&str>, Expected); 28] = [
    (Bus::Virtio, Some("SP V1"), Expected::Disk("SP_V1")),
    (Bus::Virtio, Some("  SP  V2  "), Expected::Disk("SP_V2")),
    (Bus::Virtio, Some("SP\tV3"), Expected::Disk("SP_V3")),
    // A slash nests the link below /dev/disk/by-id: no name there.
    (Bus::Virtio, Some("SP/V4"), Expected::Nothing),
    // One at the end, the link's path simplified, is dropped.
    (Bus::Virtio, Some("SPV5/"), Expected::Disk("SPV5")),
    (
        Bus::Virtio,
        Some("SP\u{dc}V6"),
        Expected::Disk("SP\u{dc}V6"),
    ),
    (Bus::Virtio, None, Expected::Nothing),
    (Bus::Nvme, Some("SP N1"), Expected::Disk("SP_N1")),
    (Bus::Nvme, Some("  SP  N2"), Expected::Disk("__SP__N2")),
    (Bus::Nvme, Some("SP\tN3"), Expected::Disk("SP_N3")),
    (Bus::Nvme, Some("SP/N4"), Expected::Disk("SP_N4")),
    (Bus::Nvme, Some("SP\u{dc}N5"), Expected::Disk("SP\u{dc}N5")),
    (Bus::Nvme, Some("   "), Expected::Nothing),
    (Bus::Sata, Some("SP A1"), Expected::Disk("SP_A1")),
    (Bus::Sata, Some("  SP  A2"), Expected::Disk("SP_A2")),
    (Bus::Sata, Some("SP\tA3"), Expected::Disk("SP_A3")),
    (Bus::Sata, Some("SP/A4"), Expected::Disk("SP_A4")),
    (Bus::Sata, Some("SP\u{dc}A5"), Expected::Disk("SP\u{dc}A5")),
    (Bus::Sata, Some(" "), Expected::Nothing),
    (Bus::Usb, Some("SP U1"), Expected::Bridge("SP_U1")),
    (Bus::Usb, Some("SP\tU2"), Expected::Nothing),
    // White space at either end and a slash: `usb_id`'s replace.
    (Bus::Usb, Some("  SP U3/ "), Expected::Bridge("SP_U3_")),
    // A character beyond ASCII and a comma, each refused alone.
    (Bus::Usb, Some("SP\u{dc},U4"), Expected::Nothing),
    // SCSI, as `scsi_id` names a disk: page 0x83's NAA before the
    // vendor's own designator QEMU makes of the serial.
    (
        Bus::Scsi {
            wwn: Some(0x5000_c500_15ea_71ac),
        },
        Some("SP C1"),
        Expected::Disk("5000c50015ea71ac"),
    ),
    (
        Bus::Scsi {
            wwn: Some(0x5000_c500_15ea_71ad),
        },
        None,
        Expected::Disk("5000c50015ea71ad"),
    ),
    (
        Bus::Scsi { wwn: None },
        Some("SP C3"),
        Expected::Disk("QEMU_QEMU_HARDDISK_SP_C3"),
    ),
    (
        Bus::Scsi { wwn: None },
        Some("  SP  C4"),
        Expected::Disk("QEMU_QEMU_HARDDISK_SP_C4"),
    ),
    (
        Bus::Scsi { wwn: None },
        Some("SP/C5"),
        Expected::Disk("QEMU_QEMU_HARDDISK_SP_C5"),
    ),
];

/// The disks' names the kernel gives them, the one the guest starts from
/// among them, whatever order it finds them in: what the guest waits for
/// udev to have handled.
const NAMES: [&str; 29] = [
    "vda", "vdb", "vdc", "vdd", "vde", "vdf", "vdg", "vdh", "nvme0n1", "nvme1n1", "nvme2n1",
    "nvme3n1", "nvme4n1", "nvme5n1", "sda", "sdb", "sdc", "sdd", "sde", "sdf", "sdg", "sdh", "sdi",
    "sdj", "sdk", "sdl", "sdm", "sdn", "sdo",
];

/// The sectors of the disk of [`DISKS`] at `index`: a size of its own, by
/// which the guest's findings are told apart.
fn disk_sectors(index: usize) -> u64 {
    (u64::try_from(index).expect("few") + 1) * 2048
}

/// The rule udev names the link of a disk on `bus` by.
fn link_rule(bus: Bus) -> Rule {
    match bus {
        Bus::Virtio | Bus::Bridged => Rule::Attribute,
        Bus::Nvme => Rule::Nvme,
        Bus::Sata => Rule::Ata,
        Bus::Usb | Bus::UsbRemovable => Rule::Usb,
        Bus::Scsi { .. } => Rule::Scsi,
    }
}

/// The word of `bus` in the golden.
fn bus_word(bus: Bus) -> &'static str {
    match bus {
        Bus::Virtio | Bus::Bridged => "virtio",
        Bus::Nvme => "nvme",
        Bus::Sata => "sata",
        Bus::Usb | Bus::UsbRemovable => "usb",
        Bus::Scsi { .. } => "scsi",
    }
}

/// Verifies: M19.67, REQ-STORAGE-348. Technique: partition. Oracle: reference (udev 257.13's own run: the links in /dev/disk/by-id its database holds, and the SCSI identifier program run beside the reader).
/// Every disk udev names by a serial is found by the serial the hardware
/// record writes of it, by the discovery both installers share, and the
/// serial is the one udev wrote into the disk's link; a disk udev names by
/// none is written with none.
#[test]
fn every_disk_udev_names_by_a_serial_is_found_by_the_serial_its_record_writes() {
    if std::env::var_os(GUEST).is_some() {
        serial_paths_guest();
    }
    let _machines = declared(Machines::of(
        1,
        super::GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let started = vm_disk(&at, &serial_paths_image(&parts), Vec::new());
    let mut disks = vec![booted_from(&started)];
    for (index, (bus, serial, _)) in DISKS.iter().enumerate() {
        let file = at.join(format!("{index}.raw"));
        std::fs::File::create(&file)
            .and_then(|made| made.set_len(disk_sectors(index) * 512))
            .expect("a disk of the test's own");
        disks.push(Disk {
            file,
            format: machine::Format::Raw,
            bus: *bus,
            slot: None,
            serial: serial.map(serial_number),
            written: machine::Written::Discarded,
            boot_order: None,
            block: machine::BLOCK,
            physical: machine::BLOCK,
        });
    }
    let mut machine = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            // The image holds this very test, as room.rs's does.
            memory: super::GUEST_MEMORY,
            reboot: machine::Reboot::Ends,
            disks,
            ..described(&at)
        },
    );
    let console = plain(&machine.finished(Timeout::Boot.duration()));
    drop(machine);
    println!("{console}");
    let findings: Vec<&str> = console
        .lines()
        .filter_map(|line| line.split_once(SAID).map(|(_, found)| found))
        .collect();
    let Some(udev) = findings
        .iter()
        .find_map(|found| found.strip_prefix("udev "))
        .filter(|version| version.starts_with("257"))
    else {
        panic!("the guest ran no udev of systemd 257:\n{console}");
    };
    assert!(
        findings.contains(&"discovery found every disk"),
        "the discovery did not find every disk by its serial:\n{console}"
    );
    // The golden's source named in its first line.
    let mut golden = format!(
        "# udev {udev}'s links in /dev/disk/by-id, as its database holds them, the build machine's udev (Debian 13) run in the guest of tests/qemu/serial_paths.rs; per disk: its bus, its serial in hex, its links, a byte beyond ASCII as \\xNN\n"
    );
    for (index, (bus, serial, expected)) in DISKS.iter().enumerate() {
        let prefix = format!("disk {} ", disk_sectors(index));
        let Some(found) = findings
            .iter()
            .find_map(|found| found.strip_prefix(&prefix))
        else {
            panic!("the guest found no disk {index} ({bus:?}, {serial:?}):\n{console}");
        };
        // `<name> <shown> <found> <scsi_id> <link>...`, each a word.
        let words: Vec<&str> = found.split(' ').collect();
        let [name, shown, by_serial, scsi_id, links @ ..] = words.as_slice() else {
            panic!("disk {index}: {found:?}");
        };
        let shown_expected = match expected {
            Expected::Disk(serial) => format!("disk:{serial}"),
            Expected::Bridge(serial) => format!("bridge:{serial}"),
            Expected::Nothing => "none".to_owned(),
        };
        assert_eq!(*shown, shown_expected, "disk {index}, {name}: {found:?}");
        let found_expected = if matches!(expected, Expected::Disk(_)) {
            "found"
        } else {
            "-"
        };
        assert_eq!(
            *by_serial, found_expected,
            "disk {index}, {name}: {found:?}"
        );
        // The spelling held to udev's own link: what the rule spells is
        // where udev wrote it, or no link of udev's carries a serial. On
        // SCSI, what the reader writes is what `scsi_id` itself, run beside
        // it, writes after its digit, and udev's link carries it.
        let raw = serial.unwrap_or_default().as_bytes();
        spelled_as_udev_wrote(
            *bus,
            raw,
            (shown, scsi_id, links),
            &format!("disk {index}, {name}"),
        );
        golden.push_str(&golden_line(*bus, raw, links));
    }
    atomos_testkit::golden::held(Path::new(env!("CARGO_MANIFEST_DIR")).join(GOLDEN), golden);
}

/// The spelling of the disk on `bus` whose serial is `raw` held to udev's
/// own link: what the rule spells is where udev wrote it among `links`, or
/// none of them carries a serial. On SCSI, the serial `shown` is what
/// `scsi_id` itself, run beside the reader, wrote after its digit
/// (`scsi_id`, `-` for none), and udev's link carries it. Said as `disk`.
fn spelled_as_udev_wrote(
    bus: Bus,
    raw: &[u8],
    (shown, scsi_id, links): (&str, &str, &[&str]),
    disk: &str,
) {
    if matches!(bus, Bus::Scsi { .. }) {
        let scsi_id = scsi_id.get(1..).filter(|_| scsi_id != "-");
        assert_eq!(
            Some(shown),
            scsi_id.map(|serial| format!("disk:{serial}")).as_deref(),
            "{disk}: scsi_id wrote {scsi_id:?}"
        );
        assert_eq!(
            udev_s_serial(bus, links).as_deref(),
            scsi_id,
            "{disk}, its links {links:?}"
        );
    } else {
        assert_eq!(
            udev_s_serial(bus, links).as_deref(),
            spelled(raw, link_rule(bus)).as_deref(),
            "{disk}, its links {links:?}"
        );
    }
}

/// The golden's line of a disk on `bus` whose serial is `raw`: its bus,
/// the serial in hex, and udev's `links` of it, a byte beyond ASCII of
/// them as `\xNN`.
fn golden_line(bus: Bus, raw: &[u8], links: &[&str]) -> String {
    let links: Vec<String> = links
        .iter()
        .map(|link| link.as_bytes().escape_ascii().to_string())
        .collect();
    format!(
        "{}\t{}\t{}\n",
        bus_word(bus),
        atomos_hexadecimal::encode(raw),
        links.join(" ")
    )
}

/// The serial udev wrote into the link by serial among `links` of a disk on
/// `bus` -- QEMU's models' links, as 60-persistent-storage.rules names them
/// -- or none where none of them carries one.
fn udev_s_serial(bus: Bus, links: &[&str]) -> Option<String> {
    let (before, after) = match bus {
        Bus::Virtio | Bus::Bridged => ("virtio-", ""),
        Bus::Nvme => ("nvme-QEMU_NVMe_Ctrl_", "_1"),
        Bus::Sata => ("ata-QEMU_HARDDISK_", ""),
        Bus::Usb | Bus::UsbRemovable => ("usb-QEMU_QEMU_HARDDISK_", "-0:0"),
        // `scsi-<digit><identifier>`: what follows the digit.
        Bus::Scsi { .. } => {
            return links.iter().find_map(|link| {
                link.strip_prefix("scsi-")
                    .and_then(|id| id.get(1..))
                    .filter(|serial| !serial.is_empty())
                    .map(str::to_owned)
            });
        }
    };
    links.iter().find_map(|link| {
        link.strip_prefix(before)
            .and_then(|rest| rest.strip_suffix(after))
            .filter(|serial| !serial.is_empty() && !serial.contains('/'))
            .map(str::to_owned)
    })
}

/// The guest's UKI: this test as its first process, with the libraries it
/// needs, the disks' modules, and the build machine's udev with its
/// programs and the rules that name the links in `/dev/disk/by-id`. Its
/// line names the test, which the kernel hands the first process as its
/// arguments, and sets [`GUEST`] in its environment.
fn serial_paths_image(parts: &Parts) -> Vec<u8> {
    let me = std::fs::read(std::env::current_exe().expect("the test's own binary"))
        .expect("the test's own binary is readable");
    let mut fs = Initramfs::new();
    let mut programs = vec![("init", me)];
    for program in UDEV {
        programs.push((
            program,
            std::fs::read(Path::new("/").join(program))
                .unwrap_or_else(|error| panic!("/{program}: {}", said(&error))),
        ));
    }
    add_with_their_libraries(&mut fs, programs);
    fs.add(
        "usr/lib/systemd/systemd-udevd",
        0o777,
        Entry::Symlink("../../bin/udevadm".to_owned()),
    )
    .expect("room");
    fs.add(
        RULES,
        0o644,
        Entry::File(
            std::fs::read(Path::new("/").join(RULES))
                .unwrap_or_else(|error| panic!("/{RULES}: {}", said(&error))),
        ),
    )
    .expect("room");
    for module in MODULES {
        fs.add(
            &format!("modules/{}", module_file_name(module)),
            0o644,
            Entry::File(parts.module(module)),
        )
        .expect("room");
    }
    // A name without `=` the kernel does not know is the first process's
    // argument, one with it a variable of its environment.
    let line = measured_script(
        parts,
        &mut fs,
        &format!("console=ttyS0 panic=1 {GUEST}=1 RUST_TEST_THREADS=1 --exact {NAME} --nocapture"),
    );
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// The file of the module `relative` below the kernel's directory.
fn module_file_name(relative: &str) -> &str {
    relative.rsplit('/').next().unwrap_or(relative)
}

/// The guest's part, as its first process: what it found on the console,
/// then the machine restarted, which ends its QEMU. Never returns.
#[expect(
    clippy::print_stdout,
    reason = "the guest's findings, on the console the kernel gave its first process, which the test outside reads: no tool's output (CONTRIBUTING.md §6b)"
)]
fn serial_paths_guest() -> ! {
    // A line of its own each: the kernel's may have left one unended.
    for found in serial_paths_findings() {
        println!("\n{SAID}{found}");
    }
    atomos_syscall::system::sync();
    let refused = reboot(RebootCommand::Restart);
    panic!("the guest was not restarted: {refused}");
}

/// What the guest found: udev's version; for each whole disk its size, its
/// name, its serial as the record's reader shows it, whether the discovery
/// finds it by that serial, the `ID_SERIAL` `scsi_id` writes of it, and
/// the links in `/dev/disk/by-id` udev's database holds of it;
/// and whether the discovery found every disk by its serial at once -- or
/// the first thing on the way that failed.
fn serial_paths_findings() -> Vec<String> {
    match serial_paths_udev() {
        Ok(version) => {
            let mut found = vec![format!("udev {version}")];
            found.extend(serial_paths_disks());
            found
        }
        Err(why) => vec![why],
    }
}

/// The guest's file systems mounted, udev started, the disks' drivers
/// loaded and every disk handled by udev: udev's version, or what failed.
fn serial_paths_udev() -> Result<String, String> {
    for (source, place, kind) in [
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("devtmpfs", "/dev", "devtmpfs"),
        ("tmpfs", "/run", "tmpfs"),
    ] {
        std::fs::create_dir_all(place).map_err(|error| format!("{place}: {}", said(&error)))?;
        // The kernel may have mounted /dev itself already.
        match mount(source, place, kind, MountFlags::empty(), "") {
            Ok(()) | Err(atomos_syscall_process::Errno::BUSY) => {}
            Err(error) => return Err(format!("{place} not mounted: {}", said(&error))),
        }
    }
    let ran = serial_paths_ran;
    let version = ran(atomos_testkit::run::command("/usr/bin/udevadm").arg("--version"))?;
    // Listening before it returns, as the daemon it forks.
    ran(
        atomos_testkit::run::command("/usr/lib/systemd/systemd-udevd")
            .arg0("systemd-udevd")
            .arg("--daemon"),
    )?;
    for module in MODULES {
        let file = format!("/modules/{}", module_file_name(module));
        let opened =
            std::fs::File::open(&file).map_err(|error| format!("{file}: {}", said(&error)))?;
        match finit_module(&opened, c"", ModuleFlags::COMPRESSED_FILE) {
            Ok(()) | Err(atomos_syscall_process::Errno::EXIST) => {}
            Err(error) => return Err(format!("{file} not loaded: {}", said(&error))),
        }
    }
    ran(atomos_testkit::run::command("/usr/bin/udevadm").args([
        "trigger",
        "--action=add",
        "--subsystem-match=block",
    ]))?;
    // Each disk made by the kernel and handled by udev, by udev's own wait.
    ran(atomos_testkit::run::command("/usr/bin/udevadm")
        .args(["wait", "--settle", "--timeout=120"])
        .args(NAMES.map(|name| format!("/dev/{name}"))))?;
    Ok(version)
}

/// What `command` wrote, once it ended well, or what it said otherwise.
fn serial_paths_ran(command: &mut std::process::Command) -> Result<String, String> {
    let output = command
        .output()
        .map_err(|error| format!("{command:?}: {}", said(&error)))?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if output.status.success() {
        Ok(text)
    } else {
        Err(format!(
            "{command:?}: {}: {text} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Each whole disk the kernel shows, as [`serial_paths_findings`] says it,
/// and whether the discovery found every disk shown with a serial at once.
fn serial_paths_disks() -> Vec<String> {
    let sources = atomos_installer::serial::Sources::this();
    let mut found = Vec::new();
    let mut serials = Vec::new();
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/block")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        let sys = Path::new("/sys/class/block").join(&name);
        if sys.join("partition").exists() {
            continue;
        }
        let size = std::fs::read_to_string(sys.join("size")).unwrap_or_default();
        let node = PathBuf::from("/dev").join(&name);
        let (shown, by_serial) = match atomos_hardware::serial::shown(&sys) {
            Ok(Some(Shown::Disk(serial))) => {
                let by_serial = match atomos_installer::serial::found(&serial, &sources) {
                    Ok(Some(disk)) if disk == node => "found".to_owned(),
                    Ok(other) => format!("missed:{other:?}"),
                    Err(error) => format!("refused:{}", said(&error).replace(' ', "_")),
                };
                serials.push(serial.clone());
                (format!("disk:{serial}"), by_serial)
            }
            Ok(Some(Shown::Bridge(serial))) => (format!("bridge:{serial}"), "-".to_owned()),
            Ok(None) => ("none".to_owned(), "-".to_owned()),
            Err(error) => (
                format!("unread:{}", said(&error).replace(' ', "_")),
                "-".to_owned(),
            ),
        };
        let mut links = serial_paths_claimed(&node);
        links.sort();
        found.push(format!(
            "disk {} {name} {shown} {by_serial} {} {}",
            size.trim(),
            serial_paths_scsi_id(&node),
            links.join(" ")
        ));
    }
    found.push(match serial_paths_installers_find(&serials, &sources) {
        Ok(()) => "discovery found every disk".to_owned(),
        Err(why) => format!("discovery: {why}"),
    });
    found
}

/// Settings naming a pool of the disks `serials` read, located and held
/// as `atomos install` and atomos Setup read, locate and hold the disks
/// their settings name ([`atomos_installer::installation::admitted`]):
/// the settings by the one reader of every settings file, which refuses a
/// disk named by what udev spells no serial as; each disk found by its
/// serial, or waited for ([`atomos_installer::installation::located`]);
/// and each held to it ([`atomos_installer::serial::identified`]) -- or the
/// first thing on the way that failed.
fn serial_paths_installers_find(
    serials: &[String],
    sources: &atomos_installer::serial::Sources<'_>,
) -> Result<(), String> {
    use atomos_installer::installation;
    // Single quotes: a serial udev spells holds no quote, and YAML's
    // single-quoted scalar no escape (`\x` among a serial's).
    let disks: Vec<String> = serials.iter().map(|serial| format!("'{serial}'")).collect();
    let text = format!(
        "hostname: gw\npools:\n  - pool: data\n    disks: [{}]\n",
        disks.join(", ")
    );
    let written = installation::Settings {
        at: Path::new("/settings.yml"),
        text: &text,
    };
    let settings = installation::settings_parsed(written, None).map_err(|error| said(&error))?;
    let here = installation::Here {
        root: Path::new("/"),
        processor: atomos_hardware::cpuid::Processor {
            hypervisor: true,
            ..atomos_hardware::cpuid::Processor::default()
        },
        // None is read in locating the disks.
        command_line: None,
        efivars: atomos_uefi_variables::Variables::at("/nowhere"),
        mounts: Path::new("/nowhere"),
    };
    let located = installation::located(
        (written, &settings),
        (&here, sources, &std::collections::BTreeMap::new()),
        &mut SerialPathsFront,
        &atomos_output::Output::new(false),
    )
    .map_err(|error| said(&error))?;
    for serial in serials {
        let at = located
            .get(serial)
            .ok_or_else(|| format!("{serial} not located"))?;
        let found = atomos_installer::admission::Found::at(at).map_err(|error| said(&error))?;
        match atomos_installer::serial::identified(
            serial,
            &found,
            sources,
            atomos_installer::serial::Reader::Nobody,
        ) {
            Ok(atomos_installer::serial::Identification::BySerial) => {}
            Ok(other) => return Err(format!("{serial} at {}: {other:?}", at.display())),
            Err(error) => return Err(said(&error)),
        }
    }
    Ok(())
}

/// The guest's front end of an installation: the default watch and wait
/// of both front ends; nothing is staged, as nothing is written.
struct SerialPathsFront;

impl atomos_installer::installation::FrontEnd for SerialPathsFront {
    /// Nothing is written: the guest confirms by nothing.
    fn confirmed(
        &mut self,
        _: &str,
        _: &[atomos_installer::install::Target],
    ) -> Result<(), atomos_installer::Error> {
        Ok(())
    }

    fn staging(&mut self) -> Result<(PathBuf, &'static str), atomos_installer::Error> {
        Ok((PathBuf::from("/run"), "the guest's memory"))
    }
}

/// The `ID_SERIAL` `scsi_id` writes of the disk at `node`, run as udev's
/// rule runs it (`scsi_id --export --allowlisted -d`, rules line 75): the
/// oracle of what the reader writes of a SCSI disk -- `-` where it writes
/// none, or where it is no SCSI disk.
fn serial_paths_scsi_id(node: &Path) -> String {
    serial_paths_ran(
        atomos_testkit::run::command("/usr/lib/udev/scsi_id")
            .args(["--export", "--allowlisted", "-d"])
            .arg(node),
    )
    .ok()
    .and_then(|said| {
        said.lines()
            .find_map(|line| line.strip_prefix("ID_SERIAL="))
            .map(str::to_owned)
    })
    .filter(|serial| !serial.is_empty())
    .unwrap_or_else(|| "-".to_owned())
}

/// The links in `/dev/disk/by-id` udev's database holds of `node`, by
/// their paths below it, a name nested in a directory of its own among
/// them: each one the rules gave the disk, whichever disk's link stands in
/// `/dev` where two claim one name (`usb_id`'s link of a stick without a
/// serial, its model's alone) -- or what failed, a word.
fn serial_paths_claimed(node: &Path) -> Vec<String> {
    match serial_paths_ran(
        atomos_testkit::run::command("/usr/bin/udevadm")
            .args(["info", "--query=symlink", "--name"])
            .arg(node),
    ) {
        Ok(links) => links
            .split(' ')
            .filter_map(|link| link.strip_prefix("disk/by-id/"))
            .map(str::to_owned)
            .collect(),
        Err(why) => vec![format!("unclaimed:{}", why.replace(' ', "_"))],
    }
}
