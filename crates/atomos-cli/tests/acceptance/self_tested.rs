// SPDX-License-Identifier: Apache-2.0

//! The disks atomos holds whole alone given their self-test (roadmap M7.92): a
//! machine installed on a mirror of two disks (`data/machines/mirrored`),
//! one member on a SATA port and one on `NVMe`, its boot disk carrying the
//! record of the partitions laid out as the installer writes it, started
//! on a bench -- a machine systemd takes for hardware, so that what runs on
//! real hardware alone runs -- with two disks beside them that hold
//! another system, one on SATA and one on `NVMe`, as the test laptop's was
//! (the review of smartownonly, finding 1): a GUID partition table with a
//! Linux data partition, nothing of atomos's.
//!
//! Started twice, the SATA disks on their ports the other way round at the
//! second start, so that the kernel names them the other way round:
//!
//! - **both self-tests, started by their timers** as a start after both
//!   their times starts them -- each timer's record set back, as a machine
//!   off at both times finds it -- the extended one first and the short one
//!   after it (`After=`): given to the SATA member, whichever name it has;
//!   the `NVMe` member asked, and said unable -- QEMU's controller has no
//!   Device Self-test (10.0: no opcode 14h, OACS bit 4 clear), so a disk
//!   taken for held is named there as a disk given its test is -- and
//!   neither other system's disk is named in any line of theirs; the other
//!   SATA disk's self-test log reads the same after as before;
//! - **`smartd` reads every disk** -- the other systems' too, taken into its
//!   list -- and is told to change none (`health:disks_only_read`, among
//!   every claim, holds);
//! - **only reads reach an `NVMe` controller** while the self-tests run and
//!   `smartd` starts again and reads every disk: QEMU traces every
//!   administrative command a controller is given
//!   (`pci_nvme_admin_cmd`), and each is an Identify (06h) or a Get Log
//!   Page (02h) (NVM Express Base 2.3, figure 142) -- of the other system's
//!   controller too, which no line of the trace names apart from the
//!   member's: what holds of every controller holds of it. On this QEMU the
//!   trace holds that `smartd` sends reads alone; that no self-test reaches
//!   the other system's disk is held by the lines above.
//!
//! What each start said, and what root read on the machine, is kept in its
//! workspace (`evidence.txt`) before anything is asserted of it.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Bus, Disk};
use atomos_testkit::qemu::{bench, booted_from, serial_number};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, pool_disks, pool_listed, tail};
use super::building::{built_answering, installed_around, output, signing_keys};
use super::kept::machine_own;
use super::mirrored::{Start, off, started};
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::changed_in_its_project;

/// The machine's file, below the crate.
const CONFIGURATION: &str = "data/machines/mirrored/mirrored.atomos.yaml";

/// The pool, as the machine names it.
const POOL: &str = "data";

/// The serial numbers the disks are given, which the machine is read by.
const MEMBER_SATA: &str = "ATOMOS-SATA-MEMBER";
const OTHER_SYSTEM: &str = "ATOMOS-SATA-OTHER";
const MEMBER_NVME: &str = "ATOMOS-NVME-MEMBER";
const OTHER_NVME: &str = "ATOMOS-NVME-OTHER";

/// The self-tests' services, the extended one first: the order the short
/// one is started after it in.
const SERVICES: [&str; 2] = [
    "atomos-disk-self-test-extended.service",
    "atomos-disk-self-test-short.service",
];

/// The administrative commands of `NVMe` that read alone: Identify (06h)
/// and Get Log Page (02h) (NVM Express Base 2.3, figure 142), as QEMU's
/// trace writes an opcode.
const READS: [&str; 2] = ["0x6", "0x2"];

/// The kernel's name, on `start`'s machine, of the disk whose serial
/// number is `serial`.
fn kernel_name_of(start: &Start, serial: &str) -> String {
    let listed = start.read(
        &format!("the disks, to find {serial}"),
        "lsblk --nodeps --noheadings --output NAME,SERIAL",
    );
    listed
        .lines()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            let name = words.next()?;
            (words.next() == Some(serial)).then(|| name.to_owned())
        })
        .unwrap_or_else(|| panic!("no disk of the serial number {serial}:\n{listed}"))
}

/// A disk that holds another system, in `at` under `name`: a GUID
/// partition table with one Linux data partition, and nothing of atomos's.
/// A sparse file of 256 MiB.
fn another_system_s(at: &Path, name: &str) -> PathBuf {
    use std::io::{Seek as _, SeekFrom, Write as _};

    use atomos_image::gpt::{self, Guid, Kind, Partition, Table};
    const BYTES: u64 = 256 << 20;
    let sector = atomos_image::sector::Size::Bytes512;
    let sectors = BYTES / 512;
    let first = gpt::first_usable(sector).max(2048);
    let written = gpt::write(&Table {
        guid: Guid::from_bytes([0x0e; 16]),
        sector,
        sectors,
        partitions: vec![Partition {
            kind: Kind::LinuxData,
            guid: Guid::from_bytes([0x0f; 16]),
            first,
            sectors: sectors - first - gpt::Written::reserved_at_the_end(sector) - 1,
            name: "another system".to_owned(),
        }],
    })
    .expect("another system's table");
    let path = at.join(name);
    let mut file = std::fs::File::create(&path).expect("a disk file");
    file.set_len(BYTES).expect("its size");
    file.write_all(&written.front).expect("its table");
    file.seek(SeekFrom::Start(BYTES - written.back.len() as u64))
        .expect("its end");
    file.write_all(&written.back).expect("its backup table");
    path
}

/// A disk `file` on `bus`, of the serial number `serial`, on the port or
/// slot after the boot disk's numbered `n`.
fn serial_disk(file: &Path, bus: Bus, serial: &str, n: usize) -> Disk {
    Disk {
        serial: Some(serial_number(serial)),
        ..atomos_testkit::qemu::beside(file, bus, n)
    }
}

/// What QEMU answers to the human monitor's `command`, asked through
/// `qmp`: nothing, where the command was done.
fn monitored(qmp: &mut atomos_qemu::monitor::Qmp, command: &str) {
    let answer = qmp
        .asked(&format!(
            r#"{{"execute":"human-monitor-command","arguments":{{"command-line":"{command}"}}}}"#
        ))
        .unwrap_or_else(|why| panic!("QEMU's monitor, asked {command}: {why}"));
    assert!(
        answer.contains(r#""return": """#),
        "QEMU's monitor, asked {command}, answered {answer}"
    );
}

/// The `NVMe` controllers' administrative commands, traced by QEMU into
/// `trace` while `during` runs: the opcode of each, in order.
fn commands_traced(
    start: &Start,
    trace: &Path,
    during: impl FnOnce() -> String,
) -> (String, Vec<String>) {
    let mut qmp = start.machine.monitor().expect("QEMU's monitor");
    monitored(&mut qmp, &format!("logfile {}", trace.display()));
    monitored(&mut qmp, "log trace:pci_nvme_admin_cmd");
    let said = during();
    monitored(&mut qmp, "log none");
    let written = std::fs::read_to_string(trace)
        .unwrap_or_else(|why| panic!("QEMU's trace {}: {why}", trace.display()));
    start.kept(
        "the NVMe controllers' administrative commands, as QEMU traced them",
        &written,
    );
    let opcodes = written
        .lines()
        .filter(|line| line.contains("pci_nvme_admin_cmd"))
        .map(|line| {
            line.split(" opc ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .unwrap_or_else(|| panic!("a traced command with no opcode: {line}"))
                .to_owned()
        })
        .collect();
    (said, opcodes)
}

/// Both self-tests of `start`, started by their timers as a start after
/// both their times starts them -- each timer's record set back to 2000,
/// as a machine off at both times finds it, and the timer started again --
/// and `smartd` started again once both ran, the `NVMe` controllers'
/// administrative commands traced meanwhile: what the services and
/// `smartd` said, and the opcodes traced.
fn run_by_their_timers(start: &Start) -> (String, Vec<String>) {
    let timers = SERVICES.map(|service| service.replace(".service", ".timer"));
    let stamps = timers
        .iter()
        .map(|timer| format!("/var/lib/systemd/timers/stamp-{timer}"))
        .collect::<Vec<_>>()
        .join(" ");
    let timers = timers.join(" ");
    let patience = Timeout::Answer.duration().as_secs();
    let (told, opcodes) = commands_traced(start, &start.workspace.join("nvme-admin.trace"), || {
        start.read(
            "both self-tests, started by their timers as a start after both their times \
             starts them, smartd started again, and what each said",
            &format!(
                "systemctl stop {timers} && touch --date=@946684800 {stamps} && \
                 systemctl start {timers}; ran=no; for _ in $(seq {patience}); do \
                 if [ \"$(systemctl show --property=ExecMainExitTimestampMonotonic \
                 --value {short})\" != 0 ]; then ran=yes; break; fi; sleep 1; done; \
                 echo \"ran: $ran\"; systemctl restart smartmontools.service; \
                 echo \"smartd: $?\"; journalctl --sync; \
                 journalctl --boot --no-pager --output=cat --unit={extended} --unit={short}; \
                 journalctl --boot --no-pager --output=cat --unit=smartmontools.service",
                short = SERVICES[1],
                extended = SERVICES[0],
            ),
        )
    });
    assert!(
        told.contains("ran: yes"),
        "the timers started no self-test:\n{told}"
    );
    assert!(told.contains("smartd: 0"), "{told}");
    (told, opcodes)
}

/// What `start` does when both its self-tests are started by their timers
/// as a start after both their times starts them: the extended one first,
/// the SATA member given each, the `NVMe` member given each or said
/// unable, neither other system's disk named, the other SATA disk's
/// self-test log the same after as before, `smartd` reading every disk all
/// the same, and only reads reaching an `NVMe` controller.
fn the_held_disks_alone_are_tested(start: &Start) {
    let (member, other, nvme, other_nvme) = (
        kernel_name_of(start, MEMBER_SATA),
        kernel_name_of(start, OTHER_SYSTEM),
        kernel_name_of(start, MEMBER_NVME),
        kernel_name_of(start, OTHER_NVME),
    );
    let log = format!("smartctl --log=selftest /dev/{other}");
    let before = start.read("the other system's self-test log, before", &log);
    let (told, opcodes) = run_by_their_timers(start);
    let at = |line: &str| {
        told.find(line)
            .unwrap_or_else(|| panic!("nothing said {line:?}:\n{told}"))
    };
    let (extended, short) = (
        at(&format!(
            "the ATA disk {member} was given its extended self-test"
        )),
        at(&format!(
            "the ATA disk {member} was given its short self-test"
        )),
    );
    assert!(
        extended < short,
        "the short self-test was given before the extended one:\n{told}"
    );
    for kind in ["extended", "short"] {
        assert!(
            told.contains(&format!(
                "the NVMe disk {nvme} was given its {kind} self-test"
            )) || told.contains(&format!(
                "the NVMe disk {nvme}'s controller cannot test itself"
            )),
            "the NVMe member {nvme} was not asked for its {kind} self-test:\n{told}"
        );
    }
    // No line of the self-tests' names either other system's disk: a disk
    // taken for held would be named in each -- given its test, or said
    // unable, as QEMU's NVMe controller, which has no Device Self-test,
    // says of every namespace.
    for line in told
        .lines()
        .filter(|line| line.starts_with("atomos-disk-self-test:"))
    {
        let named = |disk: &str| {
            line.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| word == disk)
        };
        assert!(
            !named(&other) && !named(&other_nvme),
            "a self-test named another system's disk, {other} or {other_nvme}:\n{told}"
        );
    }
    let after = start.read("the other system's self-test log, after", &log);
    assert_eq!(
        after, before,
        "the other system's self-test log changed: a self-test reached {other}"
    );
    let own = start.read(
        "the SATA member's self-test log",
        &format!("smartctl --log=selftest /dev/{member}"),
    );
    assert!(
        own.contains("Short offline") && own.contains("Extended offline"),
        "the SATA member's log holds no short and extended self-test:\n{own}"
    );
    assert!(
        start.said.lines().any(|line| {
            line.contains(&format!("Device: /dev/{other}"))
                && line.contains("Adding to \"monitor\" list")
        }),
        "smartd does not read the other system's disk {other}:\n{}",
        tail(&start.said)
    );
    only_reads_reached_an_nvme_controller(&told, &other_nvme, &opcodes);
}

/// That `smartd`, started again, read the other system's `NVMe` disk
/// `other_nvme`, as `told` says, and that every administrative command an
/// `NVMe` controller was given meanwhile, `opcodes`, read alone -- of the
/// other system's controller too, which no line of QEMU's trace names
/// apart.
fn only_reads_reached_an_nvme_controller(told: &str, other_nvme: &str, opcodes: &[String]) {
    let controller = other_nvme
        .rsplit_once('n')
        .map_or(other_nvme, |(controller, _)| controller);
    assert!(
        told.lines().any(|line| {
            line.contains(&format!("Device: /dev/{controller}"))
                && line.contains("Adding to \"monitor\" list")
        }),
        "smartd, started again, does not read the other system's NVMe disk {controller}:\n{told}"
    );
    assert!(
        opcodes.iter().any(|opcode| opcode == READS[1]),
        "QEMU traced no Get Log Page, which smartd reads every NVMe controller by: {opcodes:?}"
    );
    assert!(
        opcodes
            .iter()
            .all(|opcode| READS.contains(&opcode.as_str())),
        "an NVMe controller was given an administrative command that does not only read: \
         {opcodes:?}"
    );
}

/// The machine built in `at` on a mirror of a SATA and an `NVMe` disk,
/// two disks of another system's beside them, started twice -- its SATA
/// disks on their ports the other way round the second time -- and given
/// both its self-tests by their timers each time, as the module says.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn held_disks_alone_self_tested(at: &Path) {
    let configuration = changed_in_its_project(at, CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    let uki = built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let (vault, own) = machine_own(at, "mirrored");
    let members = pool_disks(at, POOL, 2);
    let other = another_system_s(at, "another-system.raw");
    let other_nvme = another_system_s(at, "another-system-nvme.raw");
    let disk = at.join("mirrored.qcow2");
    installed_around(
        &disk,
        &uki,
        pool_listed(POOL, 2).as_bytes(),
        &output(at, "efi"),
    );
    let machine = (at, (vault.as_str(), own.as_str()));
    // On a bench, its BIOS table in the start's workspace.
    let on_a_bench = |name: &str, beside: [Disk; 4]| -> (Vec<Disk>, machine::Identity) {
        (
            std::iter::once(booted_from(&disk)).chain(beside).collect(),
            bench(&at.join(name)),
        )
    };

    let mut first = started(
        machine,
        on_a_bench(
            "first",
            [
                serial_disk(&members[0], Bus::Sata, MEMBER_SATA, 0),
                serial_disk(&other, Bus::Sata, OTHER_SYSTEM, 1),
                serial_disk(&members[1], Bus::Nvme, MEMBER_NVME, 2),
                serial_disk(&other_nvme, Bus::Nvme, OTHER_NVME, 3),
            ],
        ),
        "first",
        &[],
    );
    assert!(
        first
            .said
            .contains(&format!("creating the pool {POOL} on mirror ")),
        "the pool was not created on its two disks:\n{}",
        tail(&first.said)
    );
    every_claim_it_makes_about_itself(&first.said, &[], 20);
    the_held_disks_alone_are_tested(&first);
    off(&mut first);

    let mut swapped = started(
        machine,
        on_a_bench(
            "swapped",
            [
                serial_disk(&other, Bus::Sata, OTHER_SYSTEM, 0),
                serial_disk(&members[0], Bus::Sata, MEMBER_SATA, 1),
                serial_disk(&members[1], Bus::Nvme, MEMBER_NVME, 2),
                serial_disk(&other_nvme, Bus::Nvme, OTHER_NVME, 3),
            ],
        ),
        "swapped",
        &[],
    );
    every_claim_it_makes_about_itself(&swapped.said, &[], 20);
    the_held_disks_alone_are_tested(&swapped);
    off(&mut swapped);
}
