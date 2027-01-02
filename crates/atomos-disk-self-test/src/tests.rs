// SPDX-License-Identifier: Apache-2.0

//! The tests of [`super`]: disks of the tests' own -- an ATA disk behind
//! SAT, an `NVMe` controller, one that answers nothing -- handed the
//! commands a run hands a real one, and the journal a run speaks to.

use atomos_hardware::self_test::{Kind, ata, nvme};
use atomos_journal::Priority;
use atomos_journal::message::disk_self_test::{
    DISK_SELF_TEST_DISK_IN_DOUBT, DISK_SELF_TEST_REFUSED, DISK_SELF_TEST_STARTED,
};
use atomos_pool_members::held::{Because, Found, Held};
use atomos_syscall::passthrough::{NvmeDone, ScsiDone};
use atomos_syscall_process::Errno;

use super::{CommandSet, Commands, Said, Told, Untested, command_set, run, tested};

/// An ATA disk of the test's own behind SAT: in standby or awake, its
/// SMART data's self-test execution status and capability, whether it
/// takes commands passed through at all; and every command it was handed.
struct AtaDisk {
    count: u8,
    execution: u8,
    capability: u8,
    passes_through: bool,
    /// The command it answers with a failure: CHECK POWER MODE's status
    /// with ERR, or `CHECK CONDITION` for SMART's.
    refuses: Option<(u8, u8)>,
    handed: Vec<[u8; 16]>,
}

impl AtaDisk {
    fn awake(execution: u8) -> Self {
        Self {
            count: 0xff,
            execution,
            capability: 0x7b,
            passes_through: true,
            refuses: None,
            handed: Vec::new(),
        }
    }

    /// The ATA command each handed command carried (byte 14), with its
    /// subcommand where it is SMART's (byte 4).
    fn commands(&self) -> Vec<(u8, u8)> {
        self.handed
            .iter()
            .map(|command| (command[14], command[4]))
            .collect()
    }
}

/// Done, `GOOD`, all data moved, `sense` bytes of sense.
fn good(sense: usize) -> ScsiDone {
    ScsiDone {
        status: 0,
        host: 0,
        driver: 0,
        sense,
        residue: 0,
    }
}

impl Commands for AtaDisk {
    fn scsi(
        &mut self,
        command: &[u8],
        data: &mut [u8],
        sense: &mut [u8],
    ) -> Result<ScsiDone, Errno> {
        if !self.passes_through {
            return Err(Errno::NOTTY);
        }
        self.handed
            .push(command.try_into().expect("a SAT command of sixteen bytes"));
        let refused = self.refuses == Some((command[14], command[4]));
        if refused && command != ata::check_power_mode() {
            return Ok(ScsiDone {
                status: 2,
                ..good(0)
            });
        }
        if command == ata::check_power_mode() {
            // Descriptor sense: RECOVERED ERROR, ATA PASS-THROUGH
            // INFORMATION AVAILABLE, the ATA Status Return descriptor.
            let mut written = vec![0x72, 0x01, 0x00, 0x1d, 0, 0, 0, 14, 0x09, 0x0c];
            let status = if refused { 0x51 } else { 0x50 };
            written.extend([0, 0, 0, self.count, 0, 0, 0, 0, 0, 0, 0x40, status]);
            sense[..written.len()].copy_from_slice(&written);
            return Ok(ScsiDone {
                status: 2,
                ..good(written.len())
            });
        }
        if command == ata::smart_read_data() {
            data.fill(0);
            data[0] = 0x10;
            data[363] = self.execution;
            data[367] = self.capability;
            let sum = data[..511]
                .iter()
                .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
            data[511] = 0u8.wrapping_sub(sum);
        }
        Ok(good(0))
    }

    fn nvme(&mut self, _: nvme::Command, _: &mut [u8]) -> Result<NvmeDone, Errno> {
        Err(Errno::NOTTY)
    }
}

/// An `NVMe` controller of the test's own: whether it runs self-tests, its
/// log's current operation and newest result, the status it answers a
/// self-test with; and every command it was handed.
struct NvmeDisk {
    oacs: u8,
    current: u8,
    newest: u8,
    answer: u32,
    /// The status its Device Self-test log is answered with.
    log: u32,
    /// Whether the kernel fails a self-test handed to it.
    lost: bool,
    handed: Vec<nvme::Command>,
}

impl NvmeDisk {
    fn testing() -> Self {
        Self {
            oacs: 0x17,
            current: 0,
            newest: 0x10,
            answer: 0,
            log: 0,
            lost: false,
            handed: Vec::new(),
        }
    }

    fn opcodes(&self) -> Vec<u8> {
        self.handed.iter().map(|command| command.opcode).collect()
    }
}

impl Commands for NvmeDisk {
    fn scsi(&mut self, _: &[u8], _: &mut [u8], _: &mut [u8]) -> Result<ScsiDone, Errno> {
        Err(Errno::NOTTY)
    }

    fn nvme(&mut self, command: nvme::Command, data: &mut [u8]) -> Result<NvmeDone, Errno> {
        self.handed.push(command);
        let status = if command == nvme::identify_controller() {
            data[256] = self.oacs;
            0
        } else if command == nvme::self_test_log() {
            data[0] = self.current;
            data[4] = self.newest;
            self.log
        } else if self.lost {
            return Err(Errno::IO);
        } else {
            self.answer
        };
        Ok(NvmeDone { status, result: 0 })
    }
}

/// The priorities of `told`'s lines.
fn priorities(told: &Told) -> Vec<Priority> {
    told.lines
        .iter()
        .map(|(priority, _, _)| *priority)
        .collect()
}

/// CHECK POWER MODE, SMART READ DATA and SMART EXECUTE OFF-LINE IMMEDIATE,
/// as the ATA command and subcommand each carries.
const POWER: (u8, u8) = (0xe5, 0);
const READ: (u8, u8) = (0xb0, 0xd0);
const EXECUTE: (u8, u8) = (0xb0, 0xd4);

// Requirement: a held ATA disk that is awake, can test itself and runs no
// test is given the self-test of the kind asked, and nothing more.
// Technique: state transition, both kinds. Oracle: the commands the disk
// was handed, in order, and the subcommand ACS-4 table 133 gives the kind.
#[test]
fn an_awake_ata_disk_is_given_its_self_test() {
    for kind in Kind::ALL {
        let mut disk = AtaDisk::awake(0x00);
        let told = tested(kind, "sda", CommandSet::Sat(Said::Ata), &mut disk);
        assert_eq!(disk.commands(), [POWER, READ, EXECUTE]);
        assert_eq!(disk.handed[2], ata::smart_execute(kind));
        assert_eq!(priorities(&told), [Priority::Info]);
        assert_eq!(
            told.lines[0].2,
            format!("the ATA disk sda was given its {} self-test", kind.word())
        );
        assert!(!told.failed);
    }
}

// Requirement: a sleeping disk is not woken (the module's rule, smartd's
// `-n standby` kept). Technique: state transition from standby. Oracle:
// the disk was handed CHECK POWER MODE alone.
#[test]
fn a_disk_in_standby_is_asked_nothing_more() {
    let mut disk = AtaDisk {
        count: 0x00,
        ..AtaDisk::awake(0x00)
    };
    let told = tested(Kind::Short, "sda", CommandSet::Sat(Said::Ata), &mut disk);
    assert_eq!(disk.commands(), [POWER]);
    assert!(told.lines[0].2.contains("in standby and is not woken"));
}

// Requirement: a test that runs is never cut short (ACS-4 7.48.5.2: a new
// SMART EXECUTE OFF-LINE IMMEDIATE aborts it). Technique: state transition
// from a test in progress. Oracle: no SMART EXECUTE OFF-LINE IMMEDIATE was
// handed.
#[test]
fn a_test_that_runs_is_not_cut_short() {
    let mut disk = AtaDisk::awake(0xf3);
    let told = tested(Kind::Extended, "sda", CommandSet::Sat(Said::Ata), &mut disk);
    assert_eq!(disk.commands(), [POWER, READ]);
    assert!(told.lines[0].2.contains("not cut short"));
    let mut controller = NvmeDisk {
        current: 2,
        ..NvmeDisk::testing()
    };
    tested(Kind::Short, "nvme0n1", CommandSet::Nvme(1), &mut controller);
    assert_eq!(controller.opcodes(), [0x06, 0x02]);
    let mut refused = NvmeDisk {
        answer: nvme::IN_PROGRESS,
        ..NvmeDisk::testing()
    };
    let told = tested(Kind::Short, "nvme0n1", CommandSet::Nvme(1), &mut refused);
    assert!(told.lines[0].2.contains("not cut short"), "{told:?}");
}

// Requirement: a disk whose last self-test failed is said at the
// journal's critical level and fails the run, and is tested again.
// Technique: partition over the outcomes ACS-4 and `NVMe` call failures.
// Oracle: ACS-4 table 133 (3h-8h), `NVMe` Base 2.3 figure 216 (5h-7h).
#[test]
fn a_failed_last_test_is_said_and_tested_again() {
    for execution in [0x30, 0x48, 0x80] {
        let mut disk = AtaDisk::awake(execution);
        let told = tested(Kind::Short, "sda", CommandSet::Sat(Said::Ata), &mut disk);
        assert!(told.failed);
        assert_eq!(priorities(&told), [Priority::Critical, Priority::Info]);
        assert_eq!(disk.commands(), [POWER, READ, EXECUTE]);
    }
    for newest in [0x15, 0x26, 0x17] {
        let mut controller = NvmeDisk {
            newest,
            ..NvmeDisk::testing()
        };
        let told = tested(Kind::Short, "nvme0n1", CommandSet::Nvme(1), &mut controller);
        assert!(told.failed, "{newest:#x}");
        assert_eq!(priorities(&told), [Priority::Critical, Priority::Info]);
    }
    let mut interrupted = AtaDisk::awake(0x10);
    assert!(
        !tested(
            Kind::Short,
            "sda",
            CommandSet::Sat(Said::Ata),
            &mut interrupted
        )
        .failed
    );
}

// Requirement: a disk that cannot test itself is not asked to.
// Technique: partition -- SMART's capability without its self-test bit,
// OACS without bit 4. Oracle: no self-test command handed.
#[test]
fn a_disk_that_cannot_test_itself_is_not_asked_to() {
    let mut disk = AtaDisk {
        capability: 0x0b,
        ..AtaDisk::awake(0x00)
    };
    let told = tested(Kind::Short, "sda", CommandSet::Sat(Said::Ata), &mut disk);
    assert_eq!(disk.commands(), [POWER, READ]);
    assert!(told.lines[0].2.contains("cannot test itself"));
    let mut controller = NvmeDisk {
        oacs: 0x07,
        ..NvmeDisk::testing()
    };
    tested(Kind::Short, "nvme0n1", CommandSet::Nvme(1), &mut controller);
    assert_eq!(controller.opcodes(), [0x06]);
}

/// A disk that answers every command and says nothing: no sense, and an
/// `NVMe` status of its own.
struct Silent;
impl Commands for Silent {
    fn scsi(&mut self, _: &[u8], _: &mut [u8], _: &mut [u8]) -> Result<ScsiDone, Errno> {
        Ok(good(0))
    }
    fn nvme(&mut self, _: nvme::Command, _: &mut [u8]) -> Result<NvmeDone, Errno> {
        Ok(NvmeDone {
            status: 0x4002,
            result: 0,
        })
    }
}

// Requirement: in doubt no test, said once at the warning level (item 2).
// Technique: partition -- a disk that takes no command passed through
// (a USB bridge without SAT), a controller whose Identify does not read.
// Oracle: one warning, no self-test handed.
#[test]
fn in_doubt_a_disk_is_not_tested() {
    let mut disk = AtaDisk {
        passes_through: false,
        ..AtaDisk::awake(0x00)
    };
    let told = tested(Kind::Short, "sdb", CommandSet::Sat(Said::Ata), &mut disk);
    assert_eq!(priorities(&told), [Priority::Warning]);
    assert!(
        told.lines[0]
            .2
            .starts_with("the ATA disk sdb takes no ATA command")
    );
    assert!(told.lines[0].2.ends_with("in doubt, it is not tested"));
    let told = tested(Kind::Short, "sda", CommandSet::Sat(Said::Ata), &mut Silent);
    assert!(
        told.lines[0]
            .2
            .contains("does not say whether it is in standby")
    );
    let told = tested(Kind::Short, "nvme0n1", CommandSet::Nvme(1), &mut Silent);
    assert!(told.lines[0].2.contains("no Identify Controller data"));
}

// Requirement: an `NVMe` disk's test is of its controller and its own
// namespace alone, of the kind asked. Technique: example, both kinds.
// Oracle: the Device Self-test handed, `NVMe` Base 2.3 figure 175.
#[test]
fn an_nvme_disk_is_tested_on_its_own_namespace() {
    for kind in Kind::ALL {
        let mut controller = NvmeDisk::testing();
        let told = tested(kind, "nvme0n1", CommandSet::Nvme(3), &mut controller);
        assert_eq!(controller.handed[2], nvme::self_test(kind, 3));
        assert_eq!(priorities(&told), [Priority::Info]);
    }
}

/// The machine's journal as a test keeps it: each line at its priority.
#[derive(Default)]
struct Kept(Vec<(Priority, String)>);

impl atomos_journal::Journal for Kept {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        self.0.push((entry.priority, entry.message.to_owned()));
    }
}

/// A held disk named `name`, under sysfs at `sys`, found with the one
/// partition [`PARTITION`].
fn held(sys: &std::path::Path, name: &str) -> Held {
    Held {
        name: name.to_owned(),
        here: sys.join(name),
        because: Because {
            started_from: true,
            members: Vec::new(),
        },
        partitions: vec![PARTITION],
    }
}

/// The GUID of the partition [`held`] disks are found with.
const PARTITION: [u8; 16] = *b"the held disk's ";

/// A disk's bytes as a node reads them: a GPT of 512-byte blocks, its one
/// partition of the GUID `partition`.
fn table(partition: [u8; 16]) -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    let mut header = vec![0u8; 512];
    header[..8].copy_from_slice(b"EFI PART");
    header[72..80].copy_from_slice(&2u64.to_le_bytes());
    header[80..84].copy_from_slice(&4u32.to_le_bytes());
    header[84..88].copy_from_slice(&128u32.to_le_bytes());
    bytes.extend(header);
    let mut entry = vec![0u8; 128 * 4];
    entry[..16].copy_from_slice(&[1; 16]);
    entry[16..32].copy_from_slice(&partition);
    bytes.extend(entry);
    bytes
}

// Requirement: only the disks atomos holds whole are opened, and every doubt
// and every disk shared with another system is said (item 2: a disk atomos
// does not hold whole is only read). Technique: example -- one held disk,
// a doubt and a shared disk as `atomos_pool_members::held` finds them. Oracle: the
// disks the run opened and the journal's lines.
#[test]
fn the_run_opens_the_held_disks_alone() {
    let sys = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(sys.path().join("sdb/device/scsi_disk")).expect("made");
    std::fs::write(sys.path().join("sdb/device/vendor"), "ATA     \n").expect("written");
    let found = Found {
        held: vec![held(sys.path(), "sdb")],
        doubts: vec!["a doubt".to_owned()],
        shared: vec!["sdc holds atomos beside another system".to_owned()],
    };
    let mut opened = Vec::new();
    let mut journal = Kept::default();
    let code = run(
        Kind::Short,
        &|| found.clone(),
        &mut |disk| {
            opened.push(disk.name.clone());
            Ok(Box::new(AtaDisk::awake(0x00)) as Box<dyn Commands>)
        },
        &mut journal,
    );
    assert_eq!(code, 0);
    assert_eq!(opened, ["sdb"]);
    assert_eq!(
        journal.0,
        [
            (Priority::Warning, "a doubt".to_owned()),
            (
                Priority::Notice,
                "sdc holds atomos beside another system".to_owned()
            ),
            (
                Priority::Info,
                "the ATA disk sdb was given its short self-test".to_owned()
            ),
        ]
    );
    // A disk whose last test failed fails the run.
    let code = run(
        Kind::Short,
        &|| found.clone(),
        &mut |_| Ok(Box::new(AtaDisk::awake(0x50)) as Box<dyn Commands>),
        &mut Kept::default(),
    );
    assert_eq!(code, 1);
    // A disk that cannot be opened is said, and not tested.
    let mut journal = Kept::default();
    run(
        Kind::Short,
        &|| found.clone(),
        &mut |_| {
            Err(Untested::Unopened {
                node: "/dev/sdb".into(),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            })
        },
        &mut journal,
    );
    assert_eq!(
        journal.0[2],
        (
            Priority::Warning,
            "/dev/sdb cannot be opened: permission denied: it is not \
             tested"
                .to_owned()
        )
    );
}

// Requirement: a machine with no held disk tests none, and says so (what
// it is asked wrongly is refused by its tree, `command_line`, before any
// disk is looked for). Technique: example -- no held disk. Oracle: exit 0
// and the one line saying none was tested.
#[test]
fn the_run_says_when_it_has_no_disk() {
    let mut journal = Kept::default();
    let code = run(
        Kind::Extended,
        &Found::default,
        &mut |_| panic!("no disk is opened"),
        &mut journal,
    );
    assert_eq!(code, 0);
    assert_eq!(
        journal.0,
        [(
            Priority::Info,
            "no disk is held whole: no extended self-test is started".to_owned()
        )]
    );
}

// Requirement: a disk is asked in the command set its kind has, said by
// its kind, and one of no kind this program tests is not tested.
// Technique: partition -- an ATA disk of `sd`, a SCSI disk of `sd` (behind
// a USB bridge, or SAS), a disk of neither. Oracle: sysfs's `scsi_disk`
// class beneath a disk of `sd` (`drivers/scsi/sd.c`), and the vendor
// libata's SAT gives every ATA disk (`drivers/ata/libata-scsi.c`).
#[test]
fn a_disk_is_asked_in_the_command_set_of_its_kind() {
    let sys = tempfile::tempdir().expect("a directory");
    for (disk, vendor) in [("sda", "ATA     \n"), ("sdb", "Samsung \n")] {
        std::fs::create_dir_all(sys.path().join(disk).join("device/scsi_disk")).expect("made");
        std::fs::write(sys.path().join(disk).join("device/vendor"), vendor).expect("written");
    }
    std::fs::create_dir_all(sys.path().join("mmcblk0/device")).expect("made");
    assert_eq!(
        command_set(&held(sys.path(), "sda")).ok(),
        Some(CommandSet::Sat(Said::Ata))
    );
    assert_eq!(
        command_set(&held(sys.path(), "sdb")).ok(),
        Some(CommandSet::Sat(Said::Scsi))
    );
    assert_eq!(
        command_set(&held(sys.path(), "mmcblk0"))
            .expect_err("no kind")
            .to_string(),
        "mmcblk0 is of no kind this program starts a self-test on"
    );
    let mut sdb = AtaDisk::awake(0x00);
    let told = tested(Kind::Short, "sdb", CommandSet::Sat(Said::Scsi), &mut sdb);
    assert_eq!(
        told.lines,
        [(
            Priority::Info,
            &DISK_SELF_TEST_STARTED,
            "the SCSI disk sdb was given its short self-test".to_owned()
        )]
    );
}

// Requirement: an `NVMe` namespace is asked on its own identifier, one
// that says none is not tested, and a disk another machine provides is not
// tested (item 2: "in doubt, no test"). Technique: partition -- a
// namespace of a controller on PCI Express with its identifier and
// without, a disk on virtio. Oracle: sysfs's `nsid` of a namespace and the
// class links above a disk (`atomos_hardware::transport`).
#[test]
fn a_namespace_is_asked_by_its_identifier_and_a_lent_disk_not_at_all() {
    let sys = tempfile::tempdir().expect("a directory");
    let link = |device: &str, class: &str| {
        let classes = sys.path().join("class").join(class);
        std::fs::create_dir_all(&classes).expect("made");
        std::fs::create_dir_all(sys.path().join(device)).expect("made");
        std::os::unix::fs::symlink(&classes, sys.path().join(device).join("subsystem"))
            .expect("linked");
    };
    link("nvme0", "nvme");
    std::fs::write(sys.path().join("nvme0/transport"), "pcie\n").expect("written");
    std::fs::create_dir_all(sys.path().join("nvme0/nvme0n1")).expect("made");
    link("virtio1", "virtio");
    std::fs::create_dir_all(sys.path().join("virtio1/vda")).expect("made");
    let namespace = held(&sys.path().join("nvme0"), "nvme0n1");
    assert_eq!(
        command_set(&namespace)
            .expect_err("no identifier")
            .to_string(),
        "the NVMe disk nvme0n1 says no namespace identifier"
    );
    std::fs::write(sys.path().join("nvme0/nvme0n1/nsid"), "3\n").expect("written");
    assert_eq!(command_set(&namespace).ok(), Some(CommandSet::Nvme(3)));
    assert_eq!(
        command_set(&held(&sys.path().join("virtio1"), "vda"))
            .expect_err("lent")
            .to_string(),
        "vda is a disk another machine provides, which has no self-test of its own"
    );
}

// Requirement: the node opened is the disk sysfs names and the disk atomos
// holds whole by that name, and a node that cannot be opened, is another
// device or holds another table is not tested (item 2: by identity, never
// by name alone; the review's finding 2: a disk put in under the same name
// and numbers). Technique: partition -- a node whose numbers are the ones
// sysfs says and whose table holds the partitions the disk was found with,
// one whose table holds others, one whose numbers are not, one not there.
// Oracle: `fstat(2)`'s device numbers of a regular file, 0:0, against
// sysfs's `dev`; the GUIDs the disk was found with.
#[test]
fn the_node_opened_is_the_device_sysfs_names() {
    let machine = tempfile::tempdir().expect("a directory");
    let (sys, dev) = (machine.path().join("sys"), machine.path().join("dev"));
    std::fs::create_dir_all(sys.join("sda/queue")).expect("made");
    std::fs::create_dir_all(&dev).expect("made");
    std::fs::write(sys.join("sda/queue/logical_block_size"), "512\n").expect("written");
    std::fs::write(dev.join("sda"), table(PARTITION)).expect("written");
    std::fs::write(sys.join("sda/dev"), "0:0\n").expect("written");
    // Opened, and handed its commands: a file that is no disk refuses
    // each as the kernel refuses any request it does not know.
    let mut file = super::opened(&dev, &held(&sys, "sda")).expect("opened");
    assert_eq!(
        file.scsi(&ata::check_power_mode(), &mut [], &mut [0u8; 32]),
        Err(Errno::NOTTY)
    );
    assert_eq!(
        file.nvme(nvme::identify_controller(), &mut vec![0u8; nvme::IDENTIFY]),
        Err(Errno::NOTTY)
    );
    // Another disk under the same name and numbers: its table holds
    // another partition.
    std::fs::write(dev.join("sda"), table(*b"another disk's  ")).expect("written");
    assert_eq!(
        atomos_error::said(&super::opened(&dev, &held(&sys, "sda")).expect_err("another table")),
        format!(
            "{} is not the disk atomos holds whole as sda: its table holds other partitions \
             than the disk held whole by that name",
            dev.join("sda").display()
        )
    );
    std::fs::write(dev.join("sda"), table(PARTITION)).expect("written");
    std::fs::write(sys.join("sda/dev"), "8:0\n").expect("written");
    assert_eq!(
        super::opened(&dev, &held(&sys, "sda"))
            .expect_err("another")
            .to_string(),
        format!(
            "{} is not the device sysfs shows as sda",
            dev.join("sda").display()
        )
    );
    std::fs::remove_file(dev.join("sda")).expect("removed");
    let said = atomos_error::said(&super::opened(&dev, &held(&sys, "sda")).expect_err("gone"));
    assert_eq!(
        said,
        format!(
            "{} cannot be opened: No such file or directory (os error 2)",
            dev.join("sda").display()
        )
    );
}

// Requirement: a disk that refuses a command is left alone where the
// refusal leaves the test in doubt, and said at the warning level; a
// refused test is said (item 2: "in doubt, no test"). Technique:
// partition over each command of each command set refused. Oracle: ACS-4's
// ERR bit and SAT's `CHECK CONDITION`; the NVMe Base Specification's
// status of a command.
#[test]
fn a_refused_command_leaves_the_disk_alone_and_is_said() {
    for (refused, said) in [
        (
            POWER,
            "the ATA disk sda refused to say whether it is in standby: in doubt",
        ),
        (
            READ,
            "the ATA disk sda gave no SMART data that reads: in doubt",
        ),
        (EXECUTE, "the ATA disk sda refused its short self-test"),
    ] {
        let mut disk = AtaDisk::awake(0x00);
        disk.refuses = Some(refused);
        let told = tested(Kind::Short, "sda", CommandSet::Sat(Said::Ata), &mut disk);
        assert_eq!(priorities(&told), [Priority::Warning], "{told:?}");
        assert!(told.lines[0].2.starts_with(said), "{told:?}");
    }
    let mut unread = NvmeDisk::testing();
    unread.log = 0x2;
    let told = tested(Kind::Short, "nvme0n1", CommandSet::Nvme(1), &mut unread);
    assert_eq!(
        told.lines,
        [(
            Priority::Warning,
            &DISK_SELF_TEST_DISK_IN_DOUBT,
            "the NVMe disk nvme0n1 gave no Device Self-test log that reads: in doubt, it is not \
             tested"
                .to_owned()
        )]
    );
    let mut refusing = NvmeDisk::testing();
    refusing.answer = 0x2;
    let told = tested(Kind::Short, "nvme0n1", CommandSet::Nvme(1), &mut refusing);
    assert_eq!(
        told.lines,
        [(
            Priority::Warning,
            &DISK_SELF_TEST_REFUSED,
            "the NVMe disk nvme0n1 refused its short self-test (status 0x002)".to_owned()
        )]
    );
    let mut lost = NvmeDisk::testing();
    lost.lost = true;
    let told = tested(Kind::Extended, "nvme0n1", CommandSet::Nvme(1), &mut lost);
    assert_eq!(priorities(&told), [Priority::Warning]);
    assert!(
        told.lines[0]
            .2
            .starts_with("the NVMe disk nvme0n1 was not given its extended self-test ("),
        "{told:?}"
    );
}

// Requirement: over every path of the program, the commands it hands a
// disk are exactly the ones a self-test takes -- `NVMe`'s Identify
// Controller (06h), the Device Self-test log's Get Log Page (02h) and the
// Device Self-test (14h) of the kind asked on the disk's own namespace;
// SAT's CHECK POWER MODE (E5h), SMART READ DATA (B0h/D0h) and SMART
// EXECUTE OFF-LINE IMMEDIATE (B0h/D4h) -- so that no wrong byte hands a
// disk a command that changes its data (the norms-r51 addendum: the
// passthrough itself takes any opcode or CDB). Technique: exhaustive over
// the fakes' states -- awake, in standby, testing, failed, unable, silent,
// refusing each command, lost -- both kinds, every command set. Oracle:
// the commands each standard defines, built by `atomos_hardware`'s own
// constructors, as a set equal to what was handed, each handed at least
// once.
#[test]
fn every_path_hands_a_disk_the_self_test_s_commands_and_no_other() {
    let mut sat: Vec<[u8; 16]> = Vec::new();
    let mut admin: Vec<nvme::Command> = Vec::new();
    for kind in Kind::ALL {
        for said in [Said::Ata, Said::Scsi] {
            for count in [0x00, 0x80, 0xff] {
                for execution in [0x00, 0x10, 0x30, 0x90, 0xf3] {
                    for capability in [0x7b, 0x00] {
                        for passes_through in [true, false] {
                            for refuses in [None, Some(POWER), Some(READ), Some(EXECUTE)] {
                                let mut disk = AtaDisk {
                                    count,
                                    capability,
                                    passes_through,
                                    refuses,
                                    ..AtaDisk::awake(execution)
                                };
                                tested(kind, "sda", CommandSet::Sat(said), &mut disk);
                                for command in disk.handed {
                                    if !sat.contains(&command) {
                                        sat.push(command);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for oacs in [0x17, 0x07] {
            for current in [0, 1, 2, 0xe] {
                for newest in [0x10, 0x15, 0x27, 0x0f] {
                    for answer in [0, nvme::IN_PROGRESS, 0x2] {
                        for log in [0, 0x2] {
                            for lost in [false, true] {
                                let mut controller = NvmeDisk {
                                    oacs,
                                    current,
                                    newest,
                                    answer,
                                    log,
                                    lost,
                                    handed: Vec::new(),
                                };
                                tested(kind, "nvme0n1", CommandSet::Nvme(3), &mut controller);
                                for command in controller.handed {
                                    if !admin.contains(&command) {
                                        admin.push(command);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let mut wanted_sat = vec![ata::check_power_mode(), ata::smart_read_data()];
    wanted_sat.extend(Kind::ALL.map(ata::smart_execute));
    sat.sort_unstable();
    wanted_sat.sort_unstable();
    assert_eq!(sat, wanted_sat);
    let ata_commands: Vec<(u8, u8)> = sat
        .iter()
        .map(|command| (command[14], command[4]))
        .collect();
    assert!(
        ata_commands
            .iter()
            .all(|command| [POWER, READ, EXECUTE].contains(command)),
        "{ata_commands:x?}"
    );
    let mut wanted_admin = vec![nvme::identify_controller(), nvme::self_test_log()];
    wanted_admin.extend(Kind::ALL.map(|kind| nvme::self_test(kind, 3)));
    assert_eq!(admin.len(), wanted_admin.len(), "{admin:x?}");
    assert!(
        wanted_admin.iter().all(|command| admin.contains(command)),
        "{admin:x?}"
    );
    assert!(
        admin
            .iter()
            .all(|command| [0x06, 0x02, 0x14].contains(&command.opcode)),
        "{admin:x?}"
    );
}
