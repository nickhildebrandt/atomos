// SPDX-License-Identifier: Apache-2.0

//! `atomos-disk-self-test short|extended` (roadmap M7.92): the self-test of
//! each of the disks atomos holds whole ([`atomos_pool_members::held`]), which its timers run
//! on their schedule -- the short one every Sunday at three, the extended
//! one on the fifteenth at four. Every other disk is handed no command:
//! finding the held disks reads the partition table of each disk that has
//! partitions -- through the page cache, which may reach its medium -- and
//! nothing more of it.
//!
//! For each held disk, by what it is:
//!
//! - **An ATA disk** -- on a SATA port, or behind a USB bridge that speaks
//!   SAT -- asked through SAT's ATA PASS-THROUGH by `SG_IO`: whether it is
//!   in standby, which it is asked without being woken, and nothing more
//!   if so; then SMART's data -- whether it can test itself, whether a test
//!   runs, and how the last ended; then the self-test, in the disk's
//!   background.
//! - **An `NVMe` namespace** of a controller on PCI Express, through
//!   `NVME_IOCTL_ADMIN_CMD`: whether its controller can test itself, its
//!   Device Self-test log, then the test, of the controller and this
//!   namespace alone.
//! - **Any other disk** -- a hypervisor's, an SD card's, an `NVMe`
//!   namespace behind a USB bridge -- is not tested: its kind has no
//!   self-test this program can start.
//!
//! **A test that runs is never cut short**, and **no command wakes a
//! sleeping disk** (`atomos_hardware::self_test`). **In doubt, no test**: a disk that
//! does not answer as its standard says is left alone, and that is said once,
//! at the journal's warning level, naming the disk's kind and its kernel's
//! name -- never its serial. A disk whose last self-test failed is said at
//! the journal's critical level, and the run fails, so that its unit says
//! so too; the new test is started all the same.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_hardware::self_test::{Kind, Outcome, Tests, ata, nvme};
use atomos_journal::Priority;
use atomos_journal::message::Message;
use atomos_journal::message::disk_self_test::{
    DISK_SELF_TEST_DISK_IN_DOUBT, DISK_SELF_TEST_DISK_SHARED, DISK_SELF_TEST_DISK_UNREACHED,
    DISK_SELF_TEST_LAST_FAILED, DISK_SELF_TEST_NO_DISK_HELD, DISK_SELF_TEST_NOT_ASKED,
    DISK_SELF_TEST_REFUSED, DISK_SELF_TEST_STARTED, DISK_SELF_TEST_UNSUPPORTED,
    DISK_SELF_TEST_WAITS,
};
use atomos_pool_members::held::{Found, Held};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall::passthrough::{self, NvmeAdmin, NvmeDone, ScsiDone};
use atomos_syscall_process::Errno;

/// How long a command is given: each returns at once on a disk that works
/// -- a self-test in off-line mode runs after the command has returned
/// (ACS-4 7.48.5.2, `NVMe` Base 2.0 5.9) -- and a disk that takes longer is
/// one in doubt.
pub const PATIENCE: Duration = Duration::from_secs(30);

/// The most sense a command's answer is read with: SAT's descriptor sense
/// with the ATA Status Return descriptor is 22 bytes, fixed sense 18.
const SENSE: usize = 64;

/// The command set a disk is asked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandSet {
    /// A disk of the kernel's `sd`, asked through SAT, of the kind its SCSI
    /// identity says.
    Sat(Said),
    /// An `NVMe` namespace, of the namespace identifier given.
    Nvme(u32),
}

/// What a disk of `sd` is said to be in the journal: what it is, as its
/// SCSI identity says, before any command is handed to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// An ATA disk libata attaches, whose vendor libata's SAT gives as
    /// `ATA` (`drivers/ata/libata-scsi.c`).
    Ata,
    /// Any other: a disk behind a USB bridge, or a SAS disk -- which takes
    /// an ATA command passed through, or says it does not.
    Scsi,
}

/// Why a disk is not tested, said before any command is handed to it.
#[derive(Debug, thiserror::Error)]
pub enum Untested {
    /// An `NVMe` namespace that says no identifier.
    #[error("the NVMe disk {disk} says no namespace identifier")]
    NoNamespace {
        /// The kernel's name for it.
        disk: String,
    },
    /// A disk a hypervisor provides.
    #[error("{disk} is a disk another machine provides, which has no self-test of its own")]
    Provided {
        /// The kernel's name for it.
        disk: String,
    },
    /// A disk of no kind this program starts a self-test on.
    #[error("{disk} is of no kind this program starts a self-test on")]
    NoKind {
        /// The kernel's name for it.
        disk: String,
    },
    /// A node that cannot be opened.
    #[error("{} cannot be opened", node.display())]
    Unopened {
        /// The node.
        node: PathBuf,
        /// What the kernel answered.
        #[source]
        source: std::io::Error,
    },
    /// A node that is another device than the one sysfs names.
    #[error("{} is not the device sysfs shows as {disk}", node.display())]
    Another {
        /// The node.
        node: PathBuf,
        /// The kernel's name for the disk.
        disk: String,
    },
    /// A node whose table, read through it, is not the one the disk was
    /// held whole by: another disk under the same name and numbers.
    #[error("{} is not the disk atomos holds whole as {disk}", node.display())]
    Changed {
        /// The node.
        node: PathBuf,
        /// The kernel's name for the disk.
        disk: String,
        /// How its table is not the one it was held by.
        #[source]
        source: atomos_pool_members::held::Changed,
    },
}

/// What `atomos-disk-self-test` was asked, where it names no kind of test.
#[derive(Debug, thiserror::Error)]
#[error("asked {arguments:?}: a self-test is asked as `short` or `extended`")]
pub struct Unasked {
    /// The arguments it was given.
    pub arguments: Vec<String>,
}

/// A disk's commands, handed to it: the disk opened, or a test's own.
pub trait Commands {
    /// A SCSI command, its data from the disk into `data`, its sense into
    /// `sense`.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn scsi(
        &mut self,
        command: &[u8],
        data: &mut [u8],
        sense: &mut [u8],
    ) -> Result<ScsiDone, Errno>;

    /// An `NVMe` administrative command, its data from the controller into
    /// `data`.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn nvme(&mut self, command: nvme::Command, data: &mut [u8]) -> Result<NvmeDone, Errno>;
}

/// A disk's node, opened to read and to be handed commands.
#[derive(Debug)]
pub struct Opened(std::os::fd::OwnedFd);

impl Commands for Opened {
    fn scsi(
        &mut self,
        command: &[u8],
        data: &mut [u8],
        sense: &mut [u8],
    ) -> Result<ScsiDone, Errno> {
        passthrough::scsi(&self.0, command, data, sense, PATIENCE)
    }

    fn nvme(&mut self, command: nvme::Command, data: &mut [u8]) -> Result<NvmeDone, Errno> {
        passthrough::nvme_admin(
            &self.0,
            NvmeAdmin {
                opcode: command.opcode,
                namespace: command.namespace,
                dwords: command.dwords,
            },
            data,
            PATIENCE,
        )
    }
}

/// A disk opened to be handed its commands, or why it cannot be.
pub type Opening = Result<Box<dyn Commands>, Untested>;

/// What came of one disk: what is said, at which priority, and whether
/// its last test failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// Each line, at its priority, an instance of its message of the
    /// journal's catalogue.
    pub lines: Vec<(Priority, &'static Message, String)>,
    /// Whether the disk said its last self-test failed.
    pub failed: bool,
}

/// What the held disk `held` is to this program, as sysfs shows it: an
/// `NVMe` namespace of a local controller with its identifier, a disk of
/// the kernel's `sd` with what its vendor says it is, or neither.
///
/// # Errors
///
/// A disk of no kind this program tests.
pub fn command_set(held: &Held) -> Result<CommandSet, Untested> {
    let here = &held.here;
    if atomos_hardware::transport::nvme(here) {
        let namespace = std::fs::read_to_string(here.join("nsid"))
            .ok()
            .and_then(|said| said.trim().parse::<u32>().ok())
            .filter(|namespace| *namespace != 0);
        return namespace
            .map(CommandSet::Nvme)
            .ok_or_else(|| Untested::NoNamespace {
                disk: held.name.clone(),
            });
    }
    if atomos_hardware::transport::virtualised(here) {
        return Err(Untested::Provided {
            disk: held.name.clone(),
        });
    }
    if here.join("device/scsi_disk").is_dir() {
        let vendor = std::fs::read_to_string(here.join("device/vendor")).unwrap_or_default();
        return Ok(CommandSet::Sat(if vendor.trim() == "ATA" {
            Said::Ata
        } else {
            Said::Scsi
        }));
    }
    Err(Untested::NoKind {
        disk: held.name.clone(),
    })
}

/// The disk `held`'s node under `dev`, opened to read, held to be the disk
/// sysfs shows under its name now -- its device's numbers its `dev`
/// file's -- and the disk atomos holds whole by that name: its table, read
/// through the node itself, holds the partitions the disk was found with
/// ([`atomos_pool_members::held::still`]). A disk taken out and another put in
/// between the finding and the opening, under the same name and numbers,
/// is told apart by its table, and no command is handed to it.
///
/// # Errors
///
/// A node that cannot be opened, is another device than the one sysfs
/// names, or holds another table.
pub fn opened(dev: &Path, held: &Held) -> Result<Opened, Untested> {
    let node = dev.join(&held.name);
    let file = match atomos_syscall::fs::open(
        &node,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    ) {
        Ok(file) => file,
        Err(errno) => {
            return Err(Untested::Unopened {
                node,
                source: std::io::Error::from(errno),
            });
        }
    };
    let numbers = atomos_syscall::fs::fstat(&file)
        .map(|status| {
            format!(
                "{}:{}",
                atomos_syscall::fs::major(status.st_rdev),
                atomos_syscall::fs::minor(status.st_rdev)
            )
        })
        .ok();
    let shown = std::fs::read_to_string(held.here.join("dev"))
        .ok()
        .map(|said| said.trim().to_owned());
    if numbers.is_none() || numbers != shown {
        return Err(Untested::Another {
            node,
            disk: held.name.clone(),
        });
    }
    let mut file = std::fs::File::from(file);
    if let Err(source) = atomos_pool_members::held::still(held, &mut file) {
        return Err(Untested::Changed {
            node,
            disk: held.name.clone(),
            source,
        });
    }
    Ok(Opened(file.into()))
}

/// The self-test `kind` started on the disk `name`, of `set`, through
/// `commands`, and what is said of it.
pub fn tested(kind: Kind, name: &str, set: CommandSet, commands: &mut dyn Commands) -> Told {
    match set {
        CommandSet::Sat(Said::Ata) => ata_tested(kind, &format!("the ATA disk {name}"), commands),
        CommandSet::Sat(Said::Scsi) => ata_tested(kind, &format!("the SCSI disk {name}"), commands),
        CommandSet::Nvme(namespace) => {
            nvme_tested(kind, &format!("the NVMe disk {name}"), namespace, commands)
        }
    }
}

/// A line of `priority`, an instance of `message`.
fn line(priority: Priority, message: &'static Message, text: String) -> Told {
    Told {
        lines: vec![(priority, message, text)],
        failed: false,
    }
}

/// A doubt: the disk left alone, said at the warning level.
fn doubt(disk: &str, why: &str) -> Told {
    line(
        Priority::Warning,
        &DISK_SELF_TEST_DISK_IN_DOUBT,
        format!("{disk} {why}: in doubt, it is not tested"),
    )
}

/// The ATA disk `disk`'s self-test `kind`, through SAT.
fn ata_tested(kind: Kind, disk: &str, commands: &mut dyn Commands) -> Told {
    let mut sense = [0u8; SENSE];
    let power = match commands.scsi(&ata::check_power_mode(), &mut [], &mut sense) {
        Ok(done) => ata::returned(&sense[..done.sense]),
        Err(errno) => {
            return doubt(
                disk,
                &format!(
                    "takes no ATA command passed through ({})",
                    std::io::Error::from(errno)
                ),
            );
        }
    };
    match power {
        Some(registers) if registers.failed() => {
            return doubt(disk, "refused to say whether it is in standby");
        }
        Some(registers) if ata::power(registers.count) == ata::Power::Standby => {
            return line(
                Priority::Info,
                &DISK_SELF_TEST_WAITS,
                format!(
                    "{disk} is in standby and is not woken: its {} self-test waits for the \
                     next turn",
                    kind.word()
                ),
            );
        }
        Some(_) => {}
        None => return doubt(disk, "does not say whether it is in standby"),
    }
    let mut data = [0u8; ata::SMART_DATA];
    let read = commands.scsi(&ata::smart_read_data(), &mut data, &mut sense);
    let smart = match read {
        Ok(done) if answered(done) => ata::smart_data(&data),
        Ok(_) | Err(_) => None,
    };
    let Some(smart) = smart else {
        return doubt(disk, "gave no SMART data that reads");
    };
    if !smart.self_tests {
        return line(
            Priority::Info,
            &DISK_SELF_TEST_UNSUPPORTED,
            format!("{disk} cannot test itself: it is not tested"),
        );
    }
    let mut told = before(disk, smart.tests, kind);
    if smart.tests == Tests::Running {
        return told;
    }
    match commands.scsi(&ata::smart_execute(kind), &mut [], &mut sense) {
        Ok(done) if answered(done) => told.lines.push(started(disk, kind)),
        Ok(_) | Err(_) => told.lines.push((
            Priority::Warning,
            &DISK_SELF_TEST_REFUSED,
            format!("{disk} refused its {} self-test", kind.word()),
        )),
    }
    told
}

/// Whether a SCSI command ran as asked: its status `GOOD`, nothing of its
/// host adapter's, and all its data moved.
fn answered(done: ScsiDone) -> bool {
    done.status == 0 && done.host == 0 && done.residue == 0
}

/// The `NVMe` disk `disk`'s self-test `kind`, of its controller and the
/// namespace `namespace`.
fn nvme_tested(kind: Kind, disk: &str, namespace: u32, commands: &mut dyn Commands) -> Told {
    let mut identify = vec![0u8; nvme::IDENTIFY];
    let can = match commands.nvme(nvme::identify_controller(), &mut identify) {
        Ok(done) if done.status == 0 => nvme::self_tests(&identify),
        Ok(_) | Err(_) => None,
    };
    match can {
        Some(true) => {}
        Some(false) => {
            return line(
                Priority::Info,
                &DISK_SELF_TEST_UNSUPPORTED,
                format!("{disk}'s controller cannot test itself: it is not tested"),
            );
        }
        None => return doubt(disk, "gave no Identify Controller data that reads"),
    }
    let mut log = vec![0u8; nvme::SELF_TEST_LOG];
    let tests = match commands.nvme(nvme::self_test_log(), &mut log) {
        Ok(done) if done.status == 0 => nvme::tests(&log),
        Ok(_) | Err(_) => None,
    };
    let Some(tests) = tests else {
        return doubt(disk, "gave no Device Self-test log that reads");
    };
    let mut told = before(disk, tests, kind);
    if tests == Tests::Running {
        return told;
    }
    match commands.nvme(nvme::self_test(kind, namespace), &mut []) {
        Ok(done) if done.status == 0 => told.lines.push(started(disk, kind)),
        Ok(done) if nvme::in_progress(done.status) => told.lines.push(running(disk, kind)),
        Ok(done) => told.lines.push((
            Priority::Warning,
            &DISK_SELF_TEST_REFUSED,
            format!(
                "{disk} refused its {} self-test (status {:#05x})",
                kind.word(),
                done.status
            ),
        )),
        Err(errno) => told.lines.push((
            Priority::Warning,
            &DISK_SELF_TEST_REFUSED,
            format!(
                "{disk} was not given its {} self-test ({})",
                kind.word(),
                std::io::Error::from(errno)
            ),
        )),
    }
    told
}

/// What is said of a disk whose self-tests are `tests`, before its test
/// `kind` is started: a test running, which is not cut short, or a last
/// test failed.
fn before(disk: &str, tests: Tests, kind: Kind) -> Told {
    match tests {
        Tests::Running => Told {
            lines: vec![running(disk, kind)],
            failed: false,
        },
        Tests::Idle(Some(Outcome::Failed)) => Told {
            lines: vec![(
                Priority::Critical,
                &DISK_SELF_TEST_LAST_FAILED,
                format!("{disk} failed its last self-test: the disk is to be replaced"),
            )],
            failed: true,
        },
        Tests::Idle(_) => Told {
            lines: Vec::new(),
            failed: false,
        },
    }
}

/// A test that runs, not cut short.
fn running(disk: &str, kind: Kind) -> (Priority, &'static Message, String) {
    (
        Priority::Info,
        &DISK_SELF_TEST_WAITS,
        format!(
            "{disk} is running a self-test, which is not cut short: its {} self-test waits for \
             the next turn",
            kind.word()
        ),
    )
}

/// A test started.
fn started(disk: &str, kind: Kind) -> (Priority, &'static Message, String) {
    (
        Priority::Info,
        &DISK_SELF_TEST_STARTED,
        format!("{disk} was given its {} self-test", kind.word()),
    )
}

/// What `atomos-disk-self-test` takes: the kind of its test.
///
/// # Errors
///
/// Anything but one word that names a kind.
fn asked(arguments: &[String]) -> Result<Kind, Unasked> {
    match arguments {
        [word] => Kind::from_word(word),
        _ => None,
    }
    .ok_or_else(|| Unasked {
        arguments: arguments.to_vec(),
    })
}

/// The run `arguments` ask for: the disks atomos holds whole, as `find` finds
/// them, each given its self-test of the kind asked, opened by `open`, and
/// every line said in `journal`; 0, 1 where a disk said its last self-test
/// failed, or 2 for arguments that ask no kind, said at the journal's error
/// level, and no disk looked for.
pub fn run(
    arguments: &[String],
    find: &dyn Fn() -> Found,
    open: &mut dyn FnMut(&Held) -> Opening,
    journal: &mut dyn atomos_journal::Journal,
) -> i32 {
    let kind = match asked(arguments) {
        Ok(kind) => kind,
        Err(error) => {
            journal.say(
                Priority::Error,
                &DISK_SELF_TEST_NOT_ASKED,
                atomos_error::said(&error),
            );
            return 2;
        }
    };
    let found = find();
    for doubt in &found.doubts {
        journal.say(Priority::Warning, &DISK_SELF_TEST_DISK_IN_DOUBT, doubt);
    }
    for shared in &found.shared {
        journal.say(Priority::Notice, &DISK_SELF_TEST_DISK_SHARED, shared);
    }
    let mut failed = false;
    for held in &found.held {
        let told = command_set(held).and_then(|set| {
            let mut commands = open(held)?;
            Ok(tested(kind, &held.name, set, commands.as_mut()))
        });
        match told {
            Ok(told) => {
                failed |= told.failed;
                for (priority, message, text) in &told.lines {
                    journal.say(*priority, message, text);
                }
            }
            Err(error) => journal.say(
                Priority::Warning,
                &DISK_SELF_TEST_DISK_UNREACHED,
                format_args!("{}: it is not tested", atomos_error::said(&error)),
            ),
        }
    }
    if found.held.is_empty() {
        journal.say(
            Priority::Info,
            &DISK_SELF_TEST_NO_DISK_HELD,
            format_args!(
                "no disk is held whole: no {} self-test is started",
                kind.word()
            ),
        );
    }
    i32::from(failed)
}

#[cfg(test)]
mod tests;
