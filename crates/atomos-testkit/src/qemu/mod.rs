// SPDX-License-Identifier: Apache-2.0

//! One machine, booted, everything it said on its serial line, and what its
//! test daemon said on its own line.
//!
//! The acceptance tests are the only place this project finds out whether an
//! image is a system rather than a plausible pile of bytes, so the thing that
//! boots them lives here rather than in one test file that another would have
//! to copy ([§11c](../../../../CONTRIBUTING.md)).
//!
//! **Nothing here asserts but two things.** What a boot proves is the
//! caller's business; what this does is start a machine, wait for it to say
//! something, and stop it again — including when the caller panics halfway,
//! because a guest left running holds a gigabyte of somebody's memory until
//! they notice. The two things are what no test is to forget. Every boot of
//! a machine says it runs under the Secure Boot its firmware's store gives,
//! and one whose kernel found it otherwise, or went on without saying, is
//! refused at the first reading of its serial line that shows it
//! ([`Machine::said`], decisions 0063 and 0102). And every boot proves,
//! whatever its caller asks, that `AppArmor` refused the machine nothing
//! (the owner, 2026-12-06: any refusal in a VM test fails the test; roadmap
//! M4.97): a machine whose serial line shows a refusal fails its test as it
//! is stopped ([`refused_nothing`]), so that no test boots a machine
//! unjudged.
//!
//! What its test daemon says and is told on its own line is read in a module
//! of its own, `answers`.

mod answered;
mod answers;
mod refusals;

mod workspaces;

mod heard;
mod unheard;

mod claims;

mod monitors;

use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use atomos_qemu::directory::Directory;
use atomos_qemu::machine::{
    self, Accelerator, BLOCK, Bus, Card, Credential, Disk, Display, End, Format, HardwareAddress,
    Hypervisor, Identity, JOURNAL_PORT, Monitor, Network, Port, Processor, Reboot, Serial,
    SerialNumber, Sound, Start, TESTD_PORT, Written,
};
use atomos_qemu::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};
use atomos_qemu::verdict::{self, Verdict};
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES, monitor};
use atomos_syscall::process::ChildStatus;
use atomos_test_workspaces::WORKSPACES;

use self::heard::Heard;
use self::monitors::MonitorBus;
use self::unheard::{HALTED, cut};
use crate::run::{Command, stopped};
use crate::timeout::Timeout;
use workspaces::workspace_in;

pub use self::answered::Answered;
pub use self::answers::{Finder, memory};
pub use self::claims::{ClaimsTold, PoweredOn, Watched};
pub use self::heard::plain;
pub use self::refusals::{FITTING, Refused, refused_nothing};
pub use self::unheard::{Cut, Unheard};
pub use workspaces::{TAKEN_AWAY_BY, Workspace};

/// Why a machine could not be stopped as it was asked: by its power button
/// ([`Machine::power_off`]), or by QEMU's `quit` ([`Machine::quit`]).
#[derive(Debug, thiserror::Error)]
pub enum Unstopped {
    /// QEMU could not be asked.
    #[error(transparent)]
    Unasked(#[from] monitor::Error),
    /// The machine still ran when its time was up.
    #[error("the machine did not stop within {patience:?} of its power button{qemu}")]
    Running {
        /// How long it had.
        patience: Duration,
        /// What QEMU said last on its standard error (`said_last`).
        qemu: String,
    },
    /// QEMU, told to quit, still ran when its time was up.
    #[error("QEMU did not end within {patience:?} of its quit")]
    Unended {
        /// How long it had.
        patience: Duration,
    },
    /// QEMU, told to quit, ended otherwise than with its status 0: it
    /// failed, killed or aborted, as it read the command or after it, and
    /// what it was to write to its disks may never have been written.
    #[error("QEMU, told to quit, ended with {}", ended_as(*.status))]
    Failed {
        /// How it ended.
        status: ChildStatus,
    },
}

/// How QEMU ended, as an error says it: its exit status, or the signal
/// that ended it.
fn ended_as(status: ChildStatus) -> String {
    match status {
        ChildStatus::Exited(code) => format!("exit status: {code}"),
        ChildStatus::Killed(signal) => format!("signal: {signal}"),
        ChildStatus::Dumped(signal) => format!("signal: {signal}, its memory dumped"),
    }
}

/// The firmware a machine starts in: Debian's OVMF built for Secure Boot,
/// its variables enrolling a db certificate -- the only firmware a machine
/// here starts in (decision 0063): there is no plain OVMF, and no store
/// that enrols nothing. Made by [`Self::enrolled`], and changed from that by
/// [`Self::changed`] alone: a test of what a machine meets where its owner
/// switched Secure Boot off (decision 0102) starts in the same firmware,
/// enrolling the same keys.
#[derive(Debug, Clone)]
pub struct Firmware {
    /// Its variables, which it writes — so each machine gets a copy.
    variables: PathBuf,
    /// What the kernel of a machine started on it says of Secure Boot, as
    /// its variables have it ([`atomos_qemu::variables::Store::secure_boot`]):
    /// read from the store it was made with, never told by a test.
    verdict: Verdict,
}

impl Firmware {
    /// Debian's OVMF built for Secure Boot, starting from a store that
    /// enrols `certificate`, an X.509 certificate in DER, in PK, KEK and db
    /// -- written by atomos's own writer into `workspace`, as `atomos test`
    /// starts a machine whose keys hold a db key (roadmap M0.47) -- so that
    /// it enforces Secure Boot and trusts what that certificate's key signs.
    ///
    /// The `effect` stage checks for Debian's files and skips with a name
    /// when they are missing, so a test that gets here and finds nothing
    /// says which stage should have stopped it.
    ///
    /// # Panics
    ///
    /// If the firmware or Debian's empty store is absent, naming it and the
    /// stage that should have caught it; or where the store cannot be
    /// enrolled or written.
    #[must_use]
    pub fn enrolled(certificate: &[u8], workspace: &Path) -> Self {
        Self::enrolled_beside(certificate, &[], workspace)
    }

    /// [`Self::enrolled`], each of `beside` -- X.509 certificates in DER --
    /// in db beside `certificate`: a PC whose db trusts a vendor's
    /// certificate too, as every PC sold trusts Microsoft's UEFI CA, which
    /// signs the shim another distribution's image starts from (Ubuntu's,
    /// for atomos on Ubuntu: roadmap M15.117).
    ///
    /// # Panics
    ///
    /// As [`Self::enrolled`].
    #[must_use]
    pub fn enrolled_beside(certificate: &[u8], beside: &[&[u8]], workspace: &Path) -> Self {
        let blank = std::fs::read(VARIABLES).unwrap_or_else(|why| {
            panic!("{VARIABLES}: {why}; the effect stage checks for it and should have skipped")
        });
        let variables = workspace.join("enrolled.vars.fd");
        let enrolled = atomos_qemu::variables::enrolled(&blank, certificate, beside)
            .expect("Debian's empty store has room for the certificates");
        let verdict = Verdict::of(
            atomos_qemu::variables::read(&enrolled)
                .expect("the store atomos_qemu enrolled reads back as one")
                .secure_boot(),
        );
        std::fs::write(&variables, enrolled).expect("a writable workspace");
        assert!(
            Path::new(SECURE_FIRMWARE).exists(),
            "{SECURE_FIRMWARE} is missing; the effect stage checks for it and should have skipped"
        );
        Self { variables, verdict }
    }

    /// This firmware with its store changed as `changed` changes it -- a
    /// boot entry of the test's own, Secure Boot no longer enforced, as a
    /// machine's owner may leave it (decision 0102) -- written into
    /// `workspace` as `name`: the store a machine of the test starts from,
    /// this one left as it was.
    ///
    /// # Panics
    ///
    /// Where the store cannot be read, has no room for the change, or cannot
    /// be written.
    #[must_use]
    pub fn changed(
        &self,
        workspace: &Path,
        name: &str,
        changed: impl FnOnce(&mut atomos_qemu::variables::Store),
    ) -> Self {
        let held = std::fs::read(&self.variables).expect("the firmware's variables are readable");
        let mut store = atomos_qemu::variables::read(&held)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        changed(&mut store);
        let variables = workspace.join(name);
        std::fs::write(&variables, store.bytes()).expect("a writable workspace");
        Self {
            variables,
            verdict: Verdict::of(store.secure_boot()),
        }
    }
}

/// How much memory a machine gets when nobody says, in mebibytes.
///
/// Enough for a kiosk's browser beside its overlay in memory, and more than
/// a machine at its console needs: its system is read from its slot
/// (decision 0061), not unpacked into memory. A test booting something
/// smaller can say so and get its memory back.
pub const MEMORY: NonZeroU64 = machine::mebibytes(4096);

/// The hardware address of a machine's one card, where a test gives it one:
/// QEMU's first, said rather than left to its default, because a settings
/// file binds a network to it.
pub const NETWORK_CARD: &str = "52:54:00:12:34:56";

/// A machine of `workspace`, as the harness starts one unless a test says
/// otherwise: a PC on KVM with [`MEMORY`], one processor, rebooting as a PC
/// does, its variables, its TPM, its serial line -- a socket a test types
/// at, and a file -- and QMP in the workspace, and nothing else. A test
/// adds the disk it starts from and whatever else it needs, as the
/// description's fields, and starts it with [`Machine::start`]:
///
/// ```
/// use std::path::Path;
///
/// use atomos_qemu::machine::Machine;
/// use atomos_testkit::qemu::{MEMORY, booted_from, described};
///
/// let workspace = Path::new("/var/tmp/machine");
/// let machine = Machine {
///     disks: vec![booted_from(&workspace.join("disk.qcow2"))],
///     ..described(workspace)
/// };
/// assert_eq!(machine.memory, MEMORY);
/// assert_eq!(machine.disks[0].file, workspace.join("disk.qcow2"));
/// ```
///
/// # Panics
///
/// Never: `tpm` is a name a TPM may have.
#[must_use]
pub fn described(workspace: &Path) -> machine::Machine {
    machine::Machine {
        accelerator: Accelerator::Kvm,
        processor: Processor::Newest,
        withheld: Vec::new(),
        processors: NonZeroU32::MIN,
        memory: MEMORY,
        identity: Identity::Virtual,
        reboot: Reboot::Restarts,
        start: Start::Running,
        clock: None,
        directory: workspace.to_owned(),
        variables: workspace.join("vars.fd"),
        tpm: Some(Tpm::named(workspace, "tpm").expect("a name of the TPM's own")),
        serial: Serial::Socket {
            socket: workspace.join("serial.sock"),
            log: workspace.join("serial.log"),
            listens: true,
        },
        monitor: workspace.join("qmp.sock"),
        disks: Vec::new(),
        cards: Vec::new(),
        handed: Vec::new(),
        credentials: Vec::new(),
        ports: Vec::new(),
        display: Display::None,
        monitors: None,
        vbe_writes: None,
        sound: Sound::None,
        measurement: None,
    }
}

/// The disk a machine starts from: for an image tested as the image made
/// from it for a test (Q-184), an overlay of its own that holds its ESP
/// again around the test image's UKI (`atomos_image::overlay`), as `atomos
/// test` starts one. The `vm` target's own shape (§14a): one qcow2 file on
/// a virtio disk, the firmware finding the EFI System Partition on it by
/// its partition table. Written to, as a machine's disk is -- an overlay's
/// image beneath it never -- so that what it keeps, its ID on its ESP and
/// its pools, is there when it starts again.
#[must_use]
pub fn booted_from(image: &Path) -> Disk {
    Disk {
        file: image.to_owned(),
        format: Format::Qcow2,
        bus: Bus::Virtio,
        slot: None,
        serial: None,
        written: Written::Kept,
        boot_order: None,
        block: BLOCK,
        physical: BLOCK,
    }
}

/// An EFI System Partition that is a directory, which QEMU serves as a FAT
/// disk on the chipset's first SATA port: a machine started from it is a
/// guest of the firmware and of what it starts from the ESP alone, with
/// nothing on the host to make a file system.
#[must_use]
pub fn esp(directory: &Path) -> Disk {
    Disk {
        format: Format::Directory,
        bus: Bus::Sata,
        ..booted_from(directory)
    }
}

/// The `n`th disk beside a machine's own, a raw file on `bus`: on virtio a
/// file system somebody else made, found by what it is; on SATA, an ATA
/// disk that answers SMART, on `NVMe` one that answers for its health as
/// `NVMe` does, and on USB a stick, each with the serial `ATOMOS-SATA-<n>`,
/// `ATOMOS-NVME-<n>` or `ATOMOS-USB-<n>`.
#[must_use]
pub fn beside(file: &Path, bus: Bus, n: usize) -> Disk {
    Disk {
        format: Format::Raw,
        bus,
        serial: match bus {
            Bus::Virtio => None,
            Bus::Sata => Some(serial_number(&format!("ATOMOS-SATA-{n}"))),
            Bus::Nvme => Some(serial_number(&format!("ATOMOS-NVME-{n}"))),
            Bus::Usb => Some(serial_number(&format!("ATOMOS-USB-{n}"))),
        },
        ..booted_from(file)
    }
}

/// A card with the hardware address `address` a settings file binds a
/// network to -- or the slot `slot`, where it binds it by that (Q-119):
/// `0x10` is `pci-0000:00:10.0` -- plugged into `network`: QEMU's own,
/// [`Network::User`], for a way out through this host, or a wire between
/// two machines, [`Network::Stream`].
///
/// # Panics
///
/// Where `address` is no hardware address: a test's own constant.
#[must_use]
pub fn card(address: &str, slot: Option<u8>, network: Network) -> Card {
    Card {
        address: address
            .parse::<HardwareAddress>()
            .unwrap_or_else(|why| panic!("a test's card: {why}")),
        slot,
        network,
        capture: None,
    }
}

/// The serial number `number`, as a disk answers with it.
///
/// # Panics
///
/// Where it is none a disk could answer with: a test's own constant.
#[must_use]
pub fn serial_number(number: &str) -> SerialNumber {
    number
        .parse()
        .unwrap_or_else(|why| panic!("a test's disk: {why}"))
}

/// QEMU's own network, IPv4 alone, with nothing forwarded to the machine.
#[must_use]
pub fn user_network() -> Network {
    Network::User {
        forwards: Vec::new(),
        address: None,
    }
}

/// A directory below `under`, made, whose path alone is longer than a
/// socket's address holds wherever `under` lies: where a test proves a
/// socket is reached by its name in its directory however deep that lies,
/// as a run's directory under a deep cache (CONTRIBUTING §5d rule 40).
///
/// # Panics
///
/// Where it cannot be made.
#[must_use]
pub fn deeper_than_an_address(under: &Path) -> PathBuf {
    let deep = under.join("a-directory-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    std::fs::create_dir_all(&deep).expect("a directory deeper than an address");
    deep
}

/// The deepest directory `directories` are all below: the directory a
/// machine on a wire of another's is started in, as every socket it is
/// told is below the directory it is started in -- its own, in its
/// directory, and the wire, in the other's (`atomos_qemu::directory`). For
/// two machines of one test, each in a [`Workspace::directory`], the
/// test's workspace.
///
/// # Panics
///
/// Where `directories` is empty or holds a relative path: a test's own
/// list.
#[must_use]
pub fn enclosing(directories: &[&Path]) -> PathBuf {
    assert!(
        directories.iter().all(|directory| directory.is_absolute()),
        "the machines' directories are absolute: {directories:?}"
    );
    let (first, rest) = directories
        .split_first()
        .expect("a directory of one machine at least");
    first
        .ancestors()
        .find(|ancestor| rest.iter().all(|directory| directory.starts_with(ancestor)))
        .expect("the last ancestor, the root, is every absolute path's")
        .to_owned()
}

/// The line to the daemon of the machine of `workspace`, which
/// [`Machine::told`] asks on (docs/boot/testd.md, "Asked on its
/// line"), and which everything the daemon says comes back on, a record a
/// line, logged by QEMU in [`TESTD_LOG`] (docs/boot/testd.md, "Said on its
/// line").
#[must_use]
pub fn asked(workspace: &Path) -> Port {
    Port {
        name: TESTD_PORT.to_owned(),
        end: End::Socket(workspace.join(ASKED)),
        log: Some(workspace.join(TESTD_LOG)),
    }
}

/// The file a machine's journal is written into as it is written, in its
/// directory (docs/boot/testd.md, "Its journal, as it is written"): every
/// start's entries, appended, which the test's record keeps where the test
/// fails ([`crate::evidence`]).
pub const JOURNAL: &str = "journal.export";

/// `described` as the harness starts every machine: with the port its
/// journal leaves it by ([`JOURNAL_PORT`]), into [`JOURNAL`] in its own
/// workspace, `workspace`, where it is described without one -- a test that
/// names its ports names the line to its daemon, and every machine's journal
/// is kept for its failure all the same. In its workspace, not in the
/// directory QEMU starts in: machines that stand on one another's wires
/// share that directory, and two journals appended to one file would be
/// one journal of neither.
#[must_use]
pub fn journalled(described: &machine::Machine, workspace: &Path) -> machine::Machine {
    let mut journalled = described.clone();
    if journalled.port(JOURNAL_PORT).is_none() {
        journalled.ports.push(Port {
            name: JOURNAL_PORT.to_owned(),
            end: End::File(workspace.join(JOURNAL)),
            log: None,
        });
    }
    journalled
}

/// The claims a test knows fail where it boots the machine, each an id or
/// the beginning of ids ending in `/` or `:`: the system credential
/// `atomos.failing`, by which the daemon asks and says them, and does not
/// wait for them while the machine settles (docs/boot/testd.md). None where
/// none does.
#[must_use]
pub fn failing(claims: &[&str]) -> Option<Credential> {
    (!claims.is_empty()).then(|| credential("atomos.failing", &claims.join(" ")))
}

/// The attack round asked of the machine (decision 0152): the system
/// credential `atomos.attacks`, by which its daemon makes its attacks --
/// each claim that freezes, kills or starves the workload to prove itself
/// -- after every other claim of its start: what `atomos test` hands the
/// machine it tests, and an effect test the one machine of its kind it asks
/// them of. Without it, each attack is said to be that round's, and
/// none is made.
#[must_use]
pub fn attacked() -> Credential {
    credential("atomos.attacks", "asked")
}

/// The start's round deferred until its line asks it (docs/boot/testd.md,
/// "Asked on its line"): the system credential `atomos.deferred`, by which
/// its daemon opens its line ([`asked`]), says `TESTD deferred until asked`
/// and makes the round -- `TESTD round 1` to its summary, which
/// [`Machine::ask_again`] reads -- once told `ask`: for a machine some of
/// whose claims another machine answers for, which the test starts once
/// the daemon waits.
#[must_use]
pub fn deferred() -> Credential {
    credential("atomos.deferred", "asked")
}

/// The credential `name` of systemd's, `value` on QEMU's command line: for
/// what a test hands a machine, never a secret of anybody's.
#[must_use]
pub fn credential(name: &str, value: &str) -> Credential {
    Credential::Value {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

/// On a bench ([`Identity::Bench`]), its BIOS table in `workspace`: a
/// machine systemd takes for hardware rather than a virtual machine, which
/// is how what runs on real hardware alone -- `smartd`, for the disks
/// beside it that answer SMART -- is tested.
#[must_use]
pub fn bench(workspace: &Path) -> Identity {
    Identity::Bench {
        table: workspace.join("bios.smbios"),
    }
}

/// The socket of the line to the daemon, in the machine's workspace.
const ASKED: &str = "asked.sock";

/// The log of what the daemon said on its line, in the machine's workspace:
/// its records, as QEMU handed them on.
pub const TESTD_LOG: &str = "testd.log";

/// A running machine: a PC under Secure Boot, on [`Firmware`] that enrols a
/// db certificate, with a TPM, `swtpm`, its state in its workspace (decision
/// 0063) -- its kernel held to that at every reading of what it says
/// ([`Self::said`]). Stopping it is [`Drop`]'s business.
#[derive(Debug)]
pub struct Machine {
    guest: Hypervisor,
    serial: PathBuf,
    /// What its kernel is to say of Secure Boot, and the store that says
    /// so: its firmware's.
    secure_boot: (Verdict, PathBuf),
    /// QEMU's standard error, `qemu.log` in the workspace: quoted where
    /// the machine fails a test ([`said_last`]).
    errors: PathBuf,
    /// Its serial line, connected for its life: what a test types goes down
    /// it. None where QEMU ended before it opened it -- a port it was told
    /// to forward taken, say -- which [`Self::pid`] then shows ended.
    line: Option<std::os::unix::net::UnixStream>,
    /// Its QMP socket's address, which what is on its screen is asked
    /// through, and what is done to its hardware.
    qmp: PathBuf,
    /// The line to its daemon, where it is asked again, connected for its
    /// life and read for it: the daemon waits to say a line while nobody
    /// is connected to it.
    asked: Option<std::os::unix::net::UnixStream>,
    /// Where QEMU logs what the daemon says on its line, a record a line
    /// ([`TESTD_LOG`]): what [`Self::answered`] reads. None where it was
    /// started without that line ([`asked`]).
    answers: Option<PathBuf>,
    /// The log's length at each reset the test declared
    /// ([`Self::declare_reset`]), in order: each accounts for the one
    /// stretch of the log the reset may cut, which fails no reading.
    resets: Mutex<Vec<usize>>,
    /// Where a picture of its screen is written.
    picture: PathBuf,
    /// The emulator its TPM is: stopped with it.
    tpm: Option<Child>,
    /// The bus its D-Bus display is on, where it has monitors, and the
    /// test's connection there: stopped with it, before its directory,
    /// which the bus's socket is in.
    monitors: Option<MonitorBus>,
    /// What it holds while it runs: the directory QEMU was started in, held
    /// open -- its sockets are reached through it, and their addresses are
    /// its while it is held -- and its memory, reserved at its run's broker
    /// where the run names one (`atomos_qemu::reservation`), given back once
    /// the machine has been stopped, as a field is dropped after
    /// [`Drop::drop`] has run.
    _held: (Directory, atomos_qemu::reservation::Reservation),
}

impl Machine {
    /// The machine `described` started on `firmware`, its files in
    /// `workspace`: its firmware's variables a copy of `firmware`'s, a
    /// bench's BIOS table written, its TPM manufactured the first time and
    /// started, and QEMU started as `atomos test` starts it,
    /// [`machine::Machine::started`]: told what
    /// [`machine::Machine::arguments`] says, by its absolute path -- never
    /// along `PATH` -- in the description's directory, which its sockets
    /// are named in and reached through, handed the sockets it serves, with
    /// an environment written whole ([`crate::run::cleared_environment`]),
    /// as its TPM's emulator's is: nothing of the test's own --
    /// `ATOMOS_BLESS` among it -- reaches the machine or what it draws; and
    /// what it says on its standard error in `qemu.log` in `workspace`,
    /// which a failed run's evidence keeps. A machine described as held
    /// ([`Start::Held`]) has every device made and nothing run. A machine
    /// with monitors ([`machine::Monitors`]) has their bus served first,
    /// and each monitor told its virtio GPU once QEMU has joined it, before
    /// the machine runs. In a
    /// measured run ([`crate::measured`]), a machine described without a
    /// share is given one of its own.
    ///
    /// # Panics
    ///
    /// If the firmware variables cannot be copied, the description cannot
    /// be told, its directory not opened, QEMU is not installed, or `swtpm`
    /// -- every machine's TPM (decision 0063) -- does not start: all of
    /// which the `effect` stage checks for before it runs anything; or if
    /// its run's broker refuses its memory, or cannot be asked.
    #[must_use]
    pub fn start(firmware: &Firmware, workspace: &Path, described: &machine::Machine) -> Self {
        crate::mode::copied(&firmware.variables, &described.variables)
            .expect("the firmware variables are readable");
        if let Identity::Bench { table } = &described.identity {
            std::fs::write(table, machine::bench_table()).expect("a writable workspace");
        }
        let shared = journalled(&crate::measured::shared(described), workspace);
        let prepared = prepared(&shared);

        // What a machine says goes to a file rather than to a pipe: it is read
        // while the machine still runs, and a pipe would have to be drained by
        // somebody. The line itself is a socket a test can type on; with
        // nobody connected, QEMU takes what the machine says as written, and
        // the file has it all either way.
        // Its monitors' bus, served before QEMU joins it -- and before its
        // TPM starts, which only the machine made of them stops.
        let monitors = prepared.bus.as_deref().map(MonitorBus::serving);
        let tpm = described.tpm.as_ref().map(emulated);
        let said = workspace.join("qemu.log");
        let errors = std::fs::File::create(&said).expect("a writable workspace");
        // QEMU started by its machine, as atomos test starts it: atomos-qemu
        // alone names it and what it is told (roadmap M0.265).
        let guest = shared
            .started(crate::run::cleared_environment(), &errors)
            .unwrap_or_else(|error| {
                panic!(
                    "QEMU starts, the effect stage checking that it is installed: {}{}",
                    atomos_error::said(&error),
                    said_last(&said)
                )
            });

        // Connected once, for the machine's life, and read for it: a client
        // that came and went to type a line left the line refusing what the
        // machine said after it, file and all. Read and let go ([`drained`]),
        // so that the machine never waits for room on it; the file is what
        // is read.
        let line = prepared.typed.as_ref().and_then(connected);
        line.iter().for_each(drained);

        // Connected for its life as well, where it is asked again, and read
        // for it: the daemon reads nothing from a port with nobody on the
        // other end, and waits to say a line while nobody reads it (Linux's
        // virtio_console). What it says QEMU logs as it hands it on; the log
        // is what is read ([`Self::answered`]).
        let asked = prepared.testd.as_ref().and_then(connected);
        asked.iter().for_each(drained);

        let mut started = Self {
            guest,
            serial: prepared.serial,
            secure_boot: (firmware.verdict, firmware.variables.clone()),
            errors: said,
            line,
            qmp: prepared.qmp,
            asked,
            answers: prepared.answers,
            resets: Mutex::default(),
            picture: workspace.join("screen.ppm"),
            tpm,
            monitors,
            _held: (prepared.directory, prepared.reservation),
        };
        // Held until its monitors are told (`Machine::arguments`).
        started.given_its_monitors(described);
        started
    }

    /// `monitor` plugged into the head `head` of its virtio GPU, in place
    /// of the one there: QEMU makes the head's EDID anew and tells the
    /// GPU's driver its display changed, as a monitor plugged in does.
    /// QEMU has taken the change once this returns and makes it on its
    /// main loop's next pass; the guest hears of it as it does.
    ///
    /// # Panics
    ///
    /// Where the machine was started without monitors, or QEMU refuses or
    /// does not answer.
    pub fn plug(&mut self, head: usize, monitor: &Monitor) {
        self.monitors
            .as_mut()
            .expect("a machine started with monitors: its description has some")
            .told(head, monitor);
    }

    /// Pull the cable of its card `index` -- in the order its cards were
    /// given -- or plug it back in.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has no such card.
    pub fn cable(&self, index: usize, plugged: bool) -> Result<(), monitor::Error> {
        monitor::cable(&self.qmp, &format!("card{index}"), plugged)
    }

    /// Plug `device` into a free port of its xHCI controller as `id`, as a
    /// person plugs one into a port: the controller of a machine with a USB
    /// stick (`machine::Bus::Usb`). Named apart from [`Self::plug`], which
    /// plugs a monitor into a head of its virtio GPU.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or refuses: a machine without the
    /// controller, none of its ports free, an `id` it has already.
    pub fn plug_usb(&self, id: &str, device: monitor::UsbDevice<'_>) -> Result<(), monitor::Error> {
        monitor::plug(&self.qmp, id, device)
    }

    /// A connection of the test's own to the machine's QMP, for the events
    /// it waits for (`monitor::Qmp::awaited`): made before what the event
    /// follows, as an event QEMU sends while nobody listens is gone.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked.
    pub fn monitor(&self) -> Result<monitor::Qmp, monitor::Error> {
        monitor::Qmp::connect(&self.qmp)
    }

    /// Press its reset button: started again at once, nothing shut down --
    /// declared first ([`Self::declare_reset`]), as it may cut a record its
    /// daemon was writing.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked.
    pub fn reset(&self) -> Result<(), monitor::Error> {
        self.declare_reset();
        monitor::reset(&self.qmp)?;
        crate::evidence::reset(&self.serial);
        Ok(())
    }

    /// What its screen shows now.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has no screen.
    pub fn screen(&self) -> Result<crate::screen::Picture, crate::screen::Error> {
        crate::screen::shown(&self.qmp, &self.picture)
    }

    /// `picture` kept among its files as `name`, beside the picture of its
    /// screen and its serial line, which a failed run's files keep: the
    /// file it is in.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn keep(
        &self,
        picture: &crate::screen::Picture,
        name: &str,
    ) -> Result<PathBuf, std::io::Error> {
        let file = self.picture.with_file_name(name);
        std::fs::write(&file, picture.ppm())?;
        Ok(file)
    }

    /// Press each key once, in order, by where it is on the keyboard: QEMU's
    /// names for keys are a US keyboard's, and the machine's layout decides
    /// what each one types.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or does not know a key.
    pub fn press(&self, keys: &[&str]) -> Result<(), crate::screen::Error> {
        crate::screen::press(&self.qmp, keys)
    }

    /// Press the keys together and let them go, by where they are on the
    /// keyboard, as [`Machine::press`] names them.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or does not know a key.
    pub fn press_together(&self, keys: &[&str]) -> Result<(), crate::screen::Error> {
        crate::screen::press_together(&self.qmp, keys)
    }

    /// Shut the machine down as its power button does, and wait until it has
    /// stopped: what a test that looks at its disk afterwards needs, the
    /// guest's filesystems committed and unmounted rather than cut off.
    /// Declared first ([`Self::declare_reset`]): the daemon stopped on the
    /// way down may be stopped within a record's write.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has not stopped in time.
    pub fn power_off(&mut self, patience: Timeout) -> Result<String, Unstopped> {
        self.power_off_by(patience.duration())
    }

    /// [`Self::power_off`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    pub(crate) fn power_off_by(&mut self, patience: Duration) -> Result<String, Unstopped> {
        self.declare_reset();
        let _shutting_down = crate::evidence::shutting_down(&self.serial);
        monitor::power_button(&self.qmp)?;
        let said = self.ended_within(patience);
        match self.guest.ended() {
            Ok(Some(_)) => Ok(said),
            _ => Err(Unstopped::Running {
                patience,
                qemu: said_last(&self.errors),
            }),
        }
    }

    /// Tell QEMU to quit ([`monitor::Qmp::quit`]), and wait until it has
    /// ended with its status 0: what a test that reads its disks afterwards
    /// needs, QEMU's writes to them flushed rather than cut off -- a guest
    /// that is not to shut down first, which [`Self::power_off`] asks.
    ///
    /// An end of QEMU's monitor is its answer to `quit` as much as the
    /// answer itself (measurement 0417), so the end alone does not tell a
    /// QEMU that took its leave from one that failed as it read the
    /// command: its status does.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be told, has not ended within `patience`, or ended
    /// otherwise than with its status 0.
    pub fn quit(&mut self, patience: Timeout) -> Result<String, Unstopped> {
        self.quit_by(patience.duration())
    }

    /// [`Self::quit`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    pub(crate) fn quit_by(&mut self, patience: Duration) -> Result<String, Unstopped> {
        monitor::Qmp::connect(&self.qmp)?.quit()?;
        let said = self.finished_by(patience);
        match self.guest.ended() {
            Ok(Some(ChildStatus::Exited(0))) => Ok(said),
            Ok(Some(status)) => Err(Unstopped::Failed { status }),
            _ => Err(Unstopped::Unended { patience }),
        }
    }

    /// Types `line` on the machine's serial line and ends it, as a person at
    /// its console would. Withheld from the test's record from now on, as
    /// what a test types into a program is (`crate::evidence`): a vault's
    /// passphrase is typed so.
    ///
    /// # Panics
    ///
    /// If the serial line cannot be reached: the machine is not running, or
    /// QEMU ended before it opened it.
    pub fn type_line(&self, line: &str) {
        use std::io::Write as _;
        crate::evidence::typed(line.as_bytes());
        let Some(mut serial) = self.line.as_ref() else {
            panic!(
                "QEMU ended before it opened the serial line{}",
                said_last(&self.errors)
            );
        };
        serial
            .write_all(format!("{line}\r").as_bytes())
            .expect("the line is typed");
    }

    /// QEMU's process: whose sockets the ports it forwards to the guest
    /// are, which `listening::started` proves its own.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.guest.pid()
    }

    /// Everything the machine has said on its serial line so far: its
    /// firmware, kernel, systemd, what the journal forwards and its login
    /// prompts -- never its daemon's answers, which are said on the
    /// daemon's own line ([`Self::answered`]).
    /// Every reading of it is this one, where its kernel found Secure Boot
    /// as its firmware's store says: the verdict Linux says once a boot,
    /// `Secure boot enabled` on a store that enforces it, `Secure boot
    /// disabled` on one a test switched off ([`Firmware::changed`]) -- said
    /// in every boot before the boot shows it started
    /// ([`atomos_qemu::verdict::breach`]).
    ///
    /// # Panics
    ///
    /// Where its kernel said it found Secure Boot otherwise, or a boot went
    /// on without its kernel saying it: naming the line, the store, and the
    /// decisions it breaks.
    #[must_use]
    pub fn said(&self) -> String {
        let said = heard(&self.serial);
        let (expected, variables) = &self.secure_boot;
        if let Some(breach) = verdict::breach(*expected, &said) {
            panic!("{}", verdict::refusal(*expected, breach, variables));
        }
        said
    }

    /// Wait until the machine has stopped itself, and return what it said.
    ///
    /// For a guest that powers off when it is done. One that does not — a
    /// machine sitting at a login prompt — never will,
    /// and [`Self::until`] is the question to ask about those.
    ///
    /// Returns what was said either way, because a machine that did not stop
    /// is something the caller has to be able to show.
    #[must_use]
    pub fn finished(&mut self, patience: Timeout) -> String {
        self.finished_by(patience.duration())
    }

    /// [`Self::finished`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    #[must_use]
    pub(crate) fn finished_by(&mut self, patience: Duration) -> String {
        let _waiting = crate::evidence::waiting(&self.serial);
        self.ended_within(patience)
    }

    /// [`Self::finished`], heard by the test's record as it ends.
    fn ended_within(&mut self, patience: Duration) -> String {
        // QEMU's end waited for on its pidfd a slice at a time, until the
        // patience is spent; between the slices what it said is heard by
        // the test's record, so that a phase it says it reached -- a
        // restart, the test daemon's first line -- is dated near when it
        // said so, not at the wait's end.
        let deadline = Instant::now() + patience;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ended =
                crate::processes::ended_by(self.guest.pid(), left.min(HEARD_EVERY)).unwrap_or(true);
            crate::evidence::heard(&self.serial);
            if ended || left.is_zero() {
                break;
            }
        }
        if matches!(self.guest.ended(), Ok(Some(_)) | Err(_)) {
            // Its TPM with it, so that the next machine of the same
            // workspace finds the TPM's state unlocked.
            self.tpm.iter_mut().for_each(stopped);
        }
        self.said()
    }

    /// Wait until the machine has said `marker` on a line of its own -- and
    /// with it every line before -- then type the line it waits for before
    /// it powers off, wait until it has stopped, and return what it said.
    ///
    /// For a guest whose script ends by saying `marker`, reading a line from
    /// its console (`read -r _ < /dev/console`) and powering off: the kernel
    /// writes its own last words straight to the port as it stops, past what
    /// the console still holds to send, so a guest that powered off as soon
    /// as it had said its last line could lose that line or cut it in two.
    /// The machine stops on the host's word, which comes only once the host
    /// has read everything up to the marker. A machine that never says it is
    /// not waited for again: what it said is returned at once. The patience
    /// is spent once, over both waits.
    #[must_use]
    pub fn finished_after(&mut self, marker: &str, patience: Timeout) -> String {
        self.finished_after_by(marker, patience.duration())
    }

    /// [`Self::finished_after`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    #[must_use]
    pub(crate) fn finished_after_by(&mut self, marker: &str, patience: Duration) -> String {
        let begun = Instant::now();
        if let Err(unheard) = self.try_waiting_for_by(patience, |whole| whole.contains(marker)) {
            return unheard.said;
        }
        // A guest that powered off by itself as it said the marker hears
        // nothing: its QEMU is gone, and with it the line's other end.
        self.typed_unless_ended("");
        let _waiting = crate::evidence::waiting(&self.serial);
        self.ended_within(patience.saturating_sub(begun.elapsed()))
    }

    /// `line` typed where QEMU still listens: a line QEMU closed as it ended
    /// -- the guest powered off by itself -- takes nothing, and that is no
    /// failure, as a machine that stopped needs no word.
    fn typed_unless_ended(&self, line: &str) {
        use std::io::{ErrorKind, Write as _};
        let closed = |error: &std::io::Error| {
            matches!(
                error.kind(),
                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
            )
        };
        self.line
            .as_ref()
            .expect("QEMU opened the serial line before it ended")
            .write_all(format!("{line}\r").as_bytes())
            .or_else(|error| if closed(&error) { Ok(()) } else { Err(error) })
            .expect("the line is typed, or closed as QEMU ended");
    }

    /// Wait until the machine has said any one of these, and return what it
    /// said. A marker is looked for in its words, escape sequences gone
    /// ([`plain`]); what is returned is as it was said.
    ///
    /// For a boot that is meant to fail: which line comes last depends on how
    /// it failed, so waiting for all of them would be waiting for lines that
    /// were never going to come.
    ///
    /// # Panics
    ///
    /// Where it said none of them by the end of the wait ([`Unheard`]).
    #[must_use]
    #[track_caller]
    pub fn until_any(&self, markers: &[&str], patience: Timeout) -> String {
        self.until_any_by(markers, patience.duration())
    }

    /// [`Self::until_any`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    #[must_use]
    #[track_caller]
    pub(crate) fn until_any_by(&self, markers: &[&str], patience: Duration) -> String {
        match self.heard_until(patience, |heard| {
            markers
                .iter()
                .any(|marker| heard.lines().contains(marker))
                .then(|| whole_lines(&heard.text()).to_owned())
        }) {
            Ok(said) => said,
            Err(unheard) => panic!("{}", unheard.told(&format!("any of {markers:?}"))),
        }
    }

    /// Wait until the machine stops at `prompt` -- what it said ends with
    /// it, on a line it leaves open because it waits for an answer, which no
    /// wait for whole lines ever sees, the blanks a screen's line is padded
    /// with after it left out (a boot loader's menu, drawn and waiting) --
    /// or has said any one of `or_any`; and return all it said.
    ///
    /// # Panics
    ///
    /// Where the wait ends neither asked nor having said any of `or_any`
    /// ([`Unheard`]): its patience spent, QEMU ended, or the machine
    /// halted.
    #[must_use]
    #[track_caller]
    pub fn until_asked(&self, prompt: &str, or_any: &[&str], patience: Timeout) -> String {
        self.until_asked_by(prompt, or_any, patience.duration())
    }

    /// [`Self::until_asked`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    #[must_use]
    #[track_caller]
    pub(crate) fn until_asked_by(
        &self,
        prompt: &str,
        or_any: &[&str],
        patience: Duration,
    ) -> String {
        let _waiting = crate::evidence::waiting(&self.serial);
        // Watched before it is read, as every wait here is. The open end,
        // where the prompt is, is looked at at every write; the whole lines
        // only once one has ended; and all of it once more after the last
        // wake, QEMU's end or the patience's.
        let mut growth = self.watched();
        let mut heard = Heard::of(&self.serial);
        let deadline = Instant::now() + patience;
        let (mut ended, mut last) = (true, false);
        loop {
            crate::evidence::heard(&self.serial);
            self.held_to_its_verdict(&heard);
            // The blanks a screen's line is padded with after the prompt
            // left out, on both.
            let asked = plain(&heard.open_end(prompt.len()))
                .trim_end()
                .ends_with(prompt.trim_end());
            if asked || (ended && or_any.iter().any(|marker| heard.lines().contains(marker))) {
                return heard.text().into_owned();
            }
            if last || (ended && heard.lines().contains(HALTED)) {
                let awaited = format!("the prompt {prompt:?}, or any of {or_any:?}");
                panic!("{}", self.unheard(&heard, patience).told(&awaited));
            }
            last = !growth.awaited(deadline);
            ended = heard.read() || last;
        }
    }

    /// Wait until the machine has said all of these, and return what it said.
    /// A marker is looked for in its words, escape sequences gone
    /// ([`plain`]); what is returned is as it was said.
    ///
    /// **All of them, not the first.** A boot says several things and which
    /// one comes last depends on how it went; returning on the first is a test
    /// that reads half a message and asserts something about the half it did
    /// not read.
    ///
    /// # Panics
    ///
    /// Where the wait ends without all of them ([`Unheard`]), naming those
    /// not said: a test that went on would assert on a run cut off before
    /// its end, and could pass on it.
    #[must_use]
    #[track_caller]
    pub fn until(&self, markers: &[&str], patience: Timeout) -> String {
        self.until_by(markers, patience.duration())
    }

    /// [`Self::until`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    #[must_use]
    #[track_caller]
    pub(crate) fn until_by(&self, markers: &[&str], patience: Duration) -> String {
        // The panic in the body, not in a closure, which would say the
        // kit's line rather than the caller's.
        match self.heard_until(patience, |heard| {
            markers
                .iter()
                .all(|marker| heard.lines().contains(marker))
                .then(|| whole_lines(&heard.text()).to_owned())
        }) {
            Ok(said) => said,
            Err(unheard) => {
                let words = plain(whole_lines(&unheard.said));
                let unsaid: Vec<&str> = markers
                    .iter()
                    .copied()
                    .filter(|marker| !words.contains(marker))
                    .collect();
                panic!("{}", unheard.told(&format!("{unsaid:?} (of {markers:?})")))
            }
        }
    }

    /// Read the serial line until something is true of its whole lines, as
    /// they were said ([`Self::try_waiting_for`]), `awaited` saying what,
    /// and return them: for what no list of markers
    /// says, such as a line said again by a machine started more than once.
    ///
    /// # Panics
    ///
    /// Where the wait ends without it ([`Unheard`]); a caller to whom
    /// either end is an answer asks [`Self::try_waiting_for`].
    #[must_use]
    #[track_caller]
    pub fn waiting_for(
        &self,
        awaited: &str,
        patience: Timeout,
        enough: impl Fn(&str) -> bool,
    ) -> String {
        self.waiting_for_by(awaited, patience.duration(), enough)
    }

    /// [`Self::waiting_for`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    #[must_use]
    #[track_caller]
    pub(crate) fn waiting_for_by(
        &self,
        awaited: &str,
        patience: Duration,
        enough: impl Fn(&str) -> bool,
    ) -> String {
        match self.try_waiting_for_by(patience, enough) {
            Ok(said) => said,
            Err(unheard) => panic!("{}", unheard.told(awaited)),
        }
    }

    /// Read the serial line until something is true of its whole lines, as
    /// they were said -- escape sequences and all, so that a byte offset
    /// taken from [`Self::said`] points into them -- or the wait ends
    /// without it: the patience spent, QEMU ended -- what it
    /// said before is all in the file, and nothing more is coming -- or the
    /// machine halted, `reboot: System halted`. For a caller to whom either
    /// end is an answer, such as a line that must not come: the others ask
    /// a wait that fails where it ends without its line.
    ///
    /// # Errors
    ///
    /// [`Unheard`], how the wait ended and all that was said by then, the
    /// line it is in the middle of included, which is where a machine that
    /// hangs stopped.
    pub fn try_waiting_for(
        &self,
        patience: Timeout,
        enough: impl Fn(&str) -> bool,
    ) -> Result<String, Unheard> {
        self.try_waiting_for_by(patience.duration(), enough)
    }

    /// [`Self::try_waiting_for`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    pub(crate) fn try_waiting_for_by(
        &self,
        patience: Duration,
        enough: impl Fn(&str) -> bool,
    ) -> Result<String, Unheard> {
        self.heard_until(patience, |heard| {
            let said = heard.text();
            let whole = whole_lines(&said);
            enough(whole).then(|| whole.to_owned())
        })
    }

    /// The wait under [`Self::until`] and [`Self::try_waiting_for`]: `found`
    /// asked of what the machine said each time a line ended -- its whole
    /// lines as said, or as words ([`Heard::lines`]) -- until it answers, or
    /// the wait ends without it.
    ///
    /// Watched before it is read: a write between a look and the wait wakes
    /// it all the same, and QEMU's end wakes it for a last look at all it
    /// said before it ended, after which nothing more is coming. Each look
    /// reads only what QEMU appended since the last, and only a line ended
    /// changes the whole lines looked at: a wake that brought part of a line
    /// is read and waited past.
    fn heard_until(
        &self,
        patience: Duration,
        found: impl Fn(&Heard) -> Option<String>,
    ) -> Result<String, Unheard> {
        let _waiting = crate::evidence::waiting(&self.serial);
        let mut growth = self.watched();
        let mut heard = Heard::of(&self.serial);
        let deadline = Instant::now() + patience;
        let mut last = false;
        loop {
            crate::evidence::heard(&self.serial);
            self.held_to_its_verdict(&heard);
            if let Some(found) = found(&heard) {
                return Ok(found);
            }
            if last || heard.lines().contains(HALTED) {
                return Err(self.unheard(&heard, patience));
            }
            last = !heard.line_ended(|deadline| growth.awaited(deadline), deadline);
        }
    }

    /// How a wait that `heard` the machine, of `patience`, ended without what
    /// it waited for, and all it said: asked after its last look, made after
    /// QEMU's end, the machine's halt or the patience's.
    fn unheard(&self, heard: &Heard, patience: Duration) -> Unheard {
        let ended = crate::processes::ended_by(self.pid(), Duration::ZERO) == Ok(true);
        Unheard {
            cut: cut(ended, heard.lines(), patience),
            said: heard.text().into_owned(),
        }
    }

    /// Wait until the machine has said `text` `times` times, escape
    /// sequences taken out, the line it leaves open included -- a prompt it
    /// waits at, a menu drawn in place -- and return all it said, escape
    /// sequences taken out ([`Self::try_until_said`]).
    ///
    /// # Panics
    ///
    /// Where the wait ends without it ([`Unheard`]): its patience spent,
    /// QEMU ended, or the machine halted.
    #[must_use]
    #[track_caller]
    pub fn until_said(&self, text: &str, times: usize, patience: Timeout) -> String {
        self.until_said_by(text, times, patience.duration())
    }

    /// [`Self::until_said`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    #[must_use]
    #[track_caller]
    pub(crate) fn until_said_by(&self, text: &str, times: usize, patience: Duration) -> String {
        match self.try_until_said_by(text, times, patience) {
            Ok(said) => said,
            Err(unheard) => panic!("{}", unheard.told(&format!("{text:?} {times} times"))),
        }
    }

    /// Wait until the machine has said `text`, a text within one line,
    /// `times` times, escape sequences taken out, the line it leaves open
    /// included, and return all it said, escape sequences taken out. Counted
    /// in the whole lines as words, as they end, and in the open line, and
    /// again only when a write brought `text`'s last byte, which is when
    /// another of it can be complete.
    ///
    /// # Errors
    ///
    /// [`Unheard`] where the wait ends without it, as
    /// [`Self::try_waiting_for`]'s does: a caller that fails saying what it
    /// waited for in its own words.
    pub fn try_until_said(
        &self,
        text: &str,
        times: usize,
        patience: Timeout,
    ) -> Result<String, Unheard> {
        self.try_until_said_by(text, times, patience.duration())
    }

    /// [`Self::try_until_said`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    pub(crate) fn try_until_said_by(
        &self,
        text: &str,
        times: usize,
        patience: Duration,
    ) -> Result<String, Unheard> {
        let _waiting = crate::evidence::waiting(&self.serial);
        let mut growth = self.watched();
        let mut heard = Heard::of(&self.serial);
        let deadline = Instant::now() + patience;
        let wanted = text.as_bytes().last().copied();
        let mut last = false;
        loop {
            crate::evidence::heard(&self.serial);
            self.held_to_its_verdict(&heard);
            let counted = heard.lines().matches(text).count()
                + plain(&heard.open_line()).matches(text).count();
            if counted >= times {
                return Ok(plain(&heard.text()));
            }
            if last || heard.lines().contains(HALTED) {
                return Err(self.unheard(&heard, patience));
            }
            loop {
                if !growth.awaited(deadline) {
                    heard.read();
                    last = true;
                    break;
                }
                let before = heard.len();
                heard.read();
                if wanted.is_none_or(|wanted| heard.appended(before).contains(&wanted)) {
                    break;
                }
            }
        }
    }

    /// Its serial line's log, watched from now: each wait for more ends as
    /// QEMU writes to it, or as QEMU ends ([`crate::watched::Growth`]) --
    /// for a wait of a test's own on what the machine says, made before its
    /// first look.
    #[must_use]
    pub fn watched(&self) -> crate::watched::Growth {
        crate::watched::Growth::watched(&self.serial, Some(self.pid()))
    }

    /// Holds what the machine said so far to the Secure Boot its firmware's
    /// store gives, as [`Self::said`] does at every reading of it: a wait
    /// that reads the serial line itself asks it at every look.
    ///
    /// # Panics
    ///
    /// As [`Self::said`].
    fn held_to_its_verdict(&self, heard: &Heard) {
        let (expected, variables) = &self.secure_boot;
        if let Some(breach) = verdict::breach(*expected, &heard.text()) {
            panic!("{}", verdict::refusal(*expected, breach, variables));
        }
    }
}

/// How often a wait for a machine's end hears what it said, for the
/// test's record: the grain its phases are dated by.
const HEARD_EVERY: Duration = Duration::from_millis(200);

/// How many of QEMU's last lines a failure quotes.
const QUOTED: usize = 20;

/// What QEMU said last on its standard error, at `errors`, as a failure
/// quotes it after its own words: its last [`QUOTED`] lines, or that it
/// said nothing.
fn said_last(errors: &Path) -> String {
    let said = std::fs::read_to_string(errors).unwrap_or_default();
    let lines: Vec<&str> = said.lines().collect();
    if lines.is_empty() {
        return format!("\nQEMU said nothing in {}", errors.display());
    }
    format!(
        "\nQEMU said last, in {}:\n{}",
        errors.display(),
        lines[lines.len().saturating_sub(QUOTED)..].join("\n")
    )
}

impl Drop for Machine {
    fn drop(&mut self) {
        // Including through a panic in an assertion: a guest left running
        // holds a gigabyte of somebody's memory until they notice.
        self.guest.stopped();
        self.tpm.iter_mut().for_each(stopped);
        // Judged once it said all it will -- its whole lines: one cut where
        // the machine was stopped is no record -- and only where the test
        // has not failed already: a second panic while one unwinds aborts
        // the run. Read as heard, not through `said`, whose Secure Boot
        // verdict a test that provokes a breach has already read and caught.
        if !std::thread::panicking()
            && let Err(error) = refused_nothing(whole_lines(&heard(&self.serial)))
        {
            panic!("{}", atomos_error::said(&error));
        }
    }
}

/// Wait for `program` to listen on its socket at `socket`, for at most
/// `patience`: a test that cannot reach the program fails saying which.
/// Listening, not only bound: its file is there from `bind(2)`, and a
/// connection before `listen(2)` is refused ([`crate::accepting`]).
fn socket_opened(program: &str, socket: &Path, patience: Duration) {
    let until = Instant::now() + patience;
    while !crate::accepting::accepts(socket) {
        // Asked again after a moment, and given up on only where it still
        // does not accept once the patience is spent.
        #[expect(
            clippy::disallowed_methods,
            reason = "the kit's timed wait for a program to listen on its socket: the kernel says nothing when a socket starts to listen, so whether it accepts is asked again"
        )]
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            crate::accepting::accepts(socket) || Instant::now() < until,
            "{program} did not open {} within {patience:?}",
            socket.display()
        );
    }
}

/// The TPM of the machine of `workspace`, manufactured as a PC's is
/// ([`atomos_qemu::tpm`]) the first time and kept there, as the machine's
/// disk is, for its next start: told as `atomos test` tells its machines'
/// ([`Tpm`]), by the workspace's own manufacturer. What its manufacture
/// says goes to its log.
///
/// # Panics
///
/// Where the workspace is not writable, or `swtpm_setup` does not start, or
/// does not manufacture it within an answer's patience.
#[must_use]
pub fn manufactured(workspace: &Path) -> Tpm {
    let tpm = Tpm::named(workspace, "tpm").expect("a name of the TPM's own");
    manufacture(&tpm);
    tpm
}

/// What [`manufactured`], and every machine's start, write to a TPM's log
/// after each run of `swtpm_setup`, before the seconds it took: the one
/// time of a machine's TPM manufacture a test reads ([`manufacturing_took`]),
/// measured where it runs, once (measurement 0349).
pub const MANUFACTURING_TOOK: &str = "atomos-testkit: swtpm_setup took";

/// Every time `swtpm_setup` took on a TPM, in the order its runs wrote them
/// to `log`, the TPM's log ([`Tpm::log`]): the first one's manufacture, the
/// later ones a run that found the state there.
#[must_use]
pub fn manufacturing_took(log: &str) -> Vec<Duration> {
    log.lines()
        .filter_map(|line| {
            let seconds = line.strip_prefix(MANUFACTURING_TOOK)?.trim();
            let seconds = seconds.strip_suffix(" s")?.parse::<f64>().ok()?;
            Duration::try_from_secs_f64(seconds).ok()
        })
        .collect()
}

/// `tpm` manufactured, as [`manufactured`] says, and the time
/// `swtpm_setup` took written to its log ([`MANUFACTURING_TOOK`]).
fn manufacture(tpm: &Tpm) {
    use std::io::Write as _;
    tpm.readied().expect("a writable workspace");
    let began = Instant::now();
    let setup = crate::run::cleared(SWTPM_SETUP)
        .args(tpm.manufacture())
        .current_dir(tpm.directory())
        .envs(MANUFACTURING_ENVIRONMENT)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(logged(tpm))
        .spawn()
        .expect(
            "swtpm_setup, which manufactures every machine's TPM, starts: ci/host-setup.sh \
           installs swtpm-tools",
        );
    let status = waited(setup, crate::timeout::Timeout::Answer.duration());
    assert!(
        status.is_some_and(|status| status.success()),
        "swtpm_setup did not manufacture {} ({status:?}, none where it did not end in time):\n{}",
        tpm.state().display(),
        std::fs::read_to_string(tpm.log()).unwrap_or_default()
    );
    writeln!(
        logged(tpm),
        "{MANUFACTURING_TOOK} {:.6} s",
        began.elapsed().as_secs_f64()
    )
    .expect("a writable workspace");
}

/// How `program` ended, waited for at most `patience` of its own time
/// ([`crate::run::ended`]): nothing where it did not end by then, and it is
/// stopped.
fn waited(mut program: Child, patience: Duration) -> Option<std::process::ExitStatus> {
    crate::run::reaped_by(&mut program, Timeout::Answer, patience).ok()
}

/// The log of `tpm`, open to be added to.
fn logged(tpm: &Tpm) -> std::fs::File {
    std::fs::File::options()
        .create(true)
        .append(true)
        .open(tpm.log())
        .expect("a writable workspace")
}

/// `tpm`, a machine's own: manufactured the first time ([`manufactured`])
/// and kept there, as the machine's disk is, for its next start, and
/// `swtpm` started on it, on the socket bound for it. What it says goes to
/// its log, not to the test's output. It ends with the connection, and is
/// killed with the machine where it did not.
fn emulated(tpm: &Tpm) -> Child {
    manufacture(tpm);
    let listening = tpm.listening().expect("a writable workspace");
    crate::run::cleared(SWTPM)
        .args(tpm.emulator())
        .current_dir(tpm.directory())
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(listening)))
        .stdout(Stdio::null())
        .stderr(logged(tpm))
        .spawn()
        .expect(
            "swtpm, every machine's TPM (decision 0063), starts: ci/host-setup.sh installs it, \
           and the mechanism, coverage and effect stages run what starts it",
        )
}

/// A TPM served to tools rather than to a machine ([`Tpm::served`]):
/// `tpm2-tools` ask it through [`Served::tool`]. Stopped when dropped.
#[derive(Debug)]
pub struct Served {
    process: Child,
    tpm: Tpm,
}

impl Served {
    /// `tpm` served -- its state manufactured or not -- once both its
    /// sockets are there.
    ///
    /// # Panics
    ///
    /// Where `swtpm` does not start, or does not open its sockets within
    /// an answer's patience.
    #[must_use]
    pub fn of(tpm: &Tpm) -> Self {
        for socket in tpm.served_sockets() {
            let _ = std::fs::remove_file(socket);
        }
        let process = crate::run::cleared(SWTPM)
            .args(tpm.served())
            .current_dir(tpm.directory())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(logged(tpm))
            .spawn()
            .expect("swtpm starts: ci/host-setup.sh installs it");
        for socket in tpm.served_sockets() {
            socket_opened(SWTPM, &socket, crate::timeout::Timeout::Answer.duration());
        }
        Self {
            process,
            tpm: tpm.clone(),
        }
    }

    /// `program` of `tpm2-tools`, to ask it, started in its directory.
    #[must_use]
    pub fn tool(&self, program: &str) -> Command {
        self.told(crate::run::command(program))
    }

    /// `tool`, a program of `tpm2-tools` -- the machine's, or the pinned
    /// environment's an oracle asks ([`crate::run::pinned`]) -- told to
    /// ask it, started in its directory.
    #[must_use]
    pub fn told(&self, mut tool: Command) -> Command {
        tool.current_dir(self.tpm.directory())
            .env("TPM2TOOLS_TCTI", self.tpm.served_by());
        tool
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        stopped(&mut self.process);
    }
}

/// What the serial line has carried so far, as text.
///
/// Lossy rather than strict: a boot writes whatever a driver or a program
/// sends to the console, and one byte that is not UTF-8 would otherwise turn
/// the whole log into nothing -- a wait that times out holding an empty log.
fn heard(serial: &Path) -> String {
    String::from_utf8_lossy(&std::fs::read(serial).unwrap_or_default()).into_owned()
}

/// What was said up to the end of its last whole line. A line reaches the
/// serial log in more than one write, and a marker found in the first is a
/// line read before its end: the summary of 72 claims answered was once read
/// as `TESTD summary 72`, and as no claim answered at all.
fn whole_lines(said: &str) -> &str {
    &said[..said.rfind('\n').map_or(0, |end| end + 1)]
}

/// The directory of the test that calls it, emptied first.
///
/// Under `/var/tmp` rather than beside the repository: an image is hundreds
/// of megabytes and a pool a test fills is gigabytes, and both belong where
/// the operating system clears them. Not under `/tmp`, which is memory on
/// many systems -- Debian's since 13 -- where a filled pool took the room
/// the machines under test boot in, and the release tier's variants filled it.
/// The system's temporary directory where there is no `/var/tmp`.
///
/// Named by the test itself, never by its author, and held by it alone. Two
/// tests that named their directories alike (2026-12-22, "built-sealed"
/// twice) built side by side in one, and one build found the other's
/// machines beside its project; two checkouts of one machine, each emptying
/// one test's directory as it started, took it from under each other (round
/// 16). So the name is made of what tells tests apart (`named_for`): the
/// checkout, and the source file that asks, the test program and the test's
/// own name within it -- the test harness's, which names the thread it runs
/// each test on so. It lies in a directory of the user's own,
/// `atomos-qemu-<user ID>`, mode 700, which nobody else may enter: two
/// users testing one checkout on one machine, who name each test alike,
/// never meet in one workspace (2026-12-25). And the directory is locked
/// (`flock(2)`, exclusive) for as long as the test holds it: a second
/// claim of it while it is held -- the same test run twice at once, or a
/// test that takes its workspace twice -- is refused, never shared. A test
/// with several machines gives each a [`Workspace::directory`] of it.
/// Called directly, never through a function value: the file that asks is
/// the caller's line's.
///
/// Its name is digits; the file beside it, `<directory>.test`, says whose
/// it is -- the file that asked and the test -- and is taken away with it
/// when the test passes, so that the files left are those of the failed
/// tests' workspaces, each found by its test's name.
///
/// # Panics
///
/// If it is called on a thread that is no test's own, if another holds the
/// directory or another user owns it, if the user's directory of
/// workspaces is not theirs alone, or if it cannot be made, locked or
/// emptied.
#[must_use]
#[track_caller]
pub fn workspace() -> Workspace {
    let under = Path::new(WORKSPACES);
    let workspace = if under.is_dir() {
        workspace_in(under)
    } else {
        #[expect(
            clippy::disallowed_methods,
            reason = "an acceptance test's workspace is large and kept where it fails, so it \
                    lies under /var/tmp, and where there is none under the system's \
                    temporary directory, never in Cargo's target directory (§10)"
        )]
        workspace_in(&std::env::temp_dir())
    };
    // Recorded from now on, its record kept whether it passes or fails
    // ([`crate::evidence`]); a test that cannot keep one fails here, before
    // it has spent anything.
    let test = std::thread::current();
    let said = |unkept| panic!("{}", atomos_error::said(&unkept));
    crate::evidence::begin(test.name().unwrap_or_default(), &workspace).unwrap_or_else(said);
    workspace
}

/// What a machine is started with: its serial line's log, and the sockets
/// this process reaches -- the serial line typed at and the line to its
/// daemon, where it has them, QMP, and the bus of its monitors, where it
/// has some -- each with its address through the description's directory,
/// held open; each socket an earlier machine left taken away. Found before
/// anything is started, so that a description QEMU cannot be told, or a
/// socket with no address, fails the test with no QEMU or swtpm left
/// running. Its memory is reserved last, where its run admits machines by
/// what they are given: the machine waits here until the run has room for
/// it.
#[derive(Debug)]
struct Prepared {
    serial: PathBuf,
    typed: Option<(PathBuf, PathBuf)>,
    testd: Option<(PathBuf, PathBuf)>,
    /// The log QEMU keeps of what the daemon says on its line.
    answers: Option<PathBuf>,
    qmp: PathBuf,
    /// The address of its monitors' bus's socket, where it has monitors.
    bus: Option<PathBuf>,
    directory: Directory,
    /// Its start, a phase of the test's record ([`crate::evidence`]) for
    /// as long as the harness's own work of starting it lasts: what is
    /// left of this when the rest is taken into the machine.
    _starting: crate::evidence::Marked,
    reservation: atomos_qemu::reservation::Reservation,
}

/// [`Prepared`], of `described`, its run's broker named by the process's
/// environment.
///
/// # Panics
///
/// As [`prepared_in`].
fn prepared(described: &machine::Machine) -> Prepared {
    prepared_in(described, |variable| std::env::var_os(variable))
}

/// [`Prepared`], of `described`, its run's broker named by `environment`
/// (`atomos_qemu::reservation::Reservation::named_by`).
///
/// # Panics
///
/// Where it cannot be told to QEMU, its directory cannot be opened, a
/// socket has no address, or its run's broker refuses its memory or cannot
/// be asked.
fn prepared_in(
    described: &machine::Machine,
    environment: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Prepared {
    described.arguments().unwrap_or_else(|error| {
        panic!(
            "the machine cannot be told to QEMU: {}",
            atomos_error::said(&error)
        )
    });
    let directory = Directory::open(&described.directory).unwrap_or_else(|error| {
        panic!(
            "{}, the machine's directory: {}",
            described.directory.display(),
            atomos_error::said(&error)
        )
    });
    let addressed = |socket: &Path| {
        let _ = std::fs::remove_file(socket);
        let address = directory
            .address(socket)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (socket.to_owned(), address)
    };
    let (serial, typed) = match &described.serial {
        Serial::Socket {
            socket,
            log,
            listens: true,
        } => (log.clone(), Some(addressed(socket))),
        Serial::Socket { log, .. } | Serial::Logged { log } => (log.clone(), None),
    };
    let testd = described
        .port(TESTD_PORT)
        .and_then(Port::socket)
        .map(addressed);
    let answers = described.port(TESTD_PORT).and_then(|port| port.log.clone());
    let (_, qmp) = addressed(&described.monitor);
    let bus = described
        .monitors
        .as_ref()
        .map(|monitors| addressed(&monitors.bus).1);
    let starting = crate::evidence::started(&serial, &described.directory);
    let needed = atomos_qemu::reservation::needed(described.memory, described.display);
    let reservation = atomos_qemu::reservation::Reservation::named_by(needed, environment)
        .unwrap_or_else(|why| {
            panic!(
                "the machine in {} ({} MiB given, {needed} MiB reserved with its QEMU's own): {}",
                described.directory.display(),
                described.memory,
                atomos_error::said(&why)
            )
        });
    Prepared {
        serial,
        typed,
        testd,
        answers,
        qmp,
        bus,
        directory,
        _starting: starting,
        reservation,
    }
}

/// The serial line's socket, connected at its address: QEMU was handed it
/// listening ([`atomos_qemu::machine::Machine::started`]), so it is
/// connected at once while QEMU holds it. None where it is refused: QEMU
/// let it go, as it does when it ends.
fn connected((_, address): &(PathBuf, PathBuf)) -> Option<std::os::unix::net::UnixStream> {
    std::os::unix::net::UnixStream::connect(address).ok()
}

/// `line` read on a thread of its own for as long as it carries anything,
/// and what it carries let go: the machine's end of it never waits for room
/// on it, and QEMU logs what it hands on, which is what is read.
fn drained(line: &std::os::unix::net::UnixStream) {
    let mut reading = line
        .try_clone()
        .expect("a machine's line can be read and written at once");
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut reading, &mut std::io::sink());
    });
}

#[cfg(test)]
mod tests;
