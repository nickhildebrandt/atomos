// SPDX-License-Identifier: Apache-2.0

//! One machine, booted, everything it said on its serial line, and what its
//! test daemon said on its own line.
//!
//! The acceptance tests are the only place this project finds out whether an
//! image is a system rather than a plausible pile of bytes, so the thing that
//! boots them lives here rather than in one test file that another would have
//! to copy ([§11c](../../../CONTRIBUTING.md)).
//!
//! **Nothing here asserts but one thing.** What a boot proves is the caller's
//! business; what this does is start a machine, wait for it to say something,
//! and stop it again — including when the caller panics halfway, because a
//! guest left running holds a gigabyte of somebody's memory until they
//! notice. The one thing is what no test is to forget: every boot of a
//! machine says it runs under the Secure Boot its firmware's store gives,
//! and one whose kernel found it otherwise, or went on without saying, is
//! refused at the first reading of its serial line that shows it
//! ([`Machine::said`], decisions 0063 and 0102).
//!
//! What its test daemon says and is told on its own line is read in a module
//! of its own, `answers`.

mod answers;

mod workspaces;

mod unheard;

use std::convert::Infallible;
use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use atomos_qemu::launch::{self, Launched, Life, Look, Patience, Unsaid};
use atomos_qemu::machine::{
    self, Accelerator, BLOCK, Bus, Card, Credential, Disk, Display, Format, HardwareAddress,
    Identity, Network, Port, Processor, Reboot, Serial, SerialNumber, Sound, Start, TESTD_PORT,
    Written,
};
use atomos_qemu::serial::{Ending, Log, plain};
use atomos_qemu::tpm::{SWTPM, Tpm};
use atomos_qemu::verdict::{self, Verdict};
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES, monitor};

use crate::timeout::Timeout;
use workspaces::{WORKSPACES, workspace_in};

pub use self::unheard::{Cut, Unheard};
pub use workspaces::{TAKEN_AWAY_BY, Workspace};

/// Why a machine could not be stopped by its power button.
#[derive(Debug, thiserror::Error)]
pub enum Unstopped {
    /// QEMU could not be asked to press it.
    #[error(transparent)]
    Unasked(#[from] monitor::Error),
    /// The machine did not stop: it still ran when its patience was spent,
    /// or halted instead.
    #[error("after its power button, the machine did not stop {}{qemu}", .cut.said())]
    Running {
        /// How the wait for its end ended.
        cut: Cut,
        /// What QEMU said last on its standard error (`said_last`).
        qemu: String,
    },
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
        let blank = std::fs::read(VARIABLES).unwrap_or_else(|why| {
            panic!("{VARIABLES}: {why}; the effect stage checks for it and should have skipped")
        });
        let variables = workspace.join("enrolled.vars.fd");
        let enrolled = atomos_qemu::variables::enrolled(&blank, certificate, &[])
            .expect("Debian's empty store has room for a certificate");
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
/// [`Machine::ask_again`] asks on (docs/boot/testd.md, "Asked on its
/// line"), and which everything the daemon says comes back on, a record a
/// line, logged by QEMU in [`TESTD_LOG`] (docs/boot/testd.md, "Said on its
/// line").
#[must_use]
pub fn asked(workspace: &Path) -> Port {
    Port {
        name: TESTD_PORT.to_owned(),
        socket: workspace.join(ASKED),
        log: Some(workspace.join(TESTD_LOG)),
    }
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
/// ([`Self::said`]). Launched as `atomos test` launches its machines
/// ([`launch::launch`]), and waited on by the one watch of a machine
/// ([`launch::Launched::watch`]): the kit has no wait of its own on what a
/// machine says. Stopping it is [`Drop`]'s business, its launch's.
#[derive(Debug)]
pub struct Machine {
    /// The machine launched: QEMU, its TPM, its serial line and its lines.
    launched: Launched,
    /// What its kernel is to say of Secure Boot, and the store that says
    /// so: its firmware's.
    secure_boot: (Verdict, PathBuf),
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
}

impl Machine {
    /// The machine `described` started on `firmware`, its files in
    /// `workspace`: its firmware's variables a copy of `firmware`'s, and the
    /// machine launched as `atomos test` launches its own
    /// ([`launch::launch`]) -- a bench's BIOS table written, its TPM living
    /// as its disk does, and QEMU started by [`machine::Machine::started`]
    /// in the description's directory, with an environment written whole
    /// ([`crate::run::cleared_environment`]): nothing of the test's own --
    /// `ATOMOS_BLESS` among it -- reaches the machine or what it draws; and
    /// what QEMU says on its standard error in `qemu.log` in `workspace`,
    /// which a failed run's evidence keeps. Its TPM's manufacture is given
    /// an answer's patience of its own time. Its serial line, where a test
    /// types at it, and the line to its daemon are connected for its life.
    /// A machine described as held ([`Start::Held`]) has every device made
    /// and nothing run. In a measured run ([`crate::measured`]), a machine
    /// described without a share is given one of its own.
    ///
    /// # Panics
    ///
    /// If the firmware variables cannot be copied, or the machine cannot be
    /// launched: its description cannot be told, its directory not opened,
    /// QEMU is not installed, or `swtpm` -- every machine's TPM (decision
    /// 0063) -- does not start: all of which the `effect` stage checks for
    /// before it runs anything.
    #[must_use]
    pub fn start(firmware: &Firmware, workspace: &Path, described: &machine::Machine) -> Self {
        std::fs::copy(&firmware.variables, &described.variables)
            .expect("the firmware variables are readable");
        let shared = crate::measured::shared(described);
        let serial = match &shared.serial {
            Serial::Socket { log, .. } | Serial::Logged { log } => log.clone(),
        };
        // Its start, a phase of the test's record for as long as the kit's
        // own work of starting it lasts.
        let _starting = crate::evidence::started(&serial, &shared.directory);
        let said = workspace.join("qemu.log");
        let launched = launch::launch(
            &shared,
            crate::run::cleared_environment(),
            &said,
            &Timeout::Answer,
        )
        .unwrap_or_else(|error| {
            panic!(
                "the machine is launched, the effect stage checking that QEMU and swtpm are \
                 installed: {}{}",
                atomos_error::said(&error),
                said_last(&said)
            )
        });
        // Connected for its life where it has them, each read and let go: a
        // client that came and went to type a line left the line refusing
        // what the machine said after it, and the daemon reads nothing from
        // a port with nobody on the other end. Where QEMU ended before --
        // a port it was told to forward taken, say -- the first use says so.
        let _ = launched.typed();
        let _ = launched.asked();
        Self {
            launched,
            secure_boot: (firmware.verdict, firmware.variables.clone()),
            answers: shared.port(TESTD_PORT).and_then(|port| port.log.clone()),
            resets: Mutex::default(),
            picture: workspace.join("screen.ppm"),
        }
    }

    /// Its serial line's log.
    fn serial(&self) -> &Path {
        self.launched.serial()
    }

    /// Pull the cable of its card `index` -- in the order its cards were
    /// given -- or plug it back in.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has no such card.
    pub fn cable(&self, index: usize, plugged: bool) -> Result<(), monitor::Error> {
        monitor::cable(self.launched.monitor(), &format!("card{index}"), plugged)
    }

    /// Plug `device` into a free port of its xHCI controller as `id`, as a
    /// person plugs one into a port: the controller of a machine with a USB
    /// stick (`machine::Bus::Usb`).
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or refuses: a machine without the
    /// controller, none of its ports free, an `id` it has already.
    pub fn plug(&self, id: &str, device: monitor::UsbDevice<'_>) -> Result<(), monitor::Error> {
        monitor::plug(self.launched.monitor(), id, device)
    }

    /// A connection of the test's own to the machine's QMP, for the events
    /// it waits for (`monitor::Qmp::awaited`): made before what the event
    /// follows, as an event QEMU sends while nobody listens is gone.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked.
    pub fn monitor(&self) -> Result<monitor::Qmp, monitor::Error> {
        monitor::Qmp::connect(self.launched.monitor())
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
        monitor::reset(self.launched.monitor())?;
        crate::evidence::reset(self.serial());
        Ok(())
    }

    /// What its screen shows now.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has no screen.
    pub fn screen(&self) -> Result<crate::screen::Picture, crate::screen::Error> {
        crate::screen::shown(self.launched.monitor(), &self.picture)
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
        crate::screen::press(self.launched.monitor(), keys)
    }

    /// Press the keys together and let them go, by where they are on the
    /// keyboard, as [`Machine::press`] names them.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or does not know a key.
    pub fn press_together(&self, keys: &[&str]) -> Result<(), crate::screen::Error> {
        crate::screen::press_together(self.launched.monitor(), keys)
    }

    /// Shut the machine down as its power button does, and wait until it has
    /// stopped, at the most `patience` of QEMU's own time: what a test that
    /// looks at its disk afterwards needs, the guest's filesystems committed
    /// and unmounted rather than cut off. Declared first
    /// ([`Self::declare_reset`]): the daemon stopped on the way down may be
    /// stopped within a record's write.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has not stopped in time.
    pub fn power_off(&mut self, patience: impl Patience + Copy) -> Result<String, Unstopped> {
        self.declare_reset();
        let _shutting_down = crate::evidence::shutting_down(self.serial());
        monitor::power_button(self.launched.monitor())?;
        match self.ended_within(&patience) {
            Unsaid::Ended(_) => Ok(self.said()),
            unsaid => Err(Unstopped::Running {
                cut: unsaid.into(),
                qemu: said_last(self.launched.log()),
            }),
        }
    }

    /// Types `line` on the machine's serial line and ends it, as a person at
    /// its console would.
    ///
    /// # Panics
    ///
    /// If the serial line cannot be reached: the machine is not running, or
    /// QEMU ended before it opened it.
    pub fn type_line(&self, line: &str) {
        if let Err(error) = self.launched.type_at(&format!("{line}\r")) {
            panic!(
                "the line is typed: {}{}",
                atomos_error::said(&error),
                said_last(self.launched.log())
            );
        }
    }

    /// QEMU's process: whose sockets the ports it forwards to the guest
    /// are, which `listening::started` proves its own.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.launched.pid()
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
        let said = self.launched.said();
        self.held_to_its_verdict(&said);
        said
    }

    /// Wait until the machine has stopped itself -- QEMU ended -- or halted,
    /// at the most `patience`, and return what it said.
    ///
    /// For a guest that powers off when it is done. One that does not — a
    /// machine sitting at a login prompt, or at a rescue shell — never will,
    /// and [`Self::until`] is the question to ask about those.
    ///
    /// Returns what was said either way, because a machine that did not stop
    /// is something the caller has to be able to show.
    #[must_use]
    pub fn finished(&mut self, patience: impl Patience + Copy) -> String {
        let _waiting = crate::evidence::waiting(self.serial());
        let _ended = self.ended_within(&patience);
        self.said()
    }

    /// The wait under [`Self::finished`] and [`Self::power_off`], heard by
    /// the test's record as it ends: how it ended, QEMU's end or not.
    fn ended_within(&self, patience: &dyn Patience) -> Unsaid {
        let (Err(unsaid), _) = self.watched(patience, &[], Looked::AtLines, |_, _| {
            Look::<Infallible>::Continue(None)
        });
        unsaid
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
    pub fn until_any(&self, markers: &[&str], patience: impl Patience + Copy) -> String {
        match self.heard_until(&patience, |log| {
            markers
                .iter()
                .any(|marker| log.words().contains(marker))
                .then(|| log.lines().into_owned())
        }) {
            Ok(said) => said,
            Err(unheard) => panic!("{}", unheard.told(&format!("any of {markers:?}"))),
        }
    }

    /// Wait until the machine stops at `prompt` -- what it said ends with
    /// it, on a line it leaves open because it waits for an answer, which no
    /// wait for whole lines ever sees -- or has said any one of `or_any`;
    /// and return all it said.
    ///
    /// # Panics
    ///
    /// Where the wait ends neither asked nor having said any of `or_any`
    /// ([`Unheard`]): its patience spent, QEMU ended, or the machine
    /// halted.
    #[must_use]
    #[track_caller]
    pub fn until_asked(
        &self,
        prompt: &str,
        or_any: &[&str],
        patience: impl Patience + Copy,
    ) -> String {
        let _waiting = crate::evidence::waiting(self.serial());
        // The open end, where the prompt is, is looked at at every write;
        // the whole lines only once one has ended.
        let mut looked = None;
        let (watched, log) = self.watched(&patience, &[], Looked::AtWrites, |log, _| {
            let asked = plain(&log.open_end(prompt.len())).ends_with(prompt);
            let ended = looked != Some(log.whole());
            looked = Some(log.whole());
            if asked || (ended && or_any.iter().any(|marker| log.words().contains(marker))) {
                Look::Break(())
            } else {
                Look::Continue(None)
            }
        });
        match watched {
            Ok(()) => log.text().into_owned(),
            Err(unsaid) => {
                let awaited = format!("the prompt {prompt:?}, or any of {or_any:?}");
                panic!("{}", unheard(unsaid, &log).told(&awaited))
            }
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
    pub fn until(&self, markers: &[&str], patience: impl Patience + Copy) -> String {
        // The panic in the body, not in a closure, which would say the
        // kit's line rather than the caller's.
        match self.heard_until(&patience, |log| {
            markers
                .iter()
                .all(|marker| log.words().contains(marker))
                .then(|| log.lines().into_owned())
        }) {
            Ok(said) => said,
            Err(unheard) => {
                let words = plain(launch::whole_lines(&unheard.said));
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
        patience: impl Patience + Copy,
        enough: impl Fn(&str) -> bool,
    ) -> String {
        match self.try_waiting_for(patience, enough) {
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
        patience: impl Patience + Copy,
        enough: impl Fn(&str) -> bool,
    ) -> Result<String, Unheard> {
        self.heard_until(&patience, |log| {
            let whole = log.lines();
            enough(&whole).then(|| whole.into_owned())
        })
    }

    /// The wait under [`Self::until`] and [`Self::try_waiting_for`]: `found`
    /// asked of what the machine said at the first look and each time a
    /// line ended -- its whole lines as said, or as words
    /// ([`atomos_qemu::serial::Log::words`]) -- until it answers, or the
    /// wait ends without it.
    fn heard_until(
        &self,
        patience: &dyn Patience,
        mut found: impl FnMut(&Log) -> Option<String>,
    ) -> Result<String, Unheard> {
        let _waiting = crate::evidence::waiting(self.serial());
        let (watched, log) = self.watched(patience, &[], Looked::AtLines, |log, _| {
            found(log).map_or(Look::Continue(None), Look::Break)
        });
        watched.map_err(|unsaid| unheard(unsaid, &log))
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
    pub fn until_said(&self, text: &str, times: usize, patience: impl Patience + Copy) -> String {
        match self.try_until_said(text, times, patience) {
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
        patience: impl Patience + Copy,
    ) -> Result<String, Unheard> {
        let _waiting = crate::evidence::waiting(self.serial());
        let wanted = text.as_bytes().last().copied();
        let mut read = None;
        let (watched, log) = self.watched(&patience, &[], Looked::AtWrites, |log, woken| {
            let brought = read.is_none_or(|read| {
                woken != Some(Ending::Grew)
                    || wanted.is_none_or(|wanted| log.appended(read).contains(&wanted))
            });
            read = Some(log.len());
            let counted = || {
                log.words().matches(text).count() + plain(&log.open_line()).matches(text).count()
            };
            if brought && counted() >= times {
                Look::Break(())
            } else {
                Look::Continue(None)
            }
        });
        watched
            .map(|()| plain(&log.text()))
            .map_err(|unsaid| unheard(unsaid, &log))
    }

    /// Watch what the machine says for what no other wait here asks
    /// ([`launch::Launched::watch`]): `look` asked of its serial line at
    /// the first look, each time a line of it has ended and by the moment
    /// it last said it is to look again by, until it finds what it looks
    /// for, QEMU ends, the machine halts or `patience` is spent. The test's
    /// record hears the machine meanwhile, and every look holds what it
    /// said to its Secure Boot ([`Self::said`]).
    ///
    /// # Errors
    ///
    /// [`Unheard`] where the wait ends without it.
    ///
    /// # Panics
    ///
    /// As [`Self::said`]; or its serial line cannot be read.
    pub fn watch<B>(
        &self,
        patience: impl Patience + Copy,
        mut look: impl FnMut(&Log) -> Look<B>,
    ) -> Result<B, Unheard> {
        let _waiting = crate::evidence::waiting(self.serial());
        let (watched, log) = self.watched(&patience, &[], Looked::AtLines, |log, _| look(log));
        watched.map_err(|unsaid| unheard(unsaid, &log))
    }

    /// The one watch of the machine ([`launch::Launched::watch`]), its
    /// serial line followed from now: `look` asked as `looked` says, and
    /// at every wake that was no write -- QEMU's end, a word of one of
    /// `told`, the moment `look` asked for -- the test's record hearing the
    /// machine and what it said held to its Secure Boot each time a line
    /// of it has ended. How it ended, and the log, which holds all it said.
    ///
    /// # Panics
    ///
    /// As [`Self::said`]; or its serial line cannot be read.
    fn watched<B>(
        &self,
        patience: &dyn Patience,
        told: &[BorrowedFd<'_>],
        looked: Looked,
        mut look: impl FnMut(&Log, Option<Ending>) -> Look<B>,
    ) -> (Result<B, Unsaid>, Log) {
        fn refused(error: &launch::Error) -> ! {
            panic!(
                "the machine's serial line watched: {}",
                atomos_error::said(error)
            )
        }
        let mut log = self
            .launched
            .followed()
            .unwrap_or_else(|error| refused(&error));
        let (mut whole, mut due) = (None, None);
        let watched = self
            .launched
            .watch(&mut log, patience, told, |log, woken| {
                let ended = whole != Some(log.whole());
                if ended {
                    whole = Some(log.whole());
                    crate::evidence::heard(self.serial());
                    self.held_to_its_verdict(&log.text());
                }
                let passed = due.is_some_and(|due| Instant::now() >= due);
                if ended || passed || looked == Looked::AtWrites || woken != Some(Ending::Grew) {
                    let looked = look(log, woken);
                    if let Look::Continue(next) = looked {
                        due = next;
                    }
                    return Ok::<_, launch::Error>(looked);
                }
                // A line still being written: looked past, the moment the
                // look last asked for kept.
                Ok(Look::Continue(due))
            })
            .unwrap_or_else(|error| refused(&error));
        (watched, log)
    }

    /// Holds what the machine said so far to the Secure Boot its firmware's
    /// store gives, as [`Self::said`] does at every reading of it: a wait
    /// asks it each time a line has ended.
    ///
    /// # Panics
    ///
    /// As [`Self::said`].
    fn held_to_its_verdict(&self, said: &str) {
        let (expected, variables) = &self.secure_boot;
        if let Some(breach) = verdict::breach(*expected, said) {
            panic!("{}", verdict::refusal(*expected, breach, variables));
        }
    }
}

/// When a wait of the machine's asks what it said: each time a line has
/// ended, or at every write -- for what is on the line it leaves open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Looked {
    /// At the first look and each time a line has ended.
    AtLines,
    /// At every write.
    AtWrites,
}

/// How a wait that read the machine by `log` ended without what it waited
/// for, `unsaid`, and all it said.
fn unheard(unsaid: Unsaid, log: &Log) -> Unheard {
    Unheard {
        cut: unsaid.into(),
        said: log.text().into_owned(),
    }
}

/// What QEMU said last on its standard error, at `errors`, as a failure
/// quotes it after its own words ([`launch::said_last`]) -- or that it said
/// nothing there.
fn said_last(errors: &Path) -> String {
    let said = std::fs::read(errors).unwrap_or_default();
    let last = launch::said_last(
        &String::from_utf8_lossy(&said),
        &format!("QEMU said last, in {}", errors.display()),
    );
    if last.is_empty() {
        format!("\nQEMU said nothing in {}", errors.display())
    } else {
        last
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
/// disk is, for its next start: manufactured by the one launch's
/// manufacture ([`launch::manufactured`], [`Life::Kept`]), by the
/// workspace's own manufacturer, within an answer's patience of its own
/// time. What its manufacture says goes to its log.
///
/// # Panics
///
/// Where the workspace is not writable, or `swtpm_setup` does not start, or
/// does not manufacture it within its patience: with what it said.
#[must_use]
pub fn manufactured(workspace: &Path) -> Tpm {
    let tpm = Tpm::named(workspace, "tpm").expect("a name of the TPM's own");
    launch::manufactured(&tpm, Life::Kept, &Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    tpm
}

/// The log of `tpm`, open to be added to.
fn logged(tpm: &Tpm) -> std::fs::File {
    std::fs::File::options()
        .create(true)
        .append(true)
        .open(tpm.log())
        .expect("a writable workspace")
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
        let mut tool = crate::run::command(program);
        tool.current_dir(self.tpm.directory())
            .env("TPM2TOOLS_TCTI", self.tpm.served_by());
        tool
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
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
/// each test on so. And the directory is locked (`flock(2)`, exclusive) for
/// as long as the test holds it: a second claim of it while it is held --
/// the same test run twice at once, or a test that takes its workspace
/// twice -- is refused, never shared. A test with several machines gives
/// each a [`Workspace::directory`] of it. Called directly, never through a
/// function value: the file that asks is the caller's line's.
///
/// Its name is digits; the file beside it, `<directory>.test`, says whose
/// it is -- the file that asked and the test -- and is taken away with it
/// when the test passes, so that the files left are those of the failed
/// tests' workspaces, each found by its test's name.
///
/// # Panics
///
/// If it is called on a thread that is no test's own, if another holds the
/// directory or another user owns it, or if it cannot be made, locked or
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

#[cfg(test)]
mod tests;
