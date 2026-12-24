// SPDX-License-Identifier: Apache-2.0

//! One machine, booted, and everything it said on its serial line.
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

use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use atomos_qemu::directory::Directory;
use atomos_qemu::machine::{
    self, Accelerator, BLOCK, Bus, Card, Credential, Disk, Display, Format, HardwareAddress,
    Identity, Network, Port, Processor, QEMU, Reboot, Serial, SerialNumber, Sound, Start,
    TESTD_PORT, Written,
};
use atomos_qemu::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};
use atomos_qemu::verdict::{self, Verdict};
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES, monitor};

/// Why a machine could not be stopped by its power button.
#[derive(Debug, thiserror::Error)]
pub enum Unstopped {
    /// QEMU could not be asked to press it.
    #[error(transparent)]
    Unasked(#[from] monitor::Error),
    /// The machine still ran when its time was up.
    #[error("the machine did not stop within {patience:?} of its power button")]
    Running {
        /// How long it had.
        patience: Duration,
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
/// line").
#[must_use]
pub fn asked(workspace: &Path) -> Port {
    Port {
        name: TESTD_PORT.to_owned(),
        socket: workspace.join(ASKED),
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

/// A running machine: a PC under Secure Boot, on [`Firmware`] that enrols a
/// db certificate, with a TPM, `swtpm`, its state in its workspace (decision
/// 0063) -- its kernel held to that at every reading of what it says
/// ([`Self::said`]). Stopping it is [`Drop`]'s business.
#[derive(Debug)]
pub struct Machine {
    guest: Child,
    serial: PathBuf,
    /// What its kernel is to say of Secure Boot, and the store that says
    /// so: its firmware's.
    secure_boot: (Verdict, PathBuf),
    /// Its serial line, connected for its life: what a test types goes down
    /// it. None where QEMU ended before it opened it -- a port it was told
    /// to forward taken, say -- which [`Self::pid`] then shows ended.
    line: Option<std::os::unix::net::UnixStream>,
    /// Its QMP socket's address, which what is on its screen is asked
    /// through, and what is done to its hardware.
    qmp: PathBuf,
    /// The line to its daemon, where it is asked again.
    asked: Option<std::os::unix::net::UnixStream>,
    /// Where a picture of its screen is written.
    picture: PathBuf,
    /// The emulator its TPM is: stopped with it.
    tpm: Option<Child>,
    /// The directory QEMU was started in, held open: its sockets are
    /// reached through it, and their addresses are its while it is held.
    _directory: Directory,
}

impl Machine {
    /// The machine `described` started on `firmware`, its files in
    /// `workspace`: its firmware's variables a copy of `firmware`'s, a
    /// bench's BIOS table written, its TPM manufactured the first time and
    /// started, and QEMU told what [`machine::Machine::arguments`] says --
    /// by its absolute path, as `atomos test` starts it: never along `PATH`
    /// -- started in the description's directory, which its sockets are
    /// named in and reached through, with an environment written whole
    /// ([`crate::run::cleared`]), as its TPM's emulator's is: nothing of
    /// the test's own -- `ATOMOS_BLESS` among it -- reaches the machine or
    /// what it draws. A machine described as held
    /// ([`Start::Held`]) has every device made and nothing run. In a
    /// measured run ([`crate::measured`]), a machine described without a
    /// share is given one of its own.
    ///
    /// # Panics
    ///
    /// If the firmware variables cannot be copied, the description cannot
    /// be told, its directory not opened, QEMU is not installed, or `swtpm`
    /// -- every machine's TPM (decision 0063) -- does not start: all of
    /// which the `effect` stage checks for before it runs anything.
    #[must_use]
    pub fn start(firmware: &Firmware, workspace: &Path, described: &machine::Machine) -> Self {
        std::fs::copy(&firmware.variables, &described.variables)
            .expect("the firmware variables are readable");
        if let Identity::Bench { table } = &described.identity {
            std::fs::write(table, machine::bench_table()).expect("a writable workspace");
        }
        let prepared = prepared(&crate::measured::shared(described));

        // What a machine says goes to a file rather than to a pipe: it is read
        // while the machine still runs, and a pipe would have to be drained by
        // somebody. The line itself is a socket a test can type on; with
        // nobody connected, QEMU takes what the machine says as written, and
        // the file has it all either way.
        let tpm = described.tpm.as_ref().map(emulated);
        let mut guest = crate::run::cleared(QEMU)
            .args(&prepared.arguments)
            .current_dir(&described.directory)
            .spawn()
            .expect("QEMU starts; the effect stage checks that it is installed");

        // Connected once, for the machine's life, and read for it: a client
        // that came and went to type a line left the line refusing what the
        // machine said after it, file and all. Read and let go, so that the
        // machine never waits for room on it; the file is what is read.
        let line = prepared
            .typed
            .as_ref()
            .and_then(|typed| connected(typed, &mut guest));
        if let Some(line) = &line {
            let mut reading = line
                .try_clone()
                .expect("the serial line can be read and written at once");
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut reading, &mut std::io::sink());
            });
        }

        // Connected for its life as well, where it is asked again: the daemon
        // reads nothing from a port with nobody on the other end.
        let asked = prepared
            .testd
            .as_ref()
            .and_then(|testd| connected(testd, &mut guest));

        Self {
            guest,
            serial: prepared.serial,
            secure_boot: (firmware.verdict, firmware.variables.clone()),
            line,
            qmp: prepared.qmp,
            asked,
            picture: workspace.join("screen.ppm"),
            tpm,
            _directory: prepared.directory,
        }
    }

    /// Every claim answered again, in a round of its own (docs/boot/testd.md,
    /// "Asked on its line"): what the machine said from the round's line to its
    /// summary's, which the round's answers are in.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`]), or no
    /// round ended within `patience`.
    pub fn ask_again(&mut self, patience: Duration) -> String {
        self.told("ask", round_in, patience)
    }

    /// Each place it writes to filled until a write is refused, held full
    /// and emptied, by its daemon
    /// (docs/boot/testd.md, "Asked on its line"; Q-265): what it said of
    /// each place, `TESTD full <place> <bytes>` or why after a tab, to its
    /// `TESTD full done`.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`]), or the
    /// daemon did not say it was done within `patience`.
    pub fn filled(&mut self, patience: Duration) -> String {
        self.told("full", filled_in, patience)
    }

    /// `line` told the daemon on its line, and what the machine said from
    /// then that `answered` finds the whole answer in -- once it does,
    /// within `patience`.
    fn told(
        &mut self,
        line: &str,
        answered: fn(&str) -> Option<&str>,
        patience: Duration,
    ) -> String {
        let _told = crate::evidence::told(&self.serial, line);
        let from = self.said().len();
        std::io::Write::write_all(
            self.asked
                .as_mut()
                .expect("a machine started to be asked again: its ports hold qemu::asked"),
            format!("{line}\n").as_bytes(),
        )
        .expect("the line to the daemon");
        let deadline = Instant::now() + patience;
        loop {
            let said = self.said();
            if let Some(answer) = said.get(from..).and_then(answered) {
                return answer.to_owned();
            }
            assert!(
                Instant::now() < deadline,
                "{}",
                crate::timed::unanswered(line, patience, said.get(from..).unwrap_or_default())
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a poll of what the serial line said until a round is in it; the event is the reader thread's word on a channel as it appends a line"
            )]
            std::thread::sleep(Duration::from_millis(200));
        }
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

    /// Press its reset button: started again at once, nothing shut down.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked.
    pub fn reset(&self) -> Result<(), monitor::Error> {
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
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has not stopped in time.
    pub fn power_off(&mut self, patience: Duration) -> Result<String, Unstopped> {
        let _shutting_down = crate::evidence::shutting_down(&self.serial);
        monitor::power_button(&self.qmp)?;
        let said = self.ended_within(patience);
        match self.guest.try_wait() {
            Ok(Some(_)) => Ok(said),
            _ => Err(Unstopped::Running { patience }),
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
        use std::io::Write as _;
        self.line
            .as_ref()
            .expect("QEMU opened the serial line before it ended")
            .write_all(format!("{line}\r").as_bytes())
            .expect("the line is typed");
    }

    /// QEMU's process: whose sockets the ports it forwards to the guest
    /// are, which `listening::started` proves its own.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.guest.id()
    }

    /// Everything the machine has said so far -- every reading of its
    /// serial line is this one -- where its kernel found Secure Boot as its
    /// firmware's store says: the verdict Linux says once a boot, `Secure
    /// boot enabled` on a store that enforces it, `Secure boot disabled` on
    /// one a test switched off ([`Firmware::changed`]) -- said in every boot
    /// before the boot shows it started ([`atomos_qemu::verdict::breach`]).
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
    /// machine sitting at a login prompt, or at a rescue shell — never will,
    /// and [`Self::until`] is the question to ask about those.
    ///
    /// Returns what was said either way, because a machine that did not stop
    /// is something the caller has to be able to show.
    #[must_use]
    pub fn finished(&mut self, patience: Duration) -> String {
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
            let ended = crate::processes::ended_within(self.guest.id(), left.min(HEARD_EVERY))
                .unwrap_or(true);
            crate::evidence::heard(&self.serial);
            if ended || left.is_zero() {
                break;
            }
        }
        if matches!(self.guest.try_wait(), Ok(Some(_)) | Err(_)) {
            // Its TPM with it, so that the next machine of the same
            // workspace finds the TPM's state unlocked.
            self.tpm.iter_mut().for_each(stopped);
        }
        self.said()
    }

    /// Wait until the machine has said any one of these, and return what it
    /// said.
    ///
    /// For a boot that is meant to fail: which line comes last depends on how
    /// it failed, so waiting for all of them would be waiting for lines that
    /// were never going to come.
    #[must_use]
    pub fn until_any(&self, markers: &[&str], patience: Duration) -> String {
        self.waiting_for(patience, |said| {
            markers.iter().any(|marker| said.contains(marker))
        })
    }

    /// Wait until the machine stops at `prompt` -- what it said ends with
    /// it, on a line it leaves open because it waits for an answer, which no
    /// wait for whole lines ever sees -- or has said any one of `or_any`;
    /// and return all it said.
    #[must_use]
    pub fn until_asked(&self, prompt: &str, or_any: &[&str], patience: Duration) -> String {
        let _waiting = crate::evidence::waiting(&self.serial);
        let deadline = Instant::now() + patience;
        loop {
            let said = self.said();
            crate::evidence::heard(&self.serial);
            let asked = plain(&said).ends_with(prompt);
            if asked
                || or_any
                    .iter()
                    .any(|marker| whole_lines(&said).contains(marker))
                || Instant::now() > deadline
            {
                return said;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a poll of what the serial line said until a marker is in it; the event is the reader thread's word on a channel as it appends a line"
            )]
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Wait until the machine has said all of these, and return what it said.
    ///
    /// **All of them, not the first.** A boot says several things and which
    /// one comes last depends on how it went; returning on the first is a test
    /// that reads half a message and asserts something about the half it did
    /// not read.
    ///
    /// Returns what was said either way: a caller that waited for something
    /// that never came has to be able to show that.
    #[must_use]
    pub fn until(&self, markers: &[&str], patience: Duration) -> String {
        self.waiting_for(patience, |said| {
            markers.iter().all(|marker| said.contains(marker))
        })
    }

    /// Read the serial line until something is true of its whole lines, or
    /// the patience runs out -- and then all of it, the line it is in the
    /// middle of included, which is where a machine that hangs stopped: for
    /// what no list of markers says, such as a line said again by a machine
    /// started more than once. A machine whose QEMU has ended says no more,
    /// and is not waited for; nor is one that halted, `reboot: System halted`.
    #[must_use]
    pub fn waiting_for(&self, patience: Duration, enough: impl Fn(&str) -> bool) -> String {
        let _waiting = crate::evidence::waiting(&self.serial);
        let deadline = Instant::now() + patience;
        loop {
            // Asked before it is read: what QEMU said before it ended is all
            // in the file, and nothing more is coming.
            let ended = crate::listening::ended(self.pid());
            let said = self.said();
            crate::evidence::heard(&self.serial);
            let whole = whole_lines(&said);
            if enough(whole) {
                return whole.to_owned();
            }
            // A halted machine says nothing more, and QEMU goes on running
            // it: its kernel's last line is an end as QEMU's own is, and a
            // test that waited for something else fails at once, showing it.
            if ended || whole.contains(HALTED) || Instant::now() > deadline {
                return said;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a poll of what the serial line said until it is enough; the event is the reader thread's word on a channel as it appends a line"
            )]
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// How often a wait for a machine's end hears what it said, for the
/// test's record: the grain its phases are dated by.
const HEARD_EVERY: Duration = Duration::from_millis(200);

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said.
const HALTED: &str = "reboot: System halted";

impl Drop for Machine {
    fn drop(&mut self) {
        // Including through a panic in an assertion: a guest left running
        // holds a gigabyte of somebody's memory until they notice.
        stopped(&mut self.guest);
        self.tpm.iter_mut().for_each(stopped);
    }
}

/// `child` killed, and waited for: gone, whatever it was doing.
fn stopped(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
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

/// `tpm` manufactured, as [`manufactured`] says.
fn manufacture(tpm: &Tpm) {
    tpm.readied().expect("a writable workspace");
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
}

/// How `program` ended, waited for at most `patience` of its own time
/// ([`crate::run::ended`]): nothing where it did not end by then, and it is
/// stopped.
fn waited(mut program: Child, patience: Duration) -> Option<std::process::ExitStatus> {
    let ended = crate::run::ended_within(&program, patience);
    if !matches!(ended, Ok(Ok(()))) {
        // Reaped before a wait that failed is said.
        stopped(&mut program);
        let _overrun = ended.expect("waited for");
        return None;
    }
    Some(program.wait().expect("its status"))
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

/// What a machine said, without the terminal's own half of it.
///
/// A boot is coloured: systemd writes `Welcome to \e[1m<name>\e[0m!`, and a
/// test asserting on the sentence it *reads* would be asserting on a string
/// with escape sequences in the middle of it. What is left here is the words —
/// escape sequences gone, carriage returns gone, so a line is a line.
///
/// Two shapes are recognised, because those are the two a Linux console
/// writes: a control sequence, which ends at the first character between `@`
/// and `~`, and an operating-system command, which ends at a bell or at the
/// string terminator `ESC \` -- the one systemd writes after a hyperlink.
#[must_use]
pub fn plain(said: &str) -> String {
    const ESCAPE: char = '\u{1b}';
    const BELL: char = '\u{7}';

    let mut out = String::with_capacity(said.len());
    let mut characters = said.chars().peekable();
    // An escape read inside a command that it ended, whose own sequence is
    // still to come. A loop rather than a call, because a log is not trusted
    // to be short.
    let mut escaped = false;
    loop {
        let character = if escaped {
            escaped = false;
            ESCAPE
        } else {
            match characters.next() {
                Some(character) => character,
                None => break,
            }
        };
        if character != ESCAPE {
            if character != '\r' {
                out.push(character);
            }
            continue;
        }
        match characters.next() {
            Some('[') => {
                for inside in characters.by_ref() {
                    if ('@'..='~').contains(&inside) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(inside) = characters.next() {
                    if inside == BELL {
                        break;
                    }
                    if inside == ESCAPE {
                        // `ESC \` ends the command; any other escape ends it
                        // too, and starts a sequence of its own.
                        escaped = characters.next_if_eq(&'\\').is_none();
                        break;
                    }
                }
            }
            // A two-character sequence, or a stray escape at the end: both are
            // one character and it has already been taken.
            _ => {}
        }
    }
    out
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

/// [`workspace`] in the directory `under`.
///
/// # Panics
///
/// As [`workspace`].
#[track_caller]
fn workspace_in(under: &Path) -> Workspace {
    let caller = std::panic::Location::caller().file();
    let thread = std::thread::current();
    let test = match thread.name() {
        Some(name) if name != "main" => name,
        _ => panic!(
            "a workspace is taken on its test's own thread, which the test harness names for \
             the test; this one is {:?} -- a thread the test started has no name, and `main` \
             is where the harness runs a test when it could start no thread for it",
            thread.name()
        ),
    };
    let program = std::env::current_exe().expect("the test's own program");
    let program = program
        .file_name()
        .expect("a program's file has a name")
        .to_string_lossy();
    // Cargo names a test program `<crate>-<its own digits>`, and a crate's
    // name holds no `-`: the crate's name, which no change of a dependency
    // or of the compiler renames.
    let program = program.split('-').next().unwrap_or_default();
    // The prefix is written here, never by `named_for`: whatever name a
    // changed `named_for` made, the path is a directory of `under`'s own,
    // never `under` itself, which the emptying would take away.
    let path = under.join(format!(
        "atomos-qemu-{}",
        named_for(CHECKOUT, caller, program, test)
    ));
    if let Err(error) = std::fs::create_dir_all(&path) {
        panic!(
            "{} could not be made for the test: {}",
            path.display(),
            atomos_error::said(&error)
        );
    }
    let held = held(&path);
    emptied_within(&path);
    let mut named = path.clone().into_os_string();
    named.push(".test");
    let named = PathBuf::from(named);
    written_anew(&named, &format!("{caller}: {test}\n"));
    Workspace {
        path,
        named,
        _held: held,
    }
}

/// `said` written into a file made for it at `path`, whatever an earlier
/// run left there taken away first. Made, never opened: the name is
/// predictable in a directory every user may write to, where a link left
/// in its place would lead the write into a file of another's choosing, and
/// a file made here is this user's own, as the workspace beside it is.
///
/// # Panics
///
/// If what is there cannot be taken away -- another user's, in a directory
/// that keeps each user's own -- or the file cannot be made, naming it.
fn written_anew(path: &Path, said: &str) {
    use std::io::Write as _;
    let written = match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| file.write_all(said.as_bytes())),
    };
    if let Err(error) = written {
        panic!(
            "{} could not be written for the test: {}",
            path.display(),
            atomos_error::said(&error)
        );
    }
}

/// The lock on the directory `path`, taken for this holder alone.
///
/// # Panics
///
/// If another holds it -- another run of the test, or this test already --
/// if the directory was taken away between its opening and its lock, which
/// leaves a lock on a directory no path names, or if another user owns it.
fn held(path: &Path) -> atomos_syscall_process::locked::Locked {
    use std::os::unix::fs::MetadataExt as _;
    let directory = std::fs::File::open(path).expect("an opened workspace");
    let held = match atomos_syscall_process::locked::Locked::try_exclusive(directory) {
        Ok(held) => held,
        Err(untaken) => panic!(
            "{} could not be locked for the test -- another run of the test holds it, or this \
             test does already: a test takes one workspace, and a directory of it for each of \
             its machines (`Workspace::directory`): {}",
            path.display(),
            atomos_error::said(&std::io::Error::from(untaken))
        ),
    };
    let locked = held.file().metadata().expect("the locked directory");
    let named = std::fs::symlink_metadata(path).ok();
    assert!(
        named.is_some_and(|named| (named.dev(), named.ino()) == (locked.dev(), locked.ino())),
        "{} was taken away by another run as this one locked it",
        path.display()
    );
    // In a directory every user may write to, a name anyone may take first:
    // never a test's files in another's directory.
    assert_eq!(
        locked.uid(),
        atomos_syscall::process::geteuid().as_raw(),
        "{} is another user's",
        path.display()
    );
    held
}

/// Everything in the directory `path` taken away, the directory kept.
///
/// # Panics
///
/// As [`emptied`].
fn emptied_within(path: &Path) {
    let entries = std::fs::read_dir(path).expect("a readable workspace");
    for entry in entries {
        emptied(&entry.expect("an entry of the workspace").path());
    }
}

/// `path` taken away whole, whatever an earlier run left in it -- by the
/// build sandbox of the release's `atomos`, which made what is in it, where
/// the person testing cannot ([`emptied_by`]).
///
/// # Panics
///
/// If anything is still there, naming it.
fn emptied(path: &Path) {
    emptied_by(path, &crate::measured::programs().join("atomos"));
}

/// `path` removed as what it is: a directory with everything in it, and
/// anything else -- a file such as the SSH `key`, or a link, which is never
/// followed -- as the one name it is.
fn removed(path: &Path) -> Result<(), std::io::Error> {
    if std::fs::symlink_metadata(path)?.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// How `atomos` is started as the inside of its build sandbox (the hidden
/// `atomos __sandbox`), and the word after a path that has it take the path
/// away as the sandbox takes its own tree away: what the harness asks it
/// with, and what atomos-cli's tests hold its real grammar to.
pub const TAKEN_AWAY_BY: [&str; 2] = ["__sandbox", "take-away"];

/// `path` taken away whole, whoever of the build sandbox's ids own what is in
/// it: by this process where it may, and otherwise by the sandbox of the
/// `atomos` at `atomos`, in a namespace with the sandbox's ids.
///
/// An earlier run killed while its build had a sandbox -- a gate stopped or
/// evicted -- leaves files of the sandbox's subordinate ids, say uid 100997
/// under `cache/sandbox/<n>/root/base/run/systemd/netif`, which the person
/// testing cannot remove, and directories nobody may enter, an overlay's
/// `work`. Every later run of the test stopped at its first line, "could
/// not be emptied for the test" (QA, 2026-12-22); one that stopped silently
/// left the earlier run's files for this one to trip over, as a vault that
/// "is already a vault" (QA, 2026-12-09). The sandbox takes such a tree away
/// as it takes its own -- the one way, in atomos-engine's `sandbox::warden`
/// -- so the harness asks the program that made it, which links that way,
/// rather than a second copy of it here.
///
/// # Panics
///
/// If anything is still there, naming it and why.
fn emptied_by(path: &Path, atomos: &Path) {
    match removed(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {}
        _ => return,
    }
    let [sandbox, take_away] = TAKEN_AWAY_BY;
    let taken = crate::run::Run::new(atomos)
        .args([sandbox.as_ref(), path.as_os_str(), take_away.as_ref()])
        .timeout(crate::timeout::Timeout::Start)
        .output();
    let why = match taken {
        Ok(output) if output.status.success() => return,
        Ok(output) => format!(
            "{} {}: {}",
            atomos.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(error) => atomos_error::said(&error),
    };
    panic!(
        "{} could not be emptied for the test: {why}",
        path.display()
    );
}

/// Where tests' directories are: on a disk, not in a temporary directory
/// that is memory (§10). How long its path is matters to no socket: each
/// is named in its machine's directory (`atomos_qemu::directory`).
const WORKSPACES: &str = "/var/tmp";

/// The checkout this crate was built in: what tells two checkouts' tests
/// apart.
const CHECKOUT: &str = env!("CARGO_MANIFEST_DIR");

/// A test's directory's name after `atomos-qemu-`: six hexadecimal digits
/// of the checkout's path, which every directory of one checkout begins
/// with, and twelve of the test's identity -- the source file that asks,
/// which tells two packages' test programs of one name apart, the test
/// program's crate and the test's name within it. Digits rather than the
/// names: a test's name is up to a hundred characters, and a path that
/// long is wider than the frame a command's summary sets a file's path in
/// (`atomos-cli`'s `tests/common/summary.rs`). Forty-eight bits: three
/// hundred tests of a checkout are 44,850 pairs, so two of them share a
/// name with a chance of 44,850 / 2^48, about 1.6e-10 -- once in some six
/// billion checkouts -- and where they did, the lock refuses the second
/// rather than sharing it.
fn named_for(checkout: &str, caller: &str, program: &str, test: &str) -> String {
    format!(
        "{:06x}-{:012x}",
        fnv1a([checkout]) & 0xff_ffff,
        fnv1a([caller, program, test]) & 0xffff_ffff_ffff
    )
}

/// FNV-1a over `parts`, a NUL after each, which none holds: an identity
/// told apart by its parts, never by where one ends.
fn fnv1a<const N: usize>(parts: [&str; N]) -> u64 {
    parts
        .iter()
        .flat_map(|part| part.bytes().chain([0]))
        .fold(0xcbf2_9ce4_8422_2325_u64, |carried, byte| {
            (carried ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

/// A test's directory, taken away when the test passes and kept when it
/// fails -- which is when somebody looks at what is in it. A gigabyte a test
/// left behind on every passing run filled a temporary directory that is
/// memory. What a passed test's machines said and what its time went to are
/// kept all the same, in its record ([`crate::evidence`]), before the
/// directory is taken away.
#[derive(Debug)]
pub struct Workspace {
    path: PathBuf,
    /// The file beside it that says whose it is: `<directory>.test`.
    named: PathBuf,
    /// The directory's lock, let go after the directory is taken away.
    _held: atomos_syscall_process::locked::Locked,
}

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl Workspace {
    /// A directory of the workspace's own for one of the test's machines,
    /// or for one of several runs of a tool -- each where the others' files
    /// are not, and all of them taken away, or kept, with the workspace.
    ///
    /// # Panics
    ///
    /// If the workspace has one of that name already: two parts of a test
    /// in one directory are the sharing the workspace's name rules out.
    #[must_use]
    pub fn directory(&self, name: &str) -> PathBuf {
        let path = self.path.join(name);
        if let Err(error) = std::fs::create_dir(&path) {
            panic!(
                "{} could not be made for the test: {}",
                path.display(),
                atomos_error::said(&error)
            );
        }
        path
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        // The test's record first, from its consoles here: kept whether it
        // passed or failed ([`crate::evidence`]). A passed test whose record
        // could not be kept fails for it, its workspace kept as every failed
        // test's is; one that failed already says it beside its own failure.
        let passed = !std::thread::panicking();
        match crate::evidence::end(passed) {
            Err(unkept) if passed => panic!("{}", atomos_error::said(&unkept)),
            Err(unkept) => atomos_output::Output::new(false).error(&atomos_error::said(&unkept)),
            Ok(()) if passed => {
                let _ = std::fs::remove_dir_all(&self.path);
                let _ = std::fs::remove_file(&self.named);
            }
            Ok(()) => {}
        }
    }
}

/// What a machine is started with: QEMU's arguments, its serial line's log,
/// and the sockets this process reaches -- the serial line typed at and the
/// line to its daemon, where it has them, and QMP -- each with its address
/// through the description's directory, held open; each socket an earlier
/// machine left taken away. Found before anything is started, so that a
/// description QEMU cannot be told, or a socket with no address, fails the
/// test with no QEMU or swtpm left running.
#[derive(Debug)]
struct Prepared {
    arguments: Vec<String>,
    serial: PathBuf,
    typed: Option<(PathBuf, PathBuf)>,
    testd: Option<(PathBuf, PathBuf)>,
    qmp: PathBuf,
    directory: Directory,
    /// Its start, a phase of the test's record ([`crate::evidence`]) for
    /// as long as the harness's own work of starting it lasts: what is
    /// left of this when the rest is taken into the machine.
    _starting: crate::evidence::Marked,
}

/// [`Prepared`], of `described`.
///
/// # Panics
///
/// Where it cannot be told to QEMU, its directory cannot be opened, or a
/// socket has no address.
fn prepared(described: &machine::Machine) -> Prepared {
    let arguments = described.arguments().unwrap_or_else(|error| {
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
    let addressed = |socket: &PathBuf| {
        let _ = std::fs::remove_file(socket);
        let address = directory
            .address(socket)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (socket.clone(), address)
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
        .map(|port| addressed(&port.socket));
    let (_, qmp) = addressed(&described.monitor);
    let starting = crate::evidence::started(&serial, &described.directory);
    Prepared {
        arguments,
        serial,
        typed,
        testd,
        qmp,
        directory,
        _starting: starting,
    }
}

/// The serial line's socket, connected at its address once QEMU listens on
/// it: a moment after it starts. None where QEMU ended first.
fn connected(
    (socket, address): &(PathBuf, PathBuf),
    guest: &mut Child,
) -> Option<std::os::unix::net::UnixStream> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match std::os::unix::net::UnixStream::connect(address) {
            Ok(line) => return Some(line),
            Err(_) if matches!(guest.try_wait(), Ok(Some(_))) => return None,
            Err(error) if std::time::Instant::now() > until => {
                panic!(
                    "QEMU did not open the serial line {}: {}",
                    socket.display(),
                    atomos_error::said(&error)
                )
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the kit's timed wait for QEMU to listen on its serial socket: the kernel says nothing when a socket starts to listen, so the connection is tried again"
            )]
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
}

/// What the daemon said of the places it filled in `said`: from its first
/// `TESTD full ` line to its `TESTD full done` line, once that has ended.
fn filled_in(said: &str) -> Option<&str> {
    let from = said.find("TESTD full ")?;
    let done = from + said[from..].find("TESTD full done")?;
    let to = done + said[done..].find('\n')? + 1;
    Some(&said[from..to])
}

/// The first round of answers in `said` that has ended: from the line that
/// starts it to the end of its summary's, wherever on a line of a console
/// either stands.
fn round_in(said: &str) -> Option<&str> {
    let from = said.find("TESTD round ")?;
    let summary = from + said[from..].find("TESTD summary ")?;
    let to = summary + said[summary..].find('\n')? + 1;
    Some(&said[from..to])
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, Write as _};
    use std::path::Path;
    use std::time::Duration;

    use atomos_qemu::machine::{
        BLOCK, Bus, Disk, Display, Format, Forward, Identity, Network, Serial, Written,
    };
    use atomos_qemu::tpm::Tpm;
    use atomos_qemu::verdict::Verdict;

    use super::{
        Firmware, Machine, Served, asked, bench, beside, booted_from, card, connected, credential,
        deeper_than_an_address, described, emulated, enclosing, esp, failing, heard, manufactured,
        named_for, plain, prepared, socket_opened, stopped, user_network, waited, whole_lines,
    };

    /// A caller in a source file of its own, beside this one: the name of a
    /// workspace is made of its caller's file (`#[track_caller]`), which a
    /// call from this file could not tell from the line inside it. Included
    /// rather than a module file, which, declared inside this inline module,
    /// would lie in a directory named for it -- a name only the test
    /// module's own file may carry.
    mod called {
        include!("called.rs");
    }

    /// The names of the phases on `test`'s own track of the timeline in
    /// `record`, in order: what no phase names and the test whole left
    /// out.
    fn phases_in(record: &Path, test: &str) -> Vec<String> {
        let written = std::fs::read_to_string(record.join("timeline.json")).expect("the timeline");
        let read: serde_json::Value =
            serde_json::from_str(&format!("{written}\n]")).expect("a JSON array once closed");
        let events = read.as_array().expect("an array");
        let track = events
            .iter()
            .find(|event| event["ph"] == "M" && event["args"]["name"] == test)
            .map(|event| event["tid"].clone())
            .expect("the test's track");
        events
            .iter()
            .filter(|event| event["ph"] == "X" && event["tid"] == track)
            .filter(|event| event["cat"] != "other" && event["cat"] != "route")
            .map(|event| {
                format!(
                    "{}: {}",
                    event["cat"].as_str().expect("a phase"),
                    event["name"].as_str().expect("a name")
                )
            })
            .collect()
    }

    /// A QMP of the test's own at `socket`, answering `connections`
    /// connections one after another as QEMU does -- greeted, the
    /// negotiation and one command each answered -- and what it was asked.
    fn answering(socket: &Path, connections: usize) -> std::thread::JoinHandle<Vec<String>> {
        let listener = std::os::unix::net::UnixListener::bind(socket).expect("a socket");
        std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..connections {
                let (stream, _) = listener.accept().expect("connected");
                let mut writer = stream.try_clone().expect("cloned");
                let mut reader = std::io::BufReader::new(stream);
                writeln!(
                    writer,
                    r#"{{"QMP": {{"version": {{}}, "capabilities": []}}}}"#
                )
                .expect("greeted");
                for _ in 0..2 {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("asked");
                    asked.push(line.trim().to_owned());
                    writeln!(writer, r#"{{"return": {{}}}}"#).expect("answered");
                }
            }
            asked
        })
    }

    #[test]
    fn a_machine_s_start_waits_buttons_and_questions_are_its_test_s_phases() {
        // Technique: state transition, through every way the harness
        // drives a machine: prepared to start, waited for at a prompt and
        // to its end, reset, powered off and asked again. Oracle: the
        // record's phases (crate::evidence) in the order the machine went
        // through them, and QMP's commands for its buttons.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let workspace = temporary.path().join("workspace");
        std::fs::create_dir(&workspace).expect("made");
        let record = temporary.path().join("record");
        let test = "qemu::machine";
        crate::evidence::begin_in(test, &workspace, &record, crate::evidence::Bounds::KEPT)
            .expect("begun");
        drop(prepared(&described(&workspace)));
        let mut machine = ended_before_its_line(
            &workspace,
            "[    0.000000] Secure boot enabled\nTESTD round 1 starts\nTESTD ok a \n\
             TESTD summary 1 ok\nlogin: ",
        );
        let patience = crate::timeout::Timeout::Answer.duration();
        assert!(
            machine
                .until_asked("login: ", &[], patience)
                .ends_with("login: ")
        );
        assert!(
            machine
                .finished(patience)
                .starts_with("[    0.000000] Secure boot enabled\nTESTD round 1 starts")
        );
        let qemu = answering(&machine.qmp, 2);
        machine.reset().expect("reset");
        machine.power_off(patience).expect("powered off");
        let qmp_capabilities = r#"{"execute":"qmp_capabilities"}"#;
        assert_eq!(
            qemu.join().expect("answered"),
            [
                qmp_capabilities,
                r#"{"execute":"system_reset"}"#,
                qmp_capabilities,
                r#"{"execute":"system_powerdown"}"#
            ]
        );
        // The daemon's side of its line: asked, it answers a round.
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        machine.asked = Some(ours);
        let serial = machine.serial.clone();
        let daemon = std::thread::spawn(move || {
            let mut asked = String::new();
            std::io::BufReader::new(theirs)
                .read_line(&mut asked)
                .expect("asked");
            let mut console = std::fs::OpenOptions::new()
                .append(true)
                .open(serial)
                .expect("the console");
            console
                .write_all(b"\nTESTD round 2 starts\nTESTD summary 2 ok\n")
                .expect("answered");
            asked
        });
        assert_eq!(
            machine.ask_again(patience),
            "TESTD round 2 starts\nTESTD summary 2 ok\n"
        );
        assert_eq!(daemon.join().expect("asked"), "ask\n");
        crate::evidence::end(true).expect("kept");
        assert_eq!(
            phases_in(&record, test),
            [
                "start: start 1 of the machine",
                "start: start 1 of the machine",
                "asked-inside: claims of start 1 of the machine",
                "asked-inside: asked of the machine",
                "shutdown: shutdown of the machine",
                "asked-inside: ask told the daemon of the machine",
            ]
        );
    }

    #[test]
    fn a_test_s_workspace_is_recorded_and_its_record_kept_when_it_passes() {
        // Technique: example, the workspace a test takes. Oracle: the
        // record's place (crate::evidence's, held to examples of each
        // layout of Cargo's there), and the workspace's rule -- a passed
        // test's directory taken away, its record kept.
        let test = "qemu::tests::a_test_s_workspace_is_recorded_and_its_record_kept_when_it_passes";
        let at = super::workspace();
        let path = at.to_path_buf();
        drop(at);
        assert!(!path.exists(), "a passed test's workspace taken away");
        let program = std::env::current_exe().expect("this program");
        let (record, _) =
            crate::evidence::placed(std::env::var_os(crate::evidence::RECORDS), &program, test)
                .expect("placed");
        assert!(
            record.join("timeline.json").is_file(),
            "{}",
            record.display()
        );
        std::fs::remove_dir_all(&record).expect("taken away");
    }

    #[test]
    fn a_record_that_cannot_be_kept_fails_a_passed_test_and_is_said_beside_a_failed_one() {
        // Technique: fault injection, a record whose consoles' directory a
        // file stands in the place of. Oracle: §6a, nothing silent -- a
        // passed test fails for it, its workspace kept as a failed test's
        // is; a failed test fails for its own reason.
        let under = tempfile::tempdir().expect("a directory of the test's own");
        let record = under.path().join("record");
        let begun = |at: &Path| {
            crate::evidence::begin_in("qemu::unkept", at, &record, crate::evidence::Bounds::KEPT)
                .expect("begun");
            std::fs::write(record.join("consoles"), "a file in its place").expect("written");
        };
        let kept = std::cell::RefCell::new(None);
        // The cell is read only after the unwinding, which leaves nothing
        // in it half written.
        let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let at = super::workspace_in(under.path());
            kept.replace(Some(at.to_path_buf()));
            begun(&at);
        }))
        .expect_err("failed for its record");
        let said = passed
            .downcast_ref::<String>()
            .map_or_default(String::clone);
        assert!(
            said.contains("the test's record could not be kept"),
            "{said}"
        );
        let kept = kept.take().expect("its path");
        assert!(kept.is_dir(), "kept as a failed test's");
        let failed = std::panic::catch_unwind(|| {
            let at = super::workspace_in(under.path());
            begun(&at);
            panic!("a claim did not hold");
        })
        .expect_err("failed");
        assert_eq!(failed.downcast_ref::<&str>(), Some(&"a claim did not hold"));
    }

    #[test]
    fn a_machine_is_prepared_with_each_socket_it_reaches_at_its_address_and_none_left_over() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = deeper_than_an_address(temporary.path());
        let machine = atomos_qemu::machine::Machine {
            ports: vec![asked(&at)],
            ..described(&at)
        };
        // What a machine before left at each socket.
        for left in ["serial.sock", "asked.sock", "qmp.sock"] {
            std::fs::write(at.join(left), b"left behind").expect("written");
        }
        let prepared = prepared(&machine);
        assert_eq!(prepared.arguments, machine.arguments().expect("told"));
        assert_eq!(prepared.serial, at.join("serial.log"));
        assert_eq!(prepared.directory.path(), at);
        let fd = |address: &std::path::Path| {
            address
                .strip_prefix("/proc/self/fd")
                .expect("by the directory's descriptor")
                .to_owned()
        };
        for (socket, name) in [
            (prepared.typed.as_ref().expect("typed at"), "serial.sock"),
            (prepared.testd.as_ref().expect("asked"), "asked.sock"),
        ] {
            assert_eq!(socket.0, at.join(name));
            assert!(fd(&socket.1).ends_with(name), "{}", socket.1.display());
            assert!(!socket.0.exists(), "{name}: none left over");
        }
        assert!(fd(&prepared.qmp).ends_with("qmp.sock"));
        assert!(!at.join("qmp.sock").exists());
        // A line QEMU connects to is none this process types at.
        let connecting = atomos_qemu::machine::Machine {
            serial: atomos_qemu::machine::Serial::Socket {
                socket: at.join("serial.sock"),
                log: at.join("serial.log"),
                listens: false,
            },
            ..described(&at)
        };
        let prepared = super::prepared(&connecting);
        assert!(prepared.typed.is_none() && prepared.testd.is_none());
    }

    #[test]
    #[should_panic(expected = "the machine cannot be told to QEMU: card 0 and card 1")]
    fn a_machine_qemu_cannot_be_told_is_not_prepared() {
        let at = Path::new("/run/test");
        let _ = prepared(&atomos_qemu::machine::Machine {
            cards: vec![
                card("52:54:00:00:00:01", Some(0x10), user_network()),
                card("52:54:00:00:00:02", Some(0x10), user_network()),
            ],
            ..described(at)
        });
    }

    #[test]
    #[should_panic(expected = "the machine's directory: ")]
    fn a_machine_whose_directory_is_not_there_is_not_prepared() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let _ = prepared(&described(&temporary.path().join("missing")));
    }

    #[test]
    #[should_panic(expected = "and a socket's address holds 107")]
    fn a_machine_whose_socket_has_no_address_is_not_prepared() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        // A name QEMU could be told, but which the directory's descriptor
        // leaves no address.
        let _ = prepared(&atomos_qemu::machine::Machine {
            monitor: temporary.path().join("n".repeat(100)),
            ..described(temporary.path())
        });
    }

    #[test]
    fn a_directory_deeper_than_an_address_is_made_below_wherever_it_is_asked_for() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let deep = deeper_than_an_address(temporary.path());
        assert!(deep.is_dir());
        assert!(deep.starts_with(temporary.path()));
        // Longer than an address holds even below the root.
        assert!(
            deeper_than_an_address(temporary.path())
                .strip_prefix(temporary.path())
                .expect("below it")
                .as_os_str()
                .len()
                > atomos_qemu::directory::ADDRESS_LENGTH
        );
    }

    #[test]
    fn machines_on_one_wire_are_started_in_the_deepest_directory_around_their_own() {
        // Each machine in a directory of the test's workspace: the wire in
        // the workspace, the test's own.
        let workspace = Path::new("/var/tmp/atomos-qemu-0a1b2c-0123456789ab");
        let (router, client) = (workspace.join("router"), workspace.join("client"));
        let (router, client) = (router.as_path(), client.as_path());
        assert_eq!(enclosing(&[router, client]), workspace);
        assert_eq!(enclosing(&[router]), router);
        assert_eq!(
            enclosing(&[router, &router.join("beside")]),
            router,
            "one inside the other"
        );
        // Below no common directory but the root: the root.
        assert_eq!(enclosing(&[router, Path::new("/srv/x")]), Path::new("/"));
        // A relative path is no workspace's.
        assert!(std::panic::catch_unwind(|| enclosing(&[router, Path::new("relative")])).is_err());
        // And never a prefix of a name for a directory.
        assert_eq!(
            enclosing(&[Path::new("/var/tmp/ab"), Path::new("/var/tmp/abc")]),
            Path::new("/var/tmp")
        );
        let description = described(client);
        assert_eq!(description.directory, client, "its own, alone on its wires");
    }

    #[test]
    fn a_program_waited_for_ends_or_is_stopped_once_its_patience_is_spent() {
        let started = |program: &str, arguments: &[&str]| {
            crate::run::command(program)
                .args(arguments)
                .spawn()
                .expect("it runs")
        };
        let ended = waited(
            started("true", &[]),
            crate::timeout::Timeout::Answer.duration(),
        );
        assert!(ended.is_some_and(|status| status.success()), "{ended:?}");
        let sleeping = started("sleep", &["60"]);
        let pid = sleeping.id();
        assert_eq!(waited(sleeping, Duration::ZERO), None);
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "stopped and waited for"
        );
    }

    /// A process of the test's own that ends at once -- this test binary,
    /// asked for its list of tests -- standing for a QEMU that ended before
    /// it opened anything: ended, and not yet reaped.
    fn ended_at_once() -> std::process::Child {
        let child = crate::run::command(std::env::current_exe().expect("this binary"))
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("this binary runs");
        assert_eq!(
            crate::processes::ended_within(child.id(), crate::timeout::Timeout::Answer.duration()),
            Ok(true),
            "it never ended"
        );
        child
    }

    /// A machine whose QEMU ended before it opened its serial line, as
    /// [`Machine::start`] returns one, that said `said` first.
    fn ended_before_its_line(workspace: &std::path::Path, said: &str) -> Machine {
        let serial = workspace.join("serial.log");
        std::fs::write(&serial, said).expect("what it said");
        Machine {
            _directory: atomos_qemu::directory::Directory::open(workspace).expect("its directory"),
            guest: ended_at_once(),
            serial,
            secure_boot: (Verdict::Enabled, workspace.join("enrolled.vars.fd")),
            line: None,
            qmp: workspace.join("qmp.sock"),
            asked: None,
            picture: workspace.join("screen.ppm"),
            tpm: Some(ended_at_once()),
        }
    }

    #[test]
    fn the_recent_pictures_are_kept_among_the_machine_s_files_with_what_moved() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let machine = ended_before_its_line(temporary.path(), "");
        // Six pictures, each seen twice: the pixel `step` modulo four lit.
        let lit = |step: usize| crate::screen::Picture {
            width: 2,
            height: 2,
            pixels: (0..4)
                .map(|at| {
                    if at == step % 4 {
                        [u8::try_from(step + 1).expect("small"), 0, 0]
                    } else {
                        [0, 0, 0]
                    }
                })
                .collect(),
        };
        let mut recent = crate::screen::Recent::begun();
        let still = recent.kept(&machine, "still");
        assert!(still.starts_with("no change in "), "{still}");
        for seen in 0..12 {
            recent.saw(&lit(seen / 2));
        }
        let said = recent.kept(&machine, "unsettled");
        for index in 0..crate::screen::Recent::KEPT {
            let file = temporary.path().join(format!("unsettled-{index:02}.ppm"));
            assert!(said.contains(&file.display().to_string()), "{said}");
            let picture = crate::screen::Picture::from_ppm(&std::fs::read(&file).expect("kept"))
                .expect("a picture");
            assert_eq!(picture, lit(index / 2 + 1), "{}", file.display());
        }
        assert!(!temporary.path().join("unsettled-10.ppm").exists());
        // Five changes, each of the pixel lit before and the one lit now:
        // the first along the top row, all of them within the whole.
        assert!(
            said.contains("5 change(s) in ") && said.contains("all within x 0..=1, y 0..=1;"),
            "{said}"
        );
        let changes: Vec<&str> = said
            .lines()
            .filter(|line| line.contains(" pixel(s), "))
            .collect();
        assert_eq!(changes.len(), 5, "{said}");
        assert!(
            changes[0].ends_with(": 2 pixel(s), x 0..=1, y 0..=0"),
            "{said}"
        );
    }

    #[test]
    fn a_recent_picture_that_cannot_be_written_is_said_in_its_place() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = ended_before_its_line(temporary.path(), "");
        // The machine's files in a directory that is not there: no picture
        // can be written beside its screen's.
        let gone = temporary.path().join("gone");
        machine.picture = gone.join("screen.ppm");
        let mut recent = crate::screen::Recent::begun();
        let black = crate::screen::Picture {
            width: 1,
            height: 1,
            pixels: vec![[0, 0, 0]],
        };
        recent.saw(&black);
        recent.saw(&black);
        let said = recent.kept(&machine, "unwritten");
        let unkept: Vec<&str> = said
            .lines()
            .filter(|line| line.contains(" s: not kept: "))
            .collect();
        assert_eq!(unkept.len(), 2, "{said}");
        assert!(
            unkept
                .iter()
                .all(|line| line.contains("No such file or directory")),
            "{said}"
        );
        assert!(said.contains("no change in "), "{said}");
        assert!(!gone.exists());
    }

    #[test]
    fn a_serial_line_is_connected_once_it_listens_and_is_none_once_qemu_has_ended() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        // Under a directory deeper than an address: reached at its address.
        let deep = deeper_than_an_address(temporary.path());
        let socket = deep.join("serial.sock");
        let directory = atomos_qemu::directory::Directory::open(&deep).expect("its directory");
        let line = (
            socket.clone(),
            directory.address(&socket).expect("an address"),
        );
        let mut running = ended_at_once();
        assert!(
            connected(&line, &mut running).is_none(),
            "nobody opens it now"
        );
        let _listening = std::os::unix::net::UnixListener::bind(&line.1).expect("a socket");
        assert!(socket.exists(), "bound where its directory is");
        assert!(connected(&line, &mut running).is_some());
        stopped(&mut running);
    }

    #[test]
    fn a_machine_whose_qemu_has_ended_is_not_waited_for() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let machine = ended_before_its_line(
            temporary.path(),
            "could not set up host forwarding rule\nhalf a line",
        );
        assert!(crate::listening::ended(machine.pid()));
        let started = std::time::Instant::now();
        assert_eq!(
            machine.until(&["TESTD summary"], crate::timeout::Timeout::Boot.duration()),
            "could not set up host forwarding rule\nhalf a line"
        );
        assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
        assert_eq!(
            machine.until(
                &["host forwarding"],
                crate::timeout::Timeout::Boot.duration()
            ),
            "could not set up host forwarding rule\n"
        );
    }

    #[test]
    fn a_running_machine_that_has_not_said_it_yet_is_read_again_until_its_patience_runs_out() {
        // Requirement: a machine still running is read again until what is
        // waited for is said, and no longer than the patience; then all it
        // said is answered (the harness's waiting, §5d rule 35). Technique:
        // boundary of the patience, on a machine whose QEMU stands in as a
        // program that runs on. Oracle: what it said, and the time waited.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = ended_before_its_line(temporary.path(), "BdsDxe: starting Boot0001\n");
        stopped(&mut machine.guest);
        machine.guest = crate::run::command("/usr/bin/sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs");
        let patience = Duration::from_millis(500);
        let began = std::time::Instant::now();
        let said = machine.waiting_for(patience, |whole| whole.contains("TESTD summary"));
        assert!(began.elapsed() >= patience, "{:?}", began.elapsed());
        assert_eq!(said, "BdsDxe: starting Boot0001\n");
    }

    #[test]
    fn a_machine_s_kernel_that_found_secure_boot_as_its_firmware_enforces_it_is_read_on() {
        // Requirement: every machine starts under Secure Boot (decision
        // 0063). Technique: state transition over the readings of one boot,
        // before the kernel's verdict, after it, and after more lines.
        // Oracle: the kernel's verdict and the store's, which agree.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let machine = ended_before_its_line(temporary.path(), "BdsDxe: starting Boot0001\n");
        assert_eq!(machine.said(), "BdsDxe: starting Boot0001\n");
        let enabled = "BdsDxe: starting Boot0001\n[    0.000000] Secure boot enabled\n\
                       [    1.000000] systemd[1]: Reached target sysinit.target.\n";
        std::fs::write(&machine.serial, enabled).expect("what it said");
        assert_eq!(
            machine.until(
                &["sysinit.target"],
                crate::timeout::Timeout::Boot.duration()
            ),
            enabled
        );
    }

    #[test]
    #[should_panic(
        expected = "the machine's kernel said \"[    0.000000] Secure boot disabled\", where its \
                    firmware's store"
    )]
    fn a_machine_s_kernel_that_found_secure_boot_off_on_a_firmware_that_enforces_it_is_refused() {
        // The breaker (decision 0063): a machine on a firmware whose store
        // enforces Secure Boot, whose kernel found it off -- as on Debian's
        // plain OVMF or its store as it ships -- is refused at the first
        // reading of its serial line that shows it, whatever the test
        // waits for.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let machine = ended_before_its_line(
            temporary.path(),
            "[    0.000000] Secure boot disabled\nTESTD summary 1 held 0 failed\n",
        );
        let _ = machine.until(&["TESTD summary"], crate::timeout::Timeout::Boot.duration());
    }

    #[test]
    #[should_panic(
        expected = "the machine went as far as \"TESTD summary 1 held 0 failed\" \
                               without its kernel saying what it found of Secure Boot"
    )]
    fn a_machine_whose_boot_went_on_without_its_kernel_s_verdict_is_refused() {
        // The breaker of the positive claim (decision 0063, roadmap M20.5):
        // a machine whose kernel said nothing of Secure Boot -- told to be
        // quiet, its console elsewhere -- and whose boot went on is refused
        // at the reading that shows it, never passed unseen.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let machine = ended_before_its_line(
            temporary.path(),
            "BdsDxe: starting Boot0001\nTESTD summary 1 held 0 failed\n",
        );
        let _ = machine.until(&["TESTD summary"], crate::timeout::Timeout::Boot.duration());
    }

    #[test]
    fn a_machine_on_a_store_its_test_switched_off_is_held_to_a_kernel_that_found_it_off() {
        // Decision 0102: the metamorphic pair -- the same line on a store
        // switched off holds, and the other verdict is refused there.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine =
            ended_before_its_line(temporary.path(), "[    0.000000] Secure boot disabled\n");
        machine.secure_boot.0 = Verdict::Disabled;
        assert_eq!(machine.said(), "[    0.000000] Secure boot disabled\n");
        std::fs::write(&machine.serial, "[    0.000000] Secure boot enabled\n")
            .expect("what it said");
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| machine.said()))
            .expect_err("a kernel that found it on is refused");
        assert!(
            refused
                .downcast_ref::<String>()
                .is_some_and(|said| said.contains("decision 0102")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_test_s_own_monitor_negotiates_on_its_machine_s_qmp_and_hears_its_events() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        // Under a directory deeper than an address: reached at its address.
        let deep = deeper_than_an_address(temporary.path());
        let mut machine = ended_before_its_line(&deep, "");
        let directory = atomos_qemu::directory::Directory::open(&deep).expect("its directory");
        machine.qmp = directory
            .address(&deep.join("qmp.sock"))
            .expect("an address");
        let listener = std::os::unix::net::UnixListener::bind(&machine.qmp).expect("a socket");
        // QEMU's side: its greeting, the negotiation answered, and an event
        // after it, as one is sent while nobody asks.
        let qemu = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = std::io::BufReader::new(stream);
            writeln!(
                writer,
                r#"{{"QMP": {{"version": {{"qemu": {{"major": 10}}}}, "capabilities": []}}}}"#
            )
            .expect("greeted");
            let mut negotiated = String::new();
            reader.read_line(&mut negotiated).expect("negotiated");
            writeln!(writer, r#"{{"return": {{}}}}"#).expect("answered");
            writeln!(
                writer,
                r#"{{"event": "SUSPEND", "timestamp": {{"seconds": 1, "microseconds": 0}}}}"#
            )
            .expect("told");
            negotiated
        });
        let mut monitor = machine
            .monitor()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let heard = monitor
            .awaited("SUSPEND", crate::timeout::Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(heard.starts_with(r#"{"event": "SUSPEND""#), "{heard}");
        assert_eq!(
            qemu.join().expect("QEMU's side").trim(),
            r#"{"execute":"qmp_capabilities"}"#
        );
    }

    #[test]
    #[should_panic(expected = "QEMU opened the serial line before it ended")]
    fn a_line_typed_on_a_machine_whose_qemu_ended_first_fails_the_test() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        ended_before_its_line(temporary.path(), "").type_line("root");
    }

    #[test]
    fn a_socket_already_listened_on_is_waited_for_no_longer() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let socket = temporary.path().join("tpm.sock");
        let _listening =
            std::os::unix::net::UnixListener::bind(&socket).expect("a stand-in for swtpm");
        socket_opened("swtpm", &socket, Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "swtpm did not open")]
    fn a_socket_only_bound_is_not_taken_for_one_listened_on() {
        // Its file there, as from swtpm's bind(2) until its listen(2).
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let socket = temporary.path().join("tpm.sock");
        let _bound = std::os::unix::net::UnixDatagram::bind(&socket).expect("bound");
        socket_opened("swtpm", &socket, Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "swtpm did not open")]
    fn a_socket_that_never_opens_fails_the_test_once_its_patience_is_spent() {
        // No patience at all: asked once more after a moment, and refused.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        socket_opened("swtpm", &temporary.path().join("tpm.sock"), Duration::ZERO);
    }

    #[test]
    fn a_machine_s_tpm_is_swtpm_on_a_socket_of_its_own_and_qemu_is_told_of_it() {
        // Decision 0063: every PC atomos runs on has a TPM, a virtual one's
        // swtpm -- which ci/host-setup.sh installs, and the mechanism and
        // coverage stages, which run this, and the effect stage require.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-tpm-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        // A socket left by a machine before is taken away first.
        std::fs::write(at.join("tpm.sock"), b"left behind").expect("written");
        let tpm = Tpm::named(at, "tpm").expect("a name");
        let mut emulator = emulated(&tpm);
        let socket = at.join("tpm.sock");
        assert!(
            std::os::unix::net::UnixStream::connect(&socket).is_ok(),
            "swtpm listens on {}",
            socket.display()
        );
        assert!(at.join("tpm").is_dir(), "its state in the workspace");
        // Manufactured as a PC's TPM is, what it said in its log.
        let said = std::fs::read_to_string(at.join("tpm.log")).expect("its log");
        assert!(said.contains("Successfully authored TPM state."), "{said}");
        let seeds = std::fs::read(at.join("tpm/tpm2-00.permall")).expect("manufactured");
        // The machine's own, as a machine of the workspace is described.
        assert_eq!(described(at).tpm.as_ref(), Some(&tpm));
        stopped(&mut emulator);
        assert!(
            emulator.try_wait().expect("asked").is_some(),
            "gone once stopped"
        );
        // Started again, as the machine is: the TPM it had, not made again.
        let mut again = emulated(&tpm);
        assert_eq!(
            std::fs::read(at.join("tpm/tpm2-00.permall")).expect("kept"),
            seeds
        );
        stopped(&mut again);
        // Served to a tool instead: both its sockets there, and the tool
        // started in its directory, told where to ask it.
        let served = Served::of(&manufactured(at));
        let [commands, control] = Tpm::named(at, "tpm").expect("a name").served_sockets();
        assert!(commands.exists() && control.exists());
        let asked = served
            .tool("sh")
            .args(["-c", "printf '%s %s' \"$TPM2TOOLS_TCTI\" \"$(pwd)\""])
            .output()
            .expect("sh runs");
        assert_eq!(
            String::from_utf8_lossy(&asked.stdout),
            format!("swtpm:path=tpm.served {}", at.display())
        );
        let pid = served.process.id();
        drop(served);
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "stopped with it"
        );
    }

    /// What `machine` tells QEMU, one argument a line, held to the golden
    /// copy `case` in `tests/golden/machine/`; with `ATOMOS_BLESS=1` written
    /// as it is instead, for its diff to be read. What each copy changed of
    /// the command lines before the description is in that directory's
    /// README.
    fn golden(case: &str, machine: &atomos_qemu::machine::Machine) {
        let mut written = machine
            .arguments()
            .expect("a machine QEMU can be told of")
            .join("\n");
        written.push('\n');
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/machine")
            .join(case);
        if crate::golden::Mode::asked().blesses() {
            std::fs::write(&path, written).expect("the golden copy");
            return;
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_else(|_| {
            panic!(
                "{} is not there: write it with ATOMOS_BLESS=1 and read it",
                path.display()
            )
        });
        assert!(
            expected == written,
            "what QEMU is told of {case} is other than {} holds; if that is meant, \
             ATOMOS_BLESS=1 writes it again, for its diff to be read\n{written}",
            path.display()
        );
    }

    #[test]
    fn the_harness_s_machines_are_told_to_qemu_as_their_golden_copies_say() {
        // Each as the acceptance tests compose one of the harness's parts,
        // in a directory of a workspace named as the harness names one.
        let at = |name: &str| Path::new("/var/tmp/atomos-qemu-0a1b2c-0123456789ab").join(name);
        // A router on its wires: a way out through this host with ssh
        // forwarded, a wire bound to a slot, credentials by their values --
        // one with a comma -- and a line to its daemon.
        let router = at("router");
        golden(
            "harness-wired",
            &atomos_qemu::machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&router.join("disk.qcow2"))],
                cards: vec![
                    card(
                        "52:54:00:00:01:01",
                        None,
                        Network::User {
                            forwards: vec![Forward {
                                host: 40022,
                                guest: 22,
                            }],
                        },
                    ),
                    card(
                        "52:54:00:00:02:01",
                        Some(0x10),
                        Network::Stream {
                            socket: router.join("wire0.sock"),
                            listens: true,
                        },
                    ),
                ],
                credentials: [
                    Some(credential("atomos.vault", "a passphrase, with a comma")),
                    failing(&["dns:validates", "networks:aggregated/"]),
                ]
                .into_iter()
                .flatten()
                .collect(),
                ports: vec![asked(&router)],
                ..described(&router)
            },
        );
        // A bench, with a disk beside its own on every bus.
        let bench_at = at("bench");
        golden(
            "harness-bench",
            &atomos_qemu::machine::Machine {
                identity: bench(&bench_at),
                disks: vec![
                    booted_from(&bench_at.join("disk.qcow2")),
                    beside(&bench_at.join("cache.img"), Bus::Virtio, 0),
                    beside(&bench_at.join("scratch.img"), Bus::Virtio, 1),
                    beside(&bench_at.join("sata.img"), Bus::Sata, 2),
                    beside(&bench_at.join("nvme.img"), Bus::Nvme, 3),
                ],
                ..described(&bench_at)
            },
        );
        // Started from a directory, its ESP, in a gibibyte.
        let rescue = at("rescue");
        golden(
            "harness-directory",
            &atomos_qemu::machine::Machine {
                memory: atomos_qemu::machine::mebibytes(1024),
                disks: vec![esp(&rescue.join("esp"))],
                ..described(&rescue)
            },
        );
        // A kiosk: its one card on QEMU's own network, and a screen.
        let kiosk = at("kiosk");
        golden(
            "harness-screen",
            &atomos_qemu::machine::Machine {
                disks: vec![booted_from(&kiosk.join("disk.qcow2"))],
                cards: vec![card(super::NETWORK_CARD, None, user_network())],
                display: Display::Vga,
                ..described(&kiosk)
            },
        );
    }

    #[test]
    fn a_machine_of_the_harness_is_a_pc_of_its_workspace_and_its_disks_are_said_once() {
        let at = std::path::Path::new("/run/test");
        let machine = described(at);
        assert_eq!(machine.memory, super::MEMORY);
        assert_eq!(
            machine.serial,
            Serial::Socket {
                socket: at.join("serial.sock"),
                log: at.join("serial.log"),
                listens: true,
            }
        );
        assert_eq!(
            (machine.variables, machine.monitor),
            (at.join("vars.fd"), at.join("qmp.sock"))
        );
        assert_eq!((machine.disks, machine.cards), (Vec::new(), Vec::new()));
        // Started from its disk, written to, and from a directory on the
        // chipset's first port.
        assert_eq!(
            booted_from(&at.join("disk.qcow2")),
            Disk {
                file: at.join("disk.qcow2"),
                format: Format::Qcow2,
                bus: Bus::Virtio,
                slot: None,
                serial: None,
                written: Written::Kept,
                boot_order: None,
                block: BLOCK,
            }
        );
        let directory = esp(&at.join("esp"));
        assert_eq!(
            (directory.format, directory.bus),
            (Format::Directory, Bus::Sata)
        );
        // Beside it, a serial where its bus shows one.
        let serials: Vec<Option<String>> = [Bus::Virtio, Bus::Sata, Bus::Nvme, Bus::Usb]
            .into_iter()
            .enumerate()
            .map(|(n, bus)| {
                beside(&at.join("beside.raw"), bus, n)
                    .serial
                    .map(|serial| serial.as_str().to_owned())
            })
            .collect();
        assert_eq!(
            serials,
            [
                None,
                Some("ATOMOS-SATA-1".to_owned()),
                Some("ATOMOS-NVME-2".to_owned()),
                Some("ATOMOS-USB-3".to_owned())
            ]
        );
        assert_eq!(asked(at).socket, at.join("asked.sock"));
        assert_eq!(asked(at).name, "de.ts13.atomos.testd");
        assert_eq!(
            bench(at),
            Identity::Bench {
                table: at.join("bios.smbios")
            }
        );
    }

    #[test]
    fn enrolled_firmware_starts_from_a_store_holding_the_certificate_given() {
        use atomos_qemu::variables::{IMAGE_SECURITY_DATABASE, read};
        let temporary = tempfile::Builder::new()
            .prefix("atomos-enrolled-")
            .tempdir()
            .expect("a directory of the test's own");
        let firmware = Firmware::enrolled(b"a certificate, in DER", temporary.path());
        assert_eq!(
            firmware.variables,
            temporary.path().join("enrolled.vars.fd")
        );
        let store = read(&std::fs::read(&firmware.variables).expect("written")).expect("a store");
        let db = store.find("db", IMAGE_SECURITY_DATABASE).expect("a db");
        assert!(db.data.ends_with(b"a certificate, in DER"));
        // Its kernel is to find Secure Boot enforced (decision 0063).
        assert_eq!(firmware.verdict, Verdict::Enabled);
    }

    #[test]
    fn a_changed_firmware_starts_from_a_store_of_its_own_and_the_enrolled_one_stays() {
        use atomos_qemu::variables::{
            BOOT, GLOBAL_VARIABLE, SECURE_BOOT_ENABLE_DISABLE, SETTING, read,
        };
        let temporary = tempfile::Builder::new()
            .prefix("atomos-changed-")
            .tempdir()
            .expect("a directory of the test's own");
        let enrolled = Firmware::enrolled(b"a certificate, in DER", temporary.path());
        let changed = enrolled.changed(temporary.path(), "off.vars.fd", |store| {
            store
                .set(
                    "SecureBootEnable",
                    SECURE_BOOT_ENABLE_DISABLE,
                    SETTING,
                    &[0],
                )
                .expect("room");
            store
                .set("BootOrder", GLOBAL_VARIABLE, BOOT, &[0, 0])
                .expect("room");
        });
        assert_eq!(changed.variables, temporary.path().join("off.vars.fd"));
        // Its kernel is to find Secure Boot off, as its store has it
        // (decision 0102) -- read from the store, not told; and a store
        // changed otherwise still enforces it.
        assert_eq!(changed.verdict, Verdict::Disabled);
        let ordered = enrolled.changed(temporary.path(), "ordered.vars.fd", |store| {
            store
                .set("BootOrder", GLOBAL_VARIABLE, BOOT, &[0, 0])
                .expect("room");
        });
        assert_eq!(ordered.verdict, Verdict::Enabled);
        let store = |firmware: &Firmware| {
            read(&std::fs::read(&firmware.variables).expect("written")).expect("a store")
        };
        let (before, after) = (store(&enrolled), store(&changed));
        let enabled = |store: &atomos_qemu::variables::Store| {
            store
                .find("SecureBootEnable", SECURE_BOOT_ENABLE_DISABLE)
                .map(|variable| variable.data.clone())
        };
        assert_eq!(enabled(&before), Some(vec![1]));
        assert_eq!(enabled(&after), Some(vec![0]));
        assert!(before.find("BootOrder", GLOBAL_VARIABLE).is_none());
        assert_eq!(
            after
                .find("BootOrder", GLOBAL_VARIABLE)
                .map(|order| order.data.clone()),
            Some(vec![0, 0])
        );
    }

    #[test]
    #[should_panic(expected = "not an OVMF variable store")]
    fn a_firmware_whose_variables_are_no_store_is_not_changed_but_said() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-no-store-")
            .tempdir()
            .expect("a directory of the test's own");
        let variables = temporary.path().join("broken.vars.fd");
        std::fs::write(&variables, b"no firmware volume").expect("a writable directory");
        let broken = Firmware {
            variables,
            verdict: Verdict::Enabled,
        };
        let _ = broken.changed(temporary.path(), "off.vars.fd", |_| {});
    }

    #[test]
    fn a_workspace_an_earlier_run_left_is_emptied_of_its_files_links_and_directories() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-emptied-")
            .tempdir()
            .expect("a directory of the test's own");
        let base = temporary.path();
        // What a failed run keeps: its machine's SSH key, a plain file at
        // the workspace's top ...
        std::fs::write(base.join("key"), b"an earlier run's key").unwrap();
        // ... a directory of the build's ...
        std::fs::create_dir_all(base.join("cache/sandbox/1/root/overlay")).unwrap();
        // ... and a link to a directory outside, which is removed as the
        // link it is and never followed. A tree only the sandbox's ids may
        // take away is the sandbox's to take, held by
        // `a_workspace_the_tester_cannot_take_away_is_taken_away_by_the_sandbox_or_said`.
        let temporary_outside = tempfile::Builder::new()
            .prefix("atomos-outside-")
            .tempdir()
            .expect("a directory outside");
        let outside = temporary_outside.path();
        std::fs::write(outside.join("theirs"), b"outside the workspace").unwrap();
        std::fs::set_permissions(outside, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::os::unix::fs::symlink(outside, base.join("out")).unwrap();

        super::emptied_within(base);

        assert!(base.is_dir(), "the workspace itself is kept");
        // Each entry as read, an error too, so that no line of the test is
        // one only a failure runs.
        let left: Vec<_> = std::fs::read_dir(base).unwrap().collect();
        assert!(left.is_empty(), "nothing is left in it: {left:?}");
        let kept = std::fs::metadata(outside).unwrap().permissions().mode() & 0o777;
        assert_eq!(kept, 0o500, "what the link led to keeps its mode");
        assert_eq!(
            std::fs::read(outside.join("theirs")).unwrap(),
            b"outside the workspace",
            "and its file"
        );
        std::fs::set_permissions(outside, std::fs::Permissions::from_mode(0o700)).unwrap();
        // An entry already gone is nothing to remove.
        super::emptied(&base.join("key"));
        assert!(base.is_dir());
    }

    /// A workspace the person testing cannot take away -- one under a
    /// directory nobody may write stands in for a tree of the sandbox's
    /// ids -- handed to the sandbox's program with the words it takes, and
    /// said, naming it and why, where that program could not.
    #[test]
    fn a_workspace_the_tester_cannot_take_away_is_taken_away_by_the_sandbox_or_said() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-unwritable-")
            .tempdir()
            .expect("a directory of the test's own");
        let parent = temporary.path().join("parent");
        let path = parent.join("workspace");
        let shut = |mode| {
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        // Stand-ins for the sandbox's program, asked as `atomos` is: one
        // that takes the workspace away, and one that says why it could not.
        let stand_in = |name: &str, does: &str| {
            let program = temporary.path().join(name);
            crate::executable::write(
                &program,
                format!(
                    "#!/bin/sh\n[ \"$1\" = __sandbox ] && [ \"$3\" = take-away ] || exit 3\n{does}\n"
                ),
                0o755,
            );
            program
        };
        let sandbox = stand_in("sandbox", "chmod 700 \"${2%/*}\" && rm -r \"$2\"");
        let refusing = stand_in("refusing", "echo 'a warden that could not' >&2; exit 1");
        let unwritable = || {
            std::fs::create_dir_all(&path).unwrap();
            shut(0o500);
        };

        unwritable();
        super::emptied_by(&path, &sandbox);
        assert!(!path.exists(), "taken away by the sandbox's program");

        shut(0o700);
        unwritable();
        let refused = std::panic::catch_unwind(|| super::emptied_by(&path, &refusing));
        shut(0o700);
        let refused = refused.expect_err("refused");
        let refused = refused
            .downcast_ref::<String>()
            .map_or_default(String::clone);
        assert!(
            refused.contains("could not be emptied for the test"),
            "{refused}"
        );
        assert!(refused.contains("workspace"), "{refused}");
        assert!(refused.contains("a warden that could not"), "{refused}");

        shut(0o500);
        let missing = temporary.path().join("no-atomos-here");
        let unstarted = std::panic::catch_unwind(|| super::emptied_by(&path, &missing));
        shut(0o700);
        let unstarted = unstarted.expect_err("refused");
        let unstarted = unstarted
            .downcast_ref::<String>()
            .map_or_default(String::clone);
        assert!(unstarted.contains("no-atomos-here"), "{unstarted}");
        assert!(unstarted.contains("could not be started"), "{unstarted}");

        // And a workspace that is not there is emptied already, by the
        // release's `atomos` too, which is not asked.
        std::fs::remove_dir_all(&path).unwrap();
        super::emptied_by(&path, &missing);
        super::emptied(&path);
    }

    /// Whether `name` is six hexadecimal digits, a `-` and twelve.
    fn shaped(name: &str) -> bool {
        name.split_once('-').is_some_and(|(checkout, test)| {
            [(checkout, 6), (test, 12)].iter().all(|(digits, length)| {
                digits.len() == *length
                    && digits
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        })
    }

    #[test]
    fn a_test_s_directory_is_named_for_its_checkout_its_file_its_program_and_its_test() {
        const GATE: &str = "/home/someone/atomos-gate/crates/atomos-testkit";
        const BLOCK: &str = "/home/someone/atomos/crates/atomos-testkit";
        const FILE: &str = "crates/atomos-cli/tests/qemu.rs";
        const JOURNAL: &str =
            "a_machine_with_a_pool_keeps_its_journal_there_across_a_restart_of_journald";
        let gate = named_for(GATE, FILE, "qemu", JOURNAL);
        assert!(shaped(&gate), "{gate}");
        assert!(!shaped("0a1b2c"), "no identity");
        assert!(!shaped("0a1b2C-0123456789ab"), "upper case");
        assert_eq!(
            gate,
            named_for(GATE, FILE, "qemu", JOURNAL),
            "one checkout, one name, run after run"
        );
        let block = named_for(BLOCK, FILE, "qemu", JOURNAL);
        assert_ne!(gate[..6], block[..6], "two checkouts, two prefixes");
        assert_eq!(gate[6..], block[6..], "and one test, one identity");
        // The case of 2026-12-22: the journal's pool test and the host key's,
        // in a module of the same program, once both "built-sealed".
        let key = named_for(
            GATE,
            "crates/atomos-cli/tests/qemu/sealed.rs",
            "qemu",
            "sealed::a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots",
        );
        assert_eq!(gate[..6], key[..6], "one checkout's");
        assert_ne!(gate, key);
        // Two packages' test programs of one name -- atomos-cli's and the
        // test kit's `tests/qemu.rs` -- each with a test of one name: told
        // apart by the file that asks.
        assert_ne!(
            gate,
            named_for(GATE, "crates/atomos-testkit/tests/qemu.rs", "qemu", JOURNAL)
        );
        // One file in two programs, as a module of each.
        assert_ne!(gate, named_for(GATE, FILE, "acceptance", JOURNAL));
        // Told apart by its parts, never by where one ends.
        assert_ne!(
            named_for(GATE, FILE, "qemu", "x_test"),
            named_for(GATE, FILE, "qemux", "_test")
        );
    }

    proptest::proptest! {
        #![proptest_config(crate::properties::configuration())]
        // Property: a name's first six digits are the checkout's alone, and
        // its last twelve differ wherever the file, the program or the test
        // does -- two tests of a checkout share no directory. Programs as
        // Cargo names a test program's crate, tests as the harness names
        // them (paths of identifiers).
        #[test]
        fn a_test_s_directory_s_name_is_its_checkout_s_and_its_test_s_alone(
            checkout in "/[a-z/-]{1,40}",
            callers in proptest::collection::btree_set("[a-z/-]{1,20}\\.rs", 2),
            programs in proptest::collection::btree_set("[a-z_][a-z0-9_]{0,12}", 2),
            tests in proptest::collection::btree_set(
                "[a-z_][a-z0-9_]{0,20}(::[a-z_][a-z0-9_]{0,20}){0,3}",
                2,
            ),
        ) {
            let mut names = std::collections::BTreeSet::new();
            for caller in &callers {
                for program in &programs {
                    for test in &tests {
                        let name = named_for(&checkout, caller, program, test);
                        proptest::prop_assert!(shaped(&name), "{}", name);
                        proptest::prop_assert_eq!(
                            &name[..6],
                            &named_for(&checkout, "", "", "")[..6],
                            "{}",
                            name
                        );
                        names.insert(name);
                    }
                }
            }
            proptest::prop_assert_eq!(names.len(), 8, "{:?}", names);
        }
    }

    #[test]
    fn a_test_s_workspace_lies_under_var_tmp_named_for_the_file_that_asks() {
        // Every machine the tests run on has one (FHS 3.0, 5.15). Asked from
        // another file than this one: its name is that file's, as the line
        // that asked is a test's own.
        let at = called::under_var_tmp();
        assert_eq!(
            *at,
            *Path::new("/var/tmp").join(format!(
                "atomos-qemu-{}",
                named_for(
                    super::CHECKOUT,
                    called::FILE,
                    "atomos_testkit",
                    "qemu::tests::a_test_s_workspace_lies_under_var_tmp_named_for_the_file_that_asks"
                )
            ))
        );
        let path = at.to_path_buf();
        drop(at);
        assert!(!path.exists(), "taken away once the test passed");
    }

    #[test]
    fn a_workspace_is_named_for_the_file_that_asks_for_it() {
        let under = tempfile::tempdir().expect("a directory of the test's own");
        let at = called::in_directory(under.path());
        assert_ne!(called::FILE, file!());
        assert_eq!(
            std::fs::read_to_string(at.with_extension("test")).ok(),
            Some(format!(
                "{}: qemu::tests::a_workspace_is_named_for_the_file_that_asks_for_it\n",
                called::FILE
            ))
        );
        assert_eq!(
            at.strip_prefix(under.path()).ok(),
            Some(Path::new(&format!(
                "atomos-qemu-{}",
                named_for(
                    super::CHECKOUT,
                    called::FILE,
                    "atomos_testkit",
                    "qemu::tests::a_workspace_is_named_for_the_file_that_asks_for_it"
                )
            )))
        );
    }

    #[test]
    fn the_file_beside_a_workspace_is_made_anew_never_written_through_a_link() {
        let test =
            "qemu::tests::the_file_beside_a_workspace_is_made_anew_never_written_through_a_link";
        let under = tempfile::tempdir().expect("a directory of the test's own");
        let name = format!(
            "atomos-qemu-{}",
            named_for(super::CHECKOUT, file!(), "atomos_testkit", test)
        );
        let beside = under.path().join(format!("{name}.test"));
        // A link another left at the predictable name, to a file of the
        // tester's: never written through.
        let theirs = under.path().join("theirs");
        std::fs::write(&theirs, "theirs").expect("written");
        std::os::unix::fs::symlink(&theirs, &beside).expect("a link");
        let at = super::workspace_in(under.path());
        assert_eq!(
            std::fs::read_to_string(&theirs).ok().as_deref(),
            Some("theirs")
        );
        assert!(
            std::fs::symlink_metadata(&beside).is_ok_and(|beside| beside.is_file()),
            "a file of its own"
        );
        assert_eq!(
            std::fs::read_to_string(&beside).ok(),
            Some(format!("{}: {test}\n", file!()))
        );
        drop(at);
        // What cannot be taken away is said, naming it.
        std::fs::create_dir(&beside).expect("a directory in its place");
        let refused =
            std::panic::catch_unwind(|| super::workspace_in(under.path())).expect_err("refused");
        let said = refused
            .downcast_ref::<String>()
            .map_or_default(String::clone);
        assert!(said.contains("could not be written for the test"), "{said}");
        assert!(said.contains(&format!("{name}.test")), "{said}");
    }

    #[test]
    fn a_test_s_workspace_is_named_for_it_and_held_by_it_alone() {
        // The harness's contract the name rests on: a test runs on a thread
        // named for it, its modules' path within its program.
        let test = "qemu::tests::a_test_s_workspace_is_named_for_it_and_held_by_it_alone";
        assert_eq!(std::thread::current().name(), Some(test));
        let under = tempfile::tempdir().expect("a directory of the test's own");

        let at = super::workspace_in(under.path());
        assert_eq!(
            at.strip_prefix(under.path()).ok(),
            Some(Path::new(&format!(
                "atomos-qemu-{}",
                named_for(super::CHECKOUT, file!(), "atomos_testkit", test)
            ))),
            "named for the checkout, this file, the test program's crate and this test"
        );
        // Beside it, whose it is, which its digits do not say.
        let named = at.with_extension("test");
        assert_eq!(
            std::fs::read_to_string(&named).ok(),
            Some(format!("{}: {test}\n", file!()))
        );
        assert!(
            std::fs::read_dir(&*at)
                .expect("a directory")
                .next()
                .is_none(),
            "made empty"
        );
        std::fs::write(at.join("kept"), "the first claim's").expect("a writable workspace");

        // Taken again while it is held: refused by its lock, and the first
        // left whole.
        let again =
            std::panic::catch_unwind(|| super::workspace_in(under.path())).expect_err("refused");
        let said = again.downcast_ref::<String>().map_or_default(String::clone);
        assert!(said.contains("could not be locked for the test"), "{said}");
        assert!(at.join("kept").is_file(), "never emptied under its holder");

        // A directory for each machine; one name twice is refused.
        let router = at.directory("router");
        assert!(router.is_dir() && router.starts_with(&*at));
        let twice = std::panic::catch_unwind(|| at.directory("router")).expect_err("refused");
        let said = twice.downcast_ref::<String>().map_or_default(String::clone);
        assert!(said.contains("could not be made for the test"), "{said}");

        // Passed: taken away, and free for the test's next run.
        let path = at.to_path_buf();
        drop(at);
        assert!(!path.exists(), "taken away once the test passed");
        assert!(!named.exists(), "and the file that says whose it was");
        let next = super::workspace_in(under.path());
        assert_eq!(*next, *path);
    }

    #[test]
    fn a_failed_test_s_workspace_is_kept_and_emptied_by_its_next_run() {
        let under = tempfile::tempdir().expect("a directory of the test's own");
        let failed = std::panic::catch_unwind(|| {
            let at = super::workspace_in(under.path());
            // What the failed run leaves behind. A tree only the sandbox's
            // ids may take away is the sandbox's to take, held by
            // `a_workspace_the_tester_cannot_take_away_is_taken_away_by_the_sandbox_or_said`.
            std::fs::create_dir_all(at.join("work/inside")).expect("made");
            panic!("the test failed at {}", at.display());
        })
        .expect_err("failed");
        let said = failed
            .downcast_ref::<String>()
            .map_or_default(String::clone);
        let path = std::path::PathBuf::from(
            said.strip_prefix("the test failed at ")
                .expect("the panic's"),
        );
        assert!(path.join("work").is_dir(), "kept where it failed");
        let named = std::fs::read_to_string(path.with_extension("test")).expect("whose it is");
        assert!(
            named.ends_with(
                ": qemu::tests::a_failed_test_s_workspace_is_kept_and_emptied_by_its_next_run\n"
            ),
            "{named}"
        );
        // Its lock went with the failed run: the next one takes it and
        // empties it.
        let next = super::workspace_in(under.path());
        assert_eq!(*next, *path);
        assert!(
            std::fs::read_dir(&*next)
                .expect("a directory")
                .next()
                .is_none(),
            "emptied for the next run"
        );
    }

    #[test]
    fn a_workspace_is_taken_on_its_test_s_own_thread_in_a_directory_alone() {
        let under = tempfile::tempdir().expect("a directory of the test's own");
        // A thread the test started has no name; one named as a program's
        // first is no test's either.
        for thread in [
            std::thread::Builder::new(),
            std::thread::Builder::new().name("main".to_owned()),
        ] {
            let under = under.path().to_owned();
            let refused = thread
                .spawn(move || super::workspace_in(&under))
                .expect("a thread")
                .join()
                .expect_err("refused");
            let said = refused
                .downcast_ref::<String>()
                .map_or_default(String::clone);
            assert!(said.contains("on its test's own thread"), "{said}");
        }
        // Where no directory can be made: said, naming it.
        let file = under.path().join("a-file");
        std::fs::write(&file, "").expect("a file");
        let refused = std::panic::catch_unwind(|| super::workspace_in(&file)).expect_err("refused");
        let said = refused
            .downcast_ref::<String>()
            .map_or_default(String::clone);
        assert!(said.contains("could not be made for the test"), "{said}");
        assert!(said.contains("a-file/atomos-qemu-"), "{said}");
    }

    #[test]
    fn a_line_still_being_written_is_not_read() {
        assert_eq!(
            whole_lines("TESTD ok a\nTESTD summary 72"),
            "TESTD ok a\n",
            "the summary is read once its line has ended"
        );
        assert_eq!(
            whole_lines("TESTD summary 72 answered, 1 failed\n"),
            "TESTD summary 72 answered, 1 failed\n"
        );
        assert_eq!(whole_lines("nothing ended yet"), "");
        assert_eq!(whole_lines(""), "");
    }

    #[test]
    fn a_command_ends_at_the_string_terminator_as_well_as_at_a_bell() {
        // systemd 257 writes hyperlinks and its context markers as
        // `ESC ] ... ESC \`; read as ending only at a bell, everything after
        // the first one was taken for part of it.
        assert_eq!(
            plain("start\n\u{1b}]3008;start=x\u{1b}\\login: \u{1b}]8;;file:///\u{1b}\\PROBE done"),
            "start\nlogin: PROBE done"
        );
        // An escape that is not the terminator ends the command and is a
        // sequence of its own.
        assert_eq!(plain("a\u{1b}]0;title\u{1b}[1mb"), "ab");
        assert_eq!(plain("a\u{1b}]0;never ended\u{1b}"), "a");
    }

    #[test]
    fn a_byte_that_is_not_text_does_not_take_the_rest_with_it() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-heard-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("heard");
        std::fs::write(&path, b"before \xff after\nPROBE done\n").expect("a writable directory");
        let said = heard(&path);
        assert!(said.contains("PROBE done"), "{said:?}");
        assert!(said.starts_with("before "), "{said:?}");
    }

    #[test]
    fn what_is_left_is_the_words() {
        assert_eq!(
            plain("\u{1b}[0;1;39mWelcome to \u{1b}[0m\u{1b}[1mgw\u{1b}[0m!\r\n"),
            "Welcome to gw!\n"
        );
    }

    #[test]
    fn a_sequence_that_is_not_a_colour_goes_too() {
        // What a console writes when it asks the terminal where the cursor is,
        // and what it writes to name a window.
        assert_eq!(plain("a\u{1b}[6nb"), "ab");
        assert_eq!(plain("a\u{1b}]0;title\u{7}b"), "ab");
        assert_eq!(plain("a\u{1b}=b"), "ab", "a two-character sequence");
    }

    #[test]
    fn an_escape_at_the_very_end_is_not_a_panic() {
        // The log is read while the machine is still writing it, so the last
        // line is whatever arrived.
        assert_eq!(plain("done\u{1b}"), "done");
        assert_eq!(plain("done\u{1b}["), "done");
    }

    #[test]
    fn text_with_nothing_in_it_to_remove_is_unchanged() {
        assert_eq!(
            plain("[    0.000000] Linux version 6.12\n"),
            "[    0.000000] Linux version 6.12\n"
        );
    }

    mod credentials {
        use atomos_qemu::machine::Credential;

        use crate::qemu::{credential, failing};

        #[test]
        fn a_credential_is_its_name_and_its_value_as_the_test_says_them() {
            assert_eq!(
                credential("atomos.vault", "one, two"),
                Credential::Value {
                    name: "atomos.vault".to_owned(),
                    value: "one, two".to_owned()
                }
            );
        }

        #[test]
        fn the_claims_a_machine_is_told_fail_are_one_credential_and_none_is_none() {
            assert_eq!(
                failing(&["dns:validates", "networks:aggregated/"]),
                Some(credential(
                    "atomos.failing",
                    "dns:validates networks:aggregated/"
                ))
            );
            assert_eq!(failing(&[]), None);
        }
    }

    mod told {
        use std::io::{BufRead as _, Write as _};
        use std::time::Duration;

        use crate::qemu::filled_in;

        #[test]
        fn what_the_daemon_said_of_the_places_it_filled_is_read_to_its_done_s_line_end() {
            let said = "[ 9.0] boot\nTESTD full upper 1048576\n[ 9.4] atomos-testd[1]: TESTD full \
                        pool data at /srv\tnot full\nTESTD full done";
            assert_eq!(filled_in(said), None, "its done line has not ended");
            let ended = format!("{said}\n[ 9.5] after\n");
            assert_eq!(
                filled_in(&ended),
                Some(
                    "TESTD full upper 1048576\n[ 9.4] atomos-testd[1]: TESTD full pool data at \
                     /srv\tnot full\nTESTD full done\n"
                )
            );
            assert_eq!(filled_in("TESTD full done\n"), Some("TESTD full done\n"));
            assert_eq!(filled_in("TESTD round 1\n"), None, "nothing filled");
        }

        #[test]
        fn a_line_told_the_daemon_is_on_its_line_and_its_answer_read_from_after_it() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = super::ended_before_its_line(
                temporary.path(),
                "[    0.000000] Secure boot enabled\nTESTD full old\n",
            );
            let (ours, daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
            machine.asked = Some(ours);
            let serial = machine.serial.clone();
            // The daemon: reads what it is told, then says its answer on the
            // console after what was said before.
            let answering = std::thread::spawn(move || {
                let mut heard = String::new();
                std::io::BufReader::new(daemon)
                    .read_line(&mut heard)
                    .expect("a line told");
                let mut console = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&serial)
                    .expect("the console");
                console
                    .write_all(b"TESTD full upper 7\nTESTD full done\n")
                    .expect("said");
                heard
            });
            let answer = machine.filled(crate::timeout::Timeout::Answer.duration());
            assert_eq!(answering.join().expect("it answered"), "full\n");
            // What was said before the line is no answer to it.
            assert_eq!(answer, "TESTD full upper 7\nTESTD full done\n");
        }

        #[test]
        #[should_panic(expected = "no answer to \"ask\" within")]
        fn a_line_the_daemon_never_answers_ends_in_a_panic_that_says_which() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = super::ended_before_its_line(temporary.path(), "");
            let (ours, _daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
            machine.asked = Some(ours);
            let _ = machine.ask_again(Duration::ZERO);
        }
    }

    mod rounds {
        use crate::qemu::round_in;

        #[test]
        fn a_round_is_read_from_its_line_to_its_summary_s_once_that_has_ended() {
            let said = "[ 40.1] boot\n[ 41.0] TESTD round 2\nTESTD ok a:b [c:1]\n\
                    [ 41.2] atomos-testd[612]: TESTD round 2\nTESTD summary 1 answered";
            assert_eq!(round_in(said), None, "its summary has not ended");
            let ended = format!("{said}, 0 failed\nTESTD summary 1 answered, 0 failed\n");
            assert_eq!(
                round_in(&ended),
                Some(
                    "TESTD round 2\nTESTD ok a:b [c:1]\n[ 41.2] atomos-testd[612]: TESTD round \
                 2\nTESTD summary 1 answered, 0 failed\n"
                )
            );
            assert_eq!(round_in("TESTD summary 1 answered\n"), None, "no round");
        }
    }
}
