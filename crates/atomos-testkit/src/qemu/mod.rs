// SPDX-License-Identifier: Apache-2.0

//! One machine, booted, and everything it said on its serial line.
//!
//! The acceptance tests are the only place this project finds out whether an
//! image is a system rather than a plausible pile of bytes, so the thing that
//! boots them lives here rather than in one test file that another would have
//! to copy ([§11c](../../../CONTRIBUTING.md)).
//!
//! **Nothing here asserts.** What a boot proves is the caller's business; what
//! this does is start a machine, wait for it to say something, and stop it
//! again — including when the caller panics halfway, because a guest left
//! running holds a gigabyte of somebody's memory until they notice.

mod heard;
mod unheard;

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
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES, monitor};

use self::heard::Heard;
use self::unheard::{HALTED, cut};

pub use self::heard::plain;
pub use self::unheard::{Cut, Unheard};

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
        std::fs::write(
            &variables,
            atomos_qemu::variables::enrolled(&blank, certificate, &[])
                .expect("Debian's empty store has room for a certificate"),
        )
        .expect("a writable workspace");
        assert!(
            Path::new(SECURE_FIRMWARE).exists(),
            "{SECURE_FIRMWARE} is missing; the effect stage checks for it and should have skipped"
        );
        Self { variables }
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
        Self { variables }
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
/// disk that answers SMART, and on `NVMe` one that answers for its health
/// as `NVMe` does, each with the serial `ATOMOS-SATA-<n>` or
/// `ATOMOS-NVME-<n>`.
#[must_use]
pub fn beside(file: &Path, bus: Bus, n: usize) -> Disk {
    Disk {
        format: Format::Raw,
        bus,
        serial: match bus {
            Bus::Virtio => None,
            Bus::Sata => Some(serial_number(&format!("ATOMOS-SATA-{n}"))),
            Bus::Nvme => Some(serial_number(&format!("ATOMOS-NVME-{n}"))),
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
/// 0063). Stopping it is [`Drop`]'s business.
#[derive(Debug)]
pub struct Machine {
    guest: Child,
    serial: PathBuf,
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
    /// named in and reached through. A machine described as held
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
        let mut guest = crate::run::command(QEMU)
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
        let mut growth = self.watched();
        let mut heard = Heard::of(&self.serial);
        let from = heard.len();
        std::io::Write::write_all(
            self.asked
                .as_mut()
                .expect("a machine started to be asked again: its ports hold qemu::asked"),
            format!("{line}\n").as_bytes(),
        )
        .expect("the line to the daemon");
        let deadline = Instant::now() + patience;
        // Looked at once more after the last wake, QEMU's end or the
        // patience's: all it said by then is read.
        let mut last = false;
        loop {
            if let Some(answer) = answered(&heard.since(from)).map(str::to_owned) {
                return answer;
            }
            assert!(
                !last,
                "{}",
                crate::timed::unanswered(line, patience, &heard.since(from))
            );
            last = !heard.line_ended(|deadline| growth.awaited(deadline), deadline);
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
        monitor::reset(&self.qmp)
    }

    /// What its screen shows now.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, or the machine has no screen.
    pub fn screen(&self) -> Result<crate::screen::Picture, crate::screen::Error> {
        crate::screen::shown(&self.qmp, &self.picture)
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
        monitor::power_button(&self.qmp)?;
        let said = self.finished(patience);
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

    /// Everything the machine has said so far.
    #[must_use]
    pub fn said(&self) -> String {
        heard(&self.serial)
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
        // QEMU's end waited for on its pidfd, until the patience is spent.
        let _ = crate::processes::ended_within(self.guest.id(), patience);
        if matches!(self.guest.try_wait(), Ok(Some(_)) | Err(_)) {
            // Its TPM with it, so that the next machine of the same
            // workspace finds the TPM's state unlocked.
            self.tpm.iter_mut().for_each(stopped);
        }
        self.said()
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
    pub fn until_any(&self, markers: &[&str], patience: Duration) -> String {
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
    pub fn until_asked(&self, prompt: &str, or_any: &[&str], patience: Duration) -> String {
        // Watched before it is read, as every wait here is. The open end,
        // where the prompt is, is looked at at every write; the whole lines
        // only once one has ended; and all of it once more after the last
        // wake, QEMU's end or the patience's.
        let mut growth = self.watched();
        let mut heard = Heard::of(&self.serial);
        let deadline = Instant::now() + patience;
        let (mut ended, mut last) = (true, false);
        loop {
            let asked = plain(&heard.open_end(prompt.len())).ends_with(prompt);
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
    pub fn until(&self, markers: &[&str], patience: Duration) -> String {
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
        patience: Duration,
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
        let mut growth = self.watched();
        let mut heard = Heard::of(&self.serial);
        let deadline = Instant::now() + patience;
        let mut last = false;
        loop {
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
        let ended = crate::processes::ended_within(self.pid(), Duration::ZERO) == Ok(true);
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
    pub fn until_said(&self, text: &str, times: usize, patience: Duration) -> String {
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
        patience: Duration,
    ) -> Result<String, Unheard> {
        let mut growth = self.watched();
        let mut heard = Heard::of(&self.serial);
        let deadline = Instant::now() + patience;
        let wanted = text.as_bytes().last().copied();
        let mut last = false;
        loop {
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
}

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
    crate::run::command(SWTPM)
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
        let process = crate::run::command(SWTPM)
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
    if under.is_dir() {
        workspace_in(under)
    } else {
        #[expect(
            clippy::disallowed_methods,
            reason = "an acceptance test's workspace is large and kept where it fails, so it \
                      lies under /var/tmp, and where there is none under the system's \
                      temporary directory, never in Cargo's target directory (§10)"
        )]
        workspace_in(&std::env::temp_dir())
    }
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
/// memory.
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
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.path);
            let _ = std::fs::remove_file(&self.named);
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
    Prepared {
        arguments,
        serial,
        typed,
        testd,
        qmp,
        directory,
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
mod tests;
