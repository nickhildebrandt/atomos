// SPDX-License-Identifier: Apache-2.0

//! The two machines of `atomos test`, started under QEMU: the ninth granted
//! exception (§15), and the one file it covers.
//!
//! QEMU, its firmware and `swtpm`, every machine's TPM (decision 0063), are
//! programs and files on the machine that runs the command, which nothing
//! else in a build may start or read; a test of a machine is a machine
//! started, and there is no other way to start one. All are Debian's, at the
//! paths Debian puts them, which `atomos-qemu` names for this file and the
//! acceptance tests' harness alike -- no lookup along `PATH` -- and the
//! command says which is missing, and whether KVM is, before it builds
//! anything (`needed.rs`). A machine's TPM is manufactured before it starts, as a PC's is
//! ([`atomos_qemu::tpm`]), by `swtpm_setup` and the certificate authority it
//! has certify the TPM's keys -- Debian's as well, started from here alone.
//!
//! What QEMU is told of a machine is [`atomos_qemu::machine`]'s to say, from
//! the description [`Machine::described`] makes: this file says which
//! machine, and starts it.
//!
//! Nothing the image is given is written back to it: its disk is attached
//! with `snapshot=on`, so what the machine writes goes to a file QEMU throws
//! away -- and its TPM, as fresh as its disk at every start, is taken away
//! with the machine. A wire is a Unix socket in the run's own directory,
//! which only this user can open: the prober's end listens, the image's
//! connects.
//!
//! QEMU is started in the run's directory, and told every socket by its name
//! there; this process reaches each through the directory's descriptor
//! ([`atomos_qemu::directory`]): a run's directory under a deep cache and a
//! machine's long name together are longer than a socket's address holds.
//! QEMU itself is started by [`atomos_qemu::machine::Machine::started`], as
//! the harness starts it: every socket it serves made and listening first,
//! and handed to it, so that each is connected to at once.
//!
//! What a machine says is followed as QEMU writes it
//! ([`atomos_qemu::serial`]), and its end is QEMU's pidfd: a watch of it
//! wakes when a line of it ends, when QEMU ends, or when its patience is
//! over -- or when a passphrase it asked for is due -- never by a look
//! again after a pause.
//!
//! A machine says what it says on two lines. Its serial console carries
//! what the kernel, systemd and the journal say -- a passphrase asked for,
//! a halt -- and is never read for an answer: they write into it where they
//! please, and a line read back from it had another's words in it, or was
//! gone. Its test daemon says each of its lines as a record on a line of
//! its own, the port `de.ts13.atomos.testd` (docs/boot/testd.md, "Said on its
//! line"), which QEMU logs as it hands it over: what a run reads its
//! answers from ([`super::daemon_line`]).

use std::fs::File;
use std::io::Write as _;
use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_error::said;
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::{
    self, Accelerator, BLOCK, Bus, CLOCK_PORT, Card, Credential, Disk, Display, End, Format,
    Handed, Hypervisor, Identity, JOURNAL_PORT, Port, Processor, Reboot, Serial, Sound, Start,
    TESTD_PORT, Written,
};
use atomos_qemu::monitor;
use atomos_qemu::serial::{Ending, Log};
use atomos_qemu::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};
use atomos_qemu::verdict::{self, Verdict};
use atomos_secret::SecretBox;
use atomos_syscall::process::{ChildStatus, PidfdFlags, pidfd_ended_by, pidfd_open};
use atomos_syscall_process::process::Pid;

use super::ended::daemon_ended;
use super::lending::{DaemonLine, Taken};

/// The serial number of the `NVMe` disk a machine's floor asks for
/// ([`Beside::nvme`]), which QEMU needs of every `NVMe` disk: a name of
/// the test's own, which no machine's settings name a disk of its own by,
/// and each machine is given one such disk at most.
const NVME_SERIAL: &str = "atomos-test-nvme";

/// What a machine's journal is written into, beside its console: its
/// name's, `<name>.journal.export`, every start's entries appended
/// (docs/boot/testd.md, "Its journal, as it is written").
const JOURNAL: &str = "journal.export";

/// How long a TPM's manufacture is given: about 50 ms, and 0.35 s for the
/// first of a run, which makes the run's certificate authority -- the rest
/// is for a host under load. The host's clock is the one it keeps,
/// whatever the machine's.
const MANUFACTURING: Duration = Duration::from_secs(60);

/// How the machines of a run keep time (Q-266): on the processor of the
/// machine running them, with KVM -- or, for the long run, on QEMU's virtual
/// clock (`icount`), which leaps to the next timer whenever a machine idles,
/// every clock inside together, its processor emulated (measurement 0061).
/// `ATOMOS_TEST_CLOCK` says which: `real`, as without it, or `virtual`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Clock {
    Real,
    Virtual,
}

impl Clock {
    /// As `ATOMOS_TEST_CLOCK` says, or why it says nothing atomos knows.
    pub(crate) fn chosen() -> Result<Self, String> {
        Self::named(std::env::var("ATOMOS_TEST_CLOCK").ok().as_deref())
    }

    /// The clock a machine under test keeps: the one chosen, which a run
    /// has refused already where it is none atomos knows. The prober keeps
    /// the real one whatever is chosen: on the virtual clock, its patience
    /// with an answer passed in a moment of the real one, the answer still
    /// on its way, and it found nothing answering on any network.
    pub(crate) fn under_test() -> Self {
        Self::chosen().unwrap_or(Self::Real)
    }

    fn named(word: Option<&str>) -> Result<Self, String> {
        match word {
            None | Some("real") => Ok(Self::Real),
            Some("virtual") => Ok(Self::Virtual),
            Some(other) => Err(format!(
                "ATOMOS_TEST_CLOCK says {other:?}: it is `real` or `virtual`"
            )),
        }
    }

    /// How a machine keeping it is given its processors: KVM and the
    /// host's, or emulated on the virtual clock.
    fn accelerator(self) -> Accelerator {
        match self {
            Self::Real => Accelerator::Kvm,
            Self::Virtual => Accelerator::Emulated,
        }
    }

    /// How many times as long anything is waited for: as long as its
    /// accelerator says ([`Accelerator::slower`]).
    pub(crate) fn slower(self) -> u32 {
        self.accelerator().slower()
    }
}

/// The firmware every machine of a run starts in -- Secure Boot always,
/// enforced (owner, 2026-12-13): Debian's OVMF built for Secure Boot,
/// starting from these variables, which enrol a project's db certificate
/// ([`super::enrolling`]); on QEMU's Q35, with the system management mode
/// it keeps its variables in and its flash secure, as that build needs. Its
/// first bus is the one the image's bindings name slots of, the same slots
/// on every machine.
#[derive(Debug)]
pub(crate) struct Firmware {
    /// The variable store it starts from.
    variables: Vec<u8>,
    /// What the kernel of a machine started on it says of Secure Boot, as
    /// its variables have it: read from them by [`Self::of`], the one way
    /// a run's firmware is made, so that no caller can say otherwise.
    secure_boot: Verdict,
}

impl Firmware {
    /// The firmware that starts from the store `variables`, and what its
    /// machines' kernels are to say of Secure Boot, read from it
    /// ([`atomos_qemu::variables::Store::secure_boot`]).
    ///
    /// # Errors
    ///
    /// `variables` is no OVMF variable store.
    pub(crate) fn of(variables: Vec<u8>) -> Result<Self, Error> {
        let secure_boot = Verdict::of(
            atomos_qemu::variables::read(&variables)
                .map_err(|error| anyhow!("the firmware's variables: {}", said(&error)))?
                .secure_boot(),
        );
        Ok(Self {
            variables,
            secure_boot,
        })
    }

    /// The variable store it starts from.
    pub(crate) fn variables(&self) -> &[u8] {
        &self.variables
    }

    /// What its machines' kernels are to say of Secure Boot, as a test
    /// reads it.
    #[cfg(test)]
    pub(crate) const fn secure_boot(&self) -> Verdict {
        self.secure_boot
    }

    /// A firmware for a test that starts no machine on it: `variables` as
    /// given, unread, and its machines held to Secure Boot enforced.
    #[cfg(test)]
    pub(crate) const fn enforcing_unread(variables: Vec<u8>) -> Self {
        Self {
            variables,
            secure_boot: Verdict::Enabled,
        }
    }
}

/// A machine to start.
#[derive(Debug)]
pub(crate) struct Machine<'a> {
    /// What it is called in what this command says, and in its files.
    pub(crate) name: &'a str,
    /// Its disk, the one it has: a qcow2 -- written around a UKI, or over a
    /// disk image -- which it starts from, as a machine starts from its own.
    pub(crate) disk: &'a Path,
    /// The logical sector its disk is presented in: the one it is laid out
    /// in (decision 0133).
    pub(crate) sector: atomos_image::sector::Size,
    /// How much memory it gets, in mebibytes.
    pub(crate) memory: NonZeroU64,
    /// How many processors it gets.
    pub(crate) processors: NonZeroU32,
    /// The clock it keeps.
    pub(crate) clock: Clock,
    /// The firmware it starts in.
    pub(crate) firmware: &'a Firmware,
    /// Its cards, in the order QEMU names them `card<n>` in.
    pub(crate) cards: Vec<Card>,
    /// Files handed to it through QEMU's firmware configuration device, by
    /// the name it finds each under `opt/de.ts13.atomos/`.
    pub(crate) handed: Vec<(&'static str, PathBuf)>,
    /// How the vault it opens at boot is opened, where it has one.
    pub(crate) vault: Option<Opened<'a>>,
    /// Files of systemd's credentials handed to it through its firmware,
    /// each `io.systemd.credential:<name>=<value>`: systemd keeps them under
    /// `/run/credentials/@system` (the claims a run leaves out, Q-187).
    pub(crate) credentials: Vec<PathBuf>,
    /// Its lines to the harness: ports of QEMU's virtio console.
    pub(crate) lines: Lines,
    /// The blank disks it is started with beside its own.
    pub(crate) beside: Beside,
    /// Its display adapter: one for a machine something shows on the
    /// screen of, as its image's world says, none for the rest.
    pub(crate) display: Display,
}

/// The blank disks a machine is started with beside its own: raw files of
/// the run's own, which it writes.
#[derive(Debug, Default)]
pub(crate) struct Beside {
    /// The disks the test stands in for the file systems it mounts by label
    /// or UUID (M3.24).
    pub(crate) stood_in: Vec<PathBuf>,
    /// The `NVMe` disk the floor its image is held to asks for, where it
    /// asks for one (Q-513): after every other disk -- in the first slot
    /// free, as they are, so that it moves none of them and no card bound
    /// to a slot -- which nothing of the machine's mounts or makes a pool
    /// on.
    pub(crate) nvme: Option<PathBuf>,
}

/// A machine's lines to the harness: ports of QEMU's virtio console, none
/// by default.
#[derive(Debug, Clone, Default)]
pub(crate) struct Lines {
    /// The line its daemon is asked on, and says on it what it says, where
    /// it has one (docs/boot/testd.md, "Asked on its line", "Said on its
    /// line"): made before it starts, so that what asks it from beside the
    /// run -- the hub's pulls ([`super::pulling`]) -- holds the line before
    /// the machine is up, and taken up as it starts. A machine without one
    /// is never waited for to say a daemon's line.
    pub(crate) asked: Option<Arc<DaemonLine>>,
    /// The hypervisor's socket of the machine on the virtual clock whose
    /// time it keeps as the world's, where it keeps one: a port the harness
    /// answers that machine's time on ([`super::timekeeping`]) -- a
    /// prober's, where the machine it stands beside keeps a time no clock
    /// outside it keeps pace with.
    pub(crate) timekeeping: Option<PathBuf>,
}

/// What a machine's vault is handed at boot by the test, which stands in
/// for what atomos Setup, the machine's hypervisor or a person at its
/// console would hand it, of the copy the test made (Q-170): the image's
/// key the stand-in for atomos Setup installs the device's vault with at
/// the first start, and what opens it at every start after.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Opened<'a> {
    /// The credential `atomos.test.setup`, from a file in the run's
    /// directory, which only this user can read -- never on QEMU's command
    /// line, which every user of the machine can: the stand-in for atomos
    /// Setup installs the device's vault with it at the first start -- the
    /// device's own key sealed to the TPM, or wrapped under the image's key
    /// (decision 0258, D-20261224-0120) -- and, where the TPM opens the
    /// vault, starts the machine again: that one reboot is let through, in
    /// place.
    pub(crate) installed: &'a Path,
    /// What opens it at every start after.
    pub(crate) by: By<'a>,
}

/// What opens a machine's vault at every start after its installation.
#[derive(Debug, Clone, Copy)]
pub(crate) enum By<'a> {
    /// Its TPM, by the seal the installation made: nothing handed.
    Tpm,
    /// The credential `atomos.vault`, from such a file.
    Credential(&'a Path),
    /// Typed on its serial line each time it asks.
    Typed(&'a SecretBox<str>),
}

/// What systemd's console agent says each time it asks for a password: the
/// passphrase is typed [`READ_AFTER`] later, once the agent reads the line
/// -- what arrives before it does is lost.
const ASKED: &str = "Starting password query on /dev/ttyS0";

/// How long after it asked the console agent reads the line: a second.
pub(super) const READ_AFTER: Duration = Duration::from_secs(1);

/// A passphrase typed at a machine's console when it asks for one.
struct Typing {
    /// The serial line's socket, connected once it is first typed at.
    socket: PathBuf,
    stream: Option<UnixStream>,
    line: SecretBox<str>,
    /// How many of its questions were answered.
    answered: usize,
    /// Since when a question has waited for its answer.
    asked: Option<Instant>,
}

impl Typing {
    /// When the passphrase is typed, where a question waits for it: a
    /// [`READ_AFTER`] after it was asked.
    fn due(&self) -> Option<Instant> {
        self.asked.map(|since| since + READ_AFTER)
    }

    /// Type the passphrase where `said` -- everything it said -- asks for it
    /// and it was not typed yet, on its serial line's socket in `directory`.
    fn answer(&mut self, directory: &Directory, said: &str) -> Result<(), std::io::Error> {
        let asked = said.matches(ASKED).count();
        if asked <= self.answered {
            self.asked = None;
            return Ok(());
        }
        let since = *self.asked.get_or_insert_with(Instant::now);
        if since.elapsed() < READ_AFTER {
            return Ok(());
        }
        if self.stream.is_none() {
            let stream = UnixStream::connect(directory.address(&self.socket)?)?;
            // What the machine says goes to whoever is connected as well as
            // to the log, and a line nobody reads stops it once the socket is
            // full: read and thrown away, until QEMU closes it.
            let mut reading = stream.try_clone()?;
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut reading, &mut std::io::sink());
            });
            self.stream = Some(stream);
        }
        if let Some(stream) = &mut self.stream {
            stream.write_all(self.line.expose_secret().as_bytes())?;
            stream.write_all(b"\r")?;
        }
        self.answered = asked;
        self.asked = None;
        Ok(())
    }

    /// Where `vault` is typed at the machine's console, the passphrase typed
    /// on its serial line's `socket`: nothing otherwise.
    fn at(vault: Option<Opened<'_>>, socket: Option<PathBuf>) -> Option<Self> {
        match (vault.map(|vault| vault.by), socket) {
            (Some(By::Typed(line)), Some(socket)) => Some(Self {
                socket,
                stream: None,
                line: SecretBox::new(Box::from(line.expose_secret())),
                answered: 0,
                asked: None,
            }),
            _ => None,
        }
    }
}

impl std::fmt::Debug for Typing {
    /// Without what is typed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Typing")
            .field("socket", &self.socket)
            .field("answered", &self.answered)
            .finish_non_exhaustive()
    }
}

/// What a machine is started on: its firmware's variables, written, and its
/// TPM, running.
#[derive(Debug)]
struct Readied {
    variables: PathBuf,
    emulator: Emulator,
}

/// A machine's TPM running: `swtpm`, and where its state is.
#[derive(Debug)]
struct Emulator {
    process: Child,
    tpm: Tpm,
}

/// A machine running, and stopped when this is dropped: a machine left
/// running holds its memory until somebody notices -- and its TPM with it,
/// its state taken away.
#[derive(Debug)]
pub(crate) struct Running {
    name: String,
    /// The directory QEMU was started in, held open: every socket below it
    /// is reached through it.
    directory: Directory,
    /// Its QEMU, held by its pidfd.
    guest: Hypervisor,
    /// Its TPM, stopped after the machine when this is dropped.
    tpm: Emulator,
    /// Its serial console, followed as QEMU writes it: what the kernel,
    /// systemd and the journal say there.
    serial: Log,
    errors: PathBuf,
    /// Its hypervisor's socket.
    qmp: PathBuf,
    typing: Option<Typing>,
    /// The line to its daemon, where it has one ([`super::daemon_line`]),
    /// shared with what asks it beside the run ([`super::lending`]).
    daemon: Option<Arc<DaemonLine>>,
    /// The clock it keeps, which what is waited for is waited for by.
    clock: Clock,
    /// Whether a reboot it asks for still starts it again in place: until
    /// the start after the stand-in for atomos Setup's
    /// ([`Opened::installed`]).
    sealing: bool,
    /// Where in what it said each reboot or stop the test ordered began,
    /// and where the order ended -- none while it stands: a reboot it asks
    /// for that starts it again in place ([`Self::reboots_in_place`]), the
    /// sealing start's among them. Its daemon's clean end within one is that
    /// stop's, never the daemon's death ([`daemon_ended`]).
    ordered: std::cell::RefCell<Vec<(usize, Option<usize>)>>,
    /// What its kernel is to say of Secure Boot, and the store that says
    /// so: its firmware's, as it was written for it (decisions 0063, 0102).
    secure_boot: (Verdict, PathBuf),
}

/// Which of a machine's lines a watch reads: its serial console, or its
/// daemon's own line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Heard {
    /// Its serial console.
    Console,
    /// Its daemon's own line.
    Daemon,
}

impl Machine<'_> {
    /// Whether its vault is sealed to its TPM at its first start, which the
    /// stand-in for atomos Setup ends by starting it again
    /// ([`Opened::installed`]).
    fn sealed(&self) -> bool {
        matches!(self.vault, Some(Opened { by: By::Tpm, .. }))
    }

    /// Its hypervisor's socket, its files in `at`: what a disturbance asks
    /// it on, and the harness its clock where the world keeps that.
    pub(crate) fn monitor_in(&self, at: &Path) -> PathBuf {
        at.join(format!("{}.qmp.sock", self.name))
    }

    /// The world's clock answered on its port, where it has one: the time
    /// of the machine it keeps (decision 0132), from a thread of its own.
    ///
    /// # Errors
    ///
    /// `directory`, the run's, cannot be opened.
    fn timekept(&self, directory: &Path, described: &machine::Machine) -> Result<(), Error> {
        match (
            described.port(CLOCK_PORT).and_then(Port::socket),
            &self.lines.timekeeping,
        ) {
            (Some(port), Some(machine)) => {
                super::timekeeping::answering(directory, port.to_owned(), machine.clone())
            }
            _ => Ok(()),
        }
    }

    /// Start it in `directory`, the run's, which every socket of its is below
    /// -- its wires, its switches' and its providers' ends among them -- with
    /// its files in `at`, `directory` itself or a directory below it: its
    /// TPM first, a fresh one, then the machine.
    ///
    /// # Errors
    ///
    /// The firmware's variables could not be written, or its TPM or QEMU
    /// not started.
    pub(crate) fn start(&self, directory: &Path, at: &Path) -> Result<Running, Error> {
        let opened = Directory::open(directory)
            .with_context(|| format!("opening {}", directory.display()))?;
        let readied = self.readied(at)?;
        let described = self.described(directory, at, &readied.variables, &readied.emulator.tpm);
        let errors = at.join(format!("{}.qemu.log", self.name));
        let log =
            File::create(&errors).with_context(|| format!("creating {}", errors.display()))?;
        // QEMU started by its machine, which alone names it and what it is
        // told (atomos-qemu's start, roadmap M0.265).
        let guest = described
            .started(std::env::vars_os(), &log)
            .map_err(|error| anyhow!("{}: {}", self.name, said(&error)))?;
        let (serial, socket) = match &described.serial {
            Serial::Socket { socket, log, .. } => (log.clone(), Some(socket.clone())),
            Serial::Logged { log } => (log.clone(), None),
        };
        // Its line to its daemon connected at once -- its socket listens
        // from before QEMU starts: the daemon's first word waits for it --
        // and shared with what asks the machine beside the run.
        let daemon = DaemonLine::taken_by(
            self.lines.asked.as_ref(),
            (self.name, self.clock),
            (directory, described.port(TESTD_PORT)),
            (&serial, &errors, guest.as_fd()),
        )?;
        self.timekept(directory, &described)?;
        let serial =
            Log::followed(&serial).with_context(|| format!("following {}", serial.display()))?;
        Ok(Running {
            name: self.name.to_owned(),
            directory: opened,
            guest,
            tpm: readied.emulator,
            serial,
            errors,
            qmp: described.monitor,
            typing: Typing::at(self.vault, socket),
            daemon,
            clock: self.clock,
            sealing: self.sealed(),
            ordered: std::cell::RefCell::new(if self.sealed() {
                vec![(0, None)]
            } else {
                Vec::new()
            }),
            secure_boot: (self.firmware.secure_boot, readied.variables),
        })
    }

    /// What it starts on, in `at`: its firmware's variables, written, and
    /// its TPM, running.
    ///
    /// # Errors
    ///
    /// The variables could not be written, or the TPM not started.
    fn readied(&self, at: &Path) -> Result<Readied, Error> {
        let variables = at.join(format!("{}.vars.fd", self.name));
        std::fs::write(&variables, &self.firmware.variables)
            .with_context(|| format!("writing the firmware's variables to {}", at.display()))?;
        let tpm = Tpm::named(at, &format!("{}.tpm", self.name))?;
        let emulator = emulated(tpm).with_context(|| format!("starting {}'s TPM", self.name))?;
        Ok(Readied {
            variables,
            emulator,
        })
    }

    /// What it is, started in `directory`, its files in `at`, on the
    /// `variables` and the `tpm` it was readied with: started from its one
    /// disk, never written, first in its firmware's order, the disks the
    /// test stands in for its mounts after it, and the `NVMe` disk its floor
    /// asks for after them; its cards; a reboot it asks
    /// for ending QEMU (a disturbance starts it again in place); its serial
    /// line a socket as well where its passphrase is typed at it.
    pub(super) fn described(
        &self,
        directory: &Path,
        at: &Path,
        variables: &Path,
        tpm: &Tpm,
    ) -> machine::Machine {
        let file = |kind: &str| at.join(format!("{}.{kind}", self.name));
        let log = file("serial.log");
        let mut credentials: Vec<Credential> = Vec::new();
        if let Some(vault) = self.vault {
            credentials.push(Credential::File(vault.installed.to_owned()));
            if let By::Credential(file) = vault.by {
                credentials.push(Credential::File(file.to_owned()));
            }
        }
        credentials.extend(self.credentials.iter().cloned().map(Credential::File));
        let disk = |file: &Path, format, written, boot_order| Disk {
            file: file.to_owned(),
            format,
            bus: Bus::Virtio,
            slot: None,
            serial: None,
            written,
            boot_order,
            block: BLOCK,
            physical: BLOCK,
        };
        let mut disks = vec![Disk {
            block: self.sector.block(),
            ..disk(self.disk, Format::Qcow2, Written::Discarded, Some(0))
        }];
        disks.extend(
            self.beside
                .stood_in
                .iter()
                .map(|stood_in| disk(stood_in, Format::Raw, Written::Kept, None)),
        );
        disks.extend(self.beside.nvme.iter().map(|nvme| Disk {
            bus: Bus::Nvme,
            // The one number it is ever given, which reads as one: without
            // it, [`machine::Machine::slots`] refuses the machine, naming
            // the disk, so no machine starts without it.
            serial: NVME_SERIAL.parse().ok(),
            ..disk(nvme, Format::Raw, Written::Kept, None)
        }));
        machine::Machine {
            accelerator: self.clock.accelerator(),
            processor: Processor::Newest,
            withheld: Vec::new(),
            processors: self.processors,
            memory: self.memory,
            identity: Identity::Virtual,
            // Until the start after the stand-in for atomos Setup's, where
            // the test stands in for it: then as every other machine's.
            reboot: if self.sealed() {
                Reboot::Restarts
            } else {
                Reboot::Ends
            },
            start: Start::Running,
            clock: None,
            directory: directory.to_owned(),
            variables: variables.to_owned(),
            tpm: Some(tpm.clone()),
            serial: match self.vault.map(|vault| vault.by) {
                Some(By::Typed(_)) => Serial::Socket {
                    socket: file("serial.sock"),
                    log,
                    listens: true,
                },
                Some(By::Credential(_) | By::Tpm) | None => Serial::Logged { log },
            },
            // Its hypervisor, which a disturbance asks (Q-187): its cables,
            // its reset button, what a reboot does.
            monitor: self.monitor_in(at),
            disks,
            cards: self.cards.clone(),
            handed: self
                .handed
                .iter()
                .map(|(name, file)| Handed {
                    name: (*name).to_owned(),
                    file: file.clone(),
                })
                .collect(),
            credentials,
            // Its journal, as it is written, beside its console: kept with it
            // where the run fails (the Manual's "The machines' consoles").
            ports: [
                (self.lines.asked.is_some(), TESTD_PORT, "asked.sock"),
                (self.lines.timekeeping.is_some(), CLOCK_PORT, "clock.sock"),
            ]
            .into_iter()
            .filter(|(wanted, _, _)| *wanted)
            .map(|(_, name, socket)| Port {
                name: name.to_owned(),
                end: End::Socket(file(socket)),
                // What its daemon says comes back on its line, a record a
                // line (docs/boot/testd.md, "Said on its line").
                log: (name == TESTD_PORT).then(|| file("testd.log")),
            })
            .chain([Port {
                name: JOURNAL_PORT.to_owned(),
                end: End::File(file(JOURNAL)),
                log: None,
            }])
            .collect(),
            display: self.display,
            // Its GPU's one monitor as QEMU makes it up: a configuration
            // says nothing of a monitor's size.
            monitors: None,
            vbe_writes: None,
            measurement: None,
            sound: Sound::None,
        }
    }
}

impl Running {
    /// Pull the cable of its card `index` out, or plug it back in.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn cable(&self, index: usize, plugged: bool) -> Result<(), Error> {
        self.take_back();
        self.hypervisor(|qmp| monitor::cable(qmp, &format!("card{index}"), plugged))
    }

    /// Press its reset button: started again at once, nothing shut down --
    /// its line the run's first, and the reset declared on it, as the reset
    /// may cut the record in flight there ([`super::daemon_line::Line::resetting`]).
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn reset(&mut self) -> Result<(), Error> {
        self.take_back();
        if let Some(daemon) = self.taken() {
            daemon.line().resetting();
        }
        self.hypervisor(monitor::reset)
    }

    /// Stop it where it is, or let it run on from there: to the machines
    /// beside it, stopped, a machine gone -- its line to its daemon the
    /// run's first ([`Self::take_back`]): no pull's ask is left under way on
    /// a machine that cannot answer it.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn paused(&self, paused: bool) -> Result<(), Error> {
        self.take_back();
        self.hypervisor(|qmp| monitor::paused(qmp, paused))
    }

    /// Whether QEMU has ended: what its daemon's line logged is then all it
    /// ever will.
    fn ended(&mut self) -> bool {
        matches!(self.guest.ended(), Ok(Some(_)))
    }

    /// Have a reboot it asks for start it again in place, or end it, as it
    /// does unless told -- its line to its daemon the run's first
    /// ([`Self::take_back`]), as a reboot ends the ask under way.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn reboots_in_place(&self, in_place: bool) -> Result<(), Error> {
        self.take_back();
        self.hypervisor(|qmp| monitor::reboots_in_place(qmp, in_place))?;
        // Where the order begins or ends in what its console said: as much
        // as it has said, read as [`Self::console`] reads it.
        let at =
            String::from_utf8_lossy(&std::fs::read(self.serial.path()).unwrap_or_default()).len();
        ordering(&mut self.ordered.borrow_mut(), in_place, at);
        Ok(())
    }

    /// Its hypervisor asked as `asking` asks it, at its socket's address --
    /// and why not, said with the socket's own path rather than the
    /// address, which names nothing once this process has ended.
    ///
    /// # Errors
    ///
    /// Its socket is not below the directory QEMU was started in, its
    /// address is longer than a socket's holds, or its hypervisor could not
    /// be asked.
    fn hypervisor(
        &self,
        asking: impl FnOnce(&Path) -> Result<(), monitor::Error>,
    ) -> Result<(), Error> {
        let address = self
            .directory
            .address(&self.qmp)
            .with_context(|| format!("{}'s hypervisor", self.name))?;
        asking(&address).map_err(|error| {
            anyhow!(
                "{}'s hypervisor at {}: {}",
                self.name,
                self.qmp.display(),
                said(&error)
            )
        })
    }

    /// Say `line` to its daemon, and wait until it says a line `answered`
    /// recognises, after it was said: that line.
    ///
    /// # Errors
    ///
    /// It has no line to its daemon, the line cannot be written, or what its
    /// daemon said cannot be read ([`Self::said`]); or as [`Self::until`].
    pub(crate) fn told(
        &mut self,
        line: &str,
        patience: Duration,
        answered: impl Fn(&str) -> bool,
    ) -> Result<String, Error> {
        let found = |since: &str| since.lines().find(|line| answered(line)).map(str::to_owned);
        let since = self.told_through(line, patience, &|since| found(since).is_some())?;
        found(&since).ok_or_else(|| anyhow::anyhow!("{line:?} was answered and then not"))
    }

    /// Say `line` to its daemon, and wait until the whole lines it says
    /// after it was said hold what `answered` recognises -- an answer of
    /// several lines among them: those lines.
    ///
    /// # Errors
    ///
    /// As [`Self::told`].
    pub(crate) fn told_through(
        &mut self,
        line: &str,
        patience: Duration,
        answered: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error> {
        // The line the run's before what it said is measured: a pull's
        // answer to the ask under way is said before the line is.
        self.take_back();
        let from = self.said()?.len();
        self.tell(line)?;
        let since = |said: &str| -> String {
            let since = said.get(from..).unwrap_or_default();
            since[..since.rfind('\n').map_or(0, |end| end + 1)].to_owned()
        };
        let said = self.until(&format!("an answer to {line:?}"), patience, |said| {
            answered(&since(said))
        })?;
        Ok(since(&said))
    }

    /// Say `line` to its daemon (docs/boot/testd.md, "Asked on its line"):
    /// once its line is connected, which it is waited for.
    ///
    /// # Errors
    ///
    /// It has no line to its daemon, the line could not be connected, or it
    /// cannot be written.
    pub(crate) fn tell(&mut self, line: &str) -> Result<(), Error> {
        let Some(daemon) = self.taken() else {
            bail!("{} has no line to its daemon", self.name);
        };
        self.take_back();
        daemon.line().tell(&self.name, line)
    }

    /// Its line to its daemon as it took it up, where it has one.
    fn taken(&self) -> Option<Arc<Taken>> {
        self.daemon.as_ref().and_then(|daemon| daemon.taken())
    }

    /// Its line to its daemon lent to the hub's pulls, where it has one
    /// ([`DaemonLine`]): once the run has read its round, until the run
    /// takes it back.
    pub(crate) fn lend(&self) {
        if let Some(daemon) = &self.daemon {
            daemon.lend();
        }
    }

    /// Its line to its daemon the run's again, for good, where it lent it
    /// ([`DaemonLine::take_back`]): once the prober has asked what it asks,
    /// and before the run's every word or act on the machine -- what it
    /// tells its daemon, its cables, its reset button, its pause and how it
    /// reboots -- the ask under way, where the pulls have one, answered
    /// first, within the time an ask is given ([`super::pulling::UNANSWERED`])
    /// on its clock.
    pub(crate) fn take_back(&self) {
        if let Some(daemon) = &self.daemon {
            daemon.take_back(super::pulling::UNANSWERED.saturating_mul(self.clock.slower()));
        }
    }

    /// Its line to its daemon the run's again, for good, as
    /// [`Self::take_back`] takes it -- where it is the hub of machines
    /// beside it, once each has said its round's summary, within a round's
    /// time ([`super::ANSWERING`]) on its clock: the pulls serve what those
    /// rounds claim of their backups, however soon the prober is done.
    ///
    /// # Errors
    ///
    /// A machine beside it stopped or halted, or one had not said its
    /// summary when the round's time was over: which, with what it said
    /// last ([`DaemonLine::served`]). The line is taken back all the same.
    pub(crate) fn pulls_served(&self) -> Result<(), Error> {
        let served = self
            .daemon
            .as_ref()
            .map_or(Ok(()), |daemon| daemon.served(super::ANSWERING));
        self.take_back();
        served
    }

    /// The line to its daemon, shared, where it has one: what a hub of
    /// machines beside it waits on for their rounds
    /// ([`DaemonLine::pulls`]).
    pub(crate) fn daemon(&self) -> Option<Arc<DaemonLine>> {
        self.daemon.clone()
    }

    /// Everything its daemon has said on its line so far, each line whole
    /// and ended (docs/boot/testd.md, "Said on its line"): nothing where it
    /// has no line.
    ///
    /// # Errors
    ///
    /// The line's log holds what is no record, as [`super::daemon_line::Line::said`] says; or
    /// its console breaks the Secure Boot its firmware's store gives
    /// ([`Self::console`]).
    pub(crate) fn said(&mut self) -> Result<String, Error> {
        self.console()?;
        let ended = self.ended();
        match self.taken() {
            Some(daemon) => daemon.line().said(&self.name, ended),
            None => Ok(String::new()),
        }
    }

    /// Everything said on its serial console so far -- the kernel's,
    /// systemd's and the journal's lines, never read for an answer; every
    /// reading of it is this one -- where every boot of it runs under the Secure
    /// Boot its firmware's store gives, as its kernel says
    /// ([`verdict::breach`], decisions 0063 and 0102): the whole log, read
    /// now.
    ///
    /// # Errors
    ///
    /// A boot of it said another verdict, or went on without saying one:
    /// naming the line, the store, and the decisions it breaks.
    pub(crate) fn console(&self) -> Result<String, Error> {
        let said = String::from_utf8_lossy(&std::fs::read(self.serial.path()).unwrap_or_default())
            .into_owned();
        self.held_to_its_verdict(&said)?;
        Ok(said)
    }

    /// That every boot of what it said, `said`, runs under the Secure Boot
    /// its firmware's store gives, as its kernel says ([`verdict::breach`]).
    ///
    /// # Errors
    ///
    /// A boot of it said another verdict, or went on without saying one.
    fn held_to_its_verdict(&self, said: &str) -> Result<(), Error> {
        let (expected, variables) = &self.secure_boot;
        if let Some(breach) = verdict::breach(*expected, said) {
            bail!(
                "{}: {}",
                self.name,
                verdict::refusal(*expected, breach, variables)
            );
        }
        Ok(())
    }

    /// What its daemon has said on its line, read for a watch: every whole
    /// record.
    ///
    /// # Errors
    ///
    /// It has no line, the line could not be connected, or its log holds
    /// what is no record ([`super::daemon_line::Line::said`]).
    fn heard(&mut self) -> Result<String, Error> {
        let ended = self.ended();
        let Some(daemon) = self.taken() else {
            bail!("{} has no line its daemon says anything on", self.name);
        };
        daemon.line().heard(&self.name, ended)
    }

    /// What it said last on its console, and its daemon on its line, and
    /// where all of each is: for why a wait ended without what it waited
    /// for.
    fn last_words(&self) -> String {
        let daemon = self.taken().map(|daemon| {
            let line = daemon.line();
            (line.whole(), line.log().to_owned())
        });
        last_words(
            (&self.serial.text(), self.serial.path()),
            daemon
                .as_ref()
                .map(|(whole, log)| (whole.as_str(), log.as_path())),
        )
    }

    /// Wait until `enough` is true of what its daemon said, and answer what
    /// its console asks.
    ///
    /// # Errors
    ///
    /// A boot of it breached the Secure Boot its firmware's store gives
    /// ([`Self::said`]); it stopped, it
    /// halted, or `patience` ran out first: what it said last,
    /// and what QEMU said when it stopped. A halted machine says nothing more
    /// and QEMU goes on running it, so its kernel's last line, [`HALTED`], is
    /// an end as QEMU's own is -- never `patience` waited out on a machine
    /// that a failed unit's `FailureAction=halt` stopped seconds into its
    /// boot. Or what its daemon said could not be read, as
    /// [`Self::watched`] says.
    pub(crate) fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: impl FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        self.until_told(Heard::Daemon, waiting_for, patience, &[], enough)
    }

    /// [`Self::until`], `enough` asked of what `heard` reads, and looked at
    /// again also each time one of `told` says something ([`Log::until`]):
    /// for what it is waited for that the world says, not the machine -- a
    /// provider's session come up.
    ///
    /// # Errors
    ///
    /// As [`Self::until`].
    pub(crate) fn until_told(
        &mut self,
        heard: Heard,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: impl FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        match self.watched(heard, waiting_for, patience, told, enough)? {
            Watched::Enough(said) => Ok(said),
            Watched::Waited(_) => bail!(
                "{} did not get as far as {waiting_for} in {}{}",
                self.name,
                atomos_output::duration(patience * self.clock.slower()),
                self.last_words()
            ),
        }
    }

    /// [`Self::watched`] of its daemon's line, looked at again also each
    /// time one of `told` says something, as a line of a hub's
    /// ([`super::pulling::Line`]): everything its daemon said, however the
    /// watch ended.
    ///
    /// # Errors
    ///
    /// As [`Self::watched`].
    pub(crate) fn watch(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        self.watched(Heard::Daemon, waiting_for, patience, told, enough)
            .map(Watched::said)
    }

    /// [`Self::until`], `enough` asked of what `heard` reads.
    ///
    /// # Errors
    ///
    /// As [`Self::until`].
    fn until_heard(
        &mut self,
        heard: Heard,
        waiting_for: &str,
        patience: Duration,
        enough: impl FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        self.until_told(heard, waiting_for, patience, &[], enough)
    }

    /// Watch what `heard` reads -- its daemon's line, or its console -- until
    /// `enough` is true of it or `patience` is over, answering what its
    /// console asks as [`Self::until`] does: everything read, and which of
    /// the two ended the watch. The console is read either way, for what it
    /// asks, a halt and the start after the stand-in for atomos Setup's.
    ///
    /// Waited for on the kernel's word ([`Log::until`]): what it said is
    /// looked at first, then each time a line of it has ended -- a line
    /// reaches the log in many writes, and what is looked for is in whole
    /// lines -- when QEMU has ended, and when the patience is over or a
    /// passphrase it asked for is due; and also each time one of `told`
    /// says something, and, where what is read is its daemon's line, each
    /// time QEMU writes that line's log ([`super::daemon_line::Line::watched`]).
    ///
    /// # Errors
    ///
    /// It stopped or halted, as [`Self::until`] says it; a passphrase it
    /// asked for could not be typed; its console's log could not be read;
    /// or what its daemon said cannot be read: it has no line, the line
    /// could not be connected, or its log holds what is no record
    /// ([`Self::heard`]).
    fn watched(
        &mut self,
        heard: Heard,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        let deadline = Instant::now() + patience * self.clock.slower();
        let name = self.name.clone();
        let unread = || format!("reading {name}'s serial line");
        self.serial.read().with_context(unread)?;
        // Watched before the first look, so that what QEMU logs between a
        // look and the wait wakes it all the same.
        let answers = match (heard, self.taken()) {
            (Heard::Daemon, Some(daemon)) => {
                let line = daemon.line();
                Some(
                    line.watched()
                        .with_context(|| format!("watching {}", line.log().display()))?,
                )
            }
            _ => None,
        };
        let told: Vec<BorrowedFd<'_>> = told
            .iter()
            .copied()
            .chain(answers.as_ref().map(std::os::fd::AsFd::as_fd))
            .collect();
        // What ended the last wait, none before the first; how much of what
        // it said was whole lines at the last look; and the moment the last
        // wait was to end at. A wait that only grew a line not yet ended is
        // looked past -- unless its moment came, as a guest that writes
        // without ending its line would otherwise be watched past it.
        let mut ending = None;
        let mut looked = None;
        let mut woken = deadline;
        loop {
            let whole = self.serial.whole();
            if ending != Some(Ending::Grew) || looked != Some(whole) || Instant::now() >= woken {
                looked = Some(whole);
                if self.sealing && started_again_after_sealing(&self.serial.text()) {
                    self.reboots_in_place(false)?;
                    self.sealing = false;
                }
                let (halted, daemon, console) = {
                    let console = self.serial.text();
                    self.held_to_its_verdict(&console)?;
                    if let Some(typing) = &mut self.typing {
                        typing
                            .answer(&self.directory, &console)
                            .with_context(|| format!("typing at {}'s console", self.name))?;
                    }
                    (
                        console.contains(HALTED),
                        daemon_ended(&console, &self.ordered.borrow()),
                        (heard == Heard::Console).then(|| console.into_owned()),
                    )
                };
                let said = match console {
                    Some(console) => console,
                    None => self.heard()?,
                };
                if enough(&said) {
                    return Ok(Watched::Enough(said));
                }
                let qemu = self
                    .guest
                    .ended()
                    .with_context(|| format!("asking whether {}'s QEMU ended", self.name))?
                    .map_or(Qemu::Runs, |status| Qemu::Ended(Some(status)));
                gone(
                    (&self.name, waiting_for),
                    (qemu, &self.errors),
                    halted,
                    || self.last_words(),
                )?;
                if let Some(ended) = daemon {
                    bail!(
                        "{}'s test daemon ended before {waiting_for}: {ended}{}",
                        self.name,
                        self.last_words()
                    );
                }
                if Instant::now() >= deadline {
                    return Ok(Watched::Waited(said));
                }
            }
            let due = self.typing.as_ref().and_then(Typing::due);
            woken = due.map_or(deadline, |due| due.min(deadline));
            ending = Some(
                self.serial
                    .until(&self.guest, &told, woken)
                    .with_context(unread)?,
            );
        }
    }
}

/// [`Running::ordered`] once its hypervisor was told whether a reboot
/// starts the machine again in place, `in_place`, its console having said
/// `at` bytes: an order begins there where none stands, and the one that
/// stands ends there once the hypervisor is told no more -- told again
/// while one stands, it is the same order; told no more where none
/// stands, nothing ends.
fn ordering(ordered: &mut Vec<(usize, Option<usize>)>, in_place: bool, at: usize) {
    match (in_place, ordered.last_mut()) {
        (true, Some((_, None))) => {}
        (true, _) => ordered.push((at, None)),
        (false, Some((_, to @ None))) => *to = Some(at),
        (false, _) => {}
    }
}

/// A machine's QEMU as a watch of it finds it: going on, or ended -- how,
/// where the watch can still ask: one beside the run asks after the run
/// may have reaped it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Qemu {
    /// It runs.
    Runs,
    /// It ended, as said where known.
    Ended(Option<ChildStatus>),
}

/// Whether the machine `name` goes on, as every watch of it judges it --
/// the run's ([`Running::watched`]) and the pulls' beside it
/// ([`super::lending`]) -- before `waiting_for`: an error where its `qemu`
/// ended, with how and what QEMU said last in its log `errors`, or where its
/// kernel `halted` ([`HALTED`]); each with its `last_words`.
///
/// # Errors
///
/// Its QEMU ended, or its kernel halted.
pub(super) fn gone(
    (name, waiting_for): (&str, &str),
    (qemu, errors): (Qemu, &Path),
    halted: bool,
    last_words: impl FnOnce() -> String,
) -> Result<(), Error> {
    if let Qemu::Ended(status) = qemu {
        let how = status.map_or_else(String::new, |status| format!(" ({})", ended_as(status)));
        let said = std::fs::read_to_string(errors).unwrap_or_default();
        bail!(
            "{name} stopped{how} before {waiting_for}{}{}",
            said_last(&said, "QEMU said"),
            last_words()
        );
    }
    if halted {
        bail!("{name} halted before {waiting_for}{}", last_words());
    }
    Ok(())
}

/// How a program ended, as an error says it: its exit status, or the signal
/// that ended it.
fn ended_as(status: ChildStatus) -> String {
    match status {
        ChildStatus::Exited(code) => format!("exit status: {code}"),
        ChildStatus::Killed(signal) => format!("signal: {signal}"),
        ChildStatus::Dumped(signal) => format!("signal: {signal}, its memory dumped"),
    }
}

/// A machine whose daemon is asked on its line, as one under QEMU is
/// ([`Running`]): what a round, a disturbance and a breaking run hear from
/// it and ask of it, and the time it is given -- the one seam between what
/// the harness decides and the machine it decides it of, which a test's
/// scripted machine stands in for.
pub(crate) trait Asked {
    /// Everything its daemon said so far, a line each.
    ///
    /// # Errors
    ///
    /// When what it said cannot be read whole; under QEMU, also where what
    /// its console said breaks the Secure Boot its firmware's store gives
    /// ([`Running::said`]).
    fn said(&mut self) -> Result<String, Error>;

    /// Say `line` to its daemon.
    ///
    /// # Errors
    ///
    /// When it cannot be said.
    fn tell(&mut self, line: &str) -> Result<(), Error>;

    /// Wait, within `patience`, until `enough` is true of what its daemon
    /// said, and what it said.
    ///
    /// # Errors
    ///
    /// When it was not, in time.
    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error>;

    /// Say `line` to its daemon, and the first line it says after that
    /// `answered` recognises, within `patience`.
    ///
    /// # Errors
    ///
    /// When it cannot be said, or nothing was answered in time.
    fn told(
        &mut self,
        line: &str,
        patience: Duration,
        answered: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error>;

    /// [`Self::until`], `enough` asked of what `heard` reads, and looked at
    /// again also each time one of `told` says something: for what it is
    /// waited for that the world says, not the machine. A stand-in with no
    /// console and nothing of the world's to hear waits as [`Self::until`].
    ///
    /// # Errors
    ///
    /// As [`Self::until`].
    fn until_told(
        &mut self,
        _heard: Heard,
        waiting_for: &str,
        patience: Duration,
        _told: &[BorrowedFd<'_>],
        enough: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error> {
        self.until(waiting_for, patience, enough)
    }

    /// The time now, by which what it takes is measured.
    fn now(&self) -> Instant;

    /// Leave it `how_long` before asking again.
    fn pause(&mut self, how_long: Duration);
}

/// A machine under QEMU, as a round asks it.
impl Asked for Running {
    fn said(&mut self) -> Result<String, Error> {
        Running::said(self)
    }

    fn tell(&mut self, line: &str) -> Result<(), Error> {
        Running::tell(self, line)
    }

    fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error> {
        Running::until(self, waiting_for, patience, enough)
    }

    fn told(
        &mut self,
        line: &str,
        patience: Duration,
        answered: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error> {
        Running::told(self, line, patience, answered)
    }

    fn until_told(
        &mut self,
        heard: Heard,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &dyn Fn(&str) -> bool,
    ) -> Result<String, Error> {
        Running::until_told(self, heard, waiting_for, patience, told, enough)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&mut self, how_long: Duration) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the while a scenario lets pass: the cables kept out, the length of a \
                      disturbance, or the second between two questions to a guest whose state \
                      changes with no event the host hears"
        )]
        std::thread::sleep(how_long);
    }
}

/// How long a machine the test stands in for atomos Setup for is given to
/// seal its vault and start again (decision 0258): two starts, the
/// first ended by the stand-in.
const SEALING_START: Duration = Duration::from_mins(5);

/// `running`, each machine the test stands in for atomos Setup for waited
/// for past the start after its stand-in's, as its console says it
/// ([`Running::until`]), after which a reboot it asks for ends it: a
/// machine with no line to its daemon too.
///
/// # Errors
///
/// One stopped, halted or did not start again in [`SEALING_START`].
pub(crate) fn past_their_sealing_starts(mut running: Vec<Running>) -> Result<Vec<Running>, Error> {
    for machine in running.iter_mut().filter(|machine| machine.sealing) {
        machine.until_heard(
            Heard::Console,
            "its start after the stand-in for atomos Setup",
            SEALING_START,
            started_again_after_sealing,
        )?;
    }
    Ok(running)
}

/// Whether `said` shows a start after the stand-in for atomos Setup sealed
/// the vault: `atomos-init` speaking after its line.
pub(crate) fn started_again_after_sealing(said: &str) -> bool {
    said.find(atomos_test_image::fitting::SETUP_INSTALLED)
        .is_some_and(|at| said[at..].contains("atomos-init: "))
}

/// What a watch of a machine that neither stopped nor halted came to:
/// everything read of it, once that was enough, or once the watch's
/// patience was over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Watched {
    /// What it said was enough.
    Enough(String),
    /// The patience was over first.
    Waited(String),
}

impl Watched {
    /// Everything it said, however the watch ended.
    pub(crate) fn said(self) -> String {
        match self {
            Self::Enough(said) | Self::Waited(said) => said,
        }
    }
}

impl Drop for Running {
    /// The machine stopped, then its TPM: no machine runs on without it.
    /// Its line to its daemon let go first, where it lent it: a pull asking
    /// on it ends as the run's turn says, never as on a machine that stopped
    /// under it.
    fn drop(&mut self) {
        if let Some(daemon) = &self.daemon {
            daemon.let_go();
        }
        self.guest.stopped();
        self.tpm.stopped();
    }
}

impl Emulator {
    /// Stopped -- or found ended already, as QEMU let go of it -- and its
    /// state taken away. Once done, done again is nothing.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos test's own machine and its TPM, the product's children: looked at, killed and reaped by the tester as its run ends -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
    )]
    fn stopped(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = self.tpm.removed();
    }
}

impl Drop for Emulator {
    /// [`Emulator::stopped`], however the machine's start or run ended.
    fn drop(&mut self) {
        self.stopped();
    }
}

/// `tpm` emulated: readied afresh -- whatever an earlier start of the same
/// machine left taken away -- manufactured as a PC's TPM is, by the run's
/// manufacturer ([`atomos_qemu::tpm`]), and `swtpm` started on the socket
/// readied for it, saying what it says to its log after what its
/// manufacture said.
///
/// # Errors
///
/// Its state could not be made or manufactured, or `swtpm` not started.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos test's machine -- the TPM's emulator and its manufacturer -- started by the tester itself, a product's program and no test's (§3's clause for the testing programs, §15.9)"
)]
fn emulated(tpm: Tpm) -> Result<Emulator, Error> {
    tpm.removed()
        .and_then(|()| tpm.readied())
        .with_context(|| format!("making its state in {}", tpm.state().display()))?;
    File::create(tpm.log()).with_context(|| format!("creating {}", tpm.log().display()))?;
    manufactured(&tpm, MANUFACTURING)?;
    let listening = tpm
        .listening()
        .with_context(|| format!("listening on {}", tpm.socket().display()))?;
    let process = Command::new(SWTPM)
        .args(tpm.emulator())
        .current_dir(tpm.directory())
        // Its control channel: the socket bound for it, which QEMU can
        // connect to from now on.
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(listening)))
        .stdout(Stdio::null())
        .stderr(logged(&tpm)?)
        .spawn()
        .with_context(|| format!("starting {SWTPM}"))?;
    Ok(Emulator { process, tpm })
}

/// `tpm`, readied, manufactured within `patience`: `swtpm_setup` run in
/// its directory, with nothing of this process's environment but what
/// [`MANUFACTURING_ENVIRONMENT`] says.
///
/// # Errors
///
/// Its log could not be opened, `swtpm_setup` not started, or it failed or
/// did not end in `patience`: with what it said.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos test's machine -- the TPM's emulator and its manufacturer -- started by the tester itself, a product's program and no test's (§3's clause for the testing programs, §15.9)"
)]
fn manufactured(tpm: &Tpm, patience: Duration) -> Result<(), Error> {
    let setup = Command::new(SWTPM_SETUP)
        .args(tpm.manufacture())
        .current_dir(tpm.directory())
        .env_clear()
        .envs(MANUFACTURING_ENVIRONMENT)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(logged(tpm)?)
        .spawn();
    ended(setup, &tpm.log(), patience)
        .with_context(|| format!("{SWTPM_SETUP} manufacturing {}", tpm.state().display()))
}

/// Its log, open to be added to.
///
/// # Errors
///
/// Where it cannot be opened.
fn logged(tpm: &Tpm) -> Result<File, Error> {
    File::options()
        .create(true)
        .append(true)
        .open(tpm.log())
        .with_context(|| format!("opening {}", tpm.log().display()))
}

/// Wait for the program `started` to end well, for at most `patience`, and
/// stop it where it does not: its end waited for on its pidfd, opened while
/// it is unreaped, so that it names that child whatever reuses its ID.
///
/// # Errors
///
/// It did not start, it ended otherwise, or `patience` ran out: with what it
/// said in `log`.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos test's own machine and its TPM, the product's children: looked at, killed and reaped by the tester as its run ends -- a product's wait, no test's (CONTRIBUTING.md §5d rule 35)"
)]
fn ended(
    started: Result<Child, std::io::Error>,
    log: &Path,
    patience: Duration,
) -> Result<(), Error> {
    let mut program = started.context("starting it")?;
    let deadline = Instant::now() + patience;
    let said = || said_last(&std::fs::read_to_string(log).unwrap_or_default(), "it said");
    let ended = Pid::from_child(program.id())
        .ok_or(atomos_syscall_process::Errno::INVAL)
        .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()))
        .and_then(|process| pidfd_ended_by(&process, deadline));
    if !matches!(ended, Ok(true)) {
        let _ = program.kill();
        let _ = program.wait();
        ended.context("waiting for its end")?;
        bail!(
            "it did not end in {}{}",
            atomos_output::duration(patience),
            said()
        );
    }
    let status = program.wait().context("asking how it ended")?;
    if !status.success() {
        bail!("it ended ({status}){}", said());
    }
    Ok(())
}

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said and QEMU, not asked to end, goes on running it.
pub(super) const HALTED: &str = "reboot: System halted";

/// What a machine said last on its console -- `console`, all it said, and
/// its log -- and its daemon on its line, where it has one -- `daemon`,
/// every whole record, and the line's log -- and where all of each is: for
/// why a wait ended without what it waited for.
pub(super) fn last_words(
    (console, serial): (&str, &Path),
    daemon: Option<(&str, &Path)>,
) -> String {
    let (daemon_said, daemon_in) = match daemon {
        Some((whole, log)) => (
            said_last(whole, "its daemon said last"),
            format!("\nall its daemon said is in {}", log.display()),
        ),
        None => (String::new(), String::new()),
    };
    format!(
        "{}{daemon_said}\nall its console said is in {}{daemon_in}",
        said_last(console, "its console said last"),
        serial.display()
    )
}

/// The last lines of something said, under a label, for an error; nothing if
/// nothing was said.
fn said_last(said: &str, label: &str) -> String {
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    format!(
        "\n{label}:\n  {}",
        lines[lines.len().saturating_sub(15)..].join("\n  ")
    )
}

#[cfg(test)]
pub(super) mod tests;
