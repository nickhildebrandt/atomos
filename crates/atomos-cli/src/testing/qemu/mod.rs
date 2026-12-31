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

use std::fs::File;
use std::io::Write as _;
use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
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
    Handed, Identity, JOURNAL_PORT, Port, Processor, QEMU, Reboot, Serial, Sound, Start,
    TESTD_PORT, TRANSCRIPT_PORT, Written,
};
use atomos_qemu::monitor;
use atomos_qemu::serial::Log;
use atomos_qemu::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};
use atomos_qemu::verdict::{self, Verdict};
use atomos_secret::SecretBox;
use atomos_syscall::process::{ChildStatus, PidfdFlags, pidfd_open};
use atomos_syscall_process::process::Pid;

use super::ended::daemon_ended;
use super::lending::{DaemonLine, Ends, Taken};

/// The serial number of the `NVMe` disk a machine's floor asks for
/// ([`Beside::nvme`]), which QEMU needs of every `NVMe` disk: a name of
/// the test's own, which no machine's settings name a disk of its own by,
/// and each machine is given one such disk at most.
const NVME_SERIAL: &str = "atomos-test-nvme";

/// What a machine's journal is written into, beside its console: its
/// name's, `<name>.journal.export`, every start's entries appended
/// (docs/boot/testd.md, "Its journal, as it is written").
const JOURNAL: &str = "journal.export";

/// What a machine's test daemon's transcript is written into, beside its
/// console: its name's, `<name>.transcript`, every start's records appended
/// (docs/boot/testd.md, "Its transcript") -- what every line of the
/// daemon's the harness judges by is read from, never the console.
pub(crate) const TRANSCRIPT: &str = "transcript";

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

    /// How many times as long anything is waited for: once on the real
    /// clock; on the virtual one twenty times, as a boot took eight times
    /// as long idle (measurement 0061) and a busy machine emulated takes
    /// longer still.
    pub(crate) fn slower(self) -> u32 {
        match self {
            Self::Real => 1,
            Self::Virtual => 20,
        }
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
    /// Its display adapter: a machine's screen for a machine of the
    /// project's, none for the prober, which nothing shows on.
    pub(crate) display: Display,
    /// Whether the harness reads it on its first serial line, which its image
    /// names a console ([`atomos_test_image::fitting::read_on_its_serial_console`]).
    pub(crate) serial_console: bool,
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
    /// The line its daemon is asked on, where it has one (docs/boot/testd.md,
    /// "Asked on its line"): made before it starts, so that what asks it
    /// from beside the run -- the hub's pulls ([`super::pulling`]) -- holds
    /// the line before the machine is up, and taken up as it starts.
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
    /// Typed on its own serial line each time it asks, as a person at it
    /// types it there.
    Typed(&'a SecretBox<str>),
}

/// What systemd's password agent on the machine's own serial line says in
/// the journal, forwarded to the harness's line, each time it asks there
/// (decision 0031): the passphrase is typed there [`READ_AFTER`] later, once
/// the agent reads it -- what arrives before it does is lost.
const ASKED: &str = "Starting password query on /dev/ttyS0";

/// The file of the line the harness reads a machine on, after its name.
const HARNESS_LOG: &str = "serial.log";

/// The file of a machine's own serial line, after its name, where the
/// harness reads it on another: what its firmware and password agent said.
const OWN_LINE_LOG: &str = "own-line.serial.log";

/// How long after it asked the console agent reads the line: a second.
const READ_AFTER: Duration = Duration::from_secs(1);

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
    guest: Child,
    /// Its TPM, stopped after the machine when this is dropped.
    tpm: Emulator,
    serial: PathBuf,
    /// Its test daemon's transcript, and how far into it this start of
    /// QEMU began: what every line of the daemon's is read from.
    transcript: (PathBuf, u64),
    errors: PathBuf,
    /// Its hypervisor's socket.
    qmp: PathBuf,
    typing: Option<Typing>,
    /// The line to its daemon, where it has one: its socket, connected the
    /// first time something is said on it -- shared with what asks it
    /// beside the run ([`super::lending`]).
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
        // Read from where it ends now: a start before this one in the same
        // place said its own.
        let transcript = at.join(format!("{}.{TRANSCRIPT}", self.name));
        let transcribed_from = std::fs::metadata(&transcript).map_or(0, |file| file.len());
        // Its console's log made empty before QEMU starts, as QEMU makes it
        // empty again as it does: so that a wait that follows it from now
        // on ([`Running::watched`]) is never cut under its reader.
        let console = self.file_in(at, HARNESS_LOG);
        File::create(&console).with_context(|| format!("creating {}", console.display()))?;
        let guest = qemu(&described, log)
            .map_err(|error| anyhow!("{}: {}", self.name, said(&error)))?
            .spawn()
            .with_context(|| format!("starting {QEMU} for {}", self.name))?;
        let asked = described
            .port(TESTD_PORT)
            .and_then(Port::socket)
            .map(Path::to_owned);
        self.timekept(directory, &described)?;
        let (serial, socket) = self.read_and_typed(at, described.serial);
        // Its line to its daemon, shared with what asks the machine beside
        // the run, its QEMU held by its pidfd: taken while QEMU is this
        // process's child, unreaped, so that it names QEMU.
        let daemon = DaemonLine::taken_by(
            self.lines.asked.as_ref(),
            (self.name, self.clock),
            &Ends {
                directory,
                socket: asked.as_deref(),
                transcript: (&transcript, transcribed_from),
                serial: &serial,
                errors: &errors,
            },
            || held_by_its_pidfd(self.name, &guest),
        )?;
        Ok(Running {
            name: self.name.to_owned(),
            directory: opened,
            guest,
            tpm: readied.emulator,
            serial,
            transcript: (transcript, transcribed_from),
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

    /// Its file of `kind` in `at`, named after it.
    fn file_in(&self, at: &Path, kind: &str) -> PathBuf {
        at.join(format!("{}.{kind}", self.name))
    }

    /// The file its own serial line is kept in, after its name: the
    /// harness's where its image names that line a console.
    const fn own_line_log(&self) -> &'static str {
        if self.serial_console {
            HARNESS_LOG
        } else {
            OWN_LINE_LOG
        }
    }

    /// The file in `at` the harness reads it by ([`HARNESS_LOG`]), and the
    /// socket of its own line, `serial`, where a passphrase is typed at one.
    fn read_and_typed(&self, at: &Path, serial: Serial) -> (PathBuf, Option<PathBuf>) {
        let socket = match serial {
            Serial::Socket { socket, .. } => Some(socket),
            Serial::Logged { .. } => None,
        };
        (self.file_in(at, HARNESS_LOG), socket)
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

    /// Its ports in `at`: its lines to the harness it asks for, its
    /// journal, as it is written, beside its console -- kept with it where
    /// the run fails (the Manual's "The machines' consoles") -- and its
    /// daemon's transcript, which its judge reads (docs/boot/testd.md, "Its
    /// transcript").
    fn ports(&self, at: &Path) -> Vec<Port> {
        let file = |kind: &str| self.file_in(at, kind);
        [
            (self.lines.asked.is_some(), TESTD_PORT, "asked.sock"),
            (self.lines.timekeeping.is_some(), CLOCK_PORT, "clock.sock"),
        ]
        .into_iter()
        .filter(|(wanted, _, _)| *wanted)
        .map(|(_, name, socket)| Port {
            name: name.to_owned(),
            end: End::Socket(file(socket)),
        })
        .chain([
            Port {
                name: JOURNAL_PORT.to_owned(),
                end: End::File(file(JOURNAL)),
            },
            Port {
                name: TRANSCRIPT_PORT.to_owned(),
                end: End::File(file(TRANSCRIPT)),
            },
        ])
        .collect()
    }

    /// What it is, started in `directory`, its files in `at`, on the
    /// `variables` and the `tpm` it was readied with: started from its one
    /// disk, never written, first in its firmware's order, the disks the
    /// test stands in for its mounts after it, and the `NVMe` disk its floor
    /// asks for after them; its cards; a reboot it asks
    /// for ending QEMU (a disturbance starts it again in place); its first
    /// serial line, its own, a socket as well where its passphrase is typed,
    /// read ([`Running::said`]) where its image names it a console; and else
    /// the harness's line second (`atomos_image_names::HARNESS_CONSOLE`), read.
    pub(super) fn described(
        &self,
        directory: &Path,
        at: &Path,
        variables: &Path,
        tpm: &Tpm,
    ) -> machine::Machine {
        let file = |kind: &str| self.file_in(at, kind);
        let own = file(self.own_line_log());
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
                    socket: file("own-line.sock"),
                    log: own,
                    listens: true,
                },
                Some(By::Credential(_) | By::Tpm) | None => Serial::Logged { log: own },
            },
            harness_line: (!self.serial_console).then(|| Serial::Logged {
                log: file(HARNESS_LOG),
            }),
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
            ports: self.ports(at),
            display: self.display,
            // Its GPU's one monitor as QEMU makes it up: a configuration
            // says nothing of a monitor's size.
            monitors: None,
            serial_loop: None,
            traced: None,
            iommu: machine::Iommu::None,
            measurement: None,
            sound: Sound::None,
        }
    }
}

impl Running {
    /// Type the passphrase where `said` -- everything it said -- asks for it
    /// and it was not typed yet.
    fn answer(&mut self, said: &str) -> Result<(), std::io::Error> {
        let Self {
            typing: Some(typing),
            directory,
            ..
        } = self
        else {
            return Ok(());
        };
        let asked = said.matches(ASKED).count();
        if asked <= typing.answered {
            typing.asked = None;
            return Ok(());
        }
        let since = *typing.asked.get_or_insert_with(Instant::now);
        if since.elapsed() < READ_AFTER {
            return Ok(());
        }
        if typing.stream.is_none() {
            let stream = UnixStream::connect(directory.address(&typing.socket)?)?;
            // What the machine says goes to whoever is connected as well as
            // to the log, and a line nobody reads stops it once the socket is
            // full: read and thrown away, until QEMU closes it.
            let mut reading = stream.try_clone()?;
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut reading, &mut std::io::sink());
            });
            typing.stream = Some(stream);
        }
        if let Some(stream) = &mut typing.stream {
            stream.write_all(typing.line.expose_secret().as_bytes())?;
            stream.write_all(b"\r")?;
        }
        typing.answered = asked;
        typing.asked = None;
        Ok(())
    }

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
    /// its line to its daemon the run's first ([`Self::take_back`]).
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn reset(&self) -> Result<(), Error> {
        self.take_back();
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
        // Where the order begins or ends in what it said: as much as it has
        // said, read as [`Self::said`] reads it.
        let at = String::from_utf8_lossy(&std::fs::read(&self.serial).unwrap_or_default()).len();
        let mut ordered = self.ordered.borrow_mut();
        match (in_place, ordered.last_mut()) {
            (true, Some((_, None))) => {}
            (true, _) => ordered.push((at, None)),
            (false, Some((_, to @ None))) => *to = Some(at),
            (false, _) => {}
        }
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
    /// It has no line to its daemon, or the line cannot be written; or as
    /// [`Self::until`].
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

    /// Say `line` to its daemon (docs/boot/testd.md, "Asked on its line"),
    /// its line the run's first ([`Self::take_back`]).
    ///
    /// # Errors
    ///
    /// It has no line to its daemon, or the line cannot be connected or
    /// written ([`Taken::tell`]).
    pub(crate) fn tell(&mut self, line: &str) -> Result<(), Error> {
        let Some(daemon) = self.taken() else {
            bail!("{} has no line to its daemon", self.name);
        };
        self.take_back();
        daemon.tell(line)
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

    /// What its test daemon has said so far, as its transcript holds it
    /// (docs/boot/testd.md, "Its transcript") -- every reading of the
    /// daemon's lines is this one, never its console, where the kernel
    /// prints into them -- where every boot of it runs under the Secure
    /// Boot its firmware's store gives, as its kernel says on its console
    /// ([`verdict::breach`], decisions 0063 and 0102).
    ///
    /// # Errors
    ///
    /// A boot of it said another verdict, or went on without saying one:
    /// naming the line, the store, and the decisions it breaks. Its
    /// transcript is torn ([`atomos_test_world::transcript::Torn`]).
    pub(crate) fn said(&self) -> Result<String, Error> {
        self.console()?;
        self.transcribed(false)
    }

    /// Everything it has said on its serial line so far, held to the
    /// Secure Boot its firmware's store gives, as [`Self::said`] holds it:
    /// the people's words, and the kernel's and systemd's.
    ///
    /// # Errors
    ///
    /// As [`Self::said`]'s verdict.
    pub(crate) fn console(&self) -> Result<String, Error> {
        let said =
            String::from_utf8_lossy(&std::fs::read(&self.serial).unwrap_or_default()).into_owned();
        let (expected, variables) = &self.secure_boot;
        if let Some(breach) = verdict::breach(*expected, &said) {
            bail!(
                "{}: {}",
                self.name,
                verdict::refusal(*expected, breach, variables)
            );
        }
        Ok(said)
    }

    /// Every line of its daemon's transcript since this start of QEMU: its
    /// whole records, and where QEMU has `ended`, every record, none cut
    /// ([`transcribed`]).
    ///
    /// # Errors
    ///
    /// As [`transcribed`].
    fn transcribed(&self, ended: bool) -> Result<String, Error> {
        let (file, from) = &self.transcript;
        transcribed(&self.name, (file, *from), ended)
    }

    /// Each start's lines of its daemon on its transcript since this start
    /// of QEMU, in order: a start a boot the daemon ran in
    /// ([`atomos_test_world::transcript::Transcript::starts`]).
    ///
    /// # Errors
    ///
    /// The transcript is torn: naming the file, the record and how.
    fn daemon_starts(&self) -> Result<Vec<String>, Error> {
        let (file, from) = &self.transcript;
        transcript_read(file, *from)
            .map(|read| read.starts().into_iter().map(str::to_owned).collect())
            .map_err(|torn| torn_as(&self.name, (file, *from), &torn))
    }

    /// Wait until `enough` is true of what its daemon said, and answer what
    /// it said ([`Self::said`]).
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
    /// boot.
    pub(crate) fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: impl FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        self.until_in(Of::Transcript, waiting_for, patience, enough)
    }

    /// [`Self::until`], of what its console carried: where what is waited
    /// for is no line of its daemon's -- `atomos-init` speaking after the
    /// stand-in for atomos Setup sealed its vault.
    ///
    /// # Errors
    ///
    /// As [`Self::until`].
    fn until_console(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: impl FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        self.until_in(Of::Console, waiting_for, patience, enough)
    }

    /// [`Self::until`], of what `of` holds.
    fn until_in(
        &mut self,
        of: Of,
        waiting_for: &str,
        patience: Duration,
        enough: impl FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        match self.watched(of, waiting_for, patience, &[], enough)? {
            Watched::Enough(said) => Ok(said),
            Watched::Waited(said) => Err(self.waited_out(waiting_for, patience, &said)),
        }
    }

    /// [`Self::watched`] of its daemon's transcript, looked at again also
    /// each time one of `told` says something, as a hub's line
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
        self.watched(Of::Transcript, waiting_for, patience, told, enough)
            .map(Watched::said)
    }

    /// [`Self::until`] of its daemon's transcript, looked at again also each
    /// time one of `told` says something, as a hub's line
    /// ([`super::pulling::Line`]).
    ///
    /// # Errors
    ///
    /// As [`Self::until`].
    pub(crate) fn until_told(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        match self.watched(Of::Transcript, waiting_for, patience, told, enough)? {
            Watched::Enough(said) => Ok(said),
            Watched::Waited(said) => Err(self.waited_out(waiting_for, patience, &said)),
        }
    }

    /// Why a wait for `waiting_for` ended with `patience` over, what it read
    /// last `said`: what it said last, and where all of it is.
    fn waited_out(&self, waiting_for: &str, patience: Duration, said: &str) -> Error {
        anyhow!(
            "{} did not get as far as {waiting_for} in {}{}\nall it said is in {}, and its \
             daemon's transcript in {}",
            self.name,
            atomos_output::duration(patience * self.clock.slower()),
            said_last(said, "it said last"),
            self.serial.display(),
            self.transcript.0.display()
        )
    }

    /// Watch what `of` holds -- what its daemon says, or its console --
    /// until `enough` is true of it or `patience` is over, answering it as
    /// [`Self::until`] does: everything said, and which of the two ended the
    /// watch. Its console is read all the same, for what the harness does
    /// by it: the passphrase it asks for, the start after the sealing one,
    /// its halt, and systemd's word of its daemon's end. Looked at again
    /// also each time one of `told` -- counters, set not to block -- says
    /// something.
    ///
    /// # Errors
    ///
    /// It stopped or halted, as [`Self::until`] says it ([`gone`]); or a
    /// passphrase it asked for could not be typed.
    pub(crate) fn watched(
        &mut self,
        of: Of,
        waiting_for: &str,
        patience: Duration,
        told: &[BorrowedFd<'_>],
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        let deadline = Instant::now() + patience * self.clock.slower();
        // Watched before anything of them is read: what QEMU writes after
        // a look and before the wait wakes the wait all the same.
        let mut woken = self.woken()?;
        // QEMU's pidfd, opened at the first wait, once QEMU was seen
        // unreaped: so that it names QEMU whatever reuses its ID later.
        let mut qemu: Option<OwnedFd> = None;
        loop {
            let console = self.console()?;
            let said = match of {
                Of::Transcript => self.transcribed(false)?,
                Of::Console => console.clone(),
            };
            self.answer(&console)
                .with_context(|| format!("typing at {}'s serial line", self.name))?;
            self.past_the_sealing_start(&console)?;
            if enough(&said) {
                return Ok(Watched::Enough(said));
            }
            let (qemu_ended, cut) = match self.guest.try_wait() {
                // A record QEMU's end cut short is said in its own words.
                Ok(Some(status)) => (
                    Qemu::Ended(Some(status.to_string())),
                    self.transcribed(true)
                        .err()
                        .map_or_else(String::new, |cut| {
                            format!("\n{}", atomos_error::said(cut.as_ref()))
                        }),
                ),
                _ => (Qemu::Runs, String::new()),
            };
            gone(
                (&self.name, waiting_for),
                (qemu_ended, &self.errors),
                console.contains(HALTED),
                || {
                    format!(
                        "{}{cut}\nall it said is in {}",
                        said_last(&console, "it said last"),
                        self.serial.display()
                    )
                },
            )?;
            // Whether the daemon summed up is read on its transcript, and
            // only where the console shows a clean end no order explains.
            let daemon = || {
                self.daemon_starts()
                    .map_err(|torn| atomos_error::said(torn.as_ref()))
            };
            if let Some(ended) = daemon_ended(&console, &self.ordered.borrow(), daemon) {
                bail!(
                    "{}'s test daemon ended before {waiting_for}: {ended}{}\nall it said is in {}",
                    self.name,
                    said_last(&console, "it said last"),
                    self.serial.display()
                );
            }
            if Instant::now() > deadline {
                return Ok(Watched::Waited(said));
            }
            if qemu.is_none() {
                qemu = Some(self.pidfd()?);
            }
            if let Some(qemu) = &qemu {
                woken
                    .console
                    .until(
                        &mut [&mut woken.transcript],
                        &[qemu.as_fd()],
                        told,
                        self.typed_by(deadline),
                    )
                    .with_context(|| format!("waiting on {}'s serial line and QEMU", self.name))?;
            }
        }
    }

    /// What a wait on it is woken by besides QEMU's end
    /// ([`Self::watched`]): its console's log and its daemon's transcript
    /// followed, each made where QEMU has not made it yet, as QEMU writes
    /// on in what is there.
    ///
    /// # Errors
    ///
    /// A log cannot be made or followed.
    fn woken(&self) -> Result<Woken, Error> {
        for log in [&self.serial, &self.transcript.0] {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(log)
                .with_context(|| format!("making {}", log.display()))?;
        }
        let console = Log::followed(&self.serial)
            .with_context(|| format!("following {}", self.serial.display()))?;
        let transcript = Log::followed(&self.transcript.0)
            .with_context(|| format!("following {}", self.transcript.0.display()))?;
        Ok(Woken {
            console,
            transcript,
        })
    }

    /// QEMU's pidfd, readable once it has ended: asked for while QEMU is
    /// unreaped, so that it names QEMU.
    ///
    /// # Errors
    ///
    /// The kernel refused it.
    fn pidfd(&self) -> Result<OwnedFd, Error> {
        held_by_its_pidfd(&self.name, &self.guest)
    }

    /// The moment a wait until `deadline` ends at the latest: sooner where
    /// a passphrase is to be typed before then, the moment the console
    /// agent reads it ([`READ_AFTER`]).
    fn typed_by(&self, deadline: Instant) -> Instant {
        self.typing
            .as_ref()
            .and_then(|typing| typing.asked)
            .map_or(deadline, |asked| deadline.min(asked + READ_AFTER))
    }
}

/// What a wait on a running machine is woken by besides QEMU's end
/// ([`Running::woken`]): what QEMU writes to its console's log or its
/// daemon's transcript -- never a look again after a pause.
struct Woken {
    /// Its console's log, followed.
    console: Log,
    /// Its daemon's transcript, followed.
    transcript: Log,
}

/// Which of what a machine says a wait reads ([`Running::until`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Of {
    /// Its test daemon's transcript: every line of the daemon's.
    Transcript,
    /// Its console: the kernel's, systemd's and every other program's.
    Console,
}

/// A machine whose daemon is asked on its line, as one under QEMU is
/// ([`Running`]): what a round, and a disturbance, ask it through.
pub(crate) trait Asked {
    /// Everything it said so far.
    ///
    /// # Errors
    ///
    /// What it said breaks what it is held to: under QEMU, the Secure Boot
    /// its firmware's store gives ([`Running::said`]).
    fn said(&self) -> Result<String, Error>;

    /// Say `line` to its daemon.
    ///
    /// # Errors
    ///
    /// When it cannot be said.
    fn tell(&mut self, line: &str) -> Result<(), Error>;

    /// Wait, within `patience`, until `enough` is true of what it said, and
    /// what it said.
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

    /// Its line to its daemon lent to the hub's pulls once the run has read
    /// its round, where it has one ([`Running::lend`]): a machine of no line
    /// lends none.
    fn lend(&self) {}
}

/// A machine under QEMU, as a round asks it.
impl Asked for Running {
    fn said(&self) -> Result<String, Error> {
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

    fn lend(&self) {
        Running::lend(self);
    }
}

impl Running {
    /// Once the start after the stand-in for atomos Setup's is under way, in
    /// what it `said`, a reboot it asks for ends QEMU again, as every other
    /// machine's does: a machine that starts again when nobody asked it to
    /// ends its test.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    fn past_the_sealing_start(&mut self, said: &str) -> Result<(), Error> {
        if self.sealing && started_again_after_sealing(said) {
            self.reboots_in_place(false)?;
            self.sealing = false;
        }
        Ok(())
    }
}

/// How long a machine the test stands in for atomos Setup for is given to
/// seal its vault and start again (decision 0258): two starts, the
/// first ended by the stand-in.
const SEALING_START: Duration = Duration::from_mins(5);

/// `running`, each machine the test stands in for atomos Setup for waited
/// for past the start after its stand-in's ([`Running::until`]), after which
/// a reboot it asks for ends it.
///
/// # Errors
///
/// One stopped, halted or did not start again in [`SEALING_START`].
pub(crate) fn past_their_sealing_starts(mut running: Vec<Running>) -> Result<Vec<Running>, Error> {
    for machine in running.iter_mut().filter(|machine| machine.sealing) {
        machine.until_console(
            "its start after the stand-in for atomos Setup",
            SEALING_START,
            started_again_after_sealing,
        )?;
    }
    Ok(running)
}

/// Whether `said` shows a start after the stand-in for atomos Setup sealed
/// the vault: `atomos-init` speaking after its line, found by its
/// message's name ([`atomos_test_image::fitting::setup_installed`]).
pub(crate) fn started_again_after_sealing(said: &str) -> bool {
    said.find(&atomos_test_image::fitting::setup_installed())
        .is_some_and(|at| said[at..].contains("atomos-init: "))
}

/// What a watch of a machine that neither stopped nor halted came to:
/// everything it said, once that was enough, or once the watch's patience
/// was over.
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
        let _ = self.guest.kill();
        let _ = self.guest.wait();
        self.tpm.stopped();
    }
}

impl Emulator {
    /// Stopped -- or found ended already, as QEMU let go of it -- and its
    /// state taken away. Once done, done again is nothing.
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

/// QEMU as `described` is started: in its directory, which every socket it
/// is told is named in, told what the description says, with nothing on its
/// standard input or output, and what it says on its standard error going
/// to `errors`.
///
/// # Errors
///
/// As [`machine::Machine::arguments`].
#[expect(
    clippy::disallowed_methods,
    reason = "atomos test's machine -- QEMU and the TPM's emulator -- started by the tester itself, a product's program and no test's (§3's clause for the testing programs)"
)]
fn qemu(described: &machine::Machine, errors: File) -> Result<Command, machine::Error> {
    let mut qemu = Command::new(QEMU);
    qemu.args(described.arguments()?)
        .current_dir(&described.directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(errors);
    Ok(qemu)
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
    reason = "atomos test's machine -- QEMU and the TPM's emulator -- started by the tester itself, a product's program and no test's (§3's clause for the testing programs)"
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
    reason = "atomos test's machine -- QEMU and the TPM's emulator -- started by the tester itself, a product's program and no test's (§3's clause for the testing programs)"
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test machine's logs on the build host, appended as its programs write them: no state of a machine (§5d rule 52)"
)]
fn logged(tpm: &Tpm) -> Result<File, Error> {
    File::options()
        .create(true)
        .append(true)
        .open(tpm.log())
        .with_context(|| format!("opening {}", tpm.log().display()))
}

/// Wait for the program `started` to end well, for at most `patience`, and
/// stop it where it does not.
///
/// # Errors
///
/// It did not start, it ended otherwise, or `patience` ran out: with what it
/// said in `log`.
fn ended(
    started: Result<Child, std::io::Error>,
    log: &Path,
    patience: Duration,
) -> Result<(), Error> {
    let mut program = started.context("starting it")?;
    let deadline = Instant::now() + patience;
    let said = || said_last(&std::fs::read_to_string(log).unwrap_or_default(), "it said");
    loop {
        if let Some(status) = program.try_wait().context("asking whether it ended")? {
            if status.success() {
                return Ok(());
            }
            bail!("it ended ({status}){}", said());
        }
        if Instant::now() > deadline {
            let _ = program.kill();
            let _ = program.wait();
            bail!(
                "it did not end in {}{}",
                atomos_output::duration(patience),
                said()
            );
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the program's end; the event would be its pidfd, waited on until \
                      the deadline"
        )]
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said and QEMU, not asked to end, goes on running it.
pub(super) const HALTED: &str = "reboot: System halted";

/// The QEMU of the machine `name`, `guest`, held by its pidfd, readable once
/// it has ended: asked for while QEMU is unreaped, so that it names QEMU
/// whatever reuses its ID later.
///
/// # Errors
///
/// The kernel refused it.
fn held_by_its_pidfd(name: &str, guest: &Child) -> Result<OwnedFd, Error> {
    let pid =
        Pid::from_child(guest.id()).ok_or_else(|| anyhow!("{name}: QEMU has no process ID"))?;
    pidfd_open(pid, PidfdFlags::empty())
        .with_context(|| format!("holding {name}'s QEMU by its pidfd"))
}

/// A machine's QEMU as a watch of it finds it: going on, or ended -- how,
/// where the watch can still say: one beside the run asks after the run may
/// have reaped it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Qemu {
    /// It runs.
    Runs,
    /// It ended, as said where known.
    Ended(Option<String>),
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
    if let Qemu::Ended(how) = qemu {
        let how = how.map_or_else(String::new, |how| format!(" ({how})"));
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
/// that ended it -- as the standard library says a child's.
pub(super) fn ended_as(status: ChildStatus) -> String {
    match status {
        ChildStatus::Exited(code) => format!("exit status: {code}"),
        ChildStatus::Killed(signal) => format!("signal: {signal}"),
        ChildStatus::Dumped(signal) => format!("signal: {signal}, its memory dumped"),
    }
}

/// Every line the daemon of the machine `name` said on its transcript
/// `file` from byte `from` -- since a start of its QEMU -- read by the one
/// reader of a transcript ([`atomos_test_world::transcript::read`]): its
/// whole records, and where its QEMU has `ended`, every record, none cut.
/// What the run reads of a daemon and what the hub's pulls read of one
/// beside it ([`super::lending`]) alike.
///
/// # Errors
///
/// The transcript is torn, or cut by QEMU's end: naming the machine, the
/// file, the record and how.
pub(super) fn transcribed(
    name: &str,
    (file, from): (&Path, u64),
    ended: bool,
) -> Result<String, Error> {
    transcript_read(file, from)
        .and_then(|read| {
            if ended {
                read.ended()
            } else {
                Ok(read.said().to_owned())
            }
        })
        .map_err(|torn| torn_as(name, (file, from), &torn))
}

/// A daemon's transcript `file` from byte `from`, read.
fn transcript_read(
    file: &Path,
    from: u64,
) -> Result<atomos_test_world::transcript::Transcript, atomos_test_world::transcript::Torn> {
    let bytes = std::fs::read(file).unwrap_or_default();
    let since = bytes
        .get(usize::try_from(from).unwrap_or(usize::MAX)..)
        .unwrap_or_default();
    atomos_test_world::transcript::read(since)
}

/// The machine `name`'s daemon's transcript `file`, read from byte `from`,
/// torn as `torn` says, in words naming the file and where it was read
/// from.
fn torn_as(
    name: &str,
    (file, from): (&Path, u64),
    torn: &atomos_test_world::transcript::Torn,
) -> Error {
    anyhow!(
        "{name}: {}, its test daemon's transcript from byte {from}: {}",
        file.display(),
        said(torn)
    )
}

/// The last lines of something said, under a label, for an error; nothing if
/// nothing was said.
pub(super) fn said_last(said: &str, label: &str) -> String {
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
