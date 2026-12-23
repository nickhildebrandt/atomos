// SPDX-License-Identifier: Apache-2.0

//! The two machines of `atomos test`, started under QEMU by the one launch
//! of a machine, `atomos-qemu`'s (§15.9, [`atomos_qemu::launch`]).
//!
//! QEMU, its firmware and `swtpm`, every machine's TPM (decision 0063), are
//! programs and files on the machine that runs the command, which nothing
//! else in a build may start or read; a test of a machine is a machine
//! started, and there is no other way to start one. All are Debian's, at the
//! paths Debian puts them, which `atomos-qemu` names for the launch, which
//! this file and the acceptance tests' harness alike ask -- no lookup along
//! `PATH` -- and the command says which is missing, and whether KVM is,
//! before it builds anything (`needed.rs`). A machine's TPM is manufactured
//! before it starts, as a PC's is ([`atomos_qemu::tpm`]), by `swtpm_setup`
//! and the certificate authority it has certify the TPM's keys.
//!
//! What QEMU is told of a machine is [`atomos_qemu::machine`]'s to say, from
//! the description [`Machine::described`] makes: this file says which
//! machine, has it launched, and watches what it says by the launch's one
//! watch ([`atomos_qemu::launch::Launched::watch`]).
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

use std::num::{NonZeroU32, NonZeroU64};
use std::ops::ControlFlow;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_error::said;
use atomos_qemu::launch::{self, Commands, Launched, Unsaid, Wall, said_last};
use atomos_qemu::machine::{
    self, Accelerator, BLOCK, Bus, CLOCK_PORT, Card, Credential, Disk, Display, End, Format,
    Handed, Identity, JOURNAL_PORT, Port, Processor, Reboot, Serial, Sound, Start, TESTD_PORT,
    TRANSCRIPT_PORT, Written,
};
use atomos_qemu::monitor;
use atomos_qemu::serial::Log;
use atomos_qemu::tpm::Tpm;
use atomos_qemu::verdict::{self, Verdict};
use atomos_secret::SecretBox;
use atomos_test_world::endurance;

use super::ended::daemon_ended;
use super::lending::DaemonLine;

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

/// The long run (Q-266; the coordinator's ruling of 2026-12-31 on the
/// eight-hour router): the machine under test left to live `hours` of the
/// clock under test after its first round, among every neighbour of its
/// test on that clock, a short set of its claims asked about once an hour
/// and every claim at the end -- its certificates' periods made short for
/// the test, so that they are renewed several times meanwhile.
/// `ATOMOS_TEST_LONG_RUN` says how many hours; none without it. Never fewer
/// than its machine's resources can be judged by their slope in
/// ([`LongRun::shortest`]): a shorter run fails every time, as too short to
/// prove anything (the two-hour proof of 2027-01-01, the coordinator's
/// ruling on it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LongRun {
    /// How many hours of the clock under test it lives.
    pub(crate) hours: u32,
}

impl LongRun {
    /// The most hours a long run lives: a day.
    const LONGEST: u32 = 24;

    /// One of its hours, on the clock every machine of its test shares.
    pub(crate) const HOUR: Duration = Duration::from_hours(1);

    /// As `ATOMOS_TEST_LONG_RUN` says, or why it says nothing atomos knows.
    pub(crate) fn chosen() -> Result<Option<Self>, String> {
        Self::named(std::env::var("ATOMOS_TEST_LONG_RUN").ok().as_deref())
    }

    /// The long run asked for, which a run has refused already where the
    /// variable says nothing atomos knows ([`super::needed::missing`]).
    pub(crate) fn asked() -> Option<Self> {
        Self::chosen().ok().flatten()
    }

    /// The fewest whole hours in which the machine's resources can be
    /// judged by their slope (roadmap M0.138): the warm-up
    /// ([`endurance::WARM_UP`]), then [`endurance::MINIMUM`] samples, one
    /// every [`endurance::EVERY`], the first as the warm-up ends -- each
    /// resource's samples counted from its first, taken as the run begins.
    pub(crate) fn shortest() -> u32 {
        let after = u32::try_from(endurance::MINIMUM.saturating_sub(1)).unwrap_or(u32::MAX);
        let lived = endurance::EVERY
            .checked_mul(after)
            .and_then(|sampled| sampled.checked_add(endurance::WARM_UP))
            .unwrap_or(Duration::MAX);
        u32::try_from(lived.as_secs().div_ceil(Self::HOUR.as_secs())).unwrap_or(u32::MAX)
    }

    fn named(word: Option<&str>) -> Result<Option<Self>, String> {
        let Some(word) = word else {
            return Ok(None);
        };
        let shortest = Self::shortest();
        word.parse::<u32>()
            .ok()
            .filter(|hours| (shortest..=Self::LONGEST).contains(hours))
            .map(|hours| Some(Self { hours }))
            .ok_or_else(|| {
                format!(
                    "ATOMOS_TEST_LONG_RUN says {word:?}: it is how many hours the long run lives, \
                     {shortest} to {}: in fewer, the machine's resources are not sampled {} times \
                     after their warm-up of {} minutes, one every {} minutes, which their slope is \
                     judged from",
                    Self::LONGEST,
                    endurance::MINIMUM,
                    endurance::WARM_UP.as_secs() / 60,
                    endurance::EVERY.as_secs() / 60,
                )
            })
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
    /// The disks the test stands in for the members of its pools (Q-370).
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
pub(super) const READ_AFTER: Duration = Duration::from_secs(1);

/// A passphrase typed at a machine's console when it asks for one, on
/// its serial line ([`Launched::type_at`]).
struct Typing {
    line: SecretBox<str>,
    /// How many of its questions were answered.
    answered: usize,
    /// Since when a question has waited for its answer.
    asked: Option<Instant>,
}

impl Typing {
    /// Where `vault` is typed at the machine's console, the passphrase typed
    /// on its serial line: nothing otherwise.
    fn at(vault: Option<Opened<'_>>) -> Option<Self> {
        match vault.map(|vault| vault.by) {
            Some(By::Typed(line)) => Some(Self {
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
            .field("answered", &self.answered)
            .finish_non_exhaustive()
    }
}

/// A machine running, launched ([`atomos_qemu::launch::launch`]), and
/// stopped when this is dropped: a machine left running holds its memory
/// until somebody notices -- and its TPM with it, its state taken away, as
/// its disk's writes are. No word that the run ended it
/// (`atomos_test_answer::lost`): a drop is no end anybody meant, and a word
/// written then would hide a daemon that died within its round.
#[derive(Debug)]
pub(crate) struct Running {
    name: String,
    /// QEMU and its TPM, the directory it was started in held open -- every
    /// socket below it is reached through it -- and its lines: shared with
    /// its line to its daemon, which the hub's pulls ask and watch it by
    /// ([`super::lending`]), and stopped by this alone, as it is dropped.
    launched: Arc<Launched>,
    /// The line to its daemon as what asks it beside the run shares it,
    /// where it has one ([`super::lending`]).
    daemon: Option<Arc<DaemonLine>>,
    /// Its test daemon's transcript, and how far into it this start of
    /// QEMU began: what every line of the daemon's is read from.
    transcript: (PathBuf, u64),
    /// Its hypervisor's socket, as its description names it.
    qmp: PathBuf,
    typing: Option<Typing>,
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
    /// firmware's variables written, then launched -- its TPM first, a fresh
    /// one as its disk's writes are thrown away, then QEMU, with this
    /// process's environment.
    ///
    /// # Errors
    ///
    /// The firmware's variables could not be written, or it could not be
    /// launched ([`atomos_qemu::launch::Error`]).
    pub(crate) fn start(&self, directory: &Path, at: &Path) -> Result<Running, Error> {
        let variables = at.join(format!("{}.vars.fd", self.name));
        std::fs::write(&variables, &self.firmware.variables)
            .with_context(|| format!("writing the firmware's variables to {}", at.display()))?;
        let tpm = Tpm::named(at, &format!("{}.tpm", self.name))?;
        let described = self.described(directory, at, &variables, &tpm);
        // Read from where it ends now: a start before this one in the same
        // place said its own.
        let transcript = at.join(format!("{}.{TRANSCRIPT}", self.name));
        let transcribed_from = std::fs::metadata(&transcript).map_or(0, |file| file.len());
        let launched = launch::launch(
            &described,
            std::env::vars_os(),
            &at.join(format!("{}.qemu.log", self.name)),
            Commands::Unrecorded,
            &Wall(MANUFACTURING),
        )
        .map_err(|error| anyhow!("{}: {}", self.name, said(&error)))?;
        self.timekept(directory, &described)?;
        let launched = Arc::new(launched);
        let transcript = (transcript, transcribed_from);
        // Its line to its daemon, shared with what asks the machine beside
        // the run, on the machine as it was launched.
        let daemon = DaemonLine::taken_by(
            self.lines.asked.as_ref(),
            (self.name, self.clock),
            &launched,
            &transcript,
        );
        Ok(Running {
            name: self.name.to_owned(),
            launched,
            daemon,
            transcript,
            qmp: described.monitor,
            typing: Typing::at(self.vault),
            clock: self.clock,
            sealing: self.sealed(),
            ordered: std::cell::RefCell::new(if self.sealed() {
                vec![(0, None)]
            } else {
                Vec::new()
            }),
            secure_boot: (self.firmware.secure_boot, variables),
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

/// Type the passphrase of `typing` on the serial line of `launched` where
/// `said` -- everything it said -- asks for it and it was not typed yet,
/// a second after it asked ([`READ_AFTER`]): the moment a wait is to look
/// again by to type it, where it waits to be typed.
///
/// # Errors
///
/// The line cannot be typed at ([`Launched::type_at`]).
fn answered(
    typing: Option<&mut Typing>,
    launched: &Launched,
    said: &str,
) -> Result<Option<Instant>, launch::Error> {
    let Some(typing) = typing else {
        return Ok(None);
    };
    let asked = said.matches(ASKED).count();
    if asked <= typing.answered {
        typing.asked = None;
        return Ok(None);
    }
    let since = *typing.asked.get_or_insert_with(Instant::now);
    if since.elapsed() < READ_AFTER {
        return Ok(Some(since + READ_AFTER));
    }
    // Written as two, so that the passphrase is copied into nothing else.
    launched.type_at(typing.line.expose_secret())?;
    launched.type_at("\r")?;
    typing.answered = asked;
    typing.asked = None;
    Ok(None)
}

impl Running {
    /// Pull the cable of its card `index` out, or plug it back in.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked, or as [`Self::take_back`].
    pub(crate) fn cable(&self, index: usize, plugged: bool) -> Result<(), Error> {
        self.take_back()?;
        self.hypervisor(|qmp| monitor::cable(qmp, &format!("card{index}"), plugged))
    }

    /// Press its reset button: started again at once, nothing shut down --
    /// its line to its daemon the run's first ([`Self::take_back`]), and
    /// said beside its daemon's transcript, the test's end of its start
    /// (`atomos_test_answer::lost`).
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked, the word cannot be written, or
    /// as [`Self::take_back`].
    pub(crate) fn reset(&self) -> Result<(), Error> {
        self.take_back()?;
        self.hypervisor(monitor::reset)?;
        ended_by_the_test(&self.transcript.0)
    }

    /// Stop it where it is, or let it run on from there: to the machines
    /// beside it, stopped, a machine gone -- its line to its daemon the
    /// run's first ([`Self::take_back`]): no pull's ask is left under way on
    /// a machine that cannot answer it.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked, or as [`Self::take_back`].
    pub(crate) fn paused(&self, paused: bool) -> Result<(), Error> {
        self.take_back()?;
        self.hypervisor(|qmp| monitor::paused(qmp, paused))
    }

    /// Have a reboot it asks for start it again in place, or end it, as it
    /// does unless told -- its line to its daemon the run's first
    /// ([`Self::take_back`]), as a reboot ends the ask under way.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked, or as [`Self::take_back`].
    pub(crate) fn reboots_in_place(&self, in_place: bool) -> Result<(), Error> {
        self.take_back()?;
        reboots_in_place(
            &self.launched,
            (&self.name, &self.qmp),
            &self.ordered,
            in_place,
        )
    }

    /// Its hypervisor asked as `asking` asks it ([`hypervisor`]).
    ///
    /// # Errors
    ///
    /// Its hypervisor could not be asked.
    fn hypervisor(
        &self,
        asking: impl FnOnce(&Path) -> Result<(), monitor::Error>,
    ) -> Result<(), Error> {
        hypervisor(&self.launched, (&self.name, &self.qmp), asking)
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
        self.take_back()?;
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
    /// It has no line to its daemon, or the line cannot be written; or as
    /// [`Self::take_back`].
    pub(crate) fn tell(&mut self, line: &str) -> Result<(), Error> {
        self.said_on_line(line, None)
    }

    /// [`Self::tell`] within `within`, the wait for its turn on the line
    /// too ([`Launched::tell_within`]): a daemon that does not read its
    /// line holds no one who says on it longer.
    ///
    /// # Errors
    ///
    /// As [`Self::tell`], or the line was not said whole in that time.
    pub(crate) fn tell_within(&mut self, line: &str, within: Duration) -> Result<(), Error> {
        self.said_on_line(line, Some(within))
    }

    /// [`Self::tell`], within `within` where it is given a bound.
    ///
    /// # Errors
    ///
    /// As [`Self::tell_within`].
    fn said_on_line(&mut self, line: &str, within: Option<Duration>) -> Result<(), Error> {
        self.take_back()?;
        let told = match within {
            None => self.launched.tell(line),
            Some(within) => self.launched.tell_within(line, within),
        };
        match told {
            Err(launch::Error::Undaemoned) => bail!("{} has no line to its daemon", self.name),
            told => told.with_context(|| format!("saying {line:?} to {}'s daemon", self.name)),
        }
    }

    /// How much slower than the host's its clock runs ([`Clock::slower`]).
    pub(crate) fn slower(&self) -> u32 {
        self.clock.slower()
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
    /// first, by the ask's own deadline ([`DaemonLine::take_back`]).
    ///
    /// # Errors
    ///
    /// As [`DaemonLine::take_back`]: the line is the run's all the same.
    pub(crate) fn take_back(&self) -> Result<(), Error> {
        self.daemon
            .as_ref()
            .map_or(Ok(()), |daemon| daemon.take_back())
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
    /// last ([`DaemonLine::served`]). The line is taken back all the same;
    /// or as [`Self::take_back`].
    pub(crate) fn pulls_served(&self) -> Result<(), Error> {
        let served = self
            .daemon
            .as_ref()
            .map_or(Ok(()), |daemon| daemon.served(super::ANSWERING));
        let taken_back = self.take_back();
        served.and(taken_back)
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
    /// transcript is torn ([`atomos_test_answer::transcript::Torn`]).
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
        held(&self.name, self.launched.said(), &self.secure_boot)
    }

    /// Every line of its daemon's transcript since this start of QEMU: its
    /// whole records, and where QEMU has `ended`, every record, none cut.
    ///
    /// # Errors
    ///
    /// As [`transcribed`].
    fn transcribed(&self, ended: bool) -> Result<String, Error> {
        transcribed(&self.name, &self.transcript, ended)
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
    /// and QEMU goes on running it, so its kernel's last line,
    /// [`atomos_qemu::serial::HALTED`], is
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
            self.launched.serial().display(),
            self.transcript.0.display()
        )
    }

    /// Watch what `of` holds -- what its daemon says, or its console --
    /// until `enough` is true of it or `patience` is over, answering it as
    /// [`Self::until`] does: everything said, and which of the two ended the
    /// watch. It is the launch's one watch ([`Launched::watch`]), woken by
    /// what QEMU writes to its console's log or its daemon's transcript and
    /// by QEMU's end -- never a look again after a pause -- and by the
    /// moment a passphrase it asked for is to be typed. Its console is read
    /// all the same, for what the harness does by it: the passphrase it
    /// asks for, the start after the sealing one, its halt, and systemd's
    /// word of its daemon's end. Looked at again also each time one of
    /// `told` -- counters, set not to block -- says something.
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
        let (mut console, mut transcript) =
            followed(&self.name, &self.launched, &self.transcript.0)?;
        let mut said = String::new();
        let watched = self.launched.watch(
            (&mut console, &mut [&mut transcript]),
            &Wall(patience * self.clock.slower()),
            told,
            |log, _| -> Result<launch::Look<String>, Error> {
                let console = held(&self.name, log.text().into_owned(), &self.secure_boot)?;
                said = match of {
                    Of::Transcript => transcribed(&self.name, &self.transcript, false)?,
                    Of::Console => console.clone(),
                };
                let due = answered(self.typing.as_mut(), &self.launched, &console)
                    .with_context(|| format!("typing at {}'s serial line", self.name))?;
                if self.sealing && started_again_after_sealing(&console) {
                    reboots_in_place(
                        &self.launched,
                        (&self.name, &self.qmp),
                        &self.ordered,
                        false,
                    )?;
                    self.sealing = false;
                }
                if enough(&said) {
                    return Ok(ControlFlow::Break(said.clone()));
                }
                // Whether the daemon summed up is read on its transcript, and
                // only where the console shows a clean end no order explains.
                let daemon = || {
                    daemon_starts(&self.name, &self.transcript)
                        .map_err(|torn| atomos_error::said(torn.as_ref()))
                };
                if let Some(ended) = daemon_ended(&console, &self.ordered.borrow(), daemon) {
                    bail!(
                        "{}'s test daemon ended before {waiting_for}: {ended}{}\nall it said is in \
                         {}",
                        self.name,
                        said_last(&console, "it said last"),
                        self.launched.serial().display()
                    );
                }
                Ok(ControlFlow::Continue(due))
            },
        )?;
        match watched {
            Ok(said) => Ok(Watched::Enough(said)),
            Err(unsaid) => match gone(
                (&self.name, waiting_for),
                (&self.launched, &self.transcript),
                &unsaid,
            ) {
                Some(gone) => Err(gone),
                None => Ok(Watched::Waited(said)),
            },
        }
    }
}

impl Drop for Running {
    /// Its line to its daemon let go, where it lent it -- a pull asking on
    /// it ends as the run's turn says, never as on a machine that stopped
    /// under it -- then the machine stopped, QEMU and its TPM: by the run
    /// that started it, once, whoever else holds the machine
    /// ([`Launched::stopped`]).
    fn drop(&mut self) {
        if let Some(daemon) = &self.daemon {
            daemon.let_go();
        }
        self.launched.stopped();
    }
}

/// The console of the machine `name`, `launched`, and its daemon's
/// `transcript`, followed from now ([`Launched::followed`],
/// [`Log::followed`]): each made where QEMU has not made it yet, as QEMU
/// writes on in what is there, and watched before either is read. What
/// every watch of a machine follows it by -- the run's and the hub's pulls'
/// ([`super::lending`]).
///
/// # Errors
///
/// One cannot be made or followed.
pub(super) fn followed(
    name: &str,
    launched: &Launched,
    transcript: &Path,
) -> Result<(Log, Log), Error> {
    for log in [launched.serial(), transcript] {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(log)
            .with_context(|| format!("making {}", log.display()))?;
    }
    let console = launched
        .followed()
        .with_context(|| format!("following {name}'s console"))?;
    let transcript =
        Log::followed(transcript).with_context(|| format!("following {}", transcript.display()))?;
    Ok((console, transcript))
}

/// Why a watch of the machine `name`, `launched`, its daemon's transcript
/// `transcript`, ended before `waiting_for` as `unsaid` says, where it
/// stopped -- how, what QEMU said, what it said last, and a record QEMU's
/// end cut, in its own words -- or halted: one judgement of a machine gone
/// for every watch of it, the run's and the hub's pulls'
/// ([`super::lending`]). None where the patience was over.
pub(super) fn gone(
    (name, waiting_for): (&str, &str),
    (launched, transcript): (&Launched, &(PathBuf, u64)),
    unsaid: &Unsaid,
) -> Option<Error> {
    let console = launched.said();
    match unsaid {
        Unsaid::Ended { status, .. } => {
            // A record QEMU's end cut short is said in its own words.
            let cut = transcribed(name, transcript, true)
                .err()
                .map_or_else(String::new, |cut| {
                    format!("\n{}", atomos_error::said(cut.as_ref()))
                });
            Some(anyhow!(
                "{name} stopped ({status}) before {waiting_for}{}{}{cut}\nall it said is in {}",
                said_last(&launched.qemu_said(), "QEMU said"),
                said_last(&console, "it said last"),
                launched.serial().display()
            ))
        }
        Unsaid::Halted { .. } => Some(anyhow!(
            "{name} halted before {waiting_for}{}\nall it said is in {}",
            said_last(&console, "it said last"),
            launched.serial().display()
        )),
        Unsaid::Spent { .. } => None,
    }
}

/// `said`, everything a machine called `name` said on its console, where
/// every boot of it ran under the Secure Boot its firmware's store gives
/// -- `secure_boot`, the verdict and the store -- as its kernel says
/// ([`verdict::breach`], decisions 0063 and 0102).
///
/// # Errors
///
/// A boot of it said another verdict, or went on without saying one:
/// naming the line, the store, and the decisions it breaks.
fn held(name: &str, said: String, secure_boot: &(Verdict, PathBuf)) -> Result<String, Error> {
    let (expected, variables) = secure_boot;
    if let Some(breach) = verdict::breach(*expected, &said) {
        bail!("{name}: {}", verdict::refusal(*expected, breach, variables));
    }
    Ok(said)
}

/// Every line of the daemon's transcript of the machine called `name`
/// since a start of QEMU -- the file, and how far into it that start began
/// -- its whole records, and where QEMU has `ended`, every record, none
/// cut: what the run reads of a daemon, and what the hub's pulls read of
/// one ([`super::lending`]) alike.
///
/// # Errors
///
/// The transcript is torn, or cut by QEMU's end: naming the file, the
/// record and how.
pub(super) fn transcribed(
    name: &str,
    transcript: &(PathBuf, u64),
    ended: bool,
) -> Result<String, Error> {
    transcript_read(transcript)
        .and_then(|read| {
            if ended {
                read.ended()
            } else {
                Ok(read.said().to_owned())
            }
        })
        .map_err(|torn| torn_said(name, transcript, &torn))
}

/// Each start's lines of the daemon of the machine called `name` on its
/// transcript since a start of QEMU, in order: a start a boot the daemon
/// ran in ([`atomos_test_answer::transcript::Transcript::starts`]).
///
/// # Errors
///
/// The transcript is torn: naming the file, the record and how.
fn daemon_starts(name: &str, transcript: &(PathBuf, u64)) -> Result<Vec<String>, Error> {
    transcript_read(transcript)
        .map(|read| read.starts().into_iter().map(str::to_owned).collect())
        .map_err(|torn| torn_said(name, transcript, &torn))
}

/// A daemon's transcript since a start of QEMU -- the file, and how far
/// into it that start began -- read.
fn transcript_read(
    transcript: &(PathBuf, u64),
) -> Result<atomos_test_answer::transcript::Transcript, atomos_test_answer::transcript::Torn> {
    let (file, from) = transcript;
    let bytes = std::fs::read(file).unwrap_or_default();
    let since = bytes
        .get(usize::try_from(*from).unwrap_or(usize::MAX)..)
        .unwrap_or_default();
    atomos_test_answer::transcript::read(since)
}

/// The transcript of the machine called `name` torn as `torn` says, in
/// words naming the file and where it was read from.
fn torn_said(
    name: &str,
    transcript: &(PathBuf, u64),
    torn: &atomos_test_answer::transcript::Torn,
) -> Error {
    let (file, from) = transcript;
    anyhow!(
        "{name}: {}, its test daemon's transcript from byte {from}: {}",
        file.display(),
        said(torn)
    )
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
/// ([`Running`]): what a round, a disturbance and a breaking run hear from
/// it and ask of it, and the time it is given -- the one seam between what
/// the harness decides and the machine it decides it of, which a test's
/// scripted machine stands in for.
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

    /// The clock the time it is given is counted on, and its pauses
    /// taken through: what it takes is measured by its reading.
    fn clock(&self) -> &dyn atomos_monotonic::Clock;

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

    /// The machine's own clock: the guest's time passes as the host's.
    fn clock(&self) -> &dyn atomos_monotonic::Clock {
        &atomos_monotonic::Monotonic
    }

    fn lend(&self) {
        Running::lend(self);
    }
}

/// The hypervisor of the machine `launched`, called `name` and asked on
/// `qmp` as its description names it, asked as `asking` asks it at its
/// socket's address ([`Launched::monitor`]) -- and why not, said with the
/// socket's own path rather than the address, which names nothing once
/// this process has ended.
///
/// # Errors
///
/// Its hypervisor could not be asked.
fn hypervisor(
    launched: &Launched,
    (name, qmp): (&str, &Path),
    asking: impl FnOnce(&Path) -> Result<(), monitor::Error>,
) -> Result<(), Error> {
    asking(launched.monitor())
        .map_err(|error| anyhow!("{name}'s hypervisor at {}: {}", qmp.display(), said(&error)))
}

/// Have a reboot the machine `launched`, called `name` and asked on `qmp`,
/// asks for start it again in place, or end it, as it does unless told
/// ([`Running::reboots_in_place`]), and note in `ordered` where the order
/// begins or ends in what it said: once a start after the stand-in for
/// atomos Setup's is under way, a reboot it asks for ends QEMU again, as
/// every other machine's does -- a machine that starts again when nobody
/// asked it to ends its test.
///
/// # Errors
///
/// When its hypervisor cannot be asked.
fn reboots_in_place(
    launched: &Launched,
    named: (&str, &Path),
    ordered: &std::cell::RefCell<Vec<(usize, Option<usize>)>>,
    in_place: bool,
) -> Result<(), Error> {
    hypervisor(launched, named, |qmp| {
        monitor::reboots_in_place(qmp, in_place)
    })?;
    // Where the order begins or ends in what it said: as much as it has
    // said, read as [`Running::said`] reads it.
    let at = launched.said().len();
    let mut ordered = ordered.borrow_mut();
    match (in_place, ordered.last_mut()) {
        (true, Some((_, None))) => {}
        (true, _) => ordered.push((at, None)),
        (false, Some((_, to @ None))) => *to = Some(at),
        (false, _) => {}
    }
    Ok(())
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

impl Running {
    /// The run ended the machine on purpose, at its normal end: QEMU
    /// stopped, and then the run's word that it ended the machine written
    /// beside its daemon's transcript (`atomos_test_answer::lost`), the
    /// transcript whole. A machine a failed run drops gets no word.
    ///
    /// # Errors
    ///
    /// Where the word cannot be written.
    pub(crate) fn ended_by_the_run(&mut self) -> Result<(), Error> {
        self.launched.stopped();
        ended_by_the_test(&self.transcript.0)
    }
}

/// Say beside the daemon's transcript at `transcript` that the test ended
/// its machine on purpose: the word of `atomos_test_answer::lost`, a line
/// added to the file of the machine's words, which its harness alone
/// writes ([`atomos_qemu::launch::ended_said`], the file's one writer). A
/// torn transcript gets no word.
fn ended_by_the_test(transcript: &Path) -> Result<(), Error> {
    let Some(word) = atomos_test_answer::lost::word_of(transcript)
        .with_context(|| format!("reading {}", transcript.display()))?
    else {
        return Ok(());
    };
    let beside = atomos_test_answer::lost::ended_beside(transcript);
    atomos_qemu::launch::ended_said(&beside, &word.written())
        .with_context(|| format!("writing {}", beside.display()))
}

#[cfg(test)]
pub(super) mod tests;
