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
//! machine, and starts it -- every machine of a run through one
//! [`Launcher`], [`Qemu`], which a test of the harness replaces by machines
//! standing in on their lines. In a measured run each machine is given a
//! share of its own for its programs' coverage counters, a copy of the blank
//! the run that measures laid ([`atomos_qemu::share`]): a file copied, no
//! program of the host's started for it.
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
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_error::said;
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::{
    self, Accelerator, CLOCK_PORT, Card, Display, QEMU, Serial, TESTD_PORT,
};
use atomos_qemu::monitor;
use atomos_qemu::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};
use atomos_qemu::verdict::{self, Verdict};
use atomos_secret::SecretBox;

use super::ended::daemon_ended;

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
    pub(super) fn accelerator(self) -> Accelerator {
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
    /// Whether its daemon is asked on one (docs/boot/testd.md, "Asked on its
    /// line").
    pub(crate) asked: bool,
    /// The hypervisor's socket of the machine on the virtual clock whose
    /// time it keeps as the world's, where it keeps one: a port the harness
    /// answers that machine's time on ([`super::timekeeping`]) -- a
    /// prober's, where the machine it stands beside keeps a time no clock
    /// outside it keeps pace with.
    pub(crate) timekeeping: Option<PathBuf>,
}

/// What a machine's hypervisor or a person at its console would hand its
/// vault at boot, handed by the test instead: the passphrase of the copy the
/// test made (Q-170).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Opened<'a> {
    /// The credential `atomos.vault`, from a file in the run's directory,
    /// which only this user can read -- never on QEMU's command line, which
    /// every user of the machine can.
    Credential(&'a Path),
    /// Typed on its serial line each time it asks.
    Typed(&'a SecretBox<str>),
    /// The credential `atomos.test.setup`, from such a file, which the
    /// stand-in for atomos Setup seals to the TPM at the first start, and
    /// then starts the machine again (decision 0258): that one reboot is let
    /// through, in place.
    Staged(&'a Path),
}

/// What systemd's console agent says each time it asks for a password: the
/// passphrase is typed [`READ_AFTER`] later, once the agent reads the line
/// -- what arrives before it does is lost.
const ASKED: &str = "Starting password query on /dev/ttyS0";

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
        match (vault, socket) {
            (Some(Opened::Typed(line)), Some(socket)) => Some(Self {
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
    errors: PathBuf,
    /// Its hypervisor's socket.
    qmp: PathBuf,
    typing: Option<Typing>,
    /// The line to its daemon, where it has one: its socket, connected the
    /// first time something is said on it.
    asked: Option<(PathBuf, Option<UnixStream>)>,
    /// The clock it keeps, which what is waited for is waited for by.
    clock: Clock,
    /// Whether a reboot it asks for still starts it again in place: until
    /// the start after the stand-in for atomos Setup's ([`Opened::Staged`]).
    staged: bool,
    /// Where in what it said each reboot or stop the test ordered began,
    /// and where the order ended -- none while it stands: a reboot it asks
    /// for that starts it again in place ([`Self::reboots_in_place`]), the
    /// staged start's among them. Its daemon's clean end within one is that
    /// stop's, never the daemon's death ([`daemon_ended`]).
    ordered: std::cell::RefCell<Vec<(usize, Option<usize>)>>,
    /// What its kernel is to say of Secure Boot, and the store that says
    /// so: its firmware's, as it was written for it (decisions 0063, 0102).
    secure_boot: (Verdict, PathBuf),
}

impl Machine<'_> {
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
        match (described.port(CLOCK_PORT), &self.lines.timekeeping) {
            (Some(port), Some(machine)) => {
                super::timekeeping::answering(directory, port.socket.clone(), machine.clone())
            }
            _ => Ok(()),
        }
    }

    /// Start it in `directory`, the run's, which every socket of its is below
    /// -- its wires, its switches' and its providers' ends among them -- with
    /// its files in `at`, `directory` itself or a directory below it: its
    /// TPM first, a fresh one, then the machine, given `share` to keep its
    /// programs' coverage counters on, in a measured run ([`share_in`]).
    ///
    /// # Errors
    ///
    /// The firmware's variables could not be written, or its TPM or QEMU
    /// not started.
    pub(crate) fn start(
        &self,
        directory: &Path,
        at: &Path,
        share: Option<machine::Measurement>,
    ) -> Result<Running, Error> {
        let opened = Directory::open(directory)
            .with_context(|| format!("opening {}", directory.display()))?;
        let readied = self.readied(at)?;
        let described = machine::Machine {
            measurement: share,
            ..self.described(directory, at, &readied.variables, &readied.emulator.tpm)
        };
        let errors = at.join(format!("{}.qemu.log", self.name));
        let log =
            File::create(&errors).with_context(|| format!("creating {}", errors.display()))?;
        let guest = qemu(&described, log)
            .map_err(|error| anyhow!("{}: {}", self.name, said(&error)))?
            .spawn()
            .with_context(|| format!("starting {QEMU} for {}", self.name))?;
        let asked = described
            .port(TESTD_PORT)
            .map(|port| (port.socket.clone(), None));
        self.timekept(directory, &described)?;
        let (serial, socket) = match described.serial {
            Serial::Socket { socket, log, .. } => (log, Some(socket)),
            Serial::Logged { log } => (log, None),
        };
        Ok(Running {
            name: self.name.to_owned(),
            directory: opened,
            guest,
            tpm: readied.emulator,
            serial,
            errors,
            qmp: described.monitor,
            typing: Typing::at(self.vault, socket),
            asked,
            clock: self.clock,
            staged: matches!(self.vault, Some(Opened::Staged(_))),
            ordered: std::cell::RefCell::new(if matches!(self.vault, Some(Opened::Staged(_))) {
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
}

/// How a run starts its machines: under QEMU ([`Qemu`]), as every run of
/// `atomos test` does, and, in the harness's own tests, by machines standing
/// in on their lines -- so that what a run asks of its machines and makes of
/// their answers is tested without a hypervisor. Every machine a run starts,
/// the image, the prober and the project's others, is started through one.
pub(crate) trait Launcher {
    /// `machine` started in `directory`, the run's, its files in `at`
    /// ([`Machine::start`]).
    ///
    /// # Errors
    ///
    /// It cannot be started.
    fn started(&self, machine: &Machine<'_>, directory: &Path, at: &Path)
    -> Result<Running, Error>;
}

/// The launcher of every run of `atomos test`: each machine under QEMU, by
/// [`Machine::start`] and nothing else -- given a share of its own where
/// the run is measured ([`share_in`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Qemu;

impl Launcher for Qemu {
    fn started(
        &self,
        machine: &Machine<'_>,
        directory: &Path,
        at: &Path,
    ) -> Result<Running, Error> {
        let share = share_in(atomos_qemu::share::measurement().as_deref(), machine.name)?;
        machine.start(directory, at, share)
    }
}

/// The share the machine `name` keeps its programs' coverage counters on,
/// in a run measured at `measurement` (roadmap M0.101, M0.496): a copy of
/// the blank share the run that measures laid there
/// ([`atomos_qemu::share::made`]) -- a measured machine without one keeps
/// them in its own memory until that is full, and its claims fail with
/// it. None in a run that is not measured, as every run of an operator's
/// is.
///
/// # Errors
///
/// The share cannot be made: the machine is not started unmeasured.
fn share_in(measurement: Option<&Path>, name: &str) -> Result<Option<machine::Measurement>, Error> {
    let Some(measurement) = measurement else {
        return Ok(None);
    };
    let made = atomos_qemu::share::made(measurement);
    Ok(Some(made.map_err(|why| anyhow!("{name}: {}", said(&why)))?))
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
        self.hypervisor(|qmp| monitor::cable(qmp, &format!("card{index}"), plugged))
    }

    /// Press its reset button: started again at once, nothing shut down.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn reset(&self) -> Result<(), Error> {
        self.hypervisor(monitor::reset)
    }

    /// Stop it where it is, or let it run on from there: to the machines
    /// beside it, stopped, a machine gone.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn paused(&self, paused: bool) -> Result<(), Error> {
        self.hypervisor(|qmp| monitor::paused(qmp, paused))
    }

    /// Have a reboot it asks for start it again in place, or end it, as it
    /// does unless told.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn reboots_in_place(&self, in_place: bool) -> Result<(), Error> {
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
        self.told_as(line, patience, |said| {
            answered(said).then(|| said.to_owned())
        })
    }

    /// [`Self::told`], the line `answered` recognises read as it reads it:
    /// what it makes of the first line after `line` it makes anything of.
    ///
    /// # Errors
    ///
    /// As [`Self::told`].
    pub(crate) fn told_as<T>(
        &mut self,
        line: &str,
        patience: Duration,
        answered: impl Fn(&str) -> Option<T>,
    ) -> Result<T, Error> {
        let found = |since: &str| since.lines().find_map(&answered);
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

    /// Say `line` to its daemon (docs/boot/testd.md, "Asked on its line").
    ///
    /// # Errors
    ///
    /// It has no line to its daemon, or the line cannot be written.
    pub(crate) fn tell(&mut self, line: &str) -> Result<(), Error> {
        let Some((socket, stream)) = &mut self.asked else {
            bail!("{} has no line to its daemon", self.name);
        };
        if stream.is_none() {
            *stream = Some(
                self.directory
                    .address(socket)
                    .map_err(std::io::Error::from)
                    .and_then(UnixStream::connect)
                    .with_context(|| format!("the line to {}'s daemon", self.name))?,
            );
        }
        if let Some(stream) = stream {
            stream
                .write_all(format!("{line}\n").as_bytes())
                .with_context(|| format!("saying {line:?} to {}'s daemon", self.name))?;
        }
        Ok(())
    }

    /// Everything it has said on its serial line so far -- every reading
    /// of it is this one -- where every boot of it runs under the Secure
    /// Boot its firmware's store gives, as its kernel says
    /// ([`verdict::breach`], decisions 0063 and 0102).
    ///
    /// # Errors
    ///
    /// A boot of it said another verdict, or went on without saying one:
    /// naming the line, the store, and the decisions it breaks.
    pub(crate) fn said(&self) -> Result<String, Error> {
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

    /// Wait until `enough` is true of what it said, and answer what it said.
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
        match self.watched(waiting_for, patience, enough)? {
            Watched::Enough(said) => Ok(said),
            Watched::Waited(said) => bail!(
                "{} did not get as far as {waiting_for} in {}{}\nall it said is in {}",
                self.name,
                atomos_output::duration(patience * self.clock.slower()),
                said_last(&said, "it said last"),
                self.serial.display()
            ),
        }
    }

    /// [`Self::watched`], as a line of the hub's ([`super::pulling::Watch`]):
    /// everything it said, however the watch ended.
    ///
    /// # Errors
    ///
    /// As [`Self::watched`].
    pub(crate) fn watch(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        enough: &mut dyn FnMut(&str) -> bool,
    ) -> Result<String, Error> {
        self.watched(waiting_for, patience, enough)
            .map(Watched::said)
    }

    /// Watch what it says until `enough` is true of it or `patience` is over,
    /// answering what it said as [`Self::until`] does: everything it said,
    /// and which of the two ended the watch.
    ///
    /// # Errors
    ///
    /// It stopped or halted, as [`Self::until`] says it; or a passphrase it
    /// asked for could not be typed.
    pub(crate) fn watched(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        let deadline = Instant::now() + patience * self.clock.slower();
        loop {
            let said = self.said()?;
            self.answer(&said)
                .with_context(|| format!("typing at {}'s console", self.name))?;
            self.past_the_staged_start(&said)?;
            if enough(&said) {
                return Ok(Watched::Enough(said));
            }
            if let Ok(Some(status)) = self.guest.try_wait() {
                let qemu = std::fs::read_to_string(&self.errors).unwrap_or_default();
                bail!(
                    "{} stopped ({status}) before {waiting_for}{}{}\nall it said is in {}",
                    self.name,
                    said_last(&qemu, "QEMU said"),
                    said_last(&said, "it said last"),
                    self.serial.display()
                );
            }
            if said.contains(HALTED) {
                bail!(
                    "{} halted before {waiting_for}{}\nall it said is in {}",
                    self.name,
                    said_last(&said, "it said last"),
                    self.serial.display()
                );
            }
            if let Some(ended) = daemon_ended(&said, &self.ordered.borrow()) {
                bail!(
                    "{}'s test daemon ended before {waiting_for}: {ended}{}\nall it said is in {}",
                    self.name,
                    said_last(&said, "it said last"),
                    self.serial.display()
                );
            }
            if Instant::now() > deadline {
                return Ok(Watched::Waited(said));
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the serial log and of QEMU's end; the events would be the \
                          serial line read as QEMU writes it and QEMU's pidfd"
            )]
            std::thread::sleep(Duration::from_millis(250));
        }
    }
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
    fn past_the_staged_start(&mut self, said: &str) -> Result<(), Error> {
        if self.staged && started_again_after_staging(said) {
            self.reboots_in_place(false)?;
            self.staged = false;
        }
        Ok(())
    }
}

/// How long a machine the test stands in for atomos Setup for is given to
/// stage its vault's seal and start again (decision 0258): two starts, the
/// first ended by the stand-in.
const STAGED_START: Duration = Duration::from_mins(5);

/// `running`, each machine the test stands in for atomos Setup for waited
/// for past the start after its stand-in's ([`Running::until`]), after which
/// a reboot it asks for ends it.
///
/// # Errors
///
/// One stopped, halted or did not start again in [`STAGED_START`].
pub(crate) fn past_their_staged_starts(mut running: Vec<Running>) -> Result<Vec<Running>, Error> {
    for machine in running.iter_mut().filter(|machine| machine.staged) {
        machine.until(
            "its start after the stand-in for atomos Setup",
            STAGED_START,
            started_again_after_staging,
        )?;
    }
    Ok(running)
}

/// Whether `said` shows a start after the stand-in for atomos Setup staged
/// the vault's seal: `atomos-init` speaking after its line.
pub(crate) fn started_again_after_staging(said: &str) -> bool {
    said.find(atomos_test_image::fitting::SETUP_STAGED)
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
    fn drop(&mut self) {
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
const HALTED: &str = "reboot: System halted";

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
pub(super) mod tests {
    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};

    use atomos_qemu::directory::Directory;
    use atomos_qemu::machine::{
        Accelerator, Card, Credential, Display, Network, Reboot, Serial, mebibytes,
    };
    use atomos_qemu::tpm::Tpm;
    use atomos_qemu::verdict::Verdict;
    use atomos_secret::SecretBox;
    use atomos_testkit::timeout::Timeout;

    use super::{
        ASKED, Asked, Emulator, Lines, Machine, Opened, READ_AFTER, Running, Typing, Watched,
        said_last,
    };

    /// A process to stand for a machine's TPM, its state named in `at`.
    fn stand_in_tpm(at: &Path) -> Emulator {
        Emulator {
            process: atomos_testkit::run::command("sleep")
                .arg("60")
                .spawn()
                .expect("sleep runs"),
            tpm: atomos_qemu::tpm::Tpm::named(at, "gw.tpm").expect("a name"),
        }
    }

    /// The longest name a machine of a project's has: a label's 63 bytes.
    fn longest_name() -> String {
        "m".repeat(63)
    }

    /// A run's directory under a cache that lies deep, made, with the
    /// directory of the project's other machines below it: its path alone
    /// longer than a socket's address holds.
    fn deep_run(temporary: &tempfile::TempDir) -> PathBuf {
        let run = atomos_testkit::qemu::deeper_than_an_address(temporary.path())
            .join("atomos/test/4194304/broken");
        std::fs::create_dir_all(run.join("beside")).expect("made");
        run
    }

    /// A machine running in `at`, saying what it says to `serial`: a
    /// process stands for QEMU, another for its TPM.
    pub(in crate::testing) fn running_on_a_stand_in(at: &Path, serial: PathBuf) -> Running {
        Running {
            name: "gw".to_owned(),
            directory: Directory::open(at).expect("the run's directory"),
            guest: atomos_testkit::run::command("sleep")
                .arg("60")
                .spawn()
                .expect("sleep runs"),
            tpm: stand_in_tpm(at),
            serial,
            errors: at.join("qemu.log"),
            qmp: at.join("qmp.sock"),
            typing: None,
            asked: None,
            clock: super::Clock::Real,
            staged: false,
            ordered: std::cell::RefCell::new(Vec::new()),
            secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
        }
    }

    /// A machine called `name` running in `at`, booted as a test image's
    /// serial line says ([`BOOTED`]), whose daemon has said `first` on its
    /// console and answers each line said to it on its line with the lines
    /// `answers` makes of it, said after it -- as the daemon says them
    /// (docs/boot/testd.md, "Asked on its line"). Its hypervisor's socket is
    /// `name.qmp.sock` there. The daemon's thread gives back every line it
    /// heard once its line is closed: by the machine, gone, or by a
    /// connection that says nothing ([`StandIns`]'s end).
    pub(in crate::testing) fn answering_as(
        at: &Path,
        (name, first): (&str, &[&str]),
        mut answers: impl FnMut(&str) -> Vec<String> + Send + 'static,
    ) -> (Running, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{BufRead as _, Write as _};
        let socket = at.join(format!("{name}.asked.sock"));
        let serial = at.join(format!("{name}.serial.log"));
        let begun: String = first.iter().flat_map(|line| [*line, "\n"]).collect();
        std::fs::write(&serial, format!("{BOOTED}{begun}")).expect("written");
        let directory = Directory::open(at).expect("the run's directory");
        let listener =
            std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
                .expect("the line");
        let daemon = {
            let serial = serial.clone();
            std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("connected");
                let mut heard = Vec::new();
                for line in std::io::BufReader::new(stream).lines() {
                    let line = line.expect("a line");
                    let mut log = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&serial)
                        .expect("the log");
                    for answer in answers(&line) {
                        writeln!(log, "{answer}").expect("written");
                    }
                    heard.push(line);
                }
                heard
            })
        };
        let mut running = running_on_a_stand_in(at, serial);
        name.clone_into(&mut running.name);
        running.qmp = at.join(format!("{name}.qmp.sock"));
        running.asked = Some((socket, None));
        (running, daemon)
    }

    /// What the daemon of a machine standing in answers a line said to it
    /// with.
    type Answers = dyn FnMut(&str) -> Vec<String> + Send;

    /// One machine's stand-in: what its daemon says first, and how it
    /// answers.
    struct Scripted {
        first: Vec<String>,
        answers: Box<Answers>,
    }

    /// Every line each machine standing in heard, by its name, over all its
    /// starts.
    type Heard = std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<String>>>>;

    /// Machines standing in for those a run starts ([`super::Launcher`]),
    /// each by its name: started, a machine running in a directory of its
    /// own ([`answering_as`]) whose daemon has said what it is to say first
    /// and answers each line said to it as it is to. Every line each heard
    /// is kept by its name ([`Self::heard`]); a machine nothing stands in
    /// for is not started. Each line a run never spoke on is closed when
    /// this is dropped, so that no daemon's thread outlives the test.
    pub(in crate::testing) struct StandIns {
        directory: tempfile::TempDir,
        scripted: std::collections::BTreeMap<String, std::sync::Arc<std::sync::Mutex<Scripted>>>,
        heard: Heard,
        /// Each start: the machine's name, its directory, held open, and its
        /// daemon's socket there.
        started: std::sync::Mutex<Vec<(String, Directory, PathBuf)>>,
    }

    impl StandIns {
        /// None yet.
        pub(in crate::testing) fn new() -> Self {
            Self {
                directory: tempfile::tempdir().expect("a directory of the stand-ins' own"),
                scripted: std::collections::BTreeMap::new(),
                heard: Heard::default(),
                started: std::sync::Mutex::new(Vec::new()),
            }
        }

        /// And the machine `name`, whose daemon says `first` and answers by
        /// `answers`.
        #[must_use]
        pub(in crate::testing) fn with(
            mut self,
            name: &str,
            first: &[&str],
            answers: impl FnMut(&str) -> Vec<String> + Send + 'static,
        ) -> Self {
            self.scripted.insert(
                name.to_owned(),
                std::sync::Arc::new(std::sync::Mutex::new(Scripted {
                    first: first.iter().map(|line| (*line).to_owned()).collect(),
                    answers: Box::new(answers),
                })),
            );
            self
        }

        /// The machines started, by their names, in the order they were.
        pub(in crate::testing) fn starts(&self) -> Vec<String> {
            self.started
                .lock()
                .expect("not poisoned")
                .iter()
                .map(|(name, _, _)| name.clone())
                .collect()
        }

        /// Every line the daemon of the machine `name` heard, in order, over
        /// all its starts.
        pub(in crate::testing) fn heard(&self, name: &str) -> Vec<String> {
            self.heard
                .lock()
                .expect("not poisoned")
                .get(name)
                .cloned()
                .unwrap_or_default()
        }
    }

    impl super::Launcher for StandIns {
        fn started(
            &self,
            machine: &Machine<'_>,
            _: &Path,
            _: &Path,
        ) -> Result<Running, anyhow::Error> {
            let name = machine.name.to_owned();
            let scripted = std::sync::Arc::clone(
                self.scripted
                    .get(&name)
                    .ok_or_else(|| anyhow::anyhow!("no machine stands in for {name}"))?,
            );
            let mut started = self.started.lock().expect("not poisoned");
            let at = self
                .directory
                .path()
                .join(format!("{name}.{}", started.len()));
            std::fs::create_dir(&at).expect("a start's directory");
            let first = scripted.lock().expect("not poisoned").first.clone();
            let first: Vec<&str> = first.iter().map(String::as_str).collect();
            let heard = std::sync::Arc::clone(&self.heard);
            let (running, _) = answering_as(&at, (machine.name, &first), move |line| {
                heard
                    .lock()
                    .expect("not poisoned")
                    .entry(name.clone())
                    .or_default()
                    .push(line.to_owned());
                (scripted.lock().expect("not poisoned").answers)(line)
            });
            started.push((
                machine.name.to_owned(),
                Directory::open(&at).expect("the start's directory"),
                at.join(format!("{}.asked.sock", machine.name)),
            ));
            Ok(running)
        }
    }

    impl Drop for StandIns {
        fn drop(&mut self) {
            // A connection that says nothing: the end of a line nobody spoke
            // on, whose daemon's thread waits for one still. One spoken on
            // is closed already, its machine gone.
            for (_, directory, socket) in self
                .started
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
            {
                if let Ok(address) = directory.address(socket) {
                    drop(std::os::unix::net::UnixStream::connect(address));
                }
            }
        }
    }

    /// QEMU's monitor of a machine, played at its hypervisor's socket `qmp`
    /// in its run's `directory` for `connections` connections: each
    /// greeted, its negotiation answered and its one command answered, as
    /// QMP answers one it carried out (docs: QEMU's QMP specification).
    /// Every line it heard, in order, its negotiations among them.
    pub(in crate::testing) fn hypervisor_on_a_stand_in(
        (directory, qmp): (&Directory, &Path),
        connections: usize,
    ) -> std::thread::JoinHandle<Vec<String>> {
        use std::io::{BufRead as _, Write as _};
        let listener =
            std::os::unix::net::UnixListener::bind(directory.address(qmp).expect("an address"))
                .expect("the monitor");
        std::thread::spawn(move || {
            let mut heard = Vec::new();
            for _ in 0..connections {
                let (stream, _) = listener.accept().expect("connected");
                let mut writer = stream.try_clone().expect("cloned");
                let mut reader = std::io::BufReader::new(stream);
                writer
                    .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                    .expect("greeted");
                for _ in 0..2 {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("heard");
                    heard.push(line.trim().to_owned());
                    writer.write_all(b"{\"return\": {}}\n").expect("answered");
                }
            }
            heard
        })
    }

    /// The harness's own stand-ins ([`StandIns`]): a run that
    /// starts a machine its test stands nothing in for fails, naming it, and
    /// one started is a machine of that name on its own line. Technique:
    /// error guessing, and a start. Oracle: the refusal's sentence, and the
    /// daemon's protocol (docs/boot/testd.md): what it said first, then its
    /// answer to the line said to it, kept by its name.
    #[test]
    fn a_run_starts_the_machines_standing_in_by_their_names_and_no_other() {
        use super::Launcher as _;
        let firmware = super::Firmware::enforcing_unread(Vec::new());
        let machines = StandIns::new().with("gw", &["TESTD probing"], |line| {
            vec![format!("TESTD heard {line}"), "TESTD done".to_owned()]
        });
        let refused = machines
            .started(
                &Machine {
                    name: "prober",
                    ..gateway(&firmware)
                },
                Path::new("/run"),
                Path::new("/run"),
            )
            .expect_err("nothing stands in for it");
        assert_eq!(refused.to_string(), "no machine stands in for prober");
        let mut running = machines
            .started(&gateway(&firmware), Path::new("/run"), Path::new("/run"))
            .expect("started");
        let answer = running
            .told("ask a:b", Timeout::Answer.duration(), |line| {
                line == "TESTD done"
            })
            .expect("answered");
        assert_eq!(answer, "TESTD done");
        let said = running.said().expect("said");
        assert!(
            said.ends_with("TESTD probing\nTESTD heard ask a:b\nTESTD done\n"),
            "{said}"
        );
        assert_eq!(machines.heard("gw"), ["ask a:b"]);
        assert_eq!(machines.heard("prober"), Vec::<String>::new());
        assert_eq!(machines.starts(), ["gw"]);
        // Started again, its line a new one, and what it heard kept over
        // both starts; the second never spoken on, closed at the end.
        drop(running);
        let again = machines
            .started(&gateway(&firmware), Path::new("/run"), Path::new("/run"))
            .expect("started again");
        assert!(again.said().expect("said").ends_with("TESTD probing\n"));
        assert_eq!(machines.starts(), ["gw", "gw"]);
        drop(again);
        drop(machines);
    }

    /// Verifies: REQ-TEST-874. Technique: scenario. Oracle: specification.
    /// Q-187 -- a disturbance pulls a machine's cables and has
    /// its reboots start it again or end it. Technique: scenario against a stand-in
    /// hypervisor. Oracle: QMP's commands as QEMU's manual names them --
    /// `set_link` takes a card's cable out or puts it back, `set-action`
    /// says what a reboot does -- and an unanswered hypervisor said by its
    /// socket's own path.
    #[test]
    fn a_machine_s_cables_and_its_reboots_are_asked_of_its_hypervisor() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let (running, _daemon) = answering_as(at, ("gw", &[]), |_| Vec::new());
        let unasked = running.cable(0, false).expect_err("nothing serves it");
        assert!(
            atomos_error::said(unasked.as_ref()).starts_with(&format!(
                "gw's hypervisor at {}: ",
                at.join("gw.qmp.sock").display()
            )),
            "{}",
            atomos_error::said(unasked.as_ref())
        );
        let hypervisor = hypervisor_on_a_stand_in((&running.directory, &running.qmp), 3);
        running.cable(1, false).expect("its cable out");
        running
            .reboots_in_place(true)
            .expect("a reboot starts it again");
        running.reboots_in_place(false).expect("a reboot ends it");
        let heard = hypervisor.join().expect("the monitor's side");
        let commands: Vec<&str> = heard
            .iter()
            .map(String::as_str)
            .filter(|line| !line.contains("qmp_capabilities"))
            .collect();
        assert_eq!(
            commands,
            [
                r#"{"execute":"set_link","arguments":{"name":"card1","up":false}}"#,
                r#"{"execute":"set-action","arguments":{"reboot":"reset"}}"#,
                r#"{"execute":"set-action","arguments":{"reboot":"shutdown"}}"#,
            ]
        );
    }

    #[test]
    fn a_run_keeps_real_time_unless_told_virtual_time_and_nothing_else() {
        use super::Clock;
        assert_eq!(Clock::named(None), Ok(Clock::Real));
        assert_eq!(Clock::named(Some("real")), Ok(Clock::Real));
        assert_eq!(Clock::named(Some("virtual")), Ok(Clock::Virtual));
        let why = Clock::named(Some("fast")).expect_err("no such clock");
        assert!(why.contains("\"fast\""), "{why}");
        assert_eq!(Clock::Real.accelerator(), Accelerator::Kvm);
        assert_eq!(Clock::Virtual.accelerator(), Accelerator::Emulated);
        assert_eq!(Clock::Real.slower(), 1);
        // Twenty times on the virtual clock (measurement 0061).
        assert_eq!(Clock::Virtual.slower(), 20);
    }

    /// A boot as a test image's serial line begins it: the kernel's banner,
    /// its verdict of Secure Boot -- what every boot is held to say
    /// ([`super::Running::said`]) -- and a line of its own.
    pub(in crate::testing) const BOOTED: &str =
        "[ 0.0] Linux version 6.12.0\n[ 0.0] Secure boot enabled\n[ 1.0] booted\n";

    /// The firmware the tests' machines start in.
    pub(in crate::testing) static FIRMWARE: super::Firmware =
        super::Firmware::enforcing_unread(Vec::new());

    /// A card on the wire `socket`, bound to `slot` where it is.
    pub(in crate::testing) fn card(address: &str, slot: Option<u8>, socket: &str) -> Card {
        Card {
            address: address.parse().expect("a hardware address"),
            slot,
            network: Network::Stream {
                socket: PathBuf::from(socket),
                listens: false,
            },
            capture: None,
        }
    }

    /// A machine called `gw` with nothing but its disk, in 1.5 GiB.
    pub(in crate::testing) fn gateway(firmware: &super::Firmware) -> Machine<'_> {
        Machine {
            name: "gw",
            disk: Path::new("/run/gw,1.disk.qcow2"),
            sector: atomos_image::sector::Size::Bytes512,
            memory: mebibytes(1536),
            processors: NonZeroU32::MIN,
            clock: super::Clock::Real,
            firmware,
            cards: Vec::new(),
            handed: Vec::new(),
            vault: None,
            credentials: Vec::new(),
            lines: Lines::default(),
            beside: super::Beside::default(),
            display: Display::None,
        }
    }

    #[test]
    fn qemu_is_started_in_the_run_s_directory_told_what_the_machine_is() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = deep_run(&temporary);
        let tpm = Tpm::named(&run, "gw.tpm").expect("a name");
        let described = gateway(&FIRMWARE).described(&run, &run, &run.join("gw.vars.fd"), &tpm);
        let log = || std::fs::File::create(run.join("gw.qemu.log")).expect("its log");
        let qemu = super::qemu(&described, log()).expect("told");
        assert_eq!(qemu.get_program(), atomos_qemu::machine::QEMU);
        // In the run's directory, which its sockets are named in.
        assert_eq!(qemu.get_current_dir(), Some(run.as_path()));
        let told: Vec<String> = qemu
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(told, described.arguments().expect("told"));
        assert!(
            told.contains(&"socket,id=monitor,path=gw.qmp.sock,server=on,wait=off".to_owned()),
            "{told:?}"
        );
        // A socket outside its directory: no QEMU, and why.
        let elsewhere = atomos_qemu::machine::Machine {
            monitor: temporary.path().join("qmp.sock"),
            ..described
        };
        let refused = super::qemu(&elsewhere, log()).expect_err("outside");
        assert!(
            atomos_error::said(&refused).starts_with("the socket "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// A machine running in `at` as [`running_on_a_stand_in`] has it, its
    /// hypervisor's socket outside the directory it was started in: one
    /// whose hypervisor is never asked.
    pub(in crate::testing) fn unaskable(at: &Path) -> Running {
        let mut running = running_on_a_stand_in(at, at.join("serial.log"));
        running.qmp = PathBuf::from("/elsewhere/qmp.sock");
        running
    }

    #[test]
    fn a_firmware_whose_variables_are_no_store_is_refused_for_what_its_kernel_would_say() {
        // Boundary: bytes that are no OVMF variable store say nothing of
        // Secure Boot, and no machine is started on them. Oracle: the
        // store's reader's refusal, named.
        let refused = super::Firmware::of(b"the store".to_vec())
            .expect_err("no store")
            .to_string();
        assert!(
            refused.starts_with("the firmware's variables: not an OVMF variable store"),
            "{refused}"
        );
    }

    #[test]
    fn a_machine_whose_kernel_found_secure_boot_otherwise_than_its_store_is_refused_at_once() {
        // Requirement: every machine `atomos test` starts runs under Secure
        // Boot (decision 0063), held on every boot by what its kernel says
        // it found, not by which firmware a source names (roadmap M20.5).
        // Technique: a breaker -- a store that enforces it, a kernel that
        // found it off -- and its metamorphic pair, the same boot on a
        // store switched off (decision 0102). Oracle: the kernel's own
        // verdict against the store's.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("serial.log");
        std::fs::write(
            &serial,
            "[    0.000000] Secure boot disabled\nTESTD summary 1 answered, 0 failed\n",
        )
        .expect("what it said");
        let mut running = running_on_a_stand_in(at, serial);
        let refused = running
            .until("its summary", Timeout::Answer.duration(), |said| {
                said.contains("TESTD summary")
            })
            .expect_err("refused, though what it waited for was said");
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.starts_with("gw: the machine's kernel said"),
            "{refused}"
        );
        assert!(refused.contains("(decision 0063)"), "{refused}");
        running.secure_boot.0 = Verdict::Disabled;
        assert!(
            running
                .until("its summary", Timeout::Answer.duration(), |said| {
                    said.contains("TESTD summary")
                })
                .is_ok()
        );
        drop(running);
    }

    #[test]
    fn a_machine_whose_boot_went_on_without_its_kernel_s_verdict_is_refused_at_every_reading() {
        // Requirement: every boot of every machine `atomos test` starts
        // says it runs under Secure Boot, positively (decision 0063, roadmap
        // M20.5). Technique: the breaker -- a boot that went as far as its
        // daemon's answers with no verdict said, as a kernel told to be
        // quiet leaves it -- read by each reader, `said` and `until`.
        // Oracle: the refusal, naming what the boot went as far as.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("serial.log");
        std::fs::write(
            &serial,
            "BdsDxe: starting Boot0001\nTESTD summary 1 answered, 0 failed\n",
        )
        .expect("what it said");
        let mut running = running_on_a_stand_in(at, serial.clone());
        let said = atomos_error::said(running.said().expect_err("unsaid").as_ref());
        assert!(
            said.starts_with(
                "gw: the machine went as far as \"TESTD summary 1 answered, 0 failed\" without its \
                 kernel saying what it found of Secure Boot"
            ),
            "{said}"
        );
        let waited = running
            .until("its summary", Timeout::Answer.duration(), |said| {
                said.contains("TESTD summary")
            })
            .expect_err("refused, though what it waited for was said");
        assert_eq!(atomos_error::said(waited.as_ref()), said);
        // Said first, the same boot is read.
        std::fs::write(
            &serial,
            format!("{BOOTED}TESTD summary 1 answered, 0 failed\n"),
        )
        .expect("what it said");
        assert!(running.said().is_ok());
        drop(running);
    }

    #[test]
    fn a_hypervisor_whose_socket_has_no_address_is_not_asked_saying_whose() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        // Its QMP socket outside the directory it was started in.
        let running = unaskable(at);
        for refused in [
            running.cable(0, false),
            running.reset(),
            running.paused(true),
            running.reboots_in_place(true),
        ] {
            let said = atomos_error::said(refused.expect_err("no address").as_ref());
            assert!(said.starts_with("gw's hypervisor: "), "{said}");
            assert!(said.contains("/elsewhere/qmp.sock is not in"), "{said}");
        }
        drop(running);
    }

    #[test]
    fn a_hypervisor_that_does_not_answer_is_said_by_its_socket_s_own_path() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = deep_run(&temporary);
        let mut running = running_on_a_stand_in(&run, run.join("serial.log"));
        running.qmp = run.join(format!("{}.qmp.sock", longest_name()));
        // A QMP that hangs up on whoever connects.
        let listener = std::os::unix::net::UnixListener::bind(
            running.directory.address(&running.qmp).expect("an address"),
        )
        .expect("bound");
        let hanging_up = std::thread::spawn(move || drop(listener.accept()));
        let said = atomos_error::said(running.reset().expect_err("hung up on").as_ref());
        assert!(
            said.starts_with(&format!(
                "gw's hypervisor at {}: QMP",
                running.qmp.display()
            )),
            "{said}"
        );
        assert!(!said.contains("/proc/self/fd"), "{said}");
        hanging_up.join().expect("hung up");
        drop(running);
    }

    #[test]
    fn a_reboot_ends_it_again_once_the_start_after_the_stand_in_for_setup_is_under_way() {
        use atomos_test_image::fitting::SETUP_STAGED;

        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = deep_run(&temporary);
        let serial = run.join("serial.log");
        // Its first start, staged: nothing asked of its hypervisor yet.
        std::fs::write(
            &serial,
            format!("atomos-init: the machine ID is 0123\n{SETUP_STAGED}\n"),
        )
        .expect("written");
        let mut running = running_on_a_stand_in(&run, serial.clone());
        running.staged = true;
        running.qmp = run.join("gw.qmp.sock");
        let said = running
            .until("its line", Timeout::Answer.duration(), |said| {
                said.contains(SETUP_STAGED)
            })
            .expect("said");
        assert!(said.contains(SETUP_STAGED));
        assert!(running.staged, "still to start again");
        // The start after it: told over QMP that a reboot ends it again, once.
        let qemu = hypervisor_on_a_stand_in((&running.directory, &running.qmp), 1);
        std::fs::write(
            &serial,
            format!(
                "{BOOTED}atomos-init: the machine ID is 0123\n{SETUP_STAGED}\nBdsDxe: loading\n\
                 {BOOTED}atomos-init: the machine ID is 0123\nTESTD summary\n"
            ),
        )
        .expect("written");
        // Waited for as a machine beside the image is, with one that the
        // test stands in for nothing for, which is not waited for.
        let other = tempfile::tempdir().expect("a directory of the test's own");
        let unstaged = running_on_a_stand_in(other.path(), other.path().join("serial.log"));
        let mut both =
            super::past_their_staged_starts(vec![running, unstaged]).expect("started again");
        drop(both.pop());
        let mut running = both.pop().expect("the staged one");
        assert!(!running.staged, "ended by a reboot again");
        assert_eq!(
            qemu.join().expect("asked")[1],
            r#"{"execute":"set-action","arguments":{"reboot":"shutdown"}}"#
        );
        // Asked once: nothing listens any more, and nothing is asked.
        running
            .until("its summary", Timeout::Answer.duration(), |said| {
                said.contains("TESTD summary")
            })
            .expect("said");
        drop(running);
    }

    /// Verifies: REQ-TEST-873. Technique: partition. Oracle: specification.
    /// Roadmap M0.496 -- in a measured run every machine
    /// `atomos test` starts is given a share of its own, a copy of the
    /// run's blank, and one whose share cannot be made is not started,
    /// named; in any other run none. Technique: equivalence partition of
    /// the run -- not measured, measured without its blank, measured.
    /// Oracle: atomos-qemu's share as its module states it -- under the
    /// measurement's `shares`, as large as the blank -- and the refusal's
    /// sentence naming the machine and the blank.
    #[test]
    fn a_machine_of_a_measured_run_is_given_a_share_of_its_own_and_of_any_other_run_none() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        assert!(super::share_in(None, "gw").expect("none").is_none());
        let refused = super::share_in(Some(at), "gw").expect_err("no blank");
        assert!(
            atomos_error::said(refused.as_ref()).starts_with(&format!(
                "gw: {}, the blank share a measured run lays for its machines, cannot be read",
                at.join(atomos_qemu::share::BLANK).display()
            )),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let blank = std::fs::File::create(at.join(atomos_qemu::share::BLANK)).expect("made");
        blank.set_len(2 << 20).expect("sized");
        let share = super::share_in(Some(at), "gw")
            .expect("made")
            .expect("a share");
        assert!(share.file.starts_with(at.join(atomos_qemu::share::SHARES)));
        assert_eq!(share.size.get(), 2);
    }

    #[test]
    fn a_machine_whose_slots_clash_is_not_started() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let firmware = super::Firmware::enforcing_unread(b"the store".to_vec());
        let machine = Machine {
            cards: vec![
                card("52:54:00:00:30:01", Some(0x10), "/run/wire0.sock"),
                card("52:54:00:00:30:02", Some(0x10), "/run/wire1.sock"),
            ],
            ..gateway(&firmware)
        };
        // Through the launcher every run of `atomos test` starts its
        // machines by.
        let refused =
            super::Launcher::started(&super::Qemu, &machine, temporary.path(), temporary.path())
                .expect_err("two cards in one slot")
                .to_string();
        assert_eq!(refused, "gw: card 0 and card 1 are both bound to slot 0x10");
    }

    #[test]
    fn a_vault_s_passphrase_is_a_credential_from_a_file_or_typed_at_its_console() {
        let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
        let described = |vault, credentials: Vec<PathBuf>| {
            Machine {
                vault: Some(vault),
                credentials,
                ..gateway(&FIRMWARE)
            }
            .described(
                Path::new("/run"),
                Path::new("/run"),
                Path::new("/run/gw.vars.fd"),
                &tpm,
            )
        };
        // The passphrase in a file only this user reads, never on the
        // command line every user of the machine can -- and a credential of
        // the run's own beside it, the claims left out (Q-187), from a file
        // as well.
        let credited = described(
            Opened::Credential(Path::new("/run/vault.credential")),
            vec![PathBuf::from("/run/left-out.credential")],
        );
        assert_eq!(
            credited.credentials,
            [
                Credential::File(PathBuf::from("/run/vault.credential")),
                Credential::File(PathBuf::from("/run/left-out.credential"))
            ]
        );
        assert_eq!(
            credited.serial,
            Serial::Logged {
                log: PathBuf::from("/run/gw.serial.log")
            }
        );
        let line = SecretBox::new(Box::from("the run's passphrase"));
        let typed = described(Opened::Typed(&line), Vec::new());
        assert_eq!(
            typed.serial,
            Serial::Socket {
                socket: PathBuf::from("/run/gw.serial.sock"),
                log: PathBuf::from("/run/gw.serial.log"),
                listens: true,
            }
        );
        assert_eq!(typed.credentials, []);
        let told = typed.arguments().expect("told").join(" ");
        assert!(!told.contains("the run's passphrase"), "{told}");
        // A reboot it asks for ends it -- but the one the stand-in for atomos
        // Setup ends the first start with, where the test stands in for it
        // (decision 0258), which starts it again in place.
        assert_eq!(credited.reboot, Reboot::Ends);
        assert_eq!(typed.reboot, Reboot::Ends);
        let staged = described(
            Opened::Staged(Path::new("/run/vault.credential")),
            Vec::new(),
        );
        assert_eq!(staged.reboot, Reboot::Restarts);
        // Typed where its console is a socket, and nowhere else.
        let socket = || Some(PathBuf::from("/run/gw.serial.sock"));
        let typing = super::Typing::at(Some(Opened::Typed(&line)), socket()).expect("typed");
        assert_eq!(
            (typing.socket.as_path(), typing.answered, typing.asked),
            (Path::new("/run/gw.serial.sock"), 0, None)
        );
        assert_eq!(typing.line.expose_secret(), "the run's passphrase");
        assert!(super::Typing::at(Some(Opened::Typed(&line)), None).is_none());
        let file = Path::new("/run/vault.credential");
        for vault in [
            Some(Opened::Staged(file)),
            Some(Opened::Credential(file)),
            None,
        ] {
            assert!(super::Typing::at(vault, socket()).is_none(), "{vault:?}");
        }
        assert_eq!(
            staged.credentials,
            [Credential::File(PathBuf::from("/run/vault.credential"))]
        );
        assert_eq!(
            staged.serial,
            Serial::Logged {
                log: PathBuf::from("/run/gw.serial.log")
            }
        );
    }

    #[test]
    fn the_start_after_the_stand_in_for_setup_is_told_by_atomos_init_speaking_after_its_line() {
        use atomos_test_image::fitting::SETUP_STAGED;

        use super::started_again_after_staging;

        let first = "atomos-init: the machine ID is 0123\n[  OK  ] Started units\n";
        assert!(!started_again_after_staging(first));
        let staged = format!("{first}{SETUP_STAGED}\n[  OK  ] Reached target reboot.target\n");
        assert!(!started_again_after_staging(&staged));
        assert!(started_again_after_staging(&format!(
            "{staged}BdsDxe: loading Boot0001\natomos-init: the machine ID is 0123\n"
        )));
        assert!(!started_again_after_staging(
            "atomos-init: the machine ID is 0123\n"
        ));
    }

    #[test]
    fn the_passphrase_is_typed_once_for_each_time_it_is_asked_a_second_after() {
        use std::io::Read as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-typing-")
            .tempdir()
            .expect("a directory of the test's own");
        // Under a deep cache, its line the longest a machine beside the
        // image has: reached through the run's directory's descriptor, as
        // QEMU, started there, binds it by its name.
        let run = deep_run(&temporary);
        let at = run.as_path();
        let socket = at.join(format!("beside/{}.serial.sock", longest_name()));
        let directory = Directory::open(at).expect("the run's directory");
        let listener =
            std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
                .expect("the serial line");
        let mut running = Running {
            name: "gw".to_owned(),
            directory,
            // A process to stand for QEMU, stopped when the machine is.
            guest: atomos_testkit::run::command("sleep")
                .arg("60")
                .spawn()
                .expect("sleep runs"),
            tpm: stand_in_tpm(at),
            serial: at.join("serial.log"),
            errors: at.join("qemu.log"),
            qmp: at.join("qmp.sock"),
            typing: Some(Typing {
                socket,
                stream: None,
                line: SecretBox::new(Box::from("abc123")),
                answered: 0,
                asked: None,
            }),
            asked: None,
            clock: super::Clock::Real,
            staged: false,
            ordered: std::cell::RefCell::new(Vec::new()),
            secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
        };
        let once = format!("booting\n{ASKED}\n");
        // What is typed is told no one.
        let told = format!("{running:?}");
        assert!(
            told.contains("Typing") && !told.contains("abc123"),
            "{told}"
        );
        running.answer(&once).expect("nothing typed yet");
        asked_a_while_ago(&mut running);
        running.answer(&once).expect("typed");
        running.answer(&once).expect("not again");
        let twice = format!("{once}that passphrase does not open the vault\n{ASKED}\n");
        running.answer(&twice).expect("nothing typed yet");
        asked_a_while_ago(&mut running);
        running.answer(&twice).expect("typed again");
        let (mut line, _) = listener.accept().expect("connected");
        // As much as was typed: the line stays open, as QEMU's does, while
        // the machine runs.
        let mut typed = [0u8; 14];
        line.read_exact(&mut typed).expect("what was typed");
        drop(running);
        drop(line);
        assert_eq!(&typed, b"abc123\rabc123\r");
    }

    /// Verifies: STD-SEC-38 (a VM test with any refusal of `AppArmor`
    /// fails). Technique: partition -- an image that makes the claim and
    /// was refused something late, and one that does not make it.
    /// Oracle: testd's own line protocol (docs/boot/testd.md, "Asked on its
    /// line"): asked once more at the end, its answer is the run's last
    /// line for the claim, which is the claim's answer.
    #[test]
    fn the_end_of_a_run_asks_the_image_once_more_what_apparmor_refused() {
        use std::io::{BufRead as _, Write as _};
        let temporary = tempfile::Builder::new()
            .prefix("atomos-denied-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("serial.log");
        std::fs::write(
            &serial,
            "[    0.000000] Secure boot enabled\n\
             TESTD ok hardening:apparmor/nothing_denied [hardening:-]\n",
        )
        .expect("what it said first");
        let socket = at.join("asked.sock");
        let directory = Directory::open(at).expect("the run's directory");
        let listener =
            std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
                .expect("the line to its daemon");
        let said = serial.clone();
        // The daemon, asked on its line: a refusal since the first answer.
        let daemon = std::thread::spawn(move || {
            let (line, _) = listener.accept().expect("connected");
            let mut asked = String::new();
            std::io::BufReader::new(line)
                .read_line(&mut asked)
                .expect("asked");
            std::fs::OpenOptions::new()
                .append(true)
                .open(&said)
                .and_then(|mut file| {
                    file.write_all(
                        b"TESTD failed hardening:apparmor/nothing_denied [hardening:-]\t\
                          AppArmor refused, in this boot:\n",
                    )
                })
                .expect("answered");
            asked
        });
        let mut running = running_on_a_stand_in(at, serial);
        running.asked = Some((socket, None));
        let claims = "hardening:apparmor/nothing_denied\tthree\thardening:-\n";
        let carried = super::super::tests::wired("", claims, Vec::new());
        let told =
            super::super::booting::refusals(&mut running, &carried).expect("answered at the end");
        assert_eq!(
            daemon.join().expect("the daemon"),
            "ask hardening:apparmor/nothing_denied\n"
        );
        assert!(
            told.starts_with("TESTD failed hardening:apparmor/nothing_denied ")
                && told.ends_with('\n'),
            "{told}"
        );
        // An image that makes no such claim is not asked it.
        let carried = super::super::tests::wired("", "", Vec::new());
        assert_eq!(
            super::super::booting::refusals(&mut running, &carried).expect("not asked"),
            ""
        );
    }

    #[test]
    fn a_watch_ends_when_what_it_said_is_enough_or_its_patience_is_over_and_a_halt_ends_it() {
        // Partition of how a watch ends: what it said enough, the patience
        // over first, and a halted machine. Oracle: `until`'s contract --
        // everything it said either way, which ended it told apart, and a
        // halt an error at once, never a patience waited out.
        // Its kernel's Secure Boot verdict first, as every boot says it.
        const SAID: &str = "[    0.000000] Secure boot enabled\nbooting\nTESTD ok a:one [a:1]\n";
        let temporary = tempfile::Builder::new()
            .prefix("atomos-watched-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("serial.log");
        std::fs::write(&serial, SAID).expect("written");
        let mut running = running_on_a_stand_in(at, serial.clone());
        assert_eq!(
            running
                .watched("its answer", Timeout::Answer.duration(), |said| said
                    .contains("TESTD ok a:one"))
                .expect("watched"),
            Watched::Enough(SAID.to_owned())
        );
        assert_eq!(
            running
                .watched("a summary", std::time::Duration::ZERO, |said| said
                    .contains("summary"))
                .expect("watched"),
            Watched::Waited(SAID.to_owned())
        );
        // As a hub's line: what it said, however the watch ended.
        assert_eq!(
            running
                .watch("anything", std::time::Duration::ZERO, &mut |_| true)
                .expect("watched"),
            SAID
        );
        assert_eq!(
            running
                .watch("a summary", std::time::Duration::ZERO, &mut |_| false)
                .expect("watched"),
            SAID
        );
        std::fs::write(&serial, "[    8.7] reboot: System halted\n").expect("written");
        let halted = running
            .watch("an answer", Timeout::Boot.duration(), &mut |_| false)
            .expect_err("a halted machine says nothing more")
            .to_string();
        assert!(
            halted.starts_with("gw halted before an answer\n"),
            "{halted}"
        );
        drop(running);
    }

    /// The question `running` waits to answer dated [`READ_AFTER`] back,
    /// as though the console agent had had the while it takes to read the
    /// line: set, rather than waited out.
    fn asked_a_while_ago(running: &mut Running) {
        let typing = running.typing.as_mut().expect("a passphrase to type");
        let since = typing.asked.expect("a question waiting");
        typing.asked = Some(
            since
                .checked_sub(READ_AFTER)
                .expect("a moment after the boot"),
        );
    }

    #[test]
    fn a_machine_that_halted_is_given_up_at_once_saying_so() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-halted-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("serial.log");
        std::fs::write(
            &serial,
            "[    6.9] atomos-keyring[525]: the device vault: Permission denied\n\
             [    8.7] reboot: System halted\n",
        )
        .expect("written");
        // QEMU goes on running a halted machine.
        let mut running = running_on_a_stand_in(at, serial);
        let started = std::time::Instant::now();
        let refused = running
            .until(
                "the summary of its answers",
                Timeout::Boot.duration(),
                |said| said.contains("TESTD summary"),
            )
            .expect_err("a halted machine answers nothing")
            .to_string();
        assert!(started.elapsed() < Timeout::Answer.duration(), "{refused}");
        assert!(
            refused.starts_with("gw halted before the summary of its answers\n"),
            "{refused}"
        );
        assert!(refused.contains("Permission denied"), "{refused}");
        drop(running);
    }

    /// Requirement: a wait on a machine whose test daemon was killed or
    /// failed ends at once, naming systemd's line and the kernel's last kill
    /// for memory before it -- never a wait of its whole patience on a
    /// daemon that answers nothing more (the flagship's breaking run of
    /// 2026-12-27). Technique: a stand-in machine's serial log, the lines
    /// as the flagship's said them. Oracle: the error, and how long it took.
    #[test]
    fn a_machine_whose_daemon_ended_is_given_up_at_once_saying_why() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-ended-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("serial.log");
        std::fs::write(
            &serial,
            "[  960.2] Out of memory: Killed process 184737 (atomos-testd) total-vm:31272kB\n\
             [  975.4] Out of memory: Killed process 1060 (atomos-testd) total-vm:164112kB\n\
             [  975.6] systemd[1]: atomos-testd.service: Failed with result 'oom-kill'.\n",
        )
        .expect("written");
        let mut running = running_on_a_stand_in(at, serial);
        let started = std::time::Instant::now();
        let refused = running
            .until(
                "the summary of what it broke",
                Timeout::Boot.duration(),
                |said| said.contains("TESTD summary"),
            )
            .expect_err("a dead daemon answers nothing")
            .to_string();
        assert!(started.elapsed() < Timeout::Answer.duration(), "{refused}");
        assert!(
            refused.starts_with(
                "gw's test daemon ended before the summary of what it broke: [  975.6] \
                 systemd[1]: atomos-testd.service: Failed with result 'oom-kill'.; the kernel's \
                 last kill for memory before it: [  975.4] Out of memory: Killed process 1060 \
                 (atomos-testd) total-vm:164112kB\n"
            ),
            "{refused}"
        );
        drop(running);
        // A daemon that ended with no kill for memory says its own line alone.
        assert_eq!(
            super::daemon_ended(
                "x\nsystemd[1]: atomos-testd.service: Failed with result 'exit-code'.\n",
                &[]
            )
            .as_deref(),
            Some("systemd[1]: atomos-testd.service: Failed with result 'exit-code'.")
        );
        assert_eq!(super::daemon_ended("TESTD summary 3 2 1\n", &[]), None);
    }

    /// Requirement: a reboot the test ordered whose machine never comes back
    /// -- its order's span never closed -- still ends the wait at its own
    /// bound, saying so: the span excuses the daemon's clean end, never the
    /// wait. Technique: a stand-in machine's serial log of a stop that
    /// started no boot after it, its bound none -- passed as soon as it is
    /// read, so that no wall clock is waited on. Oracle: the error, which
    /// names the bound and nothing of the daemon.
    #[test]
    fn a_reboot_that_never_comes_back_ends_the_wait_at_its_bound() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-unreturned-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("serial.log");
        std::fs::write(
            &serial,
            "[    0.000000] Secure boot enabled\n\
             [  211.8] atomos-testd[1034]: TESTD rebooting\n\
             [  211.9] systemd[1]: atomos-testd.service: Deactivated successfully.\n",
        )
        .expect("written");
        let mut running = running_on_a_stand_in(at, serial);
        running.ordered.borrow_mut().push((0, None));
        let refused = running
            .until(
                "every claim answered again",
                std::time::Duration::ZERO,
                |said| said.contains("TESTD summary"),
            )
            .expect_err("a machine that never came back answers nothing")
            .to_string();
        assert!(
            refused.starts_with("gw did not get as far as every claim answered again in "),
            "{refused}"
        );
        assert!(!refused.contains("test daemon ended"), "{refused}");
        drop(running);
    }

    #[test]
    fn every_machine_starts_on_a_fresh_tpm_of_its_own_gone_with_it() {
        // swtpm, which the mechanism and coverage stages require
        // (ci/host-setup.sh installs it), as every machine's TPM. A shallow
        // directory (§5d rule 31): the test connects to its socket by its
        // path.
        let temporary =
            atomos_testkit::shallow::directory("tpm").expect("a directory of the test's own");
        let at = temporary.path();
        let firmware = super::Firmware::enforcing_unread(b"the store".to_vec());
        let named = |name| Machine {
            name,
            ..gateway(&firmware)
        };
        let machine = named("gw");
        // What a start of the same machine before left of its TPM: a
        // machine's TPM is as fresh as its disk at every start.
        let state = at.join("gw.tpm");
        let earlier = b"an earlier start's".as_slice();
        std::fs::create_dir_all(&state).expect("made");
        std::fs::write(state.join("tpm2-00.permall"), earlier).expect("written");
        let super::Readied {
            variables,
            mut emulator,
        } = machine.readied(at).expect("readied");
        assert_eq!(variables, at.join("gw.vars.fd"));
        assert_eq!(std::fs::read(&variables).expect("written"), b"the store");
        // Manufactured afresh: its own seeds and endorsement keys, nothing
        // an earlier start left, certified by the run's authority.
        let seeds = std::fs::read(state.join("tpm2-00.permall")).expect("manufactured");
        assert_ne!(seeds, earlier, "nothing an earlier start left");
        let said = std::fs::read_to_string(at.join("gw.tpm.log")).expect("what it says");
        for manufactured in [
            "Successfully created EK certificate locally.",
            "Successfully created platform certificate locally.",
            "Successfully activated PCR banks sha256,sha384 among ",
            "Successfully authored TPM state.",
        ] {
            assert!(said.contains(manufactured), "{manufactured:?} in:\n{said}");
        }
        let authority = at.join("tpm-manufacturer/issuercert.pem");
        let certified_by = std::fs::read(&authority).expect("the run's authority");
        assert!(
            std::os::unix::net::UnixStream::connect(at.join("gw.tpm.sock")).is_ok(),
            "swtpm takes connections"
        );
        assert_eq!(emulator.tpm.state(), state);
        assert!(emulator.process.try_wait().expect("asked").is_none());
        // Another machine of the run: a TPM of its own, made by the same
        // authority.
        let neighbour = named("files").readied(at).expect("readied");
        let theirs = std::fs::read(at.join("files.tpm/tpm2-00.permall")).expect("manufactured");
        assert_ne!(theirs, seeds, "one TPM's seeds are another's");
        assert_eq!(
            std::fs::read(&authority).expect("kept"),
            certified_by,
            "one authority a run"
        );
        drop(neighbour);
        let pid = emulator.process.id();
        drop(emulator);
        assert!(
            !state.exists() && !at.join("gw.tpm.sock").exists(),
            "its state gone with it"
        );
        // Stopped and waited for: no process of its number left.
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "swtpm stopped"
        );
        // Where its TPM cannot be started, said as its TPM's: its state a
        // file, which is no directory to take away.
        std::fs::write(&state, b"").expect("written");
        let refused = machine.readied(at).expect_err("no TPM");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with("starting gw's TPM: making its state in "),
            "{said}"
        );
        std::fs::remove_file(&state).expect("removed");
        // Where its variables cannot be written, nothing is started.
        let nowhere = at.join("missing");
        let refused = machine.readied(&nowhere).expect_err("no directory");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("writing the firmware's variables"), "{said}");
        // A machine whose name no TPM can take is refused, saying so.
        let refused = Machine {
            name: "g,w",
            ..machine
        }
        .readied(at)
        .expect_err("no TPM can be called that");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("a TPM cannot be called \"g,w.tpm\""),
            "{said}"
        );
    }

    #[test]
    fn a_tpm_whose_state_cannot_be_made_manufactured_or_said_is_not_started() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let tpm = || atomos_qemu::tpm::Tpm::named(at, "gw.tpm").expect("a name");
        let said = |refused: anyhow::Error| atomos_error::said(refused.as_ref());
        // Its state a file, which is no directory to take away.
        std::fs::write(at.join("gw.tpm"), b"").expect("written");
        let refused = super::emulated(tpm()).expect_err("no state");
        assert!(said(refused).starts_with("making its state in "));
        std::fs::remove_file(at.join("gw.tpm")).expect("removed");
        // A directory where its log would be.
        std::fs::create_dir(at.join("gw.tpm.log")).expect("made");
        let refused = super::emulated(tpm()).expect_err("no log");
        assert!(said(refused).starts_with("creating "));
        let refused =
            super::manufactured(&tpm(), Timeout::Answer.duration()).expect_err("no log to add to");
        assert!(said(refused).starts_with("opening "));
        std::fs::remove_dir(at.join("gw.tpm.log")).expect("removed");
        // A name so long that even its directory's descriptor leaves its
        // socket no address: its state made and manufactured -- swtpm is
        // told names -- and its socket refused, said.
        let long = format!("{}.tpm", "n".repeat(95));
        let refused =
            said(super::emulated(Tpm::named(at, &long).expect("a name")).expect_err("no socket"));
        assert!(refused.starts_with("listening on "), "{refused}");
        assert!(
            refused.contains("and a socket's address holds 107"),
            "{refused}"
        );
        assert!(
            at.join(&long).join("tpm2-00.permall").is_file(),
            "manufactured"
        );
        // No state readied for it: swtpm_setup refuses, in its words.
        std::fs::remove_dir_all(at.join("gw.tpm")).expect("removed");
        let refused = said(
            super::manufactured(&tpm(), Timeout::Answer.duration())
                .expect_err("nowhere to make it"),
        );
        assert!(
            refused.starts_with(&format!(
                "/usr/bin/swtpm_setup manufacturing {}: it ended (exit status: 1)\n",
                at.join("gw.tpm").display()
            )),
            "{refused}"
        );
    }

    #[test]
    fn a_machine_of_the_longest_name_beside_the_image_under_a_deep_cache_starts_on_its_tpm() {
        // A run under a cache whose path alone is longer than a socket's
        // address holds, and a machine of the project's beside the image
        // with the longest name a machine has: once refused as "path must
        // be shorter than SUN_LEN" (2026-12-17).
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = deep_run(&temporary);
        let beside = run.join("beside");
        let name = longest_name();
        let firmware = super::Firmware::enforcing_unread(b"the store".to_vec());
        let line = SecretBox::new(Box::from("its passphrase"));
        let machine = Machine {
            name: &name,
            // Its passphrase typed at its console, a line to its daemon and
            // one it reads the world's time on: every socket a machine has.
            vault: Some(Opened::Typed(&line)),
            lines: Lines {
                asked: true,
                timekeeping: Some(run.join("image.qmp.sock")),
            },
            cards: vec![card(
                "52:54:00:00:30:01",
                None,
                &run.join("lan-0.card.sock").display().to_string(),
            )],
            ..gateway(&firmware)
        };
        // Its TPM manufactured, and swtpm started on its socket.
        let super::Readied {
            variables,
            mut emulator,
        } = machine.readied(&beside).expect("readied");
        assert!(emulator.process.try_wait().expect("asked").is_none());
        let directory = Directory::open(&run).expect("the run's directory");
        let tpm = emulator.tpm.socket();
        assert!(tpm.as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
        assert!(
            std::os::unix::net::UnixStream::connect(directory.address(&tpm).expect("an address"))
                .is_ok(),
            "swtpm takes connections"
        );
        // QEMU, started in the run's directory, told each socket by its name
        // there, the longest well within what an address holds; and each
        // reached from here through the directory's descriptor.
        let described = machine.described(&run, &beside, &variables, &emulator.tpm);
        let told = described.arguments().expect("told");
        let sockets = [
            described.monitor.clone(),
            tpm,
            beside.join(format!("{name}.serial.sock")),
            beside.join(format!("{name}.asked.sock")),
            beside.join(format!("{name}.clock.sock")),
            run.join("lan-0.card.sock"),
        ];
        for socket in &sockets {
            let named = socket
                .strip_prefix(&run)
                .expect("below the run's directory");
            assert!(
                told.iter()
                    .any(|said| said.contains(&format!("={},", named.display()))
                        || said.ends_with(&format!("={}", named.display()))),
                "{} in {told:?}",
                named.display()
            );
            let address = directory.address(socket).expect("an address");
            assert!(
                address.as_os_str().len() <= atomos_qemu::directory::ADDRESS_LENGTH,
                "{}",
                address.display()
            );
        }
        assert!(
            !told
                .iter()
                .any(|said| said.contains("path=/") && said.contains(".sock")),
            "no socket by its path: {told:?}"
        );
        // The world's clock answered on its port, which only the machine
        // that keeps one has.
        machine
            .timekept(&run, &described)
            .expect("answered from a thread of its own");
        gateway(&firmware)
            .timekept(&run, &described)
            .expect("nothing to answer");
        emulator.stopped();
        assert!(!emulator.tpm.state().exists(), "its state gone with it");
    }

    #[test]
    #[ignore = "an oracle: needs swtpm, swtpm_setup and the pinned tpm2-tools, and the mechanism stage runs it"]
    fn every_machine_s_tpm_is_manufactured_as_a_pc_s_by_what_tpm2_tools_ask() {
        // The TCG PC Client profile's TPM, as tpm2-tools read it of the state
        // a machine starts on: SHA-256 and SHA-384 active and SHA-1 not, the
        // RSA and the ECC endorsement keys at their TCG handles, each
        // certified at its NV index, the platform as well, written by the
        // platform and locked -- by the run's authority, not the host's.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let tpm = atomos_qemu::tpm::Tpm::named(at, "gw.tpm").expect("a name");
        tpm.readied().expect("readied");
        super::manufactured(&tpm, Timeout::Answer.duration()).expect("manufactured");
        let served = atomos_testkit::qemu::Served::of(&tpm);
        // The image's tpm2-tools, Debian's pinned (decision 0077).
        let asked = |tool: &str, arguments: &[&str]| {
            let out = served
                .told(atomos_testkit::run::pinned(tool))
                .args(arguments)
                .output()
                .expect("the tool runs");
            assert!(out.status.success(), "{tool} {arguments:?}: {out:?}");
            out.stdout
        };
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("text");
        let all = "[ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, \
                   21, 22, 23 ]";
        assert_eq!(
            text(asked("tpm2_getcap", &["pcrs"])),
            format!(
                "selected-pcrs:\n  - sha1: [ ]\n  - sha256: {all}\n  - sha384: {all}\n  \
                 - sha512: [ ]\n"
            )
        );
        assert_eq!(
            text(asked("tpm2_getcap", &["handles-persistent"])),
            "- 0x81010001\n- 0x81010016\n"
        );
        assert_eq!(
            text(asked("tpm2_getcap", &["handles-nv-index"])),
            "- 0x1C00002\n- 0x1C00016\n- 0x1C08000\n"
        );
        for index in ["0x1c00002", "0x1c00016", "0x1c08000"] {
            let public = text(asked("tpm2_nvreadpublic", &[index]));
            for attribute in ["writelocked", "platformcreate", "ppwrite"] {
                assert!(
                    public.contains(attribute),
                    "{index}: {attribute}:\n{public}"
                );
            }
            // A certificate, issued by the run's authority.
            let certificate = asked("tpm2_nvread", &[index]);
            assert_eq!(certificate.first(), Some(&0x30), "{index}: DER");
            assert!(
                certificate
                    .windows(b"swtpm-localca".len())
                    .any(|name| name == b"swtpm-localca"),
                "{index}: issued by the run's authority"
            );
        }
        assert!(at.join("tpm-manufacturer/signkey.pem").is_file());
    }

    #[test]
    fn a_program_that_ends_badly_is_said_with_its_words_and_one_that_ends_well_is_not() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let log = temporary.path().join("gw.tpm.log");
        let started = |script: &str| {
            atomos_testkit::run::command("sh")
                .args(["-c", script])
                .stderr(std::fs::File::create(&log).expect("the log"))
                .spawn()
                .expect("sh runs")
        };
        let refused = super::ended(
            Ok(started("echo 'Error: the state is not there' >&2; exit 1")),
            &log,
            Timeout::Answer.duration(),
        )
        .expect_err("it ended badly")
        .to_string();
        assert!(
            refused.starts_with("it ended (exit status: 1)\n"),
            "{refused}"
        );
        assert!(
            refused.contains("Error: the state is not there"),
            "{refused}"
        );
        assert!(
            super::ended(Ok(started("true")), &log, Timeout::Answer.duration()).is_ok(),
            "it ended well"
        );
        // And one that never started: said so, with why.
        let never = atomos_testkit::run::command(temporary.path().join("nothing")).spawn();
        let refused = atomos_error::said(
            super::ended(never, &log, Timeout::Answer.duration())
                .expect_err("not started")
                .as_ref(),
        );
        assert!(
            refused.starts_with("starting it: ") && refused.contains("No such file"),
            "{refused}"
        );
    }

    #[test]
    fn a_program_that_does_not_end_is_stopped_once_its_patience_is_spent() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let program = atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs");
        let pid = program.id();
        let refused = super::ended(
            Ok(program),
            &temporary.path().join("nothing.log"),
            std::time::Duration::ZERO,
        )
        .expect_err("it did not end")
        .to_string();
        assert_eq!(refused, "it did not end in 0.0 s");
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "stopped and waited for"
        );
    }

    #[test]
    fn a_machine_stopped_takes_its_tpm_with_it() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let running = running_on_a_stand_in(at, at.join("serial.log"));
        let state = running.tpm.tpm.state();
        std::fs::create_dir_all(&state).expect("its state");
        let (guest, tpm) = (running.guest.id(), running.tpm.process.id());
        drop(running);
        for pid in [guest, tpm] {
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "{pid} stopped and waited for"
            );
        }
        assert!(!state.exists(), "its TPM's state taken away");
    }

    #[test]
    fn what_was_said_last_is_its_last_lines_and_nothing_when_nothing_was() {
        assert_eq!(said_last("", "it said last"), "");
        assert_eq!(said_last("\n \n", "it said last"), "");
        let many = (0..30)
            .map(|line| format!("line {line}"))
            .collect::<Vec<_>>()
            .join("\n");
        let last = said_last(&many, "it said last");
        assert!(last.starts_with("\nit said last:\n  line 15\n"), "{last}");
        assert!(last.ends_with("line 29"));
    }

    #[test]
    fn a_line_said_to_the_daemon_is_answered_by_what_it_says_after_it() {
        use std::io::{BufRead as _, Write as _};
        let temporary = tempfile::Builder::new()
            .prefix("atomos-told-")
            .tempdir()
            .expect("a directory of the test's own");
        // Under a deep cache, the line of a machine of the longest name:
        // reached through the run's directory's descriptor.
        let run = deep_run(&temporary);
        let at = run.as_path();
        let socket = at.join(format!("{}.asked.sock", longest_name()));
        let serial = at.join("serial.log");
        // Said before the line was: not its answer.
        std::fs::write(&serial, format!("{BOOTED}TESTD broke a:b\n")).expect("written");
        let directory = Directory::open(at).expect("the run's directory");
        let listener =
            std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
                .expect("the line");
        let daemon = {
            let serial = serial.clone();
            std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("connected");
                let mut heard = String::new();
                std::io::BufReader::new(stream)
                    .read_line(&mut heard)
                    .expect("a line");
                let mut log = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&serial)
                    .expect("the log");
                // A line the console cut, and then the whole answer.
                log.write_all(b"[ 41.2] TESTD broke a:b\tit could not be broken: ")
                    .expect("written");
                log.flush().expect("flushed");
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the reader's look at the log while its last \
                              line is cut; the event would be that look, which `until` reports to \
                              no one"
                )]
                std::thread::sleep(std::time::Duration::from_millis(300));
                log.write_all(b"no\n").expect("written");
                heard
            })
        };
        let mut running = Running {
            name: "gw".to_owned(),
            directory,
            guest: atomos_testkit::run::command("sleep")
                .arg("60")
                .spawn()
                .expect("sleep runs"),
            tpm: stand_in_tpm(at),
            serial,
            errors: at.join("qemu.log"),
            qmp: at.join("qmp.sock"),
            typing: None,
            asked: Some((socket, None)),
            clock: super::Clock::Real,
            staged: false,
            ordered: std::cell::RefCell::new(Vec::new()),
            secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
        };
        let answer = running
            .told("break a:b", Timeout::Answer.duration(), |line| {
                line.contains("TESTD broke a:b")
            })
            .expect("answered");
        assert_eq!(
            answer,
            "[ 41.2] TESTD broke a:b\tit could not be broken: no"
        );
        assert_eq!(daemon.join().expect("the daemon"), "break a:b\n");
        drop(running);
    }

    #[test]
    fn a_machine_under_qemu_is_asked_as_any_round_asks_one() {
        // Requirement: a round and a disturbance ask a machine under QEMU
        // through [`Asked`] (M3.175), as they ask a stand-in. Technique:
        // interface test against a stand-in daemon on the machine's line;
        // oracle: what the daemon heard and what its console says.
        use std::io::{BufRead as _, Write as _};

        let temporary = tempfile::Builder::new()
            .prefix("atomos-asked-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let socket = at.join("gw.asked.sock");
        let serial = at.join("serial.log");
        std::fs::write(&serial, BOOTED).expect("written");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
        let daemon = {
            let serial = serial.clone();
            std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("connected");
                let mut heard = Vec::new();
                for line in std::io::BufReader::new(stream).lines().take(2) {
                    let line = line.expect("a line");
                    let answer = if line == "ask" {
                        "[ 2.0] TESTD summary 1\n".to_owned()
                    } else {
                        format!("[ 3.0] TESTD ok {}\n", line.trim_start_matches("ask "))
                    };
                    let mut log = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&serial)
                        .expect("the log");
                    log.write_all(answer.as_bytes()).expect("written");
                    heard.push(line);
                }
                heard
            })
        };
        let mut running = running_on_a_stand_in(at, serial);
        running.asked = Some((socket, None));
        let asked: &mut dyn Asked = &mut running;
        asked.tell("ask").expect("said");
        let round = asked
            .until("its round", Timeout::Answer.duration(), &|said| {
                said.contains("TESTD summary")
            })
            .expect("its round");
        assert!(round.ends_with("[ 2.0] TESTD summary 1\n"), "{round}");
        let answer = asked
            .told("ask a:b", Timeout::Answer.duration(), &|line| {
                line.contains("TESTD ok a:b")
            })
            .expect("answered");
        assert_eq!(answer, "[ 3.0] TESTD ok a:b");
        assert_eq!(
            asked.said().expect("under Secure Boot"),
            format!("{BOOTED}[ 2.0] TESTD summary 1\n[ 3.0] TESTD ok a:b\n")
        );
        assert_eq!(daemon.join().expect("the daemon"), ["ask", "ask a:b"]);
        drop(running);
    }
}
