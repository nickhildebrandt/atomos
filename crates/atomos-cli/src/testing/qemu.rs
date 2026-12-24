// SPDX-License-Identifier: Apache-2.0

//! The two machines of `atomos test`, described and started under QEMU by
//! [`atomos_qemu::launch`], the one file of the ninth granted exception
//! (§15.9).
//!
//! QEMU, its firmware and `swtpm`, every machine's TPM (decision 0063), are
//! programs and files on the machine that runs the command, which nothing
//! else in a build may start or read; a test of a machine is a machine
//! started, and there is no other way to start one. All are Debian's, at the
//! paths Debian puts them, which `atomos-qemu` names -- no lookup along
//! `PATH` -- and the command says which is missing, and whether KVM is,
//! before it builds anything. A machine's TPM is manufactured before it
//! starts, as a PC's is ([`atomos_qemu::tpm`]), by `swtpm_setup` and the
//! certificate authority it has certify the TPM's keys -- Debian's as well.
//!
//! What QEMU is told of a machine is [`atomos_qemu::machine`]'s to say, from
//! the description [`Machine::described`] makes, and starting it
//! [`atomos_qemu::launch`]'s: this file says which machine, and what is done
//! with it while it runs -- its passphrase typed, its daemon asked, its
//! hypervisor told.
//!
//! Nothing the image is given is written back to it: its disk is attached
//! with `snapshot=on`, so what the machine writes goes to a file QEMU throws
//! away -- and its TPM, as fresh as its disk at every start, is taken away
//! with the machine ([`atomos_qemu::launch::Life`]). A wire is a Unix socket
//! in the run's own directory, which only this user can open: the prober's
//! end listens, the image's connects.
//!
//! QEMU is started in the run's directory, and told every socket by its name
//! there; this process reaches each through the directory's descriptor
//! ([`atomos_qemu::directory`]): a run's directory under a deep cache and a
//! machine's long name together are longer than a socket's address holds.

use std::fs::File;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_error::said;
use atomos_qemu::launch::{self, Launched, Wall, said_last, whole_lines};
use atomos_qemu::machine::{
    self, Accelerator, BLOCK, Bus, CLOCK_PORT, Card, Credential, Disk, Display, Format, Handed,
    Identity, Port, Processor, QEMU, QEMU_PACKAGE, Reboot, Serial, Sound, Start, TESTD_PORT,
    Written,
};
use atomos_qemu::tpm::{SWTPM, SWTPM_LOCALCA, SWTPM_SETUP, Tpm};
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES, monitor};
use atomos_secret::SecretBox;

/// Where KVM is.
const KVM: &str = "/dev/kvm";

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
    pub(crate) variables: Vec<u8>,
}

/// The files a machine started here needs, each with the Debian package
/// that installs it: QEMU, swtpm -- every machine's TPM (decision 0063) --
/// and what manufactures it, and the firmware with the variables it starts
/// from.
const NEEDED: [(&str, &str); 6] = [
    (QEMU, QEMU_PACKAGE),
    (SWTPM, "swtpm"),
    (SWTPM_SETUP, "swtpm-tools"),
    (SWTPM_LOCALCA, "swtpm-tools"),
    (SECURE_FIRMWARE, "ovmf"),
    (VARIABLES, "ovmf"),
];

/// Of `needed`, each file not there, in a sentence naming the package
/// that installs it.
fn absent(needed: &[(&str, &str)]) -> Vec<String> {
    needed
        .iter()
        .filter(|(file, _)| !Path::new(file).is_file())
        .map(|(file, package)| format!("{file} is not there: Debian's {package} installs it"))
        .collect()
}

/// What is missing for a machine to be started here, in one sentence each;
/// nothing when everything is there.
pub(crate) fn missing() -> Vec<String> {
    let mut missing = Vec::new();
    let clock = match Clock::chosen() {
        Ok(clock) => clock,
        Err(why) => {
            missing.push(why);
            Clock::Real
        }
    };
    missing.extend(absent(&NEEDED));
    if clock == Clock::Real
        && let Err(error) = File::options().read(true).write(true).open(KVM)
    {
        missing.push(format!(
            "{KVM} cannot be opened ({}): KVM is needed, and a user is given it by being \
             in the group kvm",
            said(&error)
        ));
    }
    missing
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
    /// The clock it keeps.
    pub(crate) clock: Clock,
    /// The firmware it starts in.
    pub(crate) firmware: &'a Firmware,
    /// Its cards, in the order QEMU names them `card<n>` in.
    pub(crate) cards: Vec<Card>,
    /// Files handed to it through QEMU's firmware configuration device, by
    /// the name it finds each under `opt/org.atomos/`.
    pub(crate) handed: Vec<(&'static str, PathBuf)>,
    /// How the vault it opens at boot is opened, where it has one.
    pub(crate) vault: Option<Opened<'a>>,
    /// Files of systemd's credentials handed to it through its firmware,
    /// each `io.systemd.credential:<name>=<value>`: systemd keeps them under
    /// `/run/credentials/@system` (the claims a run leaves out, Q-187).
    pub(crate) credentials: Vec<PathBuf>,
    /// Its lines to the harness: ports of QEMU's virtio console.
    pub(crate) lines: Lines,
    /// The blank disks the test stands in for the file systems it mounts by
    /// label or UUID (M3.24): raw files of the run's own, which it writes.
    pub(crate) stood_in: Vec<PathBuf>,
    /// Its display adapter: one for a machine something shows on the
    /// screen of, as its image's world says, none for the rest.
    pub(crate) display: Display,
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

/// How long what a machine's launch waits for is given by the clock -- a
/// TPM's manufacture, about 50 ms and 0.35 s for the first of a run, which
/// makes the run's certificate authority, or QEMU listening on a line of
/// the machine's a moment after it starts -- the rest for a host under
/// load. The host's clock is the one it keeps, whatever the machine's.
const LAUNCHING: Duration = Duration::from_secs(60);

/// A passphrase typed at a machine's console, on its serial line, when it
/// asks for one.
struct Typing {
    line: SecretBox<str>,
    /// How many of its questions were answered.
    answered: usize,
    /// Since when a question has waited for its answer.
    asked: Option<Instant>,
}

impl Typing {
    /// Where `vault` is typed at the machine's console: nothing otherwise.
    fn at(vault: Option<Opened<'_>>) -> Option<Self> {
        match vault {
            Some(Opened::Typed(line)) => Some(Self {
                line: SecretBox::new(Box::from(line.expose_secret())),
                answered: 0,
                asked: None,
            }),
            _ => None,
        }
    }

    /// Type the passphrase on the serial line of `machine` where `said` --
    /// everything it said -- asks for it and it was not typed yet.
    fn answer(&mut self, machine: &Launched, said: &str) -> Result<(), launch::Error> {
        let asked = said.matches(ASKED).count();
        if asked <= self.answered {
            self.asked = None;
            return Ok(());
        }
        let since = *self.asked.get_or_insert_with(Instant::now);
        if since.elapsed() < READ_AFTER {
            return Ok(());
        }
        machine.type_at(self.line.expose_secret(), &Wall(LAUNCHING))?;
        machine.type_at("\r", &Wall(LAUNCHING))?;
        self.answered = asked;
        self.asked = None;
        Ok(())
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

/// A machine running, launched by [`atomos_qemu::launch`], and stopped --
/// QEMU, then its TPM, its state taken away -- when this is dropped: a
/// machine left running holds its memory until somebody notices.
#[derive(Debug)]
pub(crate) struct Running {
    name: String,
    launched: Launched,
    /// Its hypervisor's socket, as its description names it.
    qmp: PathBuf,
    typing: Option<Typing>,
    /// The clock it keeps, which what is waited for is waited for by.
    clock: Clock,
    /// Whether a reboot it asks for still starts it again in place: until
    /// the start after the stand-in for atomos Setup's ([`Opened::Staged`]).
    staged: bool,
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
    /// its files in `at`, `directory` itself or a directory below it:
    /// launched ([`atomos_qemu::launch`]), on a fresh TPM -- its disk is
    /// thrown away -- what QEMU says in `<name>.qemu.log`.
    ///
    /// # Errors
    ///
    /// The firmware's variables could not be written, or the machine not
    /// launched.
    pub(crate) fn start(&self, directory: &Path, at: &Path) -> Result<Running, Error> {
        let described = self.readied(directory, at)?;
        let launched = launch::launch(
            &described,
            &at.join(format!("{}.qemu.log", self.name)),
            &Wall(LAUNCHING),
        )
        .map_err(|error| anyhow!("{}: {}", self.name, said(&error)))?;
        self.timekept(directory, &described)?;
        Ok(Running {
            name: self.name.to_owned(),
            launched,
            qmp: described.monitor,
            typing: Typing::at(self.vault),
            clock: self.clock,
            staged: matches!(self.vault, Some(Opened::Staged(_))),
        })
    }

    /// What it is, started in `directory`, its files in `at`: its firmware's
    /// variables written there and its TPM named after it.
    ///
    /// # Errors
    ///
    /// The variables could not be written, or no TPM can be called after
    /// it.
    fn readied(&self, directory: &Path, at: &Path) -> Result<machine::Machine, Error> {
        let variables = at.join(format!("{}.vars.fd", self.name));
        std::fs::write(&variables, &self.firmware.variables)
            .with_context(|| format!("writing the firmware's variables to {}", at.display()))?;
        let tpm = Tpm::named(at, &format!("{}.tpm", self.name))?;
        Ok(self.described(directory, at, &variables, &tpm))
    }

    /// What it is, started in `directory`, its files in `at`, on the
    /// `variables` and the `tpm` it was readied with: started from its one
    /// disk, never written, first in its firmware's order, and the disks the
    /// test stands in for its mounts after it; its cards; a reboot it asks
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
        if let Some(Opened::Credential(file) | Opened::Staged(file)) = self.vault {
            credentials.push(Credential::File(file.to_owned()));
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
        };
        let mut disks = vec![Disk {
            block: self.sector.block(),
            ..disk(self.disk, Format::Qcow2, Written::Discarded, Some(0))
        }];
        disks.extend(
            self.stood_in
                .iter()
                .map(|stood_in| disk(stood_in, Format::Raw, Written::Kept, None)),
        );
        machine::Machine {
            accelerator: self.clock.accelerator(),
            processor: Processor::Newest,
            withheld: Vec::new(),
            processors: NonZeroU32::MIN,
            memory: self.memory,
            identity: Identity::Virtual,
            // Until the start after the stand-in for atomos Setup's, where
            // the test stands in for it: then as every other machine's.
            reboot: if matches!(self.vault, Some(Opened::Staged(_))) {
                Reboot::Restarts
            } else {
                Reboot::Ends
            },
            start: Start::Running,
            clock: None,
            directory: directory.to_owned(),
            variables: variables.to_owned(),
            tpm: Some(tpm.clone()),
            serial: match self.vault {
                Some(Opened::Typed(_)) => Serial::Socket {
                    socket: file("serial.sock"),
                    log,
                    listens: true,
                },
                Some(Opened::Credential(_) | Opened::Staged(_)) | None => Serial::Logged { log },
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
            ports: [
                (self.lines.asked, TESTD_PORT, "asked.sock"),
                (self.lines.timekeeping.is_some(), CLOCK_PORT, "clock.sock"),
            ]
            .into_iter()
            .filter(|(wanted, _, _)| *wanted)
            .map(|(_, name, socket)| Port {
                name: name.to_owned(),
                socket: file(socket),
            })
            .collect(),
            display: self.display,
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

    /// Have a reboot it asks for start it again in place, or end it, as it
    /// does unless told.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn reboots_in_place(&self, in_place: bool) -> Result<(), Error> {
        self.hypervisor(|qmp| monitor::reboots_in_place(qmp, in_place))
    }

    /// Its hypervisor asked as `asking` asks it, as [`hypervisor`] says.
    fn hypervisor(
        &self,
        asking: impl FnOnce(&Path) -> Result<(), monitor::Error>,
    ) -> Result<(), Error> {
        hypervisor(&self.name, &self.qmp, &self.launched, asking)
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
        let from = self.said().len();
        self.tell(line)?;
        let found = |said: &str| -> Option<String> {
            said.get(from..)?
                .lines()
                .find(|line| answered(line))
                .map(str::to_owned)
        };
        let said = self.until(&format!("an answer to {line:?}"), patience, |said| {
            found(said).is_some()
        })?;
        found(whole_lines(&said))
            .ok_or_else(|| anyhow::anyhow!("{line:?} was answered and then not"))
    }

    /// Say `line` to its daemon (docs/boot/testd.md, "Asked on its line").
    ///
    /// # Errors
    ///
    /// It has no line to its daemon, or the line cannot be written.
    pub(crate) fn tell(&mut self, line: &str) -> Result<(), Error> {
        self.launched.tell(line, &Wall(LAUNCHING)).map_err(|error| {
            anyhow!(
                "saying {line:?} to {}'s daemon: {}",
                self.name,
                said(&error)
            )
        })
    }

    /// Everything it has said on its serial line so far.
    pub(crate) fn said(&self) -> String {
        self.launched.said()
    }

    /// Wait until `enough` is true of the whole lines it said, and answer
    /// what it said.
    ///
    /// # Errors
    ///
    /// It stopped, it halted, or `patience` ran out first: what it said last,
    /// and what QEMU said when it stopped. A halted machine says nothing more
    /// and QEMU goes on running it, so its kernel's last line,
    /// [`launch::HALTED`], is an end as QEMU's own is -- never `patience`
    /// waited out on a machine that a failed unit's `FailureAction=halt`
    /// stopped seconds into its boot.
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
                self.launched.serial().display()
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

    /// Watch what it says until `enough` is true of its whole lines
    /// ([`whole_lines`]) or `patience` -- on the clock it keeps -- is over,
    /// typing its passphrase where it asks for it and, once the start after
    /// the stand-in for atomos Setup's is under way, having a reboot end it
    /// again: everything it said, and which of the two ended the watch.
    ///
    /// # Errors
    ///
    /// It stopped or halted, as [`Self::until`] says it; or a passphrase it
    /// asked for could not be typed, or its hypervisor not told.
    pub(crate) fn watched(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<Watched, Error> {
        let Self {
            name,
            launched,
            qmp,
            typing,
            clock,
            staged,
        } = self;
        let watched = launched.watch(&Wall(patience * clock.slower()), |launched, heard| {
            if let Some(typing) = typing {
                typing
                    .answer(launched, heard)
                    .map_err(|error| anyhow!("typing at {name}'s console: {}", said(&error)))?;
            }
            if *staged && started_again_after_staging(heard) {
                hypervisor(name, qmp, launched, |qmp| {
                    monitor::reboots_in_place(qmp, false)
                })?;
                *staged = false;
            }
            Ok::<_, Error>(enough(whole_lines(heard)))
        })?;
        let serial = self.launched.serial().display();
        match watched {
            launch::Watched::Enough(said) => Ok(Watched::Enough(said)),
            launch::Watched::Waited(said) => Ok(Watched::Waited(said)),
            launch::Watched::Ended { status, said } => bail!(
                "{} stopped ({status}) before {waiting_for}{}{}\nall it said is in {serial}",
                self.name,
                said_last(&self.launched.qemu_said(), "QEMU said"),
                said_last(&said, "it said last"),
            ),
            launch::Watched::Halted(said) => bail!(
                "{} halted before {waiting_for}{}\nall it said is in {serial}",
                self.name,
                said_last(&said, "it said last"),
            ),
        }
    }
}

/// The hypervisor of the machine `name` that `launched` runs asked as
/// `asking` asks it, at its socket's address -- and why not, said with the
/// socket's own path, `qmp`, rather than the address, which names nothing
/// once this process has ended.
///
/// # Errors
///
/// Its hypervisor could not be asked.
fn hypervisor(
    name: &str,
    qmp: &Path,
    launched: &Launched,
    asking: impl FnOnce(&Path) -> Result<(), monitor::Error>,
) -> Result<(), Error> {
    asking(launched.monitor())
        .map_err(|error| anyhow!("{name}'s hypervisor at {}: {}", qmp.display(), said(&error)))
}

/// A machine whose daemon is asked on its line, as one under QEMU is
/// ([`Running`]): what a round, and a disturbance, ask it through.
pub(crate) trait Asked {
    /// Everything it said so far.
    fn said(&self) -> String;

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
    fn said(&self) -> String {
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
    said.find(atomos_engine::deliver::SETUP_STAGED)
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

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};

    use atomos_qemu::directory::Directory;
    use atomos_qemu::machine::{
        Accelerator, BLOCK, Bus, Capture, Card, Credential, Disk, Display, Format, Handed,
        Identity, Network, Place, Port, Processor, Reboot, Serial, Sound, Start, Written,
        mebibytes,
    };
    use atomos_qemu::tpm::Tpm;
    use atomos_secret::SecretBox;
    use atomos_testkit::timeout::Timeout;

    use super::{ASKED, Asked, Lines, Machine, Opened, READ_AFTER, Running, Typing, Watched};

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

    /// The gateway described in `at`, the run's directory, saying what it
    /// says to `serial`.
    fn described_in(at: &Path, serial: PathBuf) -> atomos_qemu::machine::Machine {
        let tpm = Tpm::named(at, "gw.tpm").expect("a name");
        atomos_qemu::machine::Machine {
            serial: Serial::Logged { log: serial },
            ..gateway(&FIRMWARE).described(at, at, &at.join("gw.vars.fd"), &tpm)
        }
    }

    /// The machine `described` running, a process standing for its QEMU,
    /// stopped when the machine is.
    fn stood_in(described: &atomos_qemu::machine::Machine) -> Running {
        let qemu = atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs");
        Running {
            name: "gw".to_owned(),
            launched: atomos_qemu::launch::Launched::of(
                qemu,
                described,
                &described.directory.join("qemu.log"),
            )
            .expect("a machine of the run"),
            qmp: described.monitor.clone(),
            typing: None,
            clock: super::Clock::Real,
            staged: false,
        }
    }

    /// A machine running in `at`, saying what it says to `serial`: a
    /// process stands for QEMU.
    fn running_on_a_stand_in(at: &Path, serial: PathBuf) -> Running {
        stood_in(&described_in(at, serial))
    }

    /// A machine running in `at`, saying what it says to `serial`, with a
    /// line to its daemon at `socket`: a process stands for QEMU.
    fn asked_on(at: &Path, serial: PathBuf, socket: PathBuf) -> Running {
        stood_in(&atomos_qemu::machine::Machine {
            ports: vec![Port {
                name: atomos_qemu::machine::TESTD_PORT.to_owned(),
                socket,
            }],
            ..described_in(at, serial)
        })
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

    /// The firmware the tests' machines start in.
    static FIRMWARE: super::Firmware = super::Firmware {
        variables: Vec::new(),
    };

    /// A card on the wire `socket`, bound to `slot` where it is.
    fn card(address: &str, slot: Option<u8>, socket: &str) -> Card {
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
    fn gateway(firmware: &super::Firmware) -> Machine<'_> {
        Machine {
            name: "gw",
            disk: Path::new("/run/gw,1.disk.qcow2"),
            sector: atomos_image::sector::Size::Bytes512,
            memory: mebibytes(1536),
            clock: super::Clock::Real,
            firmware,
            cards: Vec::new(),
            handed: Vec::new(),
            vault: None,
            credentials: Vec::new(),
            lines: Lines::default(),
            stood_in: Vec::new(),
            display: Display::None,
        }
    }

    #[test]
    fn a_machine_is_described_with_the_display_it_is_given() {
        // Technique: equivalence partitioning. Oracle: the harness's
        // machine, whose VGA card sits in its display's slot (atomos-qemu).
        let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
        for display in [Display::None, Display::Vga] {
            let machine = Machine {
                display,
                ..gateway(&FIRMWARE)
            };
            let described = machine.described(
                Path::new("/run"),
                Path::new("/run"),
                Path::new("/run/gw.vars.fd"),
                &tpm,
            );
            assert_eq!(described.display, display);
            assert_eq!(
                described.slots().expect("placed").display.is_some(),
                display == Display::Vga
            );
        }
    }

    #[test]
    fn a_disk_laid_out_in_4096_byte_sectors_is_presented_in_them_and_a_stand_in_in_512() {
        // Decision 0133: the firmware finds the table where the disk's own
        // sectors put it; a disk stood in for a mount is QEMU's usual.
        let machine = Machine {
            sector: atomos_image::sector::Size::Bytes4096,
            stood_in: vec![PathBuf::from("/run/standin0.raw")],
            ..gateway(&FIRMWARE)
        };
        let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
        let described = machine.described(
            Path::new("/run"),
            Path::new("/run"),
            Path::new("/run/gw.vars.fd"),
            &tpm,
        );
        let blocks: Vec<u32> = described.disks.iter().map(|disk| disk.block).collect();
        assert_eq!(blocks, [4096, BLOCK]);
    }

    #[test]
    fn a_machine_starts_from_its_one_disk_never_written_and_ends_at_its_reboot() {
        let mut capturing = card("52:54:00:00:30:01", None, "/run/wire0.sock");
        capturing.capture = Some(Capture {
            file: PathBuf::from("/run/card0.pcap"),
            length: atomos_config::expectations::traffic::KEPT,
        });
        let machine = Machine {
            cards: vec![
                capturing,
                card("52:54:00:a0:00:00", Some(0x10), "/run/wire1.sock"),
            ],
            handed: vec![("claims", PathBuf::from("/run/claims"))],
            stood_in: vec![PathBuf::from("/run/standin0.raw")],
            lines: Lines {
                asked: true,
                timekeeping: None,
            },
            ..gateway(&FIRMWARE)
        };
        let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
        let described = machine.described(
            Path::new("/run"),
            Path::new("/run"),
            Path::new("/run/gw.vars.fd"),
            &tpm,
        );
        assert_eq!(
            described,
            atomos_qemu::machine::Machine {
                accelerator: Accelerator::Kvm,
                // The newest processor KVM gives, the host's.
                processor: Processor::Newest,
                withheld: Vec::new(),
                processors: NonZeroU32::MIN,
                memory: mebibytes(1536),
                identity: Identity::Virtual,
                // A disturbance asks for a reboot in place where it wants one.
                reboot: Reboot::Ends,
                start: Start::Running,
                // Its clock the host's, in UTC: `atomos test` sets none.
                clock: None,
                // Started in the run's directory, which its sockets are
                // named in.
                directory: PathBuf::from("/run"),
                variables: PathBuf::from("/run/gw.vars.fd"),
                // With its TPM (decision 0063), as the harness's.
                tpm: Some(tpm),
                serial: Serial::Logged {
                    log: PathBuf::from("/run/gw.serial.log")
                },
                monitor: PathBuf::from("/run/gw.qmp.sock"),
                disks: vec![
                    // Its one disk, never written, and first in the
                    // firmware's order: no disk stood in for a mount is
                    // tried before it.
                    Disk {
                        file: PathBuf::from("/run/gw,1.disk.qcow2"),
                        format: Format::Qcow2,
                        bus: Bus::Virtio,
                        slot: None,
                        serial: None,
                        written: Written::Discarded,
                        boot_order: Some(0),
                        block: BLOCK,
                    },
                    // The disk standing for a file system it mounts by its
                    // label, written.
                    Disk {
                        file: PathBuf::from("/run/standin0.raw"),
                        format: Format::Raw,
                        bus: Bus::Virtio,
                        slot: None,
                        serial: None,
                        written: Written::Kept,
                        boot_order: None,
                        block: BLOCK,
                    },
                ],
                cards: machine.cards.clone(),
                handed: vec![Handed {
                    name: "claims".to_owned(),
                    file: PathBuf::from("/run/claims")
                }],
                credentials: Vec::new(),
                // A line to its daemon.
                ports: vec![Port {
                    name: "org.atomos.testd".to_owned(),
                    socket: PathBuf::from("/run/gw.asked.sock")
                }],
                display: Display::None,
                measurement: None,
                sound: Sound::None,
            }
        );
        // Its disk in the first slot, the stand-in after it, the bound card
        // in its slot, the other card after the disks, and the line where no
        // disk or card goes.
        let slots = described.slots().expect("placed");
        assert_eq!(slots.disks, [Place::Virtio(0x02), Place::Virtio(0x03)]);
        assert_eq!(slots.cards, [0x04, 0x10]);
        assert_eq!(slots.ports, Some(0x1e));
        // Every frame of the card the run looks through kept, a datagram of
        // 576 bytes whole behind Ethernet's header and a VLAN's tag (RFC
        // 2131's least a DHCP client takes, every option of it).
        assert_eq!(
            described.cards[0].capture,
            Some(Capture {
                file: PathBuf::from("/run/card0.pcap"),
                length: 594
            })
        );
    }

    #[test]
    fn a_hypervisor_that_does_not_answer_is_said_by_its_socket_s_own_path() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = deep_run(&temporary);
        let running = stood_in(&atomos_qemu::machine::Machine {
            monitor: run.join(format!("{}.qmp.sock", longest_name())),
            ..described_in(&run, run.join("serial.log"))
        });
        // A QMP that hangs up on whoever connects, bound at its address.
        let listener =
            std::os::unix::net::UnixListener::bind(running.launched.monitor()).expect("bound");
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
        use std::io::{BufRead as _, BufReader, Write as _};

        use atomos_engine::deliver::SETUP_STAGED;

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
        assert_eq!(running.qmp, run.join("gw.qmp.sock"));
        let said = running
            .until("its line", Timeout::Answer.duration(), |said| {
                said.contains(SETUP_STAGED)
            })
            .expect("said");
        assert!(said.contains(SETUP_STAGED));
        assert!(running.staged, "still to start again");
        // The start after it: told over QMP that a reboot ends it again, once.
        let listener =
            std::os::unix::net::UnixListener::bind(running.launched.monitor()).expect("bound");
        let qemu = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = BufReader::new(stream);
            writer
                .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                .expect("greeted");
            let mut heard = Vec::new();
            for _ in 0..2 {
                let mut line = String::new();
                reader.read_line(&mut line).expect("heard");
                heard.push(line.trim().to_owned());
                writer.write_all(b"{\"return\": {}}\n").expect("answered");
            }
            heard
        });
        std::fs::write(
            &serial,
            format!(
                "atomos-init: the machine ID is 0123\n{SETUP_STAGED}\nBdsDxe: loading\n\
                 atomos-init: the machine ID is 0123\nTESTD summary\n"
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

    #[test]
    fn a_machine_whose_slots_clash_is_not_started() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let firmware = super::Firmware {
            variables: b"the store".to_vec(),
        };
        let machine = Machine {
            cards: vec![
                card("52:54:00:00:30:01", Some(0x10), "/run/wire0.sock"),
                card("52:54:00:00:30:02", Some(0x10), "/run/wire1.sock"),
            ],
            ..gateway(&firmware)
        };
        let refused = machine
            .start(temporary.path(), temporary.path())
            .expect_err("two cards in one slot")
            .to_string();
        assert_eq!(
            refused,
            "gw: the machine cannot be told to QEMU: card 0 and card 1 are both bound to slot 0x10"
        );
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
        // Typed where it is typed at its console -- its console a socket --
        // and nowhere else.
        let typing = super::Typing::at(Some(Opened::Typed(&line))).expect("typed");
        assert_eq!((typing.answered, typing.asked), (0, None));
        assert_eq!(typing.line.expose_secret(), "the run's passphrase");
        assert!(matches!(typed.serial, Serial::Socket { listens: true, .. }));
        let file = Path::new("/run/vault.credential");
        for vault in [
            Some(Opened::Staged(file)),
            Some(Opened::Credential(file)),
            None,
        ] {
            assert!(super::Typing::at(vault).is_none(), "{vault:?}");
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
        use atomos_engine::deliver::SETUP_STAGED;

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
        let mut running = stood_in(&atomos_qemu::machine::Machine {
            serial: Serial::Socket {
                socket: socket.clone(),
                log: at.join("serial.log"),
                listens: true,
            },
            ..described_in(at, at.join("serial.log"))
        });
        running.typing = Some(Typing {
            line: SecretBox::new(Box::from("abc123")),
            answered: 0,
            asked: None,
        });
        // QEMU's end of the line, at its address.
        let listener = std::os::unix::net::UnixListener::bind(
            running
                .launched
                .directory()
                .address(&socket)
                .expect("an address"),
        )
        .expect("the serial line");
        let once = format!("booting\n{ASKED}\n");
        // What is typed is told no one.
        let told = format!("{running:?}");
        assert!(
            told.contains("Typing") && !told.contains("abc123"),
            "{told}"
        );
        answer(&mut running, &once).expect("nothing typed yet");
        asked_a_while_ago(&mut running);
        answer(&mut running, &once).expect("typed");
        answer(&mut running, &once).expect("not again");
        let twice = format!("{once}that passphrase does not open the vault\n{ASKED}\n");
        answer(&mut running, &twice).expect("nothing typed yet");
        asked_a_while_ago(&mut running);
        answer(&mut running, &twice).expect("typed again");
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
            "TESTD ok hardening:apparmor/nothing_denied [hardening:-]\n",
        )
        .expect("what it said first");
        let socket = at.join("asked.sock");
        let mut running = asked_on(at, serial.clone(), socket.clone());
        let listener =
            std::os::unix::net::UnixListener::bind(&socket).expect("the line to its daemon");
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
        let temporary = tempfile::Builder::new()
            .prefix("atomos-watched-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let serial = at.join("serial.log");
        std::fs::write(&serial, "booting\nTESTD ok a:one [a:1]\n").expect("written");
        let mut running = running_on_a_stand_in(at, serial.clone());
        assert_eq!(
            running
                .watched("its answer", Timeout::Answer.duration(), |said| said
                    .contains("TESTD ok a:one"))
                .expect("watched"),
            Watched::Enough("booting\nTESTD ok a:one [a:1]\n".to_owned())
        );
        assert_eq!(
            running
                .watched("a summary", std::time::Duration::ZERO, |said| said
                    .contains("summary"))
                .expect("watched"),
            Watched::Waited("booting\nTESTD ok a:one [a:1]\n".to_owned())
        );
        // As a hub's line: what it said, however the watch ended.
        assert_eq!(
            running
                .watch("anything", std::time::Duration::ZERO, &mut |_| true)
                .expect("watched"),
            "booting\nTESTD ok a:one [a:1]\n"
        );
        assert_eq!(
            running
                .watch("a summary", std::time::Duration::ZERO, &mut |_| false)
                .expect("watched"),
            "booting\nTESTD ok a:one [a:1]\n"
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

    /// The passphrase of `running` typed where `said` asks for it.
    fn answer(running: &mut Running, said: &str) -> Result<(), atomos_qemu::launch::Error> {
        let Running {
            typing, launched, ..
        } = running;
        typing
            .as_mut()
            .expect("a passphrase to type")
            .answer(launched, said)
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
            "[    6.9] atomos-keyring[525]: the runtime vault: Permission denied\n\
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

    #[test]
    fn a_machine_is_readied_on_its_variables_and_a_tpm_named_after_it() {
        // Partition of what a start finds before it launches anything: its
        // variables written and its TPM named, its variables not writable,
        // and a name no TPM can take. Oracle: [`Machine::start`]'s
        // contract; how a TPM lives is the launch's (`atomos_qemu::launch`).
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let firmware = super::Firmware {
            variables: b"the store".to_vec(),
        };
        let machine = gateway(&firmware);
        let described = machine.readied(at, at).expect("readied");
        assert_eq!(described.variables, at.join("gw.vars.fd"));
        assert_eq!(
            std::fs::read(&described.variables).expect("written"),
            b"the store"
        );
        assert_eq!(
            described.tpm,
            Some(Tpm::named(at, "gw.tpm").expect("a name"))
        );
        // Its disk thrown away, so its TPM made anew at every start.
        assert_eq!(
            atomos_qemu::launch::Life::of(&described),
            atomos_qemu::launch::Life::Fresh
        );
        // Where its variables cannot be written, nothing is started.
        let refused = machine
            .readied(at, &at.join("missing"))
            .expect_err("no directory");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("writing the firmware's variables"), "{said}");
        // A machine whose name no TPM can take is refused, saying so.
        let refused = Machine {
            name: "g,w",
            ..machine
        }
        .readied(at, at)
        .expect_err("no TPM can be called that");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("a TPM cannot be called \"g,w.tpm\""),
            "{said}"
        );
    }

    #[test]
    fn what_a_machine_needs_and_is_not_there_is_said_with_its_package() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let there = temporary.path().join("qemu");
        std::fs::write(&there, b"").expect("written");
        let gone = temporary.path().join("swtpm");
        let directory = temporary.path().display().to_string();
        let (there, gone) = (there.display().to_string(), gone.display().to_string());
        assert_eq!(
            super::absent(&[
                (&there, atomos_qemu::machine::QEMU_PACKAGE),
                (&gone, "swtpm"),
                // A directory is no program.
                (&directory, "ovmf"),
            ]),
            [
                format!("{gone} is not there: Debian's swtpm installs it"),
                format!("{directory} is not there: Debian's ovmf installs it"),
            ]
        );
        // QEMU, swtpm and what manufactures a TPM, and the firmware with
        // its variables: each said.
        assert_eq!(
            super::NEEDED,
            [
                (
                    atomos_qemu::machine::QEMU,
                    atomos_qemu::machine::QEMU_PACKAGE
                ),
                (atomos_qemu::tpm::SWTPM, "swtpm"),
                (atomos_qemu::tpm::SWTPM_SETUP, "swtpm-tools"),
                (atomos_qemu::tpm::SWTPM_LOCALCA, "swtpm-tools"),
                (atomos_qemu::SECURE_FIRMWARE, "ovmf"),
                (atomos_qemu::VARIABLES, "ovmf")
            ]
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
        let firmware = super::Firmware {
            variables: b"the store".to_vec(),
        };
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
        // QEMU, started in the run's directory, told each socket by its name
        // there, the longest well within what an address holds; and each
        // reached from here through the directory's descriptor.
        let described = machine.readied(&run, &beside).expect("readied");
        let directory = Directory::open(&run).expect("the run's directory");
        let tpm = described.tpm.as_ref().expect("its TPM").socket();
        assert!(tpm.as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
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
        std::fs::write(&serial, "TESTD broke a:b\n").expect("written");
        let mut running = asked_on(at, serial.clone(), socket.clone());
        let listener = std::os::unix::net::UnixListener::bind(
            running
                .launched
                .directory()
                .address(&socket)
                .expect("an address"),
        )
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
        std::fs::write(&serial, "[ 1.0] booted\n").expect("written");
        let mut running = asked_on(at, serial.clone(), socket.clone());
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
            asked.said(),
            "[ 1.0] booted\n[ 2.0] TESTD summary 1\n[ 3.0] TESTD ok a:b\n"
        );
        assert_eq!(daemon.join().expect("the daemon"), ["ask", "ask a:b"]);
        drop(running);
    }
}
