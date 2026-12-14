// SPDX-License-Identifier: Apache-2.0

//! The two machines of `atomos test`, started under QEMU: the ninth granted
//! exception (§15), and the one file it covers.
//!
//! QEMU and its firmware are programs and files on the machine that runs the
//! command, which nothing else in a build may start or read; a test of a
//! machine is a machine started, and there is no other way to start one. Both
//! are Debian's, at the paths Debian puts them, which `atomos-qemu`
//! names for this file and the acceptance tests' harness alike -- no lookup
//! along `PATH` -- and the command says which is missing, and whether KVM is, before it
//! builds anything.
//!
//! Nothing the image is given is written back to it: its disk is attached
//! with `snapshot=on`, so what the machine writes goes to a file QEMU throws
//! away. A wire is a Unix socket in the run's own directory, which only this
//! user can open: the prober's end listens, the image's connects.

use std::fs::File;
use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use atomos_qemu::{QEMU, SECURE_FIRMWARE, VARIABLES, monitor};
use secrecy::{ExposeSecret as _, SecretBox};

/// Where KVM is.
const KVM: &str = "/dev/kvm";

/// How every machine is started: with KVM and the processor of the machine
/// running it, because everything atomos compiles assumes x86-64-v3, which
/// QEMU's default processor does not have; with nothing QEMU would add by
/// itself and no configuration of the host's own. The machine QEMU emulates
/// is its firmware's to say ([`Firmware`]).
const MACHINE: [&str; 8] = [
    "-enable-kvm",
    "-cpu",
    "host",
    "-display",
    "none",
    "-nodefaults",
    "-no-user-config",
    "-no-reboot",
];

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

    /// How QEMU is told to keep it, in place of the first of [`MACHINE`]:
    /// KVM and the host's processor, or the virtual clock and the emulated
    /// processor QEMU calls `max`, which has x86-64-v3 -- on one host
    /// thread, which `icount` needs.
    fn accelerated(self) -> &'static [&'static str] {
        match self {
            Self::Real => &MACHINE[..3],
            Self::Virtual => &[
                "-accel",
                "tcg,thread=single",
                "-icount",
                "shift=auto,sleep=off",
                "-cpu",
                "max",
            ],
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
    if !Path::new(QEMU).is_file() {
        missing.push(format!(
            "{QEMU} is not there: Debian's qemu-system-x86 installs it"
        ));
    }
    for firmware in [SECURE_FIRMWARE, VARIABLES] {
        if !Path::new(firmware).is_file() {
            missing.push(format!(
                "{firmware} is not there: Debian's ovmf installs it"
            ));
        }
    }
    if clock == Clock::Real
        && let Err(error) = File::options().read(true).write(true).open(KVM)
    {
        missing.push(format!(
            "{KVM} cannot be opened ({error}): KVM is needed, and a user is given it by being \
             in the group kvm"
        ));
    }
    missing
}

/// A card of a machine, on a wire.
#[derive(Debug, Clone)]
pub(crate) struct Card {
    /// Its hardware address.
    pub(crate) address: String,
    /// The slot of the first bus it goes in, or wherever QEMU puts it.
    pub(crate) slot: Option<u8>,
    /// The QEMU network it is on, as `-netdev` takes one but for its name:
    /// one end of a wire ([`wire`]), or a provider's card.
    pub(crate) network: String,
    /// Where every frame through it is kept, in pcap's format, where the
    /// run looks through what crossed the wires: the first bytes of each,
    /// as many as [`super::traffic::KEPT`].
    pub(crate) dump: Option<PathBuf>,
}

/// One end of a wire between the two machines: a Unix socket in the run's
/// own directory, which the end that `listens` makes and the other connects
/// to.
pub(crate) fn wire(socket: &Path, listens: bool) -> String {
    format!(
        "stream,server={},addr.type=unix,addr.path={}",
        if listens { "on" } else { "off" },
        quoted(socket)
    )
}

/// A machine to start.
#[derive(Debug)]
pub(crate) struct Machine<'a> {
    /// What it is called in what this command says, and in its files.
    pub(crate) name: &'a str,
    /// Its disk, and QEMU's name for the disk's format.
    pub(crate) disk: &'a Path,
    pub(crate) format: &'static str,
    /// The slot its disk goes in.
    pub(crate) disk_slot: u8,
    /// How much memory it gets, in mebibytes.
    pub(crate) memory: u64,
    /// The clock it keeps.
    pub(crate) clock: Clock,
    /// The firmware it starts in.
    pub(crate) firmware: &'a Firmware,
    pub(crate) cards: Vec<Card>,
    /// Files handed to it through QEMU's firmware configuration device, by
    /// the name it finds each under `opt/org.atomos/`.
    pub(crate) handed: Vec<(&'static str, PathBuf)>,
    /// A disk it starts from instead of its own, which stays beside it in its
    /// slot: a test image's, wrapped around the UKI made from the one the
    /// disk ships with, so that the pools on the disk are where the image
    /// expects them (Q-184).
    pub(crate) started_from: Option<Start<'a>>,
    /// How the vault it opens at boot is opened, where it has one.
    pub(crate) vault: Option<Opened<'a>>,
    /// Files of systemd's credentials handed to it through its firmware,
    /// each `io.systemd.credential:<name>=<value>`: systemd keeps them under
    /// `/run/credentials/@system` (the claims a run leaves out, Q-187).
    pub(crate) credentials: Vec<PathBuf>,
    /// The slot of the line to its daemon, where it has one: a port of
    /// QEMU's virtio console the daemon is asked on (docs/boot/testd.md,
    /// "Asked on its line").
    pub(crate) asked: Option<u8>,
    /// The blank disks the test stands in for the file systems it mounts by
    /// label or UUID (M3.24): raw files of the run's own, which it writes.
    pub(crate) stood_in: Vec<PathBuf>,
}

/// The port's name, which the daemon looks for.
const ASKED_PORT: &str = "org.atomos.testd";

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
}

/// What systemd's console agent says each time it asks for a password: the
/// passphrase is typed a second after, once the agent reads the line --
/// what arrives before it does is lost.
const ASKED: &str = "Starting password query on /dev/ttyS0";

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

/// The disk a machine starts from, and the slot it goes in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Start<'a> {
    pub(crate) disk: &'a Path,
    pub(crate) slot: u8,
}

/// A machine running, and stopped when this is dropped: a machine left
/// running holds its memory until somebody notices.
#[derive(Debug)]
pub(crate) struct Running {
    name: String,
    guest: Child,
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
}

impl Machine<'_> {
    /// Start it, with its files in `at`.
    ///
    /// # Errors
    ///
    /// The firmware's variables could not be written, or QEMU not started.
    pub(crate) fn start(&self, at: &Path) -> Result<Running> {
        let variables = at.join(format!("{}.vars.fd", self.name));
        std::fs::write(&variables, &self.firmware.variables)
            .with_context(|| format!("writing the firmware's variables to {}", at.display()))?;
        let serial = at.join(format!("{}.serial.log", self.name));
        let socket = at.join(format!("{}.serial.sock", self.name));
        let asked = at.join(format!("{}.asked.sock", self.name));
        let errors = at.join(format!("{}.qemu.log", self.name));
        let qmp = at.join(format!("{}.qmp.sock", self.name));
        let said =
            File::create(&errors).with_context(|| format!("creating {}", errors.display()))?;
        let guest = Command::new(QEMU)
            .args(self.clock.accelerated())
            .args(&MACHINE[3..])
            .args(self.arguments(&variables, (&serial, &socket), (&asked, &qmp)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(said)
            .spawn()
            .with_context(|| format!("starting {QEMU} for {}", self.name))?;
        Ok(Running {
            name: self.name.to_owned(),
            guest,
            serial,
            errors,
            qmp,
            typing: match self.vault {
                Some(Opened::Typed(line)) => Some(Typing {
                    socket,
                    stream: None,
                    line: SecretBox::new(Box::from(line.expose_secret())),
                    answered: 0,
                    asked: None,
                }),
                Some(Opened::Credential(_)) | None => None,
            },
            asked: self.asked.map(|_| (asked, None)),
            clock: self.clock,
        })
    }

    /// Everything QEMU is told beyond [`MACHINE`]: what it says on its serial
    /// line goes to `serial`, and to a socket as well where it is typed at.
    fn arguments(
        &self,
        variables: &Path,
        (serial, socket): (&Path, &Path),
        (asked, qmp): (&Path, &Path),
    ) -> Vec<String> {
        let line = match self.vault {
            Some(Opened::Typed(_)) => format!(
                "socket,id=serial,path={},server=on,wait=off,logfile={}",
                quoted(socket),
                quoted(serial)
            ),
            Some(Opened::Credential(_)) | None => format!("file,id=serial,path={}", quoted(serial)),
        };
        let mut arguments = Vec::from(atomos_qemu::firmware());
        arguments.extend([
            "-m".to_owned(),
            self.memory.to_string(),
            // Its hypervisor, which a disturbance asks (Q-187): its cables,
            // its reset button, what a reboot does.
            "-qmp".to_owned(),
            format!("unix:{},server=on,wait=off", quoted(qmp)),
            "-drive".to_owned(),
            format!("if=pflash,format=raw,unit=1,file={}", quoted(variables)),
            "-chardev".to_owned(),
            line,
            "-serial".to_owned(),
            "chardev:serial".to_owned(),
            "-drive".to_owned(),
            format!(
                "if=none,id=disk,format={},snapshot=on,file={}",
                self.format,
                quoted(self.disk)
            ),
            "-device".to_owned(),
            format!("virtio-blk-pci,drive=disk,addr={:#04x}", self.disk_slot),
        ]);
        // First in the firmware's order of what to start from, whatever its
        // slot.
        if let Some(start) = self.started_from {
            arguments.extend([
                "-drive".to_owned(),
                format!(
                    "if=none,id=start,format=qcow2,snapshot=on,file={}",
                    quoted(start.disk)
                ),
                "-device".to_owned(),
                format!(
                    "virtio-blk-pci,drive=start,bootindex=0,addr={:#04x}",
                    start.slot
                ),
            ]);
        }
        arguments.extend(self.devices());
        for (name, file) in &self.handed {
            arguments.extend([
                "-fw_cfg".to_owned(),
                format!("name=opt/org.atomos/{name},file={}", quoted(file)),
            ]);
        }
        if let Some(Opened::Credential(file)) = self.vault {
            arguments.extend([
                "-smbios".to_owned(),
                format!("type=11,path={}", quoted(file)),
            ]);
        }
        for file in &self.credentials {
            arguments.extend([
                "-smbios".to_owned(),
                format!("type=11,path={}", quoted(file)),
            ]);
        }
        if let Some(slot) = self.asked {
            arguments.extend([
                "-chardev".to_owned(),
                format!("socket,id=asked,path={},server=on,wait=off", quoted(asked)),
                "-device".to_owned(),
                format!("virtio-serial-pci,addr={slot:#04x}"),
                "-device".to_owned(),
                format!("virtserialport,chardev=asked,name={ASKED_PORT}"),
            ]);
        }
        arguments
    }

    /// Its cards and the disks the test stands in for its mounts, as QEMU
    /// is given them.
    fn devices(&self) -> Vec<String> {
        let mut arguments = Vec::new();
        // The cards bound to a slot first: QEMU puts a card without one in the
        // first slot free when it reaches it, which must not be one a later
        // card is bound to.
        let mut cards: Vec<(usize, &Card)> = self.cards.iter().enumerate().collect();
        cards.sort_by_key(|(_, card)| card.slot.is_none());
        for (index, card) in cards {
            arguments.extend([
                "-netdev".to_owned(),
                format!("{},id=card{index}", card.network),
                "-device".to_owned(),
                // With a speed and a duplex, as a real card has: a bond in
                // LACP aggregates no link that cannot say either.
                format!(
                    "virtio-net-pci,netdev=card{index},romfile=,mac={},speed=1000,duplex=full{}",
                    card.address,
                    card.slot
                        .map_or_default(|slot| format!(",addr={slot:#04x}"))
                ),
            ]);
            if let Some(dump) = &card.dump {
                arguments.extend([
                    "-object".to_owned(),
                    format!(
                        "filter-dump,id=dump{index},netdev=card{index},maxlen={},file={}",
                        super::traffic::KEPT,
                        quoted(dump)
                    ),
                ]);
            }
        }
        // After the cards, so that none takes a slot a card is bound to.
        for (index, disk) in self.stood_in.iter().enumerate() {
            arguments.extend([
                "-drive".to_owned(),
                format!("if=none,id=standin{index},format=raw,file={}", quoted(disk)),
                "-device".to_owned(),
                format!("virtio-blk-pci,drive=standin{index}"),
            ]);
        }
        arguments
    }
}

impl Running {
    /// Type the passphrase where `said` -- everything it said -- asks for it
    /// and it was not typed yet.
    fn answer(&mut self, said: &str) -> std::io::Result<()> {
        let Some(typing) = &mut self.typing else {
            return Ok(());
        };
        let asked = said.matches(ASKED).count();
        if asked <= typing.answered {
            typing.asked = None;
            return Ok(());
        }
        let since = *typing.asked.get_or_insert_with(Instant::now);
        if since.elapsed() < Duration::from_secs(1) {
            return Ok(());
        }
        if typing.stream.is_none() {
            let stream = UnixStream::connect(&typing.socket)?;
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
    pub(crate) fn cable(&self, index: usize, plugged: bool) -> Result<()> {
        monitor::cable(&self.qmp, &format!("card{index}"), plugged)
            .map_err(|why| anyhow!("{}: {why}", self.name))
    }

    /// Press its reset button: started again at once, nothing shut down.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn reset(&self) -> Result<()> {
        monitor::reset(&self.qmp).map_err(|why| anyhow!("{}: {why}", self.name))
    }

    /// Have a reboot it asks for start it again in place, or end it, as it
    /// does unless told.
    ///
    /// # Errors
    ///
    /// When its hypervisor cannot be asked.
    pub(crate) fn reboots_in_place(&self, in_place: bool) -> Result<()> {
        monitor::reboots_in_place(&self.qmp, in_place)
            .map_err(|why| anyhow!("{}: {why}", self.name))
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
    ) -> Result<String> {
        let from = self.said().len();
        self.tell(line)?;
        let found = |said: &str| -> Option<String> {
            let since = said.get(from..)?;
            let whole = &since[..since.rfind('\n').map_or(0, |end| end + 1)];
            whole.lines().find(|line| answered(line)).map(str::to_owned)
        };
        let said = self.until(&format!("an answer to {line:?}"), patience, |said| {
            found(said).is_some()
        })?;
        found(&said).ok_or_else(|| anyhow::anyhow!("{line:?} was answered and then not"))
    }

    /// Say `line` to its daemon (docs/boot/testd.md, "Asked on its line").
    ///
    /// # Errors
    ///
    /// It has no line to its daemon, or the line cannot be written.
    pub(crate) fn tell(&mut self, line: &str) -> Result<()> {
        let Some((socket, stream)) = &mut self.asked else {
            bail!("{} has no line to its daemon", self.name);
        };
        if stream.is_none() {
            *stream = Some(
                UnixStream::connect(&*socket)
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

    /// Everything it has said on its serial line so far.
    pub(crate) fn said(&self) -> String {
        String::from_utf8_lossy(&std::fs::read(&self.serial).unwrap_or_default()).into_owned()
    }

    /// Wait until `enough` is true of what it said, and answer what it said.
    ///
    /// # Errors
    ///
    /// It stopped, it halted, or `patience` ran out first: what it said last,
    /// and what QEMU said when it stopped. A halted machine says nothing more
    /// and QEMU goes on running it, so its kernel's last line, [`HALTED`], is
    /// an end as QEMU's own is -- never `patience` waited out on a machine
    /// that a failed unit's `FailureAction=halt` stopped seconds into its
    /// boot.
    pub(crate) fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<String> {
        let patience = patience * self.clock.slower();
        let deadline = Instant::now() + patience;
        loop {
            let said = self.said();
            self.answer(&said)
                .with_context(|| format!("typing at {}'s console", self.name))?;
            if enough(&said) {
                return Ok(said);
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
            if Instant::now() > deadline {
                bail!(
                    "{} did not get as far as {waiting_for} in {}{}\nall it said is in {}",
                    self.name,
                    atomos_output::duration(patience),
                    said_last(&said, "it said last"),
                    self.serial.display()
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.guest.kill();
        let _ = self.guest.wait();
    }
}

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said and QEMU, not asked to end, goes on running it.
const HALTED: &str = "reboot: System halted";

/// A path as QEMU takes it in an option: a comma in it written twice, since
/// one ends the option.
fn quoted(path: &Path) -> String {
    path.display().to_string().replace(',', ",,")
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
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_testkit::timeout::Timeout;
    use secrecy::SecretBox;

    use super::{ASKED, Card, Machine, Opened, Running, Start, Typing, said_last};

    #[test]
    fn a_run_keeps_real_time_unless_told_virtual_time_and_nothing_else() {
        use super::Clock;
        assert_eq!(Clock::named(None), Ok(Clock::Real));
        assert_eq!(Clock::named(Some("real")), Ok(Clock::Real));
        assert_eq!(Clock::named(Some("virtual")), Ok(Clock::Virtual));
        let refused = Clock::named(Some("fast")).expect_err("no such clock");
        assert!(refused.contains("\"fast\""), "{refused}");
        assert!(Clock::Real.accelerated().contains(&"-enable-kvm"));
        assert!(
            Clock::Virtual
                .accelerated()
                .contains(&"shift=auto,sleep=off")
        );
        assert_eq!(Clock::Real.slower(), 1);
    }

    /// The firmware the tests' machines start in.
    static FIRMWARE: super::Firmware = super::Firmware {
        variables: Vec::new(),
    };

    #[test]
    fn a_machine_s_disk_is_never_written_and_its_bound_cards_go_in_first() {
        let machine = Machine {
            name: "gw",
            disk: Path::new("/images/gw,1.qcow2"),
            format: "qcow2",
            disk_slot: 0x02,
            memory: 1536,
            clock: super::Clock::Real,
            firmware: &FIRMWARE,
            cards: vec![
                Card {
                    address: "52:54:00:00:30:01".to_owned(),
                    slot: None,
                    network: super::wire(Path::new("/run/wire0.sock"), false),
                    dump: Some(PathBuf::from("/run/card0.pcap")),
                },
                Card {
                    address: "52:54:00:a0:00:00".to_owned(),
                    slot: Some(0x10),
                    network: super::wire(Path::new("/run/wire1.sock"), false),
                    dump: None,
                },
            ],
            handed: vec![("claims", PathBuf::from("/run/claims"))],
            started_from: Some(Start {
                disk: Path::new("/run/test.qcow2"),
                slot: 0x1e,
            }),
            vault: None,
            credentials: Vec::new(),
            stood_in: vec![PathBuf::from("/run/standin0.raw")],
            asked: Some(0x1d),
        };
        let arguments = machine
            .arguments(
                Path::new("/run/gw.vars.fd"),
                (
                    Path::new("/run/gw.serial.log"),
                    Path::new("/run/gw.serial.sock"),
                ),
                (
                    Path::new("/run/gw.asked.sock"),
                    Path::new("/run/gw.qmp.sock"),
                ),
            )
            .join(" ");
        assert!(
            arguments.contains("-qmp unix:/run/gw.qmp.sock,server=on,wait=off"),
            "its hypervisor, which a disturbance asks: {arguments}"
        );
        assert!(
            arguments.contains("if=none,id=disk,format=qcow2,snapshot=on,file=/images/gw,,1.qcow2"),
            "{arguments}"
        );
        assert!(arguments.contains("virtio-blk-pci,drive=disk,addr=0x02 "));
        // Started from the test image's disk, its own beside it and never
        // written either.
        assert!(
            arguments.contains("if=none,id=start,format=qcow2,snapshot=on,file=/run/test.qcow2"),
            "{arguments}"
        );
        assert!(arguments.contains("virtio-blk-pci,drive=start,bootindex=0,addr=0x1e"));
        let bound = arguments
            .find("mac=52:54:00:a0:00:00,speed=1000,duplex=full,addr=0x10")
            .expect("the bound card");
        let anywhere = arguments
            .find("mac=52:54:00:00:30:01,speed=1000,duplex=full ")
            .or_else(|| arguments.find("mac=52:54:00:00:30:01,speed=1000,duplex=full"))
            .expect("the other");
        assert!(bound < anywhere, "the card bound to a slot is put in first");
        // The disk standing for a file system it mounts by its label, after
        // every card, in no slot of its own, and written.
        let standin = arguments
            .find(
                "-drive if=none,id=standin0,format=raw,file=/run/standin0.raw -device \
                   virtio-blk-pci,drive=standin0 ",
            )
            .expect("the stand-in disk");
        assert!(anywhere < standin, "{arguments}");
        assert!(
            arguments
                .contains("stream,server=off,addr.type=unix,addr.path=/run/wire1.sock,id=card1")
        );
        assert!(arguments.contains("-fw_cfg name=opt/org.atomos/claims,file=/run/claims"));
        // Every frame of the card the run looks through kept, as far as its
        // first bytes; none of the other's.
        assert!(
            arguments.contains(
                "-object filter-dump,id=dump0,netdev=card0,maxlen=128,file=/run/card0.pcap"
            ),
            "{arguments}"
        );
        assert!(!arguments.contains("id=dump1"), "{arguments}");
        assert!(arguments.contains("-m 1536"));
        // On its firmware, its variables its own.
        assert!(arguments.starts_with(&atomos_qemu::firmware().join(" ")));
        assert!(arguments.contains("-drive if=pflash,format=raw,unit=1,file=/run/gw.vars.fd"));
        assert!(arguments.contains("-chardev file,id=serial,path=/run/gw.serial.log"));
        assert!(!arguments.contains("-smbios"));
        // A line to its daemon, in the slot it was given.
        assert!(
            arguments.contains(
                "-chardev socket,id=asked,path=/run/gw.asked.sock,server=on,wait=off -device \
                 virtio-serial-pci,addr=0x1d -device \
                 virtserialport,chardev=asked,name=org.atomos.testd"
            ),
            "{arguments}"
        );
    }

    #[test]
    fn a_vault_s_passphrase_is_a_credential_from_a_file_or_typed_at_its_console() {
        let machine = |vault| Machine {
            name: "gw",
            disk: Path::new("/images/gw.qcow2"),
            format: "qcow2",
            disk_slot: 0x02,
            memory: 1536,
            clock: super::Clock::Real,
            firmware: &FIRMWARE,
            cards: Vec::new(),
            handed: Vec::new(),
            started_from: None,
            vault: Some(vault),
            credentials: Vec::new(),
            stood_in: Vec::new(),
            asked: None,
        };
        let arguments = |vault| {
            machine(vault)
                .arguments(
                    Path::new("/run/gw.vars.fd"),
                    (
                        Path::new("/run/gw.serial.log"),
                        Path::new("/run/gw.serial.sock"),
                    ),
                    (
                        Path::new("/run/gw.asked.sock"),
                        Path::new("/run/gw.qmp.sock"),
                    ),
                )
                .join(" ")
        };
        // And a credential of the run's own beside it: the claims left out
        // (Q-187), from a file as well.
        let mut leaving = machine(Opened::Credential(Path::new("/run/vault.credential")));
        leaving.credentials = vec![std::path::PathBuf::from("/run/left-out.credential")];
        let both = leaving
            .arguments(
                Path::new("/run/gw.vars.fd"),
                (
                    Path::new("/run/gw.serial.log"),
                    Path::new("/run/gw.serial.sock"),
                ),
                (
                    Path::new("/run/gw.asked.sock"),
                    Path::new("/run/gw.qmp.sock"),
                ),
            )
            .join(" ");
        assert!(
            both.contains(
                "-smbios type=11,path=/run/vault.credential -smbios \
                 type=11,path=/run/left-out.credential"
            ),
            "{both}"
        );
        // The passphrase in a file only this user reads, never on the
        // command line every user of the machine can.
        let credited = arguments(Opened::Credential(Path::new("/run/vault.credential")));
        assert!(
            credited.contains("-smbios type=11,path=/run/vault.credential"),
            "{credited}"
        );
        assert!(credited.contains("-chardev file,id=serial,path=/run/gw.serial.log"));
        let line = SecretBox::new(Box::from("the run's passphrase"));
        let typed = arguments(Opened::Typed(&line));
        assert!(
            typed.contains(
                "-chardev socket,id=serial,path=/run/gw.serial.sock,server=on,wait=off,\
                 logfile=/run/gw.serial.log"
            ),
            "{typed}"
        );
        assert!(!typed.contains("the run's passphrase") && !typed.contains("-smbios"));
    }

    #[test]
    fn the_passphrase_is_typed_once_for_each_time_it_is_asked_a_second_after() {
        use std::io::Read as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-typing-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let socket = at.join("serial.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the serial line");
        let mut running = Running {
            name: "gw".to_owned(),
            // A process to stand for QEMU, stopped when the machine is.
            guest: std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("sleep runs"),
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
        };
        let once = format!("booting\n{ASKED}\n");
        running.answer(&once).expect("nothing typed yet");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        running.answer(&once).expect("typed");
        running.answer(&once).expect("not again");
        let twice = format!("{once}that passphrase does not open the vault\n{ASKED}\n");
        running.answer(&twice).expect("nothing typed yet");
        std::thread::sleep(std::time::Duration::from_millis(1100));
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
        let mut running = Running {
            name: "gw".to_owned(),
            // QEMU goes on running a halted machine.
            guest: std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("sleep runs"),
            serial,
            errors: at.join("qemu.log"),
            qmp: at.join("qmp.sock"),
            typing: None,
            asked: None,
            clock: super::Clock::Real,
        };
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
        let at = temporary.path();
        let socket = at.join("asked.sock");
        let serial = at.join("serial.log");
        // Said before the line was: not its answer.
        std::fs::write(&serial, "TESTD broke a:b\n").expect("written");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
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
                std::thread::sleep(std::time::Duration::from_millis(300));
                log.write_all(b"no\n").expect("written");
                heard
            })
        };
        let mut running = Running {
            name: "gw".to_owned(),
            guest: std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("sleep runs"),
            serial,
            errors: at.join("qemu.log"),
            qmp: at.join("qmp.sock"),
            typing: None,
            asked: Some((socket, None)),
            clock: super::Clock::Real,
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
}
