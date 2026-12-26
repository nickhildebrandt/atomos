// SPDX-License-Identifier: Apache-2.0

//! A described machine launched, with its TPM, and watched while it runs:
//! the one launch of a machine for `atomos test` and the acceptance tests'
//! harness alike (CONTRIBUTING §15.9), and the one wait for what it says.
//!
//! [`launch`] takes a [`Machine`] as [`crate::machine`] describes it: a
//! bench's firmware table written, its TPM manufactured as a PC's
//! ([`crate::tpm`]) and emulated on a socket bound for it, then QEMU started
//! by the one start of it ([`Machine::started`]), every socket it serves
//! listening before it runs. What is needed of the machine before anything
//! starts -- that it can be told to QEMU, its directory, the address of
//! every socket this process reaches -- is found first, so that a machine
//! that cannot be started leaves no program running.
//!
//! ## What a machine is started with
//!
//! - **Its TPM lives as long as the disk it starts from** ([`Life`]): a
//!   machine whose disk is thrown away -- every machine of `atomos test`,
//!   whose image is never written to -- starts on a TPM manufactured anew,
//!   taken away with the machine; one whose disk is kept starts on the TPM
//!   it had, manufactured the first time. One rule for both callers, read
//!   from the description: a TPM is never fresher or older than its disk.
//! - **Nothing of the caller's environment reaches the TPM**: `swtpm` is
//!   started with its environment cleared and `swtpm_setup` with
//!   [`MANUFACTURING_ENVIRONMENT`] alone; QEMU with the environment its
//!   caller writes whole ([`Machine::started`]).
//! - **What QEMU says goes to the machine's own log**, a file the caller
//!   names, never to the caller's standard error: where several machines
//!   run at once, a refusal is found beside the machine it refused.
//!
//! ## One wait, on the kernel's word
//!
//! [`Launched::watch`] is the one wait for what a machine says, both
//! callers': it blocks in [`Log::until`] -- the serial line's log as QEMU
//! writes it (`inotify(7)`), QEMU's end on its pidfd (`pidfd_open(2)`),
//! and whatever else its caller is told by -- never a look again after a
//! pause. Its caller looks at what was said at the first look and at each
//! wake, and says whether it is enough; the watch ends there, at QEMU's
//! end -- after one look at all QEMU wrote before it ended -- at the
//! machine's halt ([`crate::serial::HALTED`]), its kernel's last line, after
//! which it says nothing more while QEMU goes on running it, or at its
//! patience.
//!
//! ## Waited for by the caller's measure
//!
//! Every wait -- a TPM's manufacture, a machine's end, what it says -- is
//! bounded by a [`Patience`] the caller gives: by the clock ([`Wall`]), or,
//! where the caller has one, a category of the waited program's own
//! processor time, which a host under load does not use up. A wait asks its
//! patience how long the next moment may last before each, and blocks on
//! the kernel's word for at most that long.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall::process::{ChildStatus, PidfdFlags, pidfd_ended_by, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::directory::{Directory, Unaddressed};
use crate::machine::{self, Hypervisor, Identity, Machine, Serial, TESTD_PORT, Unstarted, Written};
use crate::serial::{Ending, Log, Unwatched};
use crate::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};

/// How many of the last lines of what a program said an error quotes.
const QUOTED: usize = 15;

/// How long a machine's TPM lives: as long as the disk it starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Life {
    /// Manufactured anew at every start and taken away with the machine:
    /// the TPM of a machine whose disk is thrown away, or that has none --
    /// nothing it sealed outlives what it sealed it for (§15.9).
    Fresh,
    /// Manufactured the first time and kept, as its disk is, for its next
    /// start.
    Kept,
}

impl Life {
    /// The life of the TPM of `machine`: [`Life::Kept`] where what it
    /// writes to the disk it starts from is kept -- the disk first in its
    /// boot order, or its first where it orders none; [`Life::Fresh`]
    /// otherwise.
    #[must_use]
    pub fn of(machine: &Machine) -> Self {
        let started = machine
            .disks
            .iter()
            .min_by_key(|disk| disk.boot_order.unwrap_or(u16::MAX));
        match started {
            Some(disk) if disk.written == Written::Kept => Self::Kept,
            _ => Self::Fresh,
        }
    }
}

/// How long a wait for a program a launch started is given: the caller's
/// measure, by the clock ([`Wall`]) or by a category of the program's own
/// processor time.
pub trait Patience {
    /// A wait for the process `process` -- QEMU, or what manufactures a
    /// TPM -- begun now.
    fn begun(&self, process: u32) -> Box<dyn Waiting>;
}

/// A wait under way, asked before each moment it waits on.
pub trait Waiting {
    /// What is left of it by the clock, the longest the next moment may
    /// last.
    ///
    /// # Errors
    ///
    /// [`Spent`] once it is: how, in the caller's measure.
    fn rest(&self) -> Result<Duration, Spent>;
}

/// How a wait's patience was spent, in the measure the caller gave it --
/// [`Overdue`] by the clock, or the caller's own account of a program's
/// processor time.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct Spent(pub Box<dyn std::error::Error + Send + Sync>);

/// A [`Wall`] spent: the time it gave, gone by the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{:.1} s passed by the clock", .0.as_secs_f64())]
pub struct Overdue(pub Duration);

/// A patience by the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wall(pub Duration);

impl Patience for Wall {
    fn begun(&self, _: u32) -> Box<dyn Waiting> {
        Box::new(Deadline {
            at: Instant::now() + self.0,
            patience: self.0,
        })
    }
}

/// A [`Wall`] begun.
#[derive(Debug)]
struct Deadline {
    at: Instant,
    patience: Duration,
}

impl Waiting for Deadline {
    fn rest(&self) -> Result<Duration, Spent> {
        self.at
            .checked_duration_since(Instant::now())
            .filter(|rest| !rest.is_zero())
            .ok_or_else(|| Spent(Box::new(Overdue(self.patience))))
    }
}

/// Why a machine could not be launched, watched, or a line to it used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its description cannot be told to QEMU.
    #[error("the machine cannot be told to QEMU")]
    Described(#[from] machine::Error),
    /// The directory it is started in cannot be opened.
    #[error("{}, the directory QEMU is started in, cannot be opened", .directory.display())]
    Directory {
        /// The directory.
        directory: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A socket this process reaches has no address below the directory.
    #[error("a socket of the machine's has no address")]
    Unaddressed(#[from] Unaddressed),
    /// A file a machine starts with -- QEMU's log, its firmware's table,
    /// its TPM's state or log -- cannot be made.
    #[error("{} cannot be made", .file.display())]
    Unmade {
        /// The file.
        file: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A program of its TPM's could not be started.
    #[error("{program} cannot be started")]
    Unstarted {
        /// The program, by its absolute path.
        program: &'static str,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// QEMU was not started.
    #[error("QEMU was not started")]
    Unlaunched(#[from] Unstarted),
    /// What manufactures a TPM failed.
    #[error("{SWTPM_SETUP} did not manufacture {}: it ended ({status}){said}", .state.display())]
    Unmanufactured {
        /// The TPM's state.
        state: PathBuf,
        /// How it ended.
        status: std::process::ExitStatus,
        /// What it said last, in the TPM's log.
        said: String,
    },
    /// What manufactures a TPM did not end within its patience, and was
    /// stopped; what it said is in the TPM's log.
    #[error(
        "{SWTPM_SETUP} did not manufacture {} within its patience, and was stopped (its log: {})",
        .state.display(),
        .log.display()
    )]
    Unended {
        /// The TPM's state.
        state: PathBuf,
        /// The TPM's log.
        log: PathBuf,
        /// How the patience was spent.
        #[source]
        spent: Spent,
    },
    /// A program's end could not be waited for, or asked.
    #[error("the end of a program could not be waited for")]
    Unwaited(#[source] std::io::Error),
    /// QEMU's process descriptor could not be held a second time, which the
    /// machine's watch waits on while its hypervisor is asked.
    #[error("QEMU's process descriptor cannot be held twice")]
    Unheld(#[source] std::io::Error),
    /// A descriptor a watch of the machine was told to listen to cannot be
    /// read ([`Launched::watch`]): its caller's, not the serial log.
    #[error("the watch of what the machine says cannot go on")]
    Untold(#[source] Unwatched),
    /// Its serial line's log cannot be followed or read.
    #[error("{} cannot be read as QEMU writes it", .log.display())]
    Unread {
        /// The log.
        log: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// QEMU has ended: a line of the machine's is listened on no more.
    #[error("QEMU has ended, and nothing listens on {}", .socket.display())]
    Ended {
        /// The line's socket.
        socket: PathBuf,
        /// How its connection was refused.
        #[source]
        source: std::io::Error,
    },
    /// A line of the machine's could not be connected to for another
    /// reason than its refusal: its socket not there, or not this user's.
    #[error("{} cannot be connected to", .socket.display())]
    Unopened {
        /// The line's socket.
        socket: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// The machine was described with no serial line QEMU listens on for
    /// what is typed at it.
    #[error("the machine has no serial line to type at")]
    Untyped,
    /// The machine was described with no line to its daemon
    /// ([`TESTD_PORT`]).
    #[error("the machine has no line to its daemon")]
    Undaemoned,
    /// A line to the machine could not be written to.
    #[error("{} cannot be written to", .socket.display())]
    Unwritten {
        /// The line's socket.
        socket: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
}

/// How a watch of a machine ended without what its caller looked for
/// ([`Launched::watch`]); what it said by then is in the log it was watched
/// by.
#[derive(Debug)]
pub enum Unsaid {
    /// QEMU ended, with this status: all it wrote before was looked at.
    Ended(ChildStatus),
    /// The machine halted ([`crate::serial::HALTED`]): it says nothing more.
    Halted,
    /// The patience was spent first: how.
    Spent(Spent),
}

/// What a watch's caller says at each look ([`Launched::watch`]): what it
/// looked for, found ([`ControlFlow::Break`]), or not yet -- and, where it
/// has something of its own due, the moment it is to look again by at the
/// latest ([`ControlFlow::Continue`]).
pub type Look<B> = ControlFlow<B, Option<Instant>>;

/// A line to a machine: a socket QEMU listens on below the directory it is
/// started in -- from before it started ([`Machine::started`]) -- connected
/// the first time it is used and kept for the machine's life, read on a
/// thread of its own and what it carries let go: a client that comes and
/// goes leaves QEMU's line refusing what the machine says after it, and
/// the machine's end of a line nobody reads waits for room on it.
#[derive(Debug)]
struct Line {
    /// Its socket, as the description names it.
    socket: PathBuf,
    /// Its address through the directory's descriptor.
    address: PathBuf,
    /// The connection, once made.
    stream: OnceLock<UnixStream>,
    /// Held while the connection is made, so that two first uses make one.
    connecting: Mutex<()>,
}

impl Line {
    /// The line at `socket`, addressed through `directory`.
    fn of(directory: &Directory, socket: &Path) -> Result<Self, Error> {
        Ok(Self {
            socket: socket.to_owned(),
            address: directory.address(socket)?,
            stream: OnceLock::new(),
            connecting: Mutex::new(()),
        })
    }

    /// Connected, the first time, and drained: a connection QEMU refuses
    /// is a QEMU that has ended, as its socket listens from before it
    /// started until it ends.
    fn connected(&self) -> Result<&UnixStream, Error> {
        let _connecting = self
            .connecting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(stream) = self.stream.get() {
            return Ok(stream);
        }
        let failed = |source| unconnected(&self.socket, source);
        let stream = UnixStream::connect(&self.address).map_err(failed)?;
        let mut reading = stream.try_clone().map_err(failed)?;
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut reading, &mut std::io::sink());
        });
        Ok(self.stream.get_or_init(|| stream))
    }

    /// `bytes` written on it, connected the first time ([`Self::connected`]).
    fn written(&self, bytes: &[u8]) -> Result<(), Error> {
        let unwritten = |source| Error::Unwritten {
            socket: self.socket.clone(),
            source,
        };
        let mut stream = self.connected()?;
        stream.write_all(bytes).map_err(unwritten)
    }
}

impl Drop for Line {
    /// Its connection shut down, both ways, where it was made: the reader's
    /// copy of it ends, and QEMU's end hears the line's end at once rather
    /// than when the reader would let go of it, which is never while QEMU
    /// runs.
    fn drop(&mut self) {
        if let Some(stream) = self.stream.get() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The error of a line at `socket` that could not be connected to:
/// [`Error::Ended`] where it was refused, as a line's socket listens from
/// before QEMU starts until it ends; [`Error::Unopened`] otherwise.
fn unconnected(socket: &Path, source: std::io::Error) -> Error {
    let socket = socket.to_owned();
    if source.kind() == std::io::ErrorKind::ConnectionRefused {
        Error::Ended { socket, source }
    } else {
        Error::Unopened { socket, source }
    }
}

/// What a machine is launched with, found before anything is started.
#[derive(Debug)]
struct Prepared {
    directory: Directory,
    serial: PathBuf,
    typed: Option<Line>,
    asked: Option<Line>,
    monitor: PathBuf,
}

/// [`Prepared`], of `described`: its directory first, which every socket
/// of it is named in.
fn prepared(described: &Machine) -> Result<Prepared, Error> {
    let directory = Directory::open(&described.directory).map_err(|source| Error::Directory {
        directory: described.directory.clone(),
        source,
    })?;
    described.arguments()?;
    let (serial, typed) = match &described.serial {
        Serial::Socket {
            socket,
            log,
            listens: true,
        } => (log.clone(), Some(Line::of(&directory, socket)?)),
        Serial::Socket { log, .. } | Serial::Logged { log } => (log.clone(), None),
    };
    let asked = described
        .port(TESTD_PORT)
        .map(|port| Line::of(&directory, &port.socket))
        .transpose()?;
    let monitor = directory.address(&described.monitor)?;
    Ok(Prepared {
        directory,
        serial,
        typed,
        asked,
        monitor,
    })
}

/// A machine's TPM running: `swtpm`, and its state, which lives as
/// [`Life`] says.
#[derive(Debug)]
struct Emulator {
    /// `swtpm`, none once it was stopped.
    process: Option<Child>,
    tpm: Tpm,
    life: Life,
}

impl Emulator {
    /// Stopped -- or found ended already, as QEMU let go of it -- and, a
    /// fresh TPM, its state taken away. Done once: asked again, it leaves
    /// alone what the next machine of the same TPM made there meanwhile.
    fn stopped(&mut self) {
        if let Some(mut process) = self.process.take() {
            stopped(&mut process);
            if self.life == Life::Fresh {
                let _ = self.tpm.removed();
            }
        }
    }
}

impl Drop for Emulator {
    /// [`Emulator::stopped`], however the machine's start or run ended.
    fn drop(&mut self) {
        self.stopped();
    }
}

/// A machine launched, and stopped when this is dropped -- QEMU, then its
/// TPM: a machine left running holds its memory until somebody notices.
#[derive(Debug)]
pub struct Launched {
    /// QEMU, held by its pidfd, asked whether it ended by whoever holds the
    /// machine.
    hypervisor: Mutex<Hypervisor>,
    /// Its pidfd once more, which a wait blocks on while the hypervisor is
    /// asked elsewhere: ready to read once QEMU ended.
    process: OwnedFd,
    pid: u32,
    tpm: Mutex<Option<Emulator>>,
    /// The directory QEMU was started in, held open while the machine is:
    /// every socket below it is reached through its descriptor, the
    /// addresses of its lines and of QMP among them.
    _directory: Directory,
    serial: PathBuf,
    log: PathBuf,
    monitor: PathBuf,
    typed: Option<Line>,
    asked: Option<Line>,
}

/// `described` launched, QEMU saying what it says to `log` and started with
/// `environment`, every wait for a program bounded by `patience`: the
/// firmware's table of a bench written, its TPM -- living as [`Life::of`]
/// says -- manufactured and emulated, then QEMU started
/// ([`Machine::started`]). Its firmware's variables are the caller's to
/// have written.
///
/// # Errors
///
/// It cannot be told to QEMU, its directory not opened, a socket this
/// process reaches has no address -- all before anything is started -- a
/// file it starts with cannot be made, or its TPM or QEMU not started.
pub fn launch(
    described: &Machine,
    environment: impl IntoIterator<Item = (OsString, OsString)>,
    log: &Path,
    patience: &dyn Patience,
) -> Result<Launched, Error> {
    let prepared = prepared(described)?;
    if let Identity::Bench { table } = &described.identity {
        std::fs::write(table, machine::bench_table()).map_err(unmade(table))?;
    }
    let errors = File::create(log).map_err(unmade(log))?;
    let tpm = described
        .tpm
        .as_ref()
        .map(|tpm| emulated(tpm, Life::of(described), patience))
        .transpose()?;
    let hypervisor = described.started(environment, &errors)?;
    Launched::assembled(hypervisor, prepared, log, tpm)
}

/// The error of a `file` that cannot be made.
fn unmade(file: &Path) -> impl FnOnce(std::io::Error) -> Error {
    let file = file.to_owned();
    |source| Error::Unmade { file, source }
}

/// The error of a `program` that could not be started.
fn unstarted(program: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::Unstarted { program, source }
}

/// The error of a serial line's `log` that cannot be read.
fn unread(log: &Path) -> impl FnOnce(std::io::Error) -> Error {
    let log = log.to_owned();
    |source| Error::Unread { log, source }
}

/// The error of a watch whose wait on the serial log at `log` could not go
/// on: [`Error::Unread`] where the log could not be read, [`Error::Untold`]
/// where one of the descriptors the watch was told to listen to could not.
fn unwatched(log: &Path) -> impl FnOnce(Unwatched) -> Error {
    let log = log.to_owned();
    |unwatched| match unwatched {
        Unwatched::Log(source) => Error::Unread { log, source },
        told @ Unwatched::Told { .. } => Error::Untold(told),
    }
}

/// `tpm` manufactured as a PC's TPM is ([`crate::tpm`]) by its directory's
/// manufacturer, within `patience`: [`Life::Fresh`], whatever an earlier
/// start left taken away first and made anew; [`Life::Kept`], made where
/// none was made before and kept where one was. `swtpm_setup` is started in
/// its directory with nothing of this process's environment but what
/// [`MANUFACTURING_ENVIRONMENT`] says, and what it says goes to the TPM's
/// log -- a log of its own for a fresh TPM, added to for a kept one.
///
/// A state it made, it takes away where it fails: a TPM half made is
/// kept by none, and the next start manufactures it whole.
///
/// # Errors
///
/// Its state or log cannot be made, `swtpm_setup` not started, or it
/// failed or did not end within `patience`: with what it said last.
pub fn manufactured(tpm: &Tpm, life: Life, patience: &dyn Patience) -> Result<(), Error> {
    if life == Life::Fresh {
        tpm.removed().map_err(unmade(&tpm.state()))?;
    }
    let made = !tpm.state().exists();
    let manufacture = manufacture(tpm, life, patience);
    if manufacture.is_err() && made {
        let _ = tpm.removed();
    }
    manufacture
}

/// [`manufactured`]'s state and log readied and `swtpm_setup` run.
#[expect(
    clippy::disallowed_methods,
    reason = "§15.9: the machine's TPM, manufactured by the one launch of a machine"
)]
fn manufacture(tpm: &Tpm, life: Life, patience: &dyn Patience) -> Result<(), Error> {
    tpm.readied().map_err(unmade(&tpm.state()))?;
    let log = match life {
        Life::Fresh => File::create(tpm.log()),
        Life::Kept => logged(tpm),
    }
    .map_err(unmade(&tpm.log()))?;
    let mut setup = Command::new(SWTPM_SETUP)
        .args(tpm.manufacture())
        .current_dir(tpm.directory())
        .env_clear()
        .envs(MANUFACTURING_ENVIRONMENT)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .map_err(unstarted(SWTPM_SETUP))?;
    let ended = descriptor(&setup).and_then(|process| ended(&process, setup.id(), patience));
    if !matches!(ended, Ok(Ok(()))) {
        stopped(&mut setup);
    }
    if let Err(spent) = ended.map_err(Error::Unwaited)? {
        return Err(Error::Unended {
            state: tpm.state(),
            log: tpm.log(),
            spent,
        });
    }
    let status = setup.wait().map_err(Error::Unwaited)?;
    if !status.success() {
        return Err(Error::Unmanufactured {
            state: tpm.state(),
            status,
            said: said_last(&read(&tpm.log()), "it said"),
        });
    }
    Ok(())
}

/// Its log, open to be added to.
fn logged(tpm: &Tpm) -> Result<File, std::io::Error> {
    File::options().create(true).append(true).open(tpm.log())
}

/// `tpm`, living as `life` says, [`manufactured`] within `patience`, and
/// `swtpm` started on the socket bound for it -- handed as its standard
/// input, so that QEMU can connect the moment it starts -- with nothing of
/// this process's environment, saying what it says to its log after what
/// its manufacture said.
///
/// A fresh TPM that could not be started is taken away as it would have
/// been with its machine: nothing a failed start made is left for the next.
///
/// # Errors
///
/// As [`manufactured`]; or its socket cannot be bound, or `swtpm` not
/// started.
fn emulated(tpm: &Tpm, life: Life, patience: &dyn Patience) -> Result<Emulator, Error> {
    manufactured(tpm, life, patience)?;
    match emulator(tpm) {
        Ok(process) => Ok(Emulator {
            process: Some(process),
            tpm: tpm.clone(),
            life,
        }),
        Err(error) => {
            if life == Life::Fresh {
                let _ = tpm.removed();
            }
            Err(error)
        }
    }
}

/// `swtpm` started on `tpm`, manufactured: its socket bound and handed to
/// it, what it says added to its log.
#[expect(
    clippy::disallowed_methods,
    reason = "§15.9: the machine's TPM, emulated by the one launch of a machine"
)]
fn emulator(tpm: &Tpm) -> Result<Child, Error> {
    let listening = tpm.listening().map_err(unmade(&tpm.socket()))?;
    let log = logged(tpm).map_err(unmade(&tpm.log()))?;
    Command::new(SWTPM)
        .args(tpm.emulator())
        .current_dir(tpm.directory())
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(listening)))
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .map_err(unstarted(SWTPM))
}

/// `program` killed, and waited for: gone, whatever it was doing.
fn stopped(program: &mut Child) {
    let _ = program.kill();
    let _ = program.wait();
}

/// A descriptor of the process of `program`, ready to read once it ended.
fn descriptor(program: &Child) -> Result<OwnedFd, std::io::Error> {
    let pid = Pid::from_child(program.id()).ok_or(Errno::SRCH)?;
    Ok(pidfd_open(pid, PidfdFlags::empty())?)
}

/// Whether the process `pid`, heard on its descriptor `process`, ended
/// within `patience` -- reaped already or not: how the patience was spent
/// where it did not.
fn ended(
    process: &OwnedFd,
    pid: u32,
    patience: &dyn Patience,
) -> Result<Result<(), Spent>, std::io::Error> {
    let waiting = patience.begun(pid);
    loop {
        let rest = match waiting.rest() {
            Ok(rest) => rest,
            Err(spent) => return Ok(Err(spent)),
        };
        if pidfd_ended_by(process, Instant::now() + rest)? {
            return Ok(Ok(()));
        }
    }
}

impl Launched {
    /// The machine `described` whose QEMU is `hypervisor` -- for tests, a
    /// process of their own standing for QEMU, held as QEMU is
    /// ([`Hypervisor::adopted`]) -- saying what it says to `log`, as
    /// [`launch`] returns it, without a TPM of its own to stop. Nothing is
    /// started: product code launches a machine by [`launch`].
    ///
    /// # Errors
    ///
    /// As [`launch`] before it starts anything, or QEMU's pidfd cannot be
    /// held twice.
    pub fn adopted(hypervisor: Hypervisor, described: &Machine, log: &Path) -> Result<Self, Error> {
        Self::assembled(hypervisor, prepared(described)?, log, None)
    }

    /// The machine `hypervisor` runs, as `prepared`, on `tpm`.
    fn assembled(
        hypervisor: Hypervisor,
        prepared: Prepared,
        log: &Path,
        tpm: Option<Emulator>,
    ) -> Result<Self, Error> {
        let process = hypervisor
            .as_fd()
            .try_clone_to_owned()
            .map_err(Error::Unheld)?;
        Ok(Self {
            pid: hypervisor.pid(),
            hypervisor: Mutex::new(hypervisor),
            process,
            tpm: Mutex::new(tpm),
            _directory: prepared.directory,
            serial: prepared.serial,
            log: log.to_owned(),
            monitor: prepared.monitor,
            typed: prepared.typed,
            asked: prepared.asked,
        })
    }

    /// QEMU's process ID.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The address QMP is spoken on ([`crate::monitor`]), through the
    /// directory's descriptor: good while this is held.
    #[must_use]
    pub fn monitor(&self) -> &Path {
        &self.monitor
    }

    /// The file its serial line is kept in.
    #[must_use]
    pub fn serial(&self) -> &Path {
        &self.serial
    }

    /// The file QEMU says what it says in.
    #[must_use]
    pub fn log(&self) -> &Path {
        &self.log
    }

    /// Everything it has said on its serial line so far, as text: lossy
    /// rather than strict, as one byte a driver wrote that is not UTF-8
    /// would otherwise take everything with it.
    #[must_use]
    pub fn said(&self) -> String {
        read(&self.serial)
    }

    /// Everything QEMU has said.
    #[must_use]
    pub fn qemu_said(&self) -> String {
        read(&self.log)
    }

    /// Its hypervisor, held while it is asked.
    fn hypervisor(&self) -> MutexGuard<'_, Hypervisor> {
        self.hypervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether QEMU has ended: its status, reaped the first time it is
    /// seen ended; none while it runs. Once it has, its TPM is stopped, so
    /// that the next machine of the same TPM finds its state let go.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `waitid(2)`.
    pub fn ended(&self) -> Result<Option<ChildStatus>, Error> {
        let status = self
            .hypervisor()
            .ended()
            .map_err(std::io::Error::from)
            .map_err(Error::Unwaited)?;
        if status.is_some()
            && let Some(tpm) = self
                .tpm
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_mut()
        {
            tpm.stopped();
        }
        Ok(status)
    }

    /// Its serial line's log, followed from now ([`Log::followed`]): what a
    /// watch reads, made before its first look.
    ///
    /// # Errors
    ///
    /// It cannot be followed.
    pub fn followed(&self) -> Result<Log, Error> {
        Log::followed(&self.serial).map_err(unread(&self.serial))
    }

    /// Watch what it says, read by `log` ([`Self::followed`]), until `look`
    /// finds what it looks for, QEMU ends, the machine halts or `patience`
    /// is spent -- asked in that order. `look` is given the log and what
    /// woke the watch -- none at the first look -- at the first look and at
    /// each wake: each write to the log, QEMU's end, a word of one of
    /// `told` ([`Log::until`]), and the moment `look` last said it is to
    /// look again by; it may act on the machine meanwhile -- answer what it
    /// asked, tell its hypervisor -- and looks past what changes nothing it
    /// looks for. Whether QEMU ended is asked before what it said is read,
    /// so that a machine whose QEMU ended has had its say.
    ///
    /// # Errors
    ///
    /// What `look` returned; or QEMU's end could not be asked, the log read
    /// ([`Error::Unread`]) or one of `told` read ([`Error::Untold`]).
    pub fn watch<B, E: From<Error>>(
        &self,
        log: &mut Log,
        patience: &dyn Patience,
        told: &[BorrowedFd<'_>],
        mut look: impl FnMut(&Log, Option<Ending>) -> Result<Look<B>, E>,
    ) -> Result<Result<B, Unsaid>, E> {
        let waiting = patience.begun(self.pid);
        let mut woken = None;
        loop {
            let ended = self.ended()?;
            log.read().map_err(unread(log.path()))?;
            let due = match look(log, woken)? {
                ControlFlow::Break(found) => return Ok(Ok(found)),
                ControlFlow::Continue(due) => due,
            };
            if let Some(status) = ended {
                return Ok(Err(Unsaid::Ended(status)));
            }
            if log.halted() {
                return Ok(Err(Unsaid::Halted));
            }
            let rest = match waiting.rest() {
                Ok(rest) => rest,
                Err(spent) => return Ok(Err(Unsaid::Spent(spent))),
            };
            let by = Instant::now() + rest;
            let by = due.map_or(by, |due| due.min(by));
            woken = Some(
                log.until(&self.process, told, by)
                    .map_err(unwatched(log.path()))?,
            );
        }
    }

    /// Stopped where it still runs -- QEMU killed and reaped, then its
    /// TPM, which no machine runs on without -- as when this is dropped,
    /// or a test cuts it short. Once done, done again is nothing.
    pub fn stopped(&self) {
        self.hypervisor().stopped();
        if let Some(tpm) = self
            .tpm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            tpm.stopped();
        }
    }

    /// Its serial line, where QEMU listens on it for what is typed at the
    /// machine: connected the first time, and read from then on and thrown
    /// away -- the log has it -- so that the machine never waits for room
    /// on it.
    ///
    /// # Errors
    ///
    /// It has no such line, or QEMU ended ([`Error::Ended`]).
    pub fn typed(&self) -> Result<&UnixStream, Error> {
        self.typed.as_ref().ok_or(Error::Untyped)?.connected()
    }

    /// `text` typed at the machine on its serial line ([`Self::typed`]).
    ///
    /// # Errors
    ///
    /// As [`Self::typed`], or the line cannot be written to.
    pub fn type_at(&self, text: &str) -> Result<(), Error> {
        self.typed
            .as_ref()
            .ok_or(Error::Untyped)?
            .written(text.as_bytes())
    }

    /// The line to its daemon (docs/boot/testd.md, "Asked on its line"),
    /// connected the first time, as [`Self::typed`] is, and kept for its
    /// life: the daemon reads nothing from a port with nobody on the other
    /// end, and waits to say a line while nobody reads it.
    ///
    /// # Errors
    ///
    /// It has no line to its daemon, or QEMU ended ([`Error::Ended`]).
    pub fn asked(&self) -> Result<&UnixStream, Error> {
        self.asked.as_ref().ok_or(Error::Undaemoned)?.connected()
    }

    /// Say `line` to its daemon, on the line to it ([`Self::asked`]).
    ///
    /// # Errors
    ///
    /// As [`Self::asked`], or the line cannot be written to.
    pub fn tell(&self, line: &str) -> Result<(), Error> {
        self.asked
            .as_ref()
            .ok_or(Error::Undaemoned)?
            .written(format!("{line}\n").as_bytes())
    }
}

impl Drop for Launched {
    /// [`Launched::stopped`]: no machine runs on once its holder is gone.
    fn drop(&mut self) {
        self.stopped();
    }
}

/// What the file at `path` holds so far, as text, lossy: nothing where it
/// is not there yet.
fn read(path: &Path) -> String {
    String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).into_owned()
}

/// What was said up to the end of its last whole line: what a reader
/// judges, the line still being written left for the next look. A line
/// reaches the serial log in more than one write, and a marker found in the
/// first is a line read before its end: the summary of 72 claims answered
/// was once read as `TESTD summary 7`, and as no claim answered at all.
#[must_use]
pub fn whole_lines(said: &str) -> &str {
    &said[..said.rfind('\n').map_or(0, |end| end + 1)]
}

/// The last lines of something said, under a label, for an error: nothing
/// where nothing but blank lines was said.
#[must_use]
pub fn said_last(said: &str, label: &str) -> String {
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    format!(
        "\n{label}:\n  {}",
        lines[lines.len().saturating_sub(QUOTED)..].join("\n  ")
    )
}

#[cfg(test)]
mod tests;
