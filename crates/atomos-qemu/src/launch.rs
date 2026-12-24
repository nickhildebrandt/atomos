// SPDX-License-Identifier: Apache-2.0

//! A described machine started, with its TPM: the one place in the product
//! that starts QEMU, `swtpm` and `swtpm_setup` (CONTRIBUTING §15.9), for
//! `atomos test` and the acceptance tests' harness alike.
//!
//! [`launch`] takes a [`Machine`] as [`crate::machine`] describes it and
//! starts it: its TPM first, manufactured as a PC's ([`crate::tpm`]) and
//! emulated on a socket bound for it, then QEMU, told what
//! [`Machine::arguments`] says, by the absolute paths Debian installs them
//! at and never along `PATH`. What is needed of the machine before anything
//! starts -- its arguments, its directory, the address of every socket this
//! process reaches -- is found first, so that a machine that cannot be
//! started leaves no program running.
//!
//! ## What a machine is started with
//!
//! - **Its TPM lives as long as the disk it starts from** ([`Life`]): a
//!   machine whose disk is thrown away -- every machine of `atomos test`,
//!   whose image is never written to -- starts on a TPM manufactured anew,
//!   taken away with the machine; one whose disk is kept starts on the TPM
//!   it had, manufactured the first time. One rule for both callers, read
//!   from the description: a TPM is never fresher or older than its disk.
//! - **Nothing of the caller's environment**: QEMU and `swtpm` are started
//!   with their environment cleared -- QEMU told only where its files of a
//!   moment go, the machine's directory, which only the user running it can
//!   open, rather than a `/tmp` every user shares -- and `swtpm_setup` with
//!   [`MANUFACTURING_ENVIRONMENT`] alone.
//! - **What QEMU says goes to the machine's own log**, a file the caller
//!   names in the machine's directory, never to the caller's standard
//!   error: where several machines run at once, a refusal is found beside
//!   the machine it refused.
//!
//! ## Waited for by the caller's measure
//!
//! Every wait -- a TPM's manufacture, QEMU opening a line, a machine's end,
//! what it says -- is bounded by a [`Patience`] the caller gives: by the
//! clock ([`Wall`]), or, where the caller has one, a category of the waited
//! program's own processor time, which a host under load does not use up.
//! Both callers wait one way. How each is heard:
//!
//! - a program's end -- `swtpm_setup`'s, or QEMU's in [`Launched::finished`]
//!   -- on a descriptor of its process (`pidfd_open(2)`);
//! - what the machine says, and QEMU's end meanwhile, by [`Launched::watch`]
//!   looking again every 200 ms: a poll, a debt of `ci/polls.tsv` until the
//!   serial line is read as QEMU writes it;
//! - a line QEMU does not listen on yet, by that watch too, tried again at
//!   each look: QEMU listens on its lines a moment after it starts.
//!
//! ## What it said, in whole lines
//!
//! A line reaches the serial log in more than one write, and a marker
//! found in the first is a line read before its end: the summary of 72
//! claims answered was once read as `TESTD summary 7`, and as no claim
//! answered at all. [`whole_lines`] is what a reader judges; and a machine
//! that halted -- [`HALTED`], its kernel's last line, on a line of its own
//! -- says nothing more while QEMU goes on running it, so a watch ends there
//! as at QEMU's end ([`Launched::watch`]).

use std::convert::Infallible;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::directory::{Directory, Unaddressed};
use crate::machine::{self, Identity, Machine, QEMU, Serial, TESTD_PORT, Written};
use crate::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said and QEMU, not asked to end, goes on running it.
pub const HALTED: &str = "reboot: System halted";

/// How long a watch lets pass before it reads the serial log again.
const LOOK: Duration = Duration::from_millis(200);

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

/// How long a wait for a program launch started is given: the caller's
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

/// Why a machine could not be started, or a line to it not used.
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
    /// A file a machine starts with -- its log, its firmware's table, its
    /// TPM's state -- cannot be made.
    #[error("{} cannot be made", .file.display())]
    Unmade {
        /// The file.
        file: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A program could not be started.
    #[error("{program} cannot be started")]
    Unstarted {
        /// The program, by its absolute path.
        program: &'static str,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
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
    /// QEMU did not listen on a line of the machine's within its
    /// patience.
    #[error("QEMU did not listen on {} within its patience", .socket.display())]
    Unopened {
        /// The line's socket.
        socket: PathBuf,
        /// How its last connection was refused.
        #[source]
        source: std::io::Error,
    },
    /// QEMU ended: a line of the machine's is listened on no more, or was
    /// never.
    #[error("QEMU has ended, and nothing listens on {}", .socket.display())]
    Ended {
        /// The line's socket.
        socket: PathBuf,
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
    /// A program's end could not be waited for.
    #[error("the end of a program could not be waited for")]
    Unwaited(#[source] std::io::Error),
}

/// What a watch of a machine came to ([`Launched::watch`]): everything it
/// said, and what ended the watch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Watched {
    /// What it said was enough.
    Enough(String),
    /// The patience was over first.
    Waited(String),
    /// QEMU ended, with this status.
    Ended {
        /// QEMU's status.
        status: ExitStatus,
        /// Everything the machine said.
        said: String,
    },
    /// It halted ([`HALTED`]): it says nothing more.
    Halted(String),
}

/// A line to a machine: a socket QEMU listens on below the directory it is
/// started in, connected the first time it is used and kept for the
/// machine's life -- a client that comes and goes leaves QEMU's line
/// refusing what the machine says after it.
#[derive(Debug)]
struct Line {
    /// Its socket, as the description names it.
    socket: PathBuf,
    /// Its address through the directory's descriptor.
    address: PathBuf,
    /// The connection, once made.
    stream: OnceLock<UnixStream>,
}

impl Line {
    /// The line at `socket`, addressed through `directory`: a socket an
    /// earlier machine left there taken away, for QEMU to bind its own.
    fn of(directory: &Directory, socket: &Path) -> Result<Self, Error> {
        Ok(Self {
            socket: socket.to_owned(),
            address: addressed(directory, socket)?,
            stream: OnceLock::new(),
        })
    }
}

/// The address of `socket` through `directory`, a socket an earlier machine
/// left there taken away.
fn addressed(directory: &Directory, socket: &Path) -> Result<PathBuf, Error> {
    let address = directory.address(socket)?;
    let _ = std::fs::remove_file(socket);
    Ok(address)
}

/// What a machine is started with, found before anything is started.
#[derive(Debug)]
struct Prepared {
    arguments: Vec<String>,
    directory: Directory,
    serial: PathBuf,
    typed: Option<Line>,
    asked: Option<Line>,
    monitor: PathBuf,
}

/// [`Prepared`], of `described`.
fn prepared(described: &Machine) -> Result<Prepared, Error> {
    let arguments = described.arguments()?;
    let directory = Directory::open(&described.directory).map_err(|source| Error::Directory {
        directory: described.directory.clone(),
        source,
    })?;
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
    let monitor = addressed(&directory, &described.monitor)?;
    Ok(Prepared {
        arguments,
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

/// A machine started, and stopped when this is dropped -- QEMU, then its
/// TPM: a machine left running holds its memory until somebody notices.
#[derive(Debug)]
pub struct Launched {
    /// QEMU, asked whether it ended by whoever holds the machine.
    guest: Mutex<Child>,
    pid: u32,
    /// A descriptor of QEMU's process, ready to read once it ended.
    process: OwnedFd,
    tpm: Option<Emulator>,
    /// The directory QEMU was started in, held open: every socket below it
    /// is reached through it.
    directory: Directory,
    serial: PathBuf,
    log: PathBuf,
    monitor: PathBuf,
    typed: Option<Line>,
    asked: Option<Line>,
}

/// `described` started, QEMU saying what it says to `log`, a file in its
/// directory: the firmware's table of a bench written, its TPM -- living as
/// [`Life::of`] says -- manufactured and emulated, then QEMU started in the
/// description's directory. Every wait for a program bounded by
/// `patience`. Its firmware's variables are the caller's to have written.
///
/// # Errors
///
/// It cannot be told to QEMU, its directory not opened, a socket this
/// process reaches has no address, or a file it starts with cannot be made
/// -- all before anything is started -- or its TPM or QEMU could not be
/// started.
pub fn launch(described: &Machine, log: &Path, patience: &dyn Patience) -> Result<Launched, Error> {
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
    let guest = qemu(described, &prepared.arguments, errors)
        .spawn()
        .map_err(unstarted(QEMU))?;
    let mut launched = Launched::assembled(guest, prepared, log)?;
    launched.tpm = tpm;
    Ok(launched)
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

/// The error of a line at `socket` that cannot be written to.
fn unwritten(socket: &Path) -> impl FnOnce(std::io::Error) -> Error {
    let socket = socket.to_owned();
    |source| Error::Unwritten { socket, source }
}

/// QEMU as `described` is started, told `arguments`: in its directory,
/// which every socket it is told is named in, with nothing of this
/// process's environment but where its files of a moment go -- that
/// directory -- nothing on its standard input or output, and what it says
/// on its standard error going to `errors`.
#[expect(
    clippy::disallowed_methods,
    reason = "§15.9: the machine of atomos test and of the acceptance tests, QEMU started by the one file that starts it"
)]
fn qemu(described: &Machine, arguments: &[String], errors: File) -> Command {
    let mut qemu = Command::new(QEMU);
    qemu.args(arguments)
        .current_dir(&described.directory)
        .env_clear()
        .env("TMPDIR", &described.directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(errors);
    qemu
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
    reason = "§15.9: the machine's TPM, manufactured by the one file that starts the machine's programs"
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
/// # Errors
///
/// As [`manufactured`]; or its socket cannot be bound, or `swtpm` not
/// started.
#[expect(
    clippy::disallowed_methods,
    reason = "§15.9: the machine's TPM, emulated by the one file that starts the machine's programs"
)]
fn emulated(tpm: &Tpm, life: Life, patience: &dyn Patience) -> Result<Emulator, Error> {
    manufactured(tpm, life, patience)?;
    let listening = tpm.listening().map_err(unmade(&tpm.socket()))?;
    let log = logged(tpm).map_err(unmade(&tpm.log()))?;
    let process = Command::new(SWTPM)
        .args(tpm.emulator())
        .current_dir(tpm.directory())
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(listening)))
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .map_err(unstarted(SWTPM))?;
    Ok(Emulator {
        process: Some(process),
        tpm: tpm.clone(),
        life,
    })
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
            Ok(rest) => Timespec::from(rest),
            Err(spent) => return Ok(Err(spent)),
        };
        // A signal handled meanwhile is no answer: the wait goes on.
        let polled = poll(&mut [PollFd::new(process, PollFlags::IN)], Some(&rest));
        if polled != Err(Errno::INTR) && polled? > 0 {
            return Ok(Ok(()));
        }
    }
}

impl Launched {
    /// For tests alone, which stand a process of their own in for QEMU: the
    /// machine `described` whose QEMU is `guest`, a process started
    /// already, saying what it says to `log`, as [`launch`] returns it,
    /// without a TPM of its own to stop. Product code starts a machine by
    /// [`launch`] and never builds one by this. Nothing is started; as
    /// before a launch, a socket of its lines or monitor left below its
    /// directory is taken away, so `guest` is never a QEMU already
    /// listening on them.
    ///
    /// # Errors
    ///
    /// As [`launch`] before it starts anything.
    pub fn of(guest: Child, described: &Machine, log: &Path) -> Result<Self, Error> {
        Self::assembled(guest, prepared(described)?, log)
    }

    /// The machine `guest` runs, as `prepared`.
    fn assembled(guest: Child, prepared: Prepared, log: &Path) -> Result<Self, Error> {
        let process = match descriptor(&guest) {
            Ok(process) => process,
            Err(error) => {
                let mut guest = guest;
                stopped(&mut guest);
                return Err(Error::Unwaited(error));
            }
        };
        Ok(Self {
            pid: guest.id(),
            guest: Mutex::new(guest),
            process,
            tpm: None,
            directory: prepared.directory,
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

    /// The directory QEMU was started in, held open.
    #[must_use]
    pub fn directory(&self) -> &Directory {
        &self.directory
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

    /// Whether QEMU has ended: its status, none while it runs.
    #[must_use]
    pub fn ended(&self) -> Option<ExitStatus> {
        self.guest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_wait()
            .ok()
            .flatten()
    }

    /// QEMU's end waited for within `patience`, and its TPM stopped once
    /// it ended, so that the next machine of the same TPM finds its state
    /// let go: QEMU's status, none where it still runs.
    ///
    /// # Errors
    ///
    /// Where its end could not be waited for.
    pub fn finished(&mut self, patience: &dyn Patience) -> Result<Option<ExitStatus>, Error> {
        let waited = ended(&self.process, self.pid, patience);
        if waited.map_err(Error::Unwaited)?.is_err() {
            return Ok(None);
        }
        let status = self.ended();
        if status.is_some()
            && let Some(tpm) = &mut self.tpm
        {
            tpm.stopped();
        }
        Ok(status)
    }

    /// Watch what it says until `each`, given it and everything it said,
    /// says it is enough, QEMU ends, it halts or `patience` is over --
    /// asked in that order, whether QEMU ended asked before what it said is
    /// read, so that a machine whose QEMU ended has had its say. `each` may
    /// act on it meanwhile: answer what it asked, tell its hypervisor,
    /// connect a line. It looks again every 200 ms: a poll, a debt of
    /// `ci/polls.tsv` until what it waits for is heard as it happens.
    ///
    /// # Errors
    ///
    /// What `each` returned.
    pub fn watch<E>(
        &self,
        patience: &dyn Patience,
        mut each: impl FnMut(&Self, &str) -> Result<bool, E>,
    ) -> Result<Watched, E> {
        let waiting = patience.begun(self.pid());
        loop {
            let ended = self.ended();
            let said = self.said();
            if each(self, &said)? {
                return Ok(Watched::Enough(said));
            }
            if let Some(status) = ended {
                return Ok(Watched::Ended { status, said });
            }
            if halted(&said) {
                return Ok(Watched::Halted(said));
            }
            let Ok(rest) = waiting.rest() else {
                return Ok(Watched::Waited(said));
            };
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the serial log and of QEMU's end; the events would be the serial line read as QEMU writes it and QEMU's pidfd"
            )]
            std::thread::sleep(rest.min(LOOK));
        }
    }

    /// Its serial line, where QEMU listens on it for what is typed at the
    /// machine: connected the first time -- within `patience`, as QEMU
    /// listens on its lines a moment after it starts -- and read from then
    /// on, and thrown away, the log has it, so that the machine never waits
    /// for room on it.
    ///
    /// # Errors
    ///
    /// It has no such line, QEMU ended, or QEMU did not listen on it
    /// within `patience`.
    pub fn typed(&self, patience: &dyn Patience) -> Result<&UnixStream, Error> {
        let line = self.typed.as_ref().ok_or(Error::Untyped)?;
        if let Some(stream) = line.stream.get() {
            return Ok(stream);
        }
        let stream = self.connected(line, patience)?;
        let mut reading = stream.try_clone().map_err(unwritten(&line.socket))?;
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut reading, &mut std::io::sink());
        });
        Ok(line.stream.get_or_init(|| stream))
    }

    /// `text` typed at the machine on its serial line ([`Self::typed`]).
    ///
    /// # Errors
    ///
    /// As [`Self::typed`], or the line cannot be written to.
    pub fn type_at(&self, text: &str, patience: &dyn Patience) -> Result<(), Error> {
        let socket = &self.typed.as_ref().ok_or(Error::Untyped)?.socket;
        let mut line = self.typed(patience)?;
        line.write_all(text.as_bytes()).map_err(unwritten(socket))
    }

    /// Say `line` to its daemon (docs/boot/testd.md, "Asked on its line"),
    /// on the line to it, connected the first time ([`Self::asked`]).
    ///
    /// # Errors
    ///
    /// As [`Self::asked`], or the line cannot be written to.
    pub fn tell(&self, line: &str, patience: &dyn Patience) -> Result<(), Error> {
        let socket = &self.asked.as_ref().ok_or(Error::Undaemoned)?.socket;
        let mut stream = self.asked(patience)?;
        stream
            .write_all(format!("{line}\n").as_bytes())
            .map_err(unwritten(socket))
    }

    /// The line to its daemon (docs/boot/testd.md, "Asked on its line"),
    /// connected the first time, within `patience` as [`Self::typed`] is,
    /// and kept for its life: the daemon reads nothing from a port with
    /// nobody on the other end.
    ///
    /// # Errors
    ///
    /// It has no line to its daemon, QEMU ended, or QEMU did not listen on
    /// it within `patience`.
    pub fn asked(&self, patience: &dyn Patience) -> Result<&UnixStream, Error> {
        let asked = self.asked.as_ref().ok_or(Error::Undaemoned)?;
        if let Some(stream) = asked.stream.get() {
            return Ok(stream);
        }
        let stream = self.connected(asked, patience)?;
        Ok(asked.stream.get_or_init(|| stream))
    }

    /// `line` connected once QEMU listens on it, tried at each look of a
    /// [`Self::watch`] within `patience`: [`Error::Ended`] where QEMU ended
    /// first, [`Error::Unopened`] where it did not listen within it.
    fn connected(&self, line: &Line, patience: &dyn Patience) -> Result<UnixStream, Error> {
        let mut stream = None;
        let mut refused = None;
        let Ok(watched) = self.watch(patience, |_, _| {
            match UnixStream::connect(&line.address) {
                Ok(connected) => stream = Some(connected),
                Err(error) => refused = Some(error),
            }
            Ok::<_, Infallible>(stream.is_some())
        });
        if let Some(stream) = stream {
            return Ok(stream);
        }
        let socket = line.socket.clone();
        match (watched, refused) {
            (Watched::Ended { .. }, _) | (_, None) => Err(Error::Ended { socket }),
            (_, Some(source)) => Err(Error::Unopened { socket, source }),
        }
    }
}

impl Drop for Launched {
    /// The machine stopped, then its TPM: no machine runs on without it.
    fn drop(&mut self) {
        stopped(self.guest.get_mut().unwrap_or_else(PoisonError::into_inner));
        if let Some(tpm) = &mut self.tpm {
            tpm.stopped();
        }
    }
}

/// What the file at `path` holds so far, as text, lossy: nothing where it
/// is not there yet.
fn read(path: &Path) -> String {
    String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).into_owned()
}

/// What was said up to the end of its last whole line: what a reader
/// judges, the line still being written left for the next look (the
/// module's words).
#[must_use]
pub fn whole_lines(said: &str) -> &str {
    &said[..said.rfind('\n').map_or(0, |end| end + 1)]
}

/// Whether a machine that said `said` halted: [`HALTED`] in a whole line.
#[must_use]
pub fn halted(said: &str) -> bool {
    whole_lines(said).contains(HALTED)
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
mod tests {
    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{
        Emulator, Error, HALTED, Life, Overdue, Patience, Spent, Waiting, Wall, descriptor, ended,
        halted, qemu, said_last, unstarted, whole_lines,
    };
    use crate::machine::{
        Accelerator, BLOCK, Bus, Disk, Display, Format, Identity, Machine, Processor, QEMU, Reboot,
        Serial, Sound, Start, Written, mebibytes,
    };
    use crate::tpm::Tpm;

    /// A machine of `directory`, with `disks`.
    fn machine(directory: &Path, disks: Vec<Disk>) -> Machine {
        Machine {
            accelerator: Accelerator::Emulated,
            processor: Processor::Newest,
            withheld: Vec::new(),
            processors: NonZeroU32::MIN,
            memory: mebibytes(64),
            identity: Identity::Virtual,
            reboot: Reboot::Ends,
            start: Start::Held,
            clock: None,
            directory: directory.to_owned(),
            variables: directory.join("vars.fd"),
            tpm: None,
            serial: Serial::Logged {
                log: directory.join("serial.log"),
            },
            monitor: directory.join("qmp.sock"),
            disks,
            cards: Vec::new(),
            handed: Vec::new(),
            credentials: Vec::new(),
            ports: Vec::new(),
            display: Display::None,
            sound: Sound::None,
            measurement: None,
        }
    }

    /// A disk of `file`, written as `written` says.
    fn disk(file: &str, written: Written) -> Disk {
        Disk {
            file: PathBuf::from(file),
            format: Format::Qcow2,
            bus: Bus::Virtio,
            slot: None,
            serial: None,
            written,
            boot_order: None,
            block: BLOCK,
        }
    }

    /// `disk`, `order`th in its machine's boot order.
    fn booted(disk: Disk, order: u16) -> Disk {
        Disk {
            boot_order: Some(order),
            ..disk
        }
    }

    /// A patience of one look that waits for nothing, then spent.
    struct Glance;

    /// A [`Glance`] begun: whether it looked.
    struct Glancing(std::cell::Cell<bool>);

    impl Patience for Glance {
        fn begun(&self, _: u32) -> Box<dyn Waiting> {
            Box::new(Glancing(std::cell::Cell::new(false)))
        }
    }

    impl Waiting for Glancing {
        fn rest(&self) -> Result<Duration, Spent> {
            if self.0.replace(true) {
                Err(Spent(Box::new(Overdue(Duration::ZERO))))
            } else {
                Ok(Duration::ZERO)
            }
        }
    }

    #[test]
    fn a_program_s_end_is_looked_for_until_its_patience_is_spent() {
        // Requirement: every wait of a launch bounded by the caller's
        // measure, looked at again while it lasts. Technique: state
        // transition -- looked at, not ended, then spent. Oracle: how it
        // was spent, with the program still running.
        let mut program = atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs");
        let process = descriptor(&program).expect("its descriptor");
        let looked = ended(&process, program.id(), &Glance).expect("looked for");
        assert_eq!(
            looked.map_err(|spent| spent.to_string()),
            Err("0.0 s passed by the clock".to_owned())
        );
        assert_eq!(program.try_wait().expect("asked"), None, "still running");
        program.kill().expect("killed");
        program.wait().expect("waited for");
    }

    #[test]
    fn a_program_that_cannot_be_started_is_said_by_its_path() {
        // Requirement: typed errors, each naming what it is about.
        // Technique: specification check of the error made. Oracle: the
        // program's path, and the cause under it.
        let refused = unstarted(QEMU)(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(matches!(&refused, Error::Unstarted { program, .. } if *program == QEMU));
        assert_eq!(
            atomos_error::said(&refused),
            format!("{QEMU} cannot be started: entity not found")
        );
    }

    #[test]
    fn a_fresh_tpm_is_taken_away_once_and_the_next_machine_s_left_alone() {
        // Requirement: a fresh TPM lives no longer than its machine
        // (§15.9), and its machine stopped twice -- finished, then dropped
        // -- leaves the TPM the next machine of the same name made alone.
        // Technique: state transition -- stopped, made again by another,
        // stopped again. Oracle: the state, there or not.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let tpm = Tpm::named(temporary.path(), "tpm").expect("a name");
        tpm.readied().expect("readied");
        let process = atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs");
        let mut emulator = Emulator {
            process: Some(process),
            tpm: tpm.clone(),
            life: Life::Fresh,
        };
        emulator.stopped();
        assert!(!tpm.state().exists(), "taken away with its machine");
        tpm.readied().expect("the next machine's");
        drop(emulator);
        assert!(tpm.state().is_dir(), "the next machine's left alone");
    }

    #[test]
    fn a_tpm_lives_as_long_as_the_disk_its_machine_starts_from() {
        // Requirement: §15.9, a machine's TPM is as fresh as its disk; the
        // harness keeps a disk with its TPM (13.2 (a)). Technique: partition
        // of the disk it starts from -- none, thrown away, kept; first in
        // its boot order, or its first where it orders none -- and of the
        // disks after it, which decide nothing. Oracle: the rule's
        // statement.
        let at = Path::new("/run/m");
        for (disks, life) in [
            (Vec::new(), Life::Fresh),
            (vec![disk("a", Written::Discarded)], Life::Fresh),
            (vec![disk("a", Written::Kept)], Life::Kept),
            (
                vec![disk("a", Written::Discarded), disk("b", Written::Kept)],
                Life::Fresh,
            ),
            (
                vec![disk("a", Written::Kept), disk("b", Written::Discarded)],
                Life::Kept,
            ),
            (
                vec![
                    disk("a", Written::Discarded),
                    booted(disk("b", Written::Kept), 0),
                ],
                Life::Kept,
            ),
            (
                vec![
                    booted(disk("a", Written::Kept), 1),
                    booted(disk("b", Written::Discarded), 0),
                ],
                Life::Fresh,
            ),
        ] {
            assert_eq!(Life::of(&machine(at, disks.clone())), life, "{disks:?}");
        }
    }

    #[test]
    fn qemu_is_started_in_the_machine_s_directory_told_what_it_is_and_nothing_else() {
        // Requirement: §15.9 and the module's words: QEMU by its absolute
        // path, in the directory its sockets are named in, told the
        // description's arguments alone, with nothing of this process's
        // environment but where its files of a moment go. Technique:
        // specification check of the command. Oracle: those words.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let described = machine(at, vec![disk("/run/disk.qcow2", Written::Discarded)]);
        let arguments = described.arguments().expect("told");
        let log = std::fs::File::create(at.join("qemu.log")).expect("its log");
        let qemu = qemu(&described, &arguments, log);
        assert_eq!(qemu.get_program(), QEMU);
        assert_eq!(qemu.get_current_dir(), Some(at));
        let told: Vec<String> = qemu
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(told, arguments);
        let environment: Vec<_> = qemu.get_envs().collect();
        assert_eq!(
            environment,
            [(std::ffi::OsStr::new("TMPDIR"), Some(at.as_os_str()))]
        );
    }

    #[test]
    fn a_wait_by_the_clock_has_its_rest_until_its_patience_is_spent_and_says_how_long() {
        // Requirement: every wait of a launch bounded by the caller's
        // measure, and a wait over says by how much. Technique: boundary -- no patience at all, and a patience longer
        // than the test. Oracle: [`super::Waiting::rest`]'s contract.
        let spent = Wall(Duration::ZERO).begun(0).rest();
        assert_eq!(
            spent.map_err(|spent| spent.to_string()),
            Err("0.0 s passed by the clock".to_owned())
        );
        let patience = Timeout::Answer.duration();
        let long = Wall(patience).begun(0).rest();
        assert!(
            long.as_ref()
                .is_ok_and(|rest| *rest > Duration::ZERO && *rest <= patience),
            "{long:?}"
        );
    }

    #[test]
    fn a_line_still_being_written_is_not_read() {
        // The lesson of the summary of 72 claims read as `TESTD summary 7`.
        // Technique: boundary of a line's end. Oracle: the module's words.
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
    fn a_machine_halted_once_its_kernel_s_last_line_has_ended() {
        // Requirement: one halted rule for both callers, on whole lines
        // alone. Technique: partition -- the line ended, still being written, and
        // never said. Oracle: [`HALTED`] on a whole line.
        assert!(halted(&format!("[    8.7] {HALTED}\n")));
        assert!(halted(&format!("[    8.7] {HALTED}\r\nafter")));
        assert!(!halted(&format!("[    8.7] {HALTED}")));
        assert!(!halted("[    8.7] reboot: Power down\n"));
    }

    #[test]
    fn what_was_said_last_is_its_last_lines_and_nothing_when_nothing_was() {
        // Requirement: an error about a program quotes its last lines, and
        // nothing where it said nothing. Technique: boundary -- nothing,
        // only blank lines, more lines than are quoted. Oracle: the last
        // [`QUOTED`] lines, labelled.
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

    proptest! {
        #[test]
        fn whole_lines_are_the_longest_prefix_that_ends_a_line(said in "[a-z\n\r]{0,40}") {
            // Requirement: the serial line read in whole lines, a line still
            // being written left for the next look. Technique: property. Oracle: a prefix of what was said, ending
            // at a line's end or empty, with no line's end after it.
            let whole = whole_lines(&said);
            prop_assert!(said.starts_with(whole));
            prop_assert!(whole.is_empty() || whole.ends_with('\n'));
            prop_assert!(!said[whole.len()..].contains('\n'));
        }
    }
}
