// SPDX-License-Identifier: Apache-2.0

//! A described machine launched, with its TPM, and watched while it runs:
//! the one launch of a machine for `atomos test` and the acceptance tests'
//! harness alike (CONTRIBUTING §15.9), and the one wait for what it says.
//!
//! [`launch`] takes a [`Machine`] as [`crate::machine`] describes it: a
//! bench's firmware table written, its TPM manufactured as a PC's
//! ([`crate::tpm`]) and emulated on a socket bound for it, then QEMU started
//! in the machine's directory, told what [`Machine::arguments`] says. What
//! is needed of the machine before anything starts -- that it can be told
//! to QEMU, its directory, the address of every socket this process
//! reaches -- is found first, so that a machine that cannot be started
//! leaves no program running.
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
//!   caller writes whole.
//! - **What QEMU says goes to the machine's own log**, a file the caller
//!   names, never to the caller's standard error: where several machines
//!   run at once, a refusal is found beside the machine it refused.
//! - **The logs of its serial lines are made empty before QEMU starts**,
//!   as QEMU makes them empty again as it does: a reader that follows one
//!   from then on ([`Log::followed`]) is never cut under it.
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
//! It is one wait for several machines at once as well
//! ([`Launched::watch_over`]) -- a hub's for the rounds of the machines
//! beside it that it pulls -- and for one alone the same wait of one: every
//! machine in it counts. Each is waited for until its caller finds it said
//! its word; the first of those still waited for that ends or halts ends
//! the wait at once, named; and where the patience of one is spent, each
//! that has not said its word is named, with its last line ([`Unsaid`]).
//!
//! ## Waited for by the caller's measure
//!
//! Every wait -- a TPM's manufacture, what a machine says -- is bounded by
//! a [`Patience`] the caller gives: by the clock ([`Wall`]), or, where the
//! caller has one, a category of the waited program's own processor time,
//! which a host under load does not use up. A wait asks its patience how
//! long the next moment may last before each, and blocks on the kernel's
//! word for at most that long. A wait for several machines counts each
//! one's own, begun on its QEMU, of those still waited for alone: a busy
//! neighbour that has said its word never lengthens the wait for one that
//! is silent. A TPM's manufacture is run to its end by atomos's one runner
//! (`atomos_syscall_process::supervision`, decision 0200), held to the same
//! patience; QEMU and `swtpm` are started by the runner's command and run
//! beside their caller until the machine stops.
//!
//! ## A line to the machine
//!
//! Its serial line where QEMU listens on it for what is typed, and the line
//! to its daemon, are connected the first time each is used and kept for
//! the machine's life. A line is used once the machine has said that it
//! asks -- a prompt, a daemon that listens -- so QEMU listens on it by
//! then, from before the machine ran; a connection it refuses is a QEMU
//! that has ended ([`Error::Ended`]), never one that is still to listen.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{PidfdFlags, pidfd_of_child};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::supervision::{Clock, Environment, Program, Streams, Waited};

use crate::directory::{Directory, Unaddressed};
use crate::machine::{self, Identity, Machine, Port, QEMU, Serial, TESTD_PORT, Written};
use crate::serial::{Ending, Log};
use crate::tpm::{MANUFACTURING_ENVIRONMENT, SWTPM, SWTPM_SETUP, Tpm};

/// How many of the last lines of what a program said an error quotes.
const QUOTED: usize = 15;

/// The longest one moment of a wait blocks before it asks its patience
/// again, where its patience is longer than the clock reaches -- a day.
const MOMENT: Duration = Duration::from_hours(24);

/// What a launch writes to a TPM's log after each run of `swtpm_setup`,
/// before the seconds it took: the one time of a machine's TPM manufacture
/// a test reads, measured where it runs, once (measurement 0349).
pub const MANUFACTURING_TOOK: &str = "atomos-qemu: swtpm_setup took";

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
    /// writes to the disk it starts from is kept, recorded beside it or
    /// not -- the disk first in its boot order, or its first where it
    /// orders none; [`Life::Fresh`] otherwise.
    #[must_use]
    pub fn of(machine: &Machine) -> Self {
        let started = machine
            .disks
            .iter()
            .min_by_key(|disk| disk.boot_order.unwrap_or(u16::MAX));
        match started.map(|disk| &disk.written) {
            Some(Written::Kept | Written::Recorded { .. }) => Self::Kept,
            Some(Written::Discarded) | None => Self::Fresh,
        }
    }
}

/// Whether a machine's TPM keeps every command it is given and its answer
/// ([`Tpm::recording`]): a test's machine alone, which asks what the
/// machine gave its TPM -- never a product's, whose machine's every command
/// is no product's to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commands {
    /// Kept, in [`Tpm::commands`].
    Recorded,
    /// Not kept.
    Unrecorded,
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
    fn rest(&mut self) -> Result<Duration, Spent>;

    /// The patience itself, as a person is told it: the bound a program
    /// waited for by the one runner is said to have run past.
    fn within(&self) -> Duration;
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
            at: Instant::now().checked_add(self.0),
            patience: self.0,
        })
    }
}

/// A [`Wall`] begun: none where its patience is longer than the clock
/// reaches, which no clock's moment spends.
#[derive(Debug)]
struct Deadline {
    at: Option<Instant>,
    patience: Duration,
}

impl Waiting for Deadline {
    fn rest(&mut self) -> Result<Duration, Spent> {
        let Some(at) = self.at else {
            return Ok(MOMENT);
        };
        at.checked_duration_since(Instant::now())
            .filter(|rest| !rest.is_zero())
            .ok_or_else(|| Spent(Box::new(Overdue(self.patience))))
    }

    fn within(&self) -> Duration {
        self.patience
    }
}

/// A launch's wait as the one runner holds a program to it
/// ([`Clock`]): the rest its patience gives before each
/// moment, and how the patience was spent once it was -- one bound, the
/// caller's, whatever its measure.
struct Held {
    waiting: Box<dyn Waiting>,
    /// How the patience was spent, once the runner was told it was.
    spent: Option<Spent>,
}

impl Clock for Held {
    fn rest(&mut self) -> Option<Duration> {
        match self.waiting.rest() {
            Ok(rest) => Some(rest),
            Err(spent) => {
                self.spent = Some(spent);
                None
            }
        }
    }

    fn within(&self) -> Duration {
        self.waiting.within()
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
    /// A file a machine starts with -- QEMU's log, a serial line's, its
    /// firmware's table, its TPM's state or log -- cannot be made.
    #[error("{} cannot be made", .file.display())]
    Unmade {
        /// The file.
        file: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A program of the machine's could not be started.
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
        status: ExitStatus,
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
        /// How the patience was spent: none where the runner ended it for
        /// a stop or a cap, which a launch never gives it.
        #[source]
        spent: Option<Spent>,
    },
    /// This process noted a signal while a program of the machine's ran
    /// to its end, and the one runner ended it (`supervision::Waited`).
    #[error("{program} was ended, as the launch was asked to end by signal {signal}")]
    Interrupted {
        /// The program, by its absolute path.
        program: &'static str,
        /// The signal's number.
        signal: i32,
    },
    /// A program's end could not be waited for, or asked.
    #[error("the end of a program could not be waited for")]
    Unwaited(#[source] std::io::Error),
    /// Its serial line's log, or one of the descriptors a watch of it was
    /// told to listen to, cannot be read as it is written.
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
    /// A watch that waits on no machine's lines -- one begun before the
    /// machines it is for have started, or one whose every machine said its
    /// word while its caller looks on -- could not wait on what it was told
    /// to listen to.
    #[error("a watch waiting on no machine's lines cannot wait on what it was told to listen to")]
    Unwatched(#[source] std::io::Error),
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

/// How a watch of machines ended without what its caller looked for
/// ([`Launched::watch_over`], [`Launched::watch`]), naming the machines it
/// ended by: each by its place among those watched -- for a watch of one
/// machine, `0`, that machine -- and, where it was silent, with the last
/// line it said on the log it is read by, where all it said is.
#[derive(Debug)]
pub enum Unsaid {
    /// The QEMU of the machine `machine` ended, with this status: all it
    /// wrote before was looked at.
    Ended {
        /// How it ended.
        status: ExitStatus,
        /// Its place.
        machine: usize,
    },
    /// The machine `machine` halted ([`crate::serial::HALTED`]): it says
    /// nothing more.
    Halted {
        /// Its place.
        machine: usize,
    },
    /// The patience was spent first, as `spent` says: each machine that
    /// had not said its word, by its place, with its last line.
    Spent {
        /// How.
        spent: Spent,
        /// The machines still waited for.
        machines: Vec<(usize, String)>,
    },
}

/// A machine as a watch of several watches it ([`Launched::watch_over`]):
/// the machine, the log it is read by ([`Launched::followed`]), the other
/// logs of its followed on beside it -- its daemon's transcript -- and
/// whether its caller found it said its word.
#[derive(Debug)]
pub struct Watching<'w> {
    launched: &'w Launched,
    log: &'w mut Log,
    beside: Vec<&'w mut Log>,
    heard: bool,
}

impl<'w> Watching<'w> {
    /// `launched`, read by `log`, its other logs `beside` it followed on,
    /// waited for until its caller finds it said its word.
    #[must_use]
    pub fn new(launched: &'w Launched, log: &'w mut Log, beside: Vec<&'w mut Log>) -> Self {
        Self {
            launched,
            log,
            beside,
            heard: false,
        }
    }

    /// The machine.
    #[must_use]
    pub fn launched(&self) -> &'w Launched {
        self.launched
    }

    /// The log it is read by, as far as the watch has read it.
    #[must_use]
    pub fn log(&self) -> &Log {
        &*self.log
    }

    /// It said its word: from now on the watch waits for it no more -- its
    /// patience no longer counted, its end and its halt no end of the
    /// watch, and nothing of it waking it.
    pub fn heard(&mut self) {
        self.heard = true;
    }

    /// Whether it said its word ([`Self::heard`]).
    #[must_use]
    pub fn is_heard(&self) -> bool {
        self.heard
    }
}

/// What a watch's caller says at each look ([`Launched::watch`]): what it
/// looked for, found ([`ControlFlow::Break`]), or not yet -- and, where it
/// has something of its own due, the moment it is to look again by at the
/// latest ([`ControlFlow::Continue`]).
pub type Look<B> = ControlFlow<B, Option<Instant>>;

/// A line to a machine: a socket QEMU listens on below the directory it is
/// started in, connected the first time it is used and kept for the
/// machine's life, read on a thread of its own and what it carries let go:
/// a client that comes and goes leaves QEMU's line refusing what the
/// machine says after it, and the machine's end of a line nobody reads
/// waits for room on it.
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
    /// Whose turn it is to write on it, so that each line is said whole
    /// before the next, and whether one was cut short at its bound, after
    /// which nothing more is said on it -- what followed would be read as
    /// the rest of the line cut.
    writing: Mutex<Writing>,
    /// Told each time a writer is done, to the next one waiting.
    done: Condvar,
}

/// A line's writers ([`Line::written`]).
#[derive(Debug, Default)]
struct Writing {
    /// A line is being written.
    busy: bool,
    /// A line was cut short at its bound.
    cut: bool,
}

impl Line {
    /// The line at `socket`, addressed through `directory`.
    fn of(directory: &Directory, socket: &Path) -> Result<Self, Error> {
        Ok(Self {
            socket: socket.to_owned(),
            address: directory.address(socket)?,
            stream: OnceLock::new(),
            connecting: Mutex::new(()),
            writing: Mutex::new(Writing::default()),
            done: Condvar::new(),
        })
    }

    /// Connected, the first time, and drained: a connection QEMU refuses
    /// is a QEMU that has ended, as its socket listens from before the
    /// machine runs until QEMU ends.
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

    /// `bytes` written on it whole, connected the first time
    /// ([`Self::connected`]), once no other line is being written on it --
    /// `within` that long, the wait for its turn too, where it is given a
    /// bound: each part sent without waiting (`MSG_DONTWAIT`, which leaves
    /// the connection as its reader holds it) and the room for the next
    /// waited for by `poll(2)` no longer than what is left of the bound. A
    /// line cut short there leaves the line refusing every line after it.
    fn written(&self, bytes: &[u8], within: Option<Duration>) -> Result<(), Error> {
        let unwritten = |source| Error::Unwritten {
            socket: self.socket.clone(),
            source,
        };
        let mut stream = self.connected()?;
        let deadline = within.and_then(|within| Instant::now().checked_add(within));
        self.turn_to_write(within, deadline).map_err(unwritten)?;
        let (sent, cut) = match within {
            None => (stream.write_all(bytes), false),
            Some(within) => {
                let mut left = bytes;
                let mut sent = Ok(());
                while sent.is_ok() && !left.is_empty() {
                    sent = sent_within(stream, &mut left, (within, deadline));
                }
                (sent, left.len() < bytes.len() && !left.is_empty())
            }
        };
        let mut writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        writing.busy = false;
        writing.cut |= cut;
        // Every writer waiting told: one that finds the line cut returns
        // at once, and the next would otherwise wait on, never told.
        self.done.notify_all();
        sent.map_err(unwritten)
    }

    /// The turn to write on it, once no other line is being written on it:
    /// where the writer is given a bound, `within`, waited for until
    /// `deadline` -- none, past what the clock reaches: [`MOMENT`] at a time
    /// -- and, where it is given none, as long as the line before takes, as
    /// a write without a bound waits for room on the line.
    ///
    /// # Errors
    ///
    /// A line said on it before was cut short, or `deadline` came first.
    fn turn_to_write(
        &self,
        within: Option<Duration>,
        deadline: Option<Instant>,
    ) -> Result<(), std::io::Error> {
        let mut writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        while writing.busy {
            writing = if within.is_some() {
                let rest = deadline.map_or(MOMENT, |deadline| {
                    deadline.saturating_duration_since(Instant::now())
                });
                if rest.is_zero() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "another line was being said on it all the time it was given",
                    ));
                }
                self.done
                    .wait_timeout(writing, rest)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            } else {
                self.done
                    .wait(writing)
                    .unwrap_or_else(PoisonError::into_inner)
            };
        }
        if writing.cut {
            return Err(std::io::Error::other(
                "a line said on it before was cut short at its bound",
            ));
        }
        writing.busy = true;
        Ok(())
    }
}

/// What of `left` `stream` takes now without waiting, taken off it; or,
/// where it has no room, the room for it waited for until `deadline` --
/// none: [`MOMENT`] at a time -- by `poll(2)`, `within` being the whole
/// bound it is said by.
///
/// # Errors
///
/// What the kernel answered but that there was no room, or `deadline` came
/// with none.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn sent_within(
    stream: &UnixStream,
    left: &mut &[u8],
    (within, deadline): (Duration, Option<Instant>),
) -> Result<(), std::io::Error> {
    use std::io::ErrorKind;

    use atomos_syscall::net::{SendFlags, sendmsg};

    match sendmsg(stream, left, &[], SendFlags::DONTWAIT).map_err(std::io::Error::from) {
        Ok(0) => return Err(ErrorKind::WriteZero.into()),
        Ok(taken) => {
            *left = left.get(taken..).unwrap_or_default();
            return Ok(());
        }
        Err(error) if error.kind() == ErrorKind::Interrupted => return Ok(()),
        Err(error) if error.kind() != ErrorKind::WouldBlock => return Err(error),
        Err(_) => {}
    }
    let rest = deadline.map_or(MOMENT, |deadline| {
        deadline.saturating_duration_since(Instant::now())
    });
    if rest.is_zero() {
        return Err(std::io::Error::new(
            ErrorKind::TimedOut,
            format!(
                "its daemon did not read it within {:.1} s",
                within.as_secs_f64()
            ),
        ));
    }
    let mut room = [PollFd::new(stream, PollFlags::OUT)];
    match poll(&mut room, Some(&Timespec::from(rest))).map_err(std::io::Error::from) {
        Err(error) if error.kind() != ErrorKind::Interrupted => Err(error),
        _ => Ok(()),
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
/// before the machine runs until QEMU ends; [`Error::Unopened`] otherwise.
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
    own_line: PathBuf,
    typed: Option<Line>,
    asked: Option<Line>,
    monitor: PathBuf,
}

/// [`Prepared`], of `described`: its directory first, which every socket
/// of it is named in. It is read on the harness's line where it has one --
/// which a test image of a machine whose console is its screen names a
/// console -- and on its own otherwise.
fn prepared(described: &Machine) -> Result<Prepared, Error> {
    let directory = Directory::open(&described.directory).map_err(|source| Error::Directory {
        directory: described.directory.clone(),
        source,
    })?;
    described.arguments()?;
    let (own_line, typed) = match &described.serial {
        Serial::Socket {
            socket,
            log,
            listens: true,
        } => (log.clone(), Some(Line::of(&directory, socket)?)),
        Serial::Socket { log, .. } | Serial::Logged { log } => (log.clone(), None),
    };
    let serial = match &described.harness_line {
        Some(Serial::Socket { log, .. } | Serial::Logged { log }) => log.clone(),
        None => own_line.clone(),
    };
    let asked = described
        .port(TESTD_PORT)
        .and_then(Port::socket)
        .map(|socket| Line::of(&directory, socket))
        .transpose()?;
    let monitor = directory.address(&described.monitor)?;
    Ok(Prepared {
        directory,
        serial,
        own_line,
        typed,
        asked,
        monitor,
    })
}

impl Prepared {
    /// Every socket QEMU is to listen on that this process reaches -- its
    /// lines and QMP -- taken away where an earlier machine left one at its
    /// name, so that what is reached there is this machine's.
    fn cleared(&self) {
        for address in self
            .typed
            .iter()
            .chain(&self.asked)
            .map(|line| &line.address)
            .chain([&self.monitor])
        {
            let _ = std::fs::remove_file(address);
        }
    }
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
    /// QEMU, asked whether it ended by whoever holds the machine.
    qemu: Mutex<Child>,
    /// Its pidfd, opened while it is unreaped, so that it names QEMU
    /// whatever reuses its ID later: ready to read once QEMU ended, which a
    /// wait blocks on.
    process: OwnedFd,
    pid: u32,
    tpm: Mutex<Option<Emulator>>,
    /// The directory QEMU was started in, held open while the machine is:
    /// every socket below it is reached through its descriptor, the
    /// addresses of its lines and of QMP among them.
    _directory: Directory,
    serial: PathBuf,
    own_line: PathBuf,
    log: PathBuf,
    monitor: PathBuf,
    typed: Option<Line>,
    asked: Option<Line>,
}

/// `described` launched, QEMU saying what it says to `log` and started with
/// `environment` alone, every wait for a program bounded by `patience`:
/// the firmware's table of a bench written, its TPM -- living as
/// [`Life::of`] says, keeping its `commands` where it is told to --
/// manufactured and emulated, the logs of its serial lines made empty, then
/// QEMU started in its directory, by its absolute path, told what
/// [`Machine::arguments`] says. Its firmware's variables are the caller's
/// to have written.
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
    commands: Commands,
    patience: &dyn Patience,
) -> Result<Launched, Error> {
    let prepared = prepared(described)?;
    prepared.cleared();
    if let Identity::Bench { table } = &described.identity {
        std::fs::write(table, machine::bench_table()).map_err(unmade(table))?;
    }
    let errors = File::create(log).map_err(unmade(log))?;
    for line in [&prepared.serial, &prepared.own_line] {
        File::create(line).map_err(unmade(line))?;
    }
    let tpm = described
        .tpm
        .as_ref()
        .map(|tpm| emulated(tpm, Life::of(described), commands, patience))
        .transpose()?;
    let qemu = hypervisor(described, environment, errors)?;
    Launched::assembled(qemu, prepared, log, tpm)
}

/// QEMU as `described` is started: in its directory, which every socket it
/// is told is named in, told what the description says, with `environment`
/// alone, nothing on its standard input or output, and what it says on its
/// standard error going to `errors` -- the one runner's command, its
/// streams laid here: QEMU runs beside its caller, waited for by
/// [`Launched::watch`] and stopped by [`Launched::stopped`], never run to
/// an end by the runner.
///
/// # Errors
///
/// As [`Machine::arguments`], or QEMU cannot be started.
#[expect(
    clippy::disallowed_methods,
    reason = "§15.9: the machine's hypervisor, started by the one launch of a machine"
)]
fn hypervisor(
    described: &Machine,
    environment: impl IntoIterator<Item = (OsString, OsString)>,
    errors: File,
) -> Result<Child, Error> {
    Program::new(QEMU, Environment::only(environment))
        .args(described.arguments()?)
        .current_dir(&described.directory)
        .command()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(errors)
        .spawn()
        .map_err(unstarted(QEMU))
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

/// `tpm` manufactured as a PC's TPM is ([`crate::tpm`]) by its directory's
/// manufacturer, within `patience`: [`Life::Fresh`], whatever an earlier
/// start left taken away first and made anew; [`Life::Kept`], made where
/// none was made before and kept where one was. `swtpm_setup` is started in
/// its directory with nothing of this process's environment but what
/// [`MANUFACTURING_ENVIRONMENT`] says, and what it says goes to the TPM's
/// log -- a log of its own for a fresh TPM, added to for a kept one --
/// followed by the time it took ([`MANUFACTURING_TOOK`]).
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
    let began = Instant::now();
    let mut setup = Program::new(SWTPM_SETUP, Environment::only(MANUFACTURING_ENVIRONMENT))
        .args(tpm.manufacture())
        .current_dir(tpm.directory())
        .start(Streams::Into(log), |_| {})
        .map_err(unstarted(SWTPM_SETUP))?;
    // The runner's one wait -- its end heard on its pidfd -- held to the
    // caller's patience, and its group ended at the bound.
    let process = setup
        .id()
        .map_or(0, |pid| pid.as_raw_nonzero().get().cast_unsigned());
    let mut held = Held {
        waiting: patience.begun(process),
        spent: None,
    };
    let status = match setup.wait(&mut held, None).map_err(Error::Unwaited)? {
        Waited::Exited(exit) => ExitStatus::from(exit),
        Waited::Interrupted(signal) => {
            return Err(Error::Interrupted {
                program: SWTPM_SETUP,
                signal,
            });
        }
        Waited::Overran | Waited::Stopped | Waited::Excess => {
            return Err(Error::Unended {
                state: tpm.state(),
                log: tpm.log(),
                spent: held.spent,
            });
        }
    };
    if !status.success() {
        return Err(Error::Unmanufactured {
            state: tpm.state(),
            status,
            said: said_last(&read(&tpm.log()), "it said"),
        });
    }
    logged(tpm)
        .and_then(|mut log| {
            writeln!(
                log,
                "{MANUFACTURING_TOOK} {:.6} s",
                began.elapsed().as_secs_f64()
            )
        })
        .map_err(unmade(&tpm.log()))
}

/// Its log, open to be added to.
#[expect(
    clippy::disallowed_methods,
    reason = "a test machine's TPM's log on the build host, appended as its programs write it: no state of a machine (§5d rule 52)"
)]
fn logged(tpm: &Tpm) -> Result<File, std::io::Error> {
    File::options().create(true).append(true).open(tpm.log())
}

/// Say beside a machine's transcript that the test ended the machine on
/// purpose: `word`, the word's line, appended to `beside`, the file of the
/// machine's words, which its harness alone writes. What the word is, how
/// it is written and where the file lies are `atomos_test_answer::lost`'s
/// (its `Ended::written` and `ended_beside`); this is the one writer of
/// the file, for the test kit's machines and `atomos test`'s alike.
///
/// # Errors
///
/// The file that could not be opened or written.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's words of the machines it ended, appended as it ends them: no state of a machine (§5d rule 52)"
)]
pub fn ended_said(beside: &Path, word: &str) -> Result<(), std::io::Error> {
    File::options()
        .create(true)
        .append(true)
        .open(beside)?
        .write_all(format!("{word}\n").as_bytes())
}

/// `tpm`, living as `life` says, [`manufactured`] within `patience`, and
/// `swtpm` started on the socket bound for it -- handed as its standard
/// input, so that QEMU can connect the moment it starts -- with nothing of
/// this process's environment, keeping its `commands` where it is told
/// to, saying what it says to its log after what its manufacture said.
///
/// A fresh TPM that could not be started is taken away as it would have
/// been with its machine: nothing a failed start made is left for the next.
///
/// # Errors
///
/// As [`manufactured`]; or its socket cannot be bound, or `swtpm` not
/// started.
fn emulated(
    tpm: &Tpm,
    life: Life,
    commands: Commands,
    patience: &dyn Patience,
) -> Result<Emulator, Error> {
    manufactured(tpm, life, patience)?;
    match emulator(tpm, commands) {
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
/// it, its `commands` kept where it is told to, what it says added to its
/// log.
#[expect(
    clippy::disallowed_methods,
    reason = "§15.9: the machine's TPM, emulated by the one launch of a machine"
)]
fn emulator(tpm: &Tpm, commands: Commands) -> Result<Child, Error> {
    let listening = tpm.listening().map_err(unmade(&tpm.socket()))?;
    let log = logged(tpm).map_err(unmade(&tpm.log()))?;
    let recording = match commands {
        Commands::Recorded => tpm.recording().to_vec(),
        Commands::Unrecorded => Vec::new(),
    };
    Program::new(SWTPM, Environment::Only(Vec::new()))
        .args(tpm.emulator())
        .args(recording)
        .current_dir(tpm.directory())
        .command()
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

/// A descriptor of the process of `program`, ready to read once it ended:
/// opened while it is unreaped, so that it names that process whatever
/// reuses its ID later.
fn descriptor(program: &Child) -> Result<OwnedFd, std::io::Error> {
    Ok(pidfd_of_child(program, PidfdFlags::empty())?)
}

impl Launched {
    /// The machine `described` whose QEMU is `qemu` -- for tests, a process
    /// of their own standing for QEMU -- saying what it says to `log`, as
    /// [`launch`] returns it, without a TPM of its own to stop. Nothing is
    /// started: product code launches a machine by [`launch`].
    ///
    /// # Errors
    ///
    /// As [`launch`] before it starts anything, or QEMU's pidfd cannot be
    /// opened.
    pub fn adopted(qemu: Child, described: &Machine, log: &Path) -> Result<Self, Error> {
        Self::assembled(qemu, prepared(described)?, log, None)
    }

    /// The machine `qemu` runs, as `prepared`, on `tpm`.
    fn assembled(
        mut qemu: Child,
        prepared: Prepared,
        log: &Path,
        tpm: Option<Emulator>,
    ) -> Result<Self, Error> {
        let process = match descriptor(&qemu) {
            Ok(process) => process,
            Err(error) => {
                stopped(&mut qemu);
                return Err(Error::Unwaited(error));
            }
        };
        Ok(Self {
            pid: qemu.id(),
            qemu: Mutex::new(qemu),
            process,
            tpm: Mutex::new(tpm),
            _directory: prepared.directory,
            serial: prepared.serial,
            own_line: prepared.own_line,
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

    /// The file the line it is read by is kept in: the harness's line,
    /// where it has one, its own otherwise.
    #[must_use]
    pub fn serial(&self) -> &Path {
        &self.serial
    }

    /// The file its own serial line is kept in: where its firmware and its
    /// boot loader speak, and a person at it types.
    #[must_use]
    pub fn own_line(&self) -> &Path {
        &self.own_line
    }

    /// The file QEMU says what it says in.
    #[must_use]
    pub fn log(&self) -> &Path {
        &self.log
    }

    /// Everything it has said on the line it is read by so far, as text:
    /// lossy rather than strict, as one byte a driver wrote that is not
    /// UTF-8 would otherwise take everything with it.
    #[must_use]
    pub fn said(&self) -> String {
        read(&self.serial)
    }

    /// Everything QEMU has said.
    #[must_use]
    pub fn qemu_said(&self) -> String {
        read(&self.log)
    }

    /// QEMU, held while it is asked.
    fn qemu(&self) -> MutexGuard<'_, Child> {
        self.qemu.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether QEMU has ended: its status, reaped the first time it is
    /// seen ended; none while it runs. Once it has, its TPM is stopped, so
    /// that the next machine of the same TPM finds its state let go.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `waitid(2)`.
    pub fn ended(&self) -> Result<Option<ExitStatus>, Error> {
        let status = self.qemu().try_wait().map_err(Error::Unwaited)?;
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

    /// The line it is read by, followed from now ([`Log::followed`]): what
    /// a watch reads, made before its first look.
    ///
    /// # Errors
    ///
    /// It cannot be followed.
    pub fn followed(&self) -> Result<Log, Error> {
        Log::followed(&self.serial).map_err(unread(&self.serial))
    }

    /// Watch what it says, read by `log` ([`Self::followed`]) -- and the
    /// other logs of the machine's `beside` it, followed on, as its
    /// daemon's transcript ([`Log::until`]) -- until `look`
    /// finds what it looks for, QEMU ends, the machine halts or `patience`
    /// is spent -- asked in that order. `look` is given the log and what
    /// woke the watch -- none at the first look -- at the first look and at
    /// each wake: each write to the log, QEMU's end, a word of one of
    /// `told` ([`Log::until`]), and the moment `look` last said it is to
    /// look again by; it may act on the machine meanwhile -- answer what it
    /// asked, tell its hypervisor -- and looks past what changes nothing it
    /// looks for. Whether QEMU ended is asked before what it said is read,
    /// so that a machine whose QEMU ended has had its say. It is the watch
    /// of several machines ([`Self::watch_over`]) of this one alone.
    ///
    /// # Errors
    ///
    /// What `look` returned; or QEMU's end could not be asked, or the log
    /// or one of `told` read ([`Error::Unread`]).
    pub fn watch<B, E: From<Error>>(
        &self,
        (log, beside): (&mut Log, &mut [&mut Log]),
        patience: &dyn Patience,
        told: &[BorrowedFd<'_>],
        mut look: impl FnMut(&Log, Option<Ending>) -> Result<Look<B>, E>,
    ) -> Result<Result<B, Unsaid>, E> {
        let mut machines = [Watching::new(
            self,
            log,
            beside.iter_mut().map(|log| &mut **log).collect(),
        )];
        Self::watch_over(
            &mut machines,
            patience,
            told,
            |machines, woken| match machines {
                [machine] => look(&*machine.log, woken),
                _ => Ok(ControlFlow::Continue(None)),
            },
        )
    }

    /// Watch several machines at once, each as [`Self::watch`] watches one
    /// -- every machine in the wait counts -- until `look` finds what it
    /// looks for, or one of those still waited for ends or halts, or the
    /// patience of one is spent. `look` is given the machines and what woke
    /// the watch, at the first look and at each wake -- a write to a log of
    /// one still waited for, its QEMU's end, a word of one of `told`, the
    /// moment `look` last said it is to look again by -- and says of each
    /// machine that said its word that it did ([`Watching::heard`]): from
    /// then on the watch waits for it no more.
    ///
    /// The first still waited for whose QEMU ended, or else that halted,
    /// ends the watch at once, named ([`Unsaid`]). Each is given
    /// `patience` of its own, begun on its QEMU as the watch begins -- a
    /// category of its own processor time, or the clock -- and counted
    /// while it is waited for alone: where one's is spent, each that has
    /// not said its word is named, with its last line, and a busy machine
    /// that said its word never lengthens the wait for a silent one. Where
    /// none is waited for -- a watch of no machine, begun before the
    /// machines it is for have started, which a word of `told` wakes, or
    /// one whose every machine said its word while `look` looks on -- the
    /// patience is the one begun as the watch began on the process that
    /// waits, the one left to count: never one begun anew.
    ///
    /// # Errors
    ///
    /// What `look` returned; or a QEMU's end could not be asked, or a log
    /// or one of `told` read.
    pub fn watch_over<'w, B, E: From<Error>>(
        machines: &mut [Watching<'w>],
        patience: &dyn Patience,
        told: &[BorrowedFd<'_>],
        mut look: impl FnMut(&mut [Watching<'w>], Option<Ending>) -> Result<Look<B>, E>,
    ) -> Result<Result<B, Unsaid>, E> {
        let mut waiting: Vec<Box<dyn Waiting>> = machines
            .iter()
            .map(|machine| patience.begun(machine.launched.pid))
            .collect();
        let mut idle = patience.begun(std::process::id());
        let mut woken = None;
        loop {
            let mut ended = Vec::with_capacity(machines.len());
            for machine in machines.iter_mut() {
                ended.push(if machine.heard {
                    None
                } else {
                    machine.launched.ended()?
                });
                machine.log.read().map_err(unread(machine.log.path()))?;
            }
            let due = match look(machines, woken)? {
                ControlFlow::Break(found) => return Ok(Ok(found)),
                ControlFlow::Continue(due) => due,
            };
            if let Some(gone) = gone(machines, &ended) {
                return Ok(Err(gone));
            }
            let rest = match rest(machines, &mut waiting, idle.as_mut()) {
                Ok(rest) => rest,
                Err(spent) => return Ok(Err(spent)),
            };
            let by = Instant::now() + rest.min(MOMENT);
            let by = due.map_or(by, |due| due.min(by));
            woken = Some(until(machines, told, by)?);
        }
    }

    /// Stopped where it still runs -- QEMU killed and reaped, then its
    /// TPM, which no machine runs on without -- as when this is dropped,
    /// or a test cuts it short. Once done, done again is nothing.
    pub fn stopped(&self) {
        stopped(&mut self.qemu());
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
            .written(text.as_bytes(), None)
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

    /// Say `line` to its daemon, on the line to it ([`Self::asked`]),
    /// whole before anything else is said on it.
    ///
    /// # Errors
    ///
    /// As [`Self::asked`], or the line cannot be written to.
    pub fn tell(&self, line: &str) -> Result<(), Error> {
        self.told(line, None)
    }

    /// [`Self::tell`], within `within`: a daemon that does not read its
    /// line holds no one who says on it longer. A line cut short there is
    /// said on it no more, nor is any after it, which its daemon would read
    /// as the rest of the one cut.
    ///
    /// # Errors
    ///
    /// As [`Self::tell`], or it was not said whole within `within`.
    pub fn tell_within(&self, line: &str, within: Duration) -> Result<(), Error> {
        self.told(line, Some(within))
    }

    /// `line` said to its daemon, within `within` where it is given one.
    fn told(&self, line: &str, within: Option<Duration>) -> Result<(), Error> {
        self.asked
            .as_ref()
            .ok_or(Error::Undaemoned)?
            .written(format!("{line}\n").as_bytes(), within)
    }
}

impl Drop for Launched {
    /// [`Launched::stopped`]: no machine runs on once its holder is gone.
    fn drop(&mut self) {
        self.stopped();
    }
}

/// The first of `machines` still waited for whose QEMU `ended` -- as asked
/// before their logs were read, in their order -- or that halted, named:
/// none where none did. Two gone by the same look are told apart by their
/// places, the lower first: which of them went first is no event the
/// watch is woken by in order -- a pidfd and a log's watch are ready
/// together once both happened -- and the one named ends it either way.
fn gone(machines: &[Watching<'_>], ended: &[Option<ExitStatus>]) -> Option<Unsaid> {
    machines
        .iter()
        .zip(ended)
        .enumerate()
        .filter(|(_, (machine, _))| !machine.heard)
        .find_map(|(machine, (watching, ended))| match ended {
            Some(status) => Some(Unsaid::Ended {
                status: *status,
                machine,
            }),
            None if watching.log.halted() => Some(Unsaid::Halted { machine }),
            None => None,
        })
}

/// What is left of the patience of `machines` -- each one's `waiting`, of
/// those still waited for, the least -- or, one's spent, each that has not
/// said its word named; where none is waited for, of the process that
/// waits, `idle`, begun as the watch began.
fn rest(
    machines: &[Watching<'_>],
    waiting: &mut [Box<dyn Waiting>],
    idle: &mut dyn Waiting,
) -> Result<Duration, Unsaid> {
    let unsaid = |spent| Unsaid::Spent {
        spent,
        machines: machines
            .iter()
            .enumerate()
            .filter(|(_, machine)| !machine.heard)
            .map(|(place, machine)| (place, last_line(&*machine.log)))
            .collect(),
    };
    let mut least: Option<Duration> = None;
    for (machine, waiting) in machines.iter().zip(waiting.iter_mut()) {
        if !machine.heard {
            let rest = waiting.rest().map_err(unsaid)?;
            least = Some(least.map_or(rest, |least| least.min(rest)));
        }
    }
    match least {
        Some(least) => Ok(least),
        None => idle.rest().map_err(unsaid),
    }
}

/// Until a log of one of `machines` still waited for grows, its QEMU ends,
/// one of `told` says something, or `by` comes, blocked in one wait on them
/// all ([`Log::until_any`]).
///
/// # Errors
///
/// The wait or a log could not be read: named by the log of the first still
/// waited for, or, none, as a watch that waits on no machine's lines.
fn until(
    machines: &mut [Watching<'_>],
    told: &[BorrowedFd<'_>],
    by: Instant,
) -> Result<Ending, Error> {
    let first = machines
        .iter()
        .find(|machine| !machine.heard)
        .map(|machine| machine.log.path().to_owned());
    let mut qemus = Vec::with_capacity(machines.len());
    let mut logs = Vec::with_capacity(machines.len().saturating_mul(2));
    for machine in machines.iter_mut().filter(|machine| !machine.heard) {
        let launched: &Launched = machine.launched;
        qemus.push(launched.process.as_fd());
        logs.push(&mut *machine.log);
        logs.extend(machine.beside.iter_mut().map(|log| &mut **log));
    }
    Log::until_any(&mut logs, &qemus, told, by).map_err(|source| match first {
        Some(log) => Error::Unread { log, source },
        None => Error::Unwatched(source),
    })
}

/// The last line `log` holds that is not blank, as far as it was read:
/// nothing where it holds none.
fn last_line(log: &Log) -> String {
    log.text()
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default()
        .to_owned()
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
