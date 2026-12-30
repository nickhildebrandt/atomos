// SPDX-License-Identifier: Apache-2.0

//! A run of acceptance tests admitted by the memory their machines are
//! given: `cargo xtask acceptance`, the effect stage's runner of its tests
//! (Q-188, Q-288), the measurements' and the release tier's machines'
//! alike.
//!
//! The stage's shell hands the tests over in the order they are to start
//! -- the slowest first -- each with its deadline, and the runner starts
//! them side by side, as many as the run's processors and memory allow:
//!
//! - **A test is admitted** by its estimate, the most it held or reserved
//!   at once in its last five runs in the tier ([`needs`]), ten gibibytes
//!   where it never ran ([`UNMEASURED`], measurement 0075), where that fits
//!   beside the running tests -- the next in order that fits, where the
//!   next does not; one at least.
//! - **A machine is admitted** by what it is given: before QEMU starts, the
//!   side that starts it reserves the whole memory the machine is given and
//!   QEMU's own beside it at the run's broker ([`broker`],
//!   `atomos_qemu::reservation`), holds it for as long as the machine lives,
//!   and waits until the room is there -- `atomos test` the memory of every
//!   machine of a boot in one request before the first of them starts, the
//!   harness's `atomos_testkit::qemu::Machine` each machine's as it starts
//!   it. A test is counted at the larger of its estimate and its machines'
//!   reservations ([`ledger`]): what its machines are given is the least it
//!   holds, and its history only ever raises that, never stands in for it.
//!   Admitting by history alone let twenty-one tests start in 241.9 GiB
//!   whose plane machines, at their 16 GiB floor (Q-513), wanted more than
//!   that together (atomos-build17, 2026-12-24), and fourteen plane
//!   machines of 16 GiB each fill a host of 251 GiB with no swap, each
//!   resident whole within seconds of its start (atomos-build23,
//!   2026-12-26).
//! - **The room is the run's own** ([`room`]): the least of what the run's
//!   own control groups have left of their bounds, the bounds of the groups
//!   above it that it shares with other runs, and the host's room for
//!   guests -- its memory less what it keeps beside them, the ceiling for
//!   data waiting to be written, what its kernel holds and keeps free and
//!   the build's working set -- read by the runner as the run starts and
//!   said with the host's name and each term -- never what other runs hold,
//!   which ends. A machine larger than the room is refused at once, naming
//!   the host it is too large for, rather than run alone -- and where a
//!   test's estimate is more than the room, the host is named as too small
//!   for it once, as the run starts; and at every grant what the host has
//!   free and what every bounded group has left are read again, beside what
//!   each test's machines hold -- their QEMUs' resident memory -- so that
//!   what another run took meanwhile, or a machine granted has not yet
//!   touched, is never given twice.
//! - **A machine the kernel killed for want of memory** in a test's groups
//!   is said after what the test said (`memory.events`' `oom_kill`, read
//!   by [`Group::memory_events`]):
//!   at the run's bound the kernel kills in the run's own groups, and the
//!   machine ends without a word. The runner's own group's count is read
//!   as each test starts and ends, for every test -- a test in no groups of
//!   its own runs there, its machines with it --: a kill there while tests
//!   ran counts for each of them, as the kernel does not say whose it was.
//!   Where that count cannot be read -- a runner in the machine's own root,
//!   or in a group not handed the memory controller -- no test's peak is
//!   kept, and each test says so on the stage's standard error. Beside the red of a test so killed stand
//!   the words "no verdict: its machine was killed for memory", and the most
//!   it held -- cut short -- is never kept as its need.
//! - **A wait for room is no time of the test's own:** it is left out of
//!   its time, which the stage judges and keeps, and its deadline is moved
//!   by it; the time is said beside the test. Where every running test
//!   waits, and only for what other runs hold, nothing of the run's ends to
//!   free it and nothing says when theirs will: that wait is said, and
//!   counts against the tests' deadlines, so that it ends.
//!
//! Each test is a process of its own -- its program run with `--exact`
//! and its name, one thread -- in its crate's directory, what it says
//! written to `<results>/<test>.log`. Where the stage laid its run in
//! control groups (`atomos_ci::control_groups`), it is born in its group
//! under `tests/` (`cargo xtask control-groups exec`), is told its group
//! under `builds/`, its two groups' memory is read every [`LOOK`] --
//! what they hold that the kernel cannot give back at once
//! (`atomos_syscall_process::control_group::Group::memory_held`), never
//! the page cache of files -- and its groups are emptied when it ends,
//! before its memory is given back. How it came out is written to
//! `<results>/<test>.done`: its status, its seconds, the most
//! it held or reserved in mebibytes (`-` where neither was measured, where
//! the kernel killed any process for want of memory in its groups or in
//! the runner's own group while it ran, or where that is not known), the
//! seconds it waited for room, and the seconds of the processor it spent --
//! its groups' where it has them, else as the driver reaped it -- `-` where
//! neither says. A test is told the file it names the
//! case it ran in, `<results>/<test>.case` ([`CASE`]), and is handed what the
//! stage and the driver placed for every test ([`PLACED`]): the run's
//! records, its directory, the pinned programs, the tier and the
//! measurement, which a program the driver starts is not handed of the
//! caller's -- and the variables of cargo's configuration ([`placed`]).
//! The loader's path cargo gives every program it runs ([`LIBRARY_PATH`],
//! [`library_path`]) is handed: the directories a build's scripts named to
//! the linker ([`linked`]) where the driver read the build, a flakes
//! round's program and a budget's -- an acceptance test's program is built
//! by the stage's shell, which hands the runner no build's messages, and
//! none of them links a library of the sysroot's --, then the profile's
//! directory and the toolchain's libraries. And what cargo tells a program
//! of its package ([`told`]): its manifest and every field of it, and what
//! its build script set, where the driver read the build. One starter
//! hands it all ([`as_cargo_runs`]).
//! One that failed keeps
//! in the run's records, where the driver names them
//! (`crate::run::RECORDS_VARIABLE`, under `<program>/<test>/`), what it said
//! as `output.log`, every secret withheld by the one redaction of evidence,
//! and how it came out as `ended`, beside its consoles and its machines'
//! journals; one that passed keeps nothing there. The runner answers the
//! most tests that ran at once.

pub mod broker;
pub mod ledger;
pub mod room;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use atomos_output::Output;
use atomos_syscall_process::control_group::Group;

use crate::control_groups;
use crate::history::{self, Fields};
use crate::process::{Program, Started};
use broker::{Broker, Event};
use ledger::{Account, Free, Ledger, Refusal, Ticket};

/// How often a test's memory is read and its deadline looked at: every two
/// seconds, as the stage always measured its tests.
pub const LOOK: Duration = Duration::from_secs(2);

/// What a test never measured is estimated at, in mebibytes: ten
/// gibibytes, a little above the heaviest of measurement 0075.
pub const UNMEASURED: u64 = 10_240;

/// How many of a test's last runs its estimate is drawn from.
pub const WINDOW: usize = 5;

/// The status a test ended at its deadline is written with: `timeout(1)`'s.
pub const OVERRAN: i32 = 124;

/// The status a test whose program could not be started is written with:
/// a shell's for a program it cannot run.
pub const UNSTARTED: i32 = 127;

/// The variable a test is told its group under `builds/` in, which
/// `atomos_testkit::contention` reads.
pub const BUILDS: &str = "ATOMOS_ACCEPTANCE_BUILDS";

/// The variable a test is told the file it names the case it ran in, which
/// `atomos_testkit::case` writes: `<results>/<test>.case`.
pub const CASE: &str = "ATOMOS_ACCEPTANCE_CASE";

/// The variable a test is told the root of Debian's pinned programs in, as
/// the stage laid them out (`cargo xtask oracles lay`, decision 0077) and
/// named them to the runner, which `atomos_testkit::oracle::ENVIRONMENT`
/// reads: handed on to every test where the stage named one (REQ-CI-570).
pub const ORACLES: &str = "ATOMOS_ORACLES";

/// The variable a test is told the tier its run behaves as in, which the
/// stage sets for it and the acceptance tests read: the release tier's
/// leaves out nothing a test leaves out in a merge (REQ-CI-495).
pub const TIER: &str = "ATOMOS_TIER";

/// The variable a test is told its run is measured in, and where, which
/// the machines' coverage sets for it and `atomos_testkit::measured` reads.
pub const MEASUREMENT: &str = "ATOMOS_MEASUREMENT";

/// The variables the stage and the driver place for every test it runs,
/// each handed on to the test where it names anything: the pinned
/// programs' root ([`ORACLES`]), the run's records
/// (`crate::run::RECORDS_VARIABLE`), which a test keeps its claims and
/// journals in, the run's own directory (`crate::inputs::RUN`), which the
/// images' concordance and a failed comparison's pictures are kept in, the
/// tier ([`TIER`]) and the measurement ([`MEASUREMENT`]), and the run's
/// image steps, shared or compared ([`crate::steps`]). They are of the
/// project's own and no input of a run's, so a program the driver starts
/// is not handed them of the caller's (`crate::inputs::withheld`): the
/// runner hands each on itself, read once, in this one place ([`placed`]),
/// beside the variables of cargo's configuration.
pub const PLACED: [&str; 7] = [
    ORACLES,
    crate::run::RECORDS_VARIABLE,
    crate::inputs::RUN,
    TIER,
    MEASUREMENT,
    crate::steps::SHARED,
    crate::steps::COMPARED,
];

/// The variable the dynamic loader takes the directories it searches
/// first from (`ld.so(8)`), which cargo gives every program it runs
/// ([`library_path`]), and which [`placed`] hands a test program the
/// driver starts itself as cargo gives it.
pub const LIBRARY_PATH: &str = "LD_LIBRARY_PATH";

/// The kinds of search path cargo's `-L` takes before a `=`
/// (`native=<directory>`), which cargo takes off a directory a build
/// script names before it puts it on the loader's path.
const SEARCH_KINDS: [&str; 5] = ["native", "crate", "dependency", "framework", "all"];

/// The variables a test's machines are told the broker in, as
/// `atomos_qemu::reservation` reads them: its socket, and the test's
/// account at it.
pub const BROKER: (&str, &str) = ("ATOMOS_MEMORY_BROKER", "ATOMOS_MEMORY_ACCOUNT");

/// What a test needs, in mebibytes: the most it held or reserved at once in
/// its last [`WINDOW`] measured runs in `tier`, as `history` keeps them --
/// a time's columns, the mebibytes where the seconds are -- or
/// [`UNMEASURED`] where it has none.
#[must_use]
pub fn needs(history: &[Fields<'_>], tier: &str, test: &str) -> u64 {
    needs_or(history, tier, test, UNMEASURED)
}

/// What a test needs, in mebibytes, as [`needs`] says it, but `unmeasured`
/// where `history` has none of its runs.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole count of mebibytes at or above nought, as the stage writes it"
)]
pub fn needs_or(history: &[Fields<'_>], tier: &str, test: &str, unmeasured: u64) -> u64 {
    let measured: Vec<u64> = history
        .iter()
        .filter(|row| {
            row.tier == tier.as_bytes()
                && row.name == test.as_bytes()
                && row.seconds >= 0.0
                && row.seconds.fract() == 0.0
        })
        .map(|row| row.seconds as u64)
        .collect();
    measured[measured.len().saturating_sub(WINDOW)..]
        .iter()
        .copied()
        .max()
        .unwrap_or(unmeasured)
}

/// A test to run, and how long it may run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    /// Its name.
    pub name: String,
    /// Its deadline, from its start.
    pub deadline: Duration,
}

/// What a run is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// How many tests run at once at most.
    pub jobs: usize,
    /// Where the kernel says what the run's machines have room for: the
    /// room, what it has free as the run starts, and what the host has
    /// free at each decision ([`room`]). Counted however many tests may run
    /// at once: a cap on their number never lets their machines past the
    /// memory.
    pub host: room::Host,
    /// The scope the stage laid its control groups in, where it did.
    pub scope: Option<PathBuf>,
    /// The program a test is born in its group by: the driver itself,
    /// `control-groups exec`.
    pub driver: PathBuf,
    /// The crate's directory, where each test runs.
    pub directory: PathBuf,
    /// What each test starts.
    pub starts: Starts,
    /// Where what each test said and how it came out are written.
    pub results: PathBuf,
    /// The memory, in mebibytes, that the host keeps free beside the tests
    /// as each is admitted, where the run admits by the host's free memory
    /// too ([`fits_free`]): the fuzz stage's runs. None where the room
    /// alone admits a test -- the acceptance tests, whose machines are
    /// admitted again by what the host has free as each reserves its
    /// memory.
    pub kept_free: Option<u64>,
    /// Where the broker's socket is made: the temporary directory where
    /// none is named.
    pub sockets: Option<PathBuf>,
    /// What the stage and the driver placed for every test ([`PLACED`]),
    /// each by its name, in that order (`placed`): handed on to each test,
    /// and the run's records among them where a failed test's record is
    /// kept (`Run::records`).
    pub placed: Vec<(&'static str, OsString)>,
    /// What cargo tells a program of the crate's package ([`told`]),
    /// handed to each test after what was placed ([`as_cargo_runs`]).
    pub told: Told,
}

/// What the tests of a run start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Starts {
    /// Each a test of the test program `binary`, by its name (`--exact`,
    /// one thread), an ignored one as such where `ignored` -- a
    /// measurement's; a failed one's record kept under the program's file
    /// name.
    Tests {
        /// The test program.
        binary: PathBuf,
        /// Whether the tests are ignored ones, run as such.
        ignored: bool,
    },
    /// Each a program of its own: `program` with the arguments `arguments`
    /// names for the test by its name, none where it names none; a failed
    /// one's record kept under `kept`.
    Programs {
        /// The program.
        program: PathBuf,
        /// Each test's arguments, by its name.
        arguments: BTreeMap<String, Vec<OsString>>,
        /// The name a failed test's record is kept under.
        kept: OsString,
    },
}

impl Starts {
    /// The program `test` starts, and its arguments.
    fn command(&self, test: &str) -> (&Path, Vec<OsString>) {
        match self {
            Self::Tests { binary, ignored } => {
                let mut arguments: Vec<OsString> = vec!["--exact".into(), test.into()];
                if *ignored {
                    arguments.extend(["--ignored".into(), "--nocapture".into()]);
                }
                arguments.push("--test-threads=1".into());
                (binary, arguments)
            }
            Self::Programs {
                program, arguments, ..
            } => (program, arguments.get(test).cloned().unwrap_or_default()),
        }
    }

    /// The name a failed test's record is kept under, beside the run's
    /// records.
    fn kept(&self) -> &std::ffi::OsStr {
        match self {
            Self::Tests { binary, .. } => binary.file_name().unwrap_or_default(),
            Self::Programs { kept, .. } => kept,
        }
    }
}

/// Whether a test of `estimate` mebibytes fits in what the host has
/// `free` now, in mebibytes, beside `kept` and what the running tests
/// were admitted at and have not yet touched, `untouched`: what the host's
/// free memory does not yet show. One always runs: where none runs, it
/// fits whatever the host has free, as the room admits one at least.
#[must_use]
pub fn fits_free(estimate: u64, free: u64, kept: u64, untouched: u64, running: usize) -> bool {
    running == 0 || estimate.saturating_add(kept).saturating_add(untouched) <= free
}

impl Run {
    /// Where a failed test's record is kept: the run's records, where the
    /// driver names them (`crate::run::RECORDS_VARIABLE`).
    fn records(&self) -> Option<&Path> {
        self.placed
            .iter()
            .find(|(name, _)| *name == crate::run::RECORDS_VARIABLE)
            .map(|(_, path)| Path::new(path))
    }
}

/// What went wrong with a run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The driver's own program, which bears a laid run's tests, could not
    /// be found.
    #[error("the driver's own program could not be found")]
    Driverless(#[source] std::io::Error),
    /// What the run's machines have room for could not be read.
    #[error("what the run's machines have room for could not be read")]
    Room(#[source] room::Error),
    /// What a test is handed could not be said.
    #[error("what a test is handed")]
    Unplaced(#[source] Unplaced),
    /// The broker's socket could not be made.
    #[error("the broker of the run's memory could not listen")]
    Broker {
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A test's end could not be waited for: the test, and why.
    #[error("the end of {0} could not be waited for")]
    Unwaited(String, #[source] std::io::Error),
    /// How a test came out could not be written: the test, the file, and
    /// why.
    #[error("how {test} came out could not be written to {path}", test = .0, path = .1.display())]
    Unwritten(String, PathBuf, #[source] std::io::Error),
    /// The run was ended by a signal.
    #[error("the run was ended by signal {0}, and its tests with it")]
    Interrupted(i32),
}

impl Error {
    /// The status the run ends with: a shell's for a signal, 128 and its
    /// number, and 1 for anything else.
    #[must_use]
    pub fn status(&self) -> u8 {
        match self {
            Self::Interrupted(signal) => u8::try_from(128 + signal).unwrap_or(u8::MAX),
            _ => 1,
        }
    }
}

/// A test running.
#[derive(Debug)]
struct Running {
    name: String,
    started: Started,
    began: Instant,
    deadline: Duration,
    /// Its groups, where the run is laid in control groups.
    groups: Option<[PathBuf; 2]>,
    /// How many processes of the run's own group the kernel had killed for
    /// want of memory as it started ([`room::Host::killed_for_memory`]), or
    /// why that is not known.
    kills: Result<u64, String>,
    /// What it was admitted at, in mebibytes.
    estimate: u64,
    /// The most its groups held at once, in mebibytes.
    peak: Option<u64>,
    /// Its requests waiting, and since when one has.
    waiting: usize,
    since: Option<Instant>,
    /// What it waited for room before.
    waited: Duration,
    /// What of its waiting was spent while every running test waited only
    /// for what other runs hold: counted against its deadline.
    unspared: Duration,
}

impl Running {
    /// What it has waited for room, until `now`.
    fn waited(&self, now: Instant) -> Duration {
        self.waited
            + self
                .since
                .map_or(Duration::ZERO, |since| now.saturating_duration_since(since))
    }

    /// A request of its began to wait at `now`.
    fn asked(&mut self, now: Instant) {
        self.since.get_or_insert(now);
        self.waiting += 1;
    }

    /// A request of its stopped waiting at `now`.
    fn answered(&mut self, now: Instant) {
        self.waiting = self.waiting.saturating_sub(1);
        let ended = self.since.take_if(|_| self.waiting == 0);
        self.waited += ended.map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
    }

    /// What its groups hold now, in mebibytes ([`Group::memory_held`]):
    /// none where it runs in no groups of its own. A group that cannot be
    /// read -- emptied as its test ended -- holds nothing.
    fn holding(&self) -> Option<u64> {
        self.groups.as_ref().map(|groups| {
            groups
                .iter()
                .filter_map(|group| Group::at(group.as_path()).memory_held().ok())
                .fold(0, u64::saturating_add)
                >> 20
        })
    }

    /// What it was admitted at and has not yet touched, in mebibytes: its
    /// estimate less what its groups hold now, never below nought; the
    /// whole estimate where it runs in no groups of its own, which cannot
    /// say what it touched.
    fn untouched(&self) -> u64 {
        self.estimate.saturating_sub(self.holding().unwrap_or(0))
    }

    /// Its processes ([`processes`]).
    fn processes(&self, host: &room::Host) -> Vec<u32> {
        processes(self.groups.as_ref(), self.started.pid(), host)
    }

    /// What it spent of the processor, in seconds: what its groups' processes
    /// spent ([`Group::processor_time`]) where it runs in groups of its own
    /// and they can be read, else what it and the descendants it waited for
    /// spent, as the driver reaped it; none where neither says.
    fn spent(&self) -> Option<f64> {
        self.groups
            .as_ref()
            .and_then(|groups| {
                groups
                    .iter()
                    .map(|group| {
                        Group::at(group.as_path())
                            .processor_time()
                            .map(atomos_syscall_process::process::ProcessorTime::total)
                    })
                    .sum::<Result<Duration, _>>()
                    .ok()
            })
            .or_else(|| self.started.processor())
            .map(|spent| spent.as_secs_f64())
    }

    /// Its groups' memory read, the most kept.
    fn measured(&mut self) {
        if let Some(held) = self.holding() {
            self.peak = Some(self.peak.unwrap_or(0).max(held));
        }
    }
}

/// A run under way.
struct Runner<'a> {
    run: &'a Run,
    /// The display the run says what it does through, its caller's.
    output: &'a Output,
    broker: Broker,
    events: Receiver<Event>,
    sender: Sender<Event>,
    ledger: Ledger,
    running: BTreeMap<Account, Running>,
    /// The requests waiting, each answered once granted or refused.
    answers: BTreeMap<Ticket, (Account, std::sync::Arc<UnixStream>)>,
    /// The requests waiting when the last look found the run stuck: where
    /// the next finds it stuck on the same, it is, and not a machine's end
    /// still on its way to the run.
    stuck: Option<Vec<Ticket>>,
    /// Whether the last look found every running test waiting only for
    /// what other runs hold ([`Ledger::waits_on_others`]).
    others: bool,
    /// When the last look was.
    looked_at: Instant,
    most: usize,
}

/// `tests` run as `run` says, each admitted by `estimate`, what the run
/// does said through `output`: the most that ran at once.
///
/// # Errors
///
/// Where the room could not be read, the broker could not listen, a test's
/// end could not be waited for or how it came out not written, or the run
/// was ended by a signal.
pub fn run(
    run: &Run,
    tests: Vec<Test>,
    estimate: impl Fn(&str) -> u64,
    output: &Output,
) -> Result<usize, Error> {
    let reading = run.host.read().map_err(Error::Room)?;
    let kept = run.host.kept().map_err(Error::Room)?;
    let (room, said) = run.host.room(&reading, kept);
    output.note(&said_room(run.host.name().as_deref(), room, said));
    let (sender, events) = mpsc::channel();
    let broker = Broker::listening(run.sockets.as_deref(), sender.clone())
        .map_err(|source| Error::Broker { source })?;
    let mut pending: VecDeque<(Test, u64)> = tests
        .into_iter()
        .map(|test| {
            let needs = estimate(&test.name);
            (test, needs)
        })
        .collect();
    if let Some(outgrown) = outgrown(run.host.name().as_deref(), room, &pending) {
        output.note(&outgrown);
    }
    let mut runner = Runner {
        run,
        output,
        broker,
        events,
        sender,
        ledger: Ledger::new(room),
        running: BTreeMap::new(),
        answers: BTreeMap::new(),
        stuck: None,
        others: false,
        looked_at: Instant::now(),
        most: 0,
    };
    let mut accounts: Account = 0;
    let mut look = Instant::now() + LOOK;
    loop {
        // What the host has free, read once a pass where the run admits by
        // it and a test may start.
        let free = match run.kept_free {
            Some(kept) if !pending.is_empty() && runner.running.len() < run.jobs.max(1) => {
                Some((run.host.read().map_err(Error::Room)?.least(), kept))
            }
            _ => None,
        };
        while runner.running.len() < run.jobs.max(1) {
            let untouched: u64 = runner
                .running
                .values()
                .map(Running::untouched)
                .fold(0, u64::saturating_add);
            let Some((test, needs)) = pending
                .iter()
                .position(|(_, needs)| {
                    runner.ledger.admits(*needs)
                        && free.is_none_or(|(free, kept)| {
                            fits_free(*needs, free, kept, untouched, runner.running.len())
                        })
                })
                .and_then(|next| pending.remove(next))
            else {
                break;
            };
            runner.started(accounts, test, needs)?;
            accounts += 1;
        }
        if runner.running.is_empty() {
            return Ok(runner.most);
        }
        match runner
            .events
            .recv_timeout(look.saturating_duration_since(Instant::now()))
        {
            Ok(event) => runner.handled(event)?,
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
        }
        runner.settled()?;
        if Instant::now() >= look {
            runner.looked(
                atomos_syscall_process::process::noted_signal()
                    .map(atomos_syscall_process::process::Signal::as_raw),
            )?;
            look = Instant::now() + LOOK;
        }
    }
}

impl Runner<'_> {
    /// `test` started under `account`, admitted at `needs`; one whose
    /// program could not be started is written as such, as a shell writes
    /// a program it cannot run.
    fn started(&mut self, account: Account, test: Test, needs: u64) -> Result<(), Error> {
        let run = self.run;
        let log = run.results.join(format!("{}.log", test.name));
        let unwritten = |source| Error::Unwritten(test.name.clone(), log.clone(), source);
        let file = File::create(&log).map_err(unwritten)?;
        let (binary, arguments) = run.starts.command(&test.name);
        // Read before the test starts, so that whatever it is killed by is
        // counted after.
        let kills = run
            .host
            .killed_for_memory()
            .map_err(|error| atomos_error::said(&error));
        let program = match &run.scope {
            Some(scope) => Program::new(&run.driver)
                .args(["control-groups", "exec"])
                .arg(scope)
                .args([test.name.as_str(), "--"])
                .arg(binary)
                .args(arguments),
            None => Program::new(binary).args(arguments),
        }
        .env(BROKER.0, self.broker.socket())
        .env(BROKER.1, account.to_string())
        .env(CASE, run.results.join(format!("{}.case", test.name)));
        let program = as_cargo_runs(program, &run.directory, &run.placed, &run.told);
        let started = match program.start(&file, None) {
            Ok(started) => started,
            Err(error) => {
                use std::io::Write as _;
                let mut file = file;
                writeln!(file, "{}", atomos_error::said(&error)).map_err(unwritten)?;
                return written(run, &test.name, &format!("{UNSTARTED} 0 - 0\n"));
            }
        };
        let groups = run.scope.as_ref().map(|scope| {
            [control_groups::TESTS, control_groups::BUILDS]
                .map(|group| scope.join(group).join(&test.name))
        });
        self.ledger.admit(account, needs);
        let ended = started.end_waiter();
        let (sender, scope, name) = (self.sender.clone(), run.scope.clone(), test.name.clone());
        std::thread::spawn(move || {
            ended();
            let at = Instant::now();
            // What the test left running -- a machine its test, ended at its
            // deadline, could not stop -- killed, before its memory is
            // given back.
            let emptied = scope.and_then(|scope| {
                control_groups::end(&scope, &name, control_groups::EMPTIED_WITHIN)
                    .err()
                    .map(|error| atomos_error::said(&error))
            });
            let _ = sender.send(Event::Ended(account, at, emptied));
        });
        self.running.insert(
            account,
            Running {
                name: test.name,
                started,
                began: Instant::now(),
                deadline: test.deadline,
                groups,
                kills,
                estimate: needs,
                peak: None,
                waiting: 0,
                since: None,
                waited: Duration::ZERO,
                unspared: Duration::ZERO,
            },
        );
        self.most = self.most.max(self.running.len());
        Ok(())
    }

    /// `event` taken into the ledger.
    fn handled(&mut self, event: Event) -> Result<(), Error> {
        let now = Instant::now();
        match event {
            Event::Asked {
                ticket,
                account,
                mebibytes,
                beside,
                answer,
            } => match self.ledger.ask(account, ticket, (mebibytes, beside)) {
                Ok(()) => {
                    if let Some(running) = self.running.get_mut(&account) {
                        running.asked(now);
                    }
                    self.answers.insert(ticket, (account, answer));
                }
                Err(Refusal::Unrun) => said(
                    &answer,
                    &broker::refused(&format!("no test of account {account} runs")),
                ),
                Err(Refusal::Larger { room }) => said(
                    &answer,
                    &broker::refused(&format!(
                        "{mebibytes} MiB is more than the run's room of {room} MiB on {}, which \
                         the run said as it started: the machine never fits there, and is not \
                         waited for",
                        on(self.run.host.name().as_deref()),
                    )),
                ),
            },
            Event::Unread { said: line, answer } => said(
                &answer,
                &broker::refused(&format!(
                    "{line:?} is no request: reserve <account> <mebibytes> [apart]"
                )),
            ),
            Event::Gone(ticket) => {
                self.ledger.release(ticket);
                self.unanswered(ticket, now);
            }
            Event::Ended(account, at, emptied) => self.ended(account, at, emptied.as_deref())?,
        }
        Ok(())
    }

    /// The request of `ticket` waits no more: taken from those waiting.
    fn unanswered(&mut self, ticket: Ticket, now: Instant) -> Option<std::sync::Arc<UnixStream>> {
        let (account, answer) = self.answers.remove(&ticket)?;
        if let Some(running) = self.running.get_mut(&account) {
            running.answered(now);
        }
        Some(answer)
    }

    /// The requests the ledger grants now, by what the host has free now
    /// and what each running test's machines hold, answered. Nothing is
    /// read where nothing waits.
    fn settled(&mut self) -> Result<(), Error> {
        if self.answers.is_empty() {
            return Ok(());
        }
        let host = &self.run.host;
        let reading = host.read().map_err(Error::Room)?;
        let free = Free {
            mebibytes: reading.least(),
            own: reading.own,
            resident: self
                .running
                .iter()
                .map(|(account, running)| (*account, host.machines(&running.processes(host))))
                .collect(),
        };
        let now = Instant::now();
        let granted = self.ledger.granted(&free);
        for answer in granted
            .into_iter()
            .filter_map(|ticket| self.unanswered(ticket, now))
        {
            said(&answer, broker::GRANTED);
        }
        Ok(())
    }

    /// The requests the ledger refuses, answered, where this look and the
    /// last found the run stuck on the same requests.
    fn unstuck(&mut self) {
        let now = Instant::now();
        let stuck = self.ledger.stuck().then(|| self.ledger.waiting());
        if stuck.is_none() || stuck != self.stuck {
            self.stuck = stuck;
            return;
        }
        self.stuck = None;
        let why = broker::refused(&format!(
            "every running test waits for room in {} MiB, and no machine will end to free it: \
             this test's machines are refused",
            self.ledger.room()
        ));
        let refused = self.ledger.refused();
        for answer in refused
            .into_iter()
            .filter_map(|ticket| self.unanswered(ticket, now))
        {
            said(&answer, &why);
        }
    }

    /// Every running test's memory read and its deadline held to, moved by
    /// what it waited for room -- but for what it waited while every test
    /// waited only for what other runs hold, said as that begins -- and a
    /// run stuck since the last look unstuck; on `signal`, one the run
    /// noted, every test ended as the runner is dropped.
    fn looked(&mut self, signal: Option<i32>) -> Result<(), Error> {
        if let Some(signal) = signal {
            return Err(Error::Interrupted(signal));
        }
        self.unstuck();
        let now = Instant::now();
        let since = now.saturating_duration_since(self.looked_at);
        self.looked_at = now;
        let others = self.ledger.waits_on_others();
        if others && !self.others {
            self.output.note(&format!(
                "every running test waits for memory that only other runs hold -- the host's \
                 free memory, or what a control group shared with them has left -- and none of \
                 this run's ends to free it: the wait counts against each test's deadline \
                 until a machine is granted ({} waiting)",
                self.ledger.waiting().len()
            ));
        }
        self.others = others;
        for running in self.running.values_mut() {
            running.measured();
            if others && running.waiting > 0 {
                running.unspared += since;
            }
            let within = (running.deadline + running.waited(now)).saturating_sub(running.unspared);
            unwaited(running.started.hold_to(within), &running.name)?;
        }
        Ok(())
    }

    /// The test of `account` ended `now`: reaped, how it came out written,
    /// and its memory given back.
    fn ended(
        &mut self,
        account: Account,
        now: Instant,
        emptied: Option<&str>,
    ) -> Result<(), Error> {
        let Some(mut running) = self.running.remove(&account) else {
            return Ok(());
        };
        running.measured();
        let exit = unwaited(running.started.waited(), &running.name)?;
        let within = (running.deadline + running.waited(now)).saturating_sub(running.unspared);
        let status = if running.started.overran(within) {
            OVERRAN
        } else {
            exit.status()
        };
        let waited = running.waited(now);
        let seconds = now
            .saturating_duration_since(running.began)
            .saturating_sub(waited);
        let reserved = self.ledger.end(account);
        self.answers.retain(|_, (owner, _)| *owner != account);
        if let Some(emptied) = emptied {
            self.output.error(&format!("{}: {emptied}", running.name));
        }
        let killed = killed(self.run, &running);
        let spared = said_killed(self.run, &running.name, &killed, status, self.output)?;
        // The most a test held or reserved is its need only where nothing
        // of it was killed for memory: one killed half way held no more
        // than it had reached, and its machines not yet started reserved
        // nothing.
        let peak = match (spared, running.peak, reserved) {
            (false, ..) | (true, None, 0) => "-".to_owned(),
            (true, peak, reserved) => peak.unwrap_or(0).max(reserved).to_string(),
        };
        let spent = running
            .spent()
            .map_or_else(|| "-".to_owned(), |spent| format!("{spent:.3}"));
        let done = format!(
            "{status} {:.3} {peak} {:.3} {spent}\n",
            seconds.as_secs_f64(),
            waited.as_secs_f64()
        );
        written(self.run, &running.name, &done)?;
        if status != 0
            && let Some(records) = self.run.records()
        {
            let kept = records.join(self.run.starts.kept()).join(&running.name);
            if let Err(error) = kept_in(&kept, &self.run.results, &running.name, &done) {
                self.output.error(&format!(
                    "what {} said could not be kept in {}: {}",
                    running.name,
                    kept.display(),
                    atomos_error::said(&error)
                ));
            }
        }
        Ok(())
    }
}

/// What a run on `host` with `room` mebibytes says as it starts where the
/// largest estimate among its `tests` is more than the room: its room on
/// the host by name is too small for that test, which runs alone, and a
/// machine of it larger than the room is refused -- said once, before the
/// stage builds and refuses test after test. None where every estimate
/// fits.
fn outgrown(host: Option<&str>, room: u64, tests: &VecDeque<(Test, u64)>) -> Option<String> {
    let (largest, needs) = tests
        .iter()
        .reduce(|largest, test| if test.1 > largest.1 { test } else { largest })?;
    let over = tests.iter().filter(|(_, needs)| *needs > room).count();
    (*needs > room).then(|| {
        format!(
            "the run's room on {}, {}, is too small for {over} of its {} test(s): the largest, {}, \
             is estimated at {} -- the most it held or reserved at once in its last runs, ten \
             gibibytes where it never ran; each runs alone, and a machine larger than the room \
             is refused",
            on(host),
            room::gibibytes(room),
            tests.len(),
            largest.name,
            room::gibibytes_above(*needs)
        )
    })
}

/// Where a run is: on the machine `host` names, or on this host where it
/// names none.
fn on(host: Option<&str>) -> String {
    host.map_or_else(|| "this host".to_owned(), str::to_owned)
}

/// What the run on `host` says of its `room`, in mebibytes, and what
/// `said` it: the figure the stage's log keeps, and where it came from.
fn said_room(host: Option<&str>, room: u64, said: room::Said<'_>) -> String {
    let source = match said {
        room::Said::Own(group) => format!(
            "what the run's own control group {} has left of its bound",
            group.display()
        ),
        room::Said::Shared(group, bound) => format!(
            "the bound of {}, which the run shares with others ({})",
            group.display(),
            room::gibibytes(bound >> 20)
        ),
        room::Said::Host(kept) => format!(
            "the host's memory, {}, less what it keeps beside its guests: {} of data waiting to \
             be written, {} the kernel holds and keeps free, and {} the build's working set; no \
             control group bounds the run tighter",
            room::gibibytes(kept.total),
            room::gibibytes(kept.dirty),
            room::gibibytes(kept.kernel),
            room::gibibytes(kept.working)
        ),
    };
    format!(
        "the machines' room on {}: {}, {source}; what the host has free, and what every bounded \
         group has left, is read at every grant",
        on(host),
        room::gibibytes(room)
    )
}

/// The processes of a test whose first is `pid`: those of its `groups`,
/// where it runs in any, else `pid` and its descendants
/// ([`room::Host::descendants`]). A group that cannot be read has none.
fn processes(groups: Option<&[PathBuf; 2]>, pid: u32, host: &room::Host) -> Vec<u32> {
    match groups {
        Some(groups) => groups
            .iter()
            .filter_map(|group| control_groups::processes(group).ok())
            .flatten()
            .collect(),
        None => host.descendants(pid),
    }
}

/// Within what the kernel kills for want of memory: the tightest bound
/// over the run ([`room::Host::bounding`]), else the host's memory.
fn within(bounding: Option<(&Path, u64)>) -> String {
    bounding.map_or_else(
        || "the host's memory".to_owned(),
        |(group, _)| format!("the bound of {}", group.display()),
    )
}

/// The words that stand beside the red of a test the kernel killed
/// processes of for want of memory: its red says nothing of the code it
/// tests.
const NO_VERDICT: &str = "no verdict: its machine was killed for memory";

/// What the kernel's out-of-memory killer killed for want of memory while
/// a test ran, as far as it is known.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Killed {
    /// Its count read in each place: of the test's own groups (`oom_kill`
    /// of their `memory.events`), nought where it has none; and of the
    /// run's own group, from as the test started to as it ended.
    Counted {
        /// In the test's own groups.
        own: u64,
        /// In the run's own group, as the test started and as it ended.
        window: (u64, u64),
    },
    /// A count that could not be read, and why.
    Unknown(String),
}

/// What the kernel killed for want of memory while `running` ran: in its
/// own groups, where it has any, and in the run's own group -- where a test
/// in no group of its own runs, and its machines with it -- between its
/// start and its end; a kill there counts for every test that ran
/// meanwhile, as the kernel does not say whose it was.
fn killed(run: &Run, running: &Running) -> Killed {
    let mut own = 0;
    for group in running.groups.iter().flatten() {
        match Group::at(group).memory_events() {
            Ok(events) => own += events.oom_kill,
            Err(error) => return Killed::Unknown(atomos_error::said(&error)),
        }
    }
    let ended = run.host.killed_for_memory();
    match (&running.kills, ended) {
        (Ok(started), Ok(ended)) => Killed::Counted {
            own,
            window: (*started, ended),
        },
        (Err(why), _) => Killed::Unknown(why.clone()),
        (_, Err(error)) => Killed::Unknown(atomos_error::said(&error)),
    }
}

/// Whether `test` is known to have been spared by the kernel's
/// out-of-memory killer, by what it `killed`. A kill is said after what
/// the test said (`<results>/<test>.log`) and through `output`, the
/// stage's display: where the run's bound is reached the kernel kills in
/// the run's own groups, and a machine killed so ends without a word,
/// which its test reads as a machine that stopped answering. Where the test failed --
/// `status`, how it came out, not nought -- the words [`NO_VERDICT`] begin
/// what is said: the stage prints what the test said above its red. A
/// count that cannot be read is said through `output`, and the test is
/// not known to be spared.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log appended a sentence on the build host: no state of a machine, in no image (§5d rule 52)"
)]
fn said_killed(
    run: &Run,
    test: &str,
    killed: &Killed,
    status: i32,
    output: &Output,
) -> Result<bool, Error> {
    let (own, (started, ended)) = match killed {
        Killed::Counted { own, window } => (*own, *window),
        Killed::Unknown(why) => {
            output.error(&format!(
                "{test}: whether the kernel killed any of its processes for want of memory is \
                 not known, and the most it held is not kept as its need: {why}"
            ));
            return Ok(false);
        }
    };
    let within = within(run.host.bounding());
    let mut parts = Vec::new();
    if own > 0 {
        parts.push(format!(
            "the kernel killed {own} of this test's processes for want of memory within {within} \
             (oom_kill of its groups' memory.events)"
        ));
    }
    if ended > started {
        parts.push(format!(
            "the kernel killed {} of the processes in the run's own group for want of memory \
             within {within} while this test ran (oom_kill of its memory.events, {started} as it started \
             and {ended} as it ended)",
            ended - started
        ));
    }
    if parts.is_empty() {
        return Ok(true);
    }
    let what = format!(
        "{}: a machine of the test's that ended without a word may have been killed so, rather \
         than hang; the most it held is not kept as its need",
        parts.join("; ")
    );
    let sentence = if status == 0 {
        what
    } else {
        format!("{NO_VERDICT} -- {what}")
    };
    let log = run.results.join(format!("{test}.log"));
    std::fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .and_then(|mut file| {
            use std::io::Write as _;
            writeln!(file, "{sentence}")
        })
        .map_err(|source| Error::Unwritten(test.to_owned(), log, source))?;
    output.error(&format!("{test}: {sentence}"));
    Ok(false)
}

/// A failed `test`'s record kept in `kept`: what it said, in `results`, as
/// `output.log`, every secret withheld by the one redaction of evidence
/// (`atomos_secret_patterns::withheld`), and how it came out, `done`, as
/// `ended`.
fn kept_in(kept: &Path, results: &Path, test: &str, done: &str) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(kept)?;
    let said = std::fs::read(results.join(format!("{test}.log")))?;
    std::fs::write(
        kept.join("output.log"),
        atomos_secret_patterns::withheld("output.log", &said),
    )?;
    std::fs::write(kept.join("ended"), done)
}

/// What the kernel answered to a wait for `test`, its error made the run's.
fn unwaited<T>(answered: Result<T, std::io::Error>, test: &str) -> Result<T, Error> {
    answered.map_err(|source| Error::Unwaited(test.to_owned(), source))
}

/// `answer` said on `stream`: a machine that is gone hears nothing.
fn said(mut stream: &UnixStream, answer: &str) {
    use std::io::Write as _;
    let _ = stream.write_all(answer.as_bytes());
}

/// How `test` came out, `done`, written to `<results>/<test>.done`.
fn written(run: &Run, test: &str, done: &str) -> Result<(), Error> {
    let path = run.results.join(format!("{test}.done"));
    std::fs::write(&path, done).map_err(|source| Error::Unwritten(test.to_owned(), path, source))
}

/// What a misused `acceptance` says.
pub const USAGE: &str = "acceptance takes <memory> <tier> <jobs> <scope|-> <directory> <binary> \
                         <results> [--ignored], each test's deadline in seconds and its name on \
                         standard input, a tab between, a line each";

/// `cargo xtask acceptance <memory> <tier> <jobs> <scope|-> <directory>
/// <binary> <results> [--ignored]`: the tests named on standard input run
/// ([`run`]) in the room this process's own control group and the host
/// leave ([`room`]), each estimated by the history of what it held in
/// `<memory>` ([`needs`]); answers the most that ran at once.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (asked, ignored) = match words.as_slice() {
        [asked @ .., "--ignored"] => (asked, true),
        asked => (asked, false),
    };
    let [memory, tier, jobs, scope, directory, binary, results] = asked else {
        output.error(USAGE);
        return ExitCode::from(crate::task::USAGE);
    };
    let Ok(jobs) = jobs.parse::<usize>() else {
        output.error(USAGE);
        return ExitCode::from(crate::task::USAGE);
    };
    let mut listed = String::new();
    let tests = std::io::Read::read_to_string(&mut std::io::stdin(), &mut listed)
        .ok()
        .and_then(|_| listed.lines().map(test).collect::<Option<Vec<Test>>>());
    let Some(tests) = tests else {
        output.error(USAGE);
        return ExitCode::from(crate::task::USAGE);
    };
    let Some(history) = memory_kept(Path::new(memory), output) else {
        return ExitCode::FAILURE;
    };
    let fields = history::fields(&history);
    answered(
        |driver, host| {
            let (placed, told) =
                handed(Path::new(directory), Path::new(binary)).map_err(Error::Unplaced)?;
            Ok(Run {
                jobs,
                host,
                scope: (*scope != "-").then(|| PathBuf::from(scope)),
                driver,
                directory: PathBuf::from(directory),
                starts: Starts::Tests {
                    binary: PathBuf::from(binary),
                    ignored,
                },
                results: PathBuf::from(results),
                kept_free: None,
                sockets: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
                placed,
                told,
            })
        },
        tests,
        |test| needs(&fields, tier, test),
        output,
    )
}

/// The history of what a run's tests held, kept in `memory` as the stage
/// keeps it, its level begun anew where it was of an older form, said
/// once through `output`; none where it cannot be read, said.
pub(crate) fn memory_kept(memory: &Path, output: &Output) -> Option<Vec<u8>> {
    match history::read(memory) {
        Ok(read) => {
            if read.left_behind
                && let Some(said) = history::begun_anew(&[memory])
            {
                output.note(&said);
            }
            Some(read.kept)
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            None
        }
    }
}

/// `tests` run ([`run`]) as `made` makes the run of this driver, `driver`,
/// on this host, `host`, or says why it cannot, each admitted by
/// `estimate`, a signal the run is sent noted: the most that ran at once
/// answered through `output`, or the run's error said and its status the
/// process's.
pub(crate) fn answered(
    made: impl FnOnce(PathBuf, room::Host) -> Result<Run, Error>,
    tests: Vec<Test>,
    estimate: impl Fn(&str) -> u64,
    output: &Output,
) -> ExitCode {
    let run = std::env::current_exe()
        .map_err(Error::Driverless)
        .and_then(|driver| {
            let host = room::Host::of(&crate::machine::Kernel::this()).map_err(Error::Room)?;
            made(driver, host)
        });
    let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
    match run.and_then(|run| self::run(&run, tests, estimate, output)) {
        Ok(most) => {
            output.answer(&format!("{most}\n"));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::from(error.status())
        }
    }
}

/// The workspace's configuration of cargo's, beneath the directory cargo
/// finds it in.
pub const CONFIGURATION: &str = ".cargo/config.toml";

/// Why what a test is handed could not be said.
#[derive(Debug, thiserror::Error)]
pub enum Unplaced {
    /// cargo's configuration could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// Its file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// cargo's configuration does not read.
    #[error("{}", path.display())]
    Configuration {
        /// Its file.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_cargo::configuration::Malformed,
    },
    /// A directory a build script named to the linker holds the separator
    /// of the loader's path, `:`, and cannot be on it.
    #[error(
        "{} holds a `:`, which the loader's path {LIBRARY_PATH} separates directories by",
        path.display()
    )]
    Unsearchable {
        /// The directory.
        path: PathBuf,
    },
    /// The compiler could not be asked where the toolchain's libraries
    /// are.
    #[error("rustc could not be asked where the toolchain's libraries are")]
    Unasked(#[source] crate::process::Error),
    /// The compiler did not say where the toolchain's libraries are.
    #[error("rustc --print target-libdir ended with status {status}: {said}")]
    Toolchain {
        /// Its status.
        status: i32,
        /// What it said on its errors.
        said: String,
    },
    /// cargo could not say the workspace's packages.
    #[error("what cargo tells a program of its package")]
    Packages(#[source] crate::deps::metadata::Error),
    /// A test program's crate is no member of its workspace.
    #[error("{} holds no member of the workspace cargo says", directory.display())]
    Unpackaged {
        /// The crate's directory.
        directory: PathBuf,
    },
}

/// Every variable [`placed`] may hand a test, by name: [`PLACED`], the
/// loader's path ([`LIBRARY_PATH`]), then those cargo's configuration may
/// give ([`atomos_cargo::configuration::ENVIRONMENT`]) -- what a process
/// the driver starts on its way to a test hands on of its own environment
/// (`cargo xtask flakes enter`).
pub fn placed_names() -> impl Iterator<Item = &'static str> {
    PLACED
        .into_iter()
        .chain([LIBRARY_PATH])
        .chain(atomos_cargo::configuration::ENVIRONMENT)
}

/// The directories the build scripts of a build named to the linker
/// (`cargo:rustc-link-search`) that cargo puts first on the loader's path
/// of every program it runs, as cargo's messages of the build say them
/// (`--message-format=json`, each `build-script-executed`'s
/// `linked_paths`), as cargo puts them there: every one the build's scripts
/// named, each once, ordered as written -- the kind of search path before
/// a `=` among it -- path by path, as cargo keeps them in an ordered set;
/// then the kind taken off where one leads (`native=` and its like, each
/// of `SEARCH_KINDS`), each inside `output`, the directory cargo lays the
/// build's profile in (`<target>/debug` for the test profile), kept and
/// every other passed over -- a directory of the machine's own, which cargo
/// leaves out (The Cargo Book, "Environment variables", "Dynamic library
/// paths"). A directory named under two kinds is there twice, as cargo
/// gives it. A line that is no message of cargo's is passed over, as
/// [`crate::flakes::units`] passes it over.
#[must_use]
pub fn linked(messages: &str, output: &Path) -> Vec<PathBuf> {
    let mut named: BTreeSet<PathBuf> = BTreeSet::new();
    for line in messages.lines() {
        let Ok(message) = atomos_json::from_str::<atomos_json::Value>(line) else {
            continue;
        };
        if message["reason"] != "build-script-executed" {
            continue;
        }
        if let Some(paths) = message["linked_paths"].as_array() {
            named.extend(
                paths
                    .iter()
                    .filter_map(atomos_json::Value::as_str)
                    .map(PathBuf::from),
            );
        }
    }
    named
        .iter()
        .map(|said| {
            // Each was made of text: read back, nothing of it is lost.
            let said = said.to_string_lossy();
            PathBuf::from(
                said.split_once('=')
                    .filter(|(kind, _)| SEARCH_KINDS.contains(kind))
                    .map_or(said.as_ref(), |(_, directory)| directory),
            )
        })
        .filter(|directory| directory.starts_with(output))
        .collect()
}

/// What a test program the driver starts itself -- not through cargo: an
/// acceptance run's, a flakes round's, a budget's -- is handed beside the
/// job's environment, the one place that says it, as `variable` reads the
/// environment: what the stage and the driver placed for every test
/// ([`PLACED`]), each variable that names anything, in that order; then
/// the loader's path ([`LIBRARY_PATH`]): the directories `linked` in their
/// order, where it names any -- cargo's path of every program it runs
/// ([`library_path`]), so that a program linked against a library of the
/// sysroot finds it, as under `cargo test`. cargo puts the caller's own
/// path behind them; no program the driver starts is handed the caller's
/// (`crate::process`, which withholds it as the runner's): cargo's
/// directories alone, the driver's own reading of its build.
/// Then what cargo's own test run would hand it of cargo's configuration,
/// a program started in `directory` -- the variables cargo gives every
/// program it runs ([`atomos_cargo::configuration::Settings::environment`],
/// the one reader of the file), from [`CONFIGURATION`] in `directory` or
/// the nearest directory above it, the workspace's, against which a path
/// of `relative = true` is resolved; each where the caller sets none of
/// its own, as cargo gives one only where its environment has none, and
/// every one of the project's own (`ATOMOS_*`, the sysroot's) in every
/// case, as no program the driver starts is handed the caller's
/// (`crate::inputs::withheld`) and cargo, started by a job, so gives it.
/// Where no directory holds the file, nothing of cargo's, as cargo then
/// gives none. cargo also reads a configuration in its home and above the
/// workspace; the deps stage holds every one the index holds to the keys
/// the repository uses (decision 0149), and the workspace's alone names
/// any.
///
/// # Errors
///
/// [`Unplaced`]: a directory of `linked` that cannot be on the loader's
/// path, or cargo's configuration could not be read, or does not read as
/// the deps stage reads it.
pub fn placed(
    directory: &Path,
    linked: &[PathBuf],
    variable: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Vec<(&'static str, OsString)>, Unplaced> {
    let mut placed: Vec<(&'static str, OsString)> = PLACED
        .into_iter()
        .filter_map(|name| {
            variable(name)
                .filter(|value| !value.is_empty())
                .map(|value| (name, value))
        })
        .collect();
    if let Some(unsearchable) = linked
        .iter()
        .find(|path| path.as_os_str().as_encoded_bytes().contains(&b':'))
    {
        return Err(Unplaced::Unsearchable {
            path: unsearchable.clone(),
        });
    }
    if !linked.is_empty() {
        let mut path = OsString::new();
        for (index, directory) in linked.iter().enumerate() {
            if index > 0 {
                path.push(":");
            }
            path.push(directory);
        }
        placed.push((LIBRARY_PATH, path));
    }
    let directory = std::path::absolute(directory).map_err(|source| Unplaced::Read {
        path: directory.join(CONFIGURATION),
        source,
    })?;
    let Some(workspace) = directory
        .ancestors()
        .find(|above| above.join(CONFIGURATION).exists())
    else {
        return Ok(placed);
    };
    let path = workspace.join(CONFIGURATION);
    let text = std::fs::read_to_string(&path).map_err(|source| Unplaced::Read {
        path: path.clone(),
        source,
    })?;
    let settings =
        atomos_cargo::configuration::read(&text, atomos_cargo::configuration::Processor::Any)
            .map_err(|source| Unplaced::Configuration { path, source })?;
    placed.extend(
        settings
            .environment(workspace)
            .into_iter()
            .filter(|(name, _)| {
                crate::inputs::withheld(std::ffi::OsStr::new(name)) || variable(name).is_none()
            }),
    );
    Ok(placed)
}

/// The directories cargo puts on the loader's path ([`LIBRARY_PATH`]) of
/// every program it runs, in its order (The Cargo Book, "Environment
/// variables", "Dynamic library paths"): those the build's scripts named
/// inside the profile's directory ([`linked`]), then the profile's
/// directory itself, `profile`, where it is known, then the toolchain's
/// libraries for the host, `toolchain` ([`toolchain`]).
#[must_use]
pub fn library_path(linked: &[PathBuf], profile: Option<&Path>, toolchain: &Path) -> Vec<PathBuf> {
    linked
        .iter()
        .map(PathBuf::as_path)
        .chain(profile)
        .chain([toolchain])
        .map(Path::to_path_buf)
        .collect()
}

/// The profile's directory a test program at `binary` was built in, where
/// cargo laid it: `<target>/<profile>/deps/<program>` (The Cargo Book,
/// "Build cache").
#[must_use]
pub fn profile_of(binary: &Path) -> Option<&Path> {
    binary
        .parent()
        .filter(|directory| directory.file_name() == Some(std::ffi::OsStr::new("deps")))
        .and_then(Path::parent)
}

/// How long the compiler may take to say where its libraries are: it reads
/// no source.
const ASKED_WITHIN: Duration = Duration::from_secs(60);

/// The directory of the toolchain's libraries for the host,
/// `<sysroot>/lib/rustlib/<host>/lib`, as the compiler cargo runs in
/// `directory` says it (`rustc --print target-libdir`): `RUSTC` where the
/// caller names one, as cargo takes it, and otherwise the `rustc` the path
/// finds, which rustup resolves to the toolchain of `directory` as it does
/// cargo.
///
/// # Errors
///
/// [`Unplaced::Unasked`] where it could not be started,
/// [`Unplaced::Toolchain`] where it failed.
pub fn toolchain(directory: &Path) -> Result<PathBuf, Unplaced> {
    target_libdir(
        Program::new(std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc")))
            .current_dir(directory),
    )
}

/// The directory of the toolchain's libraries for the host, as `rustc`
/// says it ([`toolchain`]).
fn target_libdir(rustc: Program) -> Result<PathBuf, Unplaced> {
    let said = rustc
        .args(["--print", "target-libdir"])
        .output(ASKED_WITHIN)
        .map_err(Unplaced::Unasked)?;
    if !said.exit.success() {
        return Err(Unplaced::Toolchain {
            status: said.exit.status(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    let mut path = said.output;
    while path.last() == Some(&b'\n') {
        path.pop();
    }
    Ok(PathBuf::from(OsString::from_vec(path)))
}

/// What the build script of each package set for its package's programs
/// (`cargo::rustc-env`), by cargo's ID of the package, as cargo's messages
/// of the build say it (`--message-format=json`, each
/// `build-script-executed`'s `env`), in the order said: cargo hands it to
/// every program of the package it runs. A line that is no message of
/// cargo's is passed over, as [`linked`] passes it over.
#[must_use]
pub fn scripts(messages: &str) -> Scripts {
    let mut set = BTreeMap::new();
    for line in messages.lines() {
        let Ok(message) = atomos_json::from_str::<atomos_json::Value>(line) else {
            continue;
        };
        if message["reason"] != "build-script-executed" {
            continue;
        }
        let (Some(package), Some(pairs)) =
            (message["package_id"].as_str(), message["env"].as_array())
        else {
            continue;
        };
        let pairs: Vec<(OsString, OsString)> = pairs
            .iter()
            .filter_map(|pair| Some((pair[0].as_str()?.into(), pair[1].as_str()?.into())))
            .collect();
        if !pairs.is_empty() {
            set.insert(package.to_owned(), pairs);
        }
    }
    set
}

/// What the build script of each package set for its package's programs,
/// by cargo's ID of the package: [`scripts`].
pub type Scripts = BTreeMap<String, Vec<(OsString, OsString)>>;

/// What cargo tells every program it runs of a package, by the package's
/// directory, the directory its manifest lies in: [`told`].
pub type Told = BTreeMap<PathBuf, Vec<(OsString, OsString)>>;

/// What cargo tells a program of each member of the workspace in
/// `directory`, as `cargo` says the members (`cargo metadata --no-deps`):
/// the variables of its package
/// ([`crate::flakes::enter::told`], by the names of
/// [`crate::flakes::enter::CARGO_TOLD`]), then what its build script set,
/// as `scripts` says it ([`scripts`]), by its directory.
///
/// # Errors
///
/// [`Unplaced::Packages`]: cargo could not say the members.
pub fn told(directory: &Path, cargo: &Program, scripts: &Scripts) -> Result<Told, Unplaced> {
    let members = crate::deps::metadata::members(directory, "the workspace", cargo)
        .map_err(Unplaced::Packages)?;
    Ok(members
        .members()
        .map(|package| {
            let told = crate::flakes::enter::told(package);
            let directory = PathBuf::from(&told[0].1);
            let variables = told
                .into_iter()
                .map(|(name, value)| (OsString::from(name), value))
                .chain(scripts.get(&package.id).into_iter().flatten().cloned())
                .collect();
            (directory, variables)
        })
        .collect())
}

/// What a test program is handed: what [`placed`] placed, and what cargo
/// tells it of its package ([`told`]).
type Handed = (Vec<(&'static str, OsString)>, Told);

/// What an acceptance run's tests of the crate in `directory`, by its
/// program `binary`, are handed: what [`placed`] places, the loader's path
/// cargo's of the profile the program was built in ([`profile_of`]) and of
/// the toolchain -- the stage's shell hands no build's messages, so no
/// build script's directory, and no acceptance test program links a
/// library of the sysroot's --, and what cargo tells a program of the
/// crate's package ([`told`]), no build script's variables among it.
fn handed(directory: &Path, binary: &Path) -> Result<Handed, Unplaced> {
    let path = library_path(&[], profile_of(binary), &toolchain(directory)?);
    let placed = placed(directory, &path, &|name| std::env::var_os(name))?;
    let told = told(directory, &Program::cargo(), &Scripts::new())?;
    if !std::path::absolute(directory).is_ok_and(|directory| told.contains_key(&directory)) {
        return Err(Unplaced::Unpackaged {
            directory: directory.to_owned(),
        });
    }
    Ok((placed, told))
}

/// `program`, which a process of the driver's becomes or starts on its way
/// to a test program (`cargo xtask flakes enter`, `cargo xtask
/// control-groups exec`), handed on of this process's own environment what
/// [`as_cargo_runs`] handed it by name -- what cargo tells a program of its
/// package ([`crate::flakes::enter::CARGO_TOLD`]) and what was placed
/// ([`placed_names`]) -- which `crate::process` would otherwise withhold
/// as the runner's or as the project's own.
#[must_use]
pub fn handed_on(program: Program) -> Program {
    crate::flakes::enter::CARGO_TOLD
        .into_iter()
        .chain(placed_names())
        .fold(program, |program, name| match std::env::var_os(name) {
            Some(value) => program.env(name, value),
            None => program,
        })
}

/// `program`, which starts a test program of the crate in `directory` --
/// the test program itself, or a program of the driver's that starts it
/// and hands it what it was handed ([`handed_on`]) -- as every test
/// program the driver
/// starts itself rather than through cargo is started, this the one place
/// that says how (REQ-CI-6121): in its crate's directory, handed what
/// [`placed`] placed, then what cargo tells a program of its package
/// ([`told`], by the crate's directory). An acceptance run's programs, a
/// flakes round's and the listing of its tests, and a budget's are each
/// started by it.
#[must_use]
pub fn as_cargo_runs(
    program: Program,
    directory: &Path,
    placed: &[(&'static str, OsString)],
    told: &Told,
) -> Program {
    let package = std::path::absolute(directory)
        .ok()
        .and_then(|directory| told.get(&directory));
    let program = placed
        .iter()
        .fold(program, |program, (name, value)| program.env(name, value));
    package
        .into_iter()
        .flatten()
        .fold(program, |program, (name, value)| program.env(name, value))
        .current_dir(directory)
}

/// A line of standard input: a test's deadline in whole seconds, a tab,
/// its name.
fn test(line: &str) -> Option<Test> {
    let (seconds, name) = line.split_once('\t')?;
    Some(Test {
        name: name.to_owned(),
        deadline: Duration::from_secs(seconds.parse().ok()?),
    })
    .filter(|test| !test.name.is_empty())
}

#[cfg(test)]
mod tests;
