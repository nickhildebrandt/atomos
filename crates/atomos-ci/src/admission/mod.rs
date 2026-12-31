// SPDX-License-Identifier: Apache-2.0

//! A run of acceptance tests admitted by the memory their machines are
//! given: `cargo xtask __acceptance`, the effect stage's runner of its tests
//! (Q-188, Q-288), the measurements' and the release tier's machines'
//! alike.
//!
//! The stage's shell hands the tests over in the order they are to start
//! -- the slowest first -- each with its deadline, and the runner starts
//! them side by side, as many as the run's processors and memory allow:
//!
//! - **A test is admitted** by its need ([`need`]): the most it held or
//!   reserved at once in its last five runs in the tier, and where it was
//!   never measured, nothing of a figure -- where that fits beside the
//!   running tests -- the next in order that fits, where the next does not;
//!   one at least.
//! - **A test's machines are declared** by the test, in its own code,
//!   before the first starts (`atomos_testkit::qemu::declared`): what all
//!   it starts at once are given, and their QEMUs' own, which the run's
//!   broker grants once the run has room for it ([`broker`],
//!   `atomos_qemu::reservation`) -- a declaration larger than the room is
//!   refused then, naming the test, what it declared and the room, before
//!   any machine of it starts. The test is counted at the largest of its
//!   estimate, its declaration and its machines' reservations from then on
//!   ([`ledger`]): what its machines are given is the least it holds, and
//!   its history only ever raises that, never stands in for it.
//! - **A machine is admitted** by what it is given: before QEMU starts, the
//!   side that starts it reserves the whole memory the machine is given and
//!   QEMU's own beside it at the run's broker, holds it for as long as the
//!   machine lives, and waits until the host has it free -- `atomos test`
//!   the memory of every machine of a boot in one request before the first
//!   of them starts, the harness's `atomos_testkit::qemu::Machine` each
//!   machine's as it starts it. A machine of a test that declared none, or
//!   one that would take its test past its declaration, is refused before
//!   it starts, naming the test, what the machine needs and what was
//!   declared.
//! - **A test the run had to stop** has no verdict: where every running
//!   test waits for memory only the run's own would free -- an estimate was
//!   too low, of the machines or of the builds beside them -- the run ends
//!   the test admitted last that holds a reservation or a declaration
//!   ([`ledger::Ledger::refused`]). Its stop is said and counted as no
//!   verdict, kept in what it said and in the run's records, and it starts
//!   once more as a fresh run, in control groups of its own, admitted by
//!   what it was measured at by then ([`need::measured_after`]); stopped a
//!   second time it ends without a verdict. A test that ended by its own
//!   failure is never run again: only one the run ended by its signal is.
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
//! under `tests/` (`cargo xtask __control-groups enter`), is told its group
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
//! neither says; and on a second line, after [`PEAK`], what the kernel
//! counted as the most its two groups ever held (`memory.peak`, the page
//! cache among it), added, in mebibytes -- said beside the held measure,
//! which admits a test, never in its place, and both said in the run's log
//! as each test ends, `<test>: held <n> MiB, kernel peak <n> MiB`. A test
//! is told the file it names the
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
pub mod declarations;
pub mod ledger;
pub mod need;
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

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_syscall_process::control_group::Group;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_syscall_process::supervision::Started;

use crate::control_groups;
use crate::history;
use crate::process::Program;
use crate::task::{Misread, grammar, operand};
use broker::{Broker, Event};
use ledger::{Account, Free, Ledger, Refusal, Ticket};
use need::Need;

/// How often a test's memory is read and its deadline looked at: every two
/// seconds, as the stage always measured its tests.
pub const LOOK: Duration = Duration::from_secs(2);

/// The status a test ended at its deadline is written with: `timeout(1)`'s.
pub const OVERRAN: i32 = 124;

/// How long a test past its deadline is given to end by itself once its
/// machines were ended at the runner's look, before its group is: its
/// waits on them end as they do, and it fails and keeps its record, its
/// machines' consoles among it, which a test whose group is ended at once
/// never writes (roadmap M0.693). Measurement 0560 saw two tests so ended
/// end 1.2 s and 3.5 s after their machines, four consoles each kept: two
/// minutes is some thirty times the longer, for the consoles of a test
/// that ran for hours, and costs a test that ends by itself nothing.
pub const RECORDED_WITHIN: Duration = Duration::from_mins(2);

/// The status a test whose program could not be started is written with:
/// a shell's for a program it cannot run.
pub const UNSTARTED: i32 = 127;

/// The word the second line of a test's `<results>/<test>.done` begins
/// with, before the kernel's most of its groups in mebibytes, `-` where it
/// ran in none or one could not be read: what the stage's shell reads of
/// the file, its first line alone, stays as it was.
pub const PEAK: &str = "kernel-peak";

/// The variable a test is told its group under `builds/` in, which
/// `atomos_testkit::contention` reads.
pub const BUILDS: &str = "ATOMOS_ACCEPTANCE_BUILDS";

/// The variable a test is told the file it names the case it ran in, which
/// `atomos_testkit::case` writes: `<results>/<test>.case`.
pub const CASE: &str = "ATOMOS_ACCEPTANCE_CASE";

/// The variable a test is told the root of Debian's pinned programs in, as
/// the stage laid them out (`cargo xtask build oracles`, decision 0077) and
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
    /// `__control-groups enter`.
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
    /// Where the broker's socket is made: `/tmp` where none is named.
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
    /// What it was admitted by.
    need: Need,
    /// Whether the run ended it while every running test waited for memory
    /// only the run's own would free ([`Ledger::refused`]): stopped by the
    /// run, not by itself.
    cut: bool,
    started: Started,
    began: Instant,
    deadline: Duration,
    /// Its groups, where the run is laid in control groups.
    groups: Option<[PathBuf; 2]>,
    /// How many processes of the run's own group the kernel had killed for
    /// want of memory as it started ([`room::Host::killed_for_memory`]), or
    /// why that is not known.
    kills: Result<u64, String>,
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
    /// Its requests waiting within its declaration for its other
    /// reservations to end ([`Ledger::within_declarations`]), each with
    /// since when: none waits there longer than its deadline.
    within: BTreeMap<Ticket, Instant>,
    /// Whether its machines were ended as it ran past its deadline, so
    /// that it ends by itself and keeps its record ([`RECORDED_WITHIN`]).
    past: bool,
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
        self.need
            .estimate()
            .saturating_sub(self.holding().unwrap_or(0))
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

    /// Its processes ([`processes`]).
    fn processes(&self, host: &room::Host) -> Vec<u32> {
        // Once reaped, it has no ID, and none of its own descends from it.
        let pid = self
            .started
            .id()
            .map(|pid| pid.as_raw_nonzero().get().cast_unsigned());
        processes(self.groups.as_ref(), pid, host)
    }

    /// The kernel's own most of its groups (`memory.peak`, cgroup-v2.rst),
    /// added, in mebibytes: what they ever held, the page cache of files
    /// among it, from their making to now -- said beside the most it held
    /// ([`Running::peak`]), which admits it, never in its place (the
    /// coordinator's ruling of 2026-12-31 09:42: the held measure stays).
    /// None where it runs in no groups of its own, or where a group's
    /// cannot be read.
    fn kernel_peak(&self) -> Option<u64> {
        let groups = self.groups.as_ref()?;
        let mut sum = 0_u64;
        for group in groups {
            sum = sum.saturating_add(Group::at(group.as_path()).memory_peak().ok()?);
        }
        Some(sum >> 20)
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
    /// The tests not yet started, in order, each with what it is admitted
    /// by.
    pending: VecDeque<(Test, Need)>,
    /// The tests the run stopped once, by name: each runs once more, and
    /// has no verdict where it is stopped again.
    again: BTreeSet<String>,
    /// How many runs of tests had no verdict: the run stopped them.
    unjudged: usize,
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

/// `tests` run as `run` says, each admitted by what it `needs`, what the
/// run does said through `output`: the most that ran at once.
///
/// # Errors
///
/// Where the room could not be read, the broker could not listen, a test's
/// end could not be waited for or how it came out not written, or the run
/// was ended by a signal.
pub fn run(
    run: &Run,
    tests: Vec<Test>,
    needs: impl Fn(&str) -> Need,
    output: &Output,
) -> Result<usize, Error> {
    let reading = run.host.read().map_err(Error::Room)?;
    let kept = run.host.kept().map_err(Error::Room)?;
    let (room, said) = run.host.room(&reading, kept);
    output.note(&said_room(run.host.name().as_deref(), room, said));
    let (sender, events) = mpsc::channel();
    let broker = Broker::listening(run.sockets.as_deref(), sender.clone())
        .map_err(|source| Error::Broker { source })?;
    let pending: VecDeque<(Test, Need)> = tests
        .into_iter()
        .map(|test| {
            let need = needs(&test.name);
            (test, need)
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
        pending,
        again: BTreeSet::new(),
        unjudged: 0,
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
            Some(kept) if !runner.pending.is_empty() && runner.running.len() < run.jobs.max(1) => {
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
            let Some((test, need)) = runner
                .pending
                .iter()
                .position(|(_, need)| {
                    runner.ledger.admits(need.estimate())
                        && free.is_none_or(|(free, kept)| {
                            fits_free(need.estimate(), free, kept, untouched, runner.running.len())
                        })
                })
                .and_then(|next| runner.pending.remove(next))
            else {
                break;
            };
            runner.started(accounts, test, need)?;
            accounts += 1;
        }
        if runner.running.is_empty() {
            if runner.unjudged > 0 {
                output.note(&format!(
                    "{} run(s) of tests had no verdict: the run stopped them for room, as said above",
                    runner.unjudged
                ));
            }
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
    /// `test` started under `account`, admitted by `need`; one whose
    /// program could not be started is written as such, as a shell writes
    /// a program it cannot run. One that runs once more says what it says
    /// after what it said the first time, which says why it was stopped.
    fn started(&mut self, account: Account, test: Test, need: Need) -> Result<(), Error> {
        let run = self.run;
        let again = self.again.contains(&test.name);
        let log = run.results.join(format!("{}.log", test.name));
        let unwritten = |source| Error::Unwritten(test.name.clone(), log.clone(), source);
        let file = log_opened(&log, (again, true)).map_err(unwritten)?;
        let (binary, arguments) = run.starts.command(&test.name);
        // Read before the test starts, so that whatever it is killed by is
        // counted after.
        let kills = run
            .host
            .killed_for_memory()
            .map_err(|error| atomos_error::said(&error));
        // A test that runs once more is born in groups of its own: those of
        // its first run stay, emptied, until the scope ends
        // (`control_groups::end`), and a group is made once.
        let group = if again {
            format!("{}@{account}", test.name)
        } else {
            test.name.clone()
        };
        let program = match &run.scope {
            Some(scope) => Program::new(&run.driver)
                .args(["__control-groups", "enter"])
                .arg(scope)
                .arg(group.as_str())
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
                return written(run, &test.name, &format!("{UNSTARTED} 0 - 0\n{PEAK} -\n"));
            }
        };
        let groups = run.scope.as_ref().map(|scope| {
            [control_groups::TESTS, control_groups::BUILDS]
                .map(|parent| scope.join(parent).join(&group))
        });
        self.ledger.admit(account, need.estimate());
        let ended = started.end_waiter();
        let (sender, scope, name) = (self.sender.clone(), run.scope.clone(), group);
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
                need,
                cut: false,
                started,
                began: Instant::now(),
                deadline: test.deadline,
                groups,
                kills,
                peak: None,
                waiting: 0,
                since: None,
                waited: Duration::ZERO,
                unspared: Duration::ZERO,
                within: BTreeMap::new(),
                past: false,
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
                declares,
                answer,
            } => {
                let asked = if declares {
                    self.ledger.declare(account, ticket, mebibytes)
                } else if self.running.contains_key(&account)
                    && self.ledger.declared(account).is_none()
                {
                    Err(Refusal::Undeclared)
                } else {
                    self.ledger.ask(account, ticket, (mebibytes, beside))
                };
                match asked {
                    Ok(()) => {
                        if let Some(running) = self.running.get_mut(&account) {
                            running.asked(now);
                        }
                        self.answers.insert(ticket, (account, answer));
                    }
                    Err(refusal) => self.refused(account, mebibytes, declares, refusal, &answer),
                }
            }
            Event::Unread { said: line, answer } => said(
                &answer,
                &broker::refused(&format!(
                    "{line:?} is no request: reserve <account> <mebibytes> [apart], or \
                     declare <account> <mebibytes>"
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

    /// The request of `account` for `mebibytes` -- a declaration where it
    /// `declares` -- refused for `refusal`, answered on `answer`, and said
    /// by the run too, by the test's name, before any machine it asked for
    /// starts: its red is the host's or its declaration's, not its code's.
    fn refused(
        &self,
        account: Account,
        mebibytes: u64,
        declares: bool,
        refusal: Refusal,
        answer: &UnixStream,
    ) {
        let host = on(self.run.host.name().as_deref());
        let what = if declares {
            format!(
                "its machines, declared at {mebibytes} MiB, are refused before any of them starts"
            )
        } else {
            format!("a machine of it, needing {mebibytes} MiB, is refused before it starts")
        };
        let why = match refusal {
            Refusal::Unrun => format!("no test of account {account} runs"),
            Refusal::Larger { room } => format!(
                "{mebibytes} MiB is more than the run's room of {room} MiB on {host}, which the \
                 run said as it started: it never fits there, and is not waited for"
            ),
            Refusal::Redeclared => {
                format!("{mebibytes} MiB declared again: a test declares its machines once")
            }
            Refusal::Undeclared => format!(
                "{mebibytes} MiB asked before its test declared its machines: a test declares \
                 what they are given before the first starts (atomos_testkit::qemu::declared)"
            ),
            Refusal::Past { declared, reserved } => format!(
                "{mebibytes} MiB would take its test's machines past the {declared} MiB it \
                 declared, {reserved} MiB of them held or asked for already"
            ),
            Refusal::Within {
                declared,
                held,
                ending: false,
            } => format!(
                "{mebibytes} MiB would wait within the {declared} MiB its test declared for \
                 its machines, which hold {held} MiB of them, and what it waits for was asked \
                 beside it, not apart: that stands until it is up, so it never fits -- \
                 machines that stand at once are declared together"
            ),
            Refusal::Within {
                declared,
                held,
                ending: true,
            } => format!(
                "{mebibytes} MiB waited within the {declared} MiB its test declared for its \
                 machines, which hold {held} MiB of them, as long as the test's deadline of \
                 {} s: what it waits for, asked apart, did not end -- machines that stand at \
                 once are declared together",
                self.running
                    .get(&account)
                    .map_or(0, |running| running.deadline.as_secs())
            ),
        };
        said(answer, &broker::refused(&why));
        if let Some(running) = self.running.get(&account) {
            self.output
                .error(&format!("{}: {what}: {why}", running.name));
        }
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
        self.bounded(now);
        Ok(())
    }

    /// Each request still waiting within its test's declaration
    /// ([`Ledger::within_declarations`]) at `now` taken away and refused,
    /// saying what the test declared, what its machines hold and what it
    /// asks, where it never fits -- what it waits for stands until it is up
    /// -- or has waited there as long as its test's deadline: the ledger
    /// cannot know whether the worlds it waits for end before it is up, and
    /// a wait for worlds that end only then would never end.
    fn bounded(&mut self, now: Instant) {
        let within = self.ledger.within_declarations();
        for running in self.running.values_mut() {
            running
                .within
                .retain(|ticket, _| within.iter().any(|(waiting, ..)| waiting == ticket));
        }
        for (ticket, account, mebibytes, refusal) in within {
            let waited = self.running.get_mut(&account).is_some_and(|running| {
                let since = *running.within.entry(ticket).or_insert(now);
                now.saturating_duration_since(since) >= running.deadline
            });
            if matches!(refusal, Refusal::Within { ending: true, .. }) && !waited {
                continue;
            }
            self.ledger.release(ticket);
            if let Some(answer) = self.unanswered(ticket, now) {
                self.refused(account, mebibytes, false, refusal, &answer);
            }
        }
    }

    /// The test whose requests the ledger takes away where this look and
    /// the last found the run stuck on the same requests ([`Ledger::refused`])
    /// ended by the run -- its group killed, as at a deadline -- and marked
    /// as stopped by the run ([`Running::cut`]); its requests are left
    /// unanswered, so that nothing it is told ends it by a failure of its
    /// own.
    fn unstuck(&mut self) {
        let now = Instant::now();
        let stuck = self.ledger.stuck().then(|| self.ledger.waiting());
        if stuck.is_none() || stuck != self.stuck {
            self.stuck = stuck;
            return;
        }
        self.stuck = None;
        for ticket in self.ledger.refused() {
            let Some(account) = self.answers.get(&ticket).map(|(account, _)| *account) else {
                continue;
            };
            self.unanswered(ticket, now);
            if let Some(running) = self.running.get_mut(&account)
                && !running.cut
            {
                running.cut = true;
                running.started.kill();
            }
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
        let host = &self.run.host;
        for running in self.running.values_mut() {
            running.measured();
            if others && running.waiting > 0 {
                running.unspared += since;
            }
            let within = (running.deadline + running.waited(now)).saturating_sub(running.unspared);
            if !running.past && unwaited(running.started.due(within), &running.name)? {
                running.past = machines_ended(running, host, within, self.output);
            }
            let held = if running.past {
                within + RECORDED_WITHIN
            } else {
                within
            };
            unwaited(running.started.hold_to(held), &running.name)?;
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
        // A test the run ended had no verdict: one that ended by its own
        // failure first, by a status of its own, keeps it.
        if running.cut && matches!(exit, atomos_syscall_process::supervision::Exit::Signal(_)) {
            return self.stopped(account, running, (exit.status(), reserved), &killed);
        }
        let spared = said_killed(self.run, &running.name, &killed, status, self.output, false)?;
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
        let kernel = running
            .kernel_peak()
            .map_or_else(|| "-".to_owned(), |peak| peak.to_string());
        let done = format!(
            "{status} {:.3} {peak} {:.3} {spent}\n{PEAK} {kernel}\n",
            seconds.as_secs_f64(),
            waited.as_secs_f64()
        );
        written(self.run, &running.name, &done)?;
        let known = |figure: &str| {
            if figure == "-" {
                "not known".to_owned()
            } else {
                format!("{figure} MiB")
            }
        };
        self.output.note(&format!(
            "{}: held {}, kernel peak {}",
            running.name,
            known(&peak),
            known(&kernel)
        ));
        if status != 0 {
            self.kept(&running.name, &running.name, &done);
        }
        Ok(())
    }
}

impl Runner<'_> {
    /// `running`, the test of `account`, ended by the run as it was stuck
    /// ([`Runner::unstuck`]) with `status`, its machines having reserved and
    /// asked for `reserved` at once at most, the kernel's kills while it ran
    /// `killed`: said and counted as
    /// no verdict, after what it said, and its record kept under its name
    /// and account in the run's records; the first time, it starts once
    /// more as a fresh run, admitted by what it was measured at by then
    /// ([`need::measured_after`]), and what the kernel killed meanwhile is
    /// said after, as a note; the second, it ends so, without a verdict.
    fn stopped(
        &mut self,
        account: Account,
        running: Running,
        (status, reserved): (i32, u64),
        killed: &Killed,
    ) -> Result<(), Error> {
        self.unjudged += 1;
        let held = running.peak.unwrap_or(0).max(reserved);
        let once_more = self.again.insert(running.name.clone());
        let what = format!(
            "{CUT} -- every running test waited for memory only the run's own would free, and the \
             run ended this one, admitted last of those that held a reservation or a declaration; \
             it was admitted by {}, and held or reserved {held} MiB at once by then",
            running.need.said()
        );
        if once_more {
            let sentence = format!("{what}; it starts once more, admitted by that");
            appended(self.run, &running.name, &sentence)?;
            self.output.note(&format!("{}: {sentence}", running.name));
            said_killed(self.run, &running.name, killed, status, self.output, true)?;
            self.kept(
                &running.name,
                &format!("{}@{account}", running.name),
                &format!("{status} 0 - 0\n"),
            );
            self.pending.push_front((
                Test {
                    name: running.name,
                    deadline: running.deadline,
                },
                need::measured_after(running.need, held),
            ));
            return Ok(());
        }
        let sentence = format!("{what}; it was stopped so once before, and ends without a verdict");
        appended(self.run, &running.name, &sentence)?;
        self.output.error(&format!("{}: {sentence}", running.name));
        said_killed(self.run, &running.name, killed, status, self.output, true)?;
        let done = format!("{status} 0 - 0\n");
        written(self.run, &running.name, &done)?;
        self.kept(&running.name, &running.name, &done);
        Ok(())
    }

    /// What `test` said and how it came out, `done`, kept in the run's
    /// records under `name`, where the driver names them ([`kept_in`]); a
    /// record that cannot be kept is said.
    fn kept(&self, test: &str, name: &str, done: &str) {
        let Some(records) = self.run.records() else {
            return;
        };
        let kept = records.join(self.run.starts.kept()).join(name);
        if let Err(error) = kept_in(&kept, &self.run.results, test, done) {
            self.output.error(&format!(
                "what {test} said could not be kept in {}: {}",
                kept.display(),
                atomos_error::said(&error)
            ));
        }
    }
}

/// What a run on `host` with `room` mebibytes says as it starts where the
/// largest need measured among its `tests` is more than the room: its room
/// on the host by name is too small for that test, which runs alone, and a
/// machine of it larger than the room is refused -- said once, before the
/// stage builds and refuses test after test. None where every need
/// measured fits; a test never measured is known by what it declares of its
/// machines, refused as it declares where that is more than the room.
fn outgrown(host: Option<&str>, room: u64, tests: &VecDeque<(Test, Need)>) -> Option<String> {
    let (largest, needs) = tests
        .iter()
        .map(|(test, need)| (test, need.estimate()))
        .reduce(|largest, test| if test.1 > largest.1 { test } else { largest })?;
    let over = tests
        .iter()
        .filter(|(_, need)| need.estimate() > room)
        .count();
    (needs > room).then(|| {
        format!(
            "the run's room on {}, {}, is too small for {over} of its {} test(s): the largest, {}, \
             is estimated at {} -- the most it held or reserved at once in its last runs; each \
             runs alone, and a machine larger than the room is refused",
            on(host),
            room::had(room),
            tests.len(),
            largest.name,
            room::needed(needs)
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
            room::had(bound >> 20)
        ),
        room::Said::Host(kept) => format!(
            "the host's memory, {}, less what it keeps beside its guests: {} of data waiting to \
             be written, {} the kernel holds and keeps free, and {} the build's working set; no \
             control group bounds the run tighter",
            room::had(kept.total),
            room::had(kept.dirty),
            room::had(kept.kernel),
            room::had(kept.working)
        ),
    };
    format!(
        "the machines' room on {}: {}, {source}; what the host has free, and what every bounded \
         group has left, is read at every grant",
        on(host),
        room::had(room)
    )
}

/// The processes of a test whose first is `pid`: those of its `groups`,
/// where it runs in any, else `pid` and its descendants
/// ([`room::Host::descendants`]). A group that cannot be read has none.
fn processes(groups: Option<&[PathBuf; 2]>, pid: Option<u32>, host: &room::Host) -> Vec<u32> {
    match groups {
        Some(groups) => groups
            .iter()
            .filter_map(|group| Group::at(group.as_path()).every_process().ok())
            .flatten()
            .collect(),
        None => pid.map_or_else(Vec::new, |pid| host.descendants(pid)),
    }
}

/// The machines of `running`, past its deadline `within`, ended
/// (`SIGTERM`): the test past its time ends by its scope, its machines
/// first -- a QEMU so asked exits at once ("terminating on signal 15"),
/// its guest stopped where it stood, not shut down, its console already in
/// its file as it came -- so that the test's waits on them end, it fails
/// as it would, and keeps its record with their consoles, which the test's
/// own end by a signal would not (roadmap M0.693); said through `output`.
/// Whether any was: a test with none is ended at its deadline, as before.
fn machines_ended(running: &Running, host: &room::Host, within: Duration, output: &Output) -> bool {
    let machines = host.machines_among(&running.processes(host));
    for pid in machines.iter().copied().filter_map(Pid::from_child) {
        // One that ended meanwhile has nothing left to end.
        let _ = kill_process(pid, Signal::TERM);
    }
    output.note(&format!(
        "{}: past its time: its deadline of {} passed{}",
        running.name,
        atomos_output::duration(within),
        if machines.is_empty() {
            ", and it runs no machine: it is ended now".to_owned()
        } else {
            format!(
                "; its {} machine process(es) ended first, so that it keeps its record with \
                 their consoles, and it is ended {} later if it has not ended by then",
                machines.len(),
                atomos_output::duration(RECORDED_WITHIN)
            )
        }
    ));
    !machines.is_empty()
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
/// test the run `stopped` has had its no verdict said already ([`CUT`]):
/// what the kernel killed is said after it, as a note. A count that
/// cannot be read is said through `output`, and the test is not known to
/// be spared.
fn said_killed(
    run: &Run,
    test: &str,
    killed: &Killed,
    status: i32,
    output: &Output,
    stopped: bool,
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
    if stopped {
        appended(run, test, &what)?;
        output.note(&format!("{test}: {what}"));
        return Ok(false);
    }
    let sentence = if status == 0 {
        what
    } else {
        format!("{NO_VERDICT} -- {what}")
    };
    appended(run, test, &sentence)?;
    output.error(&format!("{test}: {sentence}"));
    Ok(false)
}

/// The words that begin what is said of a test the run stopped for room,
/// ended while every running test waited for memory only the run's own
/// would free: how it came out says nothing of the code it tests.
const CUT: &str = "no verdict: the run stopped it for room";

/// A test's log at `log` opened to be written: what is written appended to
/// what it said before where `again` -- its run once more, or a sentence
/// said after it --, else the log begun anew; made where there is none
/// where `made`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log appended to on the build host: no state of a machine, in no image (§5d rule 52)"
)]
fn log_opened(log: &Path, (again, made): (bool, bool)) -> Result<File, std::io::Error> {
    File::options()
        .write(true)
        .create(made)
        .append(again)
        .truncate(!again)
        .open(log)
}

/// `sentence` said after what `test` said, `<results>/<test>.log`, which
/// the stage prints above its red.
fn appended(run: &Run, test: &str, sentence: &str) -> Result<(), Error> {
    let log = run.results.join(format!("{test}.log"));
    log_opened(&log, (true, false))
        .and_then(|mut file| {
            use std::io::Write as _;
            writeln!(file, "{sentence}")
        })
        .map_err(|source| Error::Unwritten(test.to_owned(), log, source))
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

/// `cargo xtask __acceptance <MEMORY> <TIER> <JOBS> <SCOPE> <DIRECTORY>
/// <BINARY> <RESULTS> [--ignored]`: the tests named on standard input run
/// ([`run`]) in the room this process's own control group and the host
/// leave ([`room`]), each estimated by the history of what it held in
/// `<MEMORY>` ([`need::needs`]); answers the most that ran at once. A
/// line of standard input that is no test's deadline and name fails it.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn started(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let memory: PathBuf = operand(invocation, 0)?;
    let tier: String = operand(invocation, 1)?;
    let jobs: usize = operand(invocation, 2)?;
    let scope: String = operand(invocation, 3)?;
    let directory: PathBuf = operand(invocation, 4)?;
    let binary: PathBuf = operand(invocation, 5)?;
    let results: PathBuf = operand(invocation, 6)?;
    let ignored = invocation.flag(&grammar::IGNORED);
    Ok(acceptance(
        &Asked {
            memory,
            tier,
            jobs,
            scope,
            directory,
            binary,
            results,
            ignored,
        },
        output,
    ))
}

/// What `__acceptance` was asked, its words read.
pub(crate) struct Asked {
    /// The history of what each test held.
    pub(crate) memory: PathBuf,
    /// The tier the history keeps the runs under.
    pub(crate) tier: String,
    /// How many tests may run at once.
    pub(crate) jobs: usize,
    /// The control group laid for the run, or `-`.
    pub(crate) scope: String,
    /// The run's directory.
    pub(crate) directory: PathBuf,
    /// The test program.
    pub(crate) binary: PathBuf,
    /// Where each test's result is written.
    pub(crate) results: PathBuf,
    /// The ignored tests alone.
    pub(crate) ignored: bool,
}

/// `__acceptance`'s work, its words read.
pub(crate) fn acceptance(asked: &Asked, output: &Output) -> ExitCode {
    let Asked {
        memory,
        tier,
        jobs,
        scope,
        directory,
        binary,
        results,
        ignored,
    } = asked;
    let mut listed = String::new();
    let tests = std::io::Read::read_to_string(&mut std::io::stdin(), &mut listed)
        .ok()
        .and_then(|_| listed.lines().map(test).collect::<Option<Vec<Test>>>());
    let Some(tests) = tests else {
        output.error(
            "__acceptance reads each test's deadline in seconds and its name on standard input, \
             a tab between, a line each",
        );
        return ExitCode::FAILURE;
    };
    let Some(history) = memory_kept(memory, output) else {
        return ExitCode::FAILURE;
    };
    let fields = history::fields(&history);
    let run = std::env::current_exe()
        .map_err(Error::Driverless)
        .and_then(|driver| {
            Ok((
                driver,
                room::Host::of(&crate::machine::Kernel::this()).map_err(Error::Room)?,
                handed(Path::new(directory), Path::new(binary)).map_err(Error::Unplaced)?,
            ))
        })
        .map(|(driver, host, (placed, told))| Run {
            jobs: *jobs,
            host,
            scope: (scope != "-").then(|| PathBuf::from(scope)),
            driver,
            directory: directory.clone(),
            starts: Starts::Tests {
                binary: binary.clone(),
                ignored: *ignored,
            },
            results: results.clone(),
            kept_free: None,
            sockets: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            placed,
            told,
        });
    let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
    match run
        .and_then(|run| self::run(&run, tests, |test| need::needs(&fields, tier, test), output))
    {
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
    Unasked(#[source] atomos_syscall_process::supervision::Error),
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
/// (`cargo xtask __flakes enter`).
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
/// to a test program (`cargo xtask __flakes enter`, `cargo xtask
/// __control-groups enter`), handed on of this process's own environment what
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
