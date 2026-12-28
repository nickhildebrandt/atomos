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
//!   is said after what the test said ([`control_groups::killed_for_memory`]):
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
//! the runner's own group while it ran, or where that is not known) and
//! the seconds it waited for room. A test is told the file it names the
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
/// tier ([`TIER`]) and the measurement ([`MEASUREMENT`]). They are of the
/// project's own and no input of a run's, so a program the driver starts
/// is not handed them of the caller's (`crate::inputs::withheld`): the
/// runner hands each on itself, read once, in this one place ([`placed`]),
/// beside the variables of cargo's configuration.
pub const PLACED: [&str; 5] = [
    ORACLES,
    crate::run::RECORDS_VARIABLE,
    crate::inputs::RUN,
    TIER,
    MEASUREMENT,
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
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole count of mebibytes at or above nought, as the stage writes it"
)]
pub fn needs(history: &[Fields<'_>], tier: &str, test: &str) -> u64 {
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
        .unwrap_or(UNMEASURED)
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
    /// The test program.
    pub binary: PathBuf,
    /// Where what each test said and how it came out are written.
    pub results: PathBuf,
    /// Whether the tests are ignored ones, a measurement's, run as such.
    pub ignored: bool,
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

    /// Its processes ([`processes`]).
    fn processes(&self, host: &room::Host) -> Vec<u32> {
        processes(self.groups.as_ref(), self.started.pid(), host)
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
        while runner.running.len() < run.jobs.max(1) {
            let Some((test, needs)) = pending
                .iter()
                .position(|(_, needs)| runner.ledger.admits(*needs))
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
        let mut arguments: Vec<String> = vec!["--exact".to_owned(), test.name.clone()];
        if run.ignored {
            arguments.extend(["--ignored".to_owned(), "--nocapture".to_owned()]);
        }
        arguments.push("--test-threads=1".to_owned());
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
                .arg(&run.binary)
                .args(arguments),
            None => Program::new(&run.binary).args(arguments),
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
                answer,
            } => match self.ledger.ask(account, ticket, mebibytes) {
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
                    "{line:?} is no request: reserve <account> <mebibytes>"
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
        let done = format!(
            "{status} {:.3} {peak} {:.3}\n",
            seconds.as_secs_f64(),
            waited.as_secs_f64()
        );
        written(self.run, &running.name, &done)?;
        if status != 0
            && let Some(records) = self.run.records()
        {
            let kept = records
                .join(self.run.binary.file_name().unwrap_or_default())
                .join(&running.name);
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
        match control_groups::killed_for_memory(group) {
            Ok(count) => own += count,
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
    let history = match history::read(Path::new(memory)) {
        Ok(read) => {
            // Its level begins anew where it was of an older form, said once.
            if read.left_behind
                && let Some(said) = history::begun_anew(&[Path::new(memory)])
            {
                output.note(&said);
            }
            read.kept
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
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
            jobs,
            host,
            scope: (*scope != "-").then(|| PathBuf::from(scope)),
            driver,
            directory: PathBuf::from(directory),
            binary: PathBuf::from(binary),
            results: PathBuf::from(results),
            ignored,
            sockets: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            placed,
            told,
        });
    let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
    match run.and_then(|run| self::run(&run, tests, |test| needs(&fields, tier, test), output)) {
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
mod tests {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::ffi::OsString;
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_output::Output;

    use super::broker::{Broker, Event};
    use super::ledger::Ledger;
    use super::{
        CONFIGURATION, Error, LIBRARY_PATH, MEASUREMENT, ORACLES, PLACED, Run, Runner, TIER, Test,
        UNMEASURED, UNSTARTED, Unplaced, linked, needs, placed, placed_names, processes, run, test,
        within,
    };
    use crate::history::fields;

    /// The files of a kernel of `directory`'s own.
    fn kernel_in(directory: &Path) -> crate::machine::Kernel {
        crate::machine::Kernel {
            meminfo: directory.join("meminfo"),
            cgroup: directory.join("cgroup"),
            groups: directory.join("groups"),
            hostname: directory.join("hostname"),
            processes: directory.join("processes"),
            zoneinfo: directory.join("zoneinfo"),
            settings: directory.join("settings"),
        }
    }

    /// A host of `directory`'s own with room for guests of `mebibytes`,
    /// whose kernel says all of them are free, the process in no bounded
    /// group: beside them the build's working set alone, its kernel holding
    /// nothing, keeping nothing free and letting no data wait.
    fn host_with(directory: &Path, mebibytes: u64) -> super::room::Host {
        let kernel = kernel_in(directory);
        let total = (mebibytes + super::room::WORKING_SET) * 1024;
        std::fs::write(
            &kernel.meminfo,
            format!(
                "MemTotal: {total} kB\nMemFree: {total} kB\nMemAvailable: {} kB\nBuffers: 0 kB\n\
                 Cached: 0 kB\nSwapCached: 0 kB\nAnonPages: 0 kB\n",
                mebibytes * 1024
            ),
        )
        .expect("written");
        std::fs::write(
            &kernel.zoneinfo,
            "Node 0, zone   Normal\n        high     0\n        managed  1\n        \
             protection: (0)\n",
        )
        .expect("written");
        std::fs::create_dir_all(&kernel.settings).expect("made");
        std::fs::write(kernel.settings.join("dirty_bytes"), "0\n").expect("written");
        std::fs::write(kernel.settings.join("dirty_ratio"), "0\n").expect("written");
        std::fs::write(&kernel.cgroup, "0::/run.scope\n").expect("written");
        // The machine's root, which hands its groups the memory controller,
        // and the process's group, unbounded, the kernel having killed none
        // of its processes.
        let group = kernel.groups.join("run.scope");
        std::fs::create_dir_all(&group).expect("made");
        std::fs::write(
            kernel.groups.join("cgroup.controllers"),
            "cpu memory pids\n",
        )
        .expect("written");
        std::fs::write(group.join("cgroup.controllers"), "cpu memory pids\n").expect("written");
        std::fs::write(group.join("memory.max"), "max\n").expect("written");
        std::fs::write(group.join("memory.events"), "oom 0\noom_kill 0\n").expect("written");
        super::room::Host::of(&kernel).expect("this process's group read")
    }

    /// A run of `binary` in `directory`, three at a time in 4 GiB, laid in
    /// `scope` where one is given, born there by `driver`.
    fn asked(directory: &Path, binary: &Path, scope: Option<&Path>, driver: &Path) -> Run {
        Run {
            jobs: 3,
            host: host_with(directory, 4096),
            scope: scope.map(Path::to_owned),
            driver: driver.to_owned(),
            directory: directory.to_owned(),
            binary: binary.to_owned(),
            results: directory.to_owned(),
            ignored: false,
            sockets: Some(directory.to_owned()),
            placed: Vec::new(),
            told: super::Told::new(),
        }
    }

    fn named(name: &str) -> Test {
        Test {
            name: name.to_owned(),
            deadline: atomos_testkit::timeout::Timeout::Start.duration(),
        }
    }

    /// A driver in `here` that bears a test in its groups, as `cargo xtask
    /// control-groups exec` does, writing `<test>.born` where it does.
    fn driver_in(here: &Path) -> PathBuf {
        let driver = here.join("driver");
        atomos_testkit::executable::write(
            &driver,
            "#!/bin/sh\n[ \"$1 $2 $5\" = 'control-groups exec --' ] || exit 9\n\
             printf '%s\\n' \"$4\" >\"$4.born\"\nshift 5\nexec \"$@\"\n",
            0o755,
        );
        driver
    }

    /// `test`'s two groups under `scope`, empty and holding nothing, the
    /// kernel having killed `killed` of its processes in the first.
    fn emptied(scope: &Path, test: &str, killed: u64) {
        for (group, killed) in [("tests", killed), ("builds", 0)] {
            let at = scope.join(group).join(test);
            std::fs::create_dir_all(&at).expect("made");
            std::fs::write(at.join("memory.current"), "0\n").expect("written");
            std::fs::write(
                at.join("memory.stat"),
                "anon 0\nfile 0\nshmem 0\ninactive_file 0\nactive_file 0\nslab_reclaimable 0\n",
            )
            .expect("written");
            std::fs::write(
                at.join("memory.events"),
                format!("oom {killed}\noom_kill {killed}\n"),
            )
            .expect("written");
            std::fs::write(at.join("cgroup.events"), "populated 0\n").expect("written");
        }
    }

    /// Verifies: REQ-CI-490, REQ-CI-642. Technique: partition. Oracle:
    /// specification: the most of the last five measured runs in the tier,
    /// ten gibibytes where none.
    #[test]
    fn a_test_needs_the_most_of_its_last_five_measured_runs_in_its_tier() {
        let history = "1\tfeature\tc\t900\tok\ta\t-\t-\t-\t-\n\
                       2\tfeature\tc\t100\tok\ta\t-\t-\t-\t-\n\
                       3\tfeature\tc\t200\tfailed\ta\t-\t-\t-\t-\n\
                       4\tfeature\tc\t300\tok\ta\t-\t-\t-\t-\n\
                       5\tfeature\tc\t-\tok\ta\t-\t-\t-\t-\n\
                       6\tfeature\tc\t1.5\tok\ta\t-\t-\t-\t-\n\
                       7\tfeature\tc\t250\tok\ta\t-\t-\t-\t-\n\
                       8\tfeature\tc\t260\tok\ta\t-\t-\t-\t-\n\
                       9\trelease\tc\t5000\tok\ta\t-\t-\t-\t-\n\
                       10\tfeature\tc\t700\tok\tb\t-\t-\t-\t-\n";
        let rows = fields(history.as_bytes());
        assert_eq!(needs(&rows, "feature", "a"), 300, "900 is six runs back");
        assert_eq!(needs(&rows, "release", "a"), 5000);
        assert_eq!(needs(&rows, "feature", "b"), 700);
        assert_eq!(needs(&rows, "feature", "c"), UNMEASURED);
    }

    /// Verifies: REQ-CI-490. Technique: partition. Oracle: specification:
    /// a deadline in whole seconds, a tab, a name.
    #[test]
    fn a_test_is_its_deadline_and_its_name() {
        assert_eq!(
            test("60\tmodule::a_test"),
            Some(Test {
                name: "module::a_test".to_owned(),
                deadline: Duration::from_secs(60),
            })
        );
        for unread in ["60", "sixty\ta", "60\t", "-1\ta"] {
            assert_eq!(test(unread), None, "{unread:?}");
        }
    }

    /// Verifies: REQ-CI-490, REQ-CI-570. Technique: equivalence classes
    /// of each variable (a value, empty, unset), every other variable of
    /// the project's own set beside them. Oracle: specification: what the
    /// stage and the driver placed for the tests is each variable of
    /// `PLACED` that names anything, in its order, and nothing else; the
    /// records are where the driver names them, and nowhere where it names
    /// none.
    #[test]
    fn what_is_placed_for_the_tests_is_each_variable_that_names_anything() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        // A directory no configuration of cargo's is above: what is placed
        // alone.
        let placed = |variable: &dyn Fn(&str) -> Option<OsString>| {
            placed(here, &[], variable)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        assert_eq!(PLACED[1], atomos_testkit::evidence::RECORDS);
        assert_eq!(PLACED[2], atomos_testkit::driver_run::VARIABLE);
        assert_eq!(MEASUREMENT, atomos_testkit::measured::VARIABLE);
        let environment = |empty: &'static str, unset: &'static str| {
            move |name: &str| match name {
                _ if name == unset => None,
                _ if name == empty => Some(OsString::new()),
                _ => Some(OsString::from(format!("/placed/{name}"))),
            }
        };
        let every: Vec<_> = PLACED
            .into_iter()
            .map(|name| (name, OsString::from(format!("/placed/{name}"))))
            .collect();
        assert_eq!(placed(&environment("", "")), every);
        for left in PLACED {
            let without: Vec<_> = every
                .iter()
                .filter(|(name, _)| *name != left)
                .cloned()
                .collect();
            assert_eq!(placed(&environment(left, "")), without, "{left} empty");
            assert_eq!(placed(&environment("", left)), without, "{left} unset");
        }
        let records = |placed| Run {
            placed,
            ..asked(here, &here.join("t"), None, &here.join("d"))
        };
        assert_eq!(
            records(every.clone()).records(),
            Some(Path::new("/placed/ATOMOS_CI_RECORDS"))
        );
        let unnamed = placed(&environment(crate::run::RECORDS_VARIABLE, ""));
        assert_eq!(records(unnamed).records(), None, "an empty path names none");
        assert_eq!(placed(&|_: &str| None), Vec::new(), "none set");
    }

    /// Verifies: REQ-CI-6121. Technique: partition -- the workspace's own
    /// configuration of cargo's, found from the workspace and from a
    /// crate's directory beneath it, with the caller's variables and
    /// without; none; one that does not read; one that cannot be read.
    /// Oracle: specification, cargo's `[env]` -- after what is placed, the
    /// sysroot beneath the workspace in every case, as no program the
    /// driver starts is handed the caller's; the C compiler's flags where
    /// the caller sets none; nothing of cargo's without the file; and a
    /// file that does not read refused by its path and line.
    #[test]
    fn a_test_is_handed_what_cargo_s_configuration_gives_it_after_what_is_placed() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let none = |_: &str| None;
        let tier = |name: &str| (name == TIER).then(|| OsString::from("release"));
        assert_eq!(placed(root.path(), &[], &none).expect("none"), []);
        std::fs::create_dir(root.path().join(".cargo")).expect("made");
        let configuration = root.path().join(CONFIGURATION);
        std::fs::write(
            &configuration,
            include_str!("../../../../.cargo/config.toml"),
        )
        .expect("written");
        let krate = root.path().join("crates/atomos-a");
        std::fs::create_dir_all(&krate).expect("made");
        let sysroot = root.path().join("target/sysroot").into_os_string();
        for directory in [root.path(), &krate] {
            let handed = placed(directory, &[], &tier).expect("handed");
            assert_eq!(handed.len(), 3, "{handed:?}");
            assert_eq!(handed[0], (TIER, OsString::from("release")));
            assert_eq!(handed[1].0, "CFLAGS_x86_64_unknown_linux_gnu");
            assert_eq!(handed[2], ("ATOMOS_SYSROOT", sysroot.clone()));
        }
        let names: Vec<&str> = placed_names().collect();
        assert_eq!(names[..PLACED.len()], PLACED);
        assert_eq!(
            names[PLACED.len()..],
            [
                LIBRARY_PATH,
                "CFLAGS_x86_64_unknown_linux_gnu",
                "ATOMOS_SYSROOT"
            ]
        );
        let callers =
            |name: &str| (!PLACED.contains(&name)).then(|| OsString::from("/the/caller-s"));
        assert_eq!(
            placed(&krate, &[], &callers).expect("handed"),
            [("ATOMOS_SYSROOT", sysroot)]
        );
        std::fs::write(&configuration, "[build]\n").expect("written");
        let refused = placed(&krate, &[], &none).expect_err("refused");
        assert!(
            matches!(&refused, Unplaced::Configuration { path, .. } if path == &configuration),
            "{refused:?}"
        );
        assert!(
            atomos_error::said(&refused).contains("line 1"),
            "{}",
            atomos_error::said(&refused)
        );
        std::fs::remove_file(&configuration).expect("removed");
        std::fs::create_dir(&configuration).expect("made");
        assert!(matches!(
            placed(&krate, &[], &none),
            Err(Unplaced::Read { path, .. }) if path == configuration
        ));
    }

    /// A message of cargo's that the build script of `package` ran, naming
    /// `linked` to the linker, where it names any.
    fn executed(package: &str, linked: Option<&[&str]>) -> String {
        let paths = linked.map_or_else(String::new, |linked| {
            format!(
                ",\"linked_paths\":[{}]",
                linked
                    .iter()
                    .map(|path| format!("\"{path}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        });
        format!(
            "{{\"reason\":\"build-script-executed\",\"package_id\":\"path+file:///w/{package}#0.1.0\",\
             \"linked_libs\":[]{paths},\"cfgs\":[],\"env\":[],\"out_dir\":\"/t/debug/build/{package}/out\"}}\n"
        )
    }

    /// Verifies: REQ-CI-6121. Technique: partition -- a directory inside
    /// the build's profile directory, one in the target directory outside
    /// it, one of the machine's, one beside it whose name only begins as the
    /// profile directory's does; each kind of search path cargo's `-L`
    /// takes, none, and a word before `=` that is no kind; a message with no
    /// `linked_paths`, one with none named, another kind of message, a line
    /// that is no JSON; several build scripts, a directory named twice alike
    /// and one under two kinds. Oracle: cargo's own path (The Cargo Book,
    /// "Environment variables", "Dynamic library paths"), measured on a
    /// build VM with cargo 1.101 as its runner `printenv` said it to a test
    /// program whose two build scripts named what the first build here
    /// names: what was named, once, ordered as written path by path, the
    /// kind taken off, what lies inside the profile directory alone, a
    /// directory under two kinds twice.
    #[test]
    fn the_loader_s_path_is_what_the_build_scripts_named_inside_the_profile_directory() {
        let (out, other) = ("/t/debug/build/a/1/out", "/t/debug/build/b/2/out");
        let first = [format!("native={other}/bb")];
        let second = [
            format!("native={out}/zz"),
            format!("all={out}/aa"),
            format!("{out}/mm"),
            format!("dependency={out}/kk"),
            "native=/usr/lib/x86_64-linux-gnu".to_owned(),
            format!("native={out}/zz"),
            "native=/t/outside-profile".to_owned(),
            format!("native={out}/twice"),
            format!("all={out}/twice"),
        ];
        let measured = [
            executed("b", Some(&first.each_ref().map(String::as_str))),
            executed("a", Some(&second.each_ref().map(String::as_str))),
        ]
        .concat();
        let profile = Path::new("/t/debug");
        assert_eq!(
            linked(&measured, profile),
            [
                format!("{out}/mm"),
                format!("{out}/aa"),
                format!("{out}/twice"),
                format!("{out}/kk"),
                format!("{out}/twice"),
                format!("{out}/zz"),
                format!("{other}/bb"),
            ]
            .map(PathBuf::from)
        );
        let messages = [
            executed(
                "atomos-zfs",
                Some(&[
                    "native=/t/debug/build/x/out/lib",
                    "crate=/t/debug/crate",
                    "unknown=/t/debug/unknown",
                ]),
            ),
            executed("atomos-a", None),
            executed("atomos-b", Some(&[])),
            "{\"reason\":\"compiler-artifact\",\"linked_paths\":[\"native=/t/debug/artifact\"]}\n"
                .to_owned(),
            "not JSON\n".to_owned(),
            executed(
                "atomos-c",
                Some(&[
                    "framework=/t/debug/framework",
                    "/t/debug/bare",
                    "native=/t/debug-other/lib",
                    "native=/t/debug/build/x/out/lib",
                ]),
            ),
        ]
        .concat();
        assert_eq!(
            linked(&messages, profile),
            [
                "/t/debug/bare",
                "/t/debug/crate",
                "/t/debug/framework",
                "/t/debug/build/x/out/lib",
            ]
            .map(PathBuf::from)
        );
        assert_eq!(
            linked(&messages, Path::new("/elsewhere")),
            Vec::<PathBuf>::new()
        );
        assert_eq!(linked("", profile), Vec::<PathBuf>::new());
    }

    /// Verifies: REQ-CI-6121. Technique: partition -- the directories of a
    /// build, none, one that cannot be on the loader's path; a program
    /// started with what is placed, and one started with nothing placed,
    /// whose caller has a path of its own. Oracle: specification and
    /// `ld.so(8)` -- the loader's path the build's directories alone, a
    /// colon between, after what the stage placed and before cargo's
    /// configuration; never the caller's, which is withheld as the runner's;
    /// a directory holding a colon refused by its name.
    #[test]
    fn a_program_the_driver_starts_is_handed_the_loader_s_path_of_its_build_alone() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(root.path().join(".cargo")).expect("made");
        std::fs::write(
            root.path().join(CONFIGURATION),
            include_str!("../../../../.cargo/config.toml"),
        )
        .expect("written");
        let linked = [
            PathBuf::from("/t/b/sysroot-libraries"),
            PathBuf::from("/t/a"),
        ];
        // The caller has a path of its own: it is never asked for.
        let caller = |name: &str| match name {
            TIER => Some(OsString::from("feature")),
            LIBRARY_PATH => Some(OsString::from("/the/caller-s")),
            _ => None,
        };
        let handed = placed(root.path(), &linked, &caller).expect("handed");
        let names: Vec<&str> = handed.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                TIER,
                LIBRARY_PATH,
                "CFLAGS_x86_64_unknown_linux_gnu",
                "ATOMOS_SYSROOT"
            ]
        );
        assert_eq!(handed[1].1, "/t/b/sysroot-libraries:/t/a");
        let none = placed(root.path(), &[], &caller).expect("handed");
        assert!(
            none.iter().all(|(name, _)| *name != LIBRARY_PATH),
            "{none:?}"
        );
        let colon = PathBuf::from("/t/a:b");
        let refused =
            placed(root.path(), &[linked[0].clone(), colon.clone()], &caller).expect_err("refused");
        assert!(
            matches!(&refused, Unplaced::Unsearchable { path } if *path == colon),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            "/t/a:b holds a `:`, which the loader's path LD_LIBRARY_PATH separates directories by"
        );
        // What a program is started with: the build's path where it is
        // handed one, and no path at all where none is -- this test's own
        // runner gave it one, which it never hands on.
        let said = |handed: &[(&'static str, OsString)]| {
            let program = handed.iter().fold(
                crate::process::Program::new("/bin/sh")
                    .args(["-c", "printf '%s' \"${LD_LIBRARY_PATH-none}\""]),
                |program, (name, value)| program.env(name, value),
            );
            let said = program
                .output(atomos_testkit::timeout::Timeout::Start.duration())
                .expect("ran");
            assert!(said.exit.success());
            String::from_utf8_lossy(&said.output).into_owned()
        };
        assert_eq!(said(&handed), "/t/b/sysroot-libraries:/t/a");
        assert_eq!(said(&none), "none");
    }

    /// `test`'s two groups under `scope`, empty, the kernel having killed
    /// `killed` of its processes in each: they hold three mebibytes beside
    /// five of page cache on the file lists -- a sixth, shared memory, lies
    /// on the anonymous ones -- and one: four.
    fn held(scope: &Path, test: &str, killed: (u64, u64)) {
        for (group, current, stat, killed) in [
            (
                "tests",
                "8388608\n",
                "anon 2097152\nfile 6291456\nshmem 1048576\ninactive_file 5242880\n\
                 active_file 0\nslab_reclaimable 0\n",
                killed.0,
            ),
            (
                "builds",
                "1048576\n",
                "anon 1048576\nfile 0\nshmem 0\ninactive_file 0\nactive_file 0\n\
                 slab_reclaimable 0\n",
                killed.1,
            ),
        ] {
            let at = scope.join(group).join(test);
            std::fs::create_dir_all(&at).expect("made");
            std::fs::write(at.join("memory.current"), current).expect("written");
            std::fs::write(at.join("memory.stat"), stat).expect("written");
            std::fs::write(
                at.join("memory.events"),
                format!("oom {killed}\noom_kill {killed}\n"),
            )
            .expect("written");
            std::fs::write(at.join("cgroup.events"), "populated 0\n").expect("written");
        }
    }

    /// Verifies: REQ-CI-490, REQ-CI-641, REQ-CI-642. Technique: scenario (a
    /// run laid in control groups, its groups read), decision table (a
    /// test failed or passed; the kernel killing none of its processes,
    /// some, or its count not read). Oracle: specification: a test born
    /// through the driver, what its groups held that the kernel cannot give
    /// back at once the most it held, its groups emptied, a group that
    /// cannot be emptied said; what the kernel killed of a test's for want
    /// of memory said after what the test said, beside a red with the words
    /// "no verdict: its machine was killed for memory"; the most a test
    /// held kept as its need only where it is known that nothing of it was
    /// killed; nothing said of a test it killed nothing of.
    #[test]
    fn a_laid_test_is_born_through_the_driver_and_measured_in_its_groups() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let driver = driver_in(here);
        let binary = here.join("program");
        atomos_testkit::executable::write(
            &binary,
            "#!/bin/sh\necho \"$@\"\n[ \"$2\" != killed ]\n",
            0o755,
        );
        let scope = here.join("scope");
        // The kernel killed nothing of `measured`'s, a process in the tests'
        // group of `killed`'s, which failed, and two in the builds' group of
        // `survived`'s, which passed.
        for (test, killed) in [
            ("measured", (0, 0)),
            ("killed", (1, 0)),
            ("survived", (0, 2)),
        ] {
            held(&scope, test, killed);
        }
        emptied(&scope, "spared", 0);
        // A test whose groups were never made: nothing measured, and its
        // groups said, as they cannot be emptied.
        let run_of = asked(here, &binary, Some(&scope), &driver);
        let tests = ["measured", "killed", "survived", "unmade", "spared"];
        let (output, kept) = Output::kept(false);
        let most = run(&run_of, tests.map(named).to_vec(), |_| 1, &output).expect("ran");
        assert_eq!(most, 3, "three at a time, as the run allows");
        let done = |name: &str| {
            let done = std::fs::read_to_string(here.join(format!("{name}.done")))
                .expect("its end written");
            let fields: Vec<String> = done.split_whitespace().map(str::to_owned).collect();
            (fields[0].clone(), fields[2].clone())
        };
        let ended = |status: &str, peak: &str| (status.to_owned(), peak.to_owned());
        assert_eq!(done("measured"), ended("0", "4"), "the most it held");
        assert_eq!(done("killed"), ended("1", "-"), "cut short: not kept");
        assert_eq!(done("survived"), ended("0", "-"), "cut short: not kept");
        assert_eq!(done("unmade"), ended("0", "-"), "not known to be whole");
        assert_eq!(done("spared"), ended("0", "0"), "nothing held");
        assert_eq!(
            std::fs::read_to_string(here.join("measured.born")).expect("born through the driver"),
            "measured\n"
        );
        let said =
            |name: &str| std::fs::read_to_string(here.join(format!("{name}.log"))).expect("said");
        assert_eq!(
            said("killed"),
            "--exact killed --test-threads=1\n\
             no verdict: its machine was killed for memory -- the kernel killed 1 of this test's \
             processes for want of memory within the host's memory (oom_kill of its groups' \
             memory.events): a machine of the test's that ended without a word may have been \
             killed so, rather than hang; the most it held is not kept as its need\n"
        );
        assert_eq!(
            said("survived"),
            "--exact survived --test-threads=1\n\
             the kernel killed 2 of this test's processes for want of memory within the host's \
             memory (oom_kill of its groups' memory.events): a machine of the test's that ended \
             without a word may have been killed so, rather than hang; the most it held is not \
             kept as its need\n",
            "a test that passed has its verdict"
        );
        for (name, why) in [
            ("measured", "nothing said where nothing was killed"),
            ("unmade", "nothing said of kills it cannot count"),
            ("spared", "nothing said where nothing was killed"),
        ] {
            assert_eq!(
                said(name),
                format!("--exact {name} --test-threads=1\n"),
                "{why}"
            );
        }
        for group in ["tests", "builds"] {
            assert_eq!(
                std::fs::read_to_string(scope.join(group).join("measured/cgroup.kill"))
                    .expect("killed"),
                "1"
            );
        }
        // The stage's display says each kill and each count it cannot read.
        let status = kept.status();
        for line in [
            format!("killed: {}", said("killed").lines().nth(1).expect("said")),
            format!(
                "survived: {}",
                said("survived").lines().nth(1).expect("said")
            ),
            "unmade: whether the kernel killed any of its processes for want of memory is not \
             known, and the most it held is not kept as its need: "
                .to_owned(),
        ] {
            assert!(status.contains(&line), "{line:?} in {status:?}");
        }
    }

    /// Verifies: REQ-CI-641, REQ-CI-642. Technique: decision table (the
    /// run's own group's count of kills grown while a laid test ran; not
    /// readable as a test ended; not readable as one started). Oracle:
    /// specification: a kill in the run's own group while a test ran keeps
    /// none of its peak and stands beside its red with the words "no
    /// verdict"; a count that cannot be read keeps no peak either.
    #[test]
    fn a_kill_in_the_run_s_own_group_while_a_test_ran_keeps_none_of_its_peak() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let driver = driver_in(here);
        let binary = here.join("program");
        let events = here.join("groups/run.scope/memory.events");
        atomos_testkit::executable::write(
            &binary,
            format!(
                "#!/bin/sh\necho \"$@\"\ncase \"$2\" in\n\
                 windowed) printf 'oom 3\\noom_kill 3\\n' >'{0}'; exit 1 ;;\n\
                 unread) rm '{0}' ;;\nesac\n",
                events.display()
            ),
            0o755,
        );
        let scope = here.join("scope");
        let tests = ["windowed", "unread", "started_unread"];
        for test in tests {
            held(&scope, test, (0, 0));
        }
        // One at a time, in order: the first kills, the second takes the
        // count away as it runs, the third starts without one.
        let run_of = Run {
            jobs: 1,
            ..asked(here, &binary, Some(&scope), &driver)
        };
        let (output, kept) = Output::kept(false);
        run(&run_of, tests.map(named).to_vec(), |_| 1, &output).expect("ran");
        let done = |name: &str| {
            let done = std::fs::read_to_string(here.join(format!("{name}.done"))).expect("its end");
            let fields: Vec<String> = done.split_whitespace().map(str::to_owned).collect();
            (fields[0].clone(), fields[2].clone())
        };
        let ended = |status: &str, peak: &str| (status.to_owned(), peak.to_owned());
        assert_eq!(done("windowed"), ended("1", "-"), "killed while it ran");
        assert_eq!(done("unread"), ended("0", "-"), "not known as it ended");
        assert_eq!(
            done("started_unread"),
            ended("0", "-"),
            "not known as it started"
        );
        let said =
            |name: &str| std::fs::read_to_string(here.join(format!("{name}.log"))).expect("said");
        assert_eq!(
            said("windowed"),
            "--exact windowed --test-threads=1\n\
             no verdict: its machine was killed for memory -- the kernel killed 3 of the \
             processes in the run's own group for want of memory within the host's memory while \
             this test ran (oom_kill of its memory.events, 0 as it started and 3 as it ended): a machine of the \
             test's that ended without a word may have been killed so, rather than hang; the most \
             it held is not kept as its need\n"
        );
        for name in ["unread", "started_unread"] {
            assert_eq!(
                said(name),
                format!("--exact {name} --test-threads=1\n"),
                "nothing said of kills it cannot count"
            );
        }
        // The stage's display says the kill and each count it cannot read.
        let status = kept.status();
        let windowed = format!(
            "windowed: {}",
            said("windowed").lines().nth(1).expect("said")
        );
        assert!(status.contains(&windowed), "{windowed:?} in {status:?}");
        for name in ["unread", "started_unread"] {
            let unknown = format!(
                "{name}: whether the kernel killed any of its processes for want of memory is \
                 not known, and the most it held is not kept as its need: "
            );
            assert!(status.contains(&unknown), "{unknown:?} in {status:?}");
        }
    }

    /// Verifies: REQ-CI-490. Technique: fault injection (the test's log
    /// gone as it ends). Oracle: specification: a kill of the kernel's that
    /// cannot be said after what the test said fails the run, naming the
    /// log.
    #[test]
    fn a_kill_that_cannot_be_said_after_what_the_test_said_fails_the_run() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let driver = driver_in(here);
        let binary = here.join("program");
        atomos_testkit::executable::write(
            &binary,
            format!("#!/bin/sh\nrm '{}'/\"$2.log\"\n", here.display()),
            0o755,
        );
        let scope = here.join("scope");
        emptied(&scope, "gone", 1);
        let run_of = asked(here, &binary, Some(&scope), &driver);
        let error =
            run(&run_of, vec![named("gone")], |_| 1, &Output::kept(false).0).expect_err("unsaid");
        assert!(
            matches!(&error, Error::Unwritten(test, log, _)
                if test == "gone" && *log == here.join("gone.log")),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-490. Technique: partition (a bounded group over
    /// the run, none). Oracle: specification: a kill is said within the
    /// tightest bound over the run, else within the host's memory.
    #[test]
    fn a_kill_is_said_within_the_tightest_bound_or_the_host_s_memory() {
        assert_eq!(within(None), "the host's memory");
        assert_eq!(
            within(Some((Path::new("/sys/fs/cgroup/user.slice"), 1 << 30))),
            "the bound of /sys/fs/cgroup/user.slice"
        );
    }

    /// Verifies: REQ-CI-641. Technique: partition (a test in its groups,
    /// one in none; a group that cannot be read). Oracle: specification: a
    /// test's processes are those of its groups where it runs in any, else
    /// its first and their descendants; a group that cannot be read has
    /// none.
    #[test]
    fn a_test_s_processes_are_its_groups_or_else_its_first_and_their_descendants() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let groups = [here.join("tests/t"), here.join("builds/t")];
        for (group, procs) in groups.iter().zip(["41\n", "52\n53\n"]) {
            std::fs::create_dir_all(group).expect("made");
            std::fs::write(group.join("cgroup.procs"), procs).expect("written");
        }
        for (pid, children) in [(7, "8"), (8, "")] {
            let task = here.join(format!("processes/{pid}/task/{pid}"));
            std::fs::create_dir_all(&task).expect("made");
            std::fs::write(task.join("children"), children).expect("written");
        }
        let host = host_with(here, 4096);
        let mut found = processes(Some(&groups), 7, &host);
        found.sort_unstable();
        assert_eq!(found, vec![41, 52, 53], "its groups', not its first's");
        assert_eq!(processes(None, 7, &host), vec![7, 8]);
        let unread = [groups[0].clone(), here.join("gone")];
        assert_eq!(processes(Some(&unread), 7, &host), vec![41]);
    }

    /// Verifies: REQ-CI-490, REQ-CI-570. Technique: equivalence classes of
    /// a test's end (failed, passed) and of the records' place (one that
    /// can be made, one under a file). Oracle: specification: a failed
    /// test's record holds what it said, its secret withheld, as
    /// `output.log` and its `.done` as `ended`; a passed test keeps none; a
    /// record that cannot be made is said and fails nothing; every test, a
    /// program of its own started as the run starts it, is told the file it
    /// names its case in and everything the stage and the driver placed for
    /// it (`PLACED`), each by the variable the test kit and the tests read.
    #[test]
    fn a_failed_test_keeps_what_it_said_in_its_record_and_a_passed_one_nothing() {
        assert_eq!(super::CASE, atomos_testkit::case::VARIABLE);
        assert_eq!(super::ORACLES, atomos_testkit::oracle::ENVIRONMENT);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let binary = here.join("qemu-0123");
        atomos_testkit::executable::write(
            &binary,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"${}\" \"${}\" \"${}\" \"${}\" \"${}\" \"${}\" >\"$2.told\"\n\
                 case \"$2\" in fails) echo '| a table |'; echo 'panicked at {}' >&2; \
                 exit 101 ;; esac\n",
                super::CASE,
                PLACED[0],
                PLACED[1],
                PLACED[2],
                PLACED[3],
                PLACED[4],
                ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat()
            ),
            0o755,
        );
        let records = here.join("records");
        let oracles = here.join("oracles");
        let run_of = Run {
            placed: vec![
                (ORACLES, oracles.clone().into_os_string()),
                (
                    crate::run::RECORDS_VARIABLE,
                    records.clone().into_os_string(),
                ),
                (crate::inputs::RUN, OsString::from("/run/ci/1-2")),
                (TIER, OsString::from("release")),
                (MEASUREMENT, OsString::from("/run/ci/measured")),
            ],
            ..asked(here, &binary, None, &binary)
        };
        run(
            &run_of,
            vec![named("fails"), named("passes")],
            |_| 1,
            &Output::kept(false).0,
        )
        .expect("ran");
        let kept = records.join("qemu-0123/fails");
        assert_eq!(
            std::fs::read_to_string(kept.join("output.log")).expect("kept"),
            "| a table |\npanicked at <withheld>\n"
        );
        let ended = std::fs::read_to_string(kept.join("ended")).expect("kept");
        assert!(ended.starts_with("101 "), "{ended}");
        assert_eq!(
            ended,
            std::fs::read_to_string(here.join("fails.done")).expect("its end")
        );
        assert!(!records.join("qemu-0123/passes").exists());
        assert_eq!(
            std::fs::read_to_string(here.join("passes.told")).expect("told"),
            format!(
                "{}\n{}\n{}\n/run/ci/1-2\nrelease\n/run/ci/measured\n",
                here.join("passes.case").display(),
                oracles.display(),
                records.display()
            )
        );
        // Records under a file: nothing kept, the run's end unchanged.
        let file = here.join("a-file");
        std::fs::write(&file, "").expect("written");
        let unkept = Run {
            placed: vec![(crate::run::RECORDS_VARIABLE, file.clone().into_os_string())],
            ..run_of
        };
        run(&unkept, vec![named("fails")], |_| 1, &Output::kept(false).0)
            .expect("ran all the same");
        assert!(file.is_file());
        assert!(
            super::kept_in(&file.join("x"), here, "fails", "101 0 - 0\n").is_err(),
            "a record under a file cannot be made"
        );
    }

    /// Verifies: REQ-CI-490. Technique: fault injection. Oracle:
    /// specification: a program that cannot be started is written as a
    /// shell writes one, its reason said; a broker that cannot listen and
    /// a result that cannot be written fail the run.
    #[test]
    fn a_program_that_cannot_start_a_broker_that_cannot_listen_and_an_unwritable_result_are_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let nowhere = here.join("no-such-program");
        let run_of = asked(here, &nowhere, None, &nowhere);
        // Estimated above any room: the run names its host too small for
        // it as it starts (`outgrown`), and it runs alone all the same.
        assert_eq!(
            run(
                &run_of,
                vec![named("a")],
                |_| u64::MAX,
                &Output::kept(false).0
            )
            .expect("ran"),
            0
        );
        assert_eq!(
            std::fs::read_to_string(here.join("a.done")).expect("written"),
            format!("{UNSTARTED} 0 - 0\n")
        );
        assert!(
            std::fs::read_to_string(here.join("a.log"))
                .expect("said")
                .contains("no-such-program"),
        );
        let unlistened = Run {
            sockets: Some(here.join("gone")),
            ..run_of.clone()
        };
        let error = run(&unlistened, vec![named("a")], |_| 1, &Output::kept(false).0)
            .expect_err("no socket");
        assert!(
            matches!(error, Error::Broker { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(error.status(), 1);
        let unwritable = Run {
            results: here.join("gone"),
            ..run_of
        };
        let error = run(&unwritable, vec![named("a")], |_| 1, &Output::kept(false).0)
            .expect_err("no results");
        assert!(
            matches!(error, Error::Unwritten(..)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(Error::Interrupted(15).status(), 143);
        assert_eq!(Error::Interrupted(200).status(), u8::MAX);
    }

    /// Verifies: REQ-CI-641. Technique: state transition (a run stuck, at
    /// one look and the next). Oracle: specification: a machine of a run
    /// stuck at two looks on the same requests is refused, saying why; one
    /// stuck at a single look is not.
    #[test]
    fn a_run_stuck_on_the_same_requests_at_two_looks_refuses_the_last_holder() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let run_of = asked(here, here, None, here);
        let (sender, events) = std::sync::mpsc::channel();
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        ledger.admit(1, 10);
        let mut runner = Runner {
            run: &run_of,
            output: &Output::kept(false).0,
            broker: Broker::listening(Some(here), sender.clone()).expect("listening"),
            events,
            sender,
            ledger,
            running: std::collections::BTreeMap::new(),
            answers: std::collections::BTreeMap::new(),
            stuck: None,
            others: false,
            looked_at: std::time::Instant::now(),
            most: 0,
        };
        let mut theirs = Vec::new();
        for (ticket, account, mebibytes) in [(1, 0, 50), (2, 1, 40), (3, 0, 30), (4, 1, 30)] {
            let (ours, their) = UnixStream::pair().expect("a pair");
            runner
                .handled(Event::Asked {
                    ticket,
                    account,
                    mebibytes,
                    answer: std::sync::Arc::new(ours),
                })
                .expect("asked");
            runner.settled().expect("settled");
            theirs.push(their);
        }
        runner.looked(None).expect("a look");
        assert_eq!(runner.stuck, Some(vec![3, 4]), "stuck at one look");
        runner.looked(None).expect("the next");
        assert_eq!(runner.stuck, None);
        drop(runner);
        let answers: Vec<String> = theirs
            .iter()
            .map(|mut their| {
                let mut said = String::new();
                their.read_to_string(&mut said).expect("read");
                said
            })
            .collect();
        assert_eq!(
            answers,
            [
                "granted\n",
                "granted\n",
                "",
                "refused every running test waits for room in 100 MiB, and no machine will end \
                 to free it: this test's machines are refused\n",
            ]
        );
    }

    /// Verifies: REQ-CI-641. Technique: state transition (the host's free
    /// memory below a request, then above it). Oracle: specification: the
    /// host's free memory is read at each decision, and a machine it cannot
    /// hold waits, unanswered, until it can.
    #[test]
    fn a_machine_waits_while_the_host_has_not_its_memory_free_and_is_granted_once_it_has() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let mut run_of = asked(here, here, None, here);
        run_of.host = host_with(here, 10);
        let (sender, events) = std::sync::mpsc::channel();
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        let mut runner = Runner {
            run: &run_of,
            output: &Output::kept(false).0,
            broker: Broker::listening(Some(here), sender.clone()).expect("listening"),
            events,
            sender,
            ledger,
            running: std::collections::BTreeMap::new(),
            answers: std::collections::BTreeMap::new(),
            stuck: None,
            others: false,
            looked_at: std::time::Instant::now(),
            most: 0,
        };
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        runner
            .handled(Event::Asked {
                ticket: 1,
                account: 0,
                mebibytes: 50,
                answer: std::sync::Arc::new(ours),
            })
            .expect("asked");
        runner.settled().expect("settled");
        assert_eq!(runner.ledger.waiting(), vec![1], "ten free hold no fifty");
        runner.looked(None).expect("a look");
        runner.looked(None).expect("the next");
        assert_eq!(
            runner.ledger.waiting(),
            vec![1],
            "never refused for the host"
        );
        host_with(here, 60);
        runner.settled().expect("settled");
        assert_eq!(runner.ledger.waiting(), Vec::<u64>::new());
        // The grant is written as it is decided: read without waiting.
        theirs.set_nonblocking(true).expect("not waited on");
        let mut said = [0; 8];
        std::io::Read::read_exact(&mut theirs, &mut said).expect("its answer, written already");
        assert_eq!(&said, b"granted\n");
        // A host whose memory cannot be read ends the run, saying so.
        std::fs::remove_file(here.join("meminfo")).expect("removed");
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        runner
            .handled(Event::Asked {
                ticket: 2,
                account: 0,
                mebibytes: 1,
                answer: std::sync::Arc::new(ours),
            })
            .expect("asked");
        let error = runner.settled().expect_err("unread");
        assert!(
            atomos_error::said(&error).starts_with(&format!(
                "what the run's machines have room for could not be read: {} could not be read: ",
                here.join("meminfo").display()
            )),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-641. Technique: boundary-value (the largest
    /// estimate equal to the room, and a mebibyte above it; two tests above
    /// it, the larger named; no test) and partition (the host named or
    /// not). Oracle: specification: brief guestroom item 4 and its review
    /// (finding 3) -- a host too small for a test is named once, as the run
    /// starts.
    #[test]
    fn a_host_too_small_for_a_test_is_named_once_as_the_run_starts() {
        let tests = |estimates: &[(&str, u64)]| -> VecDeque<(Test, u64)> {
            estimates
                .iter()
                .map(|(name, needs)| (named(name), *needs))
                .collect()
        };
        let room = 20 * 1024;
        assert_eq!(
            super::outgrown(Some("laptop"), room, &tests(&[("a", 4096), ("b", room)])),
            None
        );
        assert_eq!(super::outgrown(None, room, &tests(&[])), None);
        assert_eq!(
            super::outgrown(
                Some("laptop"),
                room,
                &tests(&[("a", 4096), ("plane", room + 1), ("b", room)])
            ),
            Some(
                "the run's room on laptop, 20.0 GiB, is too small for 1 of its 3 test(s): the \
                 largest, plane, is estimated at 20.1 GiB -- the most it held or reserved at once \
                 in its last runs, ten gibibytes where it never ran; each runs alone, and a \
                 machine larger than the room is refused"
                    .to_owned()
            )
        );
        assert_eq!(
            super::outgrown(
                None,
                room,
                &tests(&[
                    ("seven", 28 * 1024),
                    ("plane", 33 * 1024),
                    ("eight", 33 * 1024)
                ])
            ),
            Some(
                "the run's room on this host, 20.0 GiB, is too small for 3 of its 3 test(s): the \
                 largest, plane, is estimated at 33.0 GiB -- the most it held or reserved at once \
                 in its last runs, ten gibibytes where it never ran; each runs alone, and a \
                 machine larger than the room is refused"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-CI-641. Technique: partition (what says the room: the
    /// host's room for guests, the run's own group, a group above it it
    /// shares; the host named or not). Oracle: specification: the room is
    /// said with the host it is on and where it came from -- the host's
    /// with each term it keeps beside its guests -- and a run whose room
    /// cannot be read starts nothing.
    #[test]
    fn the_room_is_said_with_its_source_and_an_unread_room_starts_nothing() {
        use super::room::{Kept, Said};
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let kept = Kept {
            total: 257_728,
            dirty: 4096,
            kernel: 20_389,
            working: 20_480,
        };
        assert_eq!(
            super::said_room(Some("atomos-build24"), kept.room(), Said::Host(kept)),
            "the machines' room on atomos-build24: 207.7 GiB, the host's memory, 251.6 GiB, less \
             what it keeps beside its guests: 4.0 GiB of data waiting to be written, 19.9 GiB \
             the kernel holds and keeps free, and 20.0 GiB the build's working set; no control \
             group bounds the run tighter; what the host has free, and what every bounded group \
             has left, is read at every grant"
        );
        let slice = here.join("groups/gate.slice");
        assert_eq!(
            super::said_room(None, 100 * 1024 + 100, Said::Own(&slice)),
            format!(
                "the machines' room on this host: 100.0 GiB, what the run's own control group {} \
                 has left of its bound; what the host has free, and what every bounded group has \
                 left, is read at every grant",
                slice.display()
            )
        );
        let user = here.join("groups/user.slice");
        assert_eq!(
            super::said_room(
                Some("atomos-build17"),
                231_936,
                Said::Shared(&user, 453 << 29)
            ),
            format!(
                "the machines' room on atomos-build17: 226.5 GiB, the bound of {}, which the run \
                 shares with others (226.5 GiB); what the host has free, and what every bounded \
                 group has left, is read at every grant",
                user.display()
            )
        );
        host_with(here, 4096);
        std::fs::create_dir_all(slice.join("run.scope")).expect("made");
        for group in [slice.clone(), slice.join("run.scope")] {
            std::fs::write(group.join("cgroup.controllers"), "memory\n").expect("written");
        }
        std::fs::write(slice.join("run.scope/memory.max"), "max\n").expect("written");
        std::fs::write(slice.join("memory.max"), format!("{}\n", 239_u64 << 30)).expect("written");
        std::fs::write(here.join("cgroup"), "0::/gate.slice/run.scope\n").expect("written");
        let bounded = super::room::Host::of(&kernel_in(here)).expect("of");
        // Its group's files unread: the run starts no test.
        let run_of = Run {
            host: bounded,
            ..asked(here, here, None, here)
        };
        let error =
            run(&run_of, vec![named("never")], |_| 1, &Output::kept(false).0).expect_err("unread");
        assert!(
            matches!(error, Error::Room(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(!here.join("never.log").exists(), "nothing started");
        // Its groups read, and what the host keeps unread: nothing starts
        // either.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let there = elsewhere.path();
        let unkept = Run {
            host: host_with(there, 4096),
            ..asked(there, there, None, there)
        };
        std::fs::remove_file(there.join("zoneinfo")).expect("removed");
        let error =
            run(&unkept, vec![named("never")], |_| 1, &Output::kept(false).0).expect_err("unkept");
        assert!(
            atomos_error::said(&error).starts_with(&format!(
                "what the run's machines have room for could not be read: {} could not be read: ",
                there.join("zoneinfo").display()
            )),
            "{}",
            atomos_error::said(&error)
        );
        assert!(!there.join("never.log").exists(), "nothing started");
    }

    /// Verifies: REQ-CI-641. Technique: partition over the events. Oracle:
    /// specification: a request of no running test and one that is no
    /// request are refused, saying why; a signal the run noted ends it.
    #[test]
    fn a_request_of_no_test_and_a_line_that_is_no_request_are_refused_and_a_signal_ends_the_run() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let run_of = asked(here, here, None, here);
        let (sender, events) = std::sync::mpsc::channel();
        let mut runner = Runner {
            run: &run_of,
            output: &Output::kept(false).0,
            broker: Broker::listening(Some(here), sender.clone()).expect("listening"),
            events,
            sender,
            ledger: Ledger::new(4096),
            running: std::collections::BTreeMap::new(),
            answers: std::collections::BTreeMap::new(),
            stuck: None,
            others: false,
            looked_at: std::time::Instant::now(),
            most: 0,
        };
        let answered = |event: fn(UnixStream) -> Event, runner: &mut Runner<'_>| {
            let (ours, theirs) = UnixStream::pair().expect("a pair");
            runner.handled(event(ours)).expect("handled");
            let mut said = String::new();
            drop(runner.answers.remove(&9));
            (&theirs).read_to_string(&mut said).expect("read");
            said
        };
        let refused = answered(
            |answer| Event::Asked {
                ticket: 9,
                account: 4,
                mebibytes: 1,
                answer: std::sync::Arc::new(answer),
            },
            &mut runner,
        );
        assert_eq!(refused, "refused no test of account 4 runs\n");
        // A machine of a running test larger than the room is refused at
        // once, saying the room.
        runner.ledger.admit(4, 1);
        let larger = answered(
            |answer| Event::Asked {
                ticket: 9,
                account: 4,
                mebibytes: 4097,
                answer: std::sync::Arc::new(answer),
            },
            &mut runner,
        );
        assert_eq!(
            larger,
            "refused 4097 MiB is more than the run's room of 4096 MiB on this host, which the run \
             said as it started: the machine never fits there, and is not waited for\n"
        );
        // The host named where its kernel names it.
        std::fs::write(here.join("hostname"), "atomos-build24\n").expect("written");
        let named = answered(
            |answer| Event::Asked {
                ticket: 10,
                account: 4,
                mebibytes: 4097,
                answer: std::sync::Arc::new(answer),
            },
            &mut runner,
        );
        assert_eq!(
            named,
            "refused 4097 MiB is more than the run's room of 4096 MiB on atomos-build24, which \
             the run said as it started: the machine never fits there, and is not waited for\n"
        );
        assert_eq!(runner.ledger.waiting(), Vec::<u64>::new());
        runner.ledger.end(4);
        let unread = answered(
            |answer| Event::Unread {
                said: "release\n".to_owned(),
                answer: std::sync::Arc::new(answer),
            },
            &mut runner,
        );
        assert_eq!(
            unread,
            "refused \"release\\n\" is no request: reserve <account> <mebibytes>\n"
        );
        runner
            .handled(Event::Gone(9))
            .expect("nothing to give back");
        runner
            .handled(Event::Ended(4, std::time::Instant::now(), None))
            .expect("no such test");
        runner.looked(None).expect("nothing runs");
        let error = runner.looked(Some(15)).expect_err("a signal");
        assert!(
            matches!(error, Error::Interrupted(15)),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-6121. Technique: partition -- a version with a
    /// pre-release and a build's metadata, one with neither; several
    /// authors and none; every field written and none. Oracle:
    /// specification, The Cargo Book, "Environment variables Cargo sets for
    /// crates": the manifest's directory and file, the version's parts by the semantic version's
    /// grammar, the authors joined by `:`, a field the manifest leaves out
    /// told empty -- each by its name of `CARGO_TOLD`, in its order.
    #[test]
    fn cargo_tells_a_program_every_field_of_its_package() {
        let members = crate::deps::metadata::read_members(
            br#"{"packages": [
                {"id": "a", "name": "atomos-a", "version": "1.20.3-rc.1-two+build.5",
                 "source": null, "manifest_path": "/w/crates/atomos-a/Cargo.toml",
                 "license": "Apache-2.0", "license_file": "LICENCE",
                 "authors": ["First", "Second"], "description": "What it is",
                 "homepage": "home", "repository": "repository", "rust_version": "1.101",
                 "readme": "README.md"},
                {"id": "b", "name": "atomos-b", "version": "0.1.0", "source": null,
                 "manifest_path": "/w/crates/atomos-b/Cargo.toml", "license": null,
                 "description": null, "readme": null}
            ], "workspace_members": ["a", "b"], "workspace_root": "/w"}"#,
        )
        .expect("its form");
        let told: Vec<Vec<(&str, String)>> = members
            .members()
            .map(|package| {
                crate::flakes::enter::told(package)
                    .into_iter()
                    .map(|(name, value)| (name, value.to_string_lossy().into_owned()))
                    .collect()
            })
            .collect();
        let names: Vec<&str> = told[0].iter().map(|(name, _)| *name).collect();
        assert_eq!(names, crate::flakes::enter::CARGO_TOLD);
        let values = |told: &[(&str, String)]| -> Vec<String> {
            told.iter().map(|(_, value)| value.clone()).collect()
        };
        assert_eq!(
            values(&told[0]),
            [
                "/w/crates/atomos-a",
                "/w/crates/atomos-a/Cargo.toml",
                "1.20.3-rc.1-two+build.5",
                "1",
                "20",
                "3",
                "rc.1-two",
                "First:Second",
                "atomos-a",
                "What it is",
                "home",
                "repository",
                "Apache-2.0",
                "LICENCE",
                "1.101",
                "README.md",
            ]
        );
        assert_eq!(
            values(&told[1]),
            [
                "/w/crates/atomos-b",
                "/w/crates/atomos-b/Cargo.toml",
                "0.1.0",
                "0",
                "1",
                "0",
                "",
                "",
                "atomos-b",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
            ]
        );
    }

    /// Verifies: REQ-CI-6121. Technique: partition -- the loader's path with
    /// a build's directories and without, a profile known and not; a
    /// program in cargo's `deps` and one elsewhere; a build script that set
    /// variables, one that set none, one whose message says no `env`,
    /// another kind of message and a line that is no JSON. Oracle:
    /// specification, cargo's own path and layout (The Cargo Book, "Dynamic library paths", "Build
    /// cache"): the build's directories, then the profile's, then the
    /// toolchain's; what each script set, by its package.
    #[test]
    fn the_loader_s_path_and_a_script_s_variables_are_cargo_s() {
        let toolchain = Path::new("/r/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        let profile = Path::new("/t/debug");
        assert_eq!(
            super::library_path(
                &[PathBuf::from("/t/debug/build/a/out")],
                Some(profile),
                toolchain
            ),
            [Path::new("/t/debug/build/a/out"), profile, toolchain]
        );
        assert_eq!(super::library_path(&[], None, toolchain), [toolchain]);
        assert_eq!(
            super::profile_of(Path::new("/t/debug/deps/window-0123")),
            Some(profile)
        );
        assert_eq!(super::profile_of(Path::new("/t/debug/window")), None);
        assert_eq!(super::profile_of(Path::new("/")), None);
        let messages = concat!(
            "{\"reason\":\"build-script-executed\",\"package_id\":\"a 1\",",
            "\"env\":[[\"ONE\",\"1\"],[\"TWO\",\"two words\"],[\"BROKEN\"]]}\n",
            "{\"reason\":\"build-script-executed\",\"package_id\":\"b 1\",\"env\":[]}\n",
            "{\"reason\":\"build-script-executed\",\"package_id\":\"c 1\"}\n",
            "{\"reason\":\"compiler-artifact\",\"package_id\":\"d 1\",\"env\":[[\"X\",\"x\"]]}\n",
            "not JSON\n",
        );
        let scripts = super::scripts(messages);
        assert_eq!(
            scripts,
            super::Scripts::from([(
                "a 1".to_owned(),
                vec![
                    (OsString::from("ONE"), OsString::from("1")),
                    (OsString::from("TWO"), OsString::from("two words"))
                ]
            )])
        );
    }

    /// Verifies: REQ-CI-6121. Technique: partition -- a compiler that
    /// answers, one that fails, one that cannot be started; a directory
    /// that holds no workspace. Oracle: specification: the answer's line
    /// as the directory, and each failure refused by what failed.
    #[test]
    fn the_toolchain_and_the_packages_are_asked_or_refused_by_what_failed() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let answering = crate::process::Program::new("/bin/sh").args([
            "-c",
            "printf '/r/lib/rustlib/h/lib\\n'",
            "--",
        ]);
        assert_eq!(
            super::target_libdir(answering).expect("said"),
            Path::new("/r/lib/rustlib/h/lib")
        );
        let failed = super::target_libdir(crate::process::Program::new("/bin/sh").args([
            "-c",
            "echo no >&2; exit 3",
            "--",
        ]))
        .expect_err("failed");
        assert!(
            matches!(&failed, Unplaced::Toolchain { status: 3, said } if said == "no"),
            "{failed:?}"
        );
        let unstarted =
            super::target_libdir(crate::process::Program::new(root.path().join("none")))
                .expect_err("not started");
        assert!(matches!(unstarted, Unplaced::Unasked(_)), "{unstarted:?}");
        let none = super::told(
            root.path(),
            &crate::process::Program::cargo(),
            &super::Scripts::new(),
        )
        .expect_err("no workspace");
        assert!(matches!(none, Unplaced::Packages(_)), "{none:?}");
        assert_eq!(
            atomos_error::said(&none).split(": ").next(),
            Some("what cargo tells a program of its package")
        );
    }

    /// A workspace of one package, `probe`, every field of whose manifest
    /// is written, whose build script names a directory to the linker in
    /// its output and one of the machine's and sets a variable, and whose
    /// test program `record` writes its whole environment on its output.
    fn probe(root: &Path) {
        let files = [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/probe\"]\nresolver = \"3\"\n",
            ),
            (
                "crates/probe/Cargo.toml",
                "[package]\nname = \"probe\"\nversion = \"1.2.3-rc.1\"\nedition = \"2024\"\n\
                 authors = [\"First Author\", \"Second Author\"]\n\
                 description = \"A package whose every field cargo tells its programs\"\n\
                 homepage = \"home of the probe\"\nrepository = \"repository of the probe\"\n\
                 license = \"Apache-2.0\"\nlicense-file = \"LICENCE\"\nrust-version = \"1.85\"\n\
                 readme = \"README.md\"\npublish = false\n\n\
                 [[test]]\nname = \"record\"\nharness = false\n",
            ),
            ("crates/probe/LICENCE", "Apache-2.0\n"),
            ("crates/probe/README.md", "# probe\n"),
            ("crates/probe/src/lib.rs", ""),
            (
                "crates/probe/build.rs",
                "fn main() {\n    let out = std::env::var(\"OUT_DIR\").unwrap_or_default();\n    \
                 println!(\"cargo::rustc-link-search=native={out}/libraries\");\n    \
                 println!(\"cargo::rustc-link-search=native=/usr/lib\");\n    \
                 println!(\"cargo::rustc-env=PROBE_SET_BY_ITS_SCRIPT=as the script set it\");\n}\n",
            ),
            (
                "crates/probe/tests/record.rs",
                "use std::io::Write as _;\nuse std::os::unix::ffi::OsStrExt as _;\n\n\
                 fn main() {\n    let mut out = std::io::stdout().lock();\n    \
                 for (name, value) in std::env::vars_os() {\n        \
                 let _ = out.write_all(name.as_bytes());\n        \
                 let _ = out.write_all(b\"=\");\n        \
                 let _ = out.write_all(value.as_bytes());\n        \
                 let _ = out.write_all(b\"\\0\");\n    }\n}\n",
            ),
            (
                CONFIGURATION,
                include_str!("../../../../.cargo/config.toml"),
            ),
        ];
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
    }

    /// An environment as `record` wrote it: `<name>=<value>`, each ended by
    /// a NUL.
    fn recorded(output: &[u8]) -> BTreeMap<String, String> {
        output
            .split(|byte| *byte == 0)
            .filter(|pair| !pair.is_empty())
            .filter_map(|pair| {
                let pair = String::from_utf8_lossy(pair);
                pair.split_once('=')
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
            })
            .collect()
    }

    /// The variables in which a program the driver starts itself may
    /// differ from what cargo's own test run hands it, each with why: the
    /// test hands its cargo the probe's own target directory, which no
    /// program of the probe's is told by the driver -- the driver's cargo
    /// and its programs share the caller's, the one the driver builds into
    /// (`crate::flakes::target`). Every other difference is none that is
    /// meant.
    const MEANT: [(&str, &str); 1] = [(
        "CARGO_TARGET_DIR",
        "the test's cargo builds the probe into a directory of its own; the driver's programs are \
         handed the caller's, which the driver's own cargo builds into",
    )];

    /// Verifies: REQ-CI-6121. Technique: differential -- one real `cargo
    /// test` of a package every field of whose manifest is written and
    /// whose build script names a directory to the linker and sets a
    /// variable, its test program recording the whole environment it was
    /// started with, beside the same program started by the driver's one
    /// starter after the flakes stage's reading of the same build.
    /// Oracle: reference, cargo itself: every variable the same in both, but
    /// those [`MEANT`] names, each with its reason; the package's variables, the
    /// loader's path -- the script's directory in the build, the profile's,
    /// the toolchain's -- and the script's variable among them.
    #[test]
    fn a_program_the_driver_starts_sees_what_cargo_s_own_test_run_gives_it() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        probe(root.path());
        let target = root.path().join("target");
        // The cargo that built these tests, handed none of the flags of the
        // build that runs them -- the coverage stage's among them
        // (`crate::release::build::UNINHERITED`).
        let cargo = crate::release::build::UNINHERITED
            .iter()
            .fold(
                crate::process::Program::cargo(),
                crate::process::Program::env_remove,
            )
            .env("CARGO_TARGET_DIR", &target);
        let within = atomos_testkit::timeout::Timeout::Build.duration();
        let locked = cargo
            .clone()
            .args(["generate-lockfile", "--offline"])
            .current_dir(root.path())
            .output(within)
            .expect("cargo ran");
        assert!(
            locked.exit.success(),
            "{}",
            String::from_utf8_lossy(&locked.errors)
        );
        // The driver's reading of the build, as the flakes stage reads it.
        let mut said = String::new();
        let built = crate::flakes::built(
            &cargo,
            (root.path(), &target),
            &crate::flakes::Scope::Every,
            within,
            &mut |line| said.push_str(line),
        );
        let built = built.unwrap_or_else(|error| panic!("{}: {said}", atomos_error::said(&error)));
        let unit = built
            .units
            .iter()
            .find(|unit| unit.target == "test/record")
            .expect("the probe's record");
        // The caller's own variables of what is placed -- a run's records,
        // its directory -- are the driver's to hand, never cargo's: none
        // here, so that both sides are started alike.
        let placed = placed(root.path(), &built.linked, &|_| None).expect("placed");
        let started = super::as_cargo_runs(
            crate::process::Program::new(&unit.program),
            &unit.directory,
            &placed,
            &built.told,
        )
        .output(within)
        .expect("started");
        assert!(started.exit.success());
        let driver = recorded(&started.output);
        // cargo's own test run of the same program.
        let ran = cargo
            .args(["test", "--locked", "--offline", "--test", "record"])
            .current_dir(root.path())
            .output(within)
            .expect("cargo ran");
        assert!(
            ran.exit.success(),
            "{}",
            String::from_utf8_lossy(&ran.errors)
        );
        let cargo = recorded(&ran.output);
        let differing: Vec<String> = cargo
            .keys()
            .chain(driver.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|name| cargo.get(*name) != driver.get(*name))
            .filter(|name| MEANT.iter().all(|(meant, _)| meant != name))
            .map(|name| {
                format!(
                    "{name}: cargo {:?}, the driver {:?}",
                    cargo.get(name),
                    driver.get(name)
                )
            })
            .collect();
        assert_eq!(differing, Vec::<String>::new(), "differences not meant");
        // What the comparison holds is there: the package's variables, the
        // script's, and cargo's whole loader's path.
        for name in crate::flakes::enter::CARGO_TOLD {
            assert!(driver.contains_key(name), "{name} told");
        }
        assert_eq!(driver["CARGO_PKG_VERSION_PRE"], "rc.1");
        assert_eq!(driver["CARGO_PKG_AUTHORS"], "First Author:Second Author");
        assert_eq!(driver["PROBE_SET_BY_ITS_SCRIPT"], "as the script set it");
        let path: Vec<&str> = driver[LIBRARY_PATH].split(':').collect();
        assert_eq!(path.len(), 3, "{path:?}");
        assert!(path[0].ends_with("/out/libraries"), "{path:?}");
        assert_eq!(Path::new(path[1]), target.join("debug"));
        assert!(path[2].contains("/lib/rustlib/"), "{path:?}");
    }

    /// Verifies: REQ-CI-6121. Technique: partition -- an acceptance run's
    /// crate that is the workspace's member, a directory below it that is
    /// none; a process of the driver's that hands on what it was handed.
    /// Oracle: specification: the member's package told, by its directory,
    /// with the toolchain's libraries on the loader's path; a directory no
    /// member holds refused by its name; what cargo told this test handed
    /// on, which `crate::process` withholds otherwise.
    #[test]
    fn an_acceptance_run_s_crate_is_told_as_cargo_tells_it() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(root.path().join("src/inner")).expect("made");
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname = \"atomos-probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
             [workspace]\n",
        )
        .expect("written");
        std::fs::write(root.path().join("src/lib.rs"), "").expect("written");
        // A program where cargo lays one, in the probe's own directory.
        let profile = root.path().join("built").join("debug");
        let binary = profile.join("deps").join("probe-0123");
        let (placed, told) = super::handed(root.path(), &binary).expect("handed");
        let path = placed
            .iter()
            .find(|(name, _)| *name == LIBRARY_PATH)
            .map(|(_, path)| path.to_string_lossy().into_owned())
            .expect("a loader's path");
        let parts: Vec<&str> = path.split(':').collect();
        assert_eq!(parts.len(), 2, "{path}");
        assert_eq!(Path::new(parts[0]), profile);
        assert!(parts[1].contains("/lib/rustlib/"), "{path}");
        let package = &told[root.path()];
        assert!(
            package.contains(&(
                OsString::from("CARGO_PKG_NAME"),
                OsString::from("atomos-probe")
            )),
            "{package:?}"
        );
        let inner = root.path().join("src/inner");
        let refused = super::handed(&inner, &binary).expect_err("no member");
        assert!(
            matches!(&refused, Unplaced::Unpackaged { directory } if *directory == inner),
            "{refused:?}"
        );
        // What cargo told this test, handed on by name.
        let printed = |program: crate::process::Program| {
            let said = program
                .output(atomos_testkit::timeout::Timeout::Start.duration())
                .expect("ran");
            String::from_utf8_lossy(&said.output).into_owned()
        };
        let probe = || {
            crate::process::Program::new("/bin/sh")
                .args(["-c", "printf '%s' \"${CARGO_PKG_NAME-none}\""])
        };
        assert_eq!(printed(super::handed_on(probe())), env!("CARGO_PKG_NAME"));
        assert_eq!(printed(probe()), "none");
    }
}
