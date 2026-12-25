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
//!   side that starts it reserves its memory at the run's broker
//!   ([`broker`], `atomos_qemu::reservation`), and waits until the room is
//!   there -- `atomos test` the memory of every machine of a boot in one
//!   request before the first of them starts, the harness's
//!   `atomos_testkit::qemu::Machine` each machine's as it starts it. A test
//!   is counted at the larger of its estimate and its machines'
//!   reservations ([`ledger`]): what its machines are given is the least it
//!   holds, and its history only ever raises that.
//!   Admitting by history alone let twenty-one tests start in 241.9 GiB
//!   whose plane machines, at their 16 GiB floor (Q-513), wanted more than
//!   that together (atomos-build17, 2026-12-24).
//! - **A wait for room is no time of the test's own:** it is left out of
//!   its time, which the stage judges and keeps, and its deadline is moved
//!   by it; the time is said beside the test.
//!
//! Each test is a process of its own -- its program run with `--exact`
//! and its name, one thread -- in its crate's directory, what it says
//! written to `<results>/<test>.log`. Where the stage laid its run in
//! control groups (`atomos_ci::control_groups`), it is born in its group
//! under `tests/` (`cargo xtask control-groups exec`), is told its group
//! under `builds/`, its two groups' memory is read every [`LOOK`] --
//! `anon` and `shmem`, what its programs and its machines hold, never the
//! page cache, which the kernel gives back -- and its groups are emptied
//! when it ends, before its memory is given back. How it came out is
//! written to `<results>/<test>.done`: its status, its seconds, the most
//! it held or reserved in mebibytes (`-` where neither was measured) and
//! the seconds it waited for room. A test is told the file it names the
//! case it ran in, `<results>/<test>.case` ([`CASE`]). One that failed keeps
//! in the run's records, where the driver names them
//! (`crate::run::RECORDS_VARIABLE`, under `<program>/<test>/`), what it said
//! as `output.log`, every secret withheld by the one redaction of evidence,
//! and how it came out as `ended`, beside its consoles and its machines'
//! journals; one that passed keeps nothing there. The runner answers the
//! most tests that ran at once.

pub mod broker;
pub mod ledger;

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use atomos_output::Output;

use crate::control_groups;
use crate::history::{self, Fields};
use crate::process::{Program, Started};
use broker::{Broker, Event};
use ledger::{Account, Ledger, Ticket};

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
    /// The room, in mebibytes: the memory free as the run starts, less
    /// what is kept for the rest of the host. Counted however many tests
    /// may run at once: a cap on their number never lets their machines
    /// past the memory.
    pub room: u64,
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
    /// Where a failed test's record is kept, the run's records, where the
    /// driver names them.
    pub records: Option<PathBuf>,
    /// The root of Debian's pinned programs each test is told ([`ORACLES`]),
    /// where the stage laid them out.
    pub oracles: Option<PathBuf>,
}

/// What went wrong with a run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The driver's own program, which bears a laid run's tests, could not
    /// be found.
    #[error("the driver's own program could not be found")]
    Driverless(#[source] std::io::Error),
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
    /// The most its groups held at once, in mebibytes.
    peak: Option<u64>,
    /// Its requests waiting, and since when one has.
    waiting: usize,
    since: Option<Instant>,
    /// What it waited for room before.
    waited: Duration,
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

    /// Its groups' memory read, the most kept.
    fn measured(&mut self) {
        if let Some(groups) = &self.groups {
            let held = groups.iter().map(|group| held(group)).sum::<u64>() >> 20;
            self.peak = Some(self.peak.unwrap_or(0).max(held));
        }
    }
}

/// What a group's programs and machines hold, in bytes: `anon` and
/// `shmem` of its `memory.stat`; nothing where it cannot be read.
fn held(group: &Path) -> u64 {
    std::fs::read_to_string(group.join("memory.stat"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(key, _)| matches!(*key, "anon" | "shmem"))
        .filter_map(|(_, bytes)| bytes.trim().parse::<u64>().ok())
        .sum()
}

/// A run under way.
struct Runner<'a> {
    run: &'a Run,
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
    most: usize,
}

/// `tests` run as `run` says, each admitted by `estimate`: the most that
/// ran at once.
///
/// # Errors
///
/// Where the broker could not listen, a test's end could not be waited
/// for or how it came out not written, or the run was ended by a signal.
pub fn run(run: &Run, tests: Vec<Test>, estimate: impl Fn(&str) -> u64) -> Result<usize, Error> {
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
    let mut runner = Runner {
        run,
        broker,
        events,
        sender,
        ledger: Ledger::new(run.room),
        running: BTreeMap::new(),
        answers: BTreeMap::new(),
        stuck: None,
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
        runner.settled();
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
        let program = match &run.scope {
            Some(scope) => Program::new(&run.driver)
                .args(["control-groups", "exec"])
                .arg(scope)
                .args([test.name.as_str(), "--"])
                .arg(&run.binary)
                .args(arguments),
            None => Program::new(&run.binary).args(arguments),
        }
        .current_dir(&run.directory)
        .env(BROKER.0, self.broker.socket())
        .env(BROKER.1, account.to_string())
        .env(CASE, run.results.join(format!("{}.case", test.name)));
        let program = match &run.oracles {
            Some(laid) => program.env(ORACLES, laid),
            None => program,
        };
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
                peak: None,
                waiting: 0,
                since: None,
                waited: Duration::ZERO,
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
            } => {
                if self.ledger.ask(account, ticket, mebibytes) {
                    if let Some(running) = self.running.get_mut(&account) {
                        running.asked(now);
                    }
                    self.answers.insert(ticket, (account, answer));
                } else {
                    said(
                        &answer,
                        &broker::refused(&format!("no test of account {account} runs")),
                    );
                }
            }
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

    /// The requests the ledger grants now, answered.
    fn settled(&mut self) {
        let now = Instant::now();
        let granted = self.ledger.granted();
        for answer in granted
            .into_iter()
            .filter_map(|ticket| self.unanswered(ticket, now))
        {
            said(&answer, broker::GRANTED);
        }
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
    /// what it waited for room, and a run stuck since the last look
    /// unstuck; on `signal`, one the run noted, every test ended as the
    /// runner is dropped.
    fn looked(&mut self, signal: Option<i32>) -> Result<(), Error> {
        if let Some(signal) = signal {
            return Err(Error::Interrupted(signal));
        }
        self.unstuck();
        let now = Instant::now();
        for running in self.running.values_mut() {
            running.measured();
            let within = running.deadline + running.waited(now);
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
        let peak = match (running.peak, reserved) {
            (None, 0) => "-".to_owned(),
            (peak, reserved) => peak.unwrap_or(0).max(reserved).to_string(),
        };
        if let Some(emptied) = emptied {
            Output::new(false).error(&format!("{}: {emptied}", running.name));
        }
        let done = format!(
            "{status} {:.3} {peak} {:.3}\n",
            seconds.as_secs_f64(),
            waited.as_secs_f64()
        );
        written(self.run, &running.name, &done)?;
        if status != 0
            && let Some(records) = &self.run.records
        {
            let kept = records
                .join(self.run.binary.file_name().unwrap_or_default())
                .join(&running.name);
            if let Err(error) = kept_in(&kept, &self.run.results, &running.name, &done) {
                Output::new(false).error(&format!(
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
pub const USAGE: &str = "acceptance takes <memory> <tier> <jobs> <room> <scope|-> <directory> \
                         <binary> <results> [--ignored], each test's deadline in seconds and its \
                         name on standard input, a tab between, a line each";

/// `cargo xtask acceptance <memory> <tier> <jobs> <room> <scope|->
/// <directory> <binary> <results> [--ignored]`: the tests named on
/// standard input run ([`run`]), each estimated by the history of what it
/// held in `<memory>` ([`needs`]); answers the most that ran at once.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (asked, ignored) = match words.as_slice() {
        [asked @ .., "--ignored"] => (asked, true),
        asked => (asked, false),
    };
    let [memory, tier, jobs, room, scope, directory, binary, results] = asked else {
        output.error(USAGE);
        return ExitCode::from(crate::task::USAGE);
    };
    let (Ok(jobs), Ok(room)) = (jobs.parse::<usize>(), room.parse::<u64>()) else {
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
        Ok(history) => history,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    let fields = history::fields(&history);
    let run = std::env::current_exe()
        .map_err(Error::Driverless)
        .map(|driver| Run {
            jobs,
            room,
            scope: (*scope != "-").then(|| PathBuf::from(scope)),
            driver,
            directory: PathBuf::from(directory),
            binary: PathBuf::from(binary),
            results: PathBuf::from(results),
            ignored,
            sockets: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            records: records(|name| std::env::var_os(name)),
            oracles: std::env::var_os(ORACLES)
                .filter(|laid| !laid.is_empty())
                .map(PathBuf::from),
        });
    let _ = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
    match run.and_then(|run| self::run(&run, tests, |test| needs(&fields, tier, test))) {
        Ok(most) => {
            atomos_output::answer(&format!("{most}\n"));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::from(error.status())
        }
    }
}

/// The run's records, where the driver names them by
/// [`crate::run::RECORDS_VARIABLE`], as `variable` reads the environment:
/// none where it names none, or names an empty path.
fn records(variable: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    variable(crate::run::RECORDS_VARIABLE)
        .filter(|records| !records.is_empty())
        .map(PathBuf::from)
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
    use std::ffi::OsString;
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::broker::{Broker, Event};
    use super::ledger::Ledger;
    use super::{Error, Run, Runner, Test, UNMEASURED, UNSTARTED, needs, records, run, test};
    use crate::history::fields;

    /// A run of `binary` in `directory`, three at a time in 4 GiB, laid in
    /// `scope` where one is given, born there by `driver`.
    fn asked(directory: &Path, binary: &Path, scope: Option<&Path>, driver: &Path) -> Run {
        Run {
            jobs: 3,
            room: 4096,
            scope: scope.map(Path::to_owned),
            driver: driver.to_owned(),
            directory: directory.to_owned(),
            binary: binary.to_owned(),
            results: directory.to_owned(),
            ignored: false,
            sockets: Some(directory.to_owned()),
            records: None,
            oracles: None,
        }
    }

    fn named(name: &str) -> Test {
        Test {
            name: name.to_owned(),
            deadline: atomos_testkit::timeout::Timeout::Start.duration(),
        }
    }

    /// Verifies: REQ-CI-490, REQ-CI-642. Technique: partition. Oracle:
    /// specification: the most of the last five measured runs in the tier,
    /// ten gibibytes where none.
    #[test]
    fn a_test_needs_the_most_of_its_last_five_measured_runs_in_its_tier() {
        let history = "1\tfeature\tc\t900\tok\ta\n\
                       2\tfeature\tc\t100\tok\ta\n\
                       3\tfeature\tc\t200\tfailed\ta\n\
                       4\tfeature\tc\t300\tok\ta\n\
                       5\tfeature\tc\t-\tok\ta\n\
                       6\tfeature\tc\t1.5\tok\ta\n\
                       7\tfeature\tc\t250\tok\ta\n\
                       8\tfeature\tc\t260\tok\ta\n\
                       9\trelease\tc\t5000\tok\ta\n\
                       10\tfeature\tc\t700\tok\tb\n";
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

    /// Verifies: REQ-CI-490. Technique: equivalence classes of the
    /// driver's variable (a path, empty, unset, another variable set).
    /// Oracle: specification: the records are where the driver names them
    /// by `crate::run::RECORDS_VARIABLE`, and nowhere where it names none.
    #[test]
    fn the_records_are_where_the_driver_names_them_and_nowhere_where_it_names_none() {
        let named = |variable: &'static str, value: &'static str| {
            move |name: &str| (name == variable).then(|| OsString::from(value))
        };
        assert_eq!(
            records(named(
                crate::run::RECORDS_VARIABLE,
                "/run/ci/records/qemu-0123"
            )),
            Some(PathBuf::from("/run/ci/records/qemu-0123"))
        );
        assert_eq!(
            records(named(crate::run::RECORDS_VARIABLE, "")),
            None,
            "an empty path names none"
        );
        assert_eq!(records(|_: &str| None), None, "unset");
        assert_eq!(
            records(named(crate::inputs::RUN, "/run/ci")),
            None,
            "the run's own variable is not the records'"
        );
    }

    /// Verifies: REQ-CI-490, REQ-CI-642. Technique: scenario (a run laid
    /// in control groups, its groups read). Oracle: specification: a test
    /// born through the driver, its groups' anon and shmem the most it
    /// held, its groups emptied, and a group that cannot be emptied said.
    #[test]
    fn a_laid_test_is_born_through_the_driver_and_measured_in_its_groups() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let driver = here.join("driver");
        atomos_testkit::executable::write(
            &driver,
            "#!/bin/sh\n[ \"$1 $2 $5\" = 'control-groups exec --' ] || exit 9\n\
             printf '%s\\n' \"$4\" >\"$4.born\"\nshift 5\nexec \"$@\"\n",
            0o755,
        );
        let binary = here.join("program");
        atomos_testkit::executable::write(&binary, "#!/bin/sh\necho \"$@\"\n", 0o755);
        let scope = here.join("scope");
        for (group, stat) in [
            ("tests", "anon 2097152\nfile 99999999\nshmem 1048576\n"),
            ("builds", "anon 1048576\n"),
        ] {
            let at = scope.join(group).join("measured");
            std::fs::create_dir_all(&at).expect("made");
            std::fs::write(at.join("memory.stat"), stat).expect("written");
            std::fs::write(at.join("cgroup.events"), "populated 0\n").expect("written");
        }
        // A test whose groups were never made: nothing measured, and its
        // groups said, as they cannot be emptied.
        let run_of = asked(here, &binary, Some(&scope), &driver);
        let most = run(&run_of, vec![named("measured"), named("unmade")], |_| 1).expect("ran");
        assert_eq!(most, 2);
        let done = |name: &str| {
            std::fs::read_to_string(here.join(format!("{name}.done"))).expect("its end written")
        };
        let measured: Vec<String> = done("measured")
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            (measured[0].as_str(), measured[2].as_str()),
            ("0", "4"),
            "{measured:?}"
        );
        assert_eq!(
            std::fs::read_to_string(here.join("measured.born")).expect("born through the driver"),
            "measured\n"
        );
        assert_eq!(
            std::fs::read_to_string(here.join("measured.log")).expect("said"),
            "--exact measured --test-threads=1\n"
        );
        for group in ["tests", "builds"] {
            assert_eq!(
                std::fs::read_to_string(scope.join(group).join("measured/cgroup.kill"))
                    .expect("killed"),
                "1"
            );
        }
        assert!(done("unmade").starts_with("0 "), "{}", done("unmade"));
        assert!(
            done("unmade").contains(" 0 "),
            "nothing it held: {}",
            done("unmade")
        );
    }

    /// Verifies: REQ-CI-490, REQ-CI-570. Technique: equivalence classes of
    /// a test's end (failed, passed) and of the records' place (one that
    /// can be made, one under a file). Oracle: specification: a failed
    /// test's record holds what it said, its secret withheld, as
    /// `output.log` and its `.done` as `ended`; a passed test keeps none; a
    /// record that cannot be made is said and fails nothing; every test is
    /// told the file it names its case in and the root of the pinned
    /// programs the stage laid, each by the test kit's variable.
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
                "#!/bin/sh\nprintf '%s\\n' \"${}\" \"${}\" >\"$2.told\"\n\
                 case \"$2\" in fails) echo '| a table |'; echo 'panicked at {}' >&2; \
                 exit 101 ;; esac\n",
                super::CASE,
                super::ORACLES,
                ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat()
            ),
            0o755,
        );
        let records = here.join("records");
        let oracles = here.join("oracles");
        let run_of = Run {
            records: Some(records.clone()),
            oracles: Some(oracles.clone()),
            ..asked(here, &binary, None, &binary)
        };
        run(&run_of, vec![named("fails"), named("passes")], |_| 1).expect("ran");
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
                "{}\n{}\n",
                here.join("passes.case").display(),
                oracles.display()
            )
        );
        // Records under a file: nothing kept, the run's end unchanged.
        let file = here.join("a-file");
        std::fs::write(&file, "").expect("written");
        let unkept = Run {
            records: Some(file.clone()),
            ..run_of
        };
        run(&unkept, vec![named("fails")], |_| 1).expect("ran all the same");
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
        assert_eq!(run(&run_of, vec![named("a")], |_| 1).expect("ran"), 0);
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
        let error = run(&unlistened, vec![named("a")], |_| 1).expect_err("no socket");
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
        let error = run(&unwritable, vec![named("a")], |_| 1).expect_err("no results");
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
            broker: Broker::listening(Some(here), sender.clone()).expect("listening"),
            events,
            sender,
            ledger,
            running: std::collections::BTreeMap::new(),
            answers: std::collections::BTreeMap::new(),
            stuck: None,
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
            runner.settled();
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
            broker: Broker::listening(Some(here), sender.clone()).expect("listening"),
            events,
            sender,
            ledger: Ledger::new(4096),
            running: std::collections::BTreeMap::new(),
            answers: std::collections::BTreeMap::new(),
            stuck: None,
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
}
