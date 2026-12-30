// SPDX-License-Identifier: Apache-2.0

//! A plan run: its jobs started the cheapest first as the machine has room
//! for them, each supervised to its end and held to its deadline, what each
//! said relayed in the order of the plan, and a failure or a signal ending
//! the rest (decision 0200).
//!
//! **Every job is a program**, in a process group of its own: a stage of
//! the shell script, a cargo, or the driver's own work -- the repository's
//! rules, the commit messages, the secrets scan, the manual's style, the
//! replay of the fuzz targets' corpora, the deps stage's jobs -- run by the
//! driver's own program as a job of its own (`cargo xtask job <id>`,
//! [`crate::task`]), so that every job can be ended, and every job's
//! processor time is the kernel's account of it when it is reaped
//! ([`crate::process::Started::processor`]): what its processes spent of
//! the processor, never the clock's, which counts every wait on a loaded
//! machine (CONTRIBUTING §5d rule 45). Work on a thread of the driver could
//! be neither. So is the judging of a test job's tests, which starts as the
//! job's program ends (`cargo xtask verdict`, [`crate::verdict::program`]):
//! held to what is left of the job's deadline, its processor time the
//! job's, the job's outcome what its verdict makes it.
//!
//! **Every job has a deadline** (decisions 0051 and 0200), drawn as it
//! starts by the one rule of [`crate::deadline`] -- from its stage's own
//! runs on the machine, in the run's tier -- and held at every look: past
//! it, a program's group is asked to end (`SIGTERM`) and ended (`SIGKILL`)
//! ten seconds later ([`crate::process::Started::hold_to`]); and a
//! program that ended later than it ran past it, however late the look
//! that learnt its end ([`crate::process::Started::overran`]). The job
//! failed, named with its deadline, what that was drawn from, how long it
//! ran and its log ([`Overrun`]), and the run ends the rest as on any
//! failure. A deadline is part of what a running job is, in the run's
//! own state of each: none runs without one.
//!
//! What each job does, when it starts and ends, what it holds and how it
//! comes out is written as it happens to the run's directory,
//! `target/ci/<run>/`: `events.jsonl`, a line of JSON each -- each job's
//! start and end, each failing case a property test kept during the run
//! ([`kept_cases`]), and each place under the crates that could not be read
//! for them, which fails the run but takes no job's outcome with it --, the
//! plan as `--plan` says it, and each job's log, whole -- and the QEMU
//! tests' records, which the test harness writes there; the last
//! [`KEPT_RUNS`] runs' directories are kept, the older removed as a run
//! starts, and the records of a week ago with them ([`pruned`]). A job that
//! failed is started again alone by `cargo xtask ci <stage>`.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime};

use atomos_output::{Ended, Output};

use crate::allotment::{Allotment, Bank, Tokens};
use crate::deadline::Deadline;
use crate::kept_cases;
use crate::model::Stage;
use crate::plan::{FLAKES, Job, Plan, TESTS, Tests, Work};
use crate::process::{Exit, Program, Started};
use crate::verdict::program::{Failed, Judgement};

/// How often the run looks at its jobs.
pub const LOOK: Duration = Duration::from_millis(25);

/// How long a job asked to end has before its group is ended: a second,
/// within the two `vm-gate.sh` gives the whole run between its `SIGTERM`
/// and its `SIGKILL`, which reaches the driver's group and not the jobs'.
pub const ENDING: Duration = Duration::from_secs(1);

/// How many runs' directories are kept: each is the run's plan, events and
/// logs, 16 to 60 KiB on build5 for the commit and feature tiers
/// (2026-12-21), so that fifty -- a few days' runs on one worktree -- are
/// 3 MiB at most beside the gigabytes of the target directory they sit in;
/// and a run that boots QEMU tests their records besides, kept for
/// [`RECORDS_KEPT_FOR`] at most.
pub const KEPT_RUNS: usize = 50;

/// What a run's directory keeps the records of its QEMU tests in: each
/// test's timeline of its phases and its machines' consoles, written by the
/// test harness (atomos-testkit's evidence, roadmap M0.268), up to 16 MiB a
/// test.
pub const RECORDS: &str = "qemu";

/// What names the directory of a run's records to its stages and the test
/// harness beneath them (atomos-testkit's `evidence::RECORDS`, held equal to
/// this one by a test): the run's directory and [`RECORDS`] in it, so that
/// the layout is said here alone.
pub const RECORDS_VARIABLE: &str = "ATOMOS_CI_RECORDS";

/// How long a run's QEMU records are kept: a week, as the test harness
/// keeps a record it writes outside a run -- the runs of a block from its
/// start to its landing -- so that a machine's runs of a day hold some
/// hundreds of megabytes of them at most, not fifty runs' worth.
pub const RECORDS_KEPT_FOR: Duration = Duration::from_hours(7 * 24);

/// A run's name, its directory's: when the run started and the driver
/// that runs it, `<seconds>.<nanoseconds>-<process>` -- the seconds since
/// the epoch, the nanoseconds into that second in nine digits, and the
/// driver's process ID -- the one place a run's name is made and read.
///
/// The runs kept are ordered by the clock alone, to the nanosecond, here
/// and nowhere else ([`pruned`]): a process ID says nothing of when, since
/// the kernel hands them out again from the bottom once they reach
/// `pid_max` (on 2026-12-27 a test that took the newest of two runs of one
/// second by their process IDs read the first, its processes' IDs at
/// 4,151,403 of 4,194,304). The process ID only keeps apart two runs of
/// one instant, whose order is then no one's. A name has no order of its
/// own to find a run by: a run says its directory as it starts
/// ([`said`]), and a reader takes it by that ([`found`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name {
    /// Seconds since the epoch.
    seconds: u64,
    /// Nanoseconds into that second, below a billion.
    nanoseconds: u32,
    /// The driver's process ID.
    process: u32,
}

impl Name {
    /// A run of this process, starting now; at the epoch where the clock
    /// stands before it.
    #[must_use]
    pub fn now() -> Self {
        let since = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        Self::at(since, std::process::id())
    }

    /// A run of the driver `process`, started `since` the epoch.
    #[must_use]
    pub const fn at(since: Duration, process: u32) -> Self {
        Self {
            seconds: since.as_secs(),
            nanoseconds: since.subsec_nanos(),
            process,
        }
    }

    /// The seconds since the epoch it started at.
    #[must_use]
    pub const fn seconds(self) -> u64 {
        self.seconds
    }

    /// What the runs kept are ordered by: when each started, the process
    /// ID only between two of one instant.
    const fn order(self) -> (u64, u32, u32) {
        (self.seconds, self.nanoseconds, self.process)
    }
}

/// A name of a directory that is no run's: not named as a run names its
/// own.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a run's directory is named <seconds>.<nanoseconds>-<process>, nine digits of nanoseconds \
     and no leading zero elsewhere: not {0:?}"
)]
pub struct Unnamed(pub String);

/// The start a run's directory is named by, where it is named as a run
/// names its own, byte for byte -- nine digits of nanoseconds, no leading
/// zero elsewhere, no sign: the name made again from what was read is the
/// one check.
impl std::str::FromStr for Name {
    type Err = Unnamed;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let read = || {
            let (stamp, process) = name.split_once('-')?;
            let (seconds, nanoseconds) = stamp.split_once('.')?;
            let nanoseconds = nanoseconds
                .parse::<u32>()
                .ok()
                .filter(|nanoseconds| *nanoseconds < 1_000_000_000)?;
            let since = Duration::new(seconds.parse().ok()?, nanoseconds);
            let named = Self::at(since, process.parse().ok()?);
            (named.to_string() == name).then_some(named)
        };
        read().ok_or_else(|| Unnamed(name.to_owned()))
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}.{:09}-{}",
            self.seconds, self.nanoseconds, self.process
        )
    }
}

/// What a run says before its directory, as it starts: a note of its own
/// (`note: `, [`atomos_output::Output::note`]), before any job's line.
pub const SAID: &str = "the run's directory: ";

/// What the run the driver makes once more on a quiet machine says before
/// its directory, in place of [`SAID`]: its verdict is the one that counts
/// ([`crate::times::again_quiet`]).
pub const SAID_AGAIN: &str = "the run's directory, once more on the machine quiet: ";

/// The note a run whose directory is `directory` says of it as it starts.
/// The output escapes what would move a terminal's cursor
/// (`atomos_terminal_text::Foreign::escaped`), so that a directory whose
/// path holds a control character, a backslash or bytes that are no UTF-8
/// is said in a form that does not read back as it, which [`found`]
/// refuses.
#[must_use]
pub fn said(directory: &Path) -> String {
    format!("{SAID}{}", directory.display())
}

/// Why a run's directory is not found in its output ([`found`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unfound {
    /// No line of the output is the run's note of its directory.
    #[error("the output says no run's directory: no line begins `note: {SAID}`")]
    Unsaid,
    /// The note says a path that does not read back as the directory's.
    #[error(
        "the run's directory was said as {said:?}, which does not read back as its path: it holds {holds}"
    )]
    Unreadable {
        /// The path as the note says it.
        said: String,
        /// What in it does not read back.
        holds: Unreadable,
    },
}

/// What in a said path does not read back as the path's own: the output's
/// escaping or the path's display stands in for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// U+FFFD, the display's stand-in for bytes that are no UTF-8.
    #[error("U+FFFD, which stands for bytes of the path that are no UTF-8")]
    Replacement,
    /// An escape the output writes for a control character: `\t`, `\r`,
    /// `\x` and two digits, `\u{..}`.
    #[error(
        "a control character's escape (\\t, \\r, \\x.., \\u{{..}}), which stands for the character"
    )]
    Escape,
    /// A backslash, which the output doubles where an escape could be read
    /// after it.
    #[error("a backslash, which the output doubles where an escape could be read after it")]
    Backslash,
}

/// The directory of the run whose output is `output`, as it said it
/// ([`said`]): the first line that is that note -- the run says it before
/// any job's line, and a job's own lines, relayed after it, may hold
/// another run's -- or, where the driver ran it once more on a quiet
/// machine, the first line that is the note of that run ([`SAID_AGAIN`]),
/// whose verdict counts. Its output read as a program reads it, not a terminal's,
/// which breaks a long line to its width.
///
/// # Errors
///
/// [`Unfound::Unsaid`]: no line is the note; [`Unfound::Unreadable`]: the
/// path said holds what the output or the path's display stands in for,
/// so that it is not the directory's.
pub fn found(output: &str) -> Result<PathBuf, Unfound> {
    let note = |said: &str| {
        output
            .lines()
            .find_map(|line| line.strip_prefix("note: ")?.strip_prefix(said))
    };
    let said = note(SAID_AGAIN)
        .or_else(|| note(SAID))
        .ok_or(Unfound::Unsaid)?;
    match unreadable(said) {
        Some(holds) => Err(Unfound::Unreadable {
            said: said.to_owned(),
            holds,
        }),
        None => Ok(PathBuf::from(said)),
    }
}

/// What in the path `said` does not read back as the path's own, the
/// first found of U+FFFD, a control character's escape and a backslash;
/// none where it reads back whole.
fn unreadable(said: &str) -> Option<Unreadable> {
    if said.contains('\u{fffd}') {
        return Some(Unreadable::Replacement);
    }
    let mut characters = said.chars();
    let mut backslash = false;
    while let Some(character) = characters.next() {
        if character == '\\' {
            if matches!(characters.next(), Some('t' | 'r' | 'x' | 'u')) {
                return Some(Unreadable::Escape);
            }
            backslash = true;
        }
    }
    backslash.then_some(Unreadable::Backslash)
}

/// How a job came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It ran and passed.
    Passed,
    /// It ran and passed, but something in it could not run: each said.
    Skipped(Vec<String>),
    /// It failed by tests in quarantine alone, each failing only some of
    /// the times it ran (decision 0259 §9, Q-643): each said, and what it
    /// skipped beside them, each said. Its failures are classified: where
    /// nothing else failed or did not run, the run exits 2, never 0
    /// (decision 0424 point 4).
    Quarantined {
        /// Its tests in quarantine that failed, each said.
        tests: Vec<String>,
        /// What it skipped, each said: a skip is counted as a skip, never
        /// as a classified failure.
        skips: Vec<String>,
    },
    /// It failed: how. A job ended by a signal the driver did not send --
    /// the kernel's, a person's, another program's -- failed.
    Failed(String),
    /// It ran past its deadline, and was ended: a failure, said with its
    /// deadline.
    Overran(Overrun),
    /// The driver ended it before its end: on a signal to the run, or on
    /// another job's failure.
    Cancelled,
    /// It never started.
    NotRun,
}

impl Outcome {
    /// The word the outcome is written with in the events and the summary.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Skipped(_) => "skipped",
            Self::Quarantined { .. } => "quarantined",
            Self::Failed(_) => "failed",
            Self::Overran(_) => "overran",
            Self::Cancelled => "cancelled",
            Self::NotRun => "not run",
        }
    }

    /// Whether it did its work: it passed, with or without skips, or failed
    /// only by tests in quarantine, which the run's summary names. A job
    /// that failed, ran past its deadline or was ended by the driver did
    /// not, and the run's route shows it failed.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        match self {
            Self::Passed | Self::Skipped(_) | Self::Quarantined { .. } => true,
            Self::Failed(_) | Self::Overran(_) | Self::Cancelled | Self::NotRun => false,
        }
    }

    /// How it failed, where it did: ran past its deadline, or otherwise.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        match self {
            Self::Failed(why) => Some(why.clone()),
            Self::Overran(overrun) => Some(overrun.to_string()),
            Self::Passed
            | Self::Skipped(_)
            | Self::Quarantined { .. }
            | Self::Cancelled
            | Self::NotRun => None,
        }
    }
}

/// A job that ran past its deadline: what its failure names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overrun {
    /// Its deadline, and what that was drawn from.
    pub deadline: Deadline,
    /// How long it ran, to its end.
    pub ran: Duration,
    /// Its log, whole.
    pub log: PathBuf,
}

impl std::fmt::Display for Overrun {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "it ran past its deadline of {} and was ended after {} (log {})",
            self.deadline,
            atomos_output::duration(self.ran),
            self.log.display()
        )
    }
}

/// What a job did.
#[derive(Debug, Clone, PartialEq)]
pub struct Done {
    /// How it came out.
    pub outcome: Outcome,
    /// When it started and how long it took; none where it never started.
    pub ran: Option<(SystemTime, Duration)>,
    /// What it spent of the processor, its own and that of every process
    /// of it that was waited for ([`crate::process::Started::processor`]);
    /// none where it never started.
    pub processor: Option<Duration>,
    /// How many units of work it did, where its stage counts them
    /// ([`crate::model::Stage::counted`]) and its program said it in its
    /// slot ([`crate::inputs::WORK`]); none otherwise.
    pub work: Option<u64>,
    /// Its failed tests that are the base's red, as its judging said each
    /// with its evidence ([`crate::verdict::base`]): said and counted, the
    /// job failed all the same.
    pub foreign: Vec<String>,
    /// Each program of it its run never started, by its package and its
    /// program ([`crate::verdict::program::Failed::program_named`]), as
    /// its judging said them: none of their tests passed or failed.
    pub not_started: Vec<String>,
    /// Its tests whose failure fails it, as its judging said each, with the
    /// one command that repeats it ([`crate::verdict::rerun::Repeater::repeated`]).
    pub failed: Vec<Failed>,
}

/// What a run did.
#[derive(Debug, Clone, PartialEq)]
pub struct Ran {
    /// What each job did, in the order of the plan.
    pub done: Vec<Done>,
    /// Each place under the crates that could not be read, as the run
    /// started or as it ended, for the cases its property tests kept, with
    /// why (§5d rule 51): a case found there may be named nowhere, and the
    /// run fails (fail closed).
    pub unread: Vec<String>,
}

/// Where a run is, and what its jobs are given.
pub struct Setting<'a> {
    /// The repository's root.
    pub root: &'a Path,
    /// The driver's own program, which runs the driver's own work as a job
    /// of its own (`cargo xtask job <id>`).
    pub driver: &'a Path,
    /// The run's directory.
    pub directory: &'a Path,
    /// What every job's environment holds besides the caller's.
    pub environment: &'a [(String, String)],
    /// The jobserver every job's cargo draws its cores from.
    pub jobserver: &'a jobserver::Client,
    /// Where the driver shows what it does.
    pub output: &'a Output,
    /// The signal the run was asked to end by, once one came: nought
    /// before.
    pub interrupted: &'a Arc<AtomicI32>,
    /// Whether one job's failure leaves the others to their end, rather
    /// than end them.
    pub keep_going: bool,
    /// The deadline of a job, drawn as it starts: by the CI's one rule
    /// over its stage's runs ([`crate::deadline::of_job`]).
    pub deadline: &'a dyn Fn(&Job) -> Deadline,
    /// What the run is, which its events open with
    /// ([`crate::evidence::Opening`]): every run's, a part's with its part.
    pub opening: &'a crate::evidence::Opening,
    /// The gate's record of the mutation stage's verdicts, which the
    /// driver reads itself and hands the mutation job alone
    /// ([`crate::mutation::recorded::RECORD`]): no job that runs a test
    /// is handed it. None where the gate named none.
    pub record: Option<&'a Path>,
    /// What reaches the run's tree from the shell that started it, where
    /// the caller said ([`crate::inputs::REPEAT_VIA`]): handed to the
    /// judging of a test job's tests alone, which begins each failed test's
    /// command with it.
    pub repeat_via: Option<&'a str>,
}

impl std::fmt::Debug for Setting<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Setting")
            .field("root", &self.root)
            .field("driver", &self.driver)
            .field("directory", &self.directory)
            .field("environment", &self.environment)
            .field("jobserver", &self.jobserver)
            .field("output", &self.output)
            .field("interrupted", &self.interrupted)
            .field("record", &self.record)
            .field("keep_going", &self.keep_going)
            .field("opening", &self.opening)
            .field("repeat_via", &self.repeat_via)
            .finish_non_exhaustive()
    }
}

/// A job while it runs, and what it is held to.
struct Supervised {
    /// Its program, in a group of its own.
    started: Started,
    /// The jobserver's token it holds.
    tokens: Tokens,
    /// When its job's first program was asked to start
    /// ([`Started::began`]): what the time the job ran is counted from.
    began: Instant,
    at: SystemTime,
    deadline: Deadline,
    /// What its program is held to from its own start: the job's
    /// deadline, or what is left of it for the judging of its tests.
    within: Duration,
    /// Where its program judges the tests of the job's own, which ended
    /// so ([`crate::verdict`]); none while the job's own program runs.
    unjudged: Option<Unjudged>,
}

/// A test job whose program ended, its tests not judged yet: how its
/// program came out, and what it spent of the processor.
struct Unjudged {
    outcome: Outcome,
    processor: Option<Duration>,
}

/// The state of one job of the run.
struct Slot {
    log: PathBuf,
    skips: PathBuf,
    /// Where a stage of the shell script writes the divisions of its part
    /// ([`crate::partition::DIVISION`]).
    division: PathBuf,
    work: PathBuf,
    running: Option<Supervised>,
    done: Option<Done>,
    relayed: u64,
    /// For a test job, the judging of its tests ([`crate::verdict`]), to
    /// start as its program ends, but for its share of the job's deadline,
    /// which the job's start draws; and where it writes its judgement.
    judging: Option<Program>,
    verdict: PathBuf,
    /// A test job's places of its own while it runs ([`places`]).
    places: Option<tempfile::TempDir>,
}

/// The directory a run of the repository at `root` keeps its runs in: its
/// build directory's `ci/` -- `CARGO_TARGET_DIR`'s where that is set, as
/// cargo's own -- each run's directory beneath it by its name. One place
/// for the run that writes them and the command that reads one again
/// (`cargo xtask rerun`, [`crate::verdict::rerun`]), from whichever of the
/// repository's directories it is asked.
#[must_use]
pub fn runs(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map_or_else(|| root.join("target"), PathBuf::from)
        .join("ci")
}

/// Every job of `plan` run as `setting` says: what each did, in the order
/// of the plan, and what the run could not read of the cases its property
/// tests kept.
///
/// # Errors
///
/// What the file system or the kernel answered where the run could not
/// write its directory, start a job or wait for one.
pub fn execute(plan: &Plan, setting: &Setting<'_>) -> Result<Ran, std::io::Error> {
    std::fs::create_dir_all(setting.directory)?;
    std::fs::write(setting.directory.join("plan.txt"), plan.said())?;
    let mut events = File::create(setting.directory.join("events.jsonl"))?;
    // The cases kept as the run starts, against which it names its own.
    let kept_before = kept_cases::found(setting.root);
    written_text(&mut events, setting.opening.line())?;
    let route = setting.output.route(if plan.whole {
        format!("The {} tier", plan.tier.word())
    } else {
        "The stages named".to_owned()
    });
    let steps: Vec<usize> = plan.jobs.iter().map(|job| route.add(job.id())).collect();
    route.plan();
    // The caller's variables as the jobs take them, said before any job
    // starts: a switch no job is handed is never dropped unsaid (§6a).
    for line in plan.inputs.said().lines().filter(|line| !line.is_empty()) {
        setting.output.note(line.trim_start());
    }
    let mut slots = slots(plan, setting);
    let mut allotment = Allotment::new(plan.machine.cores, plan.machine.memory);
    let mut bank = Bank::new(setting.jobserver)?;
    let mut ending: Option<Instant> = None;
    let mut head = 0;
    loop {
        if setting.interrupted.load(Ordering::SeqCst) != 0 && ending.is_none() {
            ending = Some(Instant::now());
        }
        // Each running job that ended, accounted for.
        for (index, job) in plan.jobs.iter().enumerate() {
            let slot = &mut slots[index];
            let Some(done) = ended(&job.work, slot, ending.is_some(), setting.jobserver)? else {
                continue;
            };
            allotment.give(&job.need);
            let failed = done.outcome.failure().is_some();
            divided(&mut events, job, &slot.division)?;
            event(&mut events, job, "ended", Some(&done), None)?;
            if done.outcome.succeeded() {
                route.end(steps[index], Ended::Done);
            } else {
                route.fail(steps[index]);
            }
            slot.done = Some(done);
            // Its places go with it.
            slot.places = None;
            if failed && !setting.keep_going && ending.is_none() {
                ending = Some(Instant::now());
            }
        }
        supervised(&mut slots, ending.is_some())?;
        // The next jobs that fit, in the plan's order.
        if ending.is_none() {
            for (index, job) in plan.jobs.iter().enumerate() {
                let slot = &mut slots[index];
                if slot.running.is_some() || slot.done.is_some() || !allotment.fits(&job.need) {
                    continue;
                }
                // The first that fits waits for its tokens; none after it
                // takes one first.
                let Some(tokens) = bank.take(1)? else {
                    break;
                };
                let deadline = (setting.deadline)(job);
                let started = start(job, slot, setting, allotment.counted(&job.need))?;
                allotment.take(&job.need);
                route.begin(steps[index]);
                event(&mut events, job, "started", None, Some(&deadline))?;
                slot.running = Some(Supervised {
                    // Its program's own start, which its deadline is held
                    // from and the time it ran counted from.
                    began: started.began(),
                    started,
                    tokens,
                    at: SystemTime::now(),
                    within: deadline.within,
                    deadline,
                    unjudged: None,
                });
            }
        }
        head = relay(&mut slots, head, setting.output, false)?;
        let running = slots.iter().any(|slot| slot.running.is_some());
        if !running && (ending.is_some() || slots.iter().all(|slot| slot.done.is_some())) {
            break;
        }
        if let Some(asked) = ending {
            stop_overdue(&mut slots, asked);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the jobs' ends, the jobserver's tokens and the logs' growth; the \
                      events would be SIGCHLD from a signal descriptor, the tokens' channel and an \
                      inotify watch on the logs"
        )]
        std::thread::sleep(LOOK);
    }
    if setting.opening.parted().is_some() {
        written_text(
            &mut events,
            crate::evidence::ImageRecord::of(setting.directory).line(),
        )?;
    }
    closed(&mut events, setting.root)?;
    relay(&mut slots, head, setting.output, true)?;
    let unread = kept_named(&mut events, setting, &kept_before)?;
    Ok(ran(slots, unread))
}

/// What the run whose jobs' `slots` are did, a job it did not start not
/// run, and the places `unread` for the cases its property tests kept.
fn ran(slots: Vec<Slot>, unread: Vec<String>) -> Ran {
    Ran {
        done: slots
            .into_iter()
            .map(|slot| {
                slot.done.unwrap_or(Done {
                    outcome: Outcome::NotRun,
                    ran: None,
                    processor: None,
                    work: None,
                    foreign: Vec::new(),
                    not_started: Vec::new(),
                    failed: Vec::new(),
                })
            })
            .collect(),
        unread,
    }
}

/// Each failing case the property tests kept during the run, against the
/// cases kept `before` it (§5d rule 51), named in the run's `events` and
/// said: the record carries it home from wherever the run ran. And each
/// place under the crates that could not be read for them, as the run
/// started or now, named and said as well: what is returned.
fn kept_named(
    events: &mut File,
    setting: &Setting<'_>,
    before: &kept_cases::Found,
) -> Result<Vec<String>, std::io::Error> {
    let after = kept_cases::found(setting.root);
    let mut unread = before.unread.clone();
    unread.extend(after.unread.iter().cloned());
    unread.sort();
    unread.dedup();
    for place in &unread {
        written_line(
            events,
            &UnreadEvent {
                what: "unread",
                place,
                at: now(),
            },
        )?;
        setting.output.error(&format!(
            "the cases property tests kept could not all be read ({place}); a case found \
             there may be named nowhere (\u{a7}5d rule 51)"
        ));
    }
    for kept in kept_cases::added(before, &after) {
        written_line(
            events,
            &KeptEvent {
                what: "kept",
                file: &kept.file,
                cases: &kept.cases,
                at: now(),
            },
        )?;
        for said in kept.said() {
            setting.output.note(&said);
        }
    }
    Ok(unread)
}

/// The slots of `plan`'s jobs, each with its log, its skips and, for a
/// test job, the judging of its tests.
fn slots(plan: &Plan, setting: &Setting<'_>) -> Vec<Slot> {
    plan.jobs
        .iter()
        .map(|job| {
            let id = job.id();
            Slot {
                log: named(setting.directory, &id, "log"),
                skips: named(setting.directory, &id, "skips"),
                division: named(setting.directory, &id, "division"),
                work: named(setting.directory, &id, "work"),
                running: None,
                done: None,
                relayed: 0,
                judging: judging(job, setting),
                verdict: named(setting.directory, &id, crate::verdict::program::VERDICT),
                places: None,
            }
        })
        .collect()
}

/// The file of the job `id` in the run's `directory` with `extension`: its
/// log, its skips, its work, its verdict.
pub(crate) fn named(directory: &Path, id: &str, extension: &str) -> PathBuf {
    directory.join(format!("{}.{extension}", id.replace('/', "-")))
}

/// The judging of the tests of `job`, where it runs the workspace's test
/// programs as a stage of the shell script: the driver's own program
/// (`cargo xtask verdict`, [`crate::verdict::program`]) but for its share
/// of the job's deadline; none for any other job.
fn judging(job: &Job, setting: &Setting<'_>) -> Option<Program> {
    // The stages that run the workspace's own tests, a test of seconds
    // each: an acceptance test, minutes of a machine booted, is never run
    // again by the driver.
    let tests = matches!(job.work, Work::Legacy { .. })
        && matches!(
            job.stage,
            Stage::Affected | Stage::Mechanism | Stage::Coverage
        );
    tests.then(|| {
        let program = Program::new(setting.driver)
            .arg(crate::verdict::program::TASK)
            .arg(job.id())
            .arg(setting.root)
            .arg(setting.directory);
        let program = setting.environment.iter().fold(
            program.current_dir(setting.root),
            |program, (name, value)| program.env(name, value),
        );
        match setting.repeat_via {
            Some(via) => program.env(crate::inputs::REPEAT_VIA, via),
            None => program,
        }
    })
}

/// Each running job held to its deadline, and asked to end where the run
/// is `ending`.
fn supervised(slots: &mut [Slot], ending: bool) -> Result<(), std::io::Error> {
    for slot in slots {
        if let Some(Supervised {
            started, within, ..
        }) = &mut slot.running
        {
            started.hold_to(*within)?;
            if ending {
                started.end();
            }
        }
    }
    Ok(())
}

/// `lines` written to `log`, the log of a job of the driver's own; a log
/// that cannot be written leaves the outcome to say what the job found.
pub(crate) fn written(mut log: File, lines: &[String]) {
    for line in lines {
        let _ = writeln!(log, "{line}");
    }
}

/// A job started: its program, in a group of its own -- the driver's own
/// work its own program's job (`cargo xtask job <id>`), told where to say
/// what it skipped, as a stage of the shell script is, and how much work it
/// did; a test harness on threads of its own given as many as the `cores`
/// the allotment counts it for (`RUST_TEST_THREADS`, which libtest and
/// rustdoc read); a job that builds the test programs handed their
/// directory ([`crate::plan::TESTS`], or the flakes rounds' of a change,
/// [`crate::plan::FLAKES`]) as `CARGO_TARGET_DIR`; a job that
/// runs tests given places of its own ([`places`]), which `slot` holds
/// while it runs.
fn start(
    job: &Job,
    slot: &mut Slot,
    setting: &Setting<'_>,
    cores: usize,
) -> Result<Started, std::io::Error> {
    let log = File::create(&slot.log)?;
    headed(&log, job)?;
    slot.places = places(&job.need)?;
    program(job, slot, setting, cores)
        .start(&log, Some(setting.jobserver))
        .map_err(std::io::Error::other)
}

/// The header of `job`'s stage, `== <stage>`, written to its `log` before
/// its program starts, where it runs a stage of the shell script: the
/// stage is said to have started whatever moment its job is ended -- by
/// another job's failure, before its script said a word.
fn headed(mut log: &File, job: &Job) -> Result<(), std::io::Error> {
    if matches!(job.work, Work::Legacy { .. }) {
        writeln!(log, "\n== {}", job.stage.word())?;
    }
    Ok(())
}

/// The program of `job`, in `slot`, as [`start`] starts it, its harness
/// given `cores` threads where it runs on threads of its own.
fn program(job: &Job, slot: &Slot, setting: &Setting<'_>, cores: usize) -> Program {
    let program = match &job.work {
        Work::Legacy { arguments } => Program::new("bash")
            .arg(setting.root.join("ci/legacy.sh"))
            .arg(job.stage.word())
            .args(arguments)
            .env(crate::inputs::SKIPS, &slot.skips)
            .env(crate::partition::DIVISION, &slot.division)
            // The cores the allotment granted it, which a stage whose
            // checks run side by side runs them on (decision 0144).
            .env(crate::inputs::JOB_CORES, job.need.cores.to_string()),
        Work::Cargo { arguments } => Program::cargo().args(arguments),
        // In a delegated scope of its own (plan::FLAKES_SCOPE), which
        // becomes the job's program.
        Work::Flakes => Program::new(crate::plan::FLAKES_SCOPE[0])
            .args(&crate::plan::FLAKES_SCOPE[1..])
            .arg("--")
            .arg(setting.driver)
            .arg(crate::task::JOB)
            .arg(job.id())
            .env(crate::inputs::SKIPS, &slot.skips),
        own => Program::new(setting.driver)
            .arg(crate::task::JOB)
            .arg(job.id())
            .args(own.handed())
            .env(crate::inputs::SKIPS, &slot.skips)
            .env(crate::inputs::WORK, &slot.work)
            // The cores the allotment granted it, which the mutation job
            // runs its mutants on (decision 0144).
            .env(crate::inputs::JOB_CORES, job.need.cores.to_string()),
    };
    // The gate's record of verdicts, to the mutation job alone; every other
    // program starts without it (crate::process).
    let program = match (&job.work, setting.record) {
        (Work::Mutation, Some(record)) => program.env(crate::mutation::recorded::RECORD, record),
        _ => program,
    };
    let program = setting
        .environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .chain(job.handed.iter().copied())
        .fold(
            program
                .current_dir(setting.root)
                .env(crate::inputs::JOBSERVER, crate::inputs::DRAWN),
            |program, (name, value)| program.env(name, value),
        );
    // The run's one copy of the index's files is the deps stage's alone: a
    // test job whose tests run the deps jobs over a fixture would hand its
    // tools the run's tree in place of the fixture's.
    let program = if matches!(job.work, Work::Deps(_)) {
        program
    } else {
        program.env(crate::inputs::EXPORTED, "")
    };
    let program = if job.need.tests == Tests::Threaded {
        program.env("RUST_TEST_THREADS", cores.to_string())
    } else {
        program
    };
    let program = match job.need.build {
        Some(directory @ (TESTS | FLAKES)) => {
            program.env("CARGO_TARGET_DIR", setting.root.join(directory))
        }
        _ => program,
    };
    match &slot.places {
        Some(places) => placed(program, places.path(), |name| std::env::var_os(name)),
        None => program,
    }
}

/// The places of its own a job of `need` runs its tests in, where it runs
/// tests: a directory below the run's temporary directory, holding its
/// temporary directory and its home ([`placed`]), so that two test jobs
/// side by side -- which run the same tests at once, the affected tests
/// and coverage -- never meet in a path a test chose: a socket, a lock, a
/// file of the user's configuration (stage2order, 2026-12-25). Removed as
/// the job ends; none for a job that runs no tests.
///
/// Named as short as they can be -- the job's temporary directory ten
/// bytes below the run's, `/cXXXXXX/t`: a test's socket is made below the job's
/// temporary directory, and a socket's address holds 107 bytes of its
/// path, so every byte the driver adds is one a test's socket loses on a
/// host whose temporary directory is deep (archreview-r128 R128-2: the
/// release host's `/srv/work/release/tmp` and `ci-XXXXXX/tmp` below it
/// left a test's nested directory no room for a socket's name of 32 bytes).
///
/// # Errors
///
/// What the file system answered where a place could not be made.
fn places(need: &crate::plan::Need) -> Result<Option<tempfile::TempDir>, std::io::Error> {
    if need.tests == Tests::None {
        return Ok(None);
    }
    let made = tempfile::Builder::new().prefix(PREFIX).tempdir()?;
    for place in [TEMPORARY, HOME] {
        std::fs::create_dir(made.path().join(place))?;
    }
    Ok(Some(made))
}

/// The start of the name of a job's places, six random characters after
/// it, as `tempfile` draws them.
const PREFIX: &str = "c";

/// A job's temporary directory, below its places.
const TEMPORARY: &str = "t";

/// A job's home, below its places.
const HOME: &str = "h";

/// `program` told the places below `places` for its own: `TMPDIR`, `HOME`
/// and the XDG base directories in that home; the toolchain where the run
/// keeps it -- `CARGO_HOME` and `RUSTUP_HOME` as `variable` says them, or
/// in the run's home, where cargo and rustup would look without them --
/// so that a home of its own moves no toolchain and no crate registry.
fn placed(
    program: Program,
    places: &Path,
    variable: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Program {
    let home = places.join(HOME);
    let run_s = variable("HOME").map(PathBuf::from);
    let program = [("CARGO_HOME", ".cargo"), ("RUSTUP_HOME", ".rustup")]
        .into_iter()
        .fold(program, |program, (name, below)| {
            match variable(name)
                .map(PathBuf::from)
                .or_else(|| run_s.as_ref().map(|home| home.join(below)))
            {
                Some(kept) => program.env(name, kept),
                None => program,
            }
        });
    [
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_STATE_HOME", ".local/state"),
    ]
    .into_iter()
    .fold(
        program
            .env("TMPDIR", places.join(TEMPORARY))
            .env("HOME", &home),
        |program, (name, below)| program.env(name, home.join(below)),
    )
}

/// How the job of `slot`, doing `work`, ended, where it has since the
/// last look: a test job's once the judging of its tests ended too, which
/// starts as its program ends -- unless the run is `ending` -- and runs in
/// what is left of its deadline, holding its token and its share of the
/// machine, handed `jobserver` as the job's program was: the cargo it
/// starts to build the base draws its cores from the run's tokens
/// (decision 0200).
#[expect(
    clippy::disallowed_methods,
    reason = "the CI's own record, appended a line at a time on the build host: no state of a machine, in no image (§5d rule 52)"
)]
fn ended(
    work: &Work,
    slot: &mut Slot,
    ending: bool,
    jobserver: &jobserver::Client,
) -> Result<Option<Done>, std::io::Error> {
    let end = match &mut slot.running {
        None => None,
        Some(Supervised { started, .. }) => started.ended_at()?,
    };
    let Some((
        Supervised {
            mut started,
            tokens,
            began,
            at,
            deadline,
            within,
            unjudged,
        },
        end,
    )) = slot.running.take_if(|_| end.is_some()).zip(end)
    else {
        return Ok(None);
    };
    // To its end, however late this look learnt it.
    let ran = end.duration_since(began);
    // What it started may outlive it in its group: ended too, while it is
    // unreaped and its ID is its group's alone.
    started.kill();
    let asked = started.asked();
    let exit = started.waited()?;
    // A test job's processor time is its program's and its judging's.
    let processor = unjudged
        .as_ref()
        .and_then(|unjudged| unjudged.processor)
        .into_iter()
        .chain(started.processor())
        .reduce(|one, other| one + other);
    let (mut foreign, mut not_started, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    // By the time of its end, however late this look learnt it.
    let outcome = if started.overran(within) {
        Outcome::Overran(Overrun {
            deadline,
            ran,
            log: slot.log.clone(),
        })
    } else if let Some(unjudged) = unjudged {
        let (outcome, said, unstarted, named) = judged(unjudged.outcome, exit, asked, slot);
        (foreign, not_started, failed) = (said, unstarted, named);
        outcome
    } else {
        // A stage of the shell script and the driver's own work say what
        // they skipped; cargo knows no skip.
        let skips =
            (work.is_own() || matches!(work, Work::Legacy { .. })).then_some(slot.skips.as_path());
        let outcome = reasoned(outcome_of(exit, skips, asked), work, &slot.log);
        let judging = slot.judging.take().filter(|_| {
            !ending
                && matches!(
                    outcome,
                    Outcome::Passed | Outcome::Skipped(_) | Outcome::Failed(_)
                )
        });
        if let Some(judging) = judging {
            // Its share of the job's deadline, from its program's end.
            let share = deadline.within / crate::verdict::JUDGING_SHARE;
            let log = File::options().append(true).open(&slot.log)?;
            let started = judging
                .arg(format!("{:.3}", share.as_secs_f64()))
                .start(&log, Some(jobserver))
                .map_err(std::io::Error::other)?;
            // What is left of the job's deadline, held from the judging's
            // own start: the job's whole time stays within it, however late
            // the look that learnt its program's end.
            let within = deadline
                .within
                .saturating_sub(started.began().duration_since(began));
            slot.running = Some(Supervised {
                started,
                tokens,
                began,
                at,
                within,
                deadline,
                unjudged: Some(Unjudged { outcome, processor }),
            });
            return Ok(None);
        }
        outcome
    };
    drop(tokens);
    Ok(Some(Done {
        outcome,
        ran: Some((at, ran)),
        processor,
        work: work.is_own().then(|| worked(&slot.work)).flatten(),
        foreign,
        not_started,
        failed,
    }))
}

/// How many units of work a job of the driver's own said it did, in its
/// slot's `file` ([`crate::inputs::WORK`]): a whole number and a line end.
/// None where it said nothing -- a job whose stage counts no work -- or
/// what is no count, which judges its time by nothing
/// ([`crate::judge::judged_work`]).
fn worked(file: &Path) -> Option<u64> {
    std::fs::read_to_string(file).ok()?.trim_end().parse().ok()
}

/// The outcome of a test job whose program came out `unjudged`, once the
/// judging of its tests ended with `exit`: as the judgement it wrote in
/// `slot`'s place makes it ([`crate::verdict::outcome`]); as its program
/// came out where the driver `asked` the judging to end; failed where the
/// judging failed, or wrote no judgement that reads. Beside it, the failed
/// tests the judgement said are the base's red, the programs it said the
/// run never started, and every test whose failure fails the job, each
/// with its command.
fn judged(
    unjudged: Outcome,
    exit: Exit,
    asked: bool,
    slot: &Slot,
) -> (Outcome, Vec<String>, Vec<String>, Vec<Failed>) {
    if asked {
        return (unjudged, Vec::new(), Vec::new(), Vec::new());
    }
    let read = match exit {
        Exit::Code(0) => std::fs::read_to_string(&slot.verdict)
            .map_err(|error| atomos_error::said(&error))
            .and_then(|text| {
                atomos_json::from_str::<Judgement>(&text)
                    .map_err(|error| atomos_error::said(&error))
            })
            .map_err(|why| {
                format!(
                    "its judgement, {}, does not read: {why}",
                    slot.verdict.display()
                )
            }),
        Exit::Code(code) => Err(format!("it ended with status {code}")),
        Exit::Signal(signal) => Err(format!(
            "it was ended by signal {signal}, which the driver did not send"
        )),
    };
    match read {
        Ok(judgement) => (
            crate::verdict::outcome(unjudged, judgement.found, judgement.quarantined),
            judgement.foreign,
            judgement
                .not_started
                .iter()
                .map(crate::verdict::program::Failed::program_named)
                .collect(),
            judgement.failed,
        ),
        Err(why) => (
            Outcome::Failed(match unjudged.failure() {
                Some(how) => format!("{how}; its tests' judging failed: {why}"),
                None => format!("its tests' judging failed: {why}"),
            }),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
    }
}

/// The outcome of a program of a job that ended with `exit` -- a stage of
/// the shell script, its skips said in `skips`, or a program that skips
/// nothing, given none -- `asked` where the driver ended it before it had
/// ended of its own: then any end but a pass is the driver's, and
/// cancelled; otherwise a signal is a failure, whoever sent it.
fn outcome_of(exit: Exit, skips: Option<&Path>, asked: bool) -> Outcome {
    match (exit, skips) {
        (Exit::Code(0), _) => Outcome::Passed,
        _ if asked => Outcome::Cancelled,
        (Exit::Code(2), Some(skips)) => Outcome::Skipped(
            std::fs::read_to_string(skips)
                .unwrap_or_default()
                .lines()
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect(),
        ),
        (Exit::Code(code), _) => Outcome::Failed(format!("it ended with status {code}")),
        (Exit::Signal(signal), _) => Outcome::Failed(format!(
            "it was ended by signal {signal}, which the driver did not send"
        )),
    }
}

/// `outcome`, and where a job of the driver's own failed, what it said
/// last of why: its log's last words ([`crate::replay::last_words`]),
/// which such a job writes last, after its `error:` label -- that the
/// summary names what failed, as the job said it (decision 0154).
fn reasoned(outcome: Outcome, work: &Work, log: &Path) -> Outcome {
    match outcome {
        Outcome::Failed(how) if work.is_own() => {
            let said = std::fs::read_to_string(log).unwrap_or_default();
            let words = crate::replay::last_words(&said);
            match words.strip_prefix("error: ").unwrap_or(&words) {
                "" => Outcome::Failed(how),
                why => Outcome::Failed(format!("{how}: {why}")),
            }
        }
        other => other,
    }
}

/// Every job still running [`ENDING`] after the run asked it to end, ended
/// at once.
fn stop_overdue(slots: &mut [Slot], asked: Instant) {
    if asked.elapsed() < ENDING {
        return;
    }
    for slot in slots {
        if let Some(Supervised { started, .. }) = &mut slot.running {
            started.kill();
        }
    }
}

/// What the jobs said since the last look, relayed in the order of the
/// plan: the first job not yet relayed whole is followed as it writes, and
/// those after it once it ended. At the run's `last` look a job that never
/// started is passed over, so that every job that ran is relayed whole --
/// a failed one's log among them, whatever never started before it. The
/// next job to follow.
fn relay(
    slots: &mut [Slot],
    mut head: usize,
    output: &Output,
    last: bool,
) -> Result<usize, std::io::Error> {
    while let Some(slot) = slots.get_mut(head) {
        if slot.running.is_none() && slot.done.is_none() {
            if last {
                head += 1;
                continue;
            }
            return Ok(head);
        }
        let finished = slot.running.is_none();
        let (bytes, end) = match crate::process::grown(&slot.log, slot.relayed) {
            Ok(grown) => grown,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                (Vec::new(), slot.relayed)
            }
            Err(error) => return Err(error),
        };
        // Whole lines only while it writes; the rest once it ended. Counted
        // in bytes, as the log holds them, and handed on as bytes, so that
        // the display shows a malformed one escaped.
        let upto = if finished {
            bytes.len()
        } else {
            bytes
                .iter()
                .rposition(|&byte| byte == b'\n')
                .map_or(0, |at| at + 1)
        };
        if upto > 0 {
            output.relayed(&bytes[..upto]);
        }
        slot.relayed = if finished {
            end
        } else {
            slot.relayed + upto as u64
        };
        if !finished {
            return Ok(head);
        }
        head += 1;
    }
    Ok(head)
}

/// What [`pruned`] removed, and what it found that is no run's.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pruned {
    /// The directories removed: runs past the newest kept, and the QEMU
    /// records of runs kept.
    pub removed: Vec<PathBuf>,
    /// Each entry not named as a run names its own ([`Name`]), left as it
    /// is for its owner to remove, since nothing here knows it for a run.
    pub unnamed: Vec<PathBuf>,
}

/// The runs' directories in `runs` past the newest `keep`, removed: each a
/// directory named as a run names its own ([`Name`]), ordered by when it
/// started; anything else there is left alone, and named. And of the runs
/// kept, the QEMU tests' records (`qemu/`, [`RECORDS`]) of each that
/// started before `records_before`, seconds since the epoch: what the
/// directories hold beyond their plans, events and logs, kept for
/// [`RECORDS_KEPT_FOR`].
///
/// # Errors
///
/// What the file system answered, but a directory that is gone already.
pub fn pruned(runs: &Path, keep: usize, records_before: u64) -> Result<Pruned, std::io::Error> {
    let entries = match std::fs::read_dir(runs) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Pruned::default());
        }
        Err(error) => return Err(error),
    };
    let mut named: Vec<(Name, PathBuf)> = Vec::new();
    let mut unnamed = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let started = name.to_str().and_then(|name| name.parse::<Name>().ok());
        match started {
            Some(started) if entry.file_type()?.is_dir() => named.push((started, entry.path())),
            _ => unnamed.push(entry.path()),
        }
    }
    named.sort_by_key(|(started, _)| started.order());
    unnamed.sort();
    let past = named.len().saturating_sub(keep);
    let mut removed = Vec::new();
    for (index, (started, directory)) in named.into_iter().enumerate() {
        let gone = if index < past {
            directory
        } else if started.seconds() < records_before {
            directory.join(RECORDS)
        } else {
            continue;
        };
        match std::fs::remove_dir_all(&gone) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(()) => removed.push(gone),
        }
    }
    Ok(Pruned { removed, unnamed })
}

/// One line of the run's events: a job started or ended.
#[derive(serde::Serialize)]
struct Event<'a> {
    #[serde(rename = "event")]
    what: &'a str,
    job: String,
    at: f64,
    cores: usize,
    memory: u64,
    tests: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    processor: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deadline: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
    /// What a job that ended with its skips skipped, each said.
    #[serde(skip_serializing_if = "Option::is_none")]
    skips: Option<&'a [String]>,
    /// The failed tests a job that failed by them alone classified, each
    /// said with its class ([`Outcome::Quarantined`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    classified: Option<&'a [String]>,
}

/// A line of the run's events written: a job started, with its deadline,
/// or ended, with how, what it took and what it spent of the processor.
fn event(
    events: &mut File,
    job: &Job,
    what: &str,
    done: Option<&Done>,
    deadline: Option<&Deadline>,
) -> Result<(), std::io::Error> {
    let why = done.and_then(|done| done.outcome.failure());
    written_line(
        events,
        &Event {
            what,
            job: job.id(),
            at: now(),
            cores: job.need.cores,
            memory: job.need.memory,
            tests: job.need.tests.word(),
            outcome: done.map(|done| done.outcome.word()),
            seconds: done
                .and_then(|done| done.ran)
                .map(|(_, took)| took.as_secs_f64()),
            processor: done
                .and_then(|done| done.processor)
                .map(|spent| spent.as_secs_f64()),
            deadline: deadline.map(|deadline| deadline.within.as_secs_f64()),
            why,
            skips: match done.map(|done| &done.outcome) {
                Some(Outcome::Skipped(skips)) => Some(skips.as_slice()),
                Some(Outcome::Quarantined { skips, .. }) if !skips.is_empty() => {
                    Some(skips.as_slice())
                }
                _ => None,
            },
            classified: match done.map(|done| &done.outcome) {
                Some(Outcome::Quarantined { tests, .. }) => Some(tests.as_slice()),
                _ => None,
            },
        },
    )
}

/// When an event happens: seconds since the epoch, nought on a clock set
/// before it.
fn now() -> f64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs_f64())
}

/// `event` written to the run's `events`, a line of JSON.
fn written_line(events: &mut File, event: &impl serde::Serialize) -> Result<(), std::io::Error> {
    let line = atomos_json::to_string(event).map_err(std::io::Error::other)?;
    writeln!(events, "{line}")
}

/// One line of the run's events: a place under the crates that could not be
/// read for the cases property tests kept, with why (§5d rule 51).
#[derive(serde::Serialize)]
struct UnreadEvent<'a> {
    #[serde(rename = "event")]
    what: &'static str,
    place: &'a str,
    at: f64,
}

/// One line of the run's events: the cases a property test kept in a file
/// during the run (§5d rule 51), which the record carries home.
#[derive(serde::Serialize)]
struct KeptEvent<'a> {
    #[serde(rename = "event")]
    what: &'static str,
    file: &'a str,
    cases: &'a [String],
    at: f64,
}

/// A line of the run's events, `line`, written: what an event's own
/// writer made of it, or why it could not ([`crate::evidence`]).
fn written_text(
    events: &mut File,
    line: Result<String, atomos_json::Error>,
) -> Result<(), std::io::Error> {
    let line = line.map_err(std::io::Error::other)?;
    writeln!(events, "{line}")
}

/// The line every run closes its events with, once every job ended
/// ([`crate::evidence::Closing`]): the name Git gives the tree the working
/// directory at `root` holds, read again -- or why it could not be read.
/// Every verdict over runs holds it to the opening's: a tree that changed
/// while the run ran is no tree the run built whole.
fn closed(events: &mut File, root: &Path) -> Result<(), std::io::Error> {
    let read =
        crate::repository::working_tree(root, &atomos_directories::Directories::of_this_process());
    let closing = match read {
        Ok(tree) => crate::evidence::Closing::Tree(tree),
        Err(error) => crate::evidence::Closing::Unread(atomos_error::said(&error)),
    };
    written_text(events, closing.line())
}

/// What a stage of the shell script wrote of its part into `division` --
/// each target's division and the tests it ran of it, as `cargo xtask
/// parts select` and `parts ran` write them -- each a line of the events
/// with its job: `{"event":"divided","job":...}` or `{"event":"ran",...}`
/// as it was written. A line that is neither, or a file that cannot be
/// read, is a `divided` line of its text or why, which the verdict over the
/// parts finds no target in. None where the stage divided nothing.
fn divided(events: &mut File, job: &Job, division: &Path) -> Result<(), std::io::Error> {
    let written = match std::fs::read_to_string(division) {
        Ok(written) => written,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => format!(
            "{} could not be read: {}",
            division.display(),
            atomos_error::said(&error)
        ),
    };
    for text in written.lines().filter(|text| !text.is_empty()) {
        let mut line = match atomos_json::from_str(text) {
            Ok(atomos_json::Value::Object(fields))
                if fields
                    .get("event")
                    .is_some_and(|event| event == "divided" || event == "ran") =>
            {
                fields
            }
            _ => {
                let mut fields = atomos_json::Map::new();
                fields.insert("event".to_owned(), "divided".into());
                fields.insert("text".to_owned(), text.into());
                fields
            }
        };
        line.insert("job".to_owned(), job.id().into());
        writeln!(events, "{}", atomos_json::Value::Object(line))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
