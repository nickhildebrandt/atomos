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
use std::os::unix::fs::PermissionsExt as _;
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
use crate::verdict::program::Judgement;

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
    places: Option<Places>,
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
    let after = kept_cases::joined(
        kept_cases::found(setting.root),
        kept_cases::found(&setting.directory.join(kept_cases::KEPT)),
    );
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
/// programs -- the driver's tests of the affected and mechanism stages, or
/// the coverage stage of the shell script: the driver's own program
/// (`cargo xtask verdict`, [`crate::verdict::program`]) but for its share
/// of the job's deadline; none for any other job.
fn judging(job: &Job, setting: &Setting<'_>) -> Option<Program> {
    // The stages that run the workspace's own tests, a test of seconds
    // each: an acceptance test, minutes of a machine booted, is never run
    // again by the driver.
    let tests = matches!(job.work, Work::Legacy { .. } | Work::Tests { .. })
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
        setting.environment.iter().fold(
            program.current_dir(setting.root),
            |program, (name, value)| program.env(name, value),
        )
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
            // Where it writes lines of the run's events: the tests job its
            // programs' ([`crate::steps::handed`]).
            .env(crate::partition::DIVISION, &slot.division)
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
        Some(places) => placed(program, places.path(), |name| std::env::var_os(name))
            .env(crate::inputs::SHALLOW, places.shallow.path()),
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
fn places(need: &crate::plan::Need) -> Result<Option<Places>, std::io::Error> {
    if need.tests == Tests::None {
        return Ok(None);
    }
    let made = tempfile::Builder::new().prefix(PREFIX).tempdir()?;
    for place in [TEMPORARY, HOME] {
        std::fs::create_dir(made.path().join(place))?;
    }
    let shallow = tempfile::Builder::new()
        .prefix("atomos-job-")
        // Its owner's to list, any user's to pass: a test whose parties run
        // as other users starts them below it; each test's own directory
        // in it is its owner's alone (`atomos_testkit::shallow::directory`).
        .permissions(std::fs::Permissions::from_mode(0o711))
        .tempdir_in(SHARED_MEMORY)?;
    Ok(Some(Places { made, shallow }))
}

/// A test job's places of its own ([`places`]), removed with this: its
/// temporary directory and its home, and the directory its tests make
/// their shallow ones in, for a socket reached by its path -- in
/// [`SHARED_MEMORY`], rule 31's place (CONTRIBUTING §5d rule 31,
/// archreview-r104 R104-4), handed as [`crate::inputs::SHALLOW`].
#[derive(Debug)]
struct Places {
    /// The directory of its temporary directory and its home.
    made: tempfile::TempDir,
    /// The directory its tests make their shallow ones in.
    shallow: tempfile::TempDir,
}

impl Places {
    /// The directory of its temporary directory and its home.
    fn path(&self) -> &Path {
        self.made.path()
    }
}

/// Where each test job's shallow directory is made: the machine's file
/// system in memory (`atomos_testkit::shallow::SHARED_MEMORY`).
const SHARED_MEMORY: &str = "/dev/shm";

/// What a run whose temporary directory is `below` says once of its test
/// jobs' places: where their temporary directories and homes lie, and on
/// which file system; and where their tests' sockets lie.
pub(crate) fn temporary_said(below: &Path) -> String {
    format!(
        "each test job's temporary files and home: a directory of its own in {}, {}, removed at \
         its end; its tests' sockets: a directory of its own in {SHARED_MEMORY}, likewise",
        below.display(),
        crate::process::lying(below)
    )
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
    let (mut foreign, mut not_started) = (Vec::new(), Vec::new());
    // By the time of its end, however late this look learnt it.
    let outcome = if started.overran(within) {
        Outcome::Overran(Overrun {
            deadline,
            ran,
            log: slot.log.clone(),
        })
    } else if let Some(unjudged) = unjudged {
        let (outcome, said, unstarted) = judged(unjudged.outcome, exit, asked, slot);
        (foreign, not_started) = (said, unstarted);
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
/// tests the judgement said are the base's red, and the programs it said
/// the run never started.
fn judged(
    unjudged: Outcome,
    exit: Exit,
    asked: bool,
    slot: &Slot,
) -> (Outcome, Vec<String>, Vec<String>) {
    if asked {
        return (unjudged, Vec::new(), Vec::new());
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
        ),
        Err(why) => (
            Outcome::Failed(match unjudged.failure() {
                Some(how) => format!("{how}; its tests' judging failed: {why}"),
                None => format!("its tests' judging failed: {why}"),
            }),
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
/// last of why: its log's last line after its `error:` label, which such a
/// job writes last, else its log's last words
/// ([`crate::replay::last_words`]) -- that the summary names what failed,
/// as the job said it (decision 0154), and not a panic a test program it
/// ran said above it on purpose.
fn reasoned(outcome: Outcome, work: &Work, log: &Path) -> Outcome {
    match outcome {
        Outcome::Failed(how) if work.is_own() => {
            let said = std::fs::read_to_string(log).unwrap_or_default();
            let words = said
                .lines()
                .rev()
                .find_map(|line| line.strip_prefix("error: "))
                .map_or_else(
                    || crate::replay::last_words(&said),
                    |why| why.trim().chars().take(200).collect(),
                );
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
/// parts select` and `parts ran` write them -- or the tests job each test
/// program it ran ([`crate::programs::schedule::ProgramEvent`]), each a
/// line of the events with its job: `{"event":"divided","job":...}`,
/// `{"event":"ran",...}` or `{"event":"program",...}` as it was written. A line that is neither, or a file that cannot be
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
                if fields.get("event").is_some_and(|event| {
                    event == "divided" || event == "ran" || event == "program"
                }) =>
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
mod tests {
    use std::fs::File;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::AtomicI32;
    use std::time::{Duration, Instant, SystemTime};

    use atomos_conformance::Set;
    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Done, Name, Outcome, Overrun, Places, SAID, SHARED_MEMORY, Setting, Slot, Supervised,
        closed, divided, ended, event, outcome_of, placed, places, program, pruned, relay, start,
        temporary_said,
    };
    use crate::allotment::{Allotment, Tokens};
    use crate::deadline::{Basis, Deadline};
    use crate::machine::Machine;
    use crate::model::{Stage, Tier};
    use crate::plan::{GIB, Job, Need, TESTS, Work, need_of};
    use crate::process::{Exit, Program, Waited};

    /// The deadline of a job the tests of how jobs start give every job:
    /// a build's, which none of them reaches.
    const BUILT: Deadline = Deadline {
        within: Timeout::Build.duration(),
        basis: Basis::Floor,
    };

    /// Verifies: REQ-CI-663, REQ-CI-666, REQ-CI-6111. Technique: partition
    /// of the jobs by how their tests share the machine and where they
    /// build. Oracle:
    /// specification -- a harness on threads of its own is told the cores
    /// the allotment counts it for in `RUST_TEST_THREADS`, the test
    /// programs' build is handed `target/tests` as `CARGO_TARGET_DIR`,
    /// every other job keeps what the run's environment says of both, and
    /// every job is told it draws on the run's jobserver
    /// (`ATOMOS_CI_JOBSERVER`).
    #[test]
    fn a_job_is_told_its_threads_and_the_test_programs_their_directory() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(
            root.join("ci/legacy.sh"),
            "printf '%s|%s|%s\\n' \"$RUST_TEST_THREADS\" \"$CARGO_TARGET_DIR\" \"$ATOMOS_CI_JOBSERVER\"\n",
        )
        .expect("written");
        let jobserver = jobserver::Client::new(4).expect("a jobserver");
        let (output, _kept) = Output::kept(false);
        let opening = opening();
        let environment = [
            ("RUST_TEST_THREADS".to_owned(), "the run's".to_owned()),
            ("CARGO_TARGET_DIR".to_owned(), "the run's".to_owned()),
        ];
        let setting = Setting {
            root,
            driver: Path::new("/bin/false"),
            directory: root,
            environment: &environment,
            jobserver: &jobserver,
            output: &output,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going: false,
            deadline: &|_| BUILT,
            opening: &opening,
            record: None,
        };
        let machine = Machine {
            cores: 64,
            memory: 128 * GIB,
            key: String::new(),
        };
        let allotment = Allotment::new(machine.cores, machine.memory);
        let tests = root.join(TESTS).display().to_string();
        for (stage, said) in [
            (Stage::Coverage, "16|the run's|environment".to_owned()),
            (Stage::Affected, format!("the run's|{tests}|environment")),
            (
                Stage::Docbuild,
                "the run's|the run's|environment".to_owned(),
            ),
        ] {
            let job = Job {
                stage,
                name: "legacy",
                work: Work::Legacy {
                    arguments: Vec::new(),
                },
                need: need_of(stage, Tier::Feature, &machine),
                why: String::new(),
                handed: &[],
            };
            let mut slot = super::slots(
                &crate::plan::Plan {
                    tier: Tier::Feature,
                    kept: None,
                    strict: false,
                    whole: false,
                    machine: machine.clone(),
                    jobs: vec![job.clone()],
                    left_out: Vec::new(),
                    inputs: crate::inputs::Inputs::default(),
                    keep_going: false,
                    part: None,
                },
                &setting,
            )
            .remove(0);
            slot.judging = None;
            let mut started =
                start(&job, &mut slot, &setting, allotment.counted(&job.need)).expect("started");
            assert!(matches!(
                started
                    .wait(Timeout::Build.duration(), None)
                    .expect("waited"),
                Waited::Exited(Exit::Code(0))
            ));
            assert_eq!(
                std::fs::read_to_string(&slot.log).expect("its log"),
                format!("\n== {}\n{said}\n", stage.word()),
                "{stage}"
            );
        }
    }

    /// The places of a test job of `stage` that said `said`, let go of:
    /// its temporary directory, its home and its shallow directory, as it
    /// said them, the temporary one named short and the shallow one in
    /// [`SHARED_MEMORY`], its owner's to list and any user's to pass; the
    /// paths of the shallow directory and of the places, for the caller to
    /// find gone.
    fn held_in_its_places(said: &str, places: Places, stage: Stage) -> [PathBuf; 2] {
        use std::os::unix::fs::PermissionsExt as _;

        let below = places.path().display().to_string();
        let shallow = places.shallow.path().to_owned();
        assert_eq!(
            said,
            format!("{below}/t|{below}/h|there|{}\n", shallow.display()),
            "{stage}"
        );
        assert_eq!(shallow.parent(), Some(Path::new(SHARED_MEMORY)));
        let mode = std::fs::metadata(&shallow)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o711, "{mode:o}");
        // Named short: the job's temporary directory ten bytes below the
        // run's (`/cXXXXXX/t`), of a socket address's 107.
        let run_s = places
            .path()
            .parent()
            .expect("the run's temporary directory");
        assert_eq!(
            format!("{below}/t").len(),
            run_s.as_os_str().len() + 10,
            "{stage}"
        );
        let own = places.path().to_owned();
        drop(places);
        [shallow, own]
    }

    /// Verifies: REQ-CI-773; archreview-r104 R104-4, CONTRIBUTING §5d rule
    /// 31. Technique: partition of the jobs by whether they run tests.
    /// Oracle: specification -- a test job is told a temporary directory
    /// and a home of its own, and a directory of its own in `/dev/shm` for
    /// its tests' sockets, its owner's to list and any user's to pass,
    /// which are there while it runs, apart from another test job's and
    /// the run's, and gone once its places are let go of; a job that runs
    /// no tests keeps the run's.
    #[test]
    fn each_test_job_runs_in_places_of_its_own() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(
            root.join("ci/legacy.sh"),
            "if [ -d \"$TMPDIR\" ] && [ -d \"$HOME\" ]; then there=there; else there=not; fi\n\
             printf '%s|%s|%s|%s\\n' \"$TMPDIR\" \"$HOME\" \"$there\" \
             \"${ATOMOS_TEST_SHALLOW-none}\"\n",
        )
        .expect("written");
        let jobserver = jobserver::Client::new(4).expect("a jobserver");
        let (output, _kept) = Output::kept(false);
        let opening = opening();
        let environment = [
            ("TMPDIR".to_owned(), "the run's".to_owned()),
            ("HOME".to_owned(), "the run's".to_owned()),
        ];
        let setting = Setting {
            root,
            driver: Path::new("/bin/false"),
            directory: root,
            environment: &environment,
            jobserver: &jobserver,
            output: &output,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going: false,
            deadline: &|_| BUILT,
            opening: &opening,
            record: None,
        };
        let machine = Machine {
            cores: 64,
            memory: 128 * GIB,
            key: String::new(),
        };
        let allotment = Allotment::new(machine.cores, machine.memory);
        let mut seen = Vec::new();
        for stage in [Stage::Affected, Stage::Coverage, Stage::Docbuild] {
            let job = Job {
                stage,
                name: "legacy",
                work: Work::Legacy {
                    arguments: Vec::new(),
                },
                need: need_of(stage, Tier::Feature, &machine),
                why: String::new(),
                handed: &[],
            };
            let mut slot = super::slots(
                &crate::plan::Plan {
                    tier: Tier::Feature,
                    kept: None,
                    strict: false,
                    whole: false,
                    machine: machine.clone(),
                    jobs: vec![job.clone()],
                    left_out: Vec::new(),
                    inputs: crate::inputs::Inputs::default(),
                    keep_going: false,
                    part: None,
                },
                &setting,
            )
            .remove(0);
            slot.judging = None;
            let mut started =
                start(&job, &mut slot, &setting, allotment.counted(&job.need)).expect("started");
            assert!(matches!(
                started
                    .wait(Timeout::Build.duration(), None)
                    .expect("waited"),
                Waited::Exited(Exit::Code(0))
            ));
            let logged = std::fs::read_to_string(&slot.log).expect("its log");
            let said = (logged.strip_prefix(&format!("\n== {}\n", stage.word()))).expect("headed");
            if let Some(places) = slot.places.take() {
                seen.extend(held_in_its_places(&said, places, stage));
            } else {
                assert_eq!(stage, Stage::Docbuild);
                // The run's own, where a driver above this test named one.
                let run_s = std::env::var(crate::inputs::SHALLOW);
                assert_eq!(
                    said,
                    format!(
                        "the run's|the run's|not|{}\n",
                        run_s.as_deref().unwrap_or("none")
                    )
                );
            }
        }
        assert_eq!(seen.len(), 4);
        assert_ne!(seen[0], seen[2], "each test job's own");
        assert!(
            seen.iter().all(|places| !places.exists()),
            "gone with the job"
        );
    }

    /// Verifies: archreview-r104 R104-4. Technique: one case of a run's
    /// temporary directory. Oracle: the note's words, and the file system
    /// the run's note names (`process::temporary`'s form); the names the
    /// tests read, as the testkit's shallow directory has them.
    #[test]
    fn a_run_says_once_where_its_test_jobs_places_lie() {
        let run = tempfile::tempdir().expect("a directory of the test's own");
        let said = temporary_said(run.path());
        assert!(
            said.starts_with(&format!(
                "each test job's temporary files and home: a directory of its own in {}, on ",
                run.path().display()
            )),
            "{said}"
        );
        assert!(
            said.ends_with(
                ", removed at its end; its tests' sockets: a directory of its own in /dev/shm, \
                 likewise"
            ),
            "{said}"
        );
        assert_eq!(crate::inputs::SHALLOW, atomos_testkit::shallow::VARIABLE);
        assert_eq!(SHARED_MEMORY, atomos_testkit::shallow::SHARED_MEMORY);
    }

    /// Verifies: REQ-CI-773. Technique: partition of where the run keeps
    /// its toolchain -- named, in its home, nowhere said. Oracle:
    /// specification -- a home of its own moves no toolchain: `CARGO_HOME`
    /// and `RUSTUP_HOME` stay where the run's variables or its home put
    /// them, and the XDG base directories lie in the job's home.
    #[test]
    fn a_home_of_its_own_keeps_the_run_s_toolchain() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let below = directory.path().display().to_string();
        let log = directory.path().join("said");
        let shown = |variable: &dyn Fn(&str) -> Option<std::ffi::OsString>| {
            let program = Program::new("sh")
                .args([
                    "-c",
                    "printf '%s|%s|%s|%s|%s' \"$TMPDIR\" \"$HOME\" \"$XDG_STATE_HOME\" \
                     \"${CARGO_HOME-none}\" \"${RUSTUP_HOME-none}\"",
                ])
                .env_remove("CARGO_HOME")
                .env_remove("RUSTUP_HOME");
            let file = File::create(&log).expect("a log");
            let mut started = placed(program, directory.path(), variable)
                .start(&file, None)
                .expect("started");
            assert!(matches!(
                started
                    .wait(Timeout::Build.duration(), None)
                    .expect("waited"),
                Waited::Exited(Exit::Code(0))
            ));
            std::fs::read_to_string(&log).expect("said")
        };
        let home = format!("{below}/t|{below}/h|{below}/h/.local/state");
        assert_eq!(
            shown(&|name| match name {
                "HOME" => Some("/the/run".into()),
                "RUSTUP_HOME" => Some("/kept".into()),
                _ => None,
            }),
            format!("{home}|/the/run/.cargo|/kept")
        );
        assert_eq!(shown(&|_| None), format!("{home}|none|none"));
        assert!(
            places(&need_of(
                Stage::Docbuild,
                Tier::Feature,
                &Machine {
                    cores: 8,
                    memory: 16 * GIB,
                    key: String::new(),
                }
            ))
            .expect("looked")
            .is_none()
        );
    }

    #[test]
    fn a_stage_s_status_is_its_outcome() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let skips = directory.path().join("skips");
        assert_eq!(
            outcome_of(Exit::Code(0), Some(&skips), false),
            Outcome::Passed
        );
        assert_eq!(
            outcome_of(Exit::Code(2), Some(&skips), false),
            Outcome::Skipped(Vec::new())
        );
        std::fs::write(&skips, "no vale\n\nno dot\n").expect("written");
        assert_eq!(
            outcome_of(Exit::Code(2), Some(&skips), false),
            Outcome::Skipped(vec!["no vale".to_owned(), "no dot".to_owned()])
        );
        assert_eq!(
            outcome_of(Exit::Code(1), Some(Path::new("/none")), false),
            Outcome::Failed("it ended with status 1".to_owned())
        );
        // cargo knows no skip: its status 2 is a failure like any other.
        assert_eq!(
            outcome_of(Exit::Code(2), None, false),
            Outcome::Failed("it ended with status 2".to_owned())
        );
        for outcome in [
            Outcome::Passed,
            Outcome::Skipped(Vec::new()),
            Outcome::Failed(String::new()),
            Outcome::Cancelled,
            Outcome::NotRun,
        ] {
            assert_ne!(outcome.word(), "");
        }
    }

    #[test]
    fn a_job_is_cancelled_only_where_the_driver_ended_it() {
        let skips = Some(Path::new("/none"));
        // Ended by the driver: whatever it ended with but a pass.
        for exit in [
            Exit::Signal(15),
            Exit::Signal(9),
            Exit::Code(143),
            Exit::Code(2),
        ] {
            assert_eq!(
                outcome_of(exit, skips, true),
                Outcome::Cancelled,
                "{exit:?}"
            );
        }
        assert_eq!(outcome_of(Exit::Code(0), skips, true), Outcome::Passed);
        // Ended by a signal the driver did not send: the kernel's OOM
        // killer, a person's kill, a stray TERM -- a failure.
        for signal in [9, 15, 11] {
            assert_eq!(
                outcome_of(Exit::Signal(signal), skips, false),
                Outcome::Failed(format!(
                    "it was ended by signal {signal}, which the driver did not send"
                ))
            );
        }
    }

    /// Verifies: REQ-CI-68. Technique: partition. Oracle: specification.
    /// How a job comes out, one representative of each. Decision 0200: a job
    /// did its work where it passed, skips said or not, and where only tests
    /// in quarantine failed (decision 0259 §9); a failure, an overrun and
    /// the driver's own end of it are each no success.
    #[test]
    fn a_job_succeeded_where_it_passed_and_by_no_other_end() {
        let overrun = Overrun {
            deadline: Deadline {
                within: Duration::from_mins(15),
                basis: Basis::Floor,
            },
            ran: Duration::from_secs(902),
            log: PathBuf::from("/run/clippy-legacy.log"),
        };
        for (outcome, succeeded) in [
            (Outcome::Passed, true),
            (Outcome::Skipped(vec!["no vale".to_owned()]), true),
            (
                Outcome::Quarantined {
                    tests: vec!["a::flaky".to_owned()],
                    skips: Vec::new(),
                },
                true,
            ),
            (Outcome::Failed("it ended with status 1".to_owned()), false),
            (Outcome::Overran(overrun), false),
            (Outcome::Cancelled, false),
            (Outcome::NotRun, false),
        ] {
            assert_eq!(outcome.succeeded(), succeeded, "{outcome:?}");
        }
    }

    // Requirement: the work a job of the driver's own said in its slot is
    // read as it ends (roadmap M0.440), and what is no count is none, which
    // judges its time by nothing. Technique: partition of the slot's file
    // (a count as the job writes it, nought, none there, empty, a word, a
    // negative). Oracle: the form the job writes (crate::task's
    // `work_said`): a whole number and a line end.
    #[test]
    fn a_job_s_work_is_read_from_its_slot() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("commit-messages.work");
        assert_eq!(super::worked(&file), None);
        for (said, read) in [
            ("40\n", Some(40)),
            ("0\n", Some(0)),
            ("", None),
            ("many\n", None),
            ("-1\n", None),
        ] {
            std::fs::write(&file, said).expect("written");
            assert_eq!(super::worked(&file), read, "{said:?}");
        }
    }

    // Requirement: a failed job of the driver's own is named in the summary
    // by what it said of why, as a thread of the driver's was (decision
    // 0154; review finding 8 of 2026-12-23). Technique: partitions by the
    // job's work (the driver's own, the shell script's), by its outcome,
    // and by its log (a reason last, nothing). Oracle: the log's last line.
    #[test]
    fn a_failed_job_of_the_driver_s_own_is_said_with_its_own_reason() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("lint-rules.log");
        std::fs::write(
            &log,
            "  FAIL  a finding\nerror: 1 finding(s) of the repository's rules\n",
        )
        .expect("written");
        let failed = || Outcome::Failed("it ended with status 1".to_owned());
        let reasoned = Outcome::Failed(
            "it ended with status 1: 1 finding(s) of the repository's rules".to_owned(),
        );
        assert_eq!(
            super::reasoned(failed(), &Work::Rules(Set::Lint), &log),
            reasoned
        );
        assert_eq!(super::reasoned(failed(), &Work::Replay, &log), reasoned);
        // The shell script's stage says its own in its log, above.
        let legacy = Work::Legacy {
            arguments: Vec::new(),
        };
        assert_eq!(super::reasoned(failed(), &legacy, &log), failed());
        // A test program's panic on purpose above the job's own line is no
        // reason of the job's; a log with no `error:` line is said by its
        // last words.
        let tests = directory.path().join("affected-tests.log");
        std::fs::write(
            &tests,
            "thread 'a' panicked at src/a.rs:1:1:\non purpose\n\
             error: test failed: b of atomos-b ended with status 101\n\
             thread 'c' panicked at src/c.rs:2:2:\non purpose\n\
             error: L1-L2 tests failed\n",
        )
        .expect("written");
        let affected = Work::Tests { affected: true };
        assert_eq!(
            super::reasoned(failed(), &affected, &tests),
            Outcome::Failed("it ended with status 1: L1-L2 tests failed".to_owned())
        );
        let panicked = directory.path().join("panicked.log");
        std::fs::write(
            &panicked,
            "thread 'main' panicked at src/lib.rs:1:1:\nboom\n",
        )
        .expect("written");
        assert_eq!(
            super::reasoned(failed(), &Work::Replay, &panicked),
            Outcome::Failed("it ended with status 1: panicked at src/lib.rs:1:1: boom".to_owned())
        );
        // A log that says nothing, and an outcome that is no failure.
        let silent = directory.path().join("silent.log");
        std::fs::write(&silent, "").expect("written");
        assert_eq!(
            super::reasoned(failed(), &Work::Rules(Set::Lint), &silent),
            failed()
        );
        assert_eq!(
            super::reasoned(Outcome::Passed, &Work::Rules(Set::Lint), &log),
            Outcome::Passed
        );
    }

    // Requirement: each job's processor time is kept beside its wall time
    // (CONTRIBUTING §5d rule 45, decision 0279 section 4): what its
    // program spent, read as the job is reaped. Technique: state transition
    // (running, ended and accounted). Oracle: getrusage(2)'s definition --
    // the work of a loop is processor time, and no more than its processes
    // could spend in the time it ran on the processors it had.
    #[test]
    fn a_job_that_ended_is_accounted_its_processor_time() {
        let jobserver = jobserver::Client::new(1).expect("a jobserver");
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("lint-legacy.log");
        let file = std::fs::File::create(&log).expect("made");
        // Before it starts, so that the time it ran is no less than its own.
        let began = Instant::now();
        let started = Program::new("/bin/sh")
            .args([
                "-c",
                "i=0; while [ $i -lt 400000 ]; do i=$((i + 1)); done; exit 0",
            ])
            .start(&file, None)
            .expect("started");
        let mut slot = Slot {
            skips: log.with_extension("skips"),
            division: log.with_extension("division"),
            work: log.with_extension("work"),
            log,
            running: Some(Supervised {
                started,
                tokens: Tokens::default(),
                began,
                at: SystemTime::now(),
                deadline: Deadline {
                    within: Timeout::Build.duration(),
                    basis: Basis::Floor,
                },
                within: Timeout::Build.duration(),
                unjudged: None,
            }),
            done: None,
            relayed: 0,
            judging: None,
            verdict: PathBuf::from("/run/lint-legacy.verdict.json"),
            places: None,
        };
        let bound = Instant::now() + Timeout::Build.duration();
        let done = loop {
            if let Some(done) =
                ended(&Work::Rules(Set::Lint), &mut slot, false, &jobserver).expect("looked")
            {
                break done;
            }
            assert!(Instant::now() < bound, "it never ended");
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the job's end looked for every 10 ms; the event it should wait on instead: its program's end, its pidfd readable, polled with the bound left"
            )]
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(done.outcome, Outcome::Passed);
        let spent = done.processor.expect("accounted");
        let (_, took) = done.ran.expect("it ran");
        assert!(spent >= Duration::from_millis(100), "{spent:?}");
        let processors = std::thread::available_parallelism().map_or(1, usize::from);
        assert!(
            spent <= took * u32::try_from(processors).unwrap_or(u32::MAX),
            "{spent:?} in {took:?}"
        );
    }

    // Verifies: REQ-CI-785 (decisions 0051 and 0200, every job held to its
    // deadline): a job whose program ended later than its deadline overran
    // it, however late the supervisor's look that learnt its end. Technique: state transition,
    // the order forced -- the program ends past its deadline before the
    // run ever holds it to it or looks. Oracle: a deadline of zero, which
    // no program meets.
    #[test]
    fn a_job_that_ended_past_its_deadline_overran_however_late_the_look() {
        let jobserver = jobserver::Client::new(1).expect("a jobserver");
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("lint-legacy.log");
        let file = std::fs::File::create(&log).expect("made");
        let started = Program::new("/bin/true")
            .start(&file, None)
            .expect("started");
        started.after_its_end();
        let began = started.began();
        let deadline = Deadline {
            within: Duration::ZERO,
            basis: Basis::Floor,
        };
        let mut slot = Slot {
            skips: log.with_extension("skips"),
            division: log.with_extension("division"),
            work: log.with_extension("work"),
            log: log.clone(),
            running: Some(Supervised {
                started,
                tokens: Tokens::default(),
                began,
                at: SystemTime::now(),
                deadline,
                within: deadline.within,
                unjudged: None,
            }),
            done: None,
            relayed: 0,
            places: None,
            judging: None,
            verdict: PathBuf::from("/run/lint-legacy.verdict.json"),
        };
        let done = ended(&Work::Rules(Set::Lint), &mut slot, false, &jobserver)
            .expect("looked")
            .expect("it ended");
        let Outcome::Overran(overrun) = done.outcome else {
            panic!("not an overrun: {:?}", done.outcome);
        };
        assert_eq!(overrun.deadline, deadline);
        assert_eq!(overrun.log, log);
        assert!(overrun.ran > deadline.within, "{:?}", overrun.ran);
    }

    // Verifies: REQ-CI-799 (decision 0200, every cargo the driver starts
    // shares the run's tokens): a test job's judging, which builds the base
    // with cargo, is handed the run's jobserver as the job's program was.
    // Technique: state transition (the program ended, its judging started
    // and ended). Oracle: GNU make's protocol -- a client handed the
    // jobserver finds it named in CARGO_MAKEFLAGS, which the judging is
    // started without, so no other jobserver can be the one it names.
    #[test]
    fn a_test_job_s_judging_draws_from_the_run_s_jobserver() {
        let jobserver = jobserver::Client::new(2).expect("a jobserver");
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("affected-legacy.log");
        let told = directory.path().join("told");
        let file = std::fs::File::create(&log).expect("made");
        let started = Program::new("/bin/true")
            .start(&file, None)
            .expect("started");
        started.after_its_end();
        let began = started.began();
        let judging = ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"]
            .into_iter()
            .fold(Program::new("/bin/sh"), Program::env_remove)
            .args(["-c", "printf '%s' \"$CARGO_MAKEFLAGS\" > \"$0\""])
            .arg(&told);
        let mut slot = Slot {
            skips: log.with_extension("skips"),
            division: log.with_extension("division"),
            work: log.with_extension("work"),
            log,
            running: Some(Supervised {
                started,
                tokens: Tokens::default(),
                began,
                at: SystemTime::now(),
                deadline: Deadline {
                    within: Timeout::Build.duration(),
                    basis: Basis::Floor,
                },
                within: Timeout::Build.duration(),
                unjudged: None,
            }),
            done: None,
            relayed: 0,
            places: None,
            judging: Some(judging),
            verdict: directory.path().join("affected-legacy.verdict.json"),
        };
        let work = Work::Cargo {
            arguments: Vec::new(),
        };
        assert!(
            ended(&work, &mut slot, false, &jobserver)
                .expect("looked")
                .is_none(),
            "its judging runs"
        );
        slot.running
            .as_ref()
            .expect("its judging")
            .started
            .after_its_end();
        let done = ended(&work, &mut slot, false, &jobserver)
            .expect("looked")
            .expect("its judging ended");
        // It wrote no judgement: the job failed, as a judging that fails.
        assert!(done.outcome.failure().is_some(), "{:?}", done.outcome);
        let named = std::fs::read_to_string(&told).expect("the judging said its jobserver");
        assert!(named.contains("--jobserver-"), "{named:?}");
    }

    // Requirement: decision 0154, a finding names what failed and how;
    // the CI's, the job, its deadline, how long it ran and its log.
    // Technique: partition over the outcomes. Oracle: the outcome's words.
    #[test]
    fn an_overrun_is_a_failure_said_with_its_deadline_its_time_and_its_log() {
        let overrun = Overrun {
            deadline: Deadline {
                within: Duration::from_mins(15),
                basis: Basis::Measured { runs: 5 },
            },
            ran: Duration::from_secs(902),
            log: PathBuf::from("target/ci/1.000000000-2/coverage-legacy.log"),
        };
        let outcome = Outcome::Overran(overrun);
        assert_eq!(outcome.word(), "overran");
        assert_eq!(
            outcome.failure().as_deref(),
            Some(
                "it ran past its deadline of 15 min 00 s (three times the most its last 5 \
                 runs here took) and was ended after 15 min 02 s (log \
                 target/ci/1.000000000-2/coverage-legacy.log)"
            )
        );
        assert_eq!(
            Outcome::Failed("it ended with status 1".to_owned())
                .failure()
                .as_deref(),
            Some("it ended with status 1")
        );
        for other in [
            Outcome::Passed,
            Outcome::Skipped(Vec::new()),
            Outcome::Cancelled,
            Outcome::NotRun,
        ] {
            assert_eq!(other.failure(), None, "{other:?}");
        }
    }

    // Requirement: every public type says itself for a debugger
    // (`missing_debug_implementations`); a rule of deadlines, a closure,
    // has nothing to say. Technique: partition. Oracle: the fields shown.
    #[test]
    fn a_setting_is_said_without_its_rule_of_deadlines() {
        let jobserver = jobserver::Client::new(1).expect("a jobserver");
        let (output, _kept) = Output::kept(false);
        let opening = opening();
        let said = format!(
            "{:?}",
            Setting {
                root: Path::new("/repository"),
                driver: Path::new("/bin/atomos-xtask"),
                directory: Path::new("/run"),
                environment: &[],
                jobserver: &jobserver,
                output: &output,
                interrupted: &Arc::new(AtomicI32::new(0)),
                keep_going: true,
                deadline: &|_| Deadline {
                    within: Duration::ZERO,
                    basis: Basis::Floor,
                },
                opening: &opening,
                record: None,
            }
        );
        assert!(
            said.starts_with("Setting { root: \"/repository\""),
            "{said}"
        );
        assert!(
            said.ends_with(&format!("keep_going: true, opening: {opening:?}, .. }}")),
            "{said}"
        );
    }

    /// What a run of the commit tier on a machine of one core opens with,
    /// on no tree's name.
    fn opening() -> crate::evidence::Opening {
        crate::evidence::Opening::of(
            &crate::plan::plan(
                &crate::plan::Asked::default(),
                &crate::machine::Machine {
                    cores: 1,
                    memory: crate::plan::GIB,
                    key: "builder".to_owned(),
                },
                crate::inputs::Inputs::default(),
            ),
            crate::history::UNSAID,
            None,
        )
    }

    /// The effect stage's job, as the plan names it.
    fn effect_job() -> Job {
        Job {
            stage: Stage::Effect,
            name: "legacy",
            work: Work::Legacy {
                arguments: vec!["effect".to_owned()],
            },
            need: Need {
                cores: 1,
                memory: 1,
                tests: crate::plan::Tests::Admitted,
                build: None,
                alone: false,
                own: &[],
            },
            why: String::new(),
            handed: &[],
        }
    }

    /// Verifies: REQ-CI-6197. Technique: partition by the job's work (a
    /// stage of the shell script, the driver's own). Oracle: specification
    /// -- the stage's header in the log of a job of the shell script before
    /// its program could say a word, so that a job ended at once is still
    /// said to have started; none for a job of the driver's own, whose
    /// program says its own.
    #[test]
    fn a_stage_of_the_script_is_headed_in_its_log_before_its_program_starts() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let header = |job: &Job| {
            let path = directory.path().join("log");
            let log = File::create(&path).expect("a log");
            super::headed(&log, job).expect("its header written");
            std::fs::read_to_string(&path).expect("the log")
        };
        assert_eq!(header(&effect_job()), "\n== effect\n");
        let own = Job {
            work: Work::Replay,
            ..effect_job()
        };
        assert_eq!(header(&own), "");
    }

    #[test]
    fn a_skipped_job_s_end_says_each_of_its_skips() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("events.jsonl");
        let mut events = std::fs::File::create(&path).expect("created");
        let job = effect_job();
        let skipped = Done {
            outcome: Outcome::Skipped(vec!["no vale".to_owned(), "no dot".to_owned()]),
            ran: None,
            processor: None,
            work: None,
            foreign: Vec::new(),
            not_started: Vec::new(),
        };
        let passed = Done {
            outcome: Outcome::Passed,
            ran: None,
            processor: None,
            work: None,
            foreign: Vec::new(),
            not_started: Vec::new(),
        };
        event(&mut events, &job, "ended", Some(&skipped), None).expect("written");
        event(&mut events, &job, "ended", Some(&passed), None).expect("written");
        let written = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<atomos_json::Value> = written
            .lines()
            .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
            .collect();
        assert_eq!(lines[0]["outcome"], "skipped");
        assert_eq!(lines[0]["skips"], atomos_json::json!(["no vale", "no dot"]));
        assert_eq!(lines[1]["outcome"], "passed");
        assert!(lines[1].get("skips").is_none(), "{written}");
    }

    #[test]
    fn a_division_that_cannot_be_read_is_said_in_the_events() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("events.jsonl");
        let mut events = std::fs::File::create(&path).expect("created");
        let job = effect_job();
        // None written: nothing said.
        divided(&mut events, &job, &directory.path().join("none")).expect("read");
        // A directory where the division is: said, not a failure of the run.
        let division = directory.path().join("effect-legacy.division");
        std::fs::create_dir(&division).expect("made");
        divided(&mut events, &job, &division).expect("said");
        let written = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<atomos_json::Value> = written
            .lines()
            .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
            .collect();
        assert_eq!(lines.len(), 1, "{written}");
        assert_eq!(lines[0]["event"], "divided");
        assert_eq!(lines[0]["job"], "effect/legacy");
        let text = lines[0]["text"].as_str().expect("its text");
        assert!(
            text.starts_with(&format!("{} could not be read: ", division.display())),
            "{text}"
        );
        assert!(lines[0].get("target").is_none());
    }

    // Requirement: M0.306, a part's division and the tests it ran reach the
    // events as written, each with its job; any other line is kept as text
    // the verdict finds no target in. Technique: partition over the lines a
    // stage may write. Oracle: the events' kinds and fields.
    #[test]
    fn a_part_s_division_and_what_it_ran_are_events_and_anything_else_is_text() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("events.jsonl");
        let mut events = std::fs::File::create(&path).expect("created");
        let division = directory.path().join("effect-legacy.division");
        std::fs::write(
            &division,
            "{\"event\":\"divided\",\"target\":\"t/q\",\"parts\":[[\"a\"]]}\n\
             {\"event\":\"ran\",\"target\":\"t/q\",\"ran\":[\"a\"]}\n\
             {\"target\":\"t/q\"}\n\
             garbled\n",
        )
        .expect("written");
        divided(&mut events, &effect_job(), &division).expect("said");
        let written = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<atomos_json::Value> = written
            .lines()
            .map(|line| atomos_json::from_str(line).expect("a line of JSON"))
            .collect();
        assert_eq!(
            lines
                .iter()
                .map(|line| (line["event"].as_str(), line["job"].as_str()))
                .collect::<Vec<_>>(),
            [
                Some("divided"),
                Some("ran"),
                Some("divided"),
                Some("divided")
            ]
            .map(|event| (event, Some("effect/legacy")))
        );
        assert_eq!(lines[0]["parts"], atomos_json::json!([["a"]]));
        assert_eq!(lines[1]["ran"], atomos_json::json!(["a"]));
        assert_eq!(lines[2]["text"], "{\"target\":\"t/q\"}");
        assert_eq!(lines[3]["text"], "garbled");
    }

    // Requirement: M0.306 and decision 0424 point 1, a run closes its
    // events with its tree read again, or why it could not be. Technique:
    // error guessing, a tree that is gone. Oracle: the closing line's
    // fields.
    #[test]
    fn a_run_s_close_says_why_its_tree_could_not_be_read_again() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("events.jsonl");
        let mut events = std::fs::File::create(&path).expect("created");
        // A tree that is not there: no repository, wherever the test's
        // directory lies.
        closed(&mut events, &directory.path().join("gone")).expect("said");
        let written = std::fs::read_to_string(&path).expect("read");
        let line: atomos_json::Value = atomos_json::from_str(written.trim()).expect("JSON");
        assert_eq!(line["event"], "closed");
        assert!(line.get("tree").is_none(), "{written}");
        assert!(
            line["why"].as_str().is_some_and(|why| !why.is_empty()),
            "{written}"
        );
    }

    /// Verifies: REQ-CI-657. Technique: example. Oracle: specification --
    /// the flakes stage's job is the driver's own program in a delegated
    /// scope of the user's service manager (`plan::FLAKES_SCOPE`).
    #[test]
    fn the_flakes_job_starts_in_a_delegated_scope() {
        let jobserver = jobserver::Client::new(1).expect("a jobserver");
        let (output, _kept) = Output::kept(false);
        let setting = Setting {
            root: Path::new("/repository"),
            driver: Path::new("/bin/atomos-xtask"),
            directory: Path::new("/run"),
            environment: &[],
            jobserver: &jobserver,
            output: &output,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going: false,
            deadline: &|_| Deadline {
                within: Duration::ZERO,
                basis: Basis::Floor,
            },
            opening: &opening(),
            record: None,
        };
        let job = Job {
            stage: Stage::Flakes,
            name: "rounds",
            work: Work::Flakes,
            need: crate::plan::OWN,
            why: String::new(),
            handed: &[],
        };
        let slot = finished(Path::new("/run/flakes-rounds.log"));
        assert_eq!(
            program(&job, &slot, &setting, 1).said(),
            "systemd-run --user --scope --slice-inherit --quiet --collect --property=Delegate=yes -- \
             /bin/atomos-xtask job flakes/rounds"
        );
    }

    /// Verifies: REQ-DEP-1 (the index written out once for the deps jobs).
    /// Technique: partition, a deps job and a test job of one run. Oracle:
    /// specification -- the run's copy of the index's files named to the
    /// deps stage's job alone, every other job handed it empty.
    #[test]
    fn the_index_s_files_written_once_are_handed_to_the_deps_jobs_alone() {
        let jobserver = jobserver::Client::new(1).expect("a jobserver");
        let (output, _kept) = Output::kept(false);
        let environment = [(crate::inputs::EXPORTED.to_owned(), "/shared".to_owned())];
        let setting = Setting {
            root: Path::new("/repository"),
            driver: Path::new("/bin/atomos-xtask"),
            directory: Path::new("/run"),
            environment: &environment,
            jobserver: &jobserver,
            output: &output,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going: false,
            deadline: &|_| Deadline {
                within: Duration::ZERO,
                basis: Basis::Floor,
            },
            opening: &opening(),
            record: None,
        };
        let job = |stage, name, work| Job {
            stage,
            name,
            work,
            need: crate::plan::OWN,
            why: String::new(),
            handed: &[],
        };
        let slot = finished(Path::new("/run/a.log"));
        let deps = job(
            Stage::Deps,
            "machete",
            Work::Deps(crate::deps::Job::Machete),
        );
        let tests = job(
            Stage::Affected,
            "tests",
            Work::Cargo {
                arguments: Vec::new(),
            },
        );
        let handed = |job: &Job| {
            program(job, &slot, &setting, 1)
                .sets(crate::inputs::EXPORTED)
                .map(std::ffi::OsStr::to_os_string)
        };
        assert_eq!(handed(&deps), Some("/shared".into()));
        assert_eq!(handed(&tests), Some("".into()));
    }

    /// Verifies: REQ-CI-6101. Technique: exhaustive over the jobs of a
    /// whole run of each tier that run a test. Oracle: the coordinator's
    /// ruling of 2026-12-28 -- the gate's record of verdicts is handed the
    /// mutation job alone, and every other job that runs a test starts
    /// without it.
    #[test]
    fn the_gate_s_record_is_handed_the_mutation_job_alone() {
        let jobserver = jobserver::Client::new(1).expect("a jobserver");
        let (output, _kept) = Output::kept(false);
        let record = Path::new("/gate/record");
        let setting = Setting {
            root: Path::new("/repository"),
            driver: Path::new("/bin/atomos-xtask"),
            directory: Path::new("/run"),
            environment: &[],
            jobserver: &jobserver,
            output: &output,
            interrupted: &Arc::new(AtomicI32::new(0)),
            keep_going: false,
            deadline: &|_| Deadline {
                within: Duration::ZERO,
                basis: Basis::Floor,
            },
            opening: &opening(),
            record: Some(record),
        };
        let machine = crate::machine::Machine {
            cores: 64,
            memory: 128 * crate::plan::GIB,
            key: "0123456789ab".to_owned(),
        };
        let mut mutation = 0;
        for tier in [crate::model::Tier::Feature, crate::model::Tier::Release] {
            let asked = crate::plan::Asked {
                tier: Some(tier),
                ..crate::plan::Asked::default()
            };
            let plan = crate::plan::plan(&asked, &machine, crate::inputs::Inputs::default());
            for job in plan
                .jobs
                .iter()
                .filter(|job| job.need.tests != crate::plan::Tests::None)
            {
                let slot = finished(Path::new("/run/job.log"));
                let held =
                    program(job, &slot, &setting, 1).holds(crate::mutation::recorded::RECORD);
                if matches!(job.work, Work::Mutation) {
                    mutation += 1;
                    assert_eq!(held.as_deref(), Some(record.as_os_str()), "{}", job.id());
                } else {
                    assert_eq!(held, None, "{}", job.id());
                }
            }
        }
        assert_eq!(mutation, 2, "the mutation job of each tier");
    }

    /// The slot of a job that ended, its log `log`.
    fn finished(log: &Path) -> Slot {
        Slot {
            log: log.to_owned(),
            skips: log.with_extension("skips"),
            division: log.with_extension("division"),
            work: log.with_extension("work"),
            running: None,
            done: Some(Done {
                outcome: Outcome::Failed("it ended with status 1".to_owned()),
                ran: None,
                processor: None,
                work: None,
                foreign: Vec::new(),
                not_started: Vec::new(),
            }),
            relayed: 0,
            judging: None,
            verdict: log.with_extension("verdict.json"),
            places: None,
        }
    }

    #[test]
    fn every_job_that_ran_is_relayed_whole_past_one_that_never_started() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name);
        std::fs::write(at("first.log"), "first\n").expect("written");
        std::fs::write(at("failed.log"), "the failure, said\n").expect("written");
        let mut never = finished(&at("never.log"));
        never.done = None;
        let mut slots = vec![
            finished(&at("first.log")),
            never,
            finished(&at("failed.log")),
        ];
        let (output, _kept) = Output::kept(false);
        // While the run goes on, the order holds: the one that has not
        // started yet is waited for.
        assert_eq!(relay(&mut slots, 0, &output, false).expect("relayed"), 1);
        assert_eq!(slots[2].relayed, 0);
        // At the run's end it never will: passed over, and the failed job
        // after it relayed whole.
        assert_eq!(relay(&mut slots, 1, &output, true).expect("relayed"), 3);
        assert_eq!(slots[1].relayed, 0);
        assert_eq!(slots[2].relayed, 18);
    }

    /// Verifies: REQ-CI-377, REQ-CI-6144. Technique: partition, boundary.
    /// Oracle: specification. Partition of the names -- a run's, and each
    /// way one is not, `<seconds>-<process>` among them -- and boundary of the order: two runs of one second, the later's
    /// process ID wrapped past `pid_max`, which is the newer by the clock.
    #[test]
    fn the_newest_runs_are_kept_and_nothing_else_is_touched() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let runs = directory.path().join("ci");
        assert_eq!(
            pruned(&runs, 2, 0).expect("nothing to prune"),
            super::Pruned::default()
        );
        for name in [
            "1797800000.000000100-4194303",
            "1797800000.000000200-7",
            "1797800100.000000000-3",
            "1797900000.999999999-1",
        ] {
            std::fs::create_dir_all(runs.join(name)).expect("made");
            std::fs::write(runs.join(name).join("events.jsonl"), "").expect("written");
        }
        // Not a run's: kept whatever their age, and named.
        let others = [
            "-1",
            "1.000000000-1",
            "12-x",
            "1797700000-1",
            "1797700000.5-1",
            "notes",
        ];
        for name in others {
            std::fs::create_dir_all(runs.join(name)).expect("made");
        }
        // A file named as a run is no run's either.
        std::fs::remove_dir(runs.join("1.000000000-1")).expect("removed");
        std::fs::write(runs.join("1.000000000-1"), "a file").expect("written");
        let named =
            |names: &[&str]| -> Vec<PathBuf> { names.iter().map(|name| runs.join(name)).collect() };
        assert_eq!(
            pruned(&runs, 3, 0).expect("pruned"),
            super::Pruned {
                removed: named(&["1797800000.000000100-4194303"]),
                unnamed: named(&others),
            }
        );
        assert_eq!(
            pruned(&runs, 2, 0).expect("pruned").removed,
            named(&["1797800000.000000200-7"])
        );
        let mut left: Vec<String> = std::fs::read_dir(&runs)
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        let mut kept = others.to_vec();
        kept.extend(["1797800100.000000000-3", "1797900000.999999999-1"]);
        kept.sort_unstable();
        assert_eq!(left, kept);
        assert_eq!(
            pruned(&runs, 2, 0).expect("pruned again").removed,
            Vec::<PathBuf>::new()
        );
        // A directory that cannot be read is said.
        assert!(pruned(&runs.join("1.000000000-1"), 2, 0).is_err());
    }

    /// Verifies: REQ-CI-6144. Technique: partition, boundary. Oracle:
    /// specification. A run is named by when it started,
    /// `<seconds>.<nanoseconds>-<process>`, the one name read back as
    /// itself: partition of the names (a run's; each way one is not) and
    /// boundary of each number (the nanoseconds' ends, the process IDs'
    /// ends and past them, `pid_max`'s wrap in the order).
    #[test]
    fn a_run_is_named_by_when_it_started_and_ordered_by_the_clock_alone() {
        let started = Name::at(Duration::new(1_797_800_000, 7), 4_194_303);
        assert_eq!(started.to_string(), "1797800000.000000007-4194303");
        assert_eq!(started.seconds(), 1_797_800_000);
        assert_eq!("1797800000.000000007-4194303".parse(), Ok(started));
        for name in [
            "0.000000000-0",
            "1797800000.999999999-4294967295",
            "18446744073709551615.000000000-1",
        ] {
            let read: Name = name.parse().expect(name);
            assert_eq!(read.to_string(), name);
        }
        // A process ID wrapped within a second is no older for it.
        let wrapped = Name::at(Duration::new(1_797_800_000, 8), 300);
        assert!(started.order() < wrapped.order());
        // At one instant, the process IDs keep the two apart.
        assert!(
            Name::at(Duration::new(1, 0), 1).order() < Name::at(Duration::new(1, 0), 2).order()
        );
        for name in [
            "",
            "1797800000-1",
            "1797800000.1-1",
            "1797800000.0000000001-1",
            "1797800000.1000000000-1",
            "01797800000.000000000-1",
            "1797800000.000000000-01",
            "1797800000.000000000-4294967296",
            "18446744073709551616.000000000-1",
            "+1.000000000-1",
            "1.000000000-+1",
            "1.00000000a-1",
            ".000000000-1",
            "1.000000000-",
            "1.000000000",
            "1.000000000-1-2",
        ] {
            assert_eq!(
                name.parse::<Name>(),
                Err(super::Unnamed(name.to_owned())),
                "{name:?}"
            );
        }
        assert!(
            super::Unnamed("x".to_owned())
                .to_string()
                .contains("<seconds>.<nanoseconds>-<process>")
        );
        // Now is this process's, and reads back as itself.
        let now = Name::now();
        assert_eq!(now.to_string().parse(), Ok(now));
        assert!(
            now.to_string()
                .ends_with(&format!("-{}", std::process::id()))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6144. Technique: property. Oracle:
        /// specification -- every start's name reads back as it.
        #[test]
        fn every_start_s_name_reads_back_as_it(
            seconds: u64,
            nanoseconds in 0..1_000_000_000_u32,
            process: u32,
        ) {
            let started = Name::at(Duration::new(seconds, nanoseconds), process);
            proptest::prop_assert_eq!(started.to_string().parse::<Name>(), Ok(started));
        }

        /// Verifies: REQ-CI-6144. Technique: property. Oracle:
        /// specification -- a name is read only where it is a run's, byte
        /// for byte: what was read, named again, is the text.
        #[test]
        fn a_name_read_is_made_again_byte_for_byte(name in "\\PC{0,40}|[0-9]{1,20}\\.[0-9]{9}-[0-9]{1,10}") {
            if let Ok(started) = name.parse::<Name>() {
                proptest::prop_assert_eq!(started.to_string(), name);
            }
        }
    }

    /// Verifies: REQ-CI-6144. Technique: partition. Oracle: specification.
    /// A run's directory is found by the note the run said of it before
    /// any job's line: none said; another note; the run's own; a job's
    /// relayed line after it holding another run's note, and the same
    /// words inside a line that is no note, neither taken; a run made once
    /// more on a quiet machine after it.
    #[test]
    fn a_run_s_directory_is_found_by_what_it_said() {
        use super::{Unfound, found, said};
        assert_eq!(found(""), Err(Unfound::Unsaid));
        assert_eq!(
            found("note: the change's base: abc\n"),
            Err(Unfound::Unsaid)
        );
        let own = Path::new("/w/target/ci/1797800000.000000200-7");
        let relayed = Path::new("/tmp/.tmpAbc/target/ci/1797800000.000000100-4194303");
        assert_eq!(
            found(&format!("Said {{ errors: \"note: {}\" }}\n", said(own))),
            Err(Unfound::Unsaid)
        );
        let output = format!(
            "note: {}\n== effect\nnote: {}\nevery job ran and passed\n",
            said(own),
            said(relayed)
        );
        assert_eq!(found(&output).as_deref(), Ok(own));
        assert_eq!(found(&format!("note: {}", said(own))).as_deref(), Ok(own));
        // A run once more on a quiet machine: its directory, whose verdict
        // counts, over the first's.
        let again = Path::new("/w/target/ci/1797800000.000000300-7");
        let repeated = format!(
            "{output}note: {}{}\nevery job ran and passed\n",
            super::SAID_AGAIN,
            again.display()
        );
        assert_eq!(found(&repeated).as_deref(), Ok(again));
        assert!(
            Unfound::Unsaid
                .to_string()
                .contains("no line begins `note: the run's directory: `")
        );
    }

    /// Verifies: REQ-CI-6144. Technique: partition. Oracle: specification
    /// -- atomos-terminal-text's escaped form, which the output writes a
    /// note in. A said path that does not read back as the directory's is
    /// refused with what it holds: U+FFFD for bytes that are no UTF-8, a
    /// control character's escape, a backslash, single or doubled; and a
    /// backslash before a letter no escape begins with is one too.
    #[test]
    fn a_said_path_that_does_not_read_back_is_refused_with_why() {
        use std::os::unix::ffi::OsStrExt as _;

        use super::{Unfound, Unreadable, found, said};
        let refused = |output: String, text: &str, holds: Unreadable| {
            assert_eq!(
                found(&output),
                Err(Unfound::Unreadable {
                    said: text.to_owned(),
                    holds,
                }),
                "{output}"
            );
        };
        // Bytes that are no UTF-8: the path's display writes U+FFFD.
        let undecoded = Path::new(std::ffi::OsStr::from_bytes(b"/srv/a\xffb"));
        refused(
            format!("note: {}", said(undecoded)),
            "/srv/a\u{fffd}b",
            Unreadable::Replacement,
        );
        // ESC and a tab: the output writes `\x1b` and `\t`.
        for text in ["/srv/a\\x1bb", "/srv/a\\tb", "/srv/a\\u{9b}b", "/srv/a\\rb"] {
            refused(format!("note: {SAID}{text}"), text, Unreadable::Escape);
        }
        // A backslash before `x`, which the output doubles; and one before
        // a letter no escape begins with, which it does not.
        for text in ["/srv/a\\\\x", "/srv/a\\b"] {
            refused(format!("note: {SAID}{text}"), text, Unreadable::Backslash);
        }
        let why = Unfound::Unreadable {
            said: "/srv/a\\b".to_owned(),
            holds: Unreadable::Backslash,
        }
        .to_string();
        assert!(
            why.contains(r#"said as "/srv/a\\b""#) && why.contains("it holds a backslash"),
            "{why}"
        );
        for (holds, words) in [
            (Unreadable::Replacement, "U+FFFD"),
            (
                Unreadable::Escape,
                r"a control character's escape (\t, \r, \x.., \u{..})",
            ),
        ] {
            assert!(holds.to_string().contains(words), "{holds}");
        }
    }

    // Requirement: roadmap M0.268, review finding 8 -- the records' place
    // and their timeline's name said once: the driver names the directory,
    // the test harness writes into what it is told, the effect stage hands
    // the judge what it is told, and the judge reads the file the harness
    // writes. Technique: consistency check of the declarations. Oracle: the
    // harness's own constants, and the script's line, read from it.
    #[test]
    fn the_records_are_where_the_harness_writes_them_and_the_stage_looks() {
        assert_eq!(super::RECORDS_VARIABLE, atomos_testkit::evidence::RECORDS);
        assert_eq!(crate::task::RECORDED, atomos_testkit::evidence::TIMELINE);
        let script =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
                .expect("the script read");
        let handed = format!("records=\"${}/${{binary##*/}}\"", super::RECORDS_VARIABLE);
        assert!(
            script.lines().any(|line| line.contains(&handed)),
            "ci/legacy.sh hands the judge no records from {}",
            super::RECORDS_VARIABLE
        );
    }

    #[test]
    fn a_kept_run_s_qemu_records_go_once_older_than_a_week_and_the_rest_stays() {
        // Technique: boundary of a run's start against the records' age
        // (before it, at it), and partition of what a run holds (records,
        // none). Oracle: the rule of RECORDS_KEPT_FOR -- a kept run keeps
        // its plan, events and logs, and its QEMU records only while young.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let runs = directory.path().join("ci");
        for name in [
            "1797800000.000000000-1",
            "1797800099.999999999-1",
            "1797800100.000000000-1",
            "1797800200.000000000-1",
        ] {
            let records = runs
                .join(name)
                .join(super::RECORDS)
                .join("qemu-1a2b")
                .join("t");
            std::fs::create_dir_all(&records).expect("made");
            std::fs::write(records.join("timeline.json"), "[\n").expect("written");
            std::fs::write(runs.join(name).join("events.jsonl"), "").expect("written");
        }
        std::fs::create_dir_all(runs.join("1797700000.000000000-1"))
            .expect("a run without records");
        let removed = pruned(&runs, 10, 1_797_800_100).expect("pruned").removed;
        assert_eq!(
            removed,
            vec![
                runs.join("1797800000.000000000-1").join("qemu"),
                runs.join("1797800099.999999999-1").join("qemu")
            ]
        );
        for name in ["1797800000.000000000-1", "1797800099.999999999-1"] {
            assert!(
                runs.join(name).join("events.jsonl").is_file(),
                "{name} kept"
            );
        }
        for name in ["1797800100.000000000-1", "1797800200.000000000-1"] {
            assert!(
                runs.join(name).join("qemu").is_dir(),
                "{name}'s records kept"
            );
        }
    }

    #[test]
    fn a_run_that_cannot_be_taken_away_is_said() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let runs = directory.path().join("ci");
        let locked = runs.join("1797800000.000000000-9").join("locked");
        std::fs::create_dir_all(&locked).expect("made");
        std::fs::write(locked.join("events.jsonl"), "").expect("written");
        std::fs::create_dir_all(runs.join("1797900000.000000000-1")).expect("made");
        // A file in a folder its owner may not write to cannot be taken
        // out of it.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("set");
        let refused = pruned(&runs, 1, 0);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("set");
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
        assert!(
            runs.join("1797900000.000000000-1").is_dir(),
            "the newest is kept"
        );
    }
}
