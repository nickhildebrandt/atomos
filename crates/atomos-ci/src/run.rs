// SPDX-License-Identifier: Apache-2.0

//! A plan run: its jobs started the cheapest first as the machine has room
//! for them, each supervised to its end and held to its deadline, what each
//! said relayed in the order of the plan, and a failure or a signal ending
//! the rest (decision 0200).
//!
//! **Every job has a deadline** (decisions 0051 and 0200), drawn as it
//! starts by the one rule of [`crate::deadline`] -- from its stage's own
//! runs on the machine, in the run's tier -- and held at every look: past
//! it, a program's group is asked to end (`SIGTERM`) and ended (`SIGKILL`)
//! ten seconds later ([`crate::process::Started::hold_to`]); the driver's
//! own work on a thread, which cannot be ended safely, is given up on and
//! ends with the driver (decision 0051's watchdog). Either way the job
//! failed, named with its deadline, what that was drawn from, how long it
//! ran and its log ([`Overrun`]), and the run ends the rest as on any
//! failure. A deadline is part of what a running job is, in the run's
//! own state of each: none runs without one.
//!
//! What each job does, when it starts and ends, what it holds and how it
//! comes out is written as it happens to the run's directory,
//! `target/ci/<run>/`: `events.jsonl`, a line of JSON each, the plan as
//! `--plan` says it, and each job's log, whole -- and the QEMU tests'
//! records, which the test harness writes there; the last [`KEPT_RUNS`]
//! runs' directories are kept, the older removed as a run starts, and the
//! records of a week ago with them ([`pruned`]). A job that failed is
//! started again alone by `cargo xtask ci <stage>`.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime};

use atomos_output::{Ended, Output};

use crate::deadline::Deadline;
use crate::deps::CARGO;
use crate::ledger::{Bank, Ledger, Tokens};
use crate::plan::{Job, Plan, Work};
use crate::process::{Exit, Program, Started};
use crate::snapshot::Snapshots;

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

/// How a job came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It ran and passed.
    Passed,
    /// It ran and passed, but something in it could not run: each said.
    Skipped(Vec<String>),
    /// It failed: how. A job ended by a signal the driver did not send --
    /// the kernel's, a person's, another program's -- failed.
    Failed(String),
    /// It ran past its deadline, and was ended -- or, the driver's own
    /// work, given up on: a failure, said with its deadline.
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
            Self::Failed(_) => "failed",
            Self::Overran(_) => "overran",
            Self::Cancelled => "cancelled",
            Self::NotRun => "not run",
        }
    }

    /// How it failed, where it did: ran past its deadline, or otherwise.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        match self {
            Self::Failed(why) => Some(why.clone()),
            Self::Overran(overrun) => Some(overrun.to_string()),
            Self::Passed | Self::Skipped(_) | Self::Cancelled | Self::NotRun => None,
        }
    }
}

/// A job that ran past its deadline: what its failure names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overrun {
    /// Its deadline, and what that was drawn from.
    pub deadline: Deadline,
    /// How long it ran, to its end or to when it was given up on.
    pub ran: Duration,
    /// Its log, whole.
    pub log: PathBuf,
    /// Whether it was the driver's own work, which cannot be ended and was
    /// given up on rather than ended.
    pub given_up: bool,
}

impl std::fmt::Display for Overrun {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "it ran past its deadline of {} and was {} after {} (log {})",
            self.deadline,
            if self.given_up {
                "given up on, the driver's own work, which cannot be ended,"
            } else {
                "ended"
            },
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
}

/// Where a run is, and what its jobs are given.
pub struct Setting<'a> {
    /// The repository's root.
    pub root: &'a Path,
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
    /// The local snapshots the run judges against, as found before its
    /// first job.
    pub snapshots: &'a Snapshots,
}

impl std::fmt::Debug for Setting<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Setting")
            .field("root", &self.root)
            .field("directory", &self.directory)
            .field("environment", &self.environment)
            .field("jobserver", &self.jobserver)
            .field("output", &self.output)
            .field("interrupted", &self.interrupted)
            .field("keep_going", &self.keep_going)
            .field("snapshots", &self.snapshots)
            .finish_non_exhaustive()
    }
}

/// A job while it runs.
enum Running {
    /// A program, in a group of its own.
    Program(Started),
    /// Work of the driver's own, on a thread, and what asks it to end:
    /// whatever programs it starts it ends with itself.
    Thread(std::thread::JoinHandle<Outcome>, Arc<AtomicBool>),
}

/// A job while it runs, and what it is held to.
struct Supervised {
    running: Running,
    /// The jobserver's token it holds.
    tokens: Tokens,
    began: Instant,
    at: SystemTime,
    deadline: Deadline,
}

/// The state of one job of the run.
struct Slot {
    log: PathBuf,
    skips: PathBuf,
    running: Option<Supervised>,
    done: Option<Done>,
    relayed: u64,
}

/// Every job of `plan` run as `setting` says: what each did, in the order
/// of the plan.
///
/// # Errors
///
/// What the file system or the kernel answered where the run could not
/// write its directory, start a job or wait for one.
pub fn execute(plan: &Plan, setting: &Setting<'_>) -> std::io::Result<Vec<Done>> {
    std::fs::create_dir_all(setting.directory)?;
    std::fs::write(setting.directory.join("plan.txt"), plan.said())?;
    let mut events = File::create(setting.directory.join("events.jsonl"))?;
    let route = setting.output.route(if plan.whole {
        format!("The {} tier", plan.tier.word())
    } else {
        "The stages named".to_owned()
    });
    let steps: Vec<usize> = plan.jobs.iter().map(|job| route.add(job.id())).collect();
    route.plan();
    let mut slots: Vec<Slot> = plan
        .jobs
        .iter()
        .map(|job| Slot {
            log: setting
                .directory
                .join(format!("{}.log", job.id().replace('/', "-"))),
            skips: setting
                .directory
                .join(format!("{}.skips", job.id().replace('/', "-"))),
            running: None,
            done: None,
            relayed: 0,
        })
        .collect();
    let mut ledger = Ledger::new(plan.machine.cores, plan.machine.memory);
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
            let Some(done) = ended(&job.work, slot)? else {
                continue;
            };
            ledger.give(&job.need);
            let failed = done.outcome.failure().is_some();
            event(&mut events, job, "ended", Some(&done), None)?;
            if failed || done.outcome == Outcome::Cancelled {
                route.fail(steps[index]);
            } else {
                route.end(steps[index], Ended::Done);
            }
            slot.done = Some(done);
            if failed && !setting.keep_going && ending.is_none() {
                ending = Some(Instant::now());
            }
        }
        supervised(&mut slots, ending.is_some())?;
        // The next jobs that fit, in the plan's order.
        if ending.is_none() {
            for (index, job) in plan.jobs.iter().enumerate() {
                let slot = &mut slots[index];
                if slot.running.is_some() || slot.done.is_some() || !ledger.fits(&job.need) {
                    continue;
                }
                // The first that fits waits for its token; none after it
                // takes one first.
                let Some(tokens) = bank.take(1)? else {
                    break;
                };
                let deadline = (setting.deadline)(job);
                let running = start(job, slot, setting, plan)?;
                ledger.take(&job.need);
                route.begin(steps[index]);
                event(&mut events, job, "started", None, Some(&deadline))?;
                slot.running = Some(Supervised {
                    running,
                    tokens,
                    began: Instant::now(),
                    at: SystemTime::now(),
                    deadline,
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
        std::thread::sleep(LOOK);
    }
    relay(&mut slots, head, setting.output, true)?;
    Ok(slots
        .into_iter()
        .map(|slot| {
            slot.done.unwrap_or(Done {
                outcome: Outcome::NotRun,
                ran: None,
            })
        })
        .collect())
}

/// Each running program held to its deadline, and each running job asked to
/// end where the run is `ending`.
fn supervised(slots: &mut [Slot], ending: bool) -> std::io::Result<()> {
    for slot in slots {
        match &mut slot.running {
            Some(Supervised {
                running: Running::Program(started),
                deadline,
                ..
            }) => {
                started.hold_to(deadline.within)?;
                if ending {
                    started.end();
                }
            }
            // The driver's own work ends what it started itself, once asked.
            Some(Supervised {
                running: Running::Thread(_, stop),
                ..
            }) if ending => stop.store(true, Ordering::SeqCst),
            _ => {}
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

/// A job of `plan` started.
fn start(job: &Job, slot: &Slot, setting: &Setting<'_>, plan: &Plan) -> std::io::Result<Running> {
    let log = File::create(&slot.log)?;
    let root = setting.root.to_owned();
    let started = |program: Program| {
        setting
            .environment
            .iter()
            .fold(program, |program, (name, value)| program.env(name, value))
            .start(&log, Some(setting.jobserver))
            .map(Running::Program)
            .map_err(std::io::Error::other)
    };
    let stop = Arc::new(AtomicBool::new(false));
    let thread = |work: Box<dyn FnOnce() -> Outcome + Send>, stop: Arc<AtomicBool>| {
        Ok(Running::Thread(std::thread::spawn(work), stop))
    };
    match &job.work {
        Work::Legacy { arguments } => started(
            Program::new("bash")
                .arg(setting.root.join("ci/legacy.sh"))
                .arg(job.stage.word())
                .args(arguments)
                .current_dir(setting.root)
                .env("ATOMOS_CI_SKIPS", &slot.skips)
                // The cores the ledger granted it, which a stage whose
                // checks run side by side runs them on (decision 0144).
                .env("ATOMOS_CI_JOB_CORES", job.need.cores.to_string()),
        ),
        Work::Cargo { arguments } => {
            started(Program::cargo().args(arguments).current_dir(setting.root))
        }
        Work::Rules(set) => {
            let (set, strict) = (*set, plan.strict);
            thread(
                Box::new(move || crate::rules::run(&root, log, set, strict)),
                stop,
            )
        }
        Work::Commits { arguments } => {
            let arguments = arguments.clone();
            thread(
                Box::new(move || crate::commits::run(&root, log, &arguments)),
                stop,
            )
        }
        Work::Secrets => {
            let tier = plan.tier;
            // The findings' texts, for the one sha256sum over them, in the
            // run's own directory.
            let digests = setting.directory.join("secrets-digests");
            thread(
                Box::new(move || crate::secrets::run(&root, &digests, log, tier)),
                stop,
            )
        }
        // Vale, a program of the job's own, ended once the job is asked to
        // end.
        Work::Style => {
            let asked = Arc::clone(&stop);
            thread(Box::new(move || crate::style::run(&root, log, asked)), stop)
        }
        // rustfmt, as cargo runs it over the workspace: a program of the
        // run's, supervised as the legacy stages are.
        Work::Format => started(
            Program::cargo()
                .args(["fmt", "--all", "--", "--check"])
                .current_dir(setting.root),
        ),
        // The generator writes into a path of the run's own, removed after.
        Work::Binding => {
            let scratch = setting.directory.join("binding");
            thread(
                Box::new(move || crate::binding::run(&root, &scratch, log)),
                stop,
            )
        }
        Work::Replay => {
            let replay = crate::replay::Setting {
                root: setting.root.to_owned(),
                environment: setting.environment.to_vec(),
                jobserver: setting.jobserver.clone(),
                stop: Arc::clone(&stop),
            };
            thread(
                Box::new(move || crate::replay::run(&replay, log, crate::replay::BOUNDS)),
                stop,
            )
        }
        // Cargo and the tools it starts, ended once the job is asked to
        // end.
        Work::Deps(deps) => {
            let (deps, cargo) = (*deps, Program::new(CARGO).until(Arc::clone(&stop)));
            let advisories = setting.snapshots.advisories.clone();
            thread(
                Box::new(move || crate::deps::run(deps, &root, &cargo, log, &advisories)),
                stop,
            )
        }
    }
}

/// How the job of `slot`, doing `work`, ended, where it has since the
/// last look: a program that ended, or the driver's own work that ended or
/// ran past its deadline.
fn ended(work: &Work, slot: &mut Slot) -> std::io::Result<Option<Done>> {
    let finished = match &mut slot.running {
        None => false,
        Some(Supervised {
            running: Running::Program(started),
            ..
        }) => started.ended()?,
        Some(Supervised {
            running: Running::Thread(thread, _),
            began,
            deadline,
            ..
        }) => thread.is_finished() || began.elapsed() >= deadline.within,
    };
    let Some(Supervised {
        running,
        tokens,
        began,
        at,
        deadline,
    }) = slot.running.take_if(|_| finished)
    else {
        return Ok(None);
    };
    drop(tokens);
    let ran = began.elapsed();
    let overran = |given_up| {
        Outcome::Overran(Overrun {
            deadline,
            ran,
            log: slot.log.clone(),
            given_up,
        })
    };
    let outcome = match running {
        Running::Program(mut started) => {
            // What it started may outlive it in its group: ended too, while
            // it is unreaped and its ID is its group's alone.
            started.kill();
            let asked = started.asked();
            let exit = started.waited()?;
            if started.overran() {
                overran(false)
            } else {
                // Only a stage of the shell script says what it skipped.
                let skips = matches!(work, Work::Legacy { .. }).then_some(slot.skips.as_path());
                outcome_of(exit, skips, asked)
            }
        }
        // Its own outcome: work that was asked to end and ended says so
        // itself (crate::replay), and a finding it made before stands.
        Running::Thread(thread, _) if thread.is_finished() => joined(thread.join()),
        // Past its deadline the driver's own work is asked to end, which
        // ends what it started (crate::replay), but is not waited for: its
        // thread is left to end with the driver (decision 0051), and the
        // job failed.
        Running::Thread(_, stop) => {
            stop.store(true, Ordering::SeqCst);
            overran(true)
        }
    };
    Ok(Some(Done {
        outcome,
        ran: Some((at, ran)),
    }))
}

/// The outcome of the driver's own work, as its thread ended: a panic is
/// the job's failure, never the run's end.
fn joined(ended: std::thread::Result<Outcome>) -> Outcome {
    ended.unwrap_or_else(|_| Outcome::Failed("the driver's own work panicked".to_owned()))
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

/// Every job still running [`ENDING`] after the run asked it to end, ended
/// at once.
fn stop_overdue(slots: &mut [Slot], asked: Instant) {
    if asked.elapsed() < ENDING {
        return;
    }
    for slot in slots {
        if let Some(Supervised {
            running: Running::Program(started),
            ..
        }) = &mut slot.running
        {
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
) -> std::io::Result<usize> {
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
        // Whole lines only while it writes; the rest once it ended.
        let text = String::from_utf8_lossy(&bytes);
        let upto = if finished {
            text.len()
        } else {
            text.rfind('\n').map_or(0, |at| at + 1)
        };
        if upto > 0 {
            output.relayed(&text[..upto]);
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

/// The runs' directories in `runs` past the newest `keep`, removed: each a
/// directory named as a run names its own, `<seconds>-<process>`, ordered
/// by when it started; anything else there is left alone. And of the runs
/// kept, the QEMU tests' records (`qemu/`, [`RECORDS`]) of each that
/// started before `records_before`, seconds since the epoch: what the
/// directories hold beyond their plans, events and logs, kept for
/// [`RECORDS_KEPT_FOR`]. The directories removed.
///
/// # Errors
///
/// What the file system answered, but a directory that is gone already.
pub fn pruned(runs: &Path, keep: usize, records_before: u64) -> std::io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(runs) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let number = |text: &str| {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        text.parse::<u64>().ok()
    };
    let mut named: Vec<((u64, u64), PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let started = name
            .to_str()
            .and_then(|name| name.split_once('-'))
            .and_then(|(seconds, process)| Some((number(seconds)?, number(process)?)));
        if let Some(started) = started
            && entry.file_type()?.is_dir()
        {
            named.push((started, entry.path()));
        }
    }
    named.sort();
    let past = named.len().saturating_sub(keep);
    let mut removed = Vec::new();
    for (index, ((seconds, _), directory)) in named.into_iter().enumerate() {
        let gone = if index < past {
            directory
        } else if seconds < records_before {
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
    Ok(removed)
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
    tests: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deadline: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
}

/// A line of the run's events written: a job started, with its deadline,
/// or ended, with how.
fn event(
    events: &mut File,
    job: &Job,
    what: &str,
    done: Option<&Done>,
    deadline: Option<&Deadline>,
) -> std::io::Result<()> {
    let at = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs_f64());
    let why = done.and_then(|done| done.outcome.failure());
    let line = serde_json::to_string(&Event {
        what,
        job: job.id(),
        at,
        cores: job.need.cores,
        memory: job.need.memory,
        tests: job.need.tests,
        outcome: done.map(|done| done.outcome.word()),
        seconds: done
            .and_then(|done| done.ran)
            .map(|(_, took)| took.as_secs_f64()),
        deadline: deadline.map(|deadline| deadline.within.as_secs_f64()),
        why,
    })
    .map_err(std::io::Error::other)?;
    writeln!(events, "{line}")
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::time::{Duration, Instant, SystemTime};

    use atomos_conformance::Set;
    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Done, Outcome, Overrun, Running, Setting, Slot, Supervised, ended, joined, outcome_of,
        pruned, relay,
    };
    use crate::deadline::{Basis, Deadline};
    use crate::ledger::Tokens;
    use crate::plan::Work;
    use crate::process::Exit;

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
        assert_eq!(joined(Ok(Outcome::Passed)), Outcome::Passed);
        assert_eq!(
            joined(Err(Box::new("a bug"))),
            Outcome::Failed("the driver's own work panicked".to_owned())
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

    /// The slot of the driver's own work running on `thread` since
    /// `began`, held to `deadline`, asked to end by `stop`.
    fn on_a_thread(
        thread: std::thread::JoinHandle<Outcome>,
        stop: Arc<AtomicBool>,
        began: Instant,
        deadline: Duration,
    ) -> Slot {
        Slot {
            log: PathBuf::from("/run/rules.log"),
            skips: PathBuf::from("/run/rules.skips"),
            running: Some(Supervised {
                running: Running::Thread(thread, stop),
                tokens: Tokens::default(),
                began,
                at: SystemTime::now(),
                deadline: Deadline {
                    within: deadline,
                    basis: Basis::Floor,
                },
            }),
            done: None,
            relayed: 0,
        }
    }

    // Requirement: decision 0051, work in the driver's own process cannot
    // be ended safely: past its deadline it is given up on, and the job
    // fails with the report -- asked to end all the same, so that what it
    // started ends (crate::replay). Technique: state transition (within its
    // deadline, running and not asked; past it, given up on and asked;
    // ended in time, joined). Oracle: the decision's text.
    #[test]
    fn the_driver_s_own_work_past_its_deadline_is_given_up_on() {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = held.recv_timeout(Timeout::Answer.duration());
            Outcome::Passed
        });
        let stop = Arc::new(AtomicBool::new(false));
        let mut slot = on_a_thread(
            thread,
            Arc::clone(&stop),
            Instant::now(),
            Timeout::Start.duration(),
        );
        assert_eq!(
            ended(&Work::Rules(Set::Lint), &mut slot).expect("looked"),
            None,
            "within its deadline"
        );
        assert!(
            !stop.load(Ordering::SeqCst),
            "not asked within its deadline"
        );
        let Some(Supervised { began, .. }) = &mut slot.running else {
            panic!("still running");
        };
        *began -= Timeout::Start.duration();
        let done = ended(&Work::Rules(Set::Lint), &mut slot)
            .expect("looked")
            .expect("given up on");
        assert!(slot.running.is_none());
        assert!(stop.load(Ordering::SeqCst), "asked to end what it started");
        let Outcome::Overran(overrun) = &done.outcome else {
            panic!("{:?}", done.outcome);
        };
        assert!(overrun.given_up);
        assert!(overrun.ran >= Timeout::Start.duration());
        assert_eq!(overrun.log, Path::new("/run/rules.log"));
        let said = done.outcome.failure().expect("a failure");
        assert!(
            said.starts_with(&format!(
                "it ran past its deadline of {} (the least it is given) and was given up \
                     on, the driver's own work, which cannot be ended, after ",
                atomos_output::duration(Timeout::Start.duration())
            )),
            "{said}"
        );
        assert!(said.ends_with(" (log /run/rules.log)"), "{said}");
        let _ = release.send(());
        // Work that ended past its deadline, but before the look that
        // would give up on it, came out as it did.
        let finished = std::thread::spawn(|| Outcome::Passed);
        while !finished.is_finished() {
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut slot = on_a_thread(
            finished,
            Arc::new(AtomicBool::new(false)),
            Instant::now(),
            Duration::ZERO,
        );
        let done = ended(&Work::Rules(Set::Lint), &mut slot)
            .expect("looked")
            .expect("ended");
        assert_eq!(done.outcome, Outcome::Passed);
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
            log: PathBuf::from("target/ci/1-2/coverage-legacy.log"),
            given_up: false,
        };
        let outcome = Outcome::Overran(overrun);
        assert_eq!(outcome.word(), "overran");
        assert_eq!(
            outcome.failure().as_deref(),
            Some(
                "it ran past its deadline of 15 min 00 s (three times the most its last 5 \
                 runs here took) and was ended after 15 min 02 s (log \
                 target/ci/1-2/coverage-legacy.log)"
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
        let output = Output::new(false);
        let said = format!(
            "{:?}",
            Setting {
                root: Path::new("/repository"),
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
                snapshots: &crate::snapshot::Snapshots {
                    advisories: Err(crate::snapshot::NotCurrent::Placeless(
                        crate::snapshot::Kind::Advisories
                    )),
                    toolchain: Err(crate::snapshot::NotCurrent::Placeless(
                        crate::snapshot::Kind::Toolchain
                    )),
                },
            }
        );
        assert!(
            said.starts_with("Setting { root: \"/repository\""),
            "{said}"
        );
        assert!(
            said.ends_with(
                "keep_going: true, snapshots: Snapshots { advisories: \
                 Err(Placeless(Advisories)), toolchain: Err(Placeless(Toolchain)) }, .. }"
            ),
            "{said}"
        );
    }

    /// The slot of a job that ended, its log `log`.
    fn finished(log: &Path) -> Slot {
        Slot {
            log: log.to_owned(),
            skips: log.with_extension("skips"),
            running: None,
            done: Some(Done {
                outcome: Outcome::Failed("it ended with status 1".to_owned()),
                ran: None,
            }),
            relayed: 0,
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
        let output = Output::new(false);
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

    #[test]
    fn the_newest_runs_are_kept_and_nothing_else_is_touched() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let runs = directory.path().join("ci");
        assert_eq!(
            pruned(&runs, 2, 0).expect("nothing to prune"),
            Vec::<std::path::PathBuf>::new()
        );
        for name in [
            "1797800000-9",
            "1797800000-10",
            "1797800100-3",
            "1797900000-1",
        ] {
            std::fs::create_dir_all(runs.join(name)).expect("made");
            std::fs::write(runs.join(name).join("events.jsonl"), "").expect("written");
        }
        // Not a run's: kept whatever their age.
        std::fs::create_dir_all(runs.join("notes")).expect("made");
        std::fs::create_dir_all(runs.join("-1")).expect("made");
        std::fs::create_dir_all(runs.join("12-x")).expect("made");
        std::fs::write(runs.join("1-1"), "a file").expect("written");
        let removed = pruned(&runs, 2, 0).expect("pruned");
        // Ordered by when each started, then by its process: 10 after 9.
        assert_eq!(
            removed,
            vec![runs.join("1797800000-9"), runs.join("1797800000-10")]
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
        assert_eq!(
            left,
            ["-1", "1-1", "12-x", "1797800100-3", "1797900000-1", "notes"]
        );
        assert_eq!(
            pruned(&runs, 2, 0).expect("pruned again"),
            Vec::<std::path::PathBuf>::new()
        );
        // A directory that cannot be read is said.
        assert!(pruned(&runs.join("1-1"), 2, 0).is_err());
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
            "1797800000-1",
            "1797800099-1",
            "1797800100-1",
            "1797800200-1",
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
        std::fs::create_dir_all(runs.join("1797700000-1")).expect("a run without records");
        let removed = pruned(&runs, 10, 1_797_800_100).expect("pruned");
        assert_eq!(
            removed,
            vec![
                runs.join("1797800000-1").join("qemu"),
                runs.join("1797800099-1").join("qemu")
            ]
        );
        for name in ["1797800000-1", "1797800099-1"] {
            assert!(
                runs.join(name).join("events.jsonl").is_file(),
                "{name} kept"
            );
        }
        for name in ["1797800100-1", "1797800200-1"] {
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
        let locked = runs.join("1797800000-9").join("locked");
        std::fs::create_dir_all(&locked).expect("made");
        std::fs::write(locked.join("events.jsonl"), "").expect("written");
        std::fs::create_dir_all(runs.join("1797900000-1")).expect("made");
        // A file in a folder its owner may not write to cannot be taken
        // out of it.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("set");
        let refused = pruned(&runs, 1, 0);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("set");
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
        assert!(runs.join("1797900000-1").is_dir(), "the newest is kept");
    }
}
