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
//! be neither.
//!
//! **Every job has a deadline** (decisions 0051 and 0200), drawn as it
//! starts by the one rule of [`crate::deadline`] -- from its stage's own
//! runs on the machine, in the run's tier -- and held at every look: past
//! it, a program's group is asked to end (`SIGTERM`) and ended (`SIGKILL`)
//! ten seconds later ([`crate::process::Started::hold_to`]). The job
//! failed, named with its deadline, what that was drawn from, how long it
//! ran and its log ([`Overrun`]), and the run ends the rest as on any
//! failure. A deadline is part of what a running job is, in the run's
//! own state of each: none runs without one.
//!
//! What each job does, when it starts and ends, what it holds and how it
//! comes out is written as it happens to the run's directory,
//! `target/ci/<run>/`: `events.jsonl`, a line of JSON each, the plan as
//! `--plan` says it, and each job's log, whole; the last [`KEPT_RUNS`]
//! runs' directories are kept, the older removed as a run starts
//! ([`pruned`]). A job that failed is started again alone by `cargo xtask ci
//! <stage>`.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime};

use atomos_output::{Ended, Output};

use crate::allotment::{Allotment, Bank, Tokens};
use crate::deadline::Deadline;
use crate::plan::{Job, Plan, Work};
use crate::process::{Exit, Program, Started};

/// How often the run looks at its jobs.
pub const LOOK: Duration = Duration::from_millis(25);

/// How long a job asked to end has before its group is ended: a second,
/// within the two `vm-gate.sh` gives the whole run between its `SIGTERM`
/// and its `SIGKILL`, which reaches the driver's group and not the jobs'.
pub const ENDING: Duration = Duration::from_secs(1);

/// How many runs' directories are kept: each is the run's plan, events and
/// logs, 16 to 60 KiB on build5 for the commit and feature tiers
/// (2026-12-21), so that fifty -- a few days' runs on one worktree -- are
/// 3 MiB at most beside the gigabytes of the target directory they sit in.
pub const KEPT_RUNS: usize = 50;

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
    /// What a run of a part of the effect stage is, which its events open
    /// with ([`crate::partition`]): none for any other run.
    pub opening: Option<&'a crate::partition::Opening>,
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
    began: Instant,
    at: SystemTime,
    deadline: Deadline,
}

/// The state of one job of the run.
struct Slot {
    log: PathBuf,
    skips: PathBuf,
    /// Where a stage of the shell script writes the divisions of its part
    /// ([`crate::partition::DIVISION`]).
    division: PathBuf,
    running: Option<Supervised>,
    done: Option<Done>,
    relayed: u64,
}

/// A slot for each job of `plan`, none of them started: its log and its
/// skips under `directory`, named after the job.
fn slots(plan: &Plan, directory: &Path) -> Vec<Slot> {
    plan.jobs
        .iter()
        .map(|job| Slot {
            log: directory.join(format!("{}.log", job.id().replace('/', "-"))),
            skips: directory.join(format!("{}.skips", job.id().replace('/', "-"))),
            division: directory.join(format!("{}.division", job.id().replace('/', "-"))),
            running: None,
            done: None,
            relayed: 0,
        })
        .collect()
}

/// Every job of `plan` run as `setting` says: what each did, in the order
/// of the plan.
///
/// # Errors
///
/// What the file system or the kernel answered where the run could not
/// write its directory, start a job or wait for one.
pub fn execute(plan: &Plan, setting: &Setting<'_>) -> Result<Vec<Done>, std::io::Error> {
    std::fs::create_dir_all(setting.directory)?;
    std::fs::write(setting.directory.join("plan.txt"), plan.said())?;
    let mut events = File::create(setting.directory.join("events.jsonl"))?;
    if let Some(opening) = setting.opening {
        opened(&mut events, opening)?;
    }
    let route = setting.output.route(if plan.whole {
        format!("The {} tier", plan.tier.word())
    } else {
        "The stages named".to_owned()
    });
    let steps: Vec<usize> = plan.jobs.iter().map(|job| route.add(job.id())).collect();
    route.plan();
    let mut slots = slots(plan, setting.directory);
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
            let Some(done) = ended(&job.work, slot)? else {
                continue;
            };
            allotment.give(&job.need);
            let failed = done.outcome.failure().is_some();
            divided(&mut events, job, &slot.division)?;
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
                if slot.running.is_some() || slot.done.is_some() || !allotment.fits(&job.need) {
                    continue;
                }
                // The first that fits waits for its token; none after it
                // takes one first.
                let Some(tokens) = bank.take(1)? else {
                    break;
                };
                let deadline = (setting.deadline)(job);
                let started = start(job, slot, setting)?;
                allotment.take(&job.need);
                route.begin(steps[index]);
                event(&mut events, job, "started", None, Some(&deadline))?;
                slot.running = Some(Supervised {
                    started,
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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the jobs' ends, the jobserver's tokens and the logs' growth; the \
                      events would be SIGCHLD from a signal descriptor, the tokens' channel and an \
                      inotify watch on the logs"
        )]
        std::thread::sleep(LOOK);
    }
    if setting.opening.is_some() {
        closed(&mut events, setting.root)?;
    }
    relay(&mut slots, head, setting.output, true)?;
    Ok(slots
        .into_iter()
        .map(|slot| {
            slot.done.unwrap_or(Done {
                outcome: Outcome::NotRun,
                ran: None,
                processor: None,
            })
        })
        .collect())
}

/// Each running job held to its deadline, and asked to end where the run
/// is `ending`.
fn supervised(slots: &mut [Slot], ending: bool) -> Result<(), std::io::Error> {
    for slot in slots {
        if let Some(Supervised {
            started, deadline, ..
        }) = &mut slot.running
        {
            started.hold_to(deadline.within)?;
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
/// what it skipped, as a stage of the shell script is.
fn start(job: &Job, slot: &Slot, setting: &Setting<'_>) -> Result<Started, std::io::Error> {
    let log = File::create(&slot.log)?;
    let program = match &job.work {
        Work::Legacy { arguments } => Program::new("bash")
            .arg(setting.root.join("ci/legacy.sh"))
            .arg(job.stage.word())
            .args(arguments)
            .env("ATOMOS_CI_SKIPS", &slot.skips)
            .env(crate::partition::DIVISION, &slot.division)
            // The cores the allotment granted it, which a stage whose
            // checks run side by side runs them on (decision 0144).
            .env("ATOMOS_CI_JOB_CORES", job.need.cores.to_string()),
        Work::Cargo { arguments } => Program::cargo().args(arguments),
        // rustfmt, as cargo runs it over the workspace.
        Work::Format => Program::cargo().args(["fmt", "--all", "--", "--check"]),
        own => Program::new(setting.driver)
            .arg(crate::task::JOB)
            .arg(job.id())
            .args(own.handed())
            .env("ATOMOS_CI_SKIPS", &slot.skips),
    };
    setting
        .environment
        .iter()
        .fold(
            program.current_dir(setting.root),
            |program, (name, value)| program.env(name, value),
        )
        .start(&log, Some(setting.jobserver))
        .map_err(std::io::Error::other)
}

/// How the job of `slot`, doing `work`, ended, where it has since the
/// last look.
fn ended(work: &Work, slot: &mut Slot) -> Result<Option<Done>, std::io::Error> {
    let finished = match &mut slot.running {
        None => false,
        Some(Supervised { started, .. }) => started.ended()?,
    };
    let Some(Supervised {
        mut started,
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
    // What it started may outlive it in its group: ended too, while it is
    // unreaped and its ID is its group's alone.
    started.kill();
    let asked = started.asked();
    let exit = started.waited()?;
    let outcome = if started.overran() {
        Outcome::Overran(Overrun {
            deadline,
            ran,
            log: slot.log.clone(),
        })
    } else {
        // A stage of the shell script and the driver's own work say what
        // they skipped; cargo knows no skip.
        let skips =
            (work.is_own() || matches!(work, Work::Legacy { .. })).then_some(slot.skips.as_path());
        reasoned(outcome_of(exit, skips, asked), work, &slot.log)
    };
    Ok(Some(Done {
        outcome,
        ran: Some((at, ran)),
        processor: started.processor(),
    }))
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
/// by when it started; anything else there is left alone. The directories
/// removed.
///
/// # Errors
///
/// What the file system answered, but a directory that is gone already.
pub fn pruned(runs: &Path, keep: usize) -> Result<Vec<PathBuf>, std::io::Error> {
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
    for (_, directory) in named.into_iter().take(past) {
        match std::fs::remove_dir_all(&directory) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => removed.push(directory),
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
    processor: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deadline: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
    /// What a job that ended with its skips skipped, each said.
    #[serde(skip_serializing_if = "Option::is_none")]
    skips: Option<&'a [String]>,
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
        processor: done
            .and_then(|done| done.processor)
            .map(|spent| spent.as_secs_f64()),
        deadline: deadline.map(|deadline| deadline.within.as_secs_f64()),
        why,
        skips: match done.map(|done| &done.outcome) {
            Some(Outcome::Skipped(skips)) => Some(skips.as_slice()),
            _ => None,
        },
    })
    .map_err(std::io::Error::other)?;
    writeln!(events, "{line}")
}

/// The line a run of a part opens its events with:
/// `{"event":"part", ...}` and what the run is.
fn opened(events: &mut File, opening: &crate::partition::Opening) -> Result<(), std::io::Error> {
    /// The opening as a line of the events.
    #[derive(serde::Serialize)]
    struct Opened<'a> {
        event: &'static str,
        #[serde(flatten)]
        opening: &'a crate::partition::Opening,
    }
    let line = serde_json::to_string(&Opened {
        event: "part",
        opening,
    })
    .map_err(std::io::Error::other)?;
    writeln!(events, "{line}")
}

/// The line a run of a part closes its events with, once every job ended:
/// `{"event":"closed", "index":..., "staged":...}`, the index of the tree at
/// `root` read again and whether the working tree is still that index --
/// or why it could not be read. The verdict holds it to the opening's: a
/// tree staged anew while the part ran is no tree the part built whole.
fn closed(events: &mut File, root: &Path) -> Result<(), std::io::Error> {
    /// The closing line.
    #[derive(serde::Serialize)]
    struct Closed {
        event: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        staged: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        why: Option<String>,
    }
    let read = crate::partition::index_of(root);
    let line = serde_json::to_string(&Closed {
        event: "closed",
        index: read.as_ref().ok().map(|(index, _)| index.clone()),
        staged: read.as_ref().ok().map(|(_, staged)| *staged),
        why: read.as_ref().err().map(|error| atomos_error::said(error)),
    })
    .map_err(std::io::Error::other)?;
    writeln!(events, "{line}")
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
        let mut line = match serde_json::from_str(text) {
            Ok(serde_json::Value::Object(fields))
                if fields
                    .get("event")
                    .is_some_and(|event| event == "divided" || event == "ran") =>
            {
                fields
            }
            _ => {
                let mut fields = serde_json::Map::new();
                fields.insert("event".to_owned(), "divided".into());
                fields.insert("text".to_owned(), text.into());
                fields
            }
        };
        line.insert("job".to_owned(), job.id().into());
        writeln!(events, "{}", serde_json::Value::Object(line))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::AtomicI32;
    use std::time::{Duration, Instant, SystemTime};

    use atomos_conformance::Set;
    use atomos_output::Output;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Done, Outcome, Overrun, Setting, Slot, Supervised, closed, divided, ended, event,
        outcome_of, pruned, relay,
    };
    use crate::allotment::Tokens;
    use crate::deadline::{Basis, Deadline};
    use crate::model::Stage;
    use crate::plan::{Job, Need, Work};
    use crate::process::{Exit, Program};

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
            }),
            done: None,
            relayed: 0,
        };
        let bound = Instant::now() + Timeout::Build.duration();
        let done = loop {
            if let Some(done) = ended(&Work::Rules(Set::Lint), &mut slot).expect("looked") {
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
                opening: None,
            }
        );
        assert!(
            said.starts_with("Setting { root: \"/repository\""),
            "{said}"
        );
        assert!(
            said.ends_with("keep_going: true, opening: None, .. }"),
            "{said}"
        );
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
                tests: true,
                build: None,
            },
            why: String::new(),
        }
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
        };
        let passed = Done {
            outcome: Outcome::Passed,
            ran: None,
            processor: None,
        };
        event(&mut events, &job, "ended", Some(&skipped), None).expect("written");
        event(&mut events, &job, "ended", Some(&passed), None).expect("written");
        let written = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<serde_json::Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).expect("a line of JSON"))
            .collect();
        assert_eq!(lines[0]["outcome"], "skipped");
        assert_eq!(lines[0]["skips"], serde_json::json!(["no vale", "no dot"]));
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
        let lines: Vec<serde_json::Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).expect("a line of JSON"))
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
        let lines: Vec<serde_json::Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).expect("a line of JSON"))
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
        assert_eq!(lines[0]["parts"], serde_json::json!([["a"]]));
        assert_eq!(lines[1]["ran"], serde_json::json!(["a"]));
        assert_eq!(lines[2]["text"], "{\"target\":\"t/q\"}");
        assert_eq!(lines[3]["text"], "garbled");
    }

    // Requirement: M0.306, a part's run closes its events with its tree read
    // again, or why it could not be. Technique: error guessing, a tree that
    // is gone. Oracle: the closing line's fields.
    #[test]
    fn a_part_s_close_says_why_its_tree_could_not_be_read_again() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("events.jsonl");
        let mut events = std::fs::File::create(&path).expect("created");
        // A tree that is not there: no repository, wherever the test's
        // directory lies.
        closed(&mut events, &directory.path().join("gone")).expect("said");
        let written = std::fs::read_to_string(&path).expect("read");
        let line: serde_json::Value = serde_json::from_str(written.trim()).expect("JSON");
        assert_eq!(line["event"], "closed");
        assert!(line.get("index").is_none(), "{written}");
        assert!(line.get("staged").is_none(), "{written}");
        assert!(
            line["why"].as_str().is_some_and(|why| !why.is_empty()),
            "{written}"
        );
    }

    /// The slot of a job that ended, its log `log`.
    fn finished(log: &Path) -> Slot {
        Slot {
            log: log.to_owned(),
            skips: log.with_extension("skips"),
            division: log.with_extension("division"),
            running: None,
            done: Some(Done {
                outcome: Outcome::Failed("it ended with status 1".to_owned()),
                ran: None,
                processor: None,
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
            pruned(&runs, 2).expect("nothing to prune"),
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
        let removed = pruned(&runs, 2).expect("pruned");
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
            pruned(&runs, 2).expect("pruned again"),
            Vec::<std::path::PathBuf>::new()
        );
        // A directory that cannot be read is said.
        assert!(pruned(&runs.join("1-1"), 2).is_err());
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
        let refused = pruned(&runs, 1);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("set");
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
        assert!(runs.join("1797900000-1").is_dir(), "the newest is kept");
    }
}
