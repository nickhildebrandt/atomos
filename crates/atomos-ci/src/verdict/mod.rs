// SPDX-License-Identifier: Apache-2.0

//! Each test of a test job judged as the job ended (decision 0259 §9,
//! Q-643; CONTRIBUTING §7a rule 15): every test its log names read, and
//! every test that failed run again, alone, [`REPETITIONS`] times in all,
//! under the start cargo gave its program, as the test programs' runner
//! recorded it ([`Recorded`]) -- which classifies the failure and changes
//! nothing else: failing each time it is **broken**, failing only sometimes
//! it is **flaky**, a program that failed without naming a test that failed
//! in it is **unnamed** (a class of its own, never foreign), and a flaky
//! test that `ci/quarantine.tsv` holds in force, for the cause it failed
//! of, is **quarantined**. A test broken or flaky so is run again on the
//! base's own build ([`base`]): where the base fails it of the same cause,
//! and that failure accounts for the change's, it is **foreign** -- the
//! base's red, said and counted with the evidence, the job failed all the
//! same. A repetition never turns a red green: a job whose every failure
//! is a quarantined test's ends [`crate::run::Outcome::Quarantined`], and
//! the run exits 2, never 0; any other failure leaves it failed. The judging is a program of the driver's
//! own, as every job is ([`program`]). It keeps no record of each test: the
//! record of a test run, with the conditions each ran under, is
//! 02-testrecord's one record (archreview-r48 R48-6).
//!
//! The quarantine's own rows are read by the one reader of
//! `atomos-conformance` ([`atomos_conformance::quarantine`]), which the
//! rules C-QUARANTINE-1 and C-QUARANTINE-2 hold: proven, owned, seven days
//! at most, never a test of security.

pub mod base;
pub mod log;
pub mod program;
pub mod rerun;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use atomos_conformance::Day;
use atomos_conformance::lists::identity::{Target, TestIdentity};
use atomos_conformance::quarantine::{self, Admitted, Entry, Standing};

use self::log::{Came, Read};
use crate::process::Program;
use crate::programs::recorded::Recorded;
use crate::run::Outcome;

/// How many times a failed test runs in a gate, its own run in the stage
/// among them (0259 §9: "several times, every outcome counted").
pub const REPETITIONS: u32 = 5;

/// How many failed tests of one job are run again: beyond them a job's
/// failures are many, and the first are what is read.
pub const REPEATED_AT_MOST: usize = 8;

/// How long one repetition of one test may take: a test of the stages
/// judged takes seconds, and the repetitions count to the job's deadline.
pub const REPETITION_WITHIN: Duration = Duration::from_mins(5);

/// The share of a job's deadline its tests' judging may take, counted from
/// its program's end: a quarter. Where it is spent, a test not yet run
/// again stays unrepeated and one run again stops with the runs it has, so
/// that the judging never holds the run's end -- a failure's cancel of the
/// rest -- past it.
pub const JUDGING_SHARE: u32 = 4;

/// The directory of a run where `ci/legacy.sh` keeps each test program's
/// start, as the test programs' runner recorded it
/// ([`crate::programs::recorded`]): a file of JSON lines a batch of steps.
pub const STARTS: &str = "programs";

/// The program started to run the test `name` alone: its arguments but
/// any filter of names, and the name, exactly; its environment and
/// directory as cargo gave them, an instrumented program's profiles
/// written into `profiles`, never beside the stage's own.
#[must_use]
pub fn alone(start: &Recorded, name: &str, profiles: &Path) -> Program {
    let mut arguments = Vec::new();
    let mut taken = start.arguments.iter();
    while let Some(argument) = taken.next() {
        if VALUED.contains(&argument.as_str()) {
            let value = taken.next();
            // Its format is libtest's own, which says each test's end.
            if argument != "--format" {
                arguments.push(argument.clone());
                arguments.extend(value.cloned());
            }
        } else if argument.starts_with('-') && !CHOOSING.contains(&argument.as_str()) {
            arguments.push(argument.clone());
        }
    }
    // The one test, whether the step ran the ignored or the others.
    arguments.extend([
        name.to_owned(),
        "--exact".to_owned(),
        "--include-ignored".to_owned(),
    ]);
    started(start, arguments, profiles)
}

/// The program started as its stage started it: its arguments whole,
/// every test it ran then run again beside the one asked about.
#[must_use]
pub fn whole(start: &Recorded, profiles: &Path) -> Program {
    started(start, start.arguments.clone(), profiles)
}

/// The program started to list its tests as libtest lists them,
/// `--list --format terse`, as cargo started it otherwise.
#[must_use]
pub fn listing(start: &Recorded, profiles: &Path) -> Program {
    started(
        start,
        ["--list", "--format", "terse"].map(str::to_owned).to_vec(),
        profiles,
    )
}

/// The program with `arguments`, its environment and directory as
/// cargo gave them, an instrumented program's profiles written into
/// `profiles`.
fn started(start: &Recorded, arguments: Vec<String>, profiles: &Path) -> Program {
    let program = start
        .environment
        .iter()
        .fold(Program::new(&start.program), |program, (key, value)| {
            program.env(key, value)
        })
        .args(arguments)
        .current_dir(&start.directory);
    program.env("LLVM_PROFILE_FILE", profiles.join("repeated-%p-%m.profraw"))
}

/// The tests a program's `--list --format terse` said in `output`: each
/// line `<name>: test`.
#[must_use]
pub fn listed_in(output: &str) -> BTreeSet<String> {
    output
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_owned)
        .collect()
}

/// libtest's options that choose which tests run: replaced by the one test.
/// And those that say less than each test's end, which the repetition
/// is read by.
const CHOOSING: &[&str] = &["--exact", "--ignored", "--include-ignored", "--quiet", "-q"];

/// libtest's options that take a value as the next argument.
const VALUED: &[&str] = &[
    "--skip",
    "--test-threads",
    "--logfile",
    "--format",
    "--color",
    "--shuffle-seed",
    "-Z",
];

/// Every program start kept in the run's directory `run`, by its file;
/// a line that does not read is passed over.
#[must_use]
pub fn starts(run: &Path) -> BTreeMap<String, Recorded> {
    let mut starts = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(run.join(STARTS)) else {
        return starts;
    };
    let mut files: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    files.sort();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for line in text.lines() {
            if let Ok(start) = atomos_json::from_str::<Recorded>(line) {
                starts.insert(start.program.clone(), start);
            }
        }
    }
    starts
}

/// What a failure was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// It failed every time it ran.
    Broken,
    /// It failed and it passed, on the same tree under the same
    /// conditions.
    Flaky,
    /// It is flaky, and `ci/quarantine.tsv` holds it in force for this
    /// cause.
    Quarantined,
    /// It could not be run again: no libtest name, no start recorded, or
    /// beyond [`REPEATED_AT_MOST`].
    Unrepeated,
    /// A program failed and named no test that failed in it.
    Unnamed,
    /// It is broken or flaky, and the base's own build fails it of the same
    /// cause, as [`base::of_the_base`] says: the base's red, said and
    /// counted, the job failed all the same.
    Foreign,
}

impl Class {
    /// The word it is said with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Broken => "broken",
            Self::Flaky => "flaky",
            Self::Quarantined => "quarantined",
            Self::Unrepeated => "unrepeated",
            Self::Unnamed => "unnamed",
            Self::Foreign => "foreign",
        }
    }
}

/// One test of a job, judged: what the judging reads and decides of it.
/// The record of a test run is 02-testrecord's one record (archreview-r48
/// R48-6): the judging writes none of its own.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    /// Its package, as cargo named it to the program the run recorded the
    /// start of; none where the run kept no start of it.
    pub krate: Option<String>,
    /// Its program's target, as cargo's artifact messages said it when
    /// the runner recorded the program; none where the run kept no start
    /// of it, or one without its target.
    pub target: Option<Target>,
    /// Its program's file, by which its start is found again.
    pub file: String,
    /// Its name; none for a program that failed unnamed.
    pub test: Option<String>,
    /// How it came out in the stage's own run: `passed`, `ignored` or
    /// `failed`.
    pub outcome: String,
    /// Its failure's cause in its normal form
    /// ([`atomos_conformance::quarantine::signature`]).
    pub signature: Option<String>,
    /// The cause of each of its runs that failed, the stage's first.
    pub causes: Vec<String>,
    /// What its failure was judged.
    pub class: Option<Class>,
    /// How many times it ran in all, and how many of them it failed.
    pub runs: u32,
    /// How many of its runs failed.
    pub failures: u32,
    /// The quarantine's row that holds it, where one does: the roadmap row
    /// that mends it and its last day.
    pub quarantine: Option<String>,
    /// How long its repetitions took, in seconds: the judging's cost.
    pub repeated_for: f64,
    /// What its red was judged by, where it was asked of the base: what
    /// the change reaches of its crate, and how it came out there.
    pub evidence: Option<String>,
    /// How long the base's evidence took, in seconds: the base laid out and
    /// built where it was first asked, and its runs there.
    pub based_for: f64,
}

impl Judged {
    /// The test `test` of `program`, whose start the run recorded as
    /// `start` -- none for a program that failed naming none -- as its
    /// first run came out, before any repetition.
    fn first(program: &log::Program, start: Option<&Recorded>, test: Option<&log::Ran>) -> Self {
        let failed = test.is_none_or(|test| matches!(test.came, Came::Failed { .. }));
        Self {
            krate: start.and_then(Recorded::package).map(str::to_owned),
            target: start.and_then(|start| start.target.clone()),
            file: program.path.clone(),
            test: test.map(|test| test.name.clone()),
            outcome: match test.map(|test| &test.came) {
                Some(Came::Passed) => "passed",
                Some(Came::Ignored) => "ignored",
                Some(Came::Failed { .. }) | None => "failed",
            }
            .to_owned(),
            signature: None,
            causes: Vec::new(),
            class: None,
            runs: 1,
            failures: u32::from(failed),
            quarantine: None,
            repeated_for: 0.0,
            evidence: None,
            based_for: 0.0,
        }
    }

    /// Its program, by its target's name as the runner recorded it; by its
    /// file where the run kept no start of it.
    #[must_use]
    pub fn program(&self) -> String {
        self.target
            .as_ref()
            .map_or_else(|| self.file.clone(), |target| target.name.clone())
    }
}

/// What a test job's tests came to.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// Every test, judged.
    pub tests: Vec<Judged>,
    /// Whether the job failed by quarantined tests alone, or passed with
    /// a held test failing in its repetitions: then each, said.
    pub quarantined: Option<Vec<String>>,
    /// Whether the stage's log found something: a failed job is
    /// quarantined only where it did, a passed one only where it did not.
    pub found: bool,
    /// The failed tests that are the base's red ([`Class::Foreign`]), each
    /// said with its evidence and its two captures.
    pub foreign: Vec<String>,
    /// Each program the run never started -- ended first, at a red or
    /// past a bound, while it waited behind others -- by its names, its
    /// test none: none of its tests ran, so none passed or failed.
    pub not_started: Vec<program::Failed>,
    /// The failures' lines, as the log says them, of the programs the run
    /// did not start ([`Read::refused`]): a test's output, the reader's
    /// finding, said and never a red -- and, as a failure the judging cannot
    /// account for, keeping the job from its quarantine.
    pub refused: Vec<String>,
}

impl Verdict {
    /// The tests whose failure fails the job, by their names, in the order
    /// they were judged: each that failed in the stage's own run but one
    /// judged quarantined, which fails the job no more than a pass does,
    /// and each program that failed naming no test. A failure its program
    /// does not list is no test of the job's -- the output of a test's own
    /// child -- and is none of them (`judge`).
    #[must_use]
    pub fn failed(&self) -> Vec<program::Failed> {
        self.tests
            .iter()
            .filter(|test| test.outcome == "failed" && test.class != Some(Class::Quarantined))
            .map(|test| program::Failed {
                krate: test.krate.clone(),
                program: test.program(),
                test: test.test.clone(),
            })
            .collect()
    }
}

/// The day now, UTC.
#[must_use]
pub fn today() -> Day {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    Day::from_unix_days(i64::try_from(seconds / 86_400).unwrap_or(i64::MAX))
}

/// A test job's outcome, `ended` as its program ended, once its tests are
/// judged: failed by quarantined tests alone, its log having `found` them,
/// or passed -- whole, or but for an allowed skip -- its log having found
/// nothing, with a held test failing in its repetitions -- `quarantined`
/// each said -- it is [`Outcome::Quarantined`], each skip kept a skip
/// beside them; otherwise as it ended.
#[must_use]
pub fn outcome(ended: Outcome, found: bool, quarantined: Option<Vec<String>>) -> Outcome {
    match (ended, quarantined) {
        (Outcome::Failed(_), Some(tests)) if found => Outcome::Quarantined {
            tests,
            skips: Vec::new(),
        },
        (Outcome::Passed, Some(tests)) if !found => Outcome::Quarantined {
            tests,
            skips: Vec::new(),
        },
        // A job that passed but for an allowed skip: its test in quarantine
        // said and counted apart, each skip still a skip beside it.
        (Outcome::Skipped(skips), Some(tests)) if !found => Outcome::Quarantined { tests, skips },
        (ended, _) => ended,
    }
}

/// What a job's tests are judged with.
#[derive(Debug)]
pub struct Judging<'a> {
    /// The job's log, whole.
    pub log: &'a Path,
    /// The run's directory.
    pub run: &'a Path,
    /// The repository's root, whose `ci/quarantine.tsv` is read.
    pub root: &'a Path,
    /// The day of the run, UTC.
    pub today: Day,
    /// What asks the repetitions to end.
    pub stop: Arc<AtomicBool>,
    /// When the judging's share of the job's deadline ([`JUDGING_SHARE`])
    /// is spent: no repetition runs past it.
    pub until: Instant,
    /// The quarantine's rows the run honours: those its base holds as the
    /// change does ([`honoured`]), so that no change quarantines its own
    /// reds, whose proof ran on a commit of the base's history -- a tree
    /// without the change -- and that the security rule admits
    /// ([`quarantine::admit`]; decision 0358).
    pub entries: Vec<Admitted>,
    /// The job, by its id: the base's place is its own.
    pub job: &'a str,
    /// The base's commit, which a failed test is run again on; none where
    /// the run's base names no commit.
    pub base: Option<String>,
}

/// The quarantine's flaky rows of `tree`, the change's list, that `base`,
/// the base's, holds alike: a row the change adds or alters is judged by
/// the rules (C-QUARANTINE-1, C-QUARANTINE-2) and honoured once it is on
/// the base. A landed row is never honoured: its red fails every run it
/// fails (decision 0438).
#[must_use]
pub fn honoured(tree: Option<&str>, base: Option<&str>) -> Vec<Entry> {
    let read = |text: Option<&str>| {
        text.and_then(|text| quarantine::read(text).ok())
            .map_or_default(|listed| listed.flaky)
    };
    let before = read(base);
    read(tree)
        .into_iter()
        .filter(|entry| {
            before.iter().any(|was| {
                Entry {
                    line: entry.line,
                    ..was.clone()
                } == *entry
            })
        })
        .collect()
}

/// The run a coverage stage's log names as kept whole:
/// `target/coverage-failed-<stamp>.log`, below `root`.
#[must_use]
pub fn kept_whole(log: &str, root: &Path) -> Option<PathBuf> {
    log.lines().rev().find_map(|line| {
        let at = line.find("target/coverage-failed-")?;
        let rest = &line[at..];
        let end = rest.find(".log")? + ".log".len();
        Some(root.join(&rest[..end]))
    })
}

/// The job's tests judged, as [`Judging`] says: its failed tests run
/// again, each alone, as the module says.
#[must_use]
pub fn judged(judging: &Judging<'_>) -> Verdict {
    let said = std::fs::read_to_string(judging.log).unwrap_or_default();
    let starts = starts(judging.run);
    let stage = read_against(&said, &starts);
    let whole = kept_whole(&said, judging.root).and_then(|path| std::fs::read_to_string(path).ok());
    let read = read_against(whole.as_deref().unwrap_or(&said), &starts);
    let profiles = judging.run.join("repeated");
    let repeated = |start: &Recorded, name: &str| -> Vec<Option<String>> {
        let _ = std::fs::create_dir_all(&profiles);
        let mut again = Vec::new();
        for _ in 1..REPETITIONS {
            let left = judging.until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let said = alone(start, name, &profiles)
                .until(Arc::clone(&judging.stop))
                .output(REPETITION_WITHIN.min(left));
            let text = said.as_ref().map_or_else(
                |_| String::new(),
                |said| String::from_utf8_lossy(&said.output).into_owned(),
            );
            again.push(repetition(
                &text,
                name,
                said.is_ok_and(|said| said.exit.success()),
            ));
        }
        again
    };
    let base = judging.base.clone().map(|commit| {
        base::Base::of(base::Request {
            root: judging.root,
            commit,
            job: judging.job,
            run: judging.run,
            stop: Arc::clone(&judging.stop),
            until: judging.until,
        })
    });
    let evidence = |start: &Recorded, name: &str, causes: &[String]| {
        base.as_ref().map(|base| base.evidence(start, name, causes))
    };
    let listed = |start: &Recorded| -> Option<BTreeSet<String>> {
        let _ = std::fs::create_dir_all(&profiles);
        listing(start, &profiles)
            .until(Arc::clone(&judging.stop))
            .output(REPETITION_WITHIN)
            .ok()
            .filter(|said| said.exit.success())
            .map(|said| listed_in(&String::from_utf8_lossy(&said.output)))
    };
    judge(
        &Said::of(&read, &stage),
        judging,
        &judging.entries,
        &starts,
        &Asking {
            repeated: &repeated,
            listed: &listed,
            evidence: &evidence,
        },
    )
}

/// A job's log `text` read against the programs the run started, `starts`
/// ([`log::read_started`]): a program the run did not start -- a
/// fixture's, a cargo a test ran, under a directory of its own -- is no
/// program of the job's, and its failure is refused, none of the job's
/// failed programs. Where the run recorded no start, or none of the
/// programs the log's headings name -- the job's recordings were not kept,
/// as where its stage was ended before it kept them -- every program the
/// log names is taken as the run's ([`log::read`]): nothing is known to
/// refuse one by.
#[must_use]
fn read_against(text: &str, starts: &BTreeMap<String, Recorded>) -> Read {
    let mut headed = log::headed(text).peekable();
    let unrecorded = headed.peek().is_some() && !headed.any(|program| starts.contains_key(program));
    if starts.is_empty() || unrecorded {
        return log::read(text);
    }
    let started: BTreeSet<String> = starts.keys().cloned().collect();
    log::read_started(text, &started)
}

/// How one repetition of the test `name` came out, from what its program
/// said in `output` and whether it `ended_well`: none where it passed --
/// its program ended well and libtest said the test passed, so that a
/// filter that ran nothing is no pass -- or the cause it failed of.
#[must_use]
pub fn repetition(output: &str, name: &str, ended_well: bool) -> Option<String> {
    let passed = output
        .lines()
        .any(|line| line == format!("test {name} ... ok"));
    if ended_well && passed {
        return None;
    }
    let cause = log::read(&format!("     Running -\n{output}"))
        .tests
        .into_iter()
        .find_map(|test| match test.came {
            Came::Failed { site, message } if test.name == name => Some(quarantine::signature(
                site.as_deref().unwrap_or("-"),
                message.as_deref().unwrap_or("-"),
            )),
            _ => None,
        });
    Some(cause.unwrap_or_else(|| quarantine::signature("-", "-")))
}

/// What a job's log says, as it is judged: its tests, and whether its
/// every finding is one of failed tests.
struct Said<'a> {
    read: &'a Read,
    /// Whether the stage found nothing but failed tests, or nothing.
    tests_alone: bool,
    /// Whether the stage found something.
    found: bool,
}

impl<'a> Said<'a> {
    /// The log `read` and the `stage`'s own log read, as they are judged:
    /// the stage found failed tests alone where it found something, each
    /// finding one of failed tests, as many as it counted; where it found
    /// nothing, it counted none and no test failed; and no program of it
    /// ran past its deadline or was not started.
    fn of(read: &'a Read, stage: &Read) -> Self {
        let found = !stage.findings.is_empty();
        let counted = if found {
            stage.findings.iter().all(|tests| *tests) && stage.counted == Some(stage.findings.len())
        } else {
            stage.counted.is_none_or(|counted| counted == 0)
                && read.failed.is_empty()
                && !read
                    .tests
                    .iter()
                    .any(|test| matches!(test.came, Came::Failed { .. }))
        };
        Self {
            read,
            tests_alone: !stage.cut_short && !read.cut_short && counted,
            found,
        }
    }
}

/// What asks the base of a failed test, by its start, its name and the
/// causes it failed of: none where the run has no base.
type Evidencing<'a> = dyn Fn(&Recorded, &str, &[String]) -> Option<base::Evidence> + 'a;

/// What a judging asks a program it has the start of.
struct Asking<'a> {
    /// How each of a test's repetitions beyond its first run came out:
    /// none where it passed, or the cause it failed of.
    repeated: &'a dyn Fn(&Recorded, &str) -> Vec<Option<String>>,
    /// The tests the program lists, where it could say them.
    listed: &'a dyn Fn(&Recorded) -> Option<BTreeSet<String>>,
    /// What a test that failed of a cause is judged by on the base, where
    /// the run has one ([`base::Base::evidence`]).
    evidence: &'a Evidencing<'a>,
}

/// Whether the quarantine's row `entry` holds the test `identity` on
/// `today`: it names the test by the lists' one identity, and it is in
/// force. The one rule of which test a row holds, the flakes stage's
/// ([`crate::flakes::held`]) as every gate's.
#[must_use]
pub fn holds(entry: &Entry, identity: &TestIdentity, today: Day) -> bool {
    entry.test == *identity && quarantine::standing(entry, today, 0) == Standing::Quarantined
}

/// Whether a failure's `cause`, its signature, is the cause the
/// quarantine's row `entry` holds, its line aside
/// ([`quarantine::unlined`]): a test is held only for its row's cause.
#[must_use]
pub fn of_its_cause(entry: &Entry, cause: &str) -> bool {
    quarantine::unlined(cause) == quarantine::unlined(&entry.signature)
}

/// What a run says of a quarantined test `entry` holds, its runs as
/// `judged`: named, never counted silently green (decision 0358).
fn named(entry: &Entry, judged: &Judged) -> String {
    format!(
        "{}: failed {} of {} runs; in quarantine until {}, mended by {} ({})",
        entry.test, judged.failures, judged.runs, entry.debt.until, entry.debt.row, entry.owner
    )
}

/// The tests `said` judged: `entries` the quarantine's rows, `starts` each
/// program's start by its file, `asking` its programs. A failure a program
/// does not list is no test of its own -- the output of a test's own
/// child, a cargo it ran, printed beside it -- and is passed over.
fn judge(
    said: &Said<'_>,
    judging: &Judging<'_>,
    entries: &[Admitted],
    starts: &BTreeMap<String, Recorded>,
    asking: &Asking<'_>,
) -> Verdict {
    let read = said.read;
    let mut tests = Vec::new();
    let mut quarantined = Vec::new();
    // A refused failure is none of the job's tests', and it is accounted
    // for by none: the job is not quarantined beside it.
    let mut other = !said.tests_alone || !read.unnamed().is_empty() || !read.refused.is_empty();
    let mut repetitions = 0;
    let mut listings: BTreeMap<&str, Option<BTreeSet<String>>> = BTreeMap::new();
    for test in &read.tests {
        let program = &read.programs[test.program];
        let start = starts.get(&program.path);
        if let Some(start) =
            start.filter(|_| test.libtest && matches!(test.came, Came::Failed { .. }))
            && listings
                .entry(program.path.as_str())
                .or_insert_with(|| (asking.listed)(start))
                .as_ref()
                .is_some_and(|names| !names.contains(&test.name))
        {
            continue;
        }
        // The test by the lists' one identity, read from its program's
        // start as the runner recorded it from cargo.
        let identity = start.and_then(|start| start.identity(&test.name));
        let holds = |entry: &&Entry| {
            identity
                .as_ref()
                .is_some_and(|identity| holds(entry, identity, judging.today))
        };
        let mut judged = Judged::first(program, start, Some(test));
        let signature = match &test.came {
            Came::Failed { site, message } => Some(quarantine::signature(
                site.as_deref().unwrap_or("-"),
                message.as_deref().unwrap_or("-"),
            )),
            Came::Passed | Came::Ignored => None,
        };
        // The entry that holds it: for a failure, for the cause it failed
        // of, its line aside ([`quarantine::unlined`]); a test that passed
        // is held by its entry whatever its cause.
        let holding = entries
            .iter()
            .map(Admitted::entry)
            .filter(holds)
            .find(|entry| {
                signature
                    .as_ref()
                    .is_none_or(|signature| of_its_cause(entry, signature))
            });
        let failed = signature.is_some();
        let repeat = test.libtest
            && match (failed, test.came == Came::Passed) {
                (true, _) => repetitions < REPEATED_AT_MOST,
                (false, passed) => passed && holding.is_some(),
            };
        // Every cause it failed of: the stage's run's, and each
        // repetition's.
        let mut causes: Vec<String> = signature.iter().cloned().collect();
        if let Some(start) = start.filter(|_| repeat) {
            repetitions += usize::from(failed);
            let began = Instant::now();
            let again = (asking.repeated)(start, &test.name);
            judged.repeated_for = began.elapsed().as_secs_f64();
            judged.runs = 1 + u32::try_from(again.len()).unwrap_or(u32::MAX);
            causes.extend(again.into_iter().flatten());
            judged.failures = u32::try_from(causes.len()).unwrap_or(u32::MAX);
        }
        // Held only where it failed of the row's cause alone.
        let holding = holding.filter(|entry| causes.iter().all(|cause| of_its_cause(entry, cause)));
        let flaky = judged.failures > 0 && judged.failures < judged.runs;
        let class = match (failed, judged.runs > 1, flaky, holding) {
            (_, true, true, Some(entry)) => {
                quarantined.push(named(entry, &judged));
                judged.quarantine = Some(format!("{} until {}", entry.debt.row, entry.debt.until));
                Some(Class::Quarantined)
            }
            (false, _, _, _) => None,
            (true, false, _, _) => Some(Class::Unrepeated),
            (true, true, true, None) => Some(Class::Flaky),
            (true, true, false, _) => Some(Class::Broken),
        };
        if failed && class != Some(Class::Quarantined) {
            other = true;
        }
        judged.signature = signature;
        judged.causes = causes;
        judged.class = class;
        tests.push(judged);
    }
    let foreign = based(&mut tests, judging, starts, asking);
    for (program, _) in read.unnamed() {
        let program = &read.programs[program];
        let mut judged = Judged::first(program, starts.get(&program.path), None);
        judged.class = Some(Class::Unnamed);
        tests.push(judged);
    }
    Verdict {
        tests,
        quarantined: (!quarantined.is_empty() && !other).then_some(quarantined),
        found: said.found,
        foreign,
        not_started: not_started(read, starts),
        refused: read.refused.clone(),
    }
}

/// Each program `read` says the run never started, by its names as its
/// start of `starts` gives them, its test none.
fn not_started(read: &Read, starts: &BTreeMap<String, Recorded>) -> Vec<program::Failed> {
    read.not_started
        .iter()
        .map(|&at| {
            let program = &read.programs[at];
            let judged = Judged::first(program, starts.get(&program.path), None);
            program::Failed {
                program: judged.program(),
                krate: judged.krate,
                test: None,
            }
        })
        .collect()
}

/// Each broken or flaky test of `tests` judged on the base, as `asking`
/// asks it, by its start of `starts`: classed foreign where the evidence
/// makes its red the base's ([`base::Evidence::of_the_base`]), the
/// evidence said beside every one asked. What is said of each foreign red,
/// with the job's log and the base's capture.
fn based(
    tests: &mut [Judged],
    judging: &Judging<'_>,
    starts: &BTreeMap<String, Recorded>,
    asking: &Asking<'_>,
) -> Vec<String> {
    let mut foreign = Vec::new();
    for judged in tests
        .iter_mut()
        .filter(|judged| matches!(judged.class, Some(Class::Broken | Class::Flaky)))
    {
        let (Some(start), Some(name)) = (starts.get(&judged.file), judged.test.clone()) else {
            continue;
        };
        let began = Instant::now();
        let Some(evidence) = (asking.evidence)(start, &name, &judged.causes) else {
            continue;
        };
        judged.based_for = began.elapsed().as_secs_f64();
        if evidence.of_the_base(judged.runs, judged.failures) {
            judged.class = Some(Class::Foreign);
            foreign.push(format!(
                "{} {} {}: failed {} of {} runs here ({}); {}",
                judged.krate.as_deref().unwrap_or("-"),
                judged.program(),
                name,
                judged.failures,
                judged.runs,
                judging.log.display(),
                evidence.said()
            ));
        }
        judged.evidence = Some(evidence.said());
    }
    foreign
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    use atomos_conformance::lists::debt::Debt;
    use atomos_conformance::lists::identity::{Target, TestIdentity};
    use atomos_conformance::quarantine::{Admitted, Captured, Entry, admit, signature};
    use atomos_conformance::{Day, Tree};

    use super::{
        Asking, Class, Judged, Judging, REPEATED_AT_MOST, REPETITIONS, Recorded, Said, Verdict,
        alone, judge, kept_whole, listed_in, outcome, starts, whole,
    };
    use crate::run::Outcome;

    /// The program every case's tests run in.
    const PROGRAM: &str = "/w/debug/build/atomos-files/01/out/window-0123456789abcdef";

    /// The site and message every case's failure gives.
    const SITE: &str = "/w/crates/atomos-files/tests/window.rs:61:9";
    const MESSAGE: &str = "assertion failed: 3 windows";

    fn day(text: &str) -> Day {
        Day::written(text).expect("a day")
    }

    /// Verifies: REQ-CI-6128. Technique: equivalence partitioning, a class
    /// each. Oracle: the classes' names, each said by one word of its own.
    #[test]
    fn each_class_is_said_by_a_word_of_its_own() {
        let words: Vec<&str> = [
            Class::Broken,
            Class::Flaky,
            Class::Quarantined,
            Class::Unrepeated,
            Class::Unnamed,
            Class::Foreign,
        ]
        .map(Class::word)
        .to_vec();
        assert_eq!(
            words,
            [
                "broken",
                "flaky",
                "quarantined",
                "unrepeated",
                "unnamed",
                "foreign"
            ]
        );
    }

    /// The row of the quarantine that holds `test`, entered on the 23rd
    /// until the 30th, for the cases' cause.
    fn entry(test: &str) -> Entry {
        Entry {
            line: 3,
            test: TestIdentity {
                crate_name: "atomos-files".to_owned(),
                target: Target::of("test/window").expect("a target"),
                test: test.to_owned(),
            },
            signature: signature(SITE, MESSAGE),
            failed: 3,
            runs: 41,
            condition: "stage 2 coverage".to_owned(),
            captured: Captured {
                commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                failed: "a.log".to_owned(),
                passed: "b.log".to_owned(),
            },
            owner: "00-windowflakes".to_owned(),
            entered: day("2026-12-23"),
            debt: Debt {
                until: day("2026-12-30"),
                row: "M0.180".to_owned(),
                granted: None,
            },
        }
    }

    /// A step's log in which each of `failed` failed of the cases' cause,
    /// each of `passed` passed, ending with the stage's finding of them.
    fn log(failed: &[&str], passed: &[&str]) -> String {
        use std::fmt::Write as _;
        let mut text = format!("     Running {PROGRAM}\n");
        for name in passed {
            let _ = writeln!(text, "test {name} ... ok");
        }
        for name in failed {
            let _ = writeln!(
                text,
                "test {name} ... FAILED\n---- {name} stdout ----\nthread '{name}' (1) panicked at {SITE}:\n{MESSAGE}"
            );
        }
        if !failed.is_empty() {
            let _ = writeln!(
                text,
                "error: test failed: {PROGRAM} of atomos-files ended with status 101\n  FAIL  affected failed\n  1 finding(s) in stage affected"
            );
        }
        text
    }

    fn judging<'a>(root: &'a Path, today: &str) -> Judging<'a> {
        Judging {
            log: root,
            run: root,
            root,
            today: day(today),
            stop: Arc::new(AtomicBool::new(false)),
            // The share a test's programs start and run through within.
            until: Instant::now() + atomos_testkit::timeout::Timeout::Start.duration(),
            entries: Vec::new(),
            job: "affected/legacy",
            base: None,
        }
    }

    fn started() -> BTreeMap<String, Recorded> {
        BTreeMap::from([(
            PROGRAM.to_owned(),
            Recorded {
                program: PROGRAM.to_owned(),
                arguments: Vec::new(),
                directory: "/w".to_owned(),
                environment: BTreeMap::from([
                    ("RUST_TEST_THREADS".to_owned(), "2".to_owned()),
                    ("CARGO_PKG_NAME".to_owned(), "atomos-files".to_owned()),
                ]),
                built: BTreeMap::new(),
                target: Target::of("test/window"),
            },
        )])
    }

    /// The files of a base whose window tests of the files' `tests` are
    /// each traced to a requirement outside security, which the
    /// specification holds: what a run reads to admit their rows.
    pub(super) fn traced(tests: &[&str]) -> Vec<(String, String)> {
        let functions: String = tests
            .iter()
            .map(|test| format!("/// Verifies: REQ-FILES-1.\n#[test]\nfn {test}() {{}}\n"))
            .collect::<Vec<_>>()
            .concat();
        vec![
            ("crates/atomos-files/tests/window.rs".to_owned(), functions),
            (
                "docs/specification/files.md".to_owned(),
                "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                 | --- | --- | --- | --- | --- | --- | --- |\n\
                 | REQ-FILES-1 | A window closes. | Case | in force | functional.correctness | major \
                 | test: partition |\n"
                    .to_owned(),
            ),
        ]
    }

    /// `entries` admitted as a run admits its rows: window tests of the
    /// files', traced to nothing of security.
    fn admitted(entries: &[Entry]) -> Vec<Admitted> {
        let mut base = Tree::new();
        let tests: Vec<&str> = entries
            .iter()
            .map(|entry| entry.test.test.as_str())
            .collect();
        for (path, text) in traced(&tests) {
            // A program of the files' of another kind, `bin/window`, its
            // tests traced alike: a row of it is admitted, and the judging
            // alone tells the two programs apart.
            if path.ends_with("/tests/window.rs") {
                base.insert("crates/atomos-files/src/bin/window.rs", text.clone());
            }
            base.insert(path, text);
        }
        entries
            .iter()
            .map(|entry| admit(&base, entry.clone()).expect("admitted"))
            .collect()
    }

    /// The log `text` judged on `today`, each repetition beyond the first
    /// failing `again` times of four, of the cases' cause.
    fn judged(text: &str, entries: &[Entry], today: &str, again: u32) -> Verdict {
        judged_of(text, entries, today, again, &started())
    }

    /// [`judged`], the programs' starts `starts`.
    fn judged_of(
        text: &str,
        entries: &[Entry],
        today: &str,
        again: u32,
        starts: &BTreeMap<String, Recorded>,
    ) -> Verdict {
        let read = super::log::read(text);
        judge(
            &Said::of(&read, &read),
            &judging(Path::new("/nowhere"), today),
            &admitted(entries),
            starts,
            &Asking {
                repeated: &|_, _| failing(again, &signature(SITE, MESSAGE)),
                listed: &|_| None,
                evidence: &|_, _, _| None,
            },
        )
    }

    /// Four repetitions, the first `again` failing of `cause`.
    fn failing(again: u32, cause: &str) -> Vec<Option<String>> {
        (0..REPETITIONS - 1)
            .map(|n| (n < again).then(|| cause.to_owned()))
            .collect()
    }

    fn classes(verdict: &Verdict) -> Vec<(Option<String>, Option<Class>, u32, u32)> {
        verdict
            .tests
            .iter()
            .map(|test| (test.test.clone(), test.class, test.failures, test.runs))
            .collect()
    }

    /// Verifies: REQ-CI-653. Technique: equivalence partitioning of a
    /// judged test -- passed, ignored, failed and broken, failed and flaky
    /// but held by no quarantine, failed and quarantined, failed
    /// unrepeated, failed and the base's red, a program failed naming no
    /// test.
    /// Oracle: the specification -- the tests whose failure fails the job
    /// are every failure but a quarantined one, a red of the base among
    /// them, in the order judged, each by its crate, program and name.
    #[test]
    fn the_tests_that_fail_a_job_are_its_failures_but_the_quarantined() {
        let judged = |test: Option<&str>, outcome: &str, class: Option<Class>| Judged {
            krate: Some("atomos-files".to_owned()),
            target: Target::of("test/window"),
            file: PROGRAM.to_owned(),
            test: test.map(str::to_owned),
            outcome: outcome.to_owned(),
            signature: None,
            causes: Vec::new(),
            class,
            runs: 1,
            failures: u32::from(outcome == "failed"),
            quarantine: None,
            repeated_for: 0.0,
            evidence: None,
            based_for: 0.0,
        };
        let verdict = Verdict {
            tests: vec![
                judged(Some("opens"), "passed", None),
                judged(Some("waits"), "ignored", None),
                judged(Some("closes"), "failed", Some(Class::Broken)),
                judged(Some("flickers"), "failed", Some(Class::Flaky)),
                judged(Some("shifts"), "failed", Some(Class::Quarantined)),
                judged(Some("resizes"), "failed", Some(Class::Unrepeated)),
                judged(Some("reddens"), "failed", Some(Class::Foreign)),
                judged(None, "failed", Some(Class::Unnamed)),
            ],
            quarantined: None,
            found: true,
            foreign: Vec::new(),
            not_started: Vec::new(),
            refused: Vec::new(),
        };
        let named: Vec<(Option<String>, String, Option<String>)> = verdict
            .failed()
            .into_iter()
            .map(|failed| (failed.krate, failed.program, failed.test))
            .collect();
        let named_as = |test: Option<&str>| {
            (
                Some("atomos-files".to_owned()),
                "window".to_owned(),
                test.map(str::to_owned),
            )
        };
        assert_eq!(
            named,
            [
                named_as(Some("closes")),
                named_as(Some("flickers")),
                named_as(Some("resizes")),
                named_as(Some("reddens")),
                named_as(None)
            ]
        );
    }

    /// Verifies: REQ-CI-603, REQ-CI-674. Technique: decision table over a
    /// failure -- held by the quarantine or not, by its identity or one of
    /// another kind of target, the same cause or another, in force or
    /// expired, failing some repetitions or all -- the oracle 0259 §9:
    /// a flaky test held in force for its cause is quarantined and makes
    /// the job quarantined; every other combination leaves it failed.
    #[test]
    fn a_flaky_test_in_quarantine_makes_the_job_quarantined_and_nothing_else_does() {
        let held = [entry("closes")];
        let verdict = judged(&log(&["closes"], &["opens"]), &held, "2026-12-24", 2);
        assert_eq!(
            classes(&verdict),
            [
                (
                    Some("closes".to_owned()),
                    Some(Class::Quarantined),
                    3,
                    REPETITIONS
                ),
                (Some("opens".to_owned()), None, 0, 1),
            ]
        );
        let said = verdict.quarantined.expect("quarantined");
        assert_eq!(said.len(), 1);
        assert!(
            said[0].starts_with(
                "atomos-files/test/window/closes: failed 3 of 5 runs; in quarantine until \
                 2026-12-30, mended by M0.180"
            ),
            "{said:?}"
        );
        assert_eq!(
            verdict.tests[0].quarantine.as_deref(),
            Some("M0.180 until 2026-12-30")
        );
        // The same failure after an edit moved the test's lines is held
        // by its row all the same: a cause is its file and message.
        let moved = log(&["closes"], &[]).replace("window.rs:61:9", "window.rs:64:9");
        let shifted = judged(&moved, &held, "2026-12-24", 1);
        assert_eq!(shifted.tests[0].class, Some(Class::Quarantined));
        assert!(shifted.quarantined.is_some());
        // Broken: failing every time, it fails the gate at once.
        let broken = judged(&log(&["closes"], &[]), &held, "2026-12-24", REPETITIONS - 1);
        assert_eq!(broken.tests[0].class, Some(Class::Broken));
        assert_eq!(broken.quarantined, None);
        // Expired: the day after its last.
        let expired = judged(&log(&["closes"], &[]), &held, "2026-12-31", 1);
        assert_eq!(expired.tests[0].class, Some(Class::Flaky));
        assert_eq!(expired.quarantined, None);
        // Another cause: not the row's.
        let mut other_cause = entry("closes");
        other_cause.signature = "src/else.rs:1: another".to_owned();
        let other = judged(&log(&["closes"], &[]), &[other_cause], "2026-12-24", 1);
        assert_eq!(other.tests[0].class, Some(Class::Flaky));
        assert_eq!(other.quarantined, None);
        // The one identity: a row of another kind of target of the same
        // name holds no test of this program, and a program recorded
        // without its target is held by no row.
        let mut other_kind = entry("closes");
        other_kind.test.target = Target::of("bin/window").expect("a target");
        let unheld = judged(&log(&["closes"], &[]), &[other_kind], "2026-12-24", 1);
        assert_eq!(unheld.tests[0].class, Some(Class::Flaky));
        // The log naming no package -- no failure line, a program outside
        // a build directory -- holds it all the same: the start says it.
        let silent = log(&["closes"], &[]).replace(
            &format!("error: test failed: {PROGRAM} of atomos-files ended with status 101\n"),
            "",
        );
        assert!(!silent.contains("of atomos-files"));
        let held_still = judged(&silent, &held, "2026-12-24", 2);
        assert_eq!(held_still.tests[0].class, Some(Class::Quarantined));
        let mut untargeted = started();
        for start in untargeted.values_mut() {
            start.target = None;
        }
        let unknown = judged_of(&log(&["closes"], &[]), &held, "2026-12-24", 1, &untargeted);
        assert_eq!(unknown.tests[0].class, Some(Class::Flaky));
        assert_eq!(unknown.quarantined, None);
        // A second failure the quarantine does not hold.
        let two = judged(&log(&["closes", "moves"], &[]), &held, "2026-12-24", 1);
        assert_eq!(two.tests[0].class, Some(Class::Quarantined));
        assert_eq!(two.tests[1].class, Some(Class::Flaky));
        assert_eq!(two.quarantined, None);
    }

    /// Verifies: REQ-CI-603, REQ-CI-606. Technique: equivalence
    /// partitioning of what a job's log may say besides its tests -- a
    /// finding no failed program came before, a program that failed
    /// naming no test. Oracle: 0259 §9 -- only failures of quarantined
    /// tests make a job quarantined; an unnamed failure is a class of its
    /// own, never foreign.
    #[test]
    fn a_finding_besides_the_tests_or_an_unnamed_failure_leaves_the_job_failed() {
        let held = [entry("closes")];
        let more = format!(
            "{}  FAIL  the gaps list is stale\n  2 finding(s) in stage affected\n",
            log(&["closes"], &[])
        );
        assert_eq!(judged(&more, &held, "2026-12-24", 1).quarantined, None);
        // A failure with no finding said, or findings not as many as the
        // stage counted: not failed tests alone.
        let silent = log(&["closes"], &[]).replace("  FAIL  affected failed\n", "");
        assert_eq!(judged(&silent, &held, "2026-12-24", 1).quarantined, None);
        let miscounted = log(&["closes"], &[]).replace("  1 finding(s)", "  3 finding(s)");
        assert_eq!(
            judged(&miscounted, &held, "2026-12-24", 1).quarantined,
            None
        );
        // A program past its deadline beside the failure.
        let hung = format!("DEADLINE: /w/x ran past 300 s\n{}", log(&["closes"], &[]));
        assert_eq!(judged(&hung, &held, "2026-12-24", 1).quarantined, None);
        // A repetition that failed of another cause.
        let read = super::log::read(&log(&["closes"], &[]));
        let other = judge(
            &Said::of(&read, &read),
            &judging(Path::new("/nowhere"), "2026-12-24"),
            &admitted(&held),
            &started(),
            &Asking {
                repeated: &|_, _| failing(1, "src/else.rs:1: another"),
                listed: &|_| None,
                evidence: &|_, _, _| None,
            },
        );
        assert_eq!(other.tests[0].class, Some(Class::Flaky));
        assert_eq!(other.quarantined, None);
        let unnamed = format!(
            "{}     Running /w/deps/aborts-00ff\nerror: test failed: /w/deps/aborts-00ff of atomos-c ended with status -11\n",
            log(&["closes"], &[])
        );
        let verdict = judged(&unnamed, &held, "2026-12-24", 1);
        assert_eq!(verdict.quarantined, None);
        let last = verdict.tests.last().expect("the unnamed program");
        assert_eq!(
            (
                last.test.as_deref(),
                last.class,
                last.file.as_str(),
                last.krate.as_deref(),
                last.target.as_ref()
            ),
            (
                None,
                Some(Class::Unnamed),
                "/w/deps/aborts-00ff",
                None,
                None
            )
        );
        // A test of a program the run recorded is said by its start: its
        // package and its target as cargo said them.
        let first = &verdict.tests[0];
        assert_eq!(
            (
                first.krate.as_deref(),
                first.target.as_ref().map(ToString::to_string)
            ),
            (Some("atomos-files"), Some("test/window".to_owned()))
        );
    }

    /// Verifies: REQ-CI-603. Technique: state transition of a held test
    /// that passed in the stage: repeated all the same, and flaky in its
    /// repetitions it is quarantined; passing them all it is counted and
    /// nothing more. Oracle: 0259 §9, "it still runs in every gate,
    /// several times, every outcome counted".
    #[test]
    fn a_held_test_that_passed_runs_as_often_and_is_counted() {
        let held = [entry("opens")];
        let flaky = judged(&log(&[], &["opens"]), &held, "2026-12-24", 1);
        assert_eq!(
            classes(&flaky),
            [(
                Some("opens".to_owned()),
                Some(Class::Quarantined),
                1,
                REPETITIONS
            )]
        );
        assert!(flaky.quarantined.is_some());
        let clean = judged(&log(&[], &["opens"]), &held, "2026-12-24", 0);
        assert_eq!(
            classes(&clean),
            [(Some("opens".to_owned()), None, 0, REPETITIONS)]
        );
        assert_eq!(clean.quarantined, None);
    }

    /// Verifies: REQ-CI-781. Technique: state transition of one listed
    /// test over its days -- in (red the day after it entered), green,
    /// red on its last day, red past it. Oracle: decision 0358 -- a listed
    /// red is run again and named, never counted silently green, and past
    /// its last day it stops landings again.
    #[test]
    fn a_listed_test_is_named_while_it_stands_and_fails_past_its_last_day() {
        let held = [entry("closes")];
        let red = log(&["closes"], &[]);
        let entered = judged(&red, &held, "2026-12-24", 1);
        assert_eq!(entered.tests[0].class, Some(Class::Quarantined));
        let named = entered.quarantined.expect("named");
        assert!(
            named[0].contains("atomos-files/test/window/closes"),
            "{named:?}"
        );
        let green = judged(&log(&[], &["closes"]), &held, "2026-12-25", 0);
        assert_eq!(
            classes(&green),
            [(Some("closes".to_owned()), None, 0, REPETITIONS)]
        );
        assert_eq!(green.quarantined, None);
        let last_day = judged(&red, &held, "2026-12-30", 1);
        assert_eq!(last_day.tests[0].class, Some(Class::Quarantined));
        assert!(last_day.quarantined.is_some());
        let past = judged(&red, &held, "2026-12-31", 1);
        assert_eq!(past.tests[0].class, Some(Class::Flaky));
        assert_eq!(past.quarantined, None);
    }

    /// The start of a program of file `program`, built of `package`'s
    /// target `target`, as the runner records it.
    fn start_of(program: &str, package: &str, target: &str) -> (String, Recorded) {
        (
            program.to_owned(),
            Recorded {
                program: program.to_owned(),
                arguments: Vec::new(),
                directory: "/w".to_owned(),
                environment: BTreeMap::from([("CARGO_PKG_NAME".to_owned(), package.to_owned())]),
                built: BTreeMap::new(),
                target: Target::of(target),
            },
        )
    }

    /// The failed tests of `verdict`, by their crate, program and name.
    fn failed_of(verdict: &Verdict) -> Vec<(Option<String>, String, Option<String>)> {
        verdict
            .failed()
            .into_iter()
            .map(|failed| (failed.krate, failed.program, failed.test))
            .collect()
    }

    /// The job's log `text` judged as the judging reads it, against the
    /// programs' starts `starts` (`read_against`), with the run's log kept
    /// whole `whole` where the stage's log names one, under `root`, on the
    /// 24th: the quarantine's rows `entries` admitted, each program listing
    /// its tests as `listed` says, each failure repeated failing once more.
    fn judged_against(
        text: &str,
        whole: Option<&str>,
        root: &Path,
        entries: &[Entry],
        starts: &BTreeMap<String, Recorded>,
        listed: &dyn Fn(&Recorded) -> Option<BTreeSet<String>>,
    ) -> Verdict {
        let stage = super::read_against(text, starts);
        let read = super::read_against(whole.unwrap_or(text), starts);
        judge(
            &Said::of(&read, &stage),
            &judging(root, "2026-12-24"),
            &admitted(entries),
            starts,
            &Asking {
                repeated: &|_, _| failing(1, &signature(SITE, MESSAGE)),
                listed,
                evidence: &|_, _, _| None,
            },
        )
    }

    /// Verifies: REQ-CI-653, REQ-CI-602. Technique: equivalence
    /// partitioning of what a failed test prints -- nothing, and a whole
    /// log of cargo's tests with its programs, failures, findings and
    /// deadlines -- judged with no listing of the program to pass over
    /// what is not its own. Oracle: the job's own failures -- the tests
    /// whose failure fails the job are the program's two, and nothing it
    /// printed refuses or adds one.
    #[test]
    fn a_test_that_prints_a_whole_log_is_judged_as_if_it_printed_none() {
        use super::log::tests::{OUTER, PRINTED_A_LOG, PRINTED_NOTHING};
        let starts = BTreeMap::from([start_of(OUTER, "atomos-ci", "test/run")]);
        let judged =
            |text: &str| judged_against(text, None, Path::new("/nowhere"), &[], &starts, &|_| None);
        let plain = judged(PRINTED_NOTHING);
        let printed = judged(PRINTED_A_LOG);
        let named = |test: &str| {
            (
                Some("atomos-ci".to_owned()),
                "run".to_owned(),
                Some(test.to_owned()),
            )
        };
        assert_eq!(failed_of(&plain), [named("outer::fails"), named("second")]);
        assert_eq!(failed_of(&printed), failed_of(&plain));
        assert_eq!(classes(&printed), classes(&plain));
        assert_eq!(
            (
                printed.found,
                printed.refused.clone(),
                printed.quarantined.clone()
            ),
            (true, Vec::new(), None)
        );
    }

    /// Verifies: REQ-CI-603, REQ-CI-602. Technique: decision table of a
    /// held flaky failure beside a failure of a program the run did not
    /// start, and without it; and of a run that recorded no start. Oracle:
    /// 0259 §9 -- a job is quarantined only where every failure is a held
    /// test's; a refused failure is none of the job's, named and never a
    /// red, and accounted for by no row; with no start recorded, nothing is
    /// known to refuse a program by.
    #[test]
    fn a_failure_of_a_program_the_run_did_not_start_is_refused_and_keeps_the_quarantine_off() {
        let held = [entry("closes")];
        let judged = |text: &str, starts: &BTreeMap<String, Recorded>| {
            judged_against(text, None, Path::new("/nowhere"), &held, starts, &|_| None)
        };
        assert!(
            judged(&log(&["closes"], &[]), &started())
                .quarantined
                .is_some()
        );
        let printed = log(&["closes"], &["opens"]).replace(
            "test opens ... ok\n",
            "test opens ... ok\nerror: test failed: /tmp/.tmp01/window-01 of atomos-files ended with status 101\n",
        );
        let refused = judged(&printed, &started());
        assert_eq!(
            refused.refused,
            ["error: test failed: /tmp/.tmp01/window-01 of atomos-files ended with status 101"]
        );
        assert_eq!(refused.tests[0].class, Some(Class::Quarantined));
        assert_eq!(refused.quarantined, None);
        assert_eq!(failed_of(&refused), []);
        // Starts kept, but none of the programs the log names: the job's
        // recordings were not kept, and its log is read as the run's own.
        let others = BTreeMap::from([start_of("/w/deps/other-02", "atomos-other", "test/other")]);
        let unkept = judged(&printed, &others);
        assert_eq!(unkept.refused, Vec::<String>::new());
        assert!(
            failed_of(&unkept)
                .iter()
                .any(|(_, program, test)| program == PROGRAM && test.as_deref() == Some("closes")),
            "{:?}",
            unkept.tests
        );
        // No start recorded: the program the log names is the run's, and
        // fails unnamed.
        let unknown = judged(&printed, &BTreeMap::new());
        assert_eq!(unknown.refused, Vec::<String>::new());
        assert!(
            unknown
                .tests
                .iter()
                .any(|test| test.file == "/tmp/.tmp01/window-01"
                    && test.class == Some(Class::Unnamed)),
            "{:?}",
            unknown.tests
        );
    }

    /// Verifies: REQ-CI-653, REQ-CI-602. Technique: scenario -- the
    /// coverage stage its gate kept (tests/fixtures/verdict), read as the
    /// judging reads it: its job's log, the run it names as kept whole, and
    /// the programs the run recorded starting; each program listing its
    /// tests as its own results said them. Oracle: the one red the run had
    /// -- a test of atomos-files' window, `RED` -- and the ten tests
    /// `closes` of programs under a temporary directory, which its verdict
    /// named, refused, each once, and no red.
    #[test]
    fn the_kept_coverage_verdict_names_no_test_a_test_printed() {
        use super::log::tests::{KEPT_STAGE, KEPT_STARTED, KEPT_WHOLE, KEPT_WHOLE_AT};
        const RED: &str =
            "earlier_versions_are_listed_by_day_restored_beside_the_file_and_put_in_its_place";
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let kept = root.path().join(KEPT_WHOLE_AT);
        std::fs::create_dir_all(kept.parent().expect("a parent")).expect("made");
        std::fs::write(&kept, KEPT_WHOLE).expect("written");
        let starts: BTreeMap<String, Recorded> = KEPT_STARTED
            .lines()
            .map(|line| {
                let fields: Vec<&str> = line.split('\t').collect();
                start_of(fields[0], fields[1], fields[2])
            })
            .collect();
        // As the judging reads it (`judged`): the stage's log names the run
        // it kept whole.
        assert_eq!(kept_whole(KEPT_STAGE, root.path()), Some(kept.clone()));
        let whole = std::fs::read_to_string(&kept).expect("read");
        // Each program's own tests, as its results said them, by its target.
        let run: BTreeSet<String> = [
            "a_case_a_failing_property_kept_is_named_in_the_run_s_record",
            "a_failure_ends_the_others_unless_the_run_keeps_going",
            "a_job_past_its_deadline_is_ended_with_its_group_and_named",
            "a_judging_that_fails_fails_its_job_held_to_its_deadline",
            "a_log_taken_away_is_relayed_as_far_as_it_was_there",
            "a_log_that_cannot_be_read_ends_the_run_with_why",
            "a_place_the_run_cannot_read_for_kept_cases_is_named_beside_the_outcomes",
            "a_red_of_the_base_is_carried_beside_its_failed_job",
            "a_run_that_keeps_going_ends_with_every_failure_it_met",
            "a_run_whose_directory_cannot_be_made_starts_nothing",
            "a_test_job_comes_out_as_its_judging_says",
            "the_route_shows_each_job_as_it_ended",
        ]
        .map(str::to_owned)
        .into();
        let lists = BTreeMap::from([
            ("test/run".to_owned(), run),
            (
                "test/doctests".to_owned(),
                BTreeSet::from([
                    "each_compile_fail_block_fails_the_job_once_its_type_is_send".to_owned(),
                ]),
            ),
        ]);
        let verdict = judged_against(
            KEPT_STAGE,
            Some(&whole),
            root.path(),
            &[],
            &starts,
            &|start| {
                start
                    .target
                    .as_ref()
                    .and_then(|target| lists.get(&target.to_string()).cloned())
            },
        );
        assert_eq!(
            failed_of(&verdict),
            [(
                Some("atomos-files".to_owned()),
                "window".to_owned(),
                Some(RED.to_owned())
            )]
        );
        assert_eq!(verdict.refused.len(), 10, "{:?}", verdict.refused);
        assert!(
            verdict.refused.iter().all(|line| {
                line.starts_with("error: test failed: /tmp/.tmp")
                    && line.ends_with("/window-01 of atomos-files ended with status 101")
            }),
            "{:?}",
            verdict.refused
        );
        assert!(verdict.found);
        assert_eq!(verdict.quarantined, None);
    }

    /// Verifies: REQ-CI-606. Technique: equivalence partitioning of a
    /// failure by its program's own listing -- named in it, not named, the
    /// listing unknown -- and of `--list --format terse`'s lines. Oracle:
    /// libtest's listing; a failure its program does not list is the
    /// output of a child the test ran, no test of the program, and neither
    /// recorded nor keeps the job from its quarantine.
    #[test]
    fn a_failure_its_program_does_not_list_is_passed_over() {
        let held = [entry("closes")];
        let read = super::log::read(&log(&["closes", "stand-ins - Giac (line 21)"], &[]));
        let judged_listing = |listed: &dyn Fn(&Recorded) -> Option<BTreeSet<String>>| {
            judge(
                &Said::of(&read, &read),
                &judging(Path::new("/nowhere"), "2026-12-24"),
                &admitted(&held),
                &started(),
                &Asking {
                    repeated: &|_, _| failing(1, &signature(SITE, MESSAGE)),
                    listed,
                    evidence: &|_, _, _| None,
                },
            )
        };
        let own = |_: &Recorded| {
            Some(listed_in(
                "closes: test\nopens: test\n\n2 tests, 0 benchmarks\n",
            ))
        };
        let verdict = judged_listing(&own);
        assert_eq!(
            classes(&verdict),
            [(
                Some("closes".to_owned()),
                Some(Class::Quarantined),
                2,
                REPETITIONS
            )]
        );
        assert!(verdict.quarantined.is_some());
        // Where the program cannot list its tests, every failure stands.
        let unknown = judged_listing(&|_| None);
        assert_eq!(unknown.tests.len(), 2);
        assert_eq!(unknown.quarantined, None);
        assert_eq!(
            listed_in("a::b: test\nc: benchmark\nd: test extra\n"),
            BTreeSet::from(["a::b".to_owned()])
        );
    }

    /// Verifies: REQ-CI-606. Technique: boundary value at
    /// [`REPEATED_AT_MOST`] failures of one job, and a failure with no
    /// start kept and one a harness of its own names. Oracle: the module's
    /// bound -- the first failures are run again, the rest unrepeated.
    #[test]
    fn failures_beyond_the_bound_or_without_a_start_are_unrepeated() {
        let owned: Vec<String> = (0..=REPEATED_AT_MOST).map(|n| format!("t{n:02}")).collect();
        let failing: Vec<&str> = owned.iter().map(String::as_str).collect();
        let verdict = judged(&log(&failing, &[]), &[], "2026-12-24", 1);
        let repeated = verdict
            .tests
            .iter()
            .filter(|test| test.class == Some(Class::Flaky))
            .count();
        assert_eq!(repeated, REPEATED_AT_MOST);
        assert_eq!(
            verdict.tests[REPEATED_AT_MOST].class,
            Some(Class::Unrepeated)
        );
        let unstarted = judged_of(
            &log(&["closes"], &[]),
            &[],
            "2026-12-24",
            1,
            &BTreeMap::new(),
        );
        assert_eq!(unstarted.tests[0].class, Some(Class::Unrepeated));
        let own = judged(
            &format!(
                "     Running {PROGRAM}\nFAILED: a check\nerror: test failed: {PROGRAM} of atomos-files ended with status 1\n"
            ),
            &[],
            "2026-12-24",
            0,
        );
        assert_eq!(own.tests[0].class, Some(Class::Unrepeated));
    }

    /// Verifies: REQ-CI-799. Technique: equivalence partitioning of a red
    /// asked of the base -- a test that failed unnamed, and one whose
    /// program's start was not kept. Oracle: the module's rule that the
    /// base is asked of a named test by its program's start alone: neither
    /// is asked, and each stays as it was judged.
    #[test]
    fn a_red_without_a_name_or_a_start_is_not_asked_of_the_base() {
        let red = |file: &str, test: Option<&str>| super::Judged {
            krate: Some("atomos-files".to_owned()),
            target: Target::of("test/window"),
            file: file.to_owned(),
            test: test.map(str::to_owned),
            outcome: "failed".to_owned(),
            signature: Some(signature(SITE, MESSAGE)),
            causes: vec![signature(SITE, MESSAGE)],
            class: Some(Class::Broken),
            runs: REPETITIONS,
            failures: REPETITIONS,
            quarantine: None,
            repeated_for: 0.0,
            evidence: None,
            based_for: 0.0,
        };
        let mut tests = vec![red(PROGRAM, None), red("/w/unkept-01", Some("closes"))];
        let before = tests.clone();
        let foreign = super::based(
            &mut tests,
            &judging(Path::new("/nowhere"), "2026-12-24"),
            &started(),
            &Asking {
                repeated: &|_, _| Vec::new(),
                listed: &|_| None,
                evidence: &|_, name, _| panic!("{name} was asked of the base"),
            },
        );
        assert_eq!(foreign, Vec::<String>::new());
        assert_eq!(tests, before);
    }

    /// Verifies: REQ-CI-603. Technique: decision table of the job's
    /// outcome as its program ended and the verdict. Oracle: 0259 §9 -- quarantined only where every failure
    /// was a quarantined test's, never a pass made of a failure.
    #[test]
    fn a_job_s_outcome_follows_its_verdict_and_never_turns_a_red_green() {
        let said = Some(vec!["t".to_owned()]);
        let failed = Outcome::Failed("it ended with status 1".to_owned());
        let held = Outcome::Quarantined {
            tests: vec!["t".to_owned()],
            skips: Vec::new(),
        };
        assert_eq!(outcome(failed.clone(), true, said.clone()), held);
        assert_eq!(outcome(Outcome::Passed, false, said.clone()), held);
        // A failure the log found nothing of, and a pass it found
        // something in, stay as they ended.
        assert_eq!(outcome(failed.clone(), false, said.clone()), failed);
        assert_eq!(
            outcome(Outcome::Passed, true, said.clone()),
            Outcome::Passed
        );
        assert_eq!(outcome(failed.clone(), true, None), failed);
        let skipped = Outcome::Skipped(vec!["s".to_owned()]);
        assert_eq!(outcome(skipped.clone(), true, said.clone()), skipped);
        assert_eq!(outcome(skipped.clone(), false, None), skipped);
        // Skipped in part, a held test failing in its repetitions: the
        // test in quarantine said, the skip kept a skip beside it, never
        // counted as a classified failure (decision 0424 point 4).
        assert_eq!(
            outcome(skipped, false, said),
            Outcome::Quarantined {
                tests: vec!["t".to_owned()],
                skips: vec!["s".to_owned()],
            }
        );
    }

    /// Verifies: REQ-CI-603. Technique: equivalence partitioning of the
    /// arguments cargo handed a program -- flags kept, options with their
    /// values kept, filters and `--exact` replaced by the one name.
    /// Oracle: libtest's command line, `<filter> --exact` runs one test.
    #[test]
    fn a_test_runs_alone_with_its_program_s_options_and_its_name_exactly() {
        let start = Recorded {
            program: "/w/t-01".to_owned(),
            arguments: [
                "--quiet",
                "--skip",
                "slow",
                "filter",
                "--exact",
                "--ignored",
                "--format",
                "terse",
                "--test-threads",
                "4",
                "--nocapture",
            ]
            .map(str::to_owned)
            .to_vec(),
            directory: "/w".to_owned(),
            environment: BTreeMap::from([("TZ".to_owned(), "UTC".to_owned())]),
            built: BTreeMap::new(),
            target: None,
        };
        let whole = whole(&start, Path::new("/r/repeated")).said();
        assert!(
            whole.contains(
                "/w/t-01 --quiet --skip slow filter --exact --ignored --format terse \
                 --test-threads 4 --nocapture"
            ),
            "{whole}"
        );
        let said = alone(&start, "a::b", Path::new("/r/repeated")).said();
        assert!(
            said.contains(
                "/w/t-01 --skip slow --test-threads 4 --nocapture a::b --exact --include-ignored"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-603. Technique: equivalence partitioning of a
    /// repetition's end -- passed and said so, ended well saying nothing
    /// (a filter that ran no test), failed with its panic, failed saying
    /// nothing. Oracle: libtest's `test <name> ... ok` and its panic's form.
    #[test]
    fn a_repetition_passes_only_where_libtest_said_the_test_passed() {
        assert_eq!(super::repetition("test a::b ... ok\n", "a::b", true), None);
        assert_eq!(
            super::repetition("running 0 tests\n", "a::b", true),
            Some(signature("-", "-"))
        );
        assert_eq!(
            super::repetition(
                &format!(
                    "test a::b ... FAILED\n---- a::b stdout ----\nthread 'a::b' (2) panicked at {SITE}:\n{MESSAGE}\n"
                ),
                "a::b",
                false
            ),
            Some(signature(SITE, MESSAGE))
        );
        assert_eq!(
            super::repetition("test a::b ... ok\n", "a::b", false),
            Some(signature("-", "-"))
        );
    }

    /// Verifies: REQ-CI-603. Technique: decision table of a row on the
    /// change's list and its base's -- on both alike, on the change's alone,
    /// altered, no base -- and of its kind, flaky or landed. Oracle: the
    /// rule that a change never quarantines its own reds: only a flaky row
    /// its base holds alike is honoured; and decision 0438: a landed red is
    /// honoured by no run, whatever its base holds.
    #[test]
    fn only_a_flaky_row_the_base_holds_alike_is_honoured() {
        let header = "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n";
        let row = |test: &str, until: &str| {
            format!(
                "atomos-files/test/window/{test}\t{}\tkind: flaky\tfailed: 3\truns: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-x\tentered: 2026-12-23\tuntil: {until}\trow: M0.8\twhy\n",
                signature(SITE, MESSAGE)
            )
        };
        let landed = format!(
            "atomos-files/test/window/lands\t{}\tkind: landed\tcaptured: 0123456789abcdef0123456789abcdef01234567 a\towner: 00-x\tentered: 2026-12-23\tuntil: 2026-12-30\trow: M0.8\twhy\n",
            signature(SITE, MESSAGE)
        );
        let base = format!("\n{header}{}{landed}", row("closes", "2026-12-30"));
        let tree = format!(
            "{header}{}{}{}{landed}",
            row("closes", "2026-12-30"),
            row("opens", "2026-12-30"),
            row("moves", "2026-12-29")
        );
        assert_eq!(
            atomos_conformance::quarantine::read(&tree)
                .map(|listed| listed.landed.len())
                .ok(),
            Some(1)
        );
        let honoured = super::honoured(Some(&tree), Some(&base));
        assert_eq!(
            honoured
                .iter()
                .map(|entry| entry.test.test.as_str())
                .collect::<Vec<_>>(),
            ["closes"]
        );
        assert_eq!(super::honoured(Some(&tree), None), []);
        assert_eq!(super::honoured(None, Some(&base)), []);
    }

    /// Verifies: REQ-CI-602. Technique: scenario over a run's directory --
    /// starts in two files, a line that does not read, no directory.
    /// Oracle: the runner's line form, `atomos_ci::programs::recorded`'s.
    #[test]
    fn the_starts_kept_in_a_run_are_read_by_their_program() {
        let run = tempfile::tempdir().expect("a directory");
        assert!(starts(run.path()).is_empty());
        std::fs::create_dir(run.path().join(super::STARTS)).expect("made");
        std::fs::write(
            run.path().join("programs/1-a-0.recorded"),
            "{\"program\":\"/w/a-01\",\"arguments\":[\"--quiet\"],\"directory\":\"/w\",\"environment\":{\"TZ\":\"UTC\"},\"built\":{}}\nnot json\n",
        )
        .expect("written");
        std::fs::write(
            run.path().join("programs/1-a-1.recorded"),
            "{\"program\":\"/w/b-02\",\"arguments\":[],\"directory\":\"/w\",\"environment\":{}}\n",
        )
        .expect("written");
        // An entry that is no file is passed over.
        std::fs::create_dir(run.path().join("programs/1-a-2.recorded")).expect("made");
        let read = starts(run.path());
        assert_eq!(read.keys().collect::<Vec<_>>(), ["/w/a-01", "/w/b-02"]);
        assert_eq!(read["/w/a-01"].arguments, ["--quiet"]);
    }

    /// Verifies: REQ-CI-602. Technique: equivalence partitioning of the
    /// coverage stage's log -- naming its kept run, and not. Oracle:
    /// `coverage_run_failed`'s action line in ci/legacy.sh.
    #[test]
    fn the_coverage_stage_s_kept_run_is_found_by_its_log() {
        assert_eq!(
            kept_whole(
                "  FAIL  a test failed\n        -> the whole run in target/coverage-failed-20261223T181549.log: run it alone\n",
                Path::new("/r")
            ),
            Some(Path::new("/r/target/coverage-failed-20261223T181549.log").to_owned())
        );
        assert_eq!(kept_whole("nothing kept\n", Path::new("/r")), None);
    }

    /// Verifies: REQ-CI-602, REQ-CI-603. Technique: scenario -- a job's
    /// log and its run on disk judged whole, the quarantine read from the
    /// root's `ci/quarantine.tsv` (absent here), its failed test's start
    /// not kept. Oracle: the module's contract -- every test written,
    /// nothing quarantined without a row.
    #[test]
    fn a_job_is_judged_from_its_files() {
        let root = tempfile::tempdir().expect("a directory");
        let log_path = root.path().join("affected-legacy.log");
        std::fs::write(
            &log_path,
            log(&["closes"], &["opens"]).replacen(
                "test opens ... ok\n",
                "test opens ... ok\ntest slow ... ignored, needs a machine\n",
                1,
            ),
        )
        .expect("written");
        let verdict = super::judged(&Judging {
            log: &log_path,
            ..judging(root.path(), "2026-12-24")
        });
        let outcomes: Vec<(Option<&str>, &str)> = verdict
            .tests
            .iter()
            .map(|test| (test.test.as_deref(), test.outcome.as_str()))
            .collect();
        assert_eq!(
            outcomes,
            [
                (Some("closes"), "failed"),
                (Some("opens"), "passed"),
                (Some("slow"), "ignored")
            ]
        );
        assert_eq!(verdict.tests[0].class, Some(Class::Unrepeated));
        assert_eq!(verdict.quarantined, None);
        // A program that fails whatever it is asked, its start kept: run
        // again four times, it failed five of five, broken.
        let fails = "/usr/bin/false";
        std::fs::write(
            &log_path,
            format!(
                "     Running {fails}\ntest closes ... FAILED\nerror: test failed: {fails} of atomos-files ended with status 1\n"
            ),
        )
        .expect("written");
        std::fs::create_dir(root.path().join(super::STARTS)).expect("made");
        std::fs::write(
            root.path().join("programs/1-a-0.recorded"),
            format!("{{\"program\":\"{fails}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n"),
        )
        .expect("written");
        let verdict = super::judged(&Judging {
            log: &log_path,
            ..judging(root.path(), "2026-12-24")
        });
        assert_eq!(
            classes(&verdict),
            [(
                Some("closes".to_owned()),
                Some(Class::Broken),
                REPETITIONS,
                REPETITIONS
            )]
        );
        // The judging's share of the job's deadline spent: the failure
        // stays unrepeated, its one run counted.
        let spent = super::judged(&Judging {
            log: &log_path,
            until: Instant::now(),
            ..judging(root.path(), "2026-12-24")
        });
        assert_eq!(
            classes(&spent),
            [(Some("closes".to_owned()), Some(Class::Unrepeated), 1, 1)]
        );
        assert!(verdict.tests[0].repeated_for > 0.0);
        // A program that is gone, its start kept: each repetition that
        // cannot start is a failure, never a pass.
        let gone = root.path().join("gone-04");
        let gone = gone.display();
        std::fs::write(
            &log_path,
            format!(
                "     Running {gone}\ntest closes ... FAILED\nerror: test failed: {gone} of atomos-files ended with status 1\n"
            ),
        )
        .expect("written");
        std::fs::write(
            root.path().join("programs/2-a-0.recorded"),
            format!("{{\"program\":\"{gone}\",\"arguments\":[],\"directory\":\"/\",\"environment\":{{}}}}\n"),
        )
        .expect("written");
        let verdict = super::judged(&Judging {
            log: &log_path,
            ..judging(root.path(), "2026-12-24")
        });
        assert_eq!(
            classes(&verdict),
            [(
                Some("closes".to_owned()),
                Some(Class::Broken),
                REPETITIONS,
                REPETITIONS
            )]
        );
    }
}
