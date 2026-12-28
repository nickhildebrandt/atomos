// SPDX-License-Identifier: Apache-2.0

//! Each test of a test job judged as the job ended (decision 0259 §9,
//! Q-643; CONTRIBUTING §7a rule 15): every test its log names read, and
//! every test that failed run again, alone, [`REPETITIONS`] times in all,
//! under the start cargo gave its program, as the test programs' runner
//! recorded it ([`Recorded`]) -- which classifies the failure and changes
//! nothing else: failing each time it is **broken**, failing only sometimes
//! it is **flaky**, a program that failed without naming a test that failed
//! in it is **unnamed** (a class of its own, never foreign), a failure that
//! cannot be run again as its stage ran it is **unrepeated**, with why
//! ([`Unrepeatable`]), and fails its job as a broken test does, and a flaky
//! test that `ci/quarantine.tsv` holds in force, for the cause it failed
//! of, is **quarantined**. Every failure the log reads as the program's
//! own stands in the verdict: only a test's child's word, which the
//! log's frames tell apart ([`log`]), is no test of the job's, never one
//! whose name its program's listing lacks (archreview-r76 R76-7). A test
//! broken or flaky so is run again on the base's own build ([`base`]):
//! where the base fails it of the same cause,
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
use std::time::{Duration, Instant};

use atomos_conformance::Day;
use atomos_conformance::lists::identity::{Target, TestIdentity};
use atomos_conformance::quarantine::{self, Admitted, Entry, Standing};
use atomos_syscall_process::supervision::Stop;

use self::log::{Came, Read};
use crate::process::Program;
use crate::programs::bound::program_name;
use crate::programs::forking::{self, Sharing};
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
/// written into `profiles`, never beside the stage's own; and told
/// `sharing`, where it is said, as the runner told the run it failed in
/// ([`crate::programs::forking`]): a test the runner ran beside others,
/// refused there for the process it would start, is refused again.
#[must_use]
pub fn alone(start: &Recorded, name: &str, profiles: &Path, sharing: Option<Sharing>) -> Program {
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
    let program = started(start, arguments, profiles);
    match sharing {
        Some(sharing) => program.env(forking::VARIABLE, sharing.word()),
        None => program,
    }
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
    /// It could not be run again, for the reason held: it fails its job
    /// as a broken test does, and no quarantine holds it.
    Unrepeated(Unrepeatable),
    /// A program failed and named no test that failed in it, or failed
    /// with its run unfinished ([`log::Read::unfinished`]).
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
            Self::Unrepeated(_) => "unrepeated",
            Self::Unnamed => "unnamed",
            Self::Foreign => "foreign",
        }
    }
}

/// Why a failed test could not be run again as its stage ran it. The
/// verdict file holds it as its keyword (`check`, `property`,
/// `unrecorded`, `unlisted`, `beyond`, `spent`), data a reader matches;
/// the job's log says it in words ([`std::fmt::Display`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unrepeatable {
    /// libtest does not name it: a `harness = false` target's check.
    Check,
    /// It is a property's failure, whose input a run by its name draws
    /// anew.
    Property,
    /// The run kept no start of its program.
    Unrecorded,
    /// Its program lists its tests, and none of its name: a run by its
    /// name would run nothing.
    Unlisted,
    /// It came after the first [`REPEATED_AT_MOST`] failures of its job.
    Beyond,
    /// The judging's share of the job's deadline ([`JUDGING_SHARE`]) was
    /// spent before it ran again.
    Spent,
}

impl std::fmt::Display for Unrepeatable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Check => formatter.write_str(
                "it is a check of a program without libtest, which no run can ask for by its name",
            ),
            Self::Property => formatter
                .write_str("it is a property's failure, whose input a run by its name draws anew"),
            Self::Unrecorded => formatter.write_str("the run kept no start of its program"),
            Self::Unlisted => formatter.write_str("its program lists no test of its name"),
            Self::Beyond => write!(
                formatter,
                "it came after the first {REPEATED_AT_MOST} failures of its job"
            ),
            Self::Spent => {
                formatter.write_str("the judging's share of the job's deadline was spent first")
            }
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
    /// Why the list of the tests that start a process ([`forking::LIST`])
    /// could not be read, where it could not: every failed test was then
    /// run again told that its tests share its process, as a program the
    /// list does not name is -- a start refused beside other tests stays
    /// broken, never passes alone as flaky (REQ-CI-6132).
    pub unread: Option<String>,
}

impl Verdict {
    /// The tests whose failure fails the job, by their names, in the order
    /// they were judged: each that failed in the stage's own run but one
    /// judged quarantined, which fails the job no more than a pass does --
    /// one not run again with why -- and each program that failed naming no
    /// test or with its run unfinished. A test's child's word is no test of
    /// the job's, and is not read as one where libtest's frames tell it
    /// apart ([`log`]).
    #[must_use]
    pub fn failed(&self) -> Vec<program::Failed> {
        self.tests
            .iter()
            .filter(|test| test.outcome == "failed" && test.class != Some(Class::Quarantined))
            .map(|test| program::Failed {
                krate: test.krate.clone(),
                program: test.program(),
                test: test.test.clone(),
                unrepeated: match test.class {
                    Some(Class::Unrepeated(why)) => Some(why),
                    _ => None,
                },
            })
            .collect()
    }
}

/// The day now, UTC, by the system's clock: the day jiff's calendar says
/// it falls on (decision 0107), every rule's and verdict's today.
#[must_use]
pub fn today() -> Day {
    Day::from(crate::toolchain::today())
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
    pub stop: Arc<Stop>,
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
    let stage = log::read(&said);
    let whole = kept_whole(&said, judging.root).and_then(|path| std::fs::read_to_string(path).ok());
    let read = log::read(whole.as_deref().unwrap_or(&said));
    let starts = starts(judging.run);
    let profiles = judging.run.join("repeated");
    // The list the stage's runner read: which failed test ran alone. One
    // that cannot be read is said, and every repetition told `shared`.
    let (apart, unread) = match forking::Forking::read(&judging.root.join(forking::LIST)) {
        Ok(list) => (Some(list), None),
        Err(error) => (None, Some(atomos_error::said(&error))),
    };
    let repeated = |start: &Recorded, name: &str| -> Vec<Option<String>> {
        let sharing = apart.as_ref().map_or(Sharing::Shared, |list| {
            list.sharing(
                start
                    .environment
                    .get("CARGO_PKG_NAME")
                    .map_or("-", String::as_str),
                &program_name(&start.program),
                name,
            )
        });
        let _ = std::fs::create_dir_all(&profiles);
        let mut again = Vec::new();
        for _ in 1..REPETITIONS {
            let left = judging.until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let said = alone(start, name, &profiles, Some(sharing))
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
    let verdict = judge(
        &Said::of(&read, &stage),
        judging,
        &judging.entries,
        &starts,
        &Asking {
            repeated: &repeated,
            listed: &listed,
            evidence: &evidence,
        },
    );
    Verdict { unread, ..verdict }
}

/// How one repetition of the test `name` came out, from what its program
/// said in `output` and whether it `ended_well`: none where it passed --
/// its program ended well and libtest said the test passed, so that a
/// filter that ran nothing is no pass -- or the cause it failed of.
#[must_use]
pub fn repetition(output: &str, name: &str, ended_well: bool) -> Option<String> {
    // Read as the stage's log is, so that the test's name is read bare
    // (`log`): a `should_panic` test says its mode after it.
    let came = log::read(&format!("     Running -\n{output}"))
        .tests
        .into_iter()
        .find(|test| test.name == name)
        .map(|test| test.came);
    match came {
        Some(Came::Passed) if ended_well => None,
        Some(Came::Failed { site, message }) => Some(quarantine::signature(
            site.as_deref().unwrap_or("-"),
            message.as_deref().unwrap_or("-"),
        )),
        _ => Some(quarantine::signature("-", "-")),
    }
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

/// Whether the quarantine's row `entry` holds the test `identity`: it names
/// the test by the lists' one identity. No run judges its day: past its
/// last day a row holds a run's test as before it, and holds the landings
/// that change its test program's own crate, judged at the landing alone
/// (`cargo xtask __overdue`; decision 0424 points 3 and 5). The one rule of
/// which test a row holds, the flakes stage's ([`crate::flakes::held`]) as
/// every gate's.
#[must_use]
pub fn holds(entry: &Entry, identity: &TestIdentity) -> bool {
    entry.test == *identity
}

/// Whether a failure's `cause`, its signature, is the cause the
/// quarantine's row `entry` holds, its line aside
/// ([`quarantine::unlined`]): a test is held only for its row's cause.
#[must_use]
pub fn of_its_cause(entry: &Entry, cause: &str) -> bool {
    quarantine::unlined(cause) == quarantine::unlined(&entry.signature)
}

/// What a run says of a quarantined test `entry` holds on `today`, its runs
/// as `judged`: named, never counted silently green (decision 0358), and
/// where its row is past its last day, that it holds the landings that
/// change its crate ([`its_term`]).
fn named(entry: &Entry, judged: &Judged, today: Day) -> String {
    format!(
        "{}: failed {} of {} runs; {}, mended by {} ({})",
        entry.test,
        judged.failures,
        judged.runs,
        its_term(entry, today),
        entry.debt.row,
        entry.owner
    )
}

/// What a run says of the term of the quarantine's row `entry` on `today`:
/// in quarantine until its last day, or past it, holding the landings that
/// change its test program's own crate (decision 0424 point 5) -- which the
/// landing judges, never the run.
#[must_use]
pub fn its_term(entry: &Entry, today: Day) -> String {
    match quarantine::standing(entry, today, 0) {
        Standing::Expired => format!(
            "in quarantine, past its last day {}: it holds the landings that change {}",
            entry.debt.until, entry.test.crate_name
        ),
        Standing::Quarantined | Standing::Mended => {
            format!("in quarantine until {}", entry.debt.until)
        }
    }
}

/// Why the failed test `test`, its program's start `start`, cannot run
/// again as its stage ran it, where it cannot: `listings` its programs'
/// listings asked so far, by their files, `asking` its programs,
/// `repetitions` the failures run again so far. A run by a name its
/// program does not list runs nothing.
fn unrepeatable<'a>(
    test: &log::Ran,
    start: Option<&'a Recorded>,
    listings: &mut BTreeMap<&'a str, Option<BTreeSet<String>>>,
    asking: &Asking<'_>,
    repetitions: usize,
) -> Option<Unrepeatable> {
    if test.property {
        return Some(Unrepeatable::Property);
    }
    if !test.libtest {
        return Some(Unrepeatable::Check);
    }
    let Some(start) = start else {
        return Some(Unrepeatable::Unrecorded);
    };
    let unlisted = listings
        .entry(start.program.as_str())
        .or_insert_with(|| (asking.listed)(start))
        .as_ref()
        .is_some_and(|names| !names.contains(&test.name));
    if unlisted {
        Some(Unrepeatable::Unlisted)
    } else if repetitions >= REPEATED_AT_MOST {
        Some(Unrepeatable::Beyond)
    } else {
        None
    }
}

/// The tests `said` judged: `entries` the quarantine's rows, `starts` each
/// program's start by its file, `asking` its programs. Every test the log
/// read is judged: a failure its program cannot run again by its name --
/// its program's listing names no test of it -- is unrepeated, with why,
/// never passed over.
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
    let mut other = !said.tests_alone || !read.unnamed().is_empty();
    let mut repetitions = 0;
    let mut listings: BTreeMap<&str, Option<BTreeSet<String>>> = BTreeMap::new();
    for test in &read.tests {
        let program = &read.programs[test.program];
        let start = starts.get(&program.path);
        // The test by the lists' one identity, read from its program's
        // start as the runner recorded it from cargo.
        let identity = start.and_then(|start| start.identity(&test.name));
        let holds = |entry: &&Entry| {
            identity
                .as_ref()
                .is_some_and(|identity| holds(entry, identity))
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
        let unrepeatable = failed
            .then(|| unrepeatable(test, start, &mut listings, asking, repetitions))
            .flatten();
        let repeat = test.libtest
            && !test.property
            && match (failed, test.came == Came::Passed) {
                (true, _) => unrepeatable.is_none(),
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
                quarantined.push(named(entry, &judged, judging.today));
                judged.quarantine = Some(format!("{} until {}", entry.debt.row, entry.debt.until));
                Some(Class::Quarantined)
            }
            (false, _, _, _) => None,
            // Run once only: why it was not run again, or else the
            // judging's share was spent before its turn.
            (true, false, _, _) => Some(Class::Unrepeated(
                unrepeatable.unwrap_or(Unrepeatable::Spent),
            )),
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
        unread: None,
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
                unrepeated: None,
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
    use std::time::Instant;

    use atomos_conformance::lists::debt::Debt;
    use atomos_conformance::lists::identity::{Target, TestIdentity};
    use atomos_conformance::quarantine::{Admitted, Captured, Entry, admit, signature};
    use atomos_conformance::{Day, Tree};
    use atomos_syscall_process::supervision::Stop;

    use super::{
        Asking, Class, Judged, Judging, REPEATED_AT_MOST, REPETITIONS, Recorded, Said,
        Unrepeatable, Verdict, alone, judge, kept_whole, listed_in, outcome, starts, whole,
    };
    use crate::programs::forking::{self, Sharing};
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
            Class::Unrepeated(Unrepeatable::Unlisted),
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
            stop: Arc::new(Stop::new()),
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
                features: Vec::new(),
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

    /// Verifies: REQ-CI-653, REQ-CI-606. Technique: equivalence
    /// partitioning of a judged test -- passed, ignored, failed and broken,
    /// failed and flaky but held by no quarantine, failed and quarantined,
    /// failed unrepeated, failed and the base's red, a program failed
    /// naming no test -- and of why a failure was not run again, each
    /// reason once. Oracle: the specification -- the tests whose failure
    /// fails the job are every failure but a quarantined one, a red of the
    /// base among them, in the order judged, each by its crate, program and
    /// name, an unrepeated one with why.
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
                judged(
                    Some("resizes"),
                    "failed",
                    Some(Class::Unrepeated(Unrepeatable::Unlisted)),
                ),
                judged(Some("reddens"), "failed", Some(Class::Foreign)),
                judged(None, "failed", Some(Class::Unnamed)),
            ],
            quarantined: None,
            found: true,
            foreign: Vec::new(),
            not_started: Vec::new(),
            unread: None,
        };
        let named_as = |test: Option<&str>, unrepeated| super::program::Failed {
            krate: Some("atomos-files".to_owned()),
            program: "window".to_owned(),
            test: test.map(str::to_owned),
            unrepeated,
        };
        assert_eq!(
            verdict.failed(),
            [
                named_as(Some("closes"), None),
                named_as(Some("flickers"), None),
                named_as(Some("resizes"), Some(Unrepeatable::Unlisted)),
                named_as(Some("reddens"), None),
                named_as(None, None)
            ]
        );
        let every = [
            Unrepeatable::Check,
            Unrepeatable::Property,
            Unrepeatable::Unrecorded,
            Unrepeatable::Unlisted,
            Unrepeatable::Beyond,
            Unrepeatable::Spent,
        ];
        // The verdict file holds why as data, a keyword each, read back
        // as written.
        let keywords = every.map(|why| atomos_json::to_string(&why).expect("written"));
        assert_eq!(
            keywords,
            [
                r#""check""#,
                r#""property""#,
                r#""unrecorded""#,
                r#""unlisted""#,
                r#""beyond""#,
                r#""spent""#,
            ]
        );
        assert_eq!(
            keywords
                .each_ref()
                .map(|keyword| { atomos_json::from_str::<Unrepeatable>(keyword).expect("read") }),
            every
        );
        // The job's log says it in words.
        assert_eq!(
            every.map(|why| why.to_string()),
            [
                "it is a check of a program without libtest, which no run can ask for by its name"
                    .to_owned(),
                "it is a property's failure, whose input a run by its name draws anew".to_owned(),
                "the run kept no start of its program".to_owned(),
                "its program lists no test of its name".to_owned(),
                format!("it came after the first {REPEATED_AT_MOST} failures of its job"),
                "the judging's share of the job's deadline was spent first".to_owned(),
            ]
        );
    }

    /// Verifies: REQ-CI-603, REQ-CI-674. Technique: decision table over a
    /// failure -- held by the quarantine or not, by its identity or one of
    /// another kind of target, the same cause or another, in force or past
    /// its last day, failing some repetitions or all -- the oracle 0259 §9
    /// and decision 0424 point 5: a flaky test held for its cause, before
    /// its row's last day or past it, is quarantined and makes the job
    /// quarantined, no run judging the day; every other combination leaves
    /// it failed.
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
        // Past its last day: held as before it -- the landing judges the
        // day, never the run.
        let expired = judged(&log(&["closes"], &[]), &held, "2026-12-31", 1);
        assert_eq!(expired.tests[0].class, Some(Class::Quarantined));
        assert!(expired.quarantined.is_some());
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

    /// Verifies: REQ-CI-781, REQ-CI-6230. Technique: state transition of
    /// one listed test over its days -- in (red the day after it entered),
    /// green, red on its last day, red one day past it, red a week past it.
    /// Oracle: decision 0358 -- a listed red is run again and named, never
    /// counted silently green -- and decision 0424 points 3 and 5: dates
    /// are judged at the landing, never in a stage, so past its last day a
    /// run honours the row as before it and says that it holds the
    /// landings that change its crate. Breaker: `holds` reading the day
    /// again turns the run past it flaky, and this test red.
    #[test]
    fn a_listed_test_is_named_while_it_stands_and_honoured_past_its_last_day() {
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
        assert!(
            last_day.quarantined.as_ref().is_some_and(
                |named| named[0].contains("in quarantine until 2026-12-30, mended by M0.180")
            ),
            "{:?}",
            last_day.quarantined
        );
        for day in ["2026-12-31", "2027-01-06"] {
            let past = judged(&red, &held, day, 1);
            assert_eq!(past.tests[0].class, Some(Class::Quarantined), "{day}");
            let named = past.quarantined.expect("named");
            assert!(
                named[0].contains(
                    "in quarantine, past its last day 2026-12-30: it holds the landings that \
                     change atomos-files, mended by M0.180"
                ),
                "{day}: {named:?}"
            );
        }
    }

    /// Verifies: REQ-CI-606, REQ-CI-653. Technique: equivalence
    /// partitioning of a failure by its program's own listing -- named in
    /// it, not named, the listing unknown -- and of `--list --format
    /// terse`'s lines. Oracle: archreview-r76 R76-7 and libtest's listing
    /// -- a failure its program does not list stands in the verdict,
    /// unrepeated because a run by its name would run nothing, and keeps
    /// the job from its quarantine; one it lists is run again.
    #[test]
    fn a_failure_its_program_does_not_list_stands_unrepeated() {
        let held = [entry("closes")];
        let read = super::log::read(&log(&["closes", "moves"], &[]));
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
            [
                (
                    Some("closes".to_owned()),
                    Some(Class::Quarantined),
                    2,
                    REPETITIONS
                ),
                (
                    Some("moves".to_owned()),
                    Some(Class::Unrepeated(Unrepeatable::Unlisted)),
                    1,
                    1
                ),
            ]
        );
        assert_eq!(verdict.quarantined, None);
        assert_eq!(
            verdict
                .failed()
                .into_iter()
                .map(|failed| (failed.test, failed.unrepeated))
                .collect::<Vec<_>>(),
            [(Some("moves".to_owned()), Some(Unrepeatable::Unlisted))]
        );
        // Where the program cannot list its tests, every failure is run
        // again.
        let unknown = judged_listing(&|_| None);
        assert_eq!(
            classes(&unknown),
            [
                (
                    Some("closes".to_owned()),
                    Some(Class::Quarantined),
                    2,
                    REPETITIONS
                ),
                (Some("moves".to_owned()), Some(Class::Flaky), 2, REPETITIONS),
            ]
        );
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
            Some(Class::Unrepeated(Unrepeatable::Beyond))
        );
        let unstarted = judged_of(
            &log(&["closes"], &[]),
            &[],
            "2026-12-24",
            1,
            &BTreeMap::new(),
        );
        assert_eq!(
            unstarted.tests[0].class,
            Some(Class::Unrepeated(Unrepeatable::Unrecorded))
        );
        let own = judged(
            &format!(
                "     Running {PROGRAM}\nFAILED: a check\nerror: test failed: {PROGRAM} of atomos-files ended with status 1\n"
            ),
            &[],
            "2026-12-24",
            0,
        );
        assert_eq!(
            own.tests[0].class,
            Some(Class::Unrepeated(Unrepeatable::Check))
        );
        // A property's failure: proptest says the input it shrank it to,
        // which a run by its name draws anew.
        let property = judged(
            &format!(
                "     Running {PROGRAM}
---- p stdout ----
thread 'p' (1) panicked at {SITE}:
Test failed: x; minimal failing input: 3
error: test failed: {PROGRAM} of atomos-files ended with status 101
"
            ),
            &[],
            "2026-12-24",
            0,
        );
        assert_eq!(
            property.tests[0].class,
            Some(Class::Unrepeated(Unrepeatable::Property))
        );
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
            features: Vec::new(),
        };
        let whole = whole(&start, Path::new("/r/repeated")).said();
        assert!(
            whole.contains(
                "/w/t-01 --quiet --skip slow filter --exact --ignored --format terse \
                 --test-threads 4 --nocapture"
            ),
            "{whole}"
        );
        let said = alone(&start, "a::b", Path::new("/r/repeated"), None).said();
        assert!(
            said.contains(
                "/w/t-01 --skip slow --test-threads 4 --nocapture a::b --exact --include-ignored"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6132. Technique: scenario. Oracle: specification.
    /// A failed test's repetition told how the runner ran the run it failed
    /// in, over what its recorded environment says, and its recorded word
    /// kept where the list was not read.
    #[test]
    fn a_repetition_is_told_whether_its_test_ran_beside_others() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let program = directory.path().join("t-01");
        atomos_testkit::executable::write(
            &program,
            "#!/bin/sh\nprintf %s \"${ATOMOS_TEST_PROCESS-untold}\"\n",
            0o755,
        );
        let start = Recorded {
            program: program.display().to_string(),
            arguments: Vec::new(),
            directory: "/".to_owned(),
            environment: BTreeMap::from([(forking::VARIABLE.to_owned(), "recorded".to_owned())]),
            built: BTreeMap::new(),
            target: None,
            features: Vec::new(),
        };
        for (sharing, told) in [
            (Some(Sharing::Shared), "shared"),
            (Some(Sharing::Alone), "alone"),
            (None, "recorded"),
        ] {
            let said = alone(&start, "a::b", directory.path(), sharing)
                .output(atomos_testkit::timeout::Timeout::Start.duration())
                .expect("the repetition");
            assert_eq!(String::from_utf8_lossy(&said.output), told, "{sharing:?}");
        }
    }

    /// Verifies: REQ-CI-6132. Technique: error guessing -- the list of the
    /// tests that start a process, read and then unreadable where a job is
    /// judged. Oracle: the requirement -- a test the list names is told it
    /// runs alone, and passes so: flaky; where the list cannot be read,
    /// every repetition is told `shared`, a start refused beside other
    /// tests stays broken, and the verdict says why.
    #[test]
    fn a_list_that_cannot_be_read_is_said_and_its_repetitions_told_shared() {
        let root = tempfile::tempdir().expect("a directory");
        let program = root.path().join("closer-01");
        atomos_testkit::executable::write(
            &program,
            "#!/bin/sh\ncase \"$*\" in *--list*) printf 'closes: test\\n\\n1 test, 0 \
             benchmarks\\n'; exit 0 ;; esac\ntest \"$ATOMOS_TEST_PROCESS\" = shared && exit 101\n\
             echo 'test closes ... ok'\n",
            0o755,
        );
        let program = program.display();
        let log_path = root.path().join("affected-legacy.log");
        std::fs::write(
            &log_path,
            format!(
                "     Running {program}\ntest closes ... FAILED\nerror: test failed: {program} of \
                 atomos-files ended with status 101\n"
            ),
        )
        .expect("written");
        std::fs::create_dir(root.path().join(super::STARTS)).expect("made");
        std::fs::write(
            root.path().join("programs/1-a-0.recorded"),
            format!(
                "{{\"program\":\"{program}\",\"arguments\":[],\"directory\":\"/\",\
                 \"environment\":{{\"CARGO_PKG_NAME\":\"atomos-files\"}}}}\n"
            ),
        )
        .expect("written");
        std::fs::create_dir(root.path().join("ci")).expect("made");
        let list = root.path().join(forking::LIST);
        std::fs::write(
            &list,
            "# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n\
             atomos-files\ttest/closer\tcloses\t-\tstarts sh\n",
        )
        .expect("written");
        let read = super::judged(&Judging {
            log: &log_path,
            ..judging(root.path(), "2026-12-24")
        });
        assert_eq!(read.tests[0].class, Some(Class::Flaky));
        assert_eq!(read.unread, None);
        std::fs::write(&list, "atomos-files\ttest/closer\tcloses\n").expect("written");
        let unread = super::judged(&Judging {
            log: &log_path,
            ..judging(root.path(), "2026-12-24")
        });
        assert_eq!(unread.tests[0].class, Some(Class::Broken));
        assert!(
            unread
                .unread
                .as_deref()
                .is_some_and(|why| why.contains(forking::LIST)),
            "{:?}",
            unread.unread
        );
    }

    /// Verifies: REQ-CI-603. Technique: equivalence partitioning of a
    /// repetition's end -- passed and said so, a `should_panic` test
    /// passed with its mode said after its name, ended well saying nothing
    /// (a filter that ran no test), failed with its panic, failed saying
    /// nothing. Oracle: libtest's `test <name> ... ok`, with ` - should
    /// panic` after a `should_panic` test's name, and its panic's form.
    #[test]
    fn a_repetition_passes_only_where_libtest_said_the_test_passed() {
        assert_eq!(super::repetition("test a::b ... ok\n", "a::b", true), None);
        assert_eq!(
            super::repetition(
                "\nrunning 1 test\ntest a::b - should panic ... ok\n\ntest result: ok.\n",
                "a::b",
                true
            ),
            None
        );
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
        let header = "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t[measures:]\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n";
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

    /// Verifies: REQ-CI-6152, REQ-CI-6230. Technique: state transition of a
    /// landed row naming the failed test over its days -- the day after it
    /// entered, its last day, the day after, a week after -- each judged
    /// with the rows a run honours of a list and base that both hold it.
    /// Oracle: decision 0438 (no run honours a landed row) and decision
    /// 0424 point 5 (a row's day is judged at the landing alone): the
    /// landed test fails every run it fails, before its last day and after
    /// it alike.
    #[test]
    fn a_landed_row_is_honoured_by_no_run_before_or_after_its_day() {
        let list = format!(
            "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t\
             [measures:]\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n\
             atomos-files/test/window/closes\t{}\tkind: landed\tclass: other, a window's race\t\
             captured: 0123456789abcdef0123456789abcdef01234567 a\towner: 00-x\t\
             entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.8\twhy\n",
            signature(SITE, MESSAGE)
        );
        let entries = super::honoured(Some(&list), Some(&list));
        assert_eq!(entries, []);
        for day in ["2026-12-24", "2026-12-30", "2026-12-31", "2027-01-06"] {
            let verdict = judged(&log(&["closes"], &[]), &entries, day, 1);
            assert_eq!(verdict.tests[0].class, Some(Class::Flaky), "{day}");
            assert_eq!(verdict.quarantined, None, "{day}");
        }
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
        assert_eq!(
            verdict.tests[0].class,
            Some(Class::Unrepeated(Unrepeatable::Unrecorded))
        );
        assert_eq!(verdict.quarantined, None);
    }

    /// Verifies: REQ-CI-603, REQ-CI-606. Technique: scenario -- a job's
    /// log and its run on disk, its failed test's start kept: a program
    /// that fails whatever it is asked, the judging's share spent, a
    /// program gone. Oracle: 0259 section 9 -- run again under its start
    /// it is broken; with no time left it is unrepeated and says so; a
    /// repetition that cannot start is a failure, never a pass.
    #[test]
    fn a_job_s_failure_whose_start_is_kept_is_run_again() {
        let root = tempfile::tempdir().expect("a directory");
        let log_path = root.path().join("affected-legacy.log");
        // A program that fails whatever it is asked, its start kept: run
        // again four times, it failed five of five, broken -- its
        // repetitions told as the runner's list says it ran.
        std::fs::create_dir(root.path().join("ci")).expect("made");
        std::fs::write(
            root.path().join(forking::LIST),
            "# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n",
        )
        .expect("written");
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
            [(
                Some("closes".to_owned()),
                Some(Class::Unrepeated(Unrepeatable::Spent)),
                1,
                1
            )]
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

    /// The kept log of archreview-r76 R76-7: atomos-bus's tests `ownership`,
    /// `program` and `transcripts` and atomos-ci's `doctests` as the
    /// `affected` job of uiunicode's stage 2 of 2026-12-27 01:24 ran them,
    /// its paths moved below `/w`. One real failure, atomos-bus's, its
    /// name padded as libtest-mimic pads it; and the doc tests' stand-ins,
    /// failing in the runs atomos-ci's test started on purpose.
    const KEPT: &str = include_str!("../../tests/fixtures/verdict/uiunicode-affected.log");

    /// The program of the kept log's one real failure.
    const BUS: &str = "/w/debug/build/atomos-bus/b108195be886f3c8/out/program-b108195be886f3c8";

    /// The tests of each program's own run in the kept log, by its file's
    /// name, as its result lines name them.
    const KEPT_OWN: &[(&str, &[&str])] = &[
        (
            "ownership-6d0fb7c1abfc7dfb",
            &[
                "a_session_bus_permits_unlisted_names_and_keeps_listed_ones_to_their_users",
                "the_system_bus_refuses_every_name_its_policy_does_not_give",
            ],
        ),
        (
            "program-b108195be886f3c8",
            &[
                "the_broker_s_filter_lets_fcntl_read_a_descriptor_s_own_flags_alone",
                "the_launched_broker_runs_confined",
                "a_sighup_and_a_reload_config_compile_the_policy_again",
                "a_client_whose_process_ends_before_hello_is_refused_alone",
                "the_launcher_s_end_ends_the_broker",
                "landlock_refuses_a_file_under_the_broker_s_layer_and_without_it_the_file_opens",
                "a_launcher_from_whom_the_machine_s_processes_are_hidden_refuses_to_start",
                "a_launcher_started_wrongly_ends_and_says_why",
                "the_broker_drops_every_capability_it_was_started_with",
                "the_broker_s_end_ends_the_launcher_and_is_said",
                "a_connection_whose_process_is_gone_when_accepted_is_refused_and_said",
                "a_policy_handed_again_is_what_the_next_request_meets",
                "a_broker_whose_controller_or_socket_fails_ends_and_says_why",
                "the_broker_s_list_is_the_trace_of_its_work",
                "a_broker_not_told_its_bus_ends_and_says_why",
                "every_client_s_transcript_is_answered_by_the_launched_bus_byte_for_byte",
                "a_connection_judged_unidentified_or_late_is_refused_and_said",
            ],
        ),
        (
            "transcripts-68b6de8f606e4e13",
            &[
                "the_files_kept_are_the_transcripts_named",
                "every_client_s_transcript_is_written_back_byte_for_byte",
            ],
        ),
        (
            "doctests-ed4f2d8689ce9d68",
            &["each_compile_fail_block_fails_the_job_once_its_type_is_send"],
        ),
    ];

    /// The program whose test ran the stand-ins' doc tests.
    const DOCTESTS: &str =
        "/w/debug/build/atomos-ci/ed4f2d8689ce9d68/out/doctests-ed4f2d8689ce9d68";

    /// The start of `program` of `package`'s target `target`, as the runner
    /// records it.
    fn recorded(program: &str, package: &str, target: &str) -> (String, Recorded) {
        (
            program.to_owned(),
            Recorded {
                program: program.to_owned(),
                arguments: Vec::new(),
                directory: "/w".to_owned(),
                environment: BTreeMap::from([("CARGO_PKG_NAME".to_owned(), package.to_owned())]),
                built: BTreeMap::new(),
                target: Target::of(target),
                features: Vec::new(),
            },
        )
    }

    /// Verifies: REQ-CI-606, REQ-CI-653, REQ-CI-603. Technique: scenario
    /// over a kept log (archreview-r76 R76-7) -- a build directory's
    /// program's failure, its name padded, beside a test's children's
    /// failures -- judged with each program's listing as it lists its
    /// tests, then with one that names nothing of the failure, as the
    /// padded name once met it. Oracle: the log's frames as libtest writes
    /// them -- one test of atomos-bus failed in its program's own run; the
    /// stand-ins failed in runs a test of atomos-ci started -- and 0259
    /// section 9: the one failure is judged, run again and broken, or named
    /// unrepeated, never passed over.
    #[test]
    fn a_kept_log_s_one_failure_is_judged_and_its_children_s_are_not() {
        let read = super::log::read(KEPT);
        let failure = "a_connection_judged_unidentified_or_late_is_refused_and_said";
        let starts = BTreeMap::from([
            recorded(BUS, "atomos-bus", "test/program"),
            recorded(DOCTESTS, "atomos-ci", "test/doctests"),
        ]);
        // Each program lists the tests its own run says it ran: its own
        // tests, as the kept log's own lines name them.
        let own = |start: &Recorded| {
            KEPT_OWN
                .iter()
                .find(|(program, _)| start.program.ends_with(program))
                .map(|(_, names)| names.iter().map(|name| (*name).to_owned()).collect())
        };
        let judged_listing = |listed: &dyn Fn(&Recorded) -> Option<BTreeSet<String>>| {
            judge(
                &Said::of(&read, &read),
                &judging(Path::new("/nowhere"), "2026-12-27"),
                &[],
                &starts,
                &Asking {
                    repeated: &|_, _| failing(REPETITIONS - 1, "-: -"),
                    listed,
                    evidence: &|_, _, _| None,
                },
            )
        };
        let verdict = judged_listing(&own);
        // Every test of the four programs' own runs, and none of the
        // stand-ins'.
        assert_eq!(
            verdict
                .tests
                .iter()
                .map(|test| (
                    test.file.rsplit('/').next().unwrap_or_default(),
                    test.test.as_deref().unwrap_or_default()
                ))
                .collect::<BTreeSet<_>>(),
            KEPT_OWN
                .iter()
                .flat_map(|(program, names)| names.iter().map(move |name| (*program, *name)))
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            verdict.failed(),
            [super::program::Failed {
                krate: Some("atomos-bus".to_owned()),
                program: "program".to_owned(),
                test: Some(failure.to_owned()),
                unrepeated: None,
            }]
        );
        let judged = verdict
            .tests
            .iter()
            .find(|test| test.test.as_deref() == Some(failure))
            .expect("the failure");
        assert_eq!(
            (
                judged.class,
                judged.runs,
                judged.failures,
                judged.file.as_str()
            ),
            (Some(Class::Broken), REPETITIONS, REPETITIONS, BUS)
        );
        // A listing that names nothing of it -- the padded name its log
        // once gave it: it stands, named with why it was not run again.
        let unlisted = judged_listing(&|start: &Recorded| {
            own(start).map(|names| names.into_iter().filter(|name| name != failure).collect())
        });
        assert_eq!(
            unlisted.failed(),
            [super::program::Failed {
                krate: Some("atomos-bus".to_owned()),
                program: "program".to_owned(),
                test: Some(failure.to_owned()),
                unrepeated: Some(Unrepeatable::Unlisted),
            }]
        );
    }

    /// The name of the test `index` draws: the program's own `own_<n>` for
    /// the first six, a child's own `child_<n>` beyond.
    fn drawn(index: usize) -> String {
        if index < 6 {
            format!("own_{index}")
        } else {
            format!("child_{}", index - 6)
        }
    }

    /// The lines of a run libtest writes of `tests`, each by the name it
    /// draws and failed or not, `heading` writing a failure's heading.
    fn run_of(tests: &[(String, bool)], heading: &dyn Fn(&str) -> String) -> Vec<String> {
        let mut lines = vec![String::new(), format!("running {} tests", tests.len())];
        for (name, failed) in tests {
            lines.push(format!(
                "test {name} ... {}",
                if *failed { "FAILED" } else { "ok" }
            ));
        }
        let failed: Vec<&String> = tests
            .iter()
            .filter(|(_, failed)| *failed)
            .map(|(name, _)| name)
            .collect();
        if !failed.is_empty() {
            lines.extend([String::new(), "failures:".to_owned(), String::new()]);
            for name in &failed {
                lines.extend([
                    heading(name),
                    format!("thread '{name}' (2) panicked at src/{name}.rs:1:1:"),
                    "it failed".to_owned(),
                    String::new(),
                ]);
            }
            lines.push("failures:".to_owned());
            lines.extend(failed.iter().map(|name| format!("    {name}")));
            lines.push(String::new());
        }
        lines.push(format!(
            "test result: {}. {} passed; {} failed",
            if failed.is_empty() { "ok" } else { "FAILED" },
            tests.len() - failed.len(),
            failed.len()
        ));
        lines
    }

    /// How [`framed`] writes a program's log.
    #[derive(Debug, Clone, Copy)]
    struct Framing {
        /// Its failures' headings as libtest-mimic writes them.
        mimic: bool,
        /// A child's run in its first failure's printed output.
        nested: bool,
        /// The last child's run cut short, its `test result:` never said,
        /// and the first test of its own failing.
        cut: bool,
    }

    /// A program's log as libtest writes it: its own run of `own` -- each
    /// test failed or not, its name padded by so many spaces and written
    /// with the mode of a `should_panic` test or not -- and the runs of
    /// `children` its tests started, their lines and its own results
    /// interleaved as `order` draws, written as `framing` says; and the
    /// names its own run failed.
    fn framed(
        own: &[(bool, usize, bool)],
        children: &[Vec<(usize, bool)>],
        order: &[usize],
        framing: Framing,
    ) -> (String, BTreeSet<String>) {
        let Framing { mimic, nested, cut } = framing;
        let cut = cut && !children.is_empty();
        let libtest = |name: &str| format!("---- {name} stdout ----");
        let failed: Vec<String> = own
            .iter()
            .enumerate()
            .filter(|(index, (failed, _, _))| *failed || (cut && *index == 0))
            .map(|(index, _)| drawn(index))
            .collect();
        let mut sources: Vec<std::collections::VecDeque<String>> = vec![
            own.iter()
                .enumerate()
                .map(|(index, (failed, pad, panics))| {
                    // libtest pads the name, then says the mode after it.
                    format!(
                        "test {}{}{} ... {}",
                        drawn(index),
                        " ".repeat(*pad),
                        if *panics { " - should panic" } else { "" },
                        if *failed || (cut && index == 0) {
                            "FAILED"
                        } else {
                            "ok"
                        }
                    )
                })
                .collect(),
        ];
        for child in children {
            let tests: Vec<(String, bool)> = child
                .iter()
                .map(|(index, failed)| (drawn(*index), *failed))
                .collect();
            sources.push(run_of(&tests, &libtest).into());
        }
        if cut && let Some(last) = sources.last_mut() {
            last.pop_back();
        }
        let mut lines = vec![
            "     Running /w/deps/t-01".to_owned(),
            String::new(),
            format!("running {} tests", own.len()),
        ];
        // Each line from a source with lines left, as the next draw picks
        // it; the draws spent, from the first such source.
        let mut draws = order.iter();
        loop {
            let open: Vec<usize> = (0..sources.len())
                .filter(|at| !sources[*at].is_empty())
                .collect();
            let Some(&first) = open.first() else {
                break;
            };
            let at = draws.next().map_or(first, |draw| open[draw % open.len()]);
            lines.extend(sources[at].pop_front());
        }
        if failed.is_empty() {
            lines.push("test result: ok.".to_owned());
        } else {
            lines.extend([String::new(), "failures:".to_owned(), String::new()]);
            for (index, name) in failed.iter().enumerate() {
                lines.push(if mimic {
                    format!("---- {name} ----")
                } else {
                    libtest(name)
                });
                if nested && index == 0 {
                    lines.extend(run_of(&[(name.clone(), true)], &libtest));
                }
                lines.extend([
                    format!("thread '{name}' (1) panicked at src/own.rs:1:1:"),
                    "the program's own".to_owned(),
                    String::new(),
                ]);
            }
            lines.push("failures:".to_owned());
            lines.extend(failed.iter().map(|name| format!("    {name}")));
            lines.push(String::new());
            lines.push("test result: FAILED.".to_owned());
            lines.push(
                "error: test failed: /w/deps/t-01 of atomos-a ended with status 101".to_owned(),
            );
        }
        (lines.join("\n") + "\n", failed.into_iter().collect())
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-606, REQ-CI-653. Technique: property over
        /// generated interleavings of libtest's frames -- a program's own
        /// run, its names padded and with libtest's mode, the runs of its
        /// tests' children said between its results and overlapping, their
        /// tests named as its own are, a child's run in a failed test's
        /// printed output, libtest's and libtest-mimic's headings, a
        /// child's run cut short. Oracle: libtest's frame grammar as
        /// verdict/log.rs states it -- the tests the verdict names failed
        /// are exactly those the program's own run failed, none inside
        /// another test's frame and none dropped; where a child's run was
        /// left open, every one its run listed last, beside them only a
        /// child's failure a run's end that could be the program's listed
        /// (the coordinator's ruling: name both, never choose), and the
        /// program's failure stands unnamed beside them.
        #[test]
        fn the_verdict_names_exactly_the_failures_of_the_program_s_own_run(
            own in proptest::collection::vec(
                (proptest::bool::ANY, 0..4usize, proptest::bool::ANY),
                1..6,
            ),
            children in proptest::collection::vec(
                proptest::collection::vec((0..9usize, proptest::bool::ANY), 1..4),
                0..3,
            ),
            order in proptest::collection::vec(0..8usize, 0..40),
            mimic in proptest::bool::ANY,
            nested in proptest::bool::ANY,
            cut in proptest::bool::ANY,
        ) {
            let (text, failed) =
                framed(&own, &children, &order, Framing { mimic, nested, cut });
            let cut = cut && !children.is_empty();
            let read = super::log::read(&text);
            let verdict = judge(
                &Said::of(&read, &read),
                &judging(Path::new("/nowhere"), "2026-12-27"),
                &[],
                &BTreeMap::new(),
                &Asking {
                    repeated: &|_, _| Vec::new(),
                    listed: &|_| None,
                    evidence: &|_, _, _| None,
                },
            );
            let named: Vec<Option<String>> =
                verdict.failed().into_iter().map(|failed| failed.test).collect();
            let unnamed = named.iter().filter(|named| named.is_none()).count();
            let names: BTreeSet<String> = named.iter().flatten().cloned().collect();
            // Each failure named once.
            proptest::prop_assert_eq!(names.len(), named.len() - unnamed, "{}", text);
            if cut {
                // A child's run left open: every failure of the program's
                // own is named by the list its run ended with; a run's end
                // of a child's that could as well be the program's last is
                // read too, never one chosen, so a name beside them is a
                // child's failure; and the program's failure stands unnamed
                // beside them.
                let children_failed: BTreeSet<String> = children
                    .iter()
                    .flatten()
                    .filter(|(_, failed)| *failed)
                    .map(|(index, _)| drawn(*index))
                    .collect();
                proptest::prop_assert!(failed.is_subset(&names), "{}", text);
                proptest::prop_assert!(
                    names.is_subset(&failed.union(&children_failed).cloned().collect()),
                    "{}",
                    text
                );
                proptest::prop_assert_eq!(unnamed, 1, "{}", text);
            } else {
                // None but the program's own, and none dropped.
                proptest::prop_assert_eq!(names, failed, "{}", text);
                proptest::prop_assert_eq!(unnamed, 0, "{}", text);
            }
        }
    }
}
