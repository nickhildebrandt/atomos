// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask first-answer`: a change's first answer, in a minute or a
//! few where stage 2 takes most of an hour -- the first red under 75 s on
//! a dozen crates, in 1.5 to 4 minutes on some 260 (roadmap M0.557; the
//! study qualityconcept's T1) -- a step inside decision 0059's "the
//! development machine runs stages 1 and 2", never a stage of its own: it
//! lands nothing, judges nothing otherwise than stage 2 and holds no rule,
//! list or table. It is a selection of what stage 2's affected tests run,
//! in the order that answers first:
//!
//! 1. **The crates the change affects**, by the affected stage's selection
//!    ([`crate::affected`]) against the base stage 2 compares with
//!    (`ATOMOS_AFFECTED_BASE`, or the driver's own,
//!    [`crate::base::resolved`]), each given its **distance** from the
//!    change ([`distances`]): the crates the change edits are 0, each crate
//!    that uses one of them -- a dependency of any kind -- one more. Until
//!    01-cirust6b's port asks both alike, a rename counts at its old path
//!    too and a library is the one cargo's metadata names, where stage 2
//!    reads a rename's new path alone and a library by its `src/lib.rs`
//!    (docs/ci.md).
//! 2. **Checked**: `cargo check --locked` over them, their libraries,
//!    programs and tests, with the words stage 2's affected tests are built
//!    with ([`words`]); a crate that does not compile is the answer, before
//!    any test.
//! 3. **Their tests**, the libraries', programs' and integration tests'
//!    (L1-L2; stage 2's oracle groups, the network's and the
//!    feature-gated suites stay stage 2's): recorded as stage 2's step
//!    records them -- the same cargo command and the same revision stated
//!    (decision 0068), so the same build, which stage 2 then finds warm --
//!    and run by decision 0144's runner side by side, the nearest first
//!    ([`crate::programs::schedule::Order`]), ending at the first program
//!    that ends red; ordered and bounded by stage 2's histories of the
//!    programs' times, which it reads and never writes, so that it moves
//!    nothing that decides a landing ([`schedule::Setting::kept_with`]).
//! 4. **A red judged as stage 2 judges it** ([`crate::verdict::judged`]):
//!    each failed test run again, broken or flaky told apart, a test the
//!    quarantine holds in force not counted but said; the base's own
//!    build, the evidence that calls a red foreign, is stage 2's alone. A
//!    run that passed is judged by nothing, as stage 2's step that passed
//!    shows its job no program's output. Where every failure of the red
//!    that ended the run is one the quarantine holds, the run has no answer
//!    yet: every program runs again, as stage 2 runs them, to its end
//!    ([`answer_of`]). Each red test is said with the command that repeats
//!    it, on this machine, where its programs are, as a stage's verdict
//!    says it ([`crate::verdict::rerun::Repeater::repeated`], in the one
//!    form [`crate::verdict::rerun::line`]), or why none does: the run is
//!    kept as every run of the driver is, `target/ci/<run>/`, its log and
//!    its programs' starts.
//!    A test program past its deadline is red with the test it was running
//!    named but no such command, which finds a test by its result line --
//!    roadmap M0.689's to give.
//!
//! It ends with one verdict line on standard output, which names what to
//! run next -- stage 2 ([`STAGE_TWO`]) after a green one -- and the
//! driver's exit codes: 0 green, 1 red, 2 green but for a quarantined test
//! or with no test at all, 3 a usage error, 128 and the signal's number
//! where one ended it, at any step.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use atomos_output::Output;

use crate::affected::{self, Selection};
use crate::deps::metadata::{self, Members};
use crate::process::{self, Program};
use crate::programs::bound::{self, MachineBound, Network};
use crate::programs::recorded;
use crate::programs::schedule::{self, Order, Setting, StepLine};
use crate::programs::targets;
use crate::verdict::{self, Class, Judged, Judging, log::Came, rerun};

/// The task's name: `cargo xtask first-answer`.
pub const TASK: &str = "first-answer";

/// Stage 2, as a person starts it (CONTRIBUTING §10): what a green first
/// answer names next.
pub const STAGE_TWO: &str = "cargo xtask ci --tier feature";

/// The tier whose selection it runs, and whose histories order and bound
/// its programs: stage 2's, read and never written.
const TIER: crate::model::Tier = crate::model::Tier::Feature;

/// The name of its log in its run's directory, and of the starts of its
/// programs under the run's [`verdict::STARTS`].
const NAME: &str = "first-answer";

/// How long a build -- the check, or the test programs' -- may take: the
/// whole workspace's from nothing, as the flakes stage bounds its own.
const BUILT_WITHIN: Duration = crate::flakes::BUILT_WITHIN;

/// How long `rustc -vV` and `git` may take.
const ASKED_WITHIN: Duration = Duration::from_mins(1);

/// The variable that sets how many test programs run at once.
const JOBS: &str = "ATOMOS_TEST_PROGRAMS_JOBS";

/// Why the first answer could not be given.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory it was started in could not be read.
    #[error("the working directory could not be read")]
    Unplaced(#[source] std::io::Error),
    /// The repository could not be read.
    #[error(transparent)]
    Repository(#[from] crate::repository::Error),
    /// The change has no base to compare with.
    #[error("the change has no base to compare with")]
    Baseless(#[from] crate::base::Baseless),
    /// The base names no commit.
    #[error(
        "the base {base} names no commit: name one in ATOMOS_AFFECTED_BASE, as stage 2 is given it"
    )]
    NoCommit {
        /// The base.
        base: String,
    },
    /// The crates the change affects could not be said.
    #[error(transparent)]
    Affected(#[from] affected::Error),
    /// Cargo could not say the workspace's members.
    #[error(transparent)]
    Members(#[from] metadata::Error),
    /// A program of its own -- cargo, rustc, git -- could not be started,
    /// or ran past its bound.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// `rustc -vV` named no host.
    #[error("rustc -vV names no host, whose runner records the test programs")]
    Hostless,
    /// The run's directory could not be made.
    #[error(transparent)]
    Run(#[from] Box<crate::task::Error>),
    /// A file of the run could not be made, written or read.
    #[error("{} could not be {what}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// Made, written or read.
        what: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The test programs' starts could not be recorded or read.
    #[error(transparent)]
    Recorded(#[from] recorded::Error),
    /// Cargo's messages named no target of a program.
    #[error(transparent)]
    Targets(#[from] targets::Error),
    /// `ci/machine-bound.tsv` could not be read.
    #[error(transparent)]
    Bound(#[from] bound::Error),
    /// The machine could not be measured.
    #[error(transparent)]
    Machine(#[from] crate::machine::Error),
    /// The machine's history could not be found.
    #[error(transparent)]
    History(#[from] crate::history::Error),
    /// What the run leaves out by `ci/obsolete.tsv` could not be said.
    #[error(transparent)]
    Obsolete(#[from] crate::obsolete::Error),
    /// The runner could not run the programs.
    #[error(transparent)]
    Schedule(#[from] schedule::Error),
    /// `ATOMOS_TEST_PROGRAMS_JOBS` holds no count.
    #[error("{JOBS} is {0:?}, not a count of programs at once of at least 1")]
    Jobs(String),
    /// The descriptors the driver was started with could not be kept from
    /// the test programs.
    #[error("the descriptors the driver was started with could not be kept from its programs")]
    Descriptors(#[source] atomos_syscall_process::Errno),
    /// The signals that end a run could not be noted.
    #[error("the signals that end a run could not be noted")]
    Unnoted(#[source] atomos_syscall_process::Errno),
}

/// A crate of the workspace, as the distances read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its package's name.
    pub name: String,
    /// Its directory, from the repository's root.
    pub directory: String,
    /// The crates of the workspace it depends on, of any kind.
    pub uses: BTreeSet<String>,
    /// Whether it has a library, which `--lib` builds.
    pub library: bool,
}

/// The members of `found`, cargo's answer, each with its directory below
/// `root`: none where its manifest lies outside it.
#[must_use]
pub fn members(found: &Members, root: &Path) -> Vec<Member> {
    let names: BTreeSet<&str> = found
        .members()
        .map(|package| package.name.as_str())
        .collect();
    found
        .members()
        .map(|package| Member {
            name: package.name.clone(),
            directory: Path::new(&package.manifest_path)
                .parent()
                .and_then(|directory| directory.strip_prefix(root).ok())
                .map_or_else(String::new, |directory| directory.display().to_string()),
            uses: package
                .dependencies
                .iter()
                .filter(|dependency| names.contains(dependency.name.as_str()))
                .map(|dependency| dependency.name.clone())
                .collect(),
            library: package.targets.iter().any(|target| {
                target
                    .kind
                    .iter()
                    .any(|kind| kind.ends_with("lib") || kind == "proc-macro")
            }),
        })
        .collect()
}

/// The member of `members` whose directory holds `path`, the deepest where
/// directories nest; none for a path in no crate.
#[must_use]
pub fn owner<'a>(path: &str, members: &'a [Member]) -> Option<&'a Member> {
    members
        .iter()
        .filter(|member| {
            !member.directory.is_empty()
                && path
                    .strip_prefix(member.directory.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|member| member.directory.len())
}

/// Each crate of `selected` with its distance from the change of the paths
/// `changed`: 0 for a crate a changed path lies in, one more for each crate
/// that uses one at a distance -- the shortest way, over the dependencies
/// of every kind among the crates selected. A selected crate no such way
/// reaches -- one whose sources read a changed file outside it, or every
/// crate where the change is one every build reads -- is 0 where it uses
/// no other crate so left, and is reached from those otherwise; where only
/// a cycle is left, each of it is 0.
#[must_use]
pub fn distances(
    members: &[Member],
    selected: &[String],
    changed: &[String],
) -> BTreeMap<String, usize> {
    let chosen: BTreeSet<&str> = selected.iter().map(String::as_str).collect();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut dependencies: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for member in members
        .iter()
        .filter(|member| chosen.contains(member.name.as_str()))
    {
        for used in member
            .uses
            .iter()
            .filter(|used| chosen.contains(used.as_str()))
        {
            dependents
                .entry(used.as_str())
                .or_default()
                .push(&member.name);
            dependencies
                .entry(&member.name)
                .or_default()
                .push(used.as_str());
        }
    }
    let mut distance: BTreeMap<String, usize> = BTreeMap::new();
    let mut seeds: Vec<&str> = changed
        .iter()
        .filter_map(|path| owner(path, members))
        .map(|member| member.name.as_str())
        .filter(|name| chosen.contains(name))
        .collect();
    // The crates a changed path lies in first -- none, where no path lies
    // in one -- then, while any is left, those that use none left.
    loop {
        seeds.sort_unstable();
        seeds.dedup();
        for seed in &seeds {
            distance.insert((*seed).to_owned(), 0);
        }
        let mut queue: VecDeque<&str> = seeds.iter().copied().collect();
        while let Some(name) = queue.pop_front() {
            let next = distance[name] + 1;
            for user in dependents.get(name).into_iter().flatten() {
                if distance.get(*user).is_none_or(|known| *known > next) {
                    distance.insert((*user).to_owned(), next);
                    queue.push_back(user);
                }
            }
        }
        let left: Vec<&str> = chosen
            .iter()
            .copied()
            .filter(|name| !distance.contains_key(*name))
            .collect();
        if left.is_empty() {
            return distance;
        }
        let first: Vec<&str> = left
            .iter()
            .copied()
            .filter(|name| {
                dependencies
                    .get(name)
                    .into_iter()
                    .flatten()
                    .all(|used| !left.contains(used))
            })
            .collect();
        seeds = if first.is_empty() { left } else { first };
    }
}

/// The crates of `distances` by their distance, the nearest first, each
/// distance's in order.
#[must_use]
pub fn rings(distances: &BTreeMap<String, usize>) -> Vec<(usize, Vec<&str>)> {
    let mut rings: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
    for (name, distance) in distances {
        rings.entry(*distance).or_default().push(name);
    }
    rings.into_iter().collect()
}

/// The words that select the libraries', programs' and integration tests
/// of `selected` among `members` for cargo, as stage 2's affected tests
/// select them: the workspace less the crates left out -- cargo refuses
/// `--lib` for a crate named that has none, and takes it across a
/// workspace where one crate left has one -- then `--lib` where one
/// selected has a library, `--bins` and `--tests`.
#[must_use]
pub fn words(members: &[Member], selected: &[String]) -> Vec<String> {
    let mut words = vec!["--workspace".to_owned()];
    for member in members
        .iter()
        .filter(|member| !selected.contains(&member.name))
    {
        words.extend(["--exclude".to_owned(), member.name.clone()]);
    }
    if members
        .iter()
        .any(|member| member.library && selected.contains(&member.name))
    {
        words.push("--lib".to_owned());
    }
    words.extend(["--bins".to_owned(), "--tests".to_owned()]);
    words
}

/// `text` as a basic string of TOML, its quotes and backslashes escaped.
fn toml_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The configuration that makes the driver's `programs record` cargo's
/// runner of the host `host`, writing to `recording`: cargo then starts
/// none of the programs, and the runner learns how it would have.
#[must_use]
pub fn runner(host: &str, driver: &Path, recording: &Path) -> String {
    let words = [
        driver.display().to_string(),
        "programs".to_owned(),
        "record".to_owned(),
        recording.display().to_string(),
    ]
    .map(|word| toml_string(&word));
    format!("target.{host}.runner = [{}]", words.join(", "))
}

/// How many programs run at once: `named` -- `ATOMOS_TEST_PROGRAMS_JOBS` --
/// where given, else a quarter of the `cores`, as many as the stages run.
///
/// # Errors
///
/// [`Error::Jobs`]: `named` is no count of at least one.
pub fn jobs(named: Option<&str>, cores: usize) -> Result<usize, Error> {
    match named {
        None => Ok(cores.div_ceil(4).max(1)),
        Some(word) => word
            .parse::<usize>()
            .ok()
            .filter(|jobs| *jobs >= 1 && word.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or_else(|| Error::Jobs(word.to_owned())),
    }
}

/// What a run's programs were: how many, of how many crates, in how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    /// The test programs.
    pub programs: usize,
    /// The crates they are of.
    pub crates: usize,
    /// How long they ran, the nearest first.
    pub took: Duration,
}

/// How a first answer came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Nothing changed that a crate's test reads.
    Nothing {
        /// The base.
        base: String,
    },
    /// A crate does not compile, or its test programs do not build.
    Uncompiled {
        /// What did not: the check, or the test programs' build.
        what: &'static str,
        /// What cargo said of it.
        said: String,
    },
    /// Tests failed: each with the command that repeats it.
    Red {
        /// Each failed test or program said, with its repetition.
        failed: Vec<String>,
        /// The run's log.
        log: PathBuf,
        /// What the failed programs said.
        said: String,
    },
    /// A test program ran past its deadline, and was ended.
    Hung {
        /// The test it was running then, where its output names one.
        test: Option<String>,
        /// The run's log.
        log: PathBuf,
        /// What the program said until then.
        said: String,
    },
    /// Every test passed, but for any in quarantine.
    Green {
        /// The tests that passed.
        tests: usize,
        /// Their programs.
        tally: Tally,
        /// The tests in quarantine that failed, where any did and nothing
        /// else: they fail nothing, and are said.
        quarantined: Vec<String>,
    },
    /// A signal to the driver ended the run.
    Ended {
        /// Its number.
        signal: i32,
    },
}

impl Answer {
    /// The driver's exit code for it: 0 green, 1 red, 2 green but for a
    /// test in quarantine or with no test at all, 128 and the signal's
    /// number where one ended it.
    #[must_use]
    pub fn code(&self) -> u8 {
        match self {
            Self::Nothing { .. } => 0,
            Self::Green {
                tests, quarantined, ..
            } => u8::from(*tests == 0 || !quarantined.is_empty()) * 2,
            Self::Uncompiled { .. } | Self::Red { .. } | Self::Hung { .. } => 1,
            Self::Ended { signal } => u8::try_from(128 + signal).unwrap_or(u8::MAX),
        }
    }

    /// What it relays before its verdict: what cargo or the programs
    /// said of a red; nothing for any other.
    #[must_use]
    pub fn said(&self) -> &str {
        match self {
            Self::Uncompiled { said, .. } | Self::Red { said, .. } | Self::Hung { said, .. } => {
                said
            }
            Self::Nothing { .. } | Self::Green { .. } | Self::Ended { .. } => "",
        }
    }

    /// Its findings, a line each before its verdict: each failed test with
    /// the command that repeats it.
    #[must_use]
    pub fn findings(&self) -> &[String] {
        match self {
            Self::Red { failed, .. } => failed,
            _ => &[],
        }
    }

    /// Its verdict line, which names what to run next.
    #[must_use]
    pub fn verdict(&self) -> String {
        match self {
            Self::Nothing { base } => format!(
                "first answer: nothing changed since {base} that a crate's test reads; \
                 next: {STAGE_TWO}"
            ),
            Self::Uncompiled { what, .. } => format!(
                "first answer: red -- {what} failed, its errors above; next: mend them, then \
                 cargo xtask {TASK} again"
            ),
            Self::Red { failed, log, .. } => format!(
                "first answer: red -- {} failed, each above with the command that repeats it \
                 (the run's log: {}); next: mend it, then cargo xtask {TASK} again",
                counted(failed.len(), "test", "tests"),
                log.display()
            ),
            Self::Hung { test, log, .. } => format!(
                "first answer: red -- {} ran past its deadline and was ended (the run's log: \
                 {}); next: mend it, then cargo xtask {TASK} again",
                test.as_ref().map_or_else(
                    || "a test program".to_owned(),
                    |test| format!("{test}, in a test program,")
                ),
                log.display()
            ),
            Self::Green {
                tests,
                tally,
                quarantined,
            } => {
                let mut said = format!(
                    "first answer: green -- {} checked, {} passed in {}, the nearest first, in \
                     {:.1} s",
                    counted(tally.crates, "crate", "crates"),
                    counted(*tests, "test", "tests"),
                    counted(tally.programs, "program", "programs"),
                    tally.took.as_secs_f64()
                );
                if *tests == 0 {
                    said.push_str(", none of them has a test yet");
                }
                if !quarantined.is_empty() {
                    let _ = write!(said, ", but for {} in quarantine", quarantined.join(", "));
                }
                let _ = write!(said, "; next: stage 2, {STAGE_TWO}");
                said
            }
            Self::Ended { signal } => {
                format!("first answer: none -- signal {signal} ended it; next: start it again")
            }
        }
    }
}

/// `count` and the noun, `one` or `many` as the count is.
fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// What the runner's account of a run came to, before it is judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    /// The answer, whole: past a deadline, or ended by a signal.
    Answered(Answer),
    /// Its tests to be judged: so many passed, and whether a program
    /// ended red.
    Judged {
        /// The tests that passed.
        passed: usize,
        /// Whether a program ended red.
        red: bool,
    },
}

/// What the runner's run came to: its `status`, its step's `done` file and
/// `account`, the `.ran` the run's log at `log` holds -- the log of a
/// program past its deadline read by `late`, as the `done` file names it
/// last.
#[must_use]
pub fn concluded(
    (status, done, account): (u8, &str, &str),
    log: &Path,
    late: &dyn Fn(&str) -> String,
) -> Ran {
    if status != 0 {
        return Ran::Answered(Answer::Ended {
            signal: i32::from(status) - 128,
        });
    }
    // The step's outcome, then its times and counts, and last the log of
    // the program past its deadline, whose path may hold a space
    // (`crate::programs::schedule`).
    let outcome = done.split_whitespace().next();
    if outcome == Some("hung") {
        let said = done
            .trim_end()
            .splitn(8, ' ')
            .nth(7)
            .filter(|named| *named != "-")
            .map_or_else(String::new, late);
        return Ran::Answered(Answer::Hung {
            test: verdict::log::cut_off(&said),
            log: log.to_owned(),
            said,
        });
    }
    let passed = verdict::log::read(account)
        .tests
        .iter()
        .filter(|test| test.came == Came::Passed)
        .count();
    Ran::Judged {
        passed,
        red: outcome != Some("ok"),
    }
}

/// The answer of a red run once judged, where it has one: `whole` where
/// every program ran to its end; the tests that failed said with their
/// repetitions, `failed`, and those the quarantine holds, `held`; `passed`
/// of the tests of `tally` passing; the run's log at `log`, and what its
/// failed programs `said`. None where a run that ended at its first red
/// found no failure but those the quarantine holds: the programs it ended
/// or never started have not answered, and run again, whole. A red is
/// never green but where the quarantine holds its every failure, after a
/// whole run, as stage 2 runs every program; a program red naming no test
/// it could judge is red.
#[must_use]
pub fn answer_of(
    whole: bool,
    (failed, held): (Vec<String>, Vec<String>),
    (passed, tally): (usize, Tally),
    (log, said): (PathBuf, String),
) -> Option<Answer> {
    if !failed.is_empty() {
        return Some(Answer::Red { failed, log, said });
    }
    if !whole {
        return None;
    }
    if held.is_empty() {
        return Some(Answer::Red {
            failed: vec![format!(
                "a test program ended red naming no test that could be judged; its log: {}",
                log.display()
            )],
            log,
            said,
        });
    }
    Some(Answer::Green {
        tests: passed,
        tally,
        quarantined: held,
    })
}

/// The tests of `tests`, a judged job's, the quarantine holds: each said
/// with the row and day that hold it.
#[must_use]
pub fn held(tests: &[Judged]) -> Vec<String> {
    tests
        .iter()
        .filter(|test| test.class == Some(Class::Quarantined))
        .map(|test| {
            format!(
                "{} of {} ({})",
                test.test.as_deref().unwrap_or("a test"),
                test.krate.as_deref().unwrap_or("its crate"),
                test.quarantine.as_deref().unwrap_or("in quarantine")
            )
        })
        .collect()
}

/// The failed tests of `tests` -- a judged job's, as [`verdict::judged`]
/// judged them -- each said with what it was judged and the command that
/// repeats it from the run whose directory is `directory`, in the
/// repository at `root`, as a stage's verdict says it
/// ([`rerun::Repeater::repeated`]): `--program` where its run's log names
/// it in more than one program, or why no command repeats it. A test in
/// quarantine fails nothing, and is passed over; a program that failed
/// naming no test is said with its log.
#[must_use]
pub fn said_failed(tests: &[Judged], directory: &Path, root: &Path) -> Vec<String> {
    let repeater = rerun::Repeater::new(rerun::Repeating {
        run: directory,
        root,
        job: TASK,
        via: None,
    });
    tests
        .iter()
        .filter(|test| test.outcome == "failed" && test.class != Some(Class::Quarantined))
        .map(|test| {
            let crate_name = test.krate.as_deref().unwrap_or("its crate");
            let class = test.class.map_or_else(String::new, |class| {
                format!(
                    ", {}: failed {} of {} runs",
                    class.word(),
                    test.failures,
                    test.runs
                )
            });
            let Some(name) = &test.test else {
                return format!(
                    "{} of {crate_name} failed naming no test{class}; its log: {}",
                    test.program(),
                    directory.join(format!("{NAME}.log")).display()
                );
            };
            let repeat = match repeater.repeated(Some(name), &test.file, test.target.as_ref()) {
                rerun::Repeat::Command(command) => format!("repeat it: {command}"),
                unrepeatable @ rerun::Repeat::Unrepeatable(_) => unrepeatable.to_string(),
            };
            format!(
                "{name} of {crate_name} ({}){class}\n  {repeat}",
                test.program()
            )
        })
        .collect()
}

/// The error of the file at `path`, which could not be `what`: made,
/// written or read.
fn file(path: &Path, what: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::File { path, what, source }
}

/// The driver's own program, which records and runs the test programs.
fn own_program() -> Result<PathBuf, Error> {
    std::env::current_exe().map_err(file(Path::new("/proc/self/exe"), "read"))
}

/// A word `cargo xtask first-answer` was given: it takes none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{TASK} takes no {0}: its base is ATOMOS_AFFECTED_BASE, or the driver's own")]
pub struct Misused(pub String);

/// `first-answer`'s command line read: it takes no word.
///
/// # Errors
///
/// The first word it was given.
pub fn read_command(arguments: &[String]) -> Result<(), Misused> {
    arguments
        .first()
        .map_or(Ok(()), |word| Err(Misused(word.clone())))
}

/// `cargo xtask first-answer`.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    if let Err(misused) = read_command(arguments) {
        output.error(&misused.to_string());
        return ExitCode::from(crate::task::USAGE);
    }
    // Noted, so that a signal ends cargo, the helper, the programs or a
    // repetition at once with their groups -- none outlives the driver --
    // and is the answer, at any step (`crate::process::Waited`).
    let given = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON)
        .map_err(Error::Unnoted)
        .and_then(|()| answered(output));
    let noted = atomos_syscall_process::process::noted_signal()
        .map(atomos_syscall_process::process::Signal::as_raw);
    match or_ended(given, noted) {
        Ok(answer) => {
            output.relayed(answer.said());
            for finding in answer.findings() {
                output.answer(&format!("FAIL  {finding}\n"));
            }
            output.answer(&format!("{}\n", answer.verdict()));
            ExitCode::from(answer.code())
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            output.answer("first answer: none -- it could not be given, as said above\n");
            ExitCode::FAILURE
        }
    }
}

/// `given`, or the end a `signal` noted while it was given is: whatever
/// step it came at, what that step answered or failed of is the signal's.
fn or_ended(given: Result<Answer, Error>, signal: Option<i32>) -> Result<Answer, Error> {
    signal.map_or(given, |signal| Ok(Answer::Ended { signal }))
}

/// The first answer of the repository the working directory is in, each
/// step said on `output`.
fn answered(output: &Output) -> Result<Answer, Error> {
    let here = std::env::current_dir().map_err(Error::Unplaced)?;
    let root = crate::repository::root(&here)?;
    let named = std::env::var(crate::base::VARIABLE).ok();
    let resolved = crate::base::resolved(&root, named.as_deref())?;
    let Some(base) = resolved.commit().map(str::to_owned) else {
        return Err(Error::NoCommit {
            base: resolved.to_string(),
        });
    };
    let (selection, changed) = affected::selected(&root, &base)?;
    let found = metadata::members(&root, "the workspace", &Program::cargo())?;
    let members = members(&found, &root);
    let selected: Vec<String> = match selection {
        Selection::Every => members.iter().map(|member| member.name.clone()).collect(),
        Selection::Crates(crates) => crates,
    };
    if selected.is_empty() {
        return Ok(Answer::Nothing { base });
    }
    let distances = distances(&members, &selected, &changed);
    output.note(&format!(
        "{} since {base}, the nearest first",
        counted(selected.len(), "crate is affected", "crates are affected")
    ));
    for (distance, crates) in rings(&distances) {
        output.note(&format!("  {distance}: {}", crates.join(" ")));
    }
    let words = words(&members, &selected);
    // The revision every cargo of a run builds (decision 0068), so that
    // stage 2 builds nothing again.
    let stated = crate::task::revision(&root).map_err(Box::new)?;
    output.note("checking them: cargo check --locked");
    let checked = isolated(Program::cargo(), &stated)
        .args(["check", "--locked"])
        .args(&words)
        .current_dir(&root)
        .output(BUILT_WITHIN)?;
    if !checked.exit.success() {
        return Ok(Answer::Uncompiled {
            what: "cargo check",
            said: String::from_utf8_lossy(&checked.errors).into_owned(),
        });
    }
    let directory = crate::task::run_directory(&root, output).map_err(Box::new)?;
    let starts = directory.join(verdict::STARTS);
    let results = directory.join(NAME);
    for made in [&starts, &results] {
        std::fs::create_dir_all(made).map_err(file(made, "made"))?;
    }
    let recording = starts.join(format!("{NAME}.recorded"));
    recorded::write(&recording, &[])?;
    let host = host(&root)?;
    let left = crate::obsolete::left_out(&root, named.as_deref(), crate::rules::today())?;
    let left_out: Vec<String> = crate::obsolete::handed(&left)
        .lines()
        .map(str::to_owned)
        .collect();
    output.note("building and recording their test programs: cargo test --locked");
    let built = isolated(
        Program::cargo(),
        &[stated.as_slice(), &crate::task::placing(&directory)].concat(),
    )
    .args(["--config", &runner(&host, &own_program()?, &recording)])
    .args([
        "test",
        "--locked",
        "--message-format=json-render-diagnostics",
    ])
    .args(&words)
    .args(left_out.first().map(|_| "--"))
    .args(&left_out)
    .current_dir(&root)
    .output(BUILT_WITHIN)?;
    if !built.exit.success() {
        return Ok(Answer::Uncompiled {
            what: "the test programs' build",
            said: String::from_utf8_lossy(&built.errors).into_owned(),
        });
    }
    let messages = String::from_utf8_lossy(&built.output);
    let programs = targets::targeted(&recorded::read(&recording)?, &messages)?;
    recorded::write(&recording, &programs)?;
    tested(
        output,
        &root,
        (&directory, &results, &recording),
        programs.len(),
        (distances, named),
    )
}

/// `program` kept from the machine's services as every job of a run is
/// ([`crate::task::kept_from_the_machine`]), and handed the variables
/// `more` beside: the revision stated, and what cargo hands every test
/// program it starts, and so what the runner records of each.
fn isolated(program: Program, more: &[(String, String)]) -> Program {
    crate::task::kept_from_the_machine()
        .iter()
        .chain(more)
        .fold(program, |program, (name, value)| program.env(name, value))
}

/// The host's target, as `rustc -vV` in `root` names it.
fn host(root: &Path) -> Result<String, Error> {
    let said = Program::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .arg("-vV")
        .current_dir(root)
        .output(ASKED_WITHIN)?;
    hosted(&String::from_utf8_lossy(&said.output)).ok_or(Error::Hostless)
}

/// The host `rustc -vV` names in what it `said`.
fn hosted(said: &str) -> Option<String> {
    said.lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
}

/// The runner's setting of a first answer in the repository at `root`, its
/// files in `results`: the machine measured, its history and the tree's --
/// stage 2's, read for the order and the deadlines and never written, so
/// that a first answer moves nothing that decides a landing -- stage 2's
/// tier, the nearest by `distances` first, ending at a red.
fn setting(
    root: &Path,
    results: &Path,
    distances: BTreeMap<String, usize>,
) -> Result<Setting, Error> {
    let machine = crate::machine::measured(&crate::machine::Told::from_environment())?;
    let history = crate::history::Places::from_environment().directory(&machine.key)?;
    let times = root
        .join("target/test-times")
        .join(history.file_name().unwrap_or_default())
        .join("programs.tsv");
    Ok(Setting {
        jobs: jobs(std::env::var(JOBS).ok().as_deref(), machine.cores)?,
        floor: crate::deadline::STEP.floor,
        ceiling: crate::deadline::STEP.unmeasured,
        history: history.join("programs.tsv"),
        times,
        tier: TIER.word().to_owned(),
        kept_with: None,
        results: results.to_owned(),
        driver: own_program()?,
        bound: MachineBound::read(&root.join(crate::flakes::bound::LIST))?,
        order: Order::Nearest(distances),
        ends_at_red: true,
    })
}

/// The recorded programs, so many, run as the module says, in the run's
/// `directory`, the runner's files in `results`, their starts in
/// `recording`, the nearest by `distances` first, and judged against the
/// quarantine its base `named` honours: ending at the first red, and run
/// again whole where that red has no answer yet ([`answer_of`]).
fn tested(
    output: &Output,
    root: &Path,
    (directory, results, recording): (&Path, &Path, &Path),
    programs: usize,
    (distances, named): (BTreeMap<String, usize>, Option<String>),
) -> Result<Answer, Error> {
    let crates = distances.len();
    // What its starter left open across the exec that started it is no
    // test program's: each starts with its standard streams alone.
    atomos_syscall_process::process::close_on_exec_from(3).map_err(Error::Descriptors)?;
    let mut setting = setting(root, results, distances)?;
    let entries = match verdict::program::entries(root, named.as_deref()) {
        Ok((admitted, _)) => admitted,
        Err(unhonoured) => {
            output.note(&format!(
                "the quarantine honoured no row, each failure judged strictly: {}",
                unhonoured.reported()
            ));
            Vec::new()
        }
    };
    let log = directory.join(format!("{NAME}.log"));
    // The tests the quarantine held, in the run that ended at its red and
    // in the whole one after it.
    let mut carried: Vec<String> = Vec::new();
    // The first run ends at its first red; a second, where that red has no
    // answer, runs every program, each run a step of its own number, and
    // always answers ([`answer_of`]).
    loop {
        let step = if setting.ends_at_red { "0" } else { "1" };
        output.note(&if setting.ends_at_red {
            format!(
                "running {}, the nearest first, ending at the first red",
                counted(programs, "test program", "test programs")
            )
        } else {
            "the first red is one the quarantine holds: every program runs, as stage 2 runs \
             them"
                .to_owned()
        });
        let began = Instant::now();
        let status = schedule::run(
            &setting,
            &[StepLine {
                number: step.to_owned(),
                deadline: crate::deadline::STEP.unmeasured,
                recorded: recording.to_owned(),
                network: Network::Own,
            }],
            // A person's command, outside a run: no jobserver, its programs
            // admitted by the machine's load alone.
            &mut crate::programs::pool::Admission::new(None),
            output,
        )?;
        let tally = Tally {
            programs,
            crates,
            took: began.elapsed(),
        };
        let [account, done] = ["ran", "done"].map(|kind| {
            let path = results.join(format!("{step}.{kind}"));
            std::fs::read_to_string(&path).map_err(file(&path, "read"))
        });
        // What a program the run cut short at its red said is none of its
        // own end: judged, as stage 2 never cuts one, it would fail tests
        // the cut failed. The whole account stays in `results`.
        let account = finished(&account?);
        std::fs::write(&log, &account).map_err(file(&log, "written"))?;
        let (passed, red) = match concluded((status, &done?, &account), &log, &late_log) {
            Ran::Answered(answer) => return Ok(answer),
            Ran::Judged { passed, red } => (passed, red),
        };
        // A run that passed is judged by nothing, as stage 2's step that
        // passed shows its job no program's output; the tests the
        // quarantine held in the run before it stay said.
        if !red {
            return Ok(Answer::Green {
                tests: passed,
                tally,
                quarantined: carried,
            });
        }
        output.note("a program ended red: its failed tests are judged as stage 2 judges them");
        let verdict = verdict::judged(&Judging {
            log: &log,
            run: directory,
            root,
            today: verdict::today(),
            stop: Arc::new(AtomicBool::new(false)),
            // The judging's share of the deadline of the step, as of a
            // stage's job.
            until: Instant::now() + crate::deadline::STEP.unmeasured / verdict::JUDGING_SHARE,
            entries: entries.clone(),
            job: TASK,
            base: None,
        });
        let files: BTreeSet<&str> = verdict
            .tests
            .iter()
            .filter(|test| test.outcome == "failed")
            .map(|test| test.file.as_str())
            .collect();
        let now = held(&verdict.tests);
        carried.retain(|test| !now.contains(test));
        carried.extend(now);
        if let Some(answer) = answer_of(
            !setting.ends_at_red,
            (
                said_failed(&verdict.tests, directory, root),
                carried.clone(),
            ),
            (passed, tally),
            (log.clone(), sections(&account, &files)),
        ) {
            return Ok(answer);
        }
        setting.ends_at_red = false;
    }
}

/// The log of a program past its deadline, at `named`; nothing where it
/// cannot be read, as the program said nothing then.
fn late_log(named: &str) -> String {
    std::fs::read_to_string(named).unwrap_or_default()
}

/// The account `ran` of a step without the programs the run cut short at
/// its red: each from the line `Running <program>` that begins it, which
/// [`schedule::CUT_AT_RED`] follows.
#[must_use]
pub fn finished(ran: &str) -> String {
    let mut kept = String::new();
    let mut program = String::new();
    for line in ran.split_inclusive('\n') {
        if begun(line).is_some() {
            kept.push_str(&program);
            program.clear();
        }
        if line.trim_end() == schedule::CUT_AT_RED {
            program.clear();
        } else {
            program.push_str(line);
        }
    }
    kept.push_str(&program);
    kept
}

/// The program whose account `line` begins, as cargo and the runner write
/// it and the log's reader reads it ([`verdict::log::read`]): indented,
/// `Running <program>`; none for a line a program said itself.
fn begun(line: &str) -> Option<&str> {
    line.strip_prefix(' ')
        .and_then(|line| line.trim_start().strip_prefix("Running "))
        .map(str::trim)
}

/// What the programs of `files` said in `ran`, the runner's account of a
/// step -- each program's after the line `Running <program>` that begins
/// it -- in the order they are said there.
#[must_use]
pub fn sections(ran: &str, files: &BTreeSet<&str>) -> String {
    let mut taken = String::new();
    let mut within = false;
    for line in ran.split_inclusive('\n') {
        if let Some(program) = begun(line) {
            within = files.contains(program);
        }
        if within {
            taken.push_str(line);
        }
    }
    taken
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        Answer, Class, Error, Judged, Member, Ran, Tally, distances, file, hosted, jobs, owner,
        read_command, rings, runner, sections, words,
    };

    /// A crate `name` in `crates/<name>`, using `uses`.
    fn member(name: &str, uses: &[&str], library: bool) -> Member {
        Member {
            name: name.to_owned(),
            directory: format!("crates/{name}"),
            uses: uses.iter().map(|used| (*used).to_owned()).collect(),
            library,
        }
    }

    /// A workspace: a leaf `leaf`, a hub `hub` that `mid` uses and `top`
    /// uses through it, `aside` apart, and `reader` that `user` uses.
    fn workspace() -> Vec<Member> {
        vec![
            member("aside", &[], true),
            member("hub", &[], true),
            member("leaf", &[], true),
            member("mid", &["hub"], true),
            member("reader", &[], true),
            member("top", &["mid", "hub"], false),
            member("user", &["reader"], true),
        ]
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Verifies: REQ-CI-6126. Technique: partition of cargo's members -- a
    /// library using a member and a crate outside the workspace, a program
    /// alone, a procedural macro, and a manifest outside the root. Oracle:
    /// cargo's `metadata --no-deps` form.
    #[test]
    fn the_members_are_read_with_their_directories_uses_and_libraries() {
        let said = br#"{
            "packages": [
                {"id": "a", "name": "a", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/crates/a/Cargo.toml",
                 "dependencies": [{"name": "b", "req": "*", "kind": "dev"},
                                  {"name": "serde", "req": "^1"}],
                 "targets": [{"name": "a", "kind": ["lib"], "src_path": "/r/crates/a/src/lib.rs"}]},
                {"id": "b", "name": "b", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/crates/b/Cargo.toml",
                 "targets": [{"name": "b", "kind": ["bin"], "src_path": "/r/crates/b/src/main.rs"}]},
                {"id": "m", "name": "m", "version": "1.0.0", "source": null,
                 "manifest_path": "/r/crates/m/Cargo.toml",
                 "targets": [{"name": "m", "kind": ["proc-macro"], "src_path": "/r/crates/m/src/lib.rs"}]},
                {"id": "o", "name": "o", "version": "1.0.0", "source": null,
                 "manifest_path": "/elsewhere/o/Cargo.toml"}
            ],
            "workspace_members": ["a", "b", "m", "o"],
            "workspace_root": "/r",
            "target_directory": "/r/target"
        }"#;
        let found = crate::deps::metadata::read_members(said).expect("its form");
        let members = super::members(&found, Path::new("/r"));
        assert_eq!(
            members,
            vec![
                Member {
                    directory: "crates/a".to_owned(),
                    ..member("a", &["b"], true)
                },
                Member {
                    directory: "crates/b".to_owned(),
                    ..member("b", &[], false)
                },
                Member {
                    directory: "crates/m".to_owned(),
                    ..member("m", &[], true)
                },
                Member {
                    directory: String::new(),
                    ..member("o", &[], false)
                },
            ]
        );
        // A crate of no directory below the root holds no path.
        assert!(super::owner("crates/x", &members[3..]).is_none());
    }

    /// Verifies: REQ-CI-6126. Technique: equivalence partitioning of where
    /// a path lies -- a crate's file, a nested crate's, a directory beside
    /// a crate's that begins with its name, the root's. Oracle: a path
    /// is the deepest crate's whose directory holds it.
    #[test]
    fn a_path_is_the_deepest_crate_s_that_holds_it() {
        let mut members = workspace();
        members.push(Member {
            directory: "crates/hub/inner".to_owned(),
            ..member("inner", &[], true)
        });
        let owned = |path| owner(path, &members).map(|member| member.name.as_str());
        assert_eq!(owned("crates/hub/src/lib.rs"), Some("hub"));
        assert_eq!(owned("crates/hub/inner/src/lib.rs"), Some("inner"));
        assert_eq!(owned("crates/hubs/src/lib.rs"), None);
        assert_eq!(owned("Cargo.lock"), None);
    }

    /// Verifies: REQ-CI-6126. Technique: scenario over the distances -- an
    /// edit in a leaf, in a hub with users one and two ways away, in two
    /// crates one of which uses the other, a change only a crate's
    /// sources read, and a cycle of dev-dependencies left alone. Oracle:
    /// the shortest way over the dependencies among the crates selected.
    #[test]
    fn crates_are_ordered_by_their_distance_from_the_change() {
        let members = workspace();
        let of = |selected: &[&str], changed: &[&str]| {
            distances(&members, &names(selected), &names(changed))
        };
        let expected = |pairs: &[(&str, usize)]| -> BTreeMap<String, usize> {
            pairs
                .iter()
                .map(|(name, at)| ((*name).to_owned(), *at))
                .collect()
        };
        // A leaf: one crate.
        assert_eq!(
            of(&["leaf"], &["crates/leaf/src/lib.rs"]),
            expected(&[("leaf", 0)])
        );
        // A hub: `top` uses it directly as well as through `mid`.
        assert_eq!(
            of(&["hub", "mid", "top"], &["crates/hub/src/lib.rs"]),
            expected(&[("hub", 0), ("mid", 1), ("top", 1)])
        );
        // Two edited crates, one using the other: both 0.
        assert_eq!(
            of(
                &["hub", "mid", "top"],
                &["crates/hub/src/lib.rs", "crates/mid/src/lib.rs"]
            ),
            expected(&[("hub", 0), ("mid", 0), ("top", 1)])
        );
        // A document `reader`'s library reads, which `user` uses: no crate
        // of the change, so `reader` is first and `user` after it.
        assert_eq!(
            of(&["reader", "user"], &["docs/x.md"]),
            expected(&[("reader", 0), ("user", 1)])
        );
        // A cycle with nothing outside it: each of it first.
        let cycle = vec![member("one", &["two"], true), member("two", &["one"], true)];
        assert_eq!(
            distances(&cycle, &names(&["one", "two"]), &names(&["Cargo.lock"])),
            expected(&[("one", 0), ("two", 0)])
        );
        // Each distance's crates, the nearest first.
        let found = of(&["hub", "mid", "top"], &["crates/hub/src/lib.rs"]);
        assert_eq!(
            rings(&found),
            vec![(0, vec!["hub"]), (1, vec!["mid", "top"])]
        );
    }

    /// Verifies: REQ-CI-6127. Technique: equivalence partitioning -- crates
    /// with a library among them, a program alone, and every crate.
    /// Oracle: stage 2's affected tests' words.
    #[test]
    fn the_selection_is_said_in_stage_2_s_words() {
        let members = vec![
            member("a", &[], true),
            member("b", &[], false),
            member("c", &[], true),
        ];
        assert_eq!(
            words(&members, &names(&["a", "b"])),
            names(&[
                "--workspace",
                "--exclude",
                "c",
                "--lib",
                "--bins",
                "--tests"
            ])
        );
        assert_eq!(
            words(&members, &names(&["b"])),
            names(&[
                "--workspace",
                "--exclude",
                "a",
                "--exclude",
                "c",
                "--bins",
                "--tests"
            ])
        );
        assert_eq!(
            words(&members, &names(&["a", "b", "c"])),
            names(&["--workspace", "--lib", "--bins", "--tests"])
        );
    }

    /// Verifies: REQ-CI-6128. Technique: syntax -- a path with a quote and
    /// a backslash. Oracle: TOML's basic string, as cargo reads `--config`.
    #[test]
    fn the_runner_is_written_as_toml_cargo_reads() {
        assert_eq!(
            runner(
                "x86_64-unknown-linux-gnu",
                Path::new("/t/atomos-xtask"),
                Path::new("/r/a\"b\\c.recorded")
            ),
            "target.x86_64-unknown-linux-gnu.runner = [\"/t/atomos-xtask\", \"programs\", \
             \"record\", \"/r/a\\\"b\\\\c.recorded\"]"
        );
    }

    /// Verifies: REQ-CI-6128. Technique: boundary values -- none named on
    /// 1, 4, 5 and 64 cores, 1 named, 0, a sign and a word. Oracle: the
    /// stages' rule, a quarter of the cores, one at the least.
    #[test]
    fn as_many_programs_run_at_once_as_the_stages_run() {
        assert_eq!(jobs(None, 1).expect("one"), 1);
        assert_eq!(jobs(None, 4).expect("one"), 1);
        assert_eq!(jobs(None, 5).expect("two"), 2);
        assert_eq!(jobs(None, 64).expect("sixteen"), 16);
        assert_eq!(jobs(Some("1"), 64).expect("one"), 1);
        for word in ["0", "+2", "many"] {
            let read = jobs(Some(word), 64);
            assert!(
                matches!(&read, Err(Error::Jobs(said)) if said == word),
                "{word}: {read:?}"
            );
        }
    }

    /// Verifies: REQ-CI-6128. Technique: partition of a runner's account --
    /// a failed program between two that passed, a line of its own that
    /// names a program, and a program not started. Oracle: each program's
    /// lines begin at its indented `Running` line, as the log's reader
    /// reads it.
    #[test]
    fn the_failed_programs_are_taken_from_the_runner_s_account() {
        let ran = "     Running /t/a-1\ntest a ... ok\n     Running /t/b-2\ntest b ... FAILED\n\
                   Running /t/a-1, as the test said\npanicked\nerror: test failed: /t/b-2 of b \
                   ended with status 101\n     Running /t/c-3\n(not started: the run was ended \
                   first)\n";
        let files = ["/t/b-2"].into_iter().collect();
        assert_eq!(
            sections(ran, &files),
            "     Running /t/b-2\ntest b ... FAILED\nRunning /t/a-1, as the test said\npanicked\n\
             error: test failed: /t/b-2 of b ended with status 101\n"
        );
        assert_eq!(sections(ran, &std::collections::BTreeSet::new()), "");
    }

    /// Verifies: REQ-CI-6129. Technique: decision table over the answers --
    /// nothing, uncompiled, red, green, green with no test, green but for a
    /// quarantined test, a signal. Oracle: the driver's exit codes
    /// (0, 1, 2, 128 and the signal), the verdict naming what is next, and
    /// what each says before it.
    #[test]
    fn each_answer_has_the_driver_s_code_and_names_what_comes_next() {
        let green = |tests, quarantined: &[&str]| Answer::Green {
            tests,
            tally: tally(),
            quarantined: names(quarantined),
        };
        let cases: Vec<(Answer, u8, &str, &str, usize)> = vec![
            (
                Answer::Nothing {
                    base: "abc".to_owned(),
                },
                0,
                "first answer: nothing changed since abc that a crate's test reads; next: \
                 cargo xtask ci --tier feature",
                "",
                0,
            ),
            (
                Answer::Uncompiled {
                    what: "cargo check",
                    said: "error[E0425]".to_owned(),
                },
                1,
                "first answer: red -- cargo check failed, its errors above; next: mend them, \
                 then cargo xtask first-answer again",
                "error[E0425]",
                0,
            ),
            (
                Answer::Red {
                    failed: names(&["a"]),
                    log: "/r/first-answer.log".into(),
                    said: "test a ... FAILED".to_owned(),
                },
                1,
                "first answer: red -- 1 test failed, each above with the command that repeats \
                 it (the run's log: /r/first-answer.log); next: mend it, then cargo xtask \
                 first-answer again",
                "test a ... FAILED",
                1,
            ),
            (
                green(3, &[]),
                0,
                "first answer: green -- 1 crate checked, 3 tests passed in 2 programs, the \
                 nearest first, in 1.5 s; next: stage 2, cargo xtask ci --tier feature",
                "",
                0,
            ),
            (
                green(0, &[]),
                2,
                "first answer: green -- 1 crate checked, 0 tests passed in 2 programs, the \
                 nearest first, in 1.5 s, none of them has a test yet; next: stage 2, cargo \
                 xtask ci --tier feature",
                "",
                0,
            ),
            (
                green(1, &["a::b"]),
                2,
                "first answer: green -- 1 crate checked, 1 test passed in 2 programs, the \
                 nearest first, in 1.5 s, but for a::b in quarantine; next: stage 2, cargo \
                 xtask ci --tier feature",
                "",
                0,
            ),
            (
                Answer::Ended { signal: 15 },
                143,
                "first answer: none -- signal 15 ended it; next: start it again",
                "",
                0,
            ),
        ];
        said_as(cases);
    }

    /// Each answer of `cases` with its exit code, its verdict line, what it
    /// says before it and how many findings.
    fn said_as(cases: Vec<(Answer, u8, &str, &str, usize)>) {
        for (answer, code, verdict, said, findings) in cases {
            assert_eq!(answer.code(), code, "{answer:?}");
            assert_eq!(answer.verdict(), verdict);
            assert!(!answer.verdict().contains('\n'), "one line: {answer:?}");
            assert_eq!(answer.said(), said);
            assert_eq!(answer.findings().len(), findings);
        }
    }

    /// Verifies: REQ-CI-6129. Technique: partition -- a program past its
    /// deadline whose output names the test it ran, and one whose output
    /// names none. Oracle: the driver's exit code 1, and the verdict naming
    /// the test where it can.
    #[test]
    fn a_program_past_its_deadline_is_red_and_names_its_test() {
        said_as(vec![
            (
                Answer::Hung {
                    test: Some("b".to_owned()),
                    log: "/r/first-answer.log".into(),
                    said: "test b ... ".to_owned(),
                },
                1,
                "first answer: red -- b, in a test program, ran past its deadline and was ended \
                 (the run's log: /r/first-answer.log); next: mend it, then cargo xtask \
                 first-answer again",
                "test b ... ",
                0,
            ),
            (
                Answer::Hung {
                    test: None,
                    log: "/r/first-answer.log".into(),
                    said: String::new(),
                },
                1,
                "first answer: red -- a test program ran past its deadline and was ended (the \
                 run's log: /r/first-answer.log); next: mend it, then cargo xtask first-answer \
                 again",
                "",
                0,
            ),
        ]);
    }

    /// Two programs of one crate, in a second and a half.
    fn tally() -> Tally {
        Tally {
            programs: 2,
            crates: 1,
            took: Duration::from_millis(1500),
        }
    }

    /// Verifies: REQ-CI-6128. Technique: decision table over the runner's
    /// account -- a signal, a program past its deadline with its log named
    /// (a path with a space) and without, every program passing, and one
    /// ending red. Oracle: the runner's `done` file (`programs::schedule`):
    /// its outcome first, the late program's log eighth; libtest's line of
    /// a test it starts.
    #[test]
    fn the_runner_s_account_concludes_a_run_or_leaves_it_to_be_judged() {
        let log = Path::new("/r/first-answer.log");
        let late = |named: &str| format!("the log of {named}\ntest a::b ... ");
        let account = "     Running /t/a-1\ntest one ... ok\ntest two ... ok\n";
        let concluded = |status, done: &str| super::concluded((status, done, account), log, &late);
        assert_eq!(
            concluded(143, "ended 1.0 1.0 2 300 - 0 -\n"),
            Ran::Answered(Answer::Ended { signal: 15 })
        );
        assert_eq!(
            concluded(0, "hung 1.0 1.0 2 300 301.0 0 /r/a run/0.1.program\n"),
            Ran::Answered(Answer::Hung {
                test: Some("a::b".to_owned()),
                log: log.to_owned(),
                said: "the log of /r/a run/0.1.program\ntest a::b ... ".to_owned()
            })
        );
        // The late program's log read from its file, and none where it is
        // gone.
        let kept = tempfile::tempdir().expect("a directory of the test's own");
        let named = kept.path().join("0.1.program");
        std::fs::write(&named, "test a::c ... ").expect("written");
        assert_eq!(
            super::concluded(
                (
                    0,
                    &format!("hung 1.0 1.0 2 300 301.0 0 {}\n", named.display()),
                    account
                ),
                log,
                &super::late_log
            ),
            Ran::Answered(Answer::Hung {
                test: Some("a::c".to_owned()),
                log: log.to_owned(),
                said: "test a::c ... ".to_owned()
            })
        );
        assert_eq!(
            super::late_log(&kept.path().join("gone").display().to_string()),
            ""
        );
        assert_eq!(
            concluded(0, "hung 1.0 1.0 2 300 301.0 0 -\n"),
            Ran::Answered(Answer::Hung {
                test: None,
                log: log.to_owned(),
                said: String::new()
            })
        );
        assert_eq!(
            concluded(0, "ok 1.0 1.0 2 300 - 0 -\n"),
            Ran::Judged {
                passed: 2,
                red: false
            }
        );
        assert_eq!(
            concluded(0, "ended 1.0 1.0 2 300 - 1 -\n"),
            Ran::Judged {
                passed: 2,
                red: true
            }
        );
    }

    /// Verifies: REQ-CI-6128. Technique: decision table over a red run --
    /// a failure judged beyond quarantine; failures all held, in a run
    /// ended at its red and in a whole one; a red naming no test judged.
    /// Oracle: stage 2's verdict (decision 0259 section 9): a test in
    /// quarantine fails nothing and is said, and every program runs before
    /// a red is green.
    #[test]
    fn a_run_judged_is_red_but_where_the_quarantine_holds_every_failure_of_a_whole_run() {
        let log = || (PathBuf::from("/r/first-answer.log"), "said".to_owned());
        let answer = |ran, failed: &[&str], held: &[&str]| {
            super::answer_of(ran, (names(failed), names(held)), (1, tally()), log())
        };
        let green = |quarantined: &[&str]| {
            Some(Answer::Green {
                tests: 1,
                tally: tally(),
                quarantined: names(quarantined),
            })
        };
        for ran in [false, true] {
            assert_eq!(
                answer(ran, &["a"], &["q"]),
                Some(Answer::Red {
                    failed: names(&["a"]),
                    log: log().0,
                    said: log().1
                })
            );
        }
        assert_eq!(answer(false, &[], &["q"]), None);
        assert_eq!(answer(true, &[], &["q"]), green(&["q"]));
        assert_eq!(
            answer(true, &[], &[]),
            Some(Answer::Red {
                failed: names(&[
                    "a test program ended red naming no test that could be judged; its log: \
                     /r/first-answer.log"
                ]),
                log: log().0,
                said: log().1
            })
        );
    }

    /// Verifies: REQ-CI-6128. Technique: partition -- a program that ended,
    /// one cut short at the red, one never started, and the text before
    /// any. Oracle: the runner's account (`programs::schedule`): a program
    /// from its `Running` line, the mark after one cut short.
    #[test]
    fn a_program_cut_short_at_the_red_is_judged_by_none_of_its_output() {
        let ran = format!(
            "before\n     Running /t/a-1\ntest a::one ... FAILED\nerror: test failed: /t/a-1 of a \
             ended with status 101\n     Running /t/b-1\ntest b::two ... FAILED\n{}\n     \
             Running /t/c-1\n(not started: the run was ended first)\n",
            crate::programs::schedule::CUT_AT_RED
        );
        assert_eq!(
            super::finished(&ran),
            "before\n     Running /t/a-1\ntest a::one ... FAILED\nerror: test failed: /t/a-1 of a \
             ended with status 101\n     Running /t/c-1\n(not started: the run was ended first)\n"
        );
        assert_eq!(super::finished("x\n"), "x\n");
    }

    /// A test of `krate` judged `class`, held by `quarantine` where any.
    fn judged(test: &str, krate: &str, class: Option<Class>, quarantine: Option<&str>) -> Judged {
        Judged {
            krate: Some(krate.to_owned()),
            target: None,
            file: format!("/t/{krate}-1"),
            test: Some(test.to_owned()),
            outcome: "failed".to_owned(),
            signature: None,
            causes: Vec::new(),
            class,
            runs: 6,
            failures: 3,
            quarantine: quarantine.map(str::to_owned),
            repeated_for: 0.0,
            evidence: None,
            based_for: 0.0,
        }
    }

    /// Verifies: REQ-CI-6128. Technique: partition of the classes a test
    /// is judged. Oracle: decision 0259 section 9: a held test is said with
    /// the row that holds it, and only a held one.
    #[test]
    fn the_tests_the_quarantine_holds_are_said_with_their_rows() {
        let tests = [
            judged(
                "a::held",
                "a",
                Some(Class::Quarantined),
                Some("M0.1 until 2027-01-04"),
            ),
            judged("a::flaky", "a", Some(Class::Flaky), None),
            judged("a::broken", "a", Some(Class::Broken), None),
            judged("a::passed", "a", None, None),
        ];
        assert_eq!(
            super::held(&tests),
            ["a::held of a (M0.1 until 2027-01-04)"]
        );
    }

    /// Verifies: REQ-CI-6128, REQ-CI-6133. Technique: partition of the
    /// tests a judged run holds -- one broken whose program is the run's
    /// build, one whose program is gone since, a program failed naming
    /// none, one the quarantine holds, one passed. Oracle: REQ-CI-6128 and
    /// the repeat line: each red said with its class and the command that
    /// repeats it, as a stage's verdict says it -- the run by its path, its
    /// job, `--program` only where the run's log names the test in more
    /// than one program -- or why none does; one in quarantine, or passed,
    /// is no red.
    #[test]
    fn each_red_test_is_said_with_its_class_and_its_repetition() {
        let run = tempfile::tempdir().expect("a directory of the test's own");
        let program = run.path().join("a-1");
        atomos_testkit::executable::write(&program, "#!/bin/sh\nexit 101\n", 0o755);
        let gone = run.path().join("b-1");
        std::fs::write(
            run.path().join("first-answer.log"),
            format!(
                "     Running {}\ntest a::broken ... FAILED\n     Running {}\ntest b::lost ... \
                 FAILED\n",
                program.display(),
                gone.display()
            ),
        )
        .expect("written");
        std::fs::create_dir(run.path().join("programs")).expect("made");
        let recorded: String = [&program, &gone]
            .iter()
            .map(|file| {
                crate::programs::recorded::Recorded::new(
                    file.display().to_string(),
                    Vec::new(),
                    run.path().display().to_string(),
                    BTreeMap::new(),
                )
                .line()
            })
            .collect();
        std::fs::write(run.path().join("programs/1-a-0.recorded"), recorded).expect("written");
        let mut broken = judged("a::broken", "a", Some(Class::Broken), None);
        broken.file = program.display().to_string();
        let mut lost = judged("b::lost", "b", Some(Class::Broken), None);
        lost.file = gone.display().to_string();
        let mut unnamed = judged("-", "a", Some(Class::Unnamed), None);
        unnamed.test = None;
        let mut passed = judged("a::passed", "a", None, None);
        passed.outcome = "passed".to_owned();
        let tests = [
            broken,
            lost,
            unnamed,
            judged(
                "a::held",
                "a",
                Some(Class::Quarantined),
                Some("M0.1 until 2027-01-04"),
            ),
            passed,
        ];
        assert_eq!(
            super::said_failed(&tests, run.path(), run.path()),
            [
                format!(
                    "a::broken of a ({}), broken: failed 3 of 6 runs\n  repeat it: cargo xtask \
                     rerun {} a::broken --job first-answer",
                    program.display(),
                    run.path().display()
                ),
                format!(
                    "b::lost of b ({}), broken: failed 3 of 6 runs\n  repeated by no command: {} \
                     is gone: its build directory was cleaned since the run, and no command \
                     repeats the run's own build",
                    gone.display(),
                    gone.display()
                ),
                format!(
                    "/t/a-1 of a failed naming no test, unnamed: failed 3 of 6 runs; its log: {}",
                    run.path().join("first-answer.log").display()
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-6129. Technique: partition -- an answer, and a
    /// failure, each with a signal noted while it was given and without.
    /// Oracle: REQ-CI-6129: a signal ends the run with 128 and its number,
    /// at any step.
    #[test]
    fn a_signal_noted_at_any_step_is_the_answer() {
        let green = || Answer::Green {
            tests: 1,
            tally: tally(),
            quarantined: Vec::new(),
        };
        assert_eq!(
            super::or_ended(Ok(green()), Some(15)).expect("answered"),
            Answer::Ended { signal: 15 }
        );
        assert_eq!(
            super::or_ended(Err(Error::Hostless), Some(2))
                .expect("answered")
                .code(),
            130
        );
        assert_eq!(
            super::or_ended(Ok(green()), None).expect("answered"),
            green()
        );
        assert!(matches!(
            super::or_ended(Err(Error::Hostless), None),
            Err(Error::Hostless)
        ));
    }

    /// Verifies: REQ-CI-6128. Technique: partition -- the host `rustc -vV`
    /// names, none, and the error of a file. Oracle: rustc's own output
    /// and the error's text.
    #[test]
    fn the_host_and_a_file_s_error_are_said() {
        assert_eq!(
            hosted("rustc 1.101.0\nhost: x86_64-unknown-linux-gnu\nrelease: 1.101.0\n"),
            Some("x86_64-unknown-linux-gnu".to_owned())
        );
        assert_eq!(hosted("rustc 1.101.0\n"), None);
        let error = file(Path::new("/r/x"), "read")(std::io::Error::other("gone"));
        assert_eq!(atomos_error::said(&error), "/r/x could not be read: gone");
    }

    /// Verifies: REQ-CI-6129. Technique: partition -- no word, a word.
    /// Oracle: specification -- a word is a usage error, said before
    /// anything runs.
    #[test]
    fn the_command_line_takes_no_word() {
        assert_eq!(read_command(&[]), Ok(()));
        let (output, kept) = atomos_output::Output::kept(false);
        assert_eq!(
            super::main(&["now".to_owned()], &output),
            std::process::ExitCode::from(crate::task::USAGE)
        );
        assert_eq!(
            kept.status(),
            "error: first-answer takes no now: its base is ATOMOS_AFFECTED_BASE, or the \
             driver's own\n"
        );
    }
}
