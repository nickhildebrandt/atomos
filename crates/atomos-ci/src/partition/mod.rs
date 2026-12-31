// SPDX-License-Identifier: Apache-2.0

//! The effect stage in parts: one stage run as `n` parts on `n` machines at
//! once, and one verdict over their evidence (roadmap M0.306; the
//! coordinator's brief effectparts, 2026-12-24).
//!
//! **The division.** Each acceptance test target's tests are divided into
//! `n` parts by their measured times ([`divided`]): the longest first, each
//! to the part that holds the least time so far, the lowest part on a tie
//! -- the longest-processing-time rule, whose longest part is at most the
//! mean of the parts and one test above it (Graham, 1969). The times are the
//! tree's own, `ci/effect-times.tsv` ([`TIMES`]), written from the
//! machines' histories by `cargo xtask build part-times` ([`measured`]), never
//! read from the machine a part runs on: two machines given the same tree
//! and the same `n` reach the same division without asking each other. A
//! test the file does not hold weighs as the longest it holds of its
//! target, for it may be the slowest ([`Times::weight`]). Each test is in
//! exactly one part, by construction and again at run time, before a part
//! runs any ([`checked`]).
//!
//! **The evidence.** A run of a part (`cargo xtask publish --part <i>/<n>
//! effect`) opens its events as every run does
//! ([`crate::evidence::Opening`]), with its part and their count: the tree
//! it gates by Git's name for it, the revision it builds, the tier, the
//! machine and its jobs. The effect stage asks the driver for its part of
//! each target (`cargo xtask __parts select`), which writes the whole
//! division beside the job, and the run writes it into its events when the
//! job ends ([`Divided`]). Once every job ended, the run names its record of
//! the images its tests entered into its directory
//! ([`crate::evidence::ImageRecord`], decision 0318).
//!
//! **The verdict.** `cargo xtask run verify RUN...` reads the events
//! of every part's run and gives one exit code ([`judged`]), as one run of
//! the whole stage would: 0 where every part of one division of one tree
//! ran and every job of each passed, 2 where each passed but for failures
//! its run classified, 4 where something was skipped, and 1 for anything
//! else -- a part missing or twice, runs of different trees, tiers or
//! divisions, a run cut short, a job that failed, a part without its whole
//! record of its images, a thing the parts' images carry as two builds.
//! The verdict a landing moves develop by reads the same evidence and adds
//! the tier's plan ([`crate::landing`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_statistics::{Level, Sample};
use atomos_task_grammar::partition::{PARTS_RAN, PARTS_SELECT, RELEASE_TIER, RUN_VERIFY};

use crate::model::Kept;
use crate::task::grammar::{HISTORY, TIER};
use crate::task::{self, Misread};

pub use self::verdict::{ENDS, judged, parts_judged};
pub(crate) use atomos_task_grammar::partition::Part;

mod verdict;

/// The tree's measured times of the effect stage's tests.
pub const TIMES: &str = "ci/effect-times.tsv";

/// What a test of a target none of whose tests is measured weighs, in
/// tenths of a second: ten minutes, more than nine in ten of the measured
/// acceptance tests take (16 of the 133 in the times of 2026-12-24 took
/// longer), so that a target nobody measured is never taken as light and
/// its tests are spread over the parts rather than heaped on one.
pub const UNMEASURED: u64 = 6_000;

/// How many of a test's last passed runs its measured time is the median
/// of: the effect stage's own order of its tests reads as many
/// (`ci/legacy.sh`, `acceptance_tests`).
pub const LAST_RUNS: usize = 5;

/// The measured time of each test, in tenths of a second, by its target
/// (`<crate>/<target>`) and its name: as a merge runs it, which divides the
/// stage into parts, and as the release tier runs it -- asking what a merge
/// leaves out (Q-189), some tests several times as long -- which bounds it
/// there ([`crate::deadline::Recorded`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Times {
    measured: BTreeMap<String, BTreeMap<String, u64>>,
    released: BTreeMap<String, BTreeMap<String, u64>>,
}

/// Which of the times' columns: a merge's, or the release tier's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    /// `seconds`: as every run but the release tier's runs the test.
    Merge,
    /// `release`: as the release tier runs it, measured where it runs --
    /// the release host's history.
    Release,
}

/// The columns of a row of the times' file, as its header declares them.
const TIMES_FORM: atomos_tsv::Form<4> =
    atomos_tsv::Form::new(["target", "test", "seconds", "release"]);

/// What a cell of the times' file holds where its column has no time of
/// the test.
const UNTIMED: &str = "-";

/// A line of the times' file out of its form, or its header.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Untimed {
    /// A line that is no row of a target, a test and its seconds: a column
    /// missing, empty or one too many.
    #[error("a line is not a target, a test and its seconds")]
    Form(#[source] atomos_tsv::Refused),
    /// The header declares other columns than a row's.
    #[error("the header does not declare a target, a test and its seconds")]
    Undeclared(#[source] atomos_tsv::Undeclared),
    /// A row whose target or seconds are out of their form.
    #[error("line {line}: not a target, a test and its seconds: {text:?}")]
    Row {
        /// The line's number.
        line: usize,
        /// The line.
        text: String,
    },
    /// A test written twice.
    #[error("line {line}: {target} {test} is written twice")]
    Twice {
        /// The line's number.
        line: usize,
        /// The target.
        target: String,
        /// The test.
        test: String,
    },
}

impl Times {
    /// The times of `file`, the text of [`TIMES`]: a comment line `#`, or a
    /// row of the target, the test, its seconds in a merge and its seconds
    /// in the release tier, each with at most one decimal or `-`
    /// where that column has none -- but never both --, tab-separated.
    ///
    /// # Errors
    ///
    /// A row out of that form, or a test written twice.
    pub fn read(file: &str) -> Result<Self, Untimed> {
        let mut found = Self::default();
        for row in TIMES_FORM.rows(file) {
            let row = row.map_err(Untimed::Form)?;
            let [target, test, seconds, release] = row.values;
            let untimed = || Untimed::Row {
                line: row.line,
                text: file
                    .lines()
                    .nth(row.line - 1)
                    .unwrap_or_default()
                    .to_owned(),
            };
            let cell = |cell: &str| match cell {
                UNTIMED => Some(None),
                timed => tenths(timed).map(Some),
            };
            let (Some(seconds), Some(release)) = (cell(seconds), cell(release)) else {
                return Err(untimed());
            };
            if !is_target(target) || (seconds.is_none() && release.is_none()) {
                return Err(untimed());
            }
            let twice = found
                .measured
                .get(target)
                .is_some_and(|tests| tests.contains_key(test))
                || found
                    .released
                    .get(target)
                    .is_some_and(|tests| tests.contains_key(test));
            if twice {
                return Err(Untimed::Twice {
                    line: row.line,
                    target: target.to_owned(),
                    test: test.to_owned(),
                });
            }
            for (column, tenths) in [
                (&mut found.measured, seconds),
                (&mut found.released, release),
            ] {
                if let Some(tenths) = tenths {
                    column
                        .entry(target.to_owned())
                        .or_default()
                        .insert(test.to_owned(), tenths);
                }
            }
        }
        TIMES_FORM.declared(file).map_err(Untimed::Undeclared)?;
        Ok(found)
    }

    /// These times, measured into `written` alone, beside `tree`'s other
    /// column: a history written into one column, the tree's file keeping
    /// the other as it was.
    #[must_use]
    pub fn beside(mut self, tree: &Self, written: Column) -> Self {
        match written {
            Column::Merge => self.released.clone_from(&tree.released),
            Column::Release => self.measured.clone_from(&tree.measured),
        }
        self
    }

    /// What the release tier took of each test of `target` its column
    /// holds, in seconds.
    pub fn released_of(&self, target: &str) -> impl Iterator<Item = (&str, f64)> {
        self.released
            .get(target)
            .into_iter()
            .flatten()
            .map(|(test, tenths)| (test.as_str(), seconds_of(*tenths)))
    }

    /// The longest the release tier took of any test the file holds, in
    /// seconds: none where its column holds no time at all.
    #[must_use]
    pub fn longest_released(&self) -> Option<f64> {
        self.released
            .values()
            .flat_map(BTreeMap::values)
            .max()
            .map(|tenths| seconds_of(*tenths))
    }

    /// What `test` of `target` weighs, in tenths of a second: its measured
    /// time; where it has none, the longest measured of its target, for it
    /// may be the slowest; where the target has none, [`UNMEASURED`]. Never
    /// nought: a test measured at no time is still a test to run.
    #[must_use]
    pub fn weight(&self, target: &str, test: &str) -> u64 {
        let tests = self.measured.get(target);
        tests
            .and_then(|tests| tests.get(test).copied())
            .or_else(|| tests.and_then(|tests| tests.values().copied().max()))
            .unwrap_or(UNMEASURED)
            .max(1)
    }

    /// The file [`TIMES`] of these times: its header, then a row a test in
    /// the order of their targets and names.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a test's name no row may hold -- a tab
    /// or a line's end in it.
    pub fn written(&self) -> Result<String, atomos_tsv::Unwritable> {
        let mut rows: BTreeMap<(&str, &str), Cells> = BTreeMap::new();
        for (target, tests) in &self.measured {
            for (test, tenths) in tests {
                rows.entry((target.as_str(), test.as_str())).or_default().0 = Some(*tenths);
            }
        }
        for (target, tests) in &self.released {
            for (test, tenths) in tests {
                rows.entry((target.as_str(), test.as_str())).or_default().1 = Some(*tenths);
            }
        }
        let cell = |tenths: Option<u64>| {
            tenths.map_or_else(
                || UNTIMED.to_owned(),
                |tenths| format!("{}.{}", tenths / 10, tenths % 10),
            )
        };
        let mut text = String::from(HEADER);
        for ((target, test), (seconds, release)) in rows {
            let (seconds, release) = (cell(seconds), cell(release));
            let _ = writeln!(
                text,
                "{}",
                TIMES_FORM.write([target, test, &seconds, &release])?
            );
        }
        Ok(text)
    }
}

/// A row's two times in tenths of a second, where measured: the merge
/// tier's (`seconds`) and the release tier's (`release`).
type Cells = (Option<u64>, Option<u64>);

/// The header of the file [`TIMES`].
const HEADER: &str = "\
# The measured time of each of the effect stage's tests (docs/ci.md, \"The
# effect stage in parts\" and \"Each acceptance test's deadline\"; roadmap
# M0.306): its target, the test, and the median of the seconds of its last
# five passed runs in the tier the history was asked for -- as a merge runs
# it, which divides the stage into parts, and as the release tier runs it,
# asking what a merge leaves out, which bounds it there: three times that
# is its deadline on a machine that never ran it (roadmap M0.693). `-`
# where a column has none. Written by `cargo xtask build part-times` alone,
# a column from a machine's history: `release` from the release host's,
# with `--release-tier`. A test the file does not hold weighs as the
# longest of its target. The times only divide and bound: a stale one makes
# the parts unequal or a deadline loose, never a test left out.
# kind: data
# columns:\ttarget\ttest\tseconds\trelease
";

/// Whether `word` is a target as the times name it: `<crate>/<target>`,
/// each of the letters, digits, `-` and `_` Cargo's names are made of.
fn is_target(word: &str) -> bool {
    let named = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    word.split_once('/')
        .is_some_and(|(krate, target)| named(krate) && named(target))
}

/// `tenths` of a second in seconds.
#[expect(
    clippy::cast_precision_loss,
    reason = "a test's time in tenths of a second is far below 2^52, which f64 holds exactly"
)]
fn seconds_of(tenths: u64) -> f64 {
    tenths as f64 / 10.0
}

/// `seconds` -- digits, and at most one decimal after a point -- in tenths
/// of a second.
fn tenths(seconds: &str) -> Option<u64> {
    let digits = |word: &str| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit());
    let (whole, tenth) = seconds.split_once('.').unwrap_or((seconds, "0"));
    if !digits(whole) || !digits(tenth) || tenth.len() != 1 {
        return None;
    }
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(10)?
        .checked_add(tenth.parse::<u64>().ok()?)
}

/// A target's tests divided into parts: the tests of each part, in the
/// order of their names, part 1 first.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Division {
    /// The target, `<crate>/<target>`.
    pub target: String,
    /// Each part's tests.
    pub parts: Vec<Vec<String>>,
}

impl Division {
    /// The tests of `part`: none where the division has fewer parts.
    #[must_use]
    pub fn of(&self, part: Part) -> &[String] {
        self.parts.get(part.index() - 1).map_or(&[], Vec::as_slice)
    }
}

/// A division that is not one of the tests listed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unpartitioned {
    /// The listing names a test twice, which no part can run twice.
    #[error("{target}: the listing names {test} twice")]
    Listed {
        /// The target.
        target: String,
        /// The test.
        test: String,
    },
    /// A test listed in no part, in more than one, or a part's test that
    /// is not listed.
    #[error(
        "{target}: not a division of the tests listed: in no part {missing:?}, in more than one \
         {twice:?}, not listed {foreign:?}"
    )]
    Uneven {
        /// The target.
        target: String,
        /// Listed, and in no part.
        missing: Vec<String>,
        /// In more than one part.
        twice: Vec<String>,
        /// In a part, and not listed.
        foreign: Vec<String>,
    },
    /// A division into another number of parts than asked.
    #[error("{target}: divided into {found} parts, where {asked} were asked")]
    Counted {
        /// The target.
        target: String,
        /// The parts asked.
        asked: usize,
        /// The parts there are.
        found: usize,
    },
}

/// The tests `listed` of `target` divided into `count` parts by `times`:
/// the longest first -- by name on equal times -- each to the part that
/// holds the least time so far, the lowest on a tie; each part's tests
/// then in the order of their names. The same for the same tests in any
/// order, and checked ([`checked`]) before it is answered.
///
/// # Errors
///
/// A test listed twice, or a division that is none ([`checked`]), which
/// the construction never makes.
pub fn divided(
    target: &str,
    listed: &[String],
    times: &Times,
    count: usize,
) -> Result<Division, Unpartitioned> {
    let mut seen = BTreeSet::new();
    for test in listed {
        if !seen.insert(test.as_str()) {
            return Err(Unpartitioned::Listed {
                target: target.to_owned(),
                test: test.clone(),
            });
        }
    }
    let mut weighed: Vec<(u64, &str)> = seen
        .iter()
        .map(|test| (times.weight(target, test), *test))
        .collect();
    weighed.sort_by(|(left, left_name), (right, right_name)| {
        right.cmp(left).then_with(|| left_name.cmp(right_name))
    });
    let mut loads = vec![0_u64; count];
    let mut parts: Vec<Vec<String>> = vec![Vec::new(); count];
    for (weight, test) in weighed {
        // The lightest part, the first of equals: the lowest on a tie. None
        // where no part was asked, which the check below refuses.
        let Some((load, part)) =
            (loads.iter_mut().zip(parts.iter_mut())).min_by_key(|(load, _)| **load)
        else {
            break;
        };
        *load = load.saturating_add(weight);
        part.push(test.to_owned());
    }
    for part in &mut parts {
        part.sort();
    }
    let division = Division {
        target: target.to_owned(),
        parts,
    };
    checked(&division, listed, count)?;
    Ok(division)
}

/// Whether `division` is one of the tests `listed` into `count` parts:
/// every test listed in exactly one part, and no other -- the check a run
/// makes before a part runs any test.
///
/// # Errors
///
/// Another number of parts, or a test in none, in more than one or not
/// listed.
pub fn checked(division: &Division, listed: &[String], count: usize) -> Result<(), Unpartitioned> {
    if division.parts.len() != count {
        return Err(Unpartitioned::Counted {
            target: division.target.clone(),
            asked: count,
            found: division.parts.len(),
        });
    }
    let mut held: BTreeMap<&str, usize> = BTreeMap::new();
    for test in division.parts.iter().flatten() {
        *held.entry(test.as_str()).or_default() += 1;
    }
    let listed: BTreeSet<&str> = listed.iter().map(String::as_str).collect();
    let missing: Vec<String> = (listed.iter())
        .filter(|test| !held.contains_key(**test))
        .map(|test| (*test).to_owned())
        .collect();
    let twice: Vec<String> = (held.iter())
        .filter(|(_, times)| **times > 1)
        .map(|(test, _)| (*test).to_owned())
        .collect();
    let foreign: Vec<String> = (held.keys())
        .filter(|test| !listed.contains(**test))
        .map(|test| (*test).to_owned())
        .collect();
    if missing.is_empty() && twice.is_empty() && foreign.is_empty() {
        Ok(())
    } else {
        Err(Unpartitioned::Uneven {
            target: division.target.clone(),
            missing,
            twice,
            foreign,
        })
    }
}

/// What a part of a run divided, as `cargo xtask __parts select` writes it
/// beside its job and the run writes it into its events:
/// `{"event":"divided","job":..., ...}`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Divided {
    /// The part that ran.
    pub part: usize,
    /// How many parts there are.
    pub of: usize,
    /// The whole division of the target.
    #[serde(flatten)]
    pub division: Division,
}

impl Divided {
    /// The division as a line of JSON, as the run reads it:
    /// `{"event":"divided", ...}`.
    ///
    /// # Errors
    ///
    /// What `atomos-json` answered, which a division of names never makes.
    pub fn line(&self) -> Result<String, atomos_json::Error> {
        tagged("divided", self)
    }
}

/// The tests a part of a run ran of a target, to their end, as `cargo
/// xtask __parts ran` writes them beside its job and the run writes them into
/// its events: `{"event":"ran","job":...,"target":...,"ran":[...]}`. The
/// verdict holds them to the part's share of the division: a part that
/// lost its share on the way to its tests ran none of them, and passed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Ran {
    /// The target, `<crate>/<target>`.
    pub target: String,
    /// Its tests that ran to their end, in the order of their names:
    /// `"ran"` in the line, as `tests` is the events' word for a job that
    /// runs test programs.
    #[serde(rename = "ran")]
    pub tests: Vec<String>,
}

impl Ran {
    /// The tests as a line of JSON, as the run reads it.
    ///
    /// # Errors
    ///
    /// What `atomos-json` answered, which a list of names never makes.
    pub fn line(&self) -> Result<String, atomos_json::Error> {
        tagged("ran", self)
    }
}

/// `body` as a line of JSON with its kind of event first.
fn tagged<T: serde::Serialize>(
    event: &'static str,
    body: &T,
) -> Result<String, atomos_json::Error> {
    /// The line: the event and the body's own fields.
    #[derive(serde::Serialize)]
    struct Tagged<'a, T> {
        event: &'static str,
        #[serde(flatten)]
        body: &'a T,
    }
    atomos_json::to_string(&Tagged { event, body })
}

/// A command of `part`, `run` and `__parts`, as the tree read it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Task {
    /// `__parts select`: the part, the target and the times' file.
    Select(Part, String, PathBuf),
    /// `__parts ran`: the target.
    Ran(String),
    /// `run verify`: the runs.
    Verify(Vec<String>),
    /// `build part-times`: the histories' directory, the tier, the column
    /// written and the targets.
    Update(PathBuf, Kept, Column, Vec<String>),
}

/// The command `invocation` names, read.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
fn asked(invocation: &Invocation) -> Result<Task, Misread> {
    let command = invocation.command();
    Ok(if std::ptr::eq(command, &raw const PARTS_SELECT) {
        Task::Select(
            task::operand(invocation, 0)?,
            task::operand(invocation, 1)?,
            task::operand(invocation, 2)?,
        )
    } else if std::ptr::eq(command, &raw const PARTS_RAN) {
        Task::Ran(task::operand(invocation, 0)?)
    } else if std::ptr::eq(command, &raw const RUN_VERIFY) {
        Task::Verify(task::operands(invocation, 0)?)
    } else {
        Task::Update(
            task::required(invocation, &HISTORY)?,
            task::required(invocation, &TIER)?,
            if invocation.flag(&RELEASE_TIER) {
                Column::Release
            } else {
                Column::Merge
            },
            task::operands(invocation, 0)?,
        )
    })
}

/// `cargo xtask build part-times`, `run verify` and `__parts select|ran`,
/// the command `invocation` names, said through `output`: the times' file
/// from a machine's history, the verdict over the parts' runs, or a
/// target's tests of one part.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let done = match asked(invocation)? {
        Task::Verify(runs) => return Ok(verdict::verdict(&runs, output)),
        Task::Select(part, target, times) => select(part, &target, &times, output),
        Task::Ran(target) => ran(&target),
        Task::Update(history, tier, column, targets) => {
            times(&history, (tier.word(), column), &targets, output)
        }
    };
    Ok(match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    })
}

/// Why a command of a part could not do what it was asked.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// A target that is none.
    #[error("not a target, <crate>/<target>: {0:?}")]
    Target(String),
    /// The times' file out of its form, named as it was handed.
    #[error("{}", path.display())]
    Times {
        /// The file.
        path: PathBuf,
        /// What is out of form in it.
        #[source]
        source: Untimed,
    },
    /// No division of the tests listed.
    #[error(transparent)]
    Division(#[from] Unpartitioned),
    /// `select` or `ran` outside a run of a part.
    #[error(
        "a part's tests are selected and said within a run of the part, which names where its \
         division is written (ATOMOS_CI_DIVISION)"
    )]
    Unrun,
    /// A file that could not be read or written.
    #[error("{} could not be {what}", path.display())]
    File {
        /// It.
        path: PathBuf,
        /// Read, or written.
        what: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The division could not be written as JSON: said without `atomos-json`'s
    /// cause, whose message may say the input it was handed (§6 secret
    /// causes); a division of names and lists has none to give.
    #[error("the division could not be written as JSON")]
    Json,
    /// The tests could not be read from standard input.
    #[error("the tests could not be read from standard input")]
    Listing(#[source] std::io::Error),
    /// A history could not be read.
    #[error(transparent)]
    History(#[from] crate::history::Error),
    /// A test's time that is no row of the times' file.
    #[error("the times could not be written as rows of {TIMES}")]
    Unwritable(#[source] atomos_tsv::Unwritable),
}

/// `__parts select INDEX/COUNT TARGET TIMES`: the tests on standard
/// input, a line each, divided by the times in the file `times`; the tests
/// of `part` answered through `output` a line each, and the division
/// appended as a line of
/// JSON to the file `ATOMOS_CI_DIVISION` names, which the run writes into
/// its events.
fn select(part: Part, target: &str, times: &Path, output: &Output) -> Result<(), Error> {
    if !is_target(target) {
        return Err(Error::Target(target.to_owned()));
    }
    let into = division_file()?;
    let times = Times::read(&read(times)?).map_err(|source| Error::Times {
        path: times.to_owned(),
        source,
    })?;
    let (answer, divided) = selected(part, target, &listed()?, &times)?;
    append(&into, &divided.line().map_err(|_| Error::Json)?)?;
    output.answer(&answer);
    Ok(())
}

/// `__parts ran TARGET`: the tests on standard input, a line each, those of
/// `target` a part ran to their end, appended as a line of JSON ([`Ran`])
/// to the file `ATOMOS_CI_DIVISION` names, beside the division.
fn ran(target: &str) -> Result<(), Error> {
    if !is_target(target) {
        return Err(Error::Target(target.to_owned()));
    }
    let into = division_file()?;
    let mut tests = listed()?;
    tests.sort();
    let ran = Ran {
        target: target.to_owned(),
        tests,
    };
    append(&into, &ran.line().map_err(|_| Error::Json)?)
}

/// The file a run of a part names for its job's divisions.
fn division_file() -> Result<PathBuf, Error> {
    std::env::var_os(DIVISION)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(Error::Unrun)
}

/// The tests on standard input, a line each.
fn listed() -> Result<Vec<String>, Error> {
    let mut listing = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut listing).map_err(Error::Listing)?;
    Ok((listing.lines())
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The variable a run names the file of a job's divisions by.
pub const DIVISION: &str = "ATOMOS_CI_DIVISION";

/// The tests of `part` of `listed`, `target`'s tests, divided by `times`,
/// a line each; and the division as the run is to write it ([`Divided`]).
///
/// # Errors
///
/// No division of the tests listed.
pub fn selected(
    part: Part,
    target: &str,
    listed: &[String],
    times: &Times,
) -> Result<(String, Divided), Unpartitioned> {
    let division = divided(target, listed, times, part.count())?;
    let answer = division
        .of(part)
        .iter()
        .fold(String::new(), |mut answer, test| {
            answer.push_str(test);
            answer.push('\n');
            answer
        });
    Ok((
        answer,
        Divided {
            part: part.index(),
            of: part.count(),
            division,
        },
    ))
}

/// The file at `path`, read.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::File {
        path: path.to_owned(),
        what: "read",
        source,
    })
}

/// `line` and its end appended to the file at `path`, made where it is not.
fn append(path: &Path, line: &str) -> Result<(), Error> {
    crate::evidence::appended(path, crate::evidence::Absent::Made, &format!("{line}\n")).map_err(
        |source| Error::File {
            path: path.to_owned(),
            what: "written",
            source,
        },
    )
}

/// `build part-times [--release-tier] --history DIRECTORY --tier TIER
/// TARGET...`: the file [`TIMES`] answered through `output`, its `column`
/// -- the merge's, or with `--release-tier` the release tier's -- from
/// the histories of the targets named -- the effect stage's, as `cargo
/// xtask suite list` lists them -- in the directory `history`,
/// `acceptance-<crate>-<target>.tsv` as the stage keeps them, in `tier`;
/// its other column as the tree's file in the checkout, [`TIMES`] in the
/// directory it is asked in, holds it: each column is measured on the
/// machines that run it, the merge's on a build machine, the release
/// tier's on the release host. A target with no history yet has no times,
/// nor one whose history is of an older form, left behind
/// ([`crate::history::Read::left_behind`]).
fn times(
    history: &Path,
    (tier, column): (&str, Column),
    targets: &[String],
    output: &Output,
) -> Result<(), Error> {
    let tree = Path::new(TIMES);
    let kept = Times::read(&read(tree)?).map_err(|source| Error::Times {
        path: tree.to_owned(),
        source,
    })?;
    let mut rows = Vec::new();
    for target in targets {
        let Some((krate, name)) = target.split_once('/').filter(|_| is_target(target)) else {
            return Err(Error::Target(target.clone()));
        };
        let kept =
            crate::history::read_file(&history.join(format!("acceptance-{krate}-{name}.tsv")))?
                .kept;
        rows.push((target.clone(), kept));
    }
    let times = measured(&rows, tier, column).beside(&kept, column);
    output.answer(&times.written().map_err(Error::Unwritable)?);
    Ok(())
}

/// The times of each target's tests in its history's `rows`: the median
/// of each test's last [`LAST_RUNS`] runs that passed in `tier` -- the
/// higher of the two middle ones of an even count, the upper median
/// ([`Sample::upper_quantile`]), as the effect stage orders its tests
/// (`ci/legacy.sh`'s `acceptance_tests`, which `atomos-xtask`'s test holds
/// equal; both go when the stage moves to the driver) -- rounded to a
/// tenth of a second, in `column`. A test with no such run has no time, nor
/// one whose history holds a time that is not a finite number.
#[must_use]
pub fn measured(
    histories: &[(String, Vec<crate::history::Row>)],
    tier: &str,
    column: Column,
) -> Times {
    let mut times = Times::default();
    let into = match column {
        Column::Merge => &mut times.measured,
        Column::Release => &mut times.released,
    };
    for (target, rows) in histories {
        let mut runs: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
        for row in rows {
            if row.tier == tier && crate::judge::PASSING.contains(&row.result.as_str()) {
                runs.entry(row.name.as_str()).or_default().push(row.seconds);
            }
        }
        for (test, seconds) in runs {
            let Ok(last) = Sample::new(&seconds[seconds.len().saturating_sub(LAST_RUNS)..]) else {
                continue;
            };
            let median = last.upper_quantile(Level::MEDIAN);
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a time a history keeps is a second count far below u64's, and never \
                          below nought: a negative one is taken as nought"
            )]
            let tenths = (median.max(0.0) * 10.0).round() as u64;
            into.entry(target.clone())
                .or_default()
                .insert(test.to_owned(), tenths);
        }
    }
    times
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::{OsStr, OsString};
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::PathBuf;

    use atomos_arguments::{
        Asked, Environment, Error, FromArgument as _, Refusal, Unreadable, Why,
    };
    use atomos_task_grammar::partition::{MOST_PARTS, Unparted};
    use atomos_tsv::{Misfit, Refused};
    use proptest::prelude::*;

    use super::{
        Column, Divided, Division, HEADER, Part, Task, Times, UNMEASURED, Unpartitioned, Untimed,
        asked, checked, divided, measured, selected,
    };
    use crate::history::Row;
    use crate::model::Kept;
    use crate::task::grammar::PROGRAM;

    /// `words`, after the program's name, read by the tree of `cargo
    /// xtask`: the command this module's handler reads of them, or the
    /// refusal.
    fn read(words: &[&str]) -> Result<Task, Error> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(&PROGRAM, &words, &Environment::default())? {
            Asked::Run(invocation) => {
                Ok(asked(&invocation)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
            }
            other => panic!("{words:?} asked {other:?}"),
        }
    }

    /// The refusal of `words`, with the usage status.
    fn refused(words: &[&str]) -> Refusal {
        match read(words) {
            Err(error) => {
                assert_eq!(error.status, PROGRAM.usage, "{words:?}");
                error.refusal
            }
            Ok(task) => panic!("{words:?} read as {task:?}"),
        }
    }

    /// Verifies: M0.306, CLI-001, CLI-006. Technique: syntax, partition of
    /// each command -- its operands at their least and past it, none, its
    /// flags each missing and given a word that is no value -- and the
    /// former spellings. Oracle: specification (the tree: `build part-times
    /// --history FILE --tier TIER TARGET...`, `run verify RUN...`, `__parts
    /// select INDEX/COUNT TARGET TIMES` and `__parts ran TARGET`; a part
    /// read as `Part` reads it).
    #[test]
    fn every_command_of_the_parts_reads_its_words_by_the_tree() {
        let merge = |tier, targets: &[&str]| {
            Task::Update(PathBuf::from("h"), tier, Column::Merge, names(targets))
        };
        assert_eq!(
            read(&[
                "build",
                "part-times",
                "--history",
                "h",
                "--tier",
                "release",
                "a/b",
                "c/d"
            ])
            .expect("read"),
            merge(Kept::RELEASE, &["a/b", "c/d"])
        );
        assert_eq!(
            read(&["build", "part-times", "a/b", "--tier=none", "--history=h"]).expect("read"),
            merge(Kept::NONE, &["a/b"])
        );
        assert_eq!(
            refused(&["build", "part-times", "--history", "h", "--tier", "release"]),
            Refusal::MissingOperand("TARGET")
        );
        assert_eq!(
            refused(&["build", "part-times", "--tier", "release", "a/b"]),
            Refusal::Missing(vec!["--history".to_owned()])
        );
        assert_eq!(
            refused(&["build", "part-times", "--history", "h", "a/b"]),
            Refusal::Missing(vec!["--tier".to_owned()])
        );
        assert!(matches!(
            refused(&[
                "build",
                "part-times",
                "--history",
                "h",
                "--tier",
                "nightly",
                "a/b"
            ]),
            Refusal::InvalidArgument {
                why: Why::Choices { .. },
                ..
            }
        ));
        assert_eq!(
            read(&["run", "verify", "target/ci/first", "second"]).expect("read"),
            Task::Verify(names(&["target/ci/first", "second"]))
        );
        assert_eq!(refused(&["run", "verify"]), Refusal::MissingOperand("RUN"));
        assert_eq!(
            read(&["__parts", "select", "2/3", "t/q", "ci/effect-times.tsv"]).expect("read"),
            Task::Select(
                Part::new(2, 3).expect("a part"),
                "t/q".to_owned(),
                PathBuf::from("ci/effect-times.tsv")
            )
        );
        for word in ["3/2", "0/1", "1/17", "a/2"] {
            assert!(
                matches!(
                    refused(&["__parts", "select", word, "t/q", "times"]),
                    Refusal::InvalidArgument { ref of, why: Why::Unreadable(_), .. }
                        if of == "INDEX/COUNT"
                ),
                "{word}"
            );
        }
        assert_eq!(
            refused(&["__parts", "select", "1/2", "t/q"]),
            Refusal::MissingOperand("TIMES")
        );
        assert_eq!(
            read(&["__parts", "ran", "t/q"]).expect("read"),
            Task::Ran("t/q".to_owned())
        );
        assert_eq!(
            refused(&["__parts", "ran", "t/q", "more"]),
            Refusal::ExtraOperand(OsString::from("more"))
        );
        assert_eq!(
            refused(&["__parts", "ran"]),
            Refusal::MissingOperand("TARGET")
        );
        for former in [
            &["parts", "times"][..],
            &["parts", "verdict"],
            &["part", "regenerate"],
        ] {
            assert!(
                matches!(refused(former), Refusal::UnknownCommand { .. }),
                "{former:?}"
            );
        }
    }

    /// Verifies: REQ-CI-6213, M0.693. Technique: syntax. Oracle:
    /// specification (the tree: `build part-times --release-tier` writes
    /// the release tier's column, without it the merge's).
    #[test]
    fn the_release_column_is_asked_by_its_flag_alone() {
        assert_eq!(
            read(&[
                "build",
                "part-times",
                "--release-tier",
                "--history=h",
                "--tier=release",
                "a/b"
            ])
            .expect("read"),
            Task::Update(
                PathBuf::from("h"),
                Kept::RELEASE,
                Column::Release,
                names(&["a/b"])
            )
        );
    }

    /// Verifies: M0.306. Technique: partition -- a part, a word that is
    /// none, a word that is no UTF-8. Oracle: specification (a part on the
    /// command line reads as `Part::from_str`, its refusal says the form).
    #[test]
    fn a_part_on_the_command_line_reads_as_its_text_does() {
        assert_eq!(
            Part::from_argument(OsStr::new("1/2")),
            Ok(Part::new(1, 2).expect("a part"))
        );
        let refusal = Unreadable::because(
            "a part is <index>/<count>, the index from 1 to the count and the count from 1 to 16",
        );
        for word in [
            OsStr::new("3/2"),
            OsStr::new(""),
            OsStr::from_bytes(b"1/\xff"),
        ] {
            assert_eq!(Part::from_argument(word), Err(refusal.clone()), "{word:?}");
        }
    }

    fn names(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// What the release tier took of `test` of `target` in `times`.
    fn released(times: &Times, target: &str, test: &str) -> Option<f64> {
        times
            .released_of(target)
            .find(|(each, _)| *each == test)
            .map(|(_, seconds)| seconds)
    }

    /// The times of `rows`, under the file's header.
    fn times(rows: &str) -> Times {
        Times::read(&format!("{HEADER}{rows}")).expect("times")
    }

    // Requirement: M0.306, a part is `<index>/<count>`, the index from 1 to
    // the count and the count from 1 to MOST_PARTS. Technique: boundary
    // values on both numbers, and malformed words. Oracle: the grammar.
    #[test]
    fn a_part_is_its_index_of_its_count_within_their_bounds() {
        let part: Part = "1/2".parse().expect("a part");
        assert_eq!((part.index(), part.count()), (1, 2));
        assert_eq!(part.to_string(), "1/2");
        let last = format!("{MOST_PARTS}/{MOST_PARTS}");
        assert_eq!(last.parse::<Part>().map(|part| part.to_string()), Ok(last));
        assert_eq!("1/1".parse::<Part>().map(Part::count), Ok(1));
        for word in [
            "0/2",
            "3/2",
            "1/0",
            "1/17",
            "",
            "1",
            "/2",
            "1/",
            "a/2",
            "1/2/3",
            "+1/2",
            "1/ 2",
            "-1/2",
            "99999999999999999999999/2",
        ] {
            assert_eq!(
                word.parse::<Part>(),
                Err(Unparted(word.to_owned())),
                "{word:?}"
            );
        }
        assert_eq!(Part::new(2, 2).map(Part::index), Ok(2));
        assert_eq!(Part::new(0, 1), Err(Unparted("0/1".to_owned())));
        assert_eq!(
            atomos_error::said(&Unparted("3/2".to_owned())),
            "a part is <index>/<count>, the index from 1 to the count and the count from 1 to 16: \
             not \"3/2\""
        );
    }

    // Requirement: M0.306 and M0.693, the tree's times are a target, a test
    // and its seconds to a tenth in a merge and in the release tier, `-`
    // where one column has none, each test once. Technique: partition over
    // well- and malformed rows. Oracle: the file's declared columns.
    #[test]
    fn the_times_are_read_as_their_file_declares_them() {
        let read = times("# a comment\natomos-cli/qemu\ta\t12.5\t-\natomos-cli/qemu\tb\t7\t-\n");
        assert_eq!(read.weight("atomos-cli/qemu", "a"), 125);
        assert_eq!(read.weight("atomos-cli/qemu", "b"), 70);
        assert_eq!(released(&read, "atomos-cli/qemu", "a"), None);
        assert_eq!(read.longest_released(), None);
        // Each column on its own: a test the release tier alone measured
        // weighs as unmeasured in a merge, and the other way round.
        let apart = times("t/q\tmerged\t4\t-\nt/q\treleased\t-\t90.5\nt/q\tboth\t2\t30\n");
        assert_eq!(apart.weight("t/q", "released"), 40);
        assert_eq!(released(&apart, "t/q", "released"), Some(90.5));
        assert_eq!(released(&apart, "t/q", "both"), Some(30.0));
        assert_eq!(released(&apart, "t/q", "merged"), None);
        assert_eq!(released(&apart, "other/q", "both"), None);
        assert_eq!(apart.longest_released(), Some(90.5));
        for (text, misfit) in [
            ("atomos-cli/qemu\ta\t1", Misfit::Missing("release")),
            (
                "atomos-cli/qemu\ta\t1\t-\textra",
                Misfit::Extra {
                    count: 4,
                    extra: "extra".to_owned(),
                },
            ),
            ("atomos-cli/qemu\t\t1\t-", Misfit::Empty("test")),
        ] {
            assert_eq!(
                Times::read(text),
                Err(Untimed::Form(Refused { line: 1, misfit })),
                "{text:?}"
            );
        }
        for (line, text) in [
            (1, "atomos-cli\ta\t1\t-"),
            (1, "atomos cli/qemu\ta\t1\t-"),
            (1, "atomos-cli/qemu\ta\t1.25\t-"),
            (1, "atomos-cli/qemu\ta\t1.\t-"),
            (1, "atomos-cli/qemu\ta\t.5\t-"),
            (1, "atomos-cli/qemu\ta\t-1\t-"),
            (1, "atomos-cli/qemu\ta\t99999999999999999999\t-"),
            (1, "atomos-cli/qemu\ta\t1\t1.25"),
            (1, "atomos-cli/qemu\ta\t-\t--"),
            // A row that times nothing.
            (1, "atomos-cli/qemu\ta\t-\t-"),
        ] {
            assert_eq!(
                Times::read(text),
                Err(Untimed::Row {
                    line,
                    text: text.to_owned()
                }),
                "{text:?}"
            );
        }
        assert_eq!(
            Times::read("t/q\ta\t1\t-\nt/q\ta\t2\t-\n"),
            Err(Untimed::Twice {
                line: 2,
                target: "t/q".to_owned(),
                test: "a".to_owned()
            })
        );
        // Twice, whichever column each row times.
        assert_eq!(
            Times::read("t/q\ta\t-\t1\nt/q\ta\t2\t-\n"),
            Err(Untimed::Twice {
                line: 2,
                target: "t/q".to_owned(),
                test: "a".to_owned()
            })
        );
        assert_eq!(
            atomos_error::said(&Untimed::Twice {
                line: 2,
                target: "t/q".to_owned(),
                test: "a".to_owned()
            }),
            "line 2: t/q a is written twice"
        );
        assert!(matches!(
            Times::read("# kind: data\n# columns:\ttarget\ttest\tseconds\twhy\nt/q\ta\t1\t-\n"),
            Err(Untimed::Undeclared(_))
        ));
    }

    /// Verifies: REQ-CI-6213. Technique: round trip. Oracle: the writer's bytes.
    /// The tree's own file is in the form the driver writes (M0.306,
    /// M0.693), so that `build part-times` rewrites one column of it and leaves
    /// the other as it is.
    #[test]
    fn the_tree_s_times_are_as_the_driver_writes_them() {
        let tracked = include_str!("../../../../ci/effect-times.tsv");
        let read = Times::read(tracked).expect("the tree's times");
        assert_eq!(read.written().as_deref(), Ok(tracked));
    }

    // Requirement: M0.306, a test the file does not hold may be the
    // slowest. Technique: partition -- measured, unmeasured of a measured
    // target, of an unmeasured target, measured at nought. Oracle: the
    // rule in Times::weight's documentation.
    #[test]
    fn an_unmeasured_test_weighs_as_the_longest_of_its_target() {
        let read = times("t/q\tquick\t1.0\t-\nt/q\tslow\t300.0\t-\nt/q\tnone\t0\t-\n");
        assert_eq!(read.weight("t/q", "quick"), 10);
        assert_eq!(read.weight("t/q", "new"), 3_000);
        assert_eq!(read.weight("other/q", "new"), UNMEASURED);
        assert_eq!(read.weight("t/q", "none"), 1);
    }

    // Requirement: M0.306 and M0.693, the file is written as it is read,
    // both columns. Technique: round trip. Oracle: reading what was written
    // gives the same times.
    #[test]
    fn the_times_written_read_back_as_they_were() {
        let read = times("b/q\tz\t12.5\t-\na/q\tx\t3\t60\na/q\tw\t-\t7.5\n");
        let written = read.written().expect("written");
        assert!(
            written.starts_with("# The measured time of each"),
            "{written}"
        );
        assert!(
            written.ends_with(
                "# kind: data\n# columns:\ttarget\ttest\tseconds\trelease\n\
                 a/q\tw\t-\t7.5\na/q\tx\t3.0\t60.0\nb/q\tz\t12.5\t-\n"
            ),
            "{written}"
        );
        assert_eq!(Times::read(&written), Ok(read));
        // A test's name no row may hold is refused, never written as
        // another row.
        let tabbed = Times {
            measured: std::collections::BTreeMap::from([(
                "a/q".to_owned(),
                std::collections::BTreeMap::from([("x\ty".to_owned(), 1)]),
            )]),
            released: std::collections::BTreeMap::new(),
        };
        assert_eq!(
            tabbed.written(),
            Err(atomos_tsv::Unwritable::Separator("test"))
        );
    }

    // Requirement: M0.306, the longest first, each to the part holding the
    // least. Technique: a worked example with ties. Oracle: the rule, by
    // hand, each step written out below.
    #[test]
    fn the_longest_go_first_each_to_the_part_that_holds_the_least() {
        let read = times(
            "t/q\ta\t9\t-\nt/q\tb\t7\t-\nt/q\tc\t5\t-\nt/q\td\t4\t-\nt/q\te\t4\t-\nt/q\tf\t1\t-\n",
        );
        // a 9 -> 1 (9, 0); b 7 -> 2 (9, 7); c 5 -> 2 (9, 12); d 4 -> 1
        // (13, 12); e 4 -> 2 (13, 16); f 1 -> 1 (14, 16).
        let division =
            divided("t/q", &names(&["f", "e", "d", "c", "b", "a"]), &read, 2).expect("a division");
        assert_eq!(
            division,
            Division {
                target: "t/q".to_owned(),
                parts: vec![names(&["a", "d", "f"]), names(&["b", "c", "e"])],
            }
        );
        // Equal times go by name, and an empty part is a part.
        let even = times("t/q\tx\t1\t-\nt/q\ty\t1\t-\n");
        assert_eq!(
            divided("t/q", &names(&["y", "x"]), &even, 3).map(|division| division.parts),
            Ok(vec![names(&["x"]), names(&["y"]), Vec::new()])
        );
        assert_eq!(
            divided("t/q", &[], &even, 2).map(|division| division.parts),
            Ok(vec![Vec::new(), Vec::new()])
        );
    }

    // Requirement: M0.306, no test runs twice. Technique: error guessing,
    // a listing with a name twice. Oracle: the refusal names it.
    #[test]
    fn a_listing_that_names_a_test_twice_is_refused() {
        assert_eq!(
            divided("t/q", &names(&["a", "b", "a"]), &Times::default(), 2),
            Err(Unpartitioned::Listed {
                target: "t/q".to_owned(),
                test: "a".to_owned()
            })
        );
    }

    // Requirement: M0.306, the check at run time: every test listed in
    // exactly one part, no other, in as many parts as asked. Technique:
    // partition over each way a division can fail. Oracle: the check's
    // own words, each list named.
    #[test]
    fn a_division_that_is_none_of_the_tests_listed_is_refused() {
        let listed = names(&["a", "b", "c"]);
        let of = |parts: Vec<Vec<String>>| Division {
            target: "t/q".to_owned(),
            parts,
        };
        assert_eq!(
            checked(&of(vec![names(&["a", "c"]), names(&["b"])]), &listed, 2),
            Ok(())
        );
        assert_eq!(
            checked(&of(vec![names(&["a", "c"]), names(&["b"])]), &listed, 3),
            Err(Unpartitioned::Counted {
                target: "t/q".to_owned(),
                asked: 3,
                found: 2
            })
        );
        let uneven = checked(&of(vec![names(&["a", "x"]), names(&["a"])]), &listed, 2);
        assert_eq!(
            uneven,
            Err(Unpartitioned::Uneven {
                target: "t/q".to_owned(),
                missing: names(&["b", "c"]),
                twice: names(&["a"]),
                foreign: names(&["x"]),
            })
        );
        assert_eq!(
            uneven.map_err(|error| atomos_error::said(&error)),
            Err(
                "t/q: not a division of the tests listed: in no part [\"b\", \"c\"], in more \
                 than one [\"a\"], not listed [\"x\"]"
                    .to_owned()
            )
        );
        // No part asked: no part holds a test, and the check says so.
        assert_eq!(
            divided("t/q", &names(&["a"]), &Times::default(), 0),
            Err(Unpartitioned::Uneven {
                target: "t/q".to_owned(),
                missing: names(&["a"]),
                twice: Vec::new(),
                foreign: Vec::new(),
            })
        );
    }

    // Requirement: M0.306, a part answers its own tests and writes the
    // whole division as a line of the run's events. Technique: state, both
    // parts of one listing. Oracle: the division of the worked example
    // above, and its line read back.
    #[test]
    fn a_part_answers_its_tests_and_writes_the_whole_division() {
        let read = times("t/q\ta\t9\t-\nt/q\tb\t7\t-\nt/q\tc\t5\t-\n");
        let listed = names(&["c", "b", "a"]);
        let first = Part::new(1, 2).expect("a part");
        let second = Part::new(2, 2).expect("a part");
        let (answer, divided) = selected(first, "t/q", &listed, &read).expect("selected");
        let line = divided.line().expect("a line");
        assert_eq!(answer, "a\n");
        let (other, other_divided) = selected(second, "t/q", &listed, &read).expect("selected");
        let other_line = other_divided.line().expect("a line");
        assert_eq!(other, "b\nc\n");
        let written: Divided = atomos_json::from_str(&line).expect("a division's line");
        assert_eq!(
            written,
            Divided {
                part: 1,
                of: 2,
                division: Division {
                    target: "t/q".to_owned(),
                    parts: vec![names(&["a"]), names(&["b", "c"])],
                }
            }
        );
        let theirs: Divided = atomos_json::from_str(&other_line).expect("a division's line");
        assert_eq!(theirs.division, written.division);
        assert_eq!(theirs.part, 2);
        assert_eq!(
            line,
            r#"{"event":"divided","part":1,"of":2,"target":"t/q","parts":[["a"],["b","c"]]}"#
        );
        assert_eq!(
            selected(first, "t/q", &names(&["a", "a"]), &read).map(|_| ()),
            Err(Unpartitioned::Listed {
                target: "t/q".to_owned(),
                test: "a".to_owned()
            })
        );
    }

    fn run(tier: &str, seconds: f64, result: &str, name: &str) -> Row {
        Row {
            when: "1".to_owned(),
            tier: tier.to_owned(),
            tree: "-".to_owned(),
            seconds,
            result: result.to_owned(),
            name: name.to_owned(),
            processor: None,
            work: None,
            load: None,
        }
    }

    // Requirement: M0.306, a test's time is the median of its last five
    // passed runs in the tier, as the effect stage orders its tests.
    // Technique: partition over the results and tiers, the boundary of
    // five runs, an even count. Oracle: the stage's awk, by hand.
    #[test]
    fn a_test_s_time_is_the_median_of_its_last_five_passed_runs_in_the_tier() {
        let rows = vec![
            run("release", 1000.0, "ok", "a"),
            run("release", 10.0, "ok", "a"),
            run("release", 30.0, "high", "a"),
            run("release", 20.0, "moved", "a"),
            run("release", 50.0, "ok", "a"),
            run("release", 40.0, "ok", "a"),
            run("release", 5.0, "failed", "a"),
            run("release", 5.0, "slow", "a"),
            run("commit", 5.0, "ok", "a"),
            run("release", 12.34, "ok", "b"),
            run("release", 16.0, "ok", "b"),
            run("release", 7.0, "failed", "c"),
        ];
        let read = measured(
            &[("t/q".to_owned(), rows.clone())],
            "release",
            Column::Merge,
        );
        // a's last five passed: 10, 30, 20, 50, 40 -- 1000 is the sixth;
        // their median 30. b's two: the higher, 16. c none.
        assert_eq!(read.weight("t/q", "a"), 300);
        assert_eq!(read.weight("t/q", "b"), 160);
        assert_eq!(
            read.written()
                .expect("written")
                .lines()
                .filter(|line| line.starts_with("t/q\t"))
                .count(),
            2
        );
        let rounded = measured(
            &[("t/q".to_owned(), vec![run("release", 12.34, "ok", "b")])],
            "release",
            Column::Merge,
        );
        assert_eq!(rounded.weight("t/q", "b"), 123);
        // A history whose time is no finite number times that test not.
        let unreadable = measured(
            &[(
                "t/q".to_owned(),
                vec![
                    run("release", f64::NAN, "ok", "d"),
                    run("release", 3.0, "ok", "e"),
                ],
            )],
            "release",
            Column::Merge,
        );
        assert!(
            !unreadable.measured["t/q"].contains_key("d"),
            "{unreadable:?}"
        );
        assert_eq!(unreadable.weight("t/q", "e"), 30);
        // Into the release tier's column by the same rule, the merge's
        // left to the tree's file, which keeps its release column beside a
        // merge's measured anew.
        let anew = measured(&[("t/q".to_owned(), rows)], "release", Column::Release);
        assert_eq!(released(&anew, "t/q", "a"), Some(30.0));
        assert_eq!(released(&anew, "t/q", "b"), Some(16.0));
        assert_eq!(anew.weight("t/q", "a"), UNMEASURED);
        let tree = times("t/q\ta\t7\t-\nt/q\told\t1\t500\n");
        let both = anew.beside(&tree, Column::Release);
        assert_eq!(
            (both.weight("t/q", "a"), both.weight("t/q", "old")),
            (70, 10)
        );
        assert_eq!(released(&both, "t/q", "a"), Some(30.0));
        assert_eq!(
            released(&both, "t/q", "old"),
            None,
            "measured anew, not kept"
        );
        let merged = measured(
            &[("t/q".to_owned(), vec![run("release", 9.0, "ok", "a")])],
            "release",
            Column::Merge,
        )
        .beside(&tree, Column::Merge);
        assert_eq!(merged.weight("t/q", "a"), 90);
        assert_eq!(merged.weight("t/q", "old"), 90, "the longest of its target");
        assert_eq!(released(&merged, "t/q", "old"), Some(500.0));
    }

    fn any_listing() -> impl Strategy<Value = (Vec<String>, Times, usize)> {
        (
            proptest::collection::btree_set("[a-z_:]{1,12}", 0..40),
            proptest::collection::vec(0u32..50_000, 40),
            1..=MOST_PARTS,
        )
            .prop_map(|(tests, seconds, count)| {
                let tests: Vec<String> = tests.into_iter().collect();
                // About half measured, the rest not.
                let rows = tests
                    .iter()
                    .zip(&seconds)
                    .filter(|(_, tenths)| *tenths % 2 == 0)
                    .fold(String::new(), |mut rows, (test, tenths)| {
                        let _ = writeln!(rows, "t/q\t{test}\t{}.{}\t-", tenths / 10, tenths % 10);
                        rows
                    });
                let file = format!("{HEADER}{rows}");
                (tests, Times::read(&file).expect("times"), count)
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Requirement: M0.306, every test is in exactly one part, for any
        // listing and any count. Technique: property over arbitrary lists.
        // Oracle: the partition's definition -- the parts' union is the
        // listing, no two parts share a test, as many parts as asked.
        #[test]
        fn every_test_listed_is_in_exactly_one_part((tests, times, count) in any_listing()) {
            let division = divided("t/q", &tests, &times, count).expect("a division");
            prop_assert_eq!(division.parts.len(), count);
            let all: Vec<&String> = division.parts.iter().flatten().collect();
            let unique: BTreeSet<&String> = all.iter().copied().collect();
            prop_assert_eq!(all.len(), tests.len());
            prop_assert_eq!(unique, tests.iter().collect::<BTreeSet<_>>());
            prop_assert_eq!(checked(&division, &tests, count), Ok(()));
        }

        // Requirement: M0.306, two machines reach one division without
        // asking each other, whatever order each listed the tests in.
        // Technique: metamorphic, a permutation of the input. Oracle: the
        // same division.
        #[test]
        fn the_division_is_the_same_in_whatever_order_the_tests_are_listed(
            (tests, times, count, shuffled) in any_listing().prop_flat_map(
                |(tests, times, count)| {
                    let shuffled = Just(tests.clone()).prop_shuffle();
                    (Just(tests), Just(times), Just(count), shuffled)
                },
            ),
        ) {
            prop_assert_eq!(
                divided("t/q", &tests, &times, count),
                divided("t/q", &shuffled, &times, count)
            );
        }

        // Requirement: M0.306, the parts are balanced by their times.
        // Technique: property. Oracle: Graham's bound for the longest-
        // processing-time rule -- no part holds more than the mean of the
        // parts and the longest test.
        #[test]
        fn no_part_holds_more_than_the_mean_and_the_longest_test(
            (tests, times, count) in any_listing(),
        ) {
            let division = divided("t/q", &tests, &times, count).expect("a division");
            let weights: Vec<u64> = tests.iter().map(|test| times.weight("t/q", test)).collect();
            let total: u64 = weights.iter().sum();
            let longest = weights.iter().copied().max().unwrap_or(0);
            for part in &division.parts {
                let load: u64 = part.iter().map(|test| times.weight("t/q", test)).sum();
                prop_assert!(load * count as u64 <= total + longest * count as u64,
                    "{load} of {total} over {count} parts, the longest {longest}");
            }
        }
    }
}
