// SPDX-License-Identifier: Apache-2.0

//! The `counts` stage: performance gated before a landing by what a shared
//! machine counts exactly (CONTRIBUTING §5d rule 45, decision 0279 section
//! 4 as amended 2026-12-28, roadmap M0.569, measurement 0498).
//!
//! A shared build machine cannot time a change honestly -- its guest has
//! no counters of the processor, and what runs beside a run moves its
//! processor time by a twentieth and more -- but valgrind counts exactly:
//! the instructions a program executes do not depend on the machine's load
//! (study qualityconcept §7). So each scenario of the one table of
//! budgets, `ci/budgets.tsv` ([`LIST`]), whose instrument is callgrind
//! ([`atomos_conformance::budgets::Instrument::Callgrind`]) -- a count
//! gate, its scope the test that is the scenario,
//! `test:<crate>/<target>/<test>`, held to a shift against its base -- is
//! counted once on the candidate, the tree as it stands, and once on the
//! change's base ([`crate::base`]), both built and counted in the same run
//! on the same machine: no record of another run's counts decides a
//! verdict, so no record's age and no other machine can. The count is
//! the unit the row asks: instructions by callgrind, the system calls
//! valgrind traces in the same run, and allocations or their bytes by
//! dhat.
//!
//! **The key.** A count is compared only with one of the same key: the
//! toolchain each tree pins (`rustc -vV` and its `rust-toolchain.toml`'s
//! channel: the stage's cargo builds both trees, so a change that moves
//! the pin is not counted at all), the test function's own item -- its
//! text from `fn` to its closing brace, as Rust's tokens, so that a
//! comment, an attribute or a test added beside it moves nothing -- and
//! the files its row names as its `inputs:`, each read whole, a directory
//! file by file, as the scenario's own code and data move the count with
//! no change of the code it counts ([`Key`]). That the row names every
//! file the test opens is C-BUDGETS-1's, as far as the syntax shows it. A
//! scenario whose toolchain, test or inputs the change moves is said not
//! compared, with what moved: its count on the candidate is the next
//! change's base. A scenario the base lacks -- its test program or its
//! test -- is counted on the candidate alone and said not compared; one
//! whose test does not run on the candidate fails, never two empty counts
//! compared. The key holds the processor's model too, one by construction
//! here, both trees counted on the one machine of the one run; the verdict
//! refuses counts of two models all the same, with what to do ([`judged`]),
//! the guard of every caller that brings counts of two runs.
//!
//! **The verdict.** Above the row's shift -- `+1 %` of the instructions,
//! `+0 %` for a count that may not grow at all, one the scenario's own
//! inputs fix -- the scenario fails, unless the row's cell, the decided
//! trade `accepted: +<n> % by <decision> for <row> until <day>`, accepts
//! the shift: a cell holds for the change that writes it, as long as the
//! base's row lacks its trade -- its bound or a looser one, by its
//! decision -- and is spent once it has landed, the row's own
//! shift judging again and the failure saying to take the cell out. The
//! verdict names an accepting cell with its decision and justification,
//! and a cell the count grew past as exceeded. A failure of
//! instructions names the functions whose instructions changed most, from
//! `callgrind_annotate` of both sides, so that the cause comes with the
//! verdict.
//!
//! **Where it runs.** In the feature tier, the scenarios in the change's
//! closure: those of the crates the affected stage's own rule answers
//! for the paths the change holds ([`crate::affected::reaching`]); in the release tier
//! every scenario. Both trees are built in the profile [`PROFILE`] --
//! the release profile's optimisation, the symbols kept so that a
//! function can be named -- defined on cargo's command line for both, so
//! that a base that predates it builds alike. The base is checked out
//! beside the repository's root and removed as the stage ends; it builds
//! into the candidate's target directory, under [`BASE_TARGET`], warm from
//! run to run where the base moved little and gone with the tree's target.
//! Each scenario runs held to one processor, as an absolute budget's run
//! apart (`ATOMOS_BUDGET_RUN=1`, `atomos_testkit::budget`), so that an
//! absolute budget's test measures its workload once rather than judge it.
//! The whole stage, both builds included, ends within [`STEP`].
//!
//! valgrind is a host tool (`ci/tools.tsv`) and the processor's hold
//! util-linux's `taskset`.

pub mod readings;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_conformance::Day;
use atomos_conformance::budgets::{self as table, Standing, Tested, Unit};

use crate::flakes::rounds::Unit as Program;
use crate::model::Tier;
use crate::process::Program as Started;
use crate::run::Outcome;

/// The table of budgets, whose counted scenarios the stage judges, from
/// the repository's root.
pub const LIST: &str = table::LIST;

/// The profile both trees build their scenarios in: the release profile's
/// optimisation and overflow checks, as a shipped program has them, with
/// its symbols kept, so that callgrind names a function, without link-time
/// optimisation across crates and with sixteen units of code generation,
/// so that a test program links in seconds, and unwinding, as the test
/// harness needs it.
pub const PROFILE: &str = "counted";

/// The profile's settings, as cargo's `--config` takes them: defined on
/// the command line for both trees, never in a manifest, so that a base
/// whose manifest predates it -- or holds another -- builds alike.
pub const SETTINGS: [(&str, &str); 7] = [
    ("inherits", "\"release\""),
    ("lto", "false"),
    ("codegen-units", "16"),
    ("strip", "\"none\""),
    ("debug", "false"),
    ("panic", "\"unwind\""),
    ("incremental", "false"),
];

/// The stage's length at the most, the base laid out, both trees' builds
/// and every scenario's count: the landing run's budget beside the QEMU
/// stage (study qualityconcept §7.2). What is not done within it fails,
/// said as the stage's time spent, never the bound raised; a closure that
/// outgrows it is to be split across parts of the stage, which its first
/// scenarios -- five minutes cold, both builds included, seconds warm --
/// do not need (measurement 0498).
pub const STEP: Duration = Duration::from_mins(20);

/// Where in the candidate's target directory the base's builds go, kept
/// warm from run to run and removed with the tree's target.
pub const BASE_TARGET: &str = "counts-base";

/// The test harness's own report, by the name callgrind leaves it out of
/// a count by (`--toggle-collect`): libtest's formatters, which write the
/// time a run took -- its digits, and the instructions that format them,
/// differ from run to run. A toolchain whose libtest names them otherwise
/// leaves the toggle matching nothing, every instruction counted again;
/// the count's own test of this name says so.
pub const HARNESS: &str = "*test::formatters::*";

/// The variable an absolute budget's test runs its workload once under,
/// as a run apart: `atomos_testkit::budget::held::APART`.
pub const APART: &str = "ATOMOS_BUDGET_RUN";

/// The functions a failure of instructions names, the most changed first.
pub const NAMED: usize = 12;

/// The rule that says the crates a change reaches, as a run says it: the
/// affected stage's ([`crate::affected`]).
pub const RULE: &str = "the affected stage's rule";

/// Why the stage could not count.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The table could not be read.
    #[error("{LIST} could not be read")]
    Unread(#[source] std::io::Error),
    /// A row is out of the table's form, by its line.
    #[error("{LIST}:{line}: {why}")]
    Unformed {
        /// Its line, from one; nought for the table as a whole.
        line: usize,
        /// What is wrong with it, said whole.
        why: String,
    },
    /// The change has no base to count.
    #[error(transparent)]
    Baseless(#[from] crate::base::Baseless),
    /// Git could not say what changed, or lay the base.
    #[error(transparent)]
    Git(#[from] crate::repository::Error),
    /// A program of the stage could not be run to its end.
    #[error(transparent)]
    Program(#[from] atomos_syscall_process::supervision::Error),
    /// A program of the stage ran and failed.
    #[error("{program} failed (exit {status}): {said}")]
    Failed {
        /// The program, with its arguments.
        program: String,
        /// Its exit status.
        status: i32,
        /// What it said on its standard error, its end.
        said: String,
    },
    /// The workspace's crates could not be read.
    #[error("the workspace's crates could not be read")]
    Workspace(#[source] crate::flakes::Error),
    /// A file of the stage could not be read or written.
    #[error("{} could not be read or written", .0.display())]
    File(PathBuf, #[source] std::io::Error),
    /// valgrind wrote a file that says no count.
    #[error("{} says no count", path.display())]
    Uncounted {
        /// The file.
        path: PathBuf,
        /// What it lacks.
        #[source]
        unread: readings::Unread,
    },
    /// The machine says no processor's model, or none this process may
    /// run on.
    #[error("{0}")]
    Unplaced(&'static str),
    /// The affected stage's rule could not say which crates the change
    /// reaches: it could not be asked, failed, or refused to answer.
    #[error(transparent)]
    Affected(#[from] crate::affected::Error),
    /// A tree's `rust-toolchain.toml` is refused by its one reader.
    #[error("{} is refused by its one reader", .path.display())]
    Unpinned {
        /// The file.
        path: PathBuf,
        /// Why its reader refuses it.
        #[source]
        source: atomos_toolchain_file::Malformed,
    },
    /// The scenario's program ran no test of its name.
    #[error(
        "it ran no test named {test} ({said}): the table names a test its program does not \
         hold, or one it ignores"
    )]
    Unrun {
        /// The test the table names.
        test: String,
        /// The program's own summary, or that it said none.
        said: String,
    },
    /// valgrind wrote no file of its tool.
    #[error("valgrind wrote no file of its tool into {}", .0.display())]
    Fileless(PathBuf),
    /// The stage's time ran out before anything was counted.
    #[error(
        "the stage spent its {0} s before it counted a scenario, the base laid out and both \
         trees built: split the change's closure across parts of the stage, never the bound \
         raised (measurement 0498)"
    )]
    Late(u64),
}

/// A counted scenario: a row of the table callgrind counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// Its row's line, from one.
    pub line: usize,
    /// Its row's id.
    pub id: String,
    /// The test that is the scenario.
    pub tested: Tested,
    /// What is counted.
    pub unit: Unit,
    /// The shift above the base's count it is held to, in thousandths of
    /// a per cent: `1000` for `+1 %`.
    pub bound: u64,
    /// Its row's cell, the decided trade it accepts beside its own shift:
    /// `accepted: +<n> % by <decision> for <row> until <day>`, held for the
    /// change that writes it.
    pub cell: Option<table::Accepted>,
    /// The files and directories its test reads, from the repository's
    /// root: `inputs:`, a part of its key.
    pub inputs: Vec<String>,
    /// Why the row stands, as its why says.
    pub why: String,
}

/// The counted scenarios of the table `text`, in their order.
///
/// # Errors
///
/// The first row out of the table's form, by its line.
pub fn read(text: &str) -> Result<Vec<Scenario>, Error> {
    let mut scenarios = Vec::new();
    for row in table::read(text) {
        let budget = row.map_err(|wrong| Error::Unformed {
            line: wrong.line,
            why: wrong.why,
        })?;
        // The table's own rule holds a counted row's scope, class and
        // bound (C-BUDGETS-1): a row out of it is no budget read above.
        let (true, Some(tested), Some(bound)) = (
            budget.is_counted(),
            Tested::written(&budget.scope),
            budget.bound.shift_thousandths(),
        ) else {
            continue;
        };
        scenarios.push(Scenario {
            line: budget.line,
            id: budget.id,
            tested,
            unit: budget.unit,
            bound,
            cell: budget.accepted,
            inputs: budget.inputs,
            why: budget.why,
        });
    }
    Ok(scenarios)
}

/// Which of valgrind's tools counts a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tool {
    /// callgrind: instructions, and the system calls valgrind traces in
    /// the same run.
    Callgrind,
    /// dhat: allocations and their bytes.
    Dhat,
}

impl Tool {
    /// The tool that counts `unit`.
    #[must_use]
    pub fn of(unit: Unit) -> Self {
        if matches!(unit, Unit::Allocations | Unit::Bytes) {
            Self::Dhat
        } else {
            Self::Callgrind
        }
    }

    /// The word valgrind names it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Callgrind => "callgrind",
            Self::Dhat => "dhat",
        }
    }
}

/// What a count is compared by: two counts are compared only where their
/// keys are the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The processor's model, as `/proc/cpuinfo` names it.
    pub processor: String,
    /// The toolchain the tree builds with, as `rustc -vV` says its
    /// release and commit.
    pub toolchain: String,
    /// The scenario's test function as its tokens say it, comments and
    /// attributes left out (`atomos_conformance::budgets::test_item`); none
    /// where the target is the library's tests, which are the code
    /// counted, or the tree holds no such test.
    pub test: Option<String>,
    /// The files its row names as its inputs, each with its bytes, a
    /// directory's every file in the order of their paths; a file the tree
    /// lacks with none.
    pub inputs: Vec<(String, Vec<u8>)>,
}

/// What differs between two keys, the first that does in the key's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Differs {
    /// Another processor's model.
    Processor {
        /// The base's.
        base: String,
        /// The candidate's.
        candidate: String,
    },
    /// Another toolchain.
    Toolchain {
        /// The base's.
        base: String,
        /// The candidate's.
        candidate: String,
    },
    /// The scenario's own test or one of its inputs changed.
    Inputs {
        /// What changed: the test by its name, or an input's path from the
        /// repository's root.
        path: String,
    },
    /// The base holds no such scenario: the change brings it.
    New {
        /// Its test.
        test: String,
    },
}

impl Key {
    /// What differs between this key, the base's, and `candidate`'s; none
    /// where they are the same.
    #[must_use]
    pub fn differs(&self, candidate: &Self) -> Option<Differs> {
        if self.processor != candidate.processor {
            return Some(Differs::Processor {
                base: self.processor.clone(),
                candidate: candidate.processor.clone(),
            });
        }
        if self.toolchain != candidate.toolchain {
            return Some(Differs::Toolchain {
                base: self.toolchain.clone(),
                candidate: candidate.toolchain.clone(),
            });
        }
        if self.test != candidate.test {
            return Some(Differs::Inputs {
                path: "test function".to_owned(),
            });
        }
        let (before, now) = (self.by_path(), candidate.by_path());
        before
            .keys()
            .chain(now.keys())
            .find(|path| before.get(*path) != now.get(*path))
            .map(|path| Differs::Inputs {
                path: (*path).to_owned(),
            })
    }

    /// The key's inputs, each file's bytes by its path.
    fn by_path(&self) -> BTreeMap<&str, &[u8]> {
        self.inputs
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
            .collect()
    }
}

impl fmt::Display for Differs {
    /// What differs, said with what to do.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Processor { base, candidate } => write!(
                formatter,
                "the base was counted on {base} and the candidate on {candidate}: a count is \
                 compared on one processor's model alone, as another model's C library takes \
                 other paths -- count both trees on one machine, as the stage does in one run"
            ),
            Self::Toolchain { base, candidate } => write!(
                formatter,
                "not compared: the change moves the toolchain from {base} to {candidate}, whose \
                 code differs whatever the change -- the candidate stage judges the toolchain, \
                 and the next change is counted against this one"
            ),
            Self::Inputs { path } => write!(
                formatter,
                "not compared: the change moves the scenario's own {path}, so the two trees \
                 count different work -- the next change is counted against this one"
            ),
            Self::New { test } => write!(
                formatter,
                "not compared: the base holds no test {test} -- the change brings the scenario, \
                 and the next change is counted against this one"
            ),
        }
    }
}

/// A scenario counted on one tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    /// What it is compared by.
    pub key: Key,
    /// The count.
    pub count: u64,
    /// callgrind's files of its processes, which name its functions; none
    /// for dhat's.
    pub files: Vec<PathBuf>,
}

/// How a scenario came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Within the row's shift.
    Held {
        /// The base's count.
        base: u64,
        /// The candidate's.
        candidate: u64,
    },
    /// Above the row's shift, within the one its cell accepts for the
    /// change that writes it.
    Accepted {
        /// The base's count.
        base: u64,
        /// The candidate's.
        candidate: u64,
        /// The cell that accepts it, which its decision justifies.
        cell: table::Accepted,
    },
    /// Above the row's shift, and no cell accepts it.
    Grew {
        /// The base's count.
        base: u64,
        /// The candidate's.
        candidate: u64,
        /// The row's cell, where it holds one: spent, lapsed, or exceeded
        /// too.
        cell: Option<Cell>,
    },
    /// Not compared: the keys differ in the toolchain or the inputs.
    Uncompared(Differs),
    /// Refused: the keys differ in the processor's model.
    Refused(Differs),
}

/// What became of a row's cell where its count grew past the row's shift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cell {
    /// The base's row holds its trade already: it landed, and accepts
    /// nothing more.
    Spent(table::Accepted),
    /// Its last day has passed: it accepts nothing.
    Lapsed {
        /// The cell.
        cell: table::Accepted,
        /// The day it was judged on.
        today: Day,
    },
    /// It holds for this change, and the count grew past it too.
    Exceeded(table::Accepted),
}

impl Verdict {
    /// Whether it fails the stage.
    #[must_use]
    pub fn fails(&self) -> bool {
        matches!(self, Self::Grew { .. } | Self::Refused(_))
    }
}

/// Whether `candidate` lies within `bound` thousandths of a per cent above
/// `base`: exactly, in integers, `candidate <= base * (1 + bound / 100,000)`.
#[must_use]
pub fn within(base: u64, candidate: u64, bound: u64) -> bool {
    u128::from(candidate) * 100_000 <= u128::from(base) * (100_000 + u128::from(bound))
}

/// The shift from `base` to `candidate` in per cent, to three places,
/// signed: `+1.234 %`; `+inf %` where the base counted nothing and the
/// candidate something.
#[must_use]
pub fn shift(base: u64, candidate: u64) -> String {
    if base == 0 {
        return if candidate == 0 {
            "+0.000 %".to_owned()
        } else {
            "+inf %".to_owned()
        };
    }
    let (sign, moved) = if candidate >= base {
        ('+', candidate - base)
    } else {
        ('-', base - candidate)
    };
    // Thousandths of a per cent, rounded to the nearest.
    let thousandths = (u128::from(moved) * 100_000 + u128::from(base) / 2) / u128::from(base);
    format!("{sign}{}.{:03} %", thousandths / 1000, thousandths % 1000)
}

/// `thousandths` of a per cent, written as the table writes a shift.
#[must_use]
pub fn per_cent(thousandths: u64) -> String {
    let (whole, part) = (thousandths / 1000, thousandths % 1000);
    if part == 0 {
        format!("+{whole} %")
    } else {
        format!("+{whole}.{} %", format!("{part:03}").trim_end_matches('0'))
    }
}

/// The verdict on `scenario` on `today`, counted `base` on the change's
/// base and `candidate` on the tree, the base's row holding the cell
/// `landed`: the row's cell accepts a shift for the change that writes it,
/// while the base's row lacks its trade and until its last day, and is
/// spent once it has landed ([`table::Accepted::standing`]). Counts of two
/// processors' models it refuses: the guard of every caller that brings
/// counts of two runs, where this stage's one run brings one model.
#[must_use]
pub fn judged(
    scenario: &Scenario,
    base: &Counted,
    candidate: &Counted,
    (landed, today): (Option<&table::Accepted>, Day),
) -> Verdict {
    if let Some(differs) = base.key.differs(&candidate.key) {
        return if matches!(differs, Differs::Processor { .. }) {
            Verdict::Refused(differs)
        } else {
            Verdict::Uncompared(differs)
        };
    }
    let (before, now) = (base.count, candidate.count);
    if within(before, now, scenario.bound) {
        return Verdict::Held {
            base: before,
            candidate: now,
        };
    }
    let cell = match &scenario.cell {
        Some(written) => {
            // The table's own rule holds a counted row's cell to a shift
            // (C-BUDGETS-1): one read here as none accepts nothing beyond
            // the row's own.
            let shift = written.bound.shift_thousandths().unwrap_or(scenario.bound);
            match written.standing(landed, today) {
                Standing::Spent(_) => Some(Cell::Spent(written.clone())),
                Standing::Lapsed(_) => Some(Cell::Lapsed {
                    cell: written.clone(),
                    today,
                }),
                Standing::Holds(_) if within(before, now, shift) => {
                    return Verdict::Accepted {
                        base: before,
                        candidate: now,
                        cell: written.clone(),
                    };
                }
                Standing::Holds(_) => Some(Cell::Exceeded(written.clone())),
            }
        }
        None => None,
    };
    Verdict::Grew {
        base: before,
        candidate: now,
        cell,
    }
}

/// What `scenario`'s verdict says, a line.
#[must_use]
pub fn said(scenario: &Scenario, verdict: &Verdict) -> String {
    let Tested {
        krate,
        target,
        test,
    } = &scenario.tested;
    let what = format!(
        "{LIST}:{}: {}: {krate} {target} {test}, {}",
        scenario.line,
        scenario.id,
        scenario.unit.word()
    );
    let bound = per_cent(scenario.bound);
    match verdict {
        Verdict::Held { base, candidate } => format!(
            "{what}: {base} on the base, {candidate} on the candidate, {}, within its {bound}",
            shift(*base, *candidate)
        ),
        Verdict::Accepted {
            base,
            candidate,
            cell,
        } => format!(
            "{what}: {base} on the base, {candidate} on the candidate, {}, above its {bound} and \
             accepted by its cell, {cell}: {}",
            shift(*base, *candidate),
            scenario.why
        ),
        Verdict::Grew {
            base,
            candidate,
            cell,
        } => {
            let cell = match cell {
                Some(Cell::Spent(cell)) => format!(
                    "; its cell, {cell}, is the base's row's already, spent when it landed: take \
                     it out of the row"
                ),
                Some(Cell::Lapsed { cell, today }) => format!(
                    "; its cell, {cell}, is past its last day, it is {today}, and accepts nothing: \
                     {}",
                    table::RENEWED
                ),
                Some(Cell::Exceeded(cell)) => format!(" and above its cell, {cell}, too"),
                None => String::new(),
            };
            format!(
                "{what}: {base} on the base, {candidate} on the candidate, {}, above its \
                 {bound}{cell}: find the cause below, mend it, or accept the shift in the row's \
                 cell, accepted: +<n> % by <decision> for <row> until <day>, with its \
                 justification (C-BUDGETS-2)",
                shift(*base, *candidate)
            )
        }
        Verdict::Uncompared(differs) | Verdict::Refused(differs) => format!("{what}: {differs}"),
    }
}

/// The functions whose instructions changed between `base` and
/// `candidate` -- each `callgrind_annotate`'s count by function, summed
/// over a scenario's processes -- the `most` that changed most first, by
/// how much, each with its change, signed.
#[must_use]
pub fn difference(
    base: &BTreeMap<String, u64>,
    candidate: &BTreeMap<String, u64>,
    most: usize,
) -> Vec<(String, i128)> {
    let names: BTreeSet<&String> = base.keys().chain(candidate.keys()).collect();
    let mut changed: Vec<(String, i128)> = names
        .into_iter()
        .map(|name| {
            let of = |counts: &BTreeMap<String, u64>| {
                i128::from(counts.get(name).copied().unwrap_or_default())
            };
            (name.clone(), of(candidate) - of(base))
        })
        .filter(|(_, change)| *change != 0)
        .collect();
    changed.sort_by(|(first, one), (second, other)| {
        other.abs().cmp(&one.abs()).then_with(|| first.cmp(second))
    });
    changed.truncate(most);
    changed
}

/// What one tree is, to the stage: where it lies, the target directory it
/// builds into, and its side's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    /// Its side: `base` or `candidate`.
    pub side: &'static str,
    /// Its root.
    pub root: PathBuf,
    /// The target directory its scenarios build into.
    pub target: PathBuf,
}

/// What the stage asks of the machine, beside the table: each a function
/// the run calls, a test's own where it stands in.
pub trait Hands {
    /// The crates the change reaches, by the affected stage's rule over the paths
    /// `changed`, the change since `base`, in the tree at `root`; none where
    /// it reaches every one.
    ///
    /// # Errors
    ///
    /// The rule could not be asked, or failed.
    fn closure(
        &mut self,
        root: &Path,
        base: &str,
        changed: &[String],
    ) -> Result<Option<BTreeSet<String>>, Error>;

    /// The base `commit` laid out in a tree of its own beside `root`, its
    /// builds into `target`.
    ///
    /// # Errors
    ///
    /// Git could not lay it.
    fn lay(&mut self, root: &Path, commit: &str, target: &Path) -> Result<Tree, Error>;

    /// The base's tree beside `root` removed, once the stage is done with
    /// it.
    ///
    /// # Errors
    ///
    /// It could not be removed.
    fn clear(&mut self, root: &Path) -> Result<(), Error>;

    /// The test programs `tree` builds of `scenarios`, within `until`.
    ///
    /// # Errors
    ///
    /// They could not be built.
    fn build(
        &mut self,
        tree: &Tree,
        scenarios: &[&Scenario],
        until: Instant,
    ) -> Result<Vec<Program>, Error>;

    /// The toolchain `tree` builds with: what `rustc -vV` says, and the
    /// release its `rust-toolchain.toml` pins, as the file's one reader
    /// reads it -- the stage's cargo builds both trees, so a change that
    /// moves the pin is not counted.
    ///
    /// # Errors
    ///
    /// The pin could not be read or its reader refuses it, or rustc could
    /// not say it.
    fn toolchain(&mut self, tree: &Tree) -> Result<String, Error>;
}

/// The machine's own hands: Git, cargo, rustc and the affected stage's rule.
#[derive(Debug, Clone, Copy, Default)]
pub struct Machine;

impl Hands for Machine {
    fn closure(
        &mut self,
        root: &Path,
        base: &str,
        changed: &[String],
    ) -> Result<Option<BTreeSet<String>>, Error> {
        let target = crate::flakes::target(root);
        let selection = crate::affected::reaching(root, base, changed, &target)?;
        Ok(match selection {
            crate::affected::Selection::Every(_) => None,
            crate::affected::Selection::Crates(crates) => Some(crates.into_keys().collect()),
        })
    }

    fn lay(&mut self, root: &Path, commit: &str, target: &Path) -> Result<Tree, Error> {
        // What a run ended before its end left goes first.
        self.clear(root)?;
        let directory = beside(root);
        std::fs::create_dir_all(&directory).map_err(unfiled(&directory))?;
        let checkout = directory.join("checkout");
        let cloned = checkout.to_string_lossy().into_owned();
        crate::repository::asked(
            root,
            &[
                "clone",
                "--quiet",
                "--shared",
                "--no-checkout",
                ".",
                &cloned,
            ],
            None,
        )?;
        crate::repository::asked(
            &checkout,
            &["checkout", "--quiet", "--force", "--detach", commit],
            None,
        )?;
        Ok(Tree {
            side: "base",
            target: target.to_owned(),
            root: checkout,
        })
    }

    fn clear(&mut self, root: &Path) -> Result<(), Error> {
        let directory = beside(root);
        if directory.exists() {
            std::fs::remove_dir_all(&directory).map_err(unfiled(&directory))?;
        }
        Ok(())
    }

    fn build(
        &mut self,
        tree: &Tree,
        scenarios: &[&Scenario],
        until: Instant,
    ) -> Result<Vec<Program>, Error> {
        let workspace: Vec<String> = crate::flakes::workspace(&tree.root)
            .map_err(Error::Workspace)?
            .into_iter()
            .map(|package| package.name)
            .collect();
        let said = Started::cargo()
            .args(built(scenarios, &workspace))
            .env("CARGO_TARGET_DIR", &tree.target)
            .current_dir(&tree.root)
            .output(until.saturating_duration_since(Instant::now()))?;
        answered(&said, "cargo test --no-run")?;
        Ok(crate::flakes::units(&String::from_utf8_lossy(&said.output)))
    }

    fn toolchain(&mut self, tree: &Tree) -> Result<String, Error> {
        // The pin first, by its one reader: rustup reads it as rustc starts.
        let pin = tree.root.join("rust-toolchain.toml");
        let pinned = std::fs::read_to_string(&pin).map_err(unfiled(&pin))?;
        let release = atomos_toolchain_file::read(&pinned)
            .map_err(|source| Error::Unpinned { path: pin, source })?;
        let said = Started::new("rustc")
            .arg("-vV")
            .current_dir(&tree.root)
            .output(Duration::from_mins(5))?;
        answered(&said, "rustc -vV")?;
        Ok(format!(
            "{}, pinned {release}",
            toolchain_said(&String::from_utf8_lossy(&said.output))
        ))
    }
}

/// Where the base is laid out for the repository at `root`: a directory
/// beside it, named for it -- never inside the root, as cargo merges every
/// `.cargo/config.toml` above where it builds -- removed as the stage
/// ends; its builds go to the candidate's target directory, under
/// [`BASE_TARGET`], and go with it.
#[must_use]
pub fn beside(root: &Path) -> PathBuf {
    let name = root.file_name().map_or_else(
        || "atomos".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    root.parent()
        .unwrap_or(root)
        .join(format!(".{name}.counts-base"))
}

/// Nothing where `said` ended with status 0; otherwise the failure of
/// `program`, with the end of what it said on its standard error.
fn answered(said: &atomos_syscall_process::supervision::Said, program: &str) -> Result<(), Error> {
    if said.exit.success() {
        return Ok(());
    }
    let errors = String::from_utf8_lossy(&said.errors);
    let lines: Vec<&str> = errors.lines().collect();
    Err(Error::Failed {
        program: program.to_owned(),
        status: said.exit.status(),
        said: lines[lines.len().saturating_sub(20)..].join("\n"),
    })
}

/// The toolchain `rustc -vV` said: its release and its commit.
#[must_use]
pub fn toolchain_said(said: &str) -> String {
    let field = |key: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(key))
            .map_or("", str::trim)
            .to_owned()
    };
    format!("rustc {} ({})", field("release:"), field("commit-hash:"))
}

/// Whether the tree at `root` holds the test target of `tested`: its
/// crate's library, or a file of its test program (`Tested::files`).
#[must_use]
pub fn holds(root: &Path, tested: &Tested) -> bool {
    let files = tested.files();
    if files.is_empty() {
        return root
            .join("crates")
            .join(&tested.krate)
            .join("src/lib.rs")
            .is_file();
    }
    files.iter().any(|file| root.join(file).is_file())
}

/// The processor's model `/proc/cpuinfo`'s text `cpuinfo` names first.
#[must_use]
pub fn processor_said(cpuinfo: &str) -> Option<String> {
    cpuinfo.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == "model name").then(|| value.trim().to_owned())
    })
}

/// What cargo is asked to build `scenarios`' test programs with, in a
/// workspace of the crates `workspace`: the profile [`PROFILE`] defined by
/// [`SETTINGS`], the workspace less every crate that holds no scenario --
/// so that cargo resolves the workspace's features, as the other stages
/// do -- and each target the scenarios name.
#[must_use]
pub fn built(scenarios: &[&Scenario], workspace: &[String]) -> Vec<String> {
    let mut words: Vec<String> = ["test", "--locked", "--profile", PROFILE]
        .map(str::to_owned)
        .to_vec();
    for (key, value) in SETTINGS {
        words.extend([
            "--config".to_owned(),
            format!("profile.{PROFILE}.{key}={value}"),
        ]);
    }
    let crates: BTreeSet<&str> = scenarios
        .iter()
        .map(|scenario| scenario.tested.krate.as_str())
        .collect();
    words.push("--workspace".to_owned());
    for krate in workspace
        .iter()
        .filter(|krate| !crates.contains(krate.as_str()))
    {
        words.extend(["--exclude".to_owned(), krate.clone()]);
    }
    // Each target as cargo names it, `<kind>/<name>` (Tested).
    let targets: BTreeSet<(&str, &str)> = scenarios
        .iter()
        .filter_map(|scenario| scenario.tested.target.split_once('/'))
        .collect();
    for (kind, name) in targets {
        if kind == "lib" {
            words.push("--lib".to_owned());
        } else {
            words.extend([format!("--{kind}"), name.to_owned()]);
        }
    }
    words.extend(["--no-run", "--message-format=json"].map(str::to_owned));
    words
}

/// One count asked: a scenario's test program run under a tool, on one
/// tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The test program.
    pub program: PathBuf,
    /// The directory it runs in: its crate's.
    pub directory: PathBuf,
    /// The test it runs, by its name.
    pub test: String,
    /// The tool.
    pub tool: Tool,
    /// Whether valgrind traces its system calls too.
    pub traced: bool,
    /// The directory valgrind's files go to, made where missing.
    pub into: PathBuf,
}

/// What one run of a scenario under a tool counted: its instructions, its
/// system calls and callgrind's files, or its allocations and their bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Measured {
    /// Instructions, callgrind's.
    pub instructions: u64,
    /// System calls valgrind traced, where asked.
    pub calls: u64,
    /// Allocations, dhat's.
    pub allocations: u64,
    /// Their bytes, dhat's.
    pub bytes: u64,
    /// callgrind's files, one a process.
    pub files: Vec<PathBuf>,
}

impl Measured {
    /// The count of `unit`.
    #[must_use]
    pub fn of(&self, unit: Unit) -> u64 {
        match unit {
            Unit::Calls => self.calls,
            Unit::Allocations => self.allocations,
            Unit::Bytes => self.bytes,
            _ => self.instructions,
        }
    }
}

/// `asked` counted, held to `processor`, within `within`: the test program
/// run for its one test under valgrind's tool -- every process it starts
/// with it -- as an absolute budget's run apart ([`APART`]), and each
/// process's file read.
///
/// # Errors
///
/// valgrind could not be run, the test failed or did not run
/// ([`Error::Unrun`]), or valgrind wrote no file of its tool or one that
/// says no count.
pub fn count(asked: &Asked, processor: usize, within: Duration) -> Result<Measured, Error> {
    // Only this run's files are summed: what an earlier one left goes.
    if asked.into.exists() {
        std::fs::remove_dir_all(&asked.into).map_err(unfiled(&asked.into))?;
    }
    std::fs::create_dir_all(&asked.into).map_err(unfiled(&asked.into))?;
    let into = |name: &str| {
        let mut path = asked.into.clone().into_os_string();
        path.push("/");
        path.push(name);
        path
    };
    let mut valgrind = Started::new("taskset")
        .args(["--cpu-list", &processor.to_string(), "valgrind"])
        .arg(format!("--tool={}", asked.tool.word()))
        .arg("--trace-children=yes");
    valgrind = match asked.tool {
        Tool::Callgrind => {
            let mut out = std::ffi::OsString::from("--callgrind-out-file=");
            out.push(into("callgrind.out.%p"));
            // The test harness's own report is no part of the scenario: it
            // writes the time the run took, whose digits -- and with them
            // the instructions that format them, a thousand more where
            // Grisu falls back to Dragon -- differ from run to run. Its
            // formatters are left out by name ([`HARNESS`]); every other
            // instruction is collected from each process's and thread's
            // start, as without the toggle, which sets that start off -- so
            // the second option comes after it.
            valgrind
                .arg(out)
                .arg(format!("--toggle-collect={HARNESS}"))
                .arg("--collect-atstart=yes")
        }
        Tool::Dhat => {
            let mut out = std::ffi::OsString::from("--dhat-out-file=");
            out.push(into("dhat.out.%p"));
            valgrind.arg(out)
        }
    };
    if asked.traced {
        valgrind = valgrind.arg("--trace-syscalls=yes");
    }
    let mut log = std::ffi::OsString::from("--log-file=");
    log.push(into("valgrind.%p"));
    let said = valgrind
        .arg(log)
        .arg(&asked.program)
        .args(["--exact", &asked.test, "--test-threads=1"])
        .env(APART, "1")
        .current_dir(&asked.directory)
        .output(within)?;
    answered(
        &said,
        &format!("{} {}", asked.program.display(), asked.test),
    )?;
    let summary = String::from_utf8_lossy(&said.output);
    if readings::passed(&summary) != Some(1) {
        return Err(Error::Unrun {
            test: asked.test.clone(),
            said: summary
                .lines()
                .rfind(|line| line.starts_with("test result:"))
                .map_or_else(|| "it said no result".to_owned(), str::to_owned),
        });
    }
    measured_in(&asked.into, asked.tool)
}

/// What valgrind's files in `into` count, of a run under `tool`: every
/// callgrind file's instructions, every log's traced system calls, and
/// under dhat every log's allocations and bytes, each summed.
///
/// # Errors
///
/// The directory or a file could not be read; a file says no count; no
/// file of `tool` is there.
pub fn measured_in(into: &Path, tool: Tool) -> Result<Measured, Error> {
    let mut measured = Measured::default();
    let mut heaped = false;
    let mut files: Vec<PathBuf> = std::fs::read_dir(into)
        .map_err(unfiled(into))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    files.sort();
    for path in files {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let text = || std::fs::read_to_string(&path).map_err(unfiled(&path));
        if name.starts_with("callgrind.out.") {
            let instructions = readings::instructions(&text()?).map_err(uncounted(&path))?;
            measured.instructions = measured.instructions.saturating_add(instructions);
            measured.files.push(path);
        } else if name.starts_with("valgrind.") {
            let text = text()?;
            measured.calls = measured.calls.saturating_add(readings::calls(&text));
            if tool == Tool::Dhat {
                let (allocations, bytes) = readings::heap(&text).map_err(uncounted(&path))?;
                measured.allocations = measured.allocations.saturating_add(allocations);
                measured.bytes = measured.bytes.saturating_add(bytes);
                heaped = true;
            }
        }
    }
    let wrote = match tool {
        Tool::Callgrind => !measured.files.is_empty(),
        Tool::Dhat => heaped,
    };
    if !wrote {
        return Err(Error::Fileless(into.to_owned()));
    }
    Ok(measured)
}

/// The failure of a file at `path` that could not be read or written.
fn unfiled(path: &Path) -> impl FnOnce(std::io::Error) -> Error + use<'_> {
    |error| Error::File(path.to_owned(), error)
}

/// The failure of valgrind's file at `path`, which says no count.
fn uncounted(path: &Path) -> impl FnOnce(readings::Unread) -> Error + use<'_> {
    |unread| Error::Uncounted {
        path: path.to_owned(),
        unread,
    }
}

/// The instructions `callgrind_annotate` says of each function of
/// `files`, summed over them.
///
/// # Errors
///
/// `callgrind_annotate` could not be run, or failed.
pub fn annotated(files: &[PathBuf], within: Duration) -> Result<BTreeMap<String, u64>, Error> {
    let mut functions: BTreeMap<String, u64> = BTreeMap::new();
    for file in files {
        let said = Started::new("callgrind_annotate")
            .args(["--auto=no", "--inclusive=no", "--threshold=100"])
            .arg(file)
            .output(within)?;
        answered(&said, "callgrind_annotate")?;
        for (name, count) in readings::functions(&String::from_utf8_lossy(&said.output)) {
            let summed = functions.entry(name).or_default();
            *summed = summed.saturating_add(count);
        }
    }
    Ok(functions)
}

/// The key of `scenario` on `tree`, counted on the processor `processor`
/// and built by the toolchain `toolchain`: its test function, read from
/// the file of its test program, and its row's inputs as the tree holds
/// them.
#[must_use]
pub fn key_of(tree: &Tree, scenario: &Scenario, processor: &str, toolchain: &str) -> Key {
    let test = scenario.tested.files().into_iter().find_map(|file| {
        let bytes = std::fs::read(tree.root.join(&file)).ok()?;
        table::test_item(&file, &bytes, &scenario.tested.test).map(|item| item.text)
    });
    let mut inputs = Vec::new();
    for input in &scenario.inputs {
        read_input(&tree.root, input, &mut inputs);
    }
    Key {
        processor: processor.to_owned(),
        toolchain: toolchain.to_owned(),
        test,
        inputs,
    }
}

/// The file at `path` under `root`, or every file under the directory
/// there in the order of their paths, each pushed to `read` with its bytes
/// and its path from `root`; where there is neither, `path` with none.
fn read_input(root: &Path, path: &str, read: &mut Vec<(String, Vec<u8>)>) {
    let place = root.join(path);
    if let Ok(entries) = std::fs::read_dir(&place) {
        let mut names: Vec<String> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            read_input(root, &format!("{path}/{name}"), read);
        }
    } else {
        read.push((path.to_owned(), std::fs::read(place).unwrap_or_default()));
    }
}

/// How the stage runs: its tier, where its files go, the base it was
/// given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The tier: the release tier counts every scenario, any other the
    /// change's closure.
    pub tier: Tier,
    /// Where valgrind's files go, the run's own.
    pub into: PathBuf,
    /// The base the run was given, where it was given one.
    pub base: Option<String>,
    /// The processors the counts may be held to, each one at a time.
    pub processors: Vec<usize>,
    /// The processor's model.
    pub model: String,
    /// The target directory the candidate's scenarios build into: the
    /// run's, where the stages before built theirs.
    pub target: PathBuf,
    /// The stage's whole time, both builds included: [`STEP`] in the job.
    pub allowed: Duration,
}

/// The job: the stage run in the repository at `root`, in the run
/// `within`, what it does written to `log`.
#[must_use]
pub fn run(root: &Path, mut log: File, within: &crate::task::Within) -> Outcome {
    let mut say = |line: &str| {
        let _ = writeln!(log, "{line}");
    };
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    // Either said empty is refused before anything is counted (judged_all).
    let model = processor_said(&read("/proc/cpuinfo")).unwrap_or_default();
    let mut processors = readings::processors(&read("/proc/self/status")).unwrap_or_default();
    // A quarter of them, as the plan grants the job (crate::plan).
    processors.truncate(processors.len().div_ceil(4));
    let setting = Setting {
        tier: within.tier,
        into: within.run.join("counts"),
        base: within.base.clone(),
        processors,
        model,
        target: std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(|| root.join(crate::plan::TARGET), PathBuf::from),
        allowed: STEP,
    };
    ran(root, &setting, &mut say, &mut Machine)
}

/// [`run`]'s work, each line said to `say`, the machine asked by `hands`.
pub fn ran(
    root: &Path,
    setting: &Setting,
    say: &mut dyn FnMut(&str),
    hands: &mut dyn Hands,
) -> Outcome {
    let began = Instant::now();
    // Each failure was said where it was found, a FAIL line beginning
    // with its place, the functions it names below it.
    let outcome = match judged_all(root, setting, say, hands) {
        Ok(failures) if failures.is_empty() => Outcome::Passed,
        Ok(failures) => Outcome::Failed(format!("counts: {}", failures.join("; "))),
        Err(error) => {
            let why = format!("counts: {}", atomos_error::said(&error));
            say(&format!("  FAIL  {why}"));
            Outcome::Failed(why)
        }
    };
    // The base's checkout goes as the stage ends, however it ended; a
    // checkout that stays is said, never left unsaid.
    if let Err(error) = hands.clear(root) {
        say(&format!(
            "  NOTE  the base's checkout beside the tree stays: {}",
            atomos_error::said(&error)
        ));
    }
    say(&format!(
        "the stage took {} s, of its {} s at the most, both builds included",
        began.elapsed().as_secs(),
        setting.allowed.as_secs()
    ));
    outcome
}

/// Every scenario of the change judged: the failures, each a line; or why
/// none could be.
fn judged_all(
    root: &Path,
    setting: &Setting,
    say: &mut dyn FnMut(&str),
    hands: &mut dyn Hands,
) -> Result<Vec<String>, Error> {
    let deadline = Instant::now() + setting.allowed;
    placed(setting)?;
    let text = std::fs::read_to_string(root.join(LIST)).map_err(Error::Unread)?;
    let scenarios = read(&text)?;
    if scenarios.is_empty() {
        say(&format!(
            "{LIST} names no counted scenario: nothing to count"
        ));
        return Ok(Vec::new());
    }
    let base = crate::base::resolved(root, setting.base.as_deref())?;
    let Some(commit) = base.commit() else {
        say(&format!(
            "the change has nothing before it ({base}): nothing to count against"
        ));
        return Ok(Vec::new());
    };
    let commit = commit.to_owned();
    let closure = closure_of(root, setting.tier, &commit, say, hands)?;
    let chosen: Vec<&Scenario> = scenarios
        .iter()
        .filter(|scenario| {
            closure
                .as_ref()
                .is_none_or(|crates| crates.contains(&scenario.tested.krate))
        })
        .collect();
    if chosen.is_empty() {
        say("no counted scenario is in the change's closure: nothing to count");
        return Ok(Vec::new());
    }
    say(&format!(
        "counting {} of {} scenarios on {} against the base {commit}",
        chosen.len(),
        scenarios.len(),
        setting.model
    ));
    let candidate = Tree {
        side: "candidate",
        root: root.to_owned(),
        target: setting.target.clone(),
    };
    let laid = Instant::now();
    let base_tree = hands.lay(root, &commit, &setting.target.join(BASE_TARGET))?;
    say(&format!(
        "the base laid out in {} in {} s",
        base_tree.root.display(),
        laid.elapsed().as_secs()
    ));
    let Some(toolchain) = pinned_alike(hands, (&candidate, &base_tree), &chosen, say)? else {
        return Ok(Vec::new());
    };
    // A scenario the change brings has no base to count.
    let fresh: BTreeSet<&Tested> = chosen
        .iter()
        .filter(|scenario| !holds(&base_tree.root, &scenario.tested))
        .map(|scenario| &scenario.tested)
        .collect();
    let programs = built_trees(
        hands,
        (&candidate, &base_tree),
        (&chosen, &fresh),
        (&toolchain, deadline),
        say,
    )?;
    if Instant::now() >= deadline {
        return Err(Error::Late(setting.allowed.as_secs()));
    }
    let judging = Judging {
        cells: cells_of(&base_tree.root, say),
        deadline,
        today: crate::verdict::today(),
    };
    Ok(counted_and_judged(
        &chosen,
        (&base_tree, &candidate),
        (&programs, &fresh),
        setting,
        &judging,
        say,
    ))
}

/// The test programs of `chosen` each tree builds, by its side, with the
/// toolchain `toolchain`, the base's but of the scenarios it lacks,
/// `fresh`, both by `deadline`, each build's time said.
///
/// # Errors
///
/// A tree's scenarios could not be built.
fn built_trees(
    hands: &mut dyn Hands,
    (candidate, base): (&Tree, &Tree),
    (chosen, fresh): (&[&Scenario], &BTreeSet<&Tested>),
    (toolchain, deadline): (&str, Instant),
    say: &mut dyn FnMut(&str),
) -> Result<Programs, Error> {
    let mut programs: Programs = BTreeMap::new();
    for tree in [candidate, base] {
        let started = Instant::now();
        let building: Vec<&Scenario> = chosen
            .iter()
            .copied()
            .filter(|scenario| tree.side == "candidate" || !fresh.contains(&scenario.tested))
            .collect();
        let units = if building.is_empty() {
            Vec::new()
        } else {
            hands.build(tree, &building, deadline)?
        };
        say(&format!(
            "the {}'s scenarios built in {} s, in {}",
            tree.side,
            started.elapsed().as_secs(),
            tree.target.display()
        ));
        programs.insert(tree.side, (units, toolchain.to_owned()));
    }
    Ok(programs)
}

/// What the scenarios are judged by beyond their counts.
struct Judging {
    /// The cell of each counted row of the base's table, by the row's id:
    /// a cell landed already, spent.
    cells: BTreeMap<String, table::Accepted>,
    /// When the stage's time ends ([`Setting::allowed`]).
    deadline: Instant,
    /// The day the cells are judged on.
    today: Day,
}

/// The cells of the counted rows of the base's table, in the tree at
/// `root`, by their ids: each row read alone, and what of the table holds
/// no cell -- the table not there, or rows the candidate's reader refuses
/// -- said ([`table::Before`], the bench's rule too).
fn cells_of(root: &Path, say: &mut dyn FnMut(&str)) -> BTreeMap<String, table::Accepted> {
    let text = std::fs::read_to_string(root.join(LIST)).ok();
    let before = table::Before::read(text.as_deref(), "the change's base");
    if let Some(said) = &before.said {
        say(said);
    }
    before
        .rows
        .into_values()
        .filter(table::Budget::is_counted)
        .filter_map(|budget| Some((budget.id, budget.accepted?)))
        .collect()
}

/// Nothing where `setting` names the processor's model and a processor
/// to count on.
///
/// # Errors
///
/// [`Error::Unplaced`]: the machine said neither.
fn placed(setting: &Setting) -> Result<(), Error> {
    if setting.model.is_empty() {
        return Err(Error::Unplaced("/proc/cpuinfo names no processor's model"));
    }
    if setting.processors.is_empty() {
        return Err(Error::Unplaced(
            "/proc/self/status names no processor this process may run on",
        ));
    }
    Ok(())
}

/// The toolchain both trees build with, where they pin one; none where
/// the change moves the pin, every scenario of `chosen` said not compared.
///
/// # Errors
///
/// rustc could not say a tree's toolchain, or its pin could not be read.
fn pinned_alike(
    hands: &mut dyn Hands,
    (candidate, base): (&Tree, &Tree),
    chosen: &[&Scenario],
    say: &mut dyn FnMut(&str),
) -> Result<Option<String>, Error> {
    let toolchain = hands.toolchain(candidate)?;
    let before = hands.toolchain(base)?;
    if before == toolchain {
        return Ok(Some(toolchain));
    }
    let moved = Verdict::Uncompared(Differs::Toolchain {
        base: before,
        candidate: toolchain,
    });
    for scenario in chosen {
        say(&format!("  ok    {}", said(scenario, &moved)));
    }
    Ok(None)
}

/// The crates whose scenarios the run counts in `tier`, of the change
/// since `commit`: none, every crate, in the release tier; in the others
/// those [`RULE`] answers for the change's paths, said.
///
/// # Errors
///
/// Git could not say what changed, or the rule could not answer.
fn closure_of(
    root: &Path,
    tier: Tier,
    commit: &str,
    say: &mut dyn FnMut(&str),
    hands: &mut dyn Hands,
) -> Result<Option<BTreeSet<String>>, Error> {
    if tier == Tier::Release {
        say("the release tier counts every scenario");
        return Ok(None);
    }
    let changed = crate::repository::changed(root, commit)?;
    let closure = hands.closure(root, commit, &changed)?;
    match &closure {
        Some(crates) => say(&format!(
            "the change since {commit} reaches, by {}: {}",
            RULE,
            if crates.is_empty() {
                "no crate".to_owned()
            } else {
                crates.iter().cloned().collect::<Vec<_>>().join(" ")
            }
        )),
        None => say(&format!(
            "the change since {commit} reaches every crate, by {RULE}"
        )),
    }
    Ok(closure)
}

/// One run of a scenario: its tree's side, its test and the tool.
type Run<'a> = (&'static str, &'a Tested, Tool);

/// The test programs each tree's cargo built, by its side, and the
/// toolchain it built them with.
type Programs = BTreeMap<&'static str, (Vec<Program>, String)>;

/// The scenarios `chosen` counted on both trees and judged by `judging`,
/// by the programs each tree built and its toolchain, the
/// scenarios the base lacks, `fresh`, counted on the candidate alone: the
/// failures, each a line said where it was found.
fn counted_and_judged(
    chosen: &[&Scenario],
    (base_tree, candidate): (&Tree, &Tree),
    (programs, fresh): (&Programs, &BTreeSet<&Tested>),
    setting: &Setting,
    judging: &Judging,
    say: &mut dyn FnMut(&str),
) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    let mut fail = |line: String, say: &mut dyn FnMut(&str)| {
        say(&format!("  FAIL  {line}"));
        failures.push(line);
    };
    let asked = asked_of(chosen, programs, fresh, setting, &mut fail, say);
    let measured = counted_side_by_side(&asked, &setting.processors, judging.deadline);
    say(&format!(
        "{} runs counted side by side on {} processors",
        asked.len(),
        setting.processors.len()
    ));
    let mut results: BTreeMap<Run<'_>, Measured> = BTreeMap::new();
    let mut unrun: BTreeSet<&Tested> = BTreeSet::new();
    for ((run, _), result) in asked.iter().zip(measured) {
        match result {
            Ok(measured) => {
                results.insert(*run, measured);
            }
            // The base's program lacks the test: the change brings it.
            Err(Error::Unrun { .. }) if run.0 == "base" => {
                unrun.insert(run.1);
            }
            Err(error) => fail(
                format!(
                    "{LIST}: {} {} {} could not be counted on the {}: {}",
                    run.1.krate,
                    run.1.target,
                    run.1.test,
                    run.0,
                    atomos_error::said(&error)
                ),
                say,
            ),
        }
    }
    let toolchain = |side: &str| {
        programs
            .get(side)
            .map_or("", |(_, toolchain)| toolchain.as_str())
    };
    for scenario in chosen {
        let tool = Tool::of(scenario.unit);
        if fresh.contains(&scenario.tested) || unrun.contains(&scenario.tested) {
            if results.contains_key(&("candidate", &scenario.tested, tool)) {
                let new = Verdict::Uncompared(Differs::New {
                    test: scenario.tested.test.clone(),
                });
                say(&format!("  ok    {}", said(scenario, &new)));
            }
            continue;
        }
        let (Some(before), Some(now)) = (
            results.get(&("base", &scenario.tested, tool)),
            results.get(&("candidate", &scenario.tested, tool)),
        ) else {
            continue;
        };
        let counted = |tree: &Tree, measured: &Measured| Counted {
            key: key_of(tree, scenario, &setting.model, toolchain(tree.side)),
            count: measured.of(scenario.unit),
            files: measured.files.clone(),
        };
        let (before, now) = (counted(base_tree, before), counted(candidate, now));
        let landed = judging.cells.get(&scenario.id);
        let verdict = judged(scenario, &before, &now, (landed, judging.today));
        let line = said(scenario, &verdict);
        if verdict.fails() {
            fail(line, say);
        } else {
            say(&format!("  ok    {line}"));
        }
        if scenario.unit == Unit::Instructions && matches!(verdict, Verdict::Grew { .. }) {
            said_difference(&before.files, &now.files, say);
        }
    }
    failures
}

/// What is said of a failure where it is found: its line, and where the
/// stage says it.
type Fail<'a> = dyn FnMut(String, &mut dyn FnMut(&str)) + 'a;

/// The runs `chosen` asks of both trees -- one a scenario's test, tree and
/// tool, the units it counts from it -- each of the program its tree's
/// cargo built, `programs`, but the base's of a scenario it lacks,
/// `fresh`; one of a program not built is a failure said to `fail`.
fn asked_of<'a>(
    chosen: &[&'a Scenario],
    programs: &Programs,
    fresh: &BTreeSet<&Tested>,
    setting: &Setting,
    fail: &mut Fail<'_>,
    say: &mut dyn FnMut(&str),
) -> Vec<(Run<'a>, Asked)> {
    let mut runs: BTreeMap<Run<'a>, bool> = BTreeMap::new();
    for scenario in chosen {
        for side in ["base", "candidate"] {
            if side == "base" && fresh.contains(&scenario.tested) {
                continue;
            }
            let traced = runs
                .entry((side, &scenario.tested, Tool::of(scenario.unit)))
                .or_default();
            *traced |= scenario.unit == Unit::Calls;
        }
    }
    let mut asked = Vec::new();
    for ((side, tested, tool), traced) in runs {
        let unit = programs.get(side).and_then(|(units, _)| {
            units
                .iter()
                .find(|unit| unit.krate == tested.krate && unit.target == tested.target)
        });
        let Some(unit) = unit else {
            fail(
                format!(
                    "{LIST}: {} {} is no test program the {side}'s cargo built, and the table \
                     counts {} of it",
                    tested.krate, tested.target, tested.test
                ),
                say,
            );
            continue;
        };
        asked.push((
            (side, tested, tool),
            Asked {
                program: unit.program.clone(),
                directory: unit.directory.clone(),
                test: tested.test.clone(),
                tool,
                traced,
                into: setting.into.join(side).join(format!(
                    "{}-{}-{}-{}",
                    tested.krate,
                    tested.target.replace('/', "-"),
                    tested.test.replace("::", "-"),
                    tool.word()
                )),
            },
        ));
    }
    asked
}

/// The functions whose instructions changed most between `base` and
/// `candidate`'s files, said; or why they could not be.
fn said_difference(base: &[PathBuf], candidate: &[PathBuf], say: &mut dyn FnMut(&str)) {
    let within = Duration::from_mins(5);
    match annotated(base, within).and_then(|before| Ok((before, annotated(candidate, within)?))) {
        Ok((before, now)) => {
            say(
                "        the functions whose instructions changed most, by callgrind_annotate of \
                 both sides (the candidate's less the base's):",
            );
            for (name, change) in difference(&before, &now, NAMED) {
                say(&format!("        {change:+} {name}"));
            }
        }
        Err(error) => say(&format!(
            "        the functions could not be named: {}",
            atomos_error::said(&error)
        )),
    }
}

/// Each of `asked` counted, at most as many at once as `processors`, each
/// held to a processor of its own, within `until`: in `asked`'s order.
fn counted_side_by_side(
    asked: &[(impl Sync, Asked)],
    processors: &[usize],
    until: Instant,
) -> Vec<Result<Measured, Error>> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<Result<Measured, Error>>>> =
        asked.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for processor in processors.iter().take(asked.len().max(1)) {
            let (next, results) = (&next, &results);
            scope.spawn(move || {
                loop {
                    // Ordering: Relaxed -- the counter hands each scenario's index to one
                    // thread alone; no other memory is ordered by it, the scope's join
                    // publishes the results.
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(((_, one), slot)) = asked.get(index).zip(results.get(index)) else {
                        break;
                    };
                    let result = count(
                        one,
                        *processor,
                        until.saturating_duration_since(Instant::now()),
                    );
                    *slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
                }
            });
        }
    });
    results
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .unwrap_or(Err(Error::Unplaced("no processor counted it")))
        })
        .collect()
}

#[cfg(test)]
mod tests;
