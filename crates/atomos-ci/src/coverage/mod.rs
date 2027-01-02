// SPDX-License-Identifier: Apache-2.0

//! Every line covered, judged (CONTRIBUTING §7, "Every line is covered";
//! decision 0358): what a run of the coverage stage measured, held to the
//! lists of `atomos_conformance::coverage`, in one of two scopes.
//!
//! - **A change** ([`Scope::Change`]), what a landing judges -- the feature
//!   tier, stage 2: every line the change adds or alters against its base
//!   (`crate::repository::changed_lines`) that the run measured is covered,
//!   or granted -- by its file's exception, whole or by its `lines:`, or,
//!   where no machine ran, by the machines' list. A row of the gaps is no
//!   grant, and a row of any list the change does not touch stops nothing:
//!   lines the change did not write are the whole tree's, judged after the
//!   landing.
//! - **The whole tree** ([`Scope::Whole`]): the release tier, and the
//!   `after-landing` tier on `develop` after each landing (`crate::after_landing`): every
//!   file held to its row -- short by more lines than its row allows, or on
//!   no list, a loss, which fails and is named; by fewer, said, the row to
//!   be lowered from that measure (`ATOMOS_COVERAGE_GAPS=write`, or `lower`
//!   into the run's directory) -- and every row to its file.
//!
//! What a run measured is read from lcov exports ([`lcov`]): the first, the
//! host's, says which lines are measured; each other -- the machines' --
//! only marks those of them it reached, each run settled first, a function a
//! process never left set aside in it (`crate::conservation`). Each
//! crate's own source file is measured -- in the `src/` of its directory,
//! `crates/<crate>/` or its domain's folder (roadmap M3.82), as
//! `atomos_conformance::domains::in_crate` finds it -- but for the
//! protocols' generated code ([`GENERATED`]) and its test code
//! (`atomos_conformance::coverage::Marking`): a module's unit tests in a
//! file of their own, a `tests.rs` its parent declares `#[cfg(test)] mod
//! tests;`, among it (roadmap M3.83).
//!
//! The tests `ci/obsolete.tsv` leaves out (CONTRIBUTING §9) run in a pass
//! of each row's own, whose verdict the stage tolerates: the list
//! [`LEFT_OUT`] names, a line each `<row>\t<lcov export>`, joins what each
//! pass reached to the measurement, and the lines only it reached are said
//! by their row -- no gap while the row lives (the coordinator's ruling of
//! 2026-12-24; [`excused`]).
//!
//! It answers a line a word: `FAIL` and what fails, or `NOTE` and what is
//! said, a tab between -- what the coverage stage of `ci/legacy.sh` says
//! as its own. It replaces `ci/coverage.py`, removed with decision 0358.

pub mod lcov;
pub mod regions;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_conformance::Tree;
use atomos_conformance::coverage::{
    EXCEPTIONS, Excepted, Lists, MACHINES, Marking, PLACES, REGIONS, TestLines, ranges,
    written_gaps, written_regions,
};
use atomos_conformance::specification::Levels;
use atomos_output::Output;

use crate::repository;
use crate::task::{Misread, operand};

/// The protocols' generated code, not measured: the one rule for generated
/// code (CONTRIBUTING §7, roadmap M22.74 and M22.701) -- the Wayland
/// protocols', which stage 2 holds to its generator byte for byte, and the
/// browser's seam protocol's, which the lint stage holds to its schema
/// (C-GENERATED-3); another crate's `src/generated/` is measured.
pub const GENERATED: [&str; 2] = [
    "crates/atomos-wayland-protocols/src/generated/",
    "crates/atomos-web-protocol/src/generated/",
];

/// The variable that names the scope: `change` or `whole`.
pub const SCOPE: &str = "ATOMOS_COVERAGE_SCOPE";

/// The variable that asks the gaps written as measured, `write`; or
/// lowered from the measure into the run's directory, `lower` -- the
/// `after-landing` tier's, which writes nothing into its checkout
/// ([`LOWERED`]): no input of a run's job, since the stage would write the
/// list it judges by.
pub const WRITE: &str = "ATOMOS_COVERAGE_GAPS";

/// The gaps' list lowered from a whole measure, as `lower` writes it into
/// the run's directory (`ATOMOS_CI_RUN`): the `after-landing` tier's evidence,
/// which the coordinator lands as the list (decision 0358 point 2,
/// [`lowered_gaps`]).
pub const LOWERED: &str = "coverage-gaps.tsv";

/// The variable that asks each file's lines reached and measured said,
/// `1`, which the move's rehearsal compares before and after the move
/// (roadmap M3.82, its check V9; [`reached`]): an input of a run's, since
/// it writes nothing and leaves the verdict as it is.
pub const REACHED: &str = "ATOMOS_COVERAGE_REACHED";

/// The variable that names the list of the passes of the tests
/// `ci/obsolete.tsv` leaves out, a line each `<row>\t<lcov export>`.
pub const LEFT_OUT: &str = "ATOMOS_COVERAGE_LEFT_OUT";

/// What ran: the host's tests alone, or the machines' beside them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    /// The host's tests alone: stage 2, which boots no machine.
    Host,
    /// The machines of `ci/coverage-machines.tsv` measured too: the
    /// release tier.
    Machines,
}

/// What a run judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// The lines a change adds or alters, by file, each from one.
    Change(BTreeMap<String, BTreeSet<usize>>),
    /// The whole tree.
    Whole,
}

/// A word of the judging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// What fails the stage.
    Fail(String),
    /// What is said, not failed.
    Note(String),
}

impl fmt::Display for Said {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fail(text) => write!(formatter, "FAIL\t{text}"),
            Self::Note(text) => write!(formatter, "NOTE\t{text}"),
        }
    }
}

/// What a run measured: each crate's own source file by its path from the
/// root, and whether each of its measured lines was reached.
pub type Measured = BTreeMap<String, BTreeMap<usize, bool>>;

/// The lines of each measured file no test reached.
#[must_use]
pub fn uncovered(measured: &Measured) -> BTreeMap<String, BTreeSet<usize>> {
    measured
        .iter()
        .map(|(path, lines)| {
            (
                path.clone(),
                lines
                    .iter()
                    .filter(|(_, reached)| !**reached)
                    .map(|(line, _)| *line)
                    .collect(),
            )
        })
        .collect()
}

/// Whether `path`, from the root, is a crate's own source file the
/// coverage measures: in the `src/` of its crate's directory, wherever
/// under `crates/` the crate lies (`atomos_conformance::domains::in_crate`),
/// and no generated code.
#[must_use]
pub fn is_measured(path: &str) -> bool {
    atomos_conformance::domains::in_crate(path).is_some_and(|krate| {
        krate
            .within
            .strip_prefix("src/")
            .is_some_and(|file| !file.is_empty())
    }) && !GENERATED
        .iter()
        .any(|generated| path.starts_with(generated))
}

/// What the exports `exports` measured of the tree at `root`, `tree` its
/// crates as the index holds them: the first says which lines are
/// measured, each other only marks those it reached; each file's test code
/// left out. Every line that reads below zero, or file that is no Rust,
/// is said in `said`.
pub fn measured(
    exports: &[lcov::Export],
    tree: &Tree,
    root: &Path,
    said: &mut Vec<Said>,
) -> Measured {
    let marking = Marking::of(tree);
    let mut files = Measured::new();
    let Some((first, others)) = exports.split_first() else {
        return files;
    };
    for (path, lines) in &first.files {
        if !is_measured(path) {
            continue;
        }
        let bytes = tree
            .file(path)
            .map(<[u8]>::to_vec)
            .or_else(|| std::fs::read(root.join(path)).ok())
            .unwrap_or_default();
        let test = match marking.test_lines(path, &bytes) {
            Ok(test) => test,
            Err(why) => {
                said.push(Said::Fail(format!(
                    "{path} is no Rust the coverage reads, so its test code cannot be told: {}",
                    atomos_error::said(&why)
                )));
                TestLines::Lines(BTreeSet::new())
            }
        };
        let kept = files.entry(path.clone()).or_default();
        for (line, count) in lines {
            if !test.holds(*line) {
                let reached = kept.entry(*line).or_insert(false);
                *reached = *reached || *count > 0;
            }
        }
    }
    for other in others {
        for (path, lines) in &other.files {
            let Some(kept) = files.get_mut(path) else {
                continue;
            };
            for (line, count) in lines {
                if *count > 0
                    && let Some(reached) = kept.get_mut(line)
                {
                    *reached = true;
                }
            }
        }
    }
    for export in exports {
        said.extend(export.below_zero.iter().map(|(path, line)| {
            Said::Fail(format!(
                "{path}:{line} reads below zero in {}: a function a process never left was \
                 summed, not set aside (cargo xtask __conservation)",
                export.name
            ))
        }));
    }
    files
}

/// The lines of `measured` no export reached and a pass of `passes` did,
/// each pass the tests of one row of `ci/obsolete.tsv` that the run leaves
/// out, its row beside it: marked reached, and said by their file and row
/// -- no gap while the row lives (the coordinator's ruling of 2026-12-24).
/// A line two passes reached is said by each row.
pub fn excused(measured: &mut Measured, passes: &[(String, lcov::Export)]) -> Vec<Said> {
    let mut named: BTreeMap<&str, BTreeMap<&str, BTreeSet<usize>>> = BTreeMap::new();
    for (row, export) in passes {
        for (path, lines) in &export.files {
            let Some(kept) = measured.get(path) else {
                continue;
            };
            for (line, count) in lines {
                if *count > 0 && kept.get(line) == Some(&false) {
                    named
                        .entry(path.as_str())
                        .or_default()
                        .entry(row.as_str())
                        .or_default()
                        .insert(*line);
                }
            }
        }
    }
    let mut said = Vec::new();
    for (path, rows) in named {
        let kept = measured.entry(path.to_owned()).or_default();
        for (row, lines) in rows {
            for line in &lines {
                kept.insert(*line, true);
            }
            said.push(Said::Note(format!(
                "{path}: lines {} reached only by the tests ci/obsolete.tsv leaves out by its row \
                 {row}: no gap while the row lives",
                ranges(&lines)
            )));
        }
    }
    said
}

/// Each file of `measured`, its lines reached and measured, `reached
/// <path>: <reached> of <measured>`: what the move's rehearsal holds before
/// and after the move (roadmap M3.82, its check V9).
#[must_use]
pub fn reached(measured: &Measured) -> Vec<Said> {
    measured
        .iter()
        .map(|(path, lines)| {
            Said::Note(format!(
                "reached {path}: {} of {}",
                lines.values().filter(|reached| **reached).count(),
                lines.len()
            ))
        })
        .collect()
}

/// The passes the list at `list` names, a line each `<row>\t<lcov
/// export>`, each export read of the tree at `root`; a line that names no
/// row or no export passed over.
fn left_out(list: &str, root: &Path) -> Result<Vec<(String, lcov::Export)>, Error> {
    let text = std::fs::read_to_string(list).map_err(|source| Error::LeftOut {
        path: list.to_owned(),
        source,
    })?;
    let mut passes = Vec::new();
    for line in text.lines() {
        let Some((row, export)) = line.split_once('\t') else {
            continue;
        };
        if row.is_empty() || export.is_empty() {
            continue;
        }
        let read = std::fs::read_to_string(export).map_err(|source| Error::Export {
            path: export.to_owned(),
            source,
        })?;
        passes.push((row.to_owned(), lcov::read(&read, root, export)));
    }
    Ok(passes)
}

/// What the lists say of themselves, whatever was measured: a row that
/// does not read, the core on a list, a file on two, a row of a file the
/// tree does not hold -- what no measurement moves.
fn lists_held(lists: &Lists, wrong: &[String], root: &Path) -> Vec<Said> {
    let mut said: Vec<Said> = wrong.iter().cloned().map(Said::Fail).collect();
    for path in &lists.core {
        if lists.gaps.contains_key(path)
            || lists.exceptions.contains_key(path)
            || lists.machines.contains_key(path)
        {
            said.push(Said::Fail(format!(
                "the core path {path} is listed short of 100 %: the core is covered whole"
            )));
        }
    }
    let pairs: [(&str, &str, Vec<&String>); 3] = [
        (
            "gaps",
            "exceptions",
            lists
                .gaps
                .keys()
                .filter(|path| lists.exceptions.contains_key(*path))
                .collect(),
        ),
        // A row of the machines' list that names its lines stands beside its
        // file's gap, which counts the lines outside them (Q-708); one of
        // the whole file does not.
        (
            "gaps",
            "machines' list",
            lists
                .gaps
                .keys()
                .filter(|path| {
                    lists
                        .machines
                        .get(*path)
                        .is_some_and(|machine| machine.named.is_none())
                })
                .collect(),
        ),
        (
            "exceptions",
            "machines' list",
            lists
                .exceptions
                .keys()
                .filter(|path| lists.machines.contains_key(*path))
                .collect(),
        ),
    ];
    for (first, second, paths) in pairs {
        for path in paths {
            said.push(Said::Fail(format!(
                "{path} is on the {first} and on the {second}: a file is on one list"
            )));
        }
    }
    for path in lists.exceptions.keys() {
        if !root.join(path).is_file() {
            said.push(Said::Fail(format!("the exception {path} is no file")));
        }
    }
    for path in lists.machines.keys() {
        if !root.join(path).is_file() {
            said.push(Said::Fail(format!(
                "the machines' list names {path}, which is no file"
            )));
        }
    }
    said
}

/// What a run of `measured` is said to be in `scope`, held to `lists`
/// (`wrong` what of them did not read), the tree at `root`: what ran
/// `ran`.
#[must_use]
pub fn judged(
    measured: &Measured,
    lists: &Lists,
    wrong: &[String],
    root: &Path,
    ran: Ran,
    scope: &Scope,
) -> Vec<Said> {
    let mut said = lists_held(lists, wrong, root);
    match scope {
        Scope::Change(own) => said.extend(change(measured, lists, ran, own)),
        Scope::Whole => said.extend(whole(measured, lists, ran)),
    }
    said
}

/// The lines of a file `lists` grant it: every line of an exception of the
/// whole file, those an exception of some names, and, where no machine
/// ran, every line of a file of the machines' list, or the lines its row
/// names where it names some (Q-708).
fn granted(lists: &Lists, path: &str, ran: Ran) -> Option<Excepted> {
    lists.exceptions.get(path).cloned().or_else(|| {
        let machine = lists.machines.get(path).filter(|_| ran == Ran::Host)?;
        Some(
            machine
                .named
                .clone()
                .map_or(Excepted::File, Excepted::Lines),
        )
    })
}

/// A change judged: each line it adds or alters, `own`, that the run
/// measured, covered or granted; a run that measured nothing fails, and a
/// file of the change's no program held is named. A row of the gaps whose
/// file the change touches, short by fewer lines than it allows, is said:
/// it is lowered by the after-landing tier's run after the landing, not
/// by the landing -- what the host measured of a file is no whole count
/// (decision 0358).
fn change(
    measured: &Measured,
    lists: &Lists,
    ran: Ran,
    own: &BTreeMap<String, BTreeSet<usize>>,
) -> Vec<Said> {
    let mut said = Vec::new();
    if measured.is_empty() {
        said.push(Said::Fail(
            "the measure names no file of the crates: nothing was measured, and no line of the \
             change judged"
                .to_owned(),
        ));
        return said;
    }
    let unmeasured: Vec<&str> = own
        .keys()
        .filter(|path| !measured.contains_key(*path))
        .filter(|path| {
            Path::new(path.as_str())
                .extension()
                .is_some_and(|extension| extension == "rs")
                && path.contains("/src/")
        })
        .map(String::as_str)
        .collect();
    if !unmeasured.is_empty() {
        said.push(Said::Note(format!(
            "the change's sources no program the run measured holds, whose lines no measure \
             judges: {}",
            unmeasured.join(", ")
        )));
    }
    said.extend(lowered(measured, lists, ran, own));
    let (mut counted, mut covered, mut excepted, mut files) = (0usize, 0usize, 0usize, 0usize);
    for (path, lines) in own {
        let Some(measured) = measured.get(path) else {
            continue;
        };
        let mine: BTreeMap<usize, bool> = lines
            .iter()
            .filter_map(|line| Some((*line, *measured.get(line)?)))
            .collect();
        if mine.is_empty() {
            continue;
        }
        files += 1;
        counted += mine.len();
        covered += mine.values().filter(|reached| **reached).count();
        let short: BTreeSet<usize> = mine
            .iter()
            .filter(|(_, reached)| !**reached)
            .map(|(line, _)| *line)
            .collect();
        let left: BTreeSet<usize> = match granted(lists, path, ran) {
            Some(Excepted::File) => BTreeSet::new(),
            Some(Excepted::Lines(lines)) => short.difference(&lines).copied().collect(),
            None => short.clone(),
        };
        excepted += short.len() - left.len();
        if !left.is_empty() {
            said.push(Said::Fail(format!(
                "{path} has lines the change adds or alters that no test reaches: {}: cover them \
                 -- a row of the gaps is no grant, and an exception is the owner's (decision 0358)",
                ranges(&left)
            )));
        }
    }
    said.push(Said::Note(format!(
        "the change's own lines judged (decision 0358): {counted} measured in {files} file(s), \
         {covered} covered, {excepted} granted by an exception or the machines' list; the \
         whole tree's rows are judged after the landing"
    )));
    said
}

/// The rows of the gaps whose files the change, `own`, touches, short by
/// fewer lines than they allow where only the host's tests ran: each said,
/// to be lowered by the after-landing tier's run -- but a row whose file a test
/// reaches by its timing.
fn lowered(
    measured: &Measured,
    lists: &Lists,
    ran: Ran,
    own: &BTreeMap<String, BTreeSet<usize>>,
) -> Vec<Said> {
    let which = uncovered(measured);
    own.keys()
        .filter(|_| ran == Ran::Host)
        .filter_map(|path| {
            Some((
                path,
                lists.gaps.get(path)?,
                outside(which.get(path)?, lists, path).len(),
            ))
        })
        .filter(|(_, gap, short)| !gap.varies && (*short as u64) < gap.lines)
        .map(|(path, gap, short)| {
            Said::Note(format!(
                "{path} has {short} uncovered lines, the list allows {}: the change touches it; \
                 the after-landing tier's run lowers it after the landing (decision 0358)",
                gap.lines
            ))
        })
        .collect()
}

/// The whole tree judged: each file held to its row, each row to its file.
fn whole(measured: &Measured, lists: &Lists, ran: Ran) -> Vec<Said> {
    let which = uncovered(measured);
    let mut said = exceptions_held(&which, lists, ran);
    said.extend(machines_held(&which, lists, ran));
    said.extend(gaps_held(&which, lists, ran));
    said.extend(unlisted(&which, lists, ran));
    said
}

/// Each exception held to its file, as the whole tree measured `which`.
fn exceptions_held(
    which: &BTreeMap<String, BTreeSet<usize>>,
    lists: &Lists,
    ran: Ran,
) -> Vec<Said> {
    let mut said = Vec::new();
    let count = |path: &str| which.get(path).map(BTreeSet::len);
    for (path, excepted) in &lists.exceptions {
        match (excepted, count(path)) {
            (Excepted::Lines(lines), _) => {
                let short = which.get(path).cloned().unwrap_or_default();
                let outside: BTreeSet<usize> = short.difference(lines).copied().collect();
                if !outside.is_empty() {
                    said.push(Said::Fail(format!(
                        "{path} has uncovered lines its exception does not name: {}: cover them",
                        ranges(&outside)
                    )));
                }
                let reached: BTreeSet<usize> = lines.difference(&short).copied().collect();
                if !reached.is_empty() {
                    said.push(Said::Fail(format!(
                        "the exception {path} names lines a test reaches: {}: narrow it",
                        ranges(&reached)
                    )));
                }
            }
            (Excepted::File, Some(0)) if ran == Ran::Machines => said.push(Said::Fail(format!(
                "the exception {path} is covered whole with the machines' tests: move it to \
                 {MACHINES} with the tests that reach it"
            ))),
            (Excepted::File, Some(0)) => said.push(Said::Fail(format!(
                "the exception {path} is covered whole: take it off the list"
            ))),
            (Excepted::File, _) => {}
        }
    }
    said
}

/// Each row of the machines' list held to its file, as the whole tree
/// measured `which`.
fn machines_held(which: &BTreeMap<String, BTreeSet<usize>>, lists: &Lists, ran: Ran) -> Vec<Said> {
    let mut said = Vec::new();
    for (path, machine) in &lists.machines {
        let lines = |short: &BTreeSet<usize>| ranges(short);
        let short = which.get(path);
        if let (Some(named), Some(short)) = (&machine.named, short) {
            said.extend(named_held(path, named, short, lists, ran));
            continue;
        }
        match (short, ran) {
            (None, _) => said.push(Said::Fail(format!(
                "the machines' list names {path}, which no program the run measured holds"
            ))),
            (Some(short), Ran::Machines) if short.len() as u64 > machine.lines => {
                said.push(Said::Fail(format!(
                    "{path} has {} uncovered lines with the machines' tests, {} allowed (lines \
                     {}): cover them",
                    short.len(),
                    machine.lines,
                    lines(short)
                )));
            }
            (Some(short), Ran::Machines) if (short.len() as u64) < machine.lines => {
                let text = format!(
                    "{path} has {} uncovered lines with the machines' tests, the list allows \
                     {}{}: lower it",
                    short.len(),
                    machine.lines,
                    if short.is_empty() {
                        String::new()
                    } else {
                        format!(" (lines {})", lines(short))
                    }
                );
                said.push(if machine.varies {
                    Said::Note(text)
                } else {
                    Said::Fail(text)
                });
            }
            (Some(short), Ran::Machines) if !short.is_empty() => said.push(Said::Note(format!(
                "{path} has the {} uncovered lines with the machines' tests the list allows \
                 (lines {})",
                short.len(),
                lines(short)
            ))),
            (Some(short), Ran::Host) if short.is_empty() => said.push(Said::Fail(format!(
                "{path} is covered whole without a machine: take it off {MACHINES}"
            ))),
            (Some(_), _) => {}
        }
    }
    said
}

/// A row of the machines' list that names its lines, `named`, held to its
/// file at `path`, short by `short` as the whole tree measured it (Q-708):
/// where the machines ran, each named line run, one not run said by its
/// number; where only the host ran, none of them reached, which would need
/// no machine -- and, either way, the lines outside them its gap's, or held
/// to 100 % where it has none.
fn named_held(
    path: &str,
    named: &BTreeSet<usize>,
    short: &BTreeSet<usize>,
    lists: &Lists,
    ran: Ran,
) -> Vec<Said> {
    let mut said = Vec::new();
    match ran {
        Ran::Machines => {
            let unrun: BTreeSet<usize> = named.intersection(short).copied().collect();
            if !unrun.is_empty() {
                said.push(Said::Fail(format!(
                    "{path}: its machines' tests did not run lines its row names: {}: run them, \
                     or take them off its row",
                    ranges(&unrun)
                )));
            }
        }
        Ran::Host => {
            let reached: BTreeSet<usize> = named.difference(short).copied().collect();
            if !reached.is_empty() {
                said.push(Said::Fail(format!(
                    "the machines' list names lines of {path} the host's tests reach: {}: \
                     narrow its row",
                    ranges(&reached)
                )));
            }
        }
    }
    let outside: BTreeSet<usize> = short.difference(named).copied().collect();
    if !outside.is_empty() && !lists.gaps.contains_key(path) {
        said.push(Said::Fail(format!(
            "{path} has uncovered lines its row of the machines' list does not name: {}: cover \
             them",
            ranges(&outside)
        )));
    }
    said
}

/// The lines of `short`, a file's at `path` that no test reached, that its
/// gap counts: all of them, but those a row of the machines' list names
/// (Q-708).
fn outside(short: &BTreeSet<usize>, lists: &Lists, path: &str) -> BTreeSet<usize> {
    match lists
        .machines
        .get(path)
        .and_then(|machine| machine.named.as_ref())
    {
        Some(named) => short.difference(named).copied().collect(),
        None => short.clone(),
    }
}

/// Each row of the gaps held to its file, as the whole tree measured
/// `which`: a loss fails; a row short by fewer than it allows is said, to
/// be lowered from this measure (`ATOMOS_COVERAGE_GAPS=write`) -- a gain
/// of the whole tree, no loss (decision 0358).
fn gaps_held(which: &BTreeMap<String, BTreeSet<usize>>, lists: &Lists, ran: Ran) -> Vec<Said> {
    let mut said = Vec::new();
    let count = |path: &str| {
        which
            .get(path)
            .map(|short| outside(short, lists, path).len())
    };
    for (path, gap) in &lists.gaps {
        // A row of the machines' list naming some of its lines takes them
        // out of the gap's count, and the gap falls by as many: a gap that
        // still allows them counts them twice (Q-708).
        if let Some(short) = which.get(path) {
            let left = outside(short, lists, path);
            let named = short.len() - left.len();
            if named > 0 && gap.lines >= short.len() as u64 {
                said.push(Said::Fail(format!(
                    "the gap {path} allows {} uncovered lines, {named} the machines' list names \
                     among them: lower it to {}, the lines outside its row",
                    gap.lines,
                    left.len()
                )));
                continue;
            }
        }
        match count(path) {
            None => said.push(Said::Fail(format!(
                "the gap {path} is no file the run measured: take it out"
            ))),
            Some(short) if short as u64 > gap.lines => said.push(Said::Fail(format!(
                "{path} has {short} uncovered lines, {} allowed (lines {}): cover them -- a loss \
                 of the whole tree, which gets an owner and is mended within a day (decision \
                 0358)",
                gap.lines,
                which
                    .get(path)
                    .map_or_default(|short| ranges(&outside(short, lists, path)))
            ))),
            Some(short) if (short as u64) < gap.lines => said.push(Said::Note(format!(
                "{path} has {short} uncovered lines, the list allows {}: lower it{}",
                gap.lines,
                if ran == Ran::Machines {
                    " where the host's tests reach as many"
                } else {
                    ""
                }
            ))),
            Some(_) => {}
        }
    }
    said
}

/// Each file short of lines and on no list, a loss; and what the whole
/// tree measured `which` came to.
fn unlisted(which: &BTreeMap<String, BTreeSet<usize>>, lists: &Lists, ran: Ran) -> Vec<Said> {
    let mut said = Vec::new();
    for (path, short) in which {
        if !short.is_empty()
            && !lists.gaps.contains_key(path)
            && !lists.exceptions.contains_key(path)
            && !lists.machines.contains_key(path)
        {
            said.push(Said::Fail(format!(
                "{path} has {} uncovered lines, and is on no list (lines {}): cover them -- a \
                 loss of the whole tree, which gets an owner and is mended within a day \
                 (decision 0358)",
                short.len(),
                ranges(short)
            )));
        }
    }
    let excepted = |path: &str| {
        lists.exceptions.contains_key(path)
            || (ran == Ran::Host && lists.machines.contains_key(path))
    };
    let files: Vec<&String> = which.keys().filter(|path| !excepted(path)).collect();
    let missing: usize = files.iter().map(|path| which[*path].len()).sum();
    let whole = files.iter().filter(|path| which[**path].is_empty()).count();
    said.push(Said::Note(format!(
        "{whole} of {} files covered whole; {missing} lines short in all, {} file(s) on the \
         list of gaps, {} excepted, {} only machines reach ({})",
        files.len(),
        lists.gaps.len(),
        lists.exceptions.len(),
        lists.machines.len(),
        if ran == Ran::Machines {
            "measured in them"
        } else {
            "excepted here"
        }
    )));
    said
}

/// The scope a run judges, by [`SCOPE`] where it is set, and else by the
/// tier the run behaves as (`ATOMOS_CI_TIER`): a change in the feature
/// tier, a landing's; the whole tree otherwise -- the release tier, and the
/// stage named alone, as the after-landing tier's run names it.
///
/// # Errors
///
/// [`SCOPE`] names neither scope.
pub fn scope_asked(scope: Option<&str>, tier: Option<&str>) -> Result<Asked, Error> {
    match (scope, tier) {
        (Some("change"), _) | (None, Some("feature")) => Ok(Asked::Change),
        (Some("whole") | None, _) => Ok(Asked::Whole),
        (Some(other), _) => Err(Error::Scope {
            named: other.to_owned(),
        }),
    }
}

/// The gaps' list lowered from a whole measure, `uncovered` each file's
/// uncovered lines: each row of `lists`' gaps at the fewer of the lines it
/// allows and the lines measured, a row of a file covered whole taken out,
/// a row of a file the measure did not name kept as it is -- and no row
/// added or raised: a loss is the judge's to fail with its file named
/// (`whole`), never a row to write (decision 0358 point 2; the
/// `after-landing` tier's writer, [`LOWERED`]). A row whose file a test reaches by its
/// timing keeps its lines: one measure is no count of it.
#[must_use]
pub fn lowered_gaps(uncovered: &BTreeMap<String, u64>, lists: &Lists) -> String {
    let lowered: BTreeMap<String, u64> = lists
        .gaps
        .iter()
        .map(|(path, gap)| {
            let lines = uncovered
                .get(path)
                .filter(|_| !gap.varies)
                .map_or(gap.lines, |measured| (*measured).min(gap.lines));
            (path.clone(), lines)
        })
        .collect();
    written_gaps(&lowered, lists)
}

/// The gaps lowered from `measured` against `lists` written into the
/// run's directory `run` ([`LOWERED`]), and what is said of it: the lines
/// the list allowed before and after.
///
/// # Errors
///
/// [`Error::Gaps`]: the list could not be written.
fn lowered_into(run: &Path, measured: &Measured, lists: &Lists) -> Result<Said, Error> {
    let counts: BTreeMap<String, u64> = uncovered(measured)
        .into_iter()
        .map(|(path, lines)| (path, lines.len() as u64))
        .collect();
    let path = run.join(LOWERED);
    let text = lowered_gaps(&counts, lists);
    let before = lists.gaps.values().map(|gap| gap.lines).sum::<u64>();
    let mut lowered = Tree::new();
    lowered.insert(atomos_conformance::coverage::GAPS, text.as_bytes());
    let after = Lists::read(&lowered)
        .0
        .gaps
        .values()
        .map(|gap| gap.lines)
        .sum::<u64>();
    std::fs::write(&path, &text).map_err(|source| Error::Gaps {
        path: path.clone(),
        source,
    })?;
    Ok(Said::Note(format!(
        "the gaps lowered from this measure, {before} lines allowed before and {after} after, \
         written to {} -- the list to land, the committed one judged (decision 0358 point 2)",
        path.display()
    )))
}

atomos_error::error! {
    /// Why the coverage judged nothing.
    #[derive(Debug)]
    pub enum Error {
        /// [`SCOPE`] names neither scope.
        #[error("{SCOPE}={named} names no scope: `change`, a landing's own lines, or `whole`")]
        Scope {
            /// What it names.
            named: String,
        },
        /// What ran is neither the host's tests nor the machines'.
        #[error("what ran is `host` or `machines`, not {named:?}")]
        Ran {
            /// What was named.
            named: String,
        },
        /// The gaps asked written from a run with the machines.
        #[error(
            "the gaps are written from the host's tests alone, which the whole tree is held to: \
             write them from a run without the machines"
        )]
        Written,
        /// The gaps asked lowered where no run's directory is named, or where
        /// the scope is a change's.
        #[error(
            "the gaps are lowered from a whole measure into the run's directory: a run of the \
             whole tree, ATOMOS_CI_RUN naming its directory"
        )]
        Unlowered,
        /// The directory the run is in could not be read.
        #[error("the directory the run is in could not be read")]
        Here(#[source] std::io::Error),
        /// A region export that is none of llvm-cov's.
        #[error(transparent)]
        Regions(#[from] regions::Unread),
        /// An export could not be read.
        #[error("the export {path} could not be read")]
        Export {
            /// The export.
            path: String,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The list of the left-out tests' passes could not be read.
        #[error(
            "the list of the passes of the tests ci/obsolete.tsv leaves out, {path}, could not be \
             read"
        )]
        LeftOut {
            /// The list, as [`LEFT_OUT`] names it.
            path: String,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A list the run writes could not be written, or read back: the
        /// gaps' (`ci/coverage-gaps.tsv`) or the regions' (`ci/coverage-regions.tsv`),
        /// as `ATOMOS_COVERAGE_GAPS=write` asks; `path` names which.
        #[error("{} could not be written", path.display())]
        Gaps {
            /// The list.
            path: std::path::PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The repository could not be read.
        #[error("the repository could not be read")]
        Repository(#[from] repository::Error),
        /// The change has no base to compare its lines with.
        #[error(transparent)]
        Baseless(#[from] crate::base::Baseless),
    }
}

/// The scope asked, before the change's lines are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// The change's own lines.
    Change,
    /// The whole tree.
    Whole,
}

/// `cargo xtask __coverage <EXPORTS> <RAN>`: the exports, a `:` between,
/// and the left-out tests' passes [`LEFT_OUT`] names, judged at the
/// repository the directory is in, in the scope asked; the gaps written
/// first where [`WRITE`] asks it, each file's lines reached said where
/// [`REACHED`] asks it. Every word a line on standard output; it fails only
/// where it could not judge.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let exports: String = operand(invocation, 0)?;
    let ran: String = operand(invocation, 1)?;
    let variable = |name: &str| std::env::var(name).ok();
    let here = std::env::current_dir().map_err(Error::Here);
    Ok(answered(
        here.and_then(|here| judged_here(&exports, &ran, &here, &variable)),
        output,
    ))
}

/// What [`run`] exits with, `judged` said: each line on standard output, or
/// why it judged nothing.
fn answered(judged: Result<Vec<Said>, Error>, output: &Output) -> ExitCode {
    match judged {
        Ok(said) => {
            let lines: Vec<String> = said.iter().map(ToString::to_string).collect();
            output.answer(&lines.join("\n"));
            ExitCode::SUCCESS
        }
        Err(why) => {
            output.error(&atomos_error::said(&why));
            ExitCode::FAILURE
        }
    }
}

/// Where the tests the measure counts ran, as `ran` names it.
fn ran_of(ran: &str) -> Result<Ran, Error> {
    match ran {
        "host" => Ok(Ran::Host),
        "machines" => Ok(Ran::Machines),
        other => Err(Error::Ran {
            named: other.to_owned(),
        }),
    }
}

/// The lists `lists` of the tree at `root`, each read into a tree of
/// them, and apart, each that could not be read, said.
fn lists_at<'l>(root: &Path, lists: impl Iterator<Item = &'l str>) -> (Tree, Vec<String>) {
    let mut tree = Tree::new();
    let mut unread = Vec::new();
    for list in lists {
        match std::fs::read(root.join(list)) {
            Ok(bytes) => {
                tree.insert(list, bytes);
            }
            Err(error) => unread.push(format!(
                "{list} could not be read: {}",
                atomos_error::said(&error)
            )),
        }
    }
    (tree, unread)
}

/// The gaps' list written into the tree at `root` from `measured`, held
/// to `lists`, as `ATOMOS_COVERAGE_GAPS=write` asks: its text.
///
/// # Errors
///
/// The list could not be written.
fn gaps_written(measured: &Measured, lists: &Lists, root: &Path) -> Result<String, Error> {
    let counts: BTreeMap<String, u64> = uncovered(measured)
        .into_iter()
        .map(|(path, lines)| {
            let left = outside(&lines, lists, &path).len() as u64;
            (path, left)
        })
        .collect();
    let gaps = root.join(atomos_conformance::coverage::GAPS);
    let text = written_gaps(&counts, lists);
    std::fs::write(&gaps, &text).map_err(|source| Error::Gaps {
        path: gaps.clone(),
        source,
    })?;
    Ok(text)
}

/// What the region export at `export` says of the tree at `root`: the
/// regions of critical code the lines of `measured` cannot see, and the
/// critical files it holds no region of -- the files `levels` rates
/// critical.
///
/// # Errors
///
/// The export could not be read, or is none of llvm-cov's.
fn unseen_in(
    export: &str,
    root: &Path,
    measured: &Measured,
    levels: &impl regions::Rates,
) -> Result<Unseen, Error> {
    let file = std::fs::File::open(export).map_err(|source| Error::Export {
        path: export.to_owned(),
        source,
    })?;
    let read = regions::read(std::io::BufReader::new(file), root, export)?;
    Ok((
        regions::unseen(&read, measured, levels),
        regions::uncovered(&read, measured, levels),
    ))
}

/// The regions of critical code the lines cannot see, by file, and the
/// critical files the region export holds no region of.
type Unseen = (BTreeMap<String, BTreeSet<regions::Span>>, BTreeSet<String>);

/// The regions' list written into the tree at `root` from `unseen`, as
/// `ATOMOS_COVERAGE_GAPS=write` asks: its text.
///
/// # Errors
///
/// The list could not be written.
fn regions_written(
    unseen: &BTreeMap<String, BTreeSet<regions::Span>>,
    root: &Path,
) -> Result<String, Error> {
    let path = root.join(REGIONS);
    let text = written_regions(&regions::counted(unseen));
    std::fs::write(&path, &text).map_err(|source| Error::Gaps {
        path: path.clone(),
        source,
    })?;
    Ok(text)
}

/// What a run `asked` judges of the repository at `root`, the base read
/// by `variable`; with it, where the regions are judged (`regions`) in a
/// change, its base's table of levels and the files it moved: a change is
/// held to the higher of its base's level and its own for each file, at
/// its old path too where it moved it, so that it grants itself no lower
/// one.
///
/// # Errors
///
/// The base could not be resolved, or the repository read.
fn scope_of(
    asked: Asked,
    root: &Path,
    variable: &dyn Fn(&str) -> Option<String>,
    regions: bool,
) -> Result<(Scope, Option<Base>), Error> {
    Ok(match asked {
        Asked::Whole => (Scope::Whole, None),
        Asked::Change => {
            let base = crate::base::resolved(root, variable(crate::base::VARIABLE).as_deref())?;
            // Nothing before the change: every line is the change's own.
            match base.commit() {
                Some(commit) => (
                    Scope::Change(repository::changed_lines(root, commit)?),
                    regions
                        .then(|| -> Result<Base, Error> {
                            let book = repository::committed(root, commit, &[Levels::PATH])?;
                            Ok((Levels::read(&book), repository::moved(root, commit)?))
                        })
                        .transpose()?,
                ),
                None => (Scope::Whole, None),
            }
        }
    })
}

/// A change's base as its regions are judged: its table of levels, and
/// each file the change moved, by its new path with its old.
type Base = (Levels, BTreeMap<String, String>);

/// The judging of [`run`] in the repository `here` is in, every variable
/// read by `variable`.
fn judged_here(
    exports: &str,
    ran: &str,
    here: &Path,
    variable: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<Said>, Error> {
    let gaps_asked = variable(WRITE);
    let write = gaps_asked.as_deref() == Some("write");
    let ran = ran_of(ran)?;
    if write && ran == Ran::Machines {
        return Err(Error::Written);
    }
    let asked = scope_asked(
        variable(SCOPE).as_deref(),
        variable("ATOMOS_CI_TIER").as_deref(),
    )?;
    let root = repository::root(here)?;
    // The test code marked in the files as they lie, as the build compiled
    // and the difference reads them: the index may hold none of a new file,
    // or another version of an edited one.
    let tree = repository::working(&root, PLACES)?;
    let mut said = Vec::new();
    let mut read = Vec::new();
    for path in exports.split(':') {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Export {
            path: path.to_owned(),
            source,
        })?;
        read.push(lcov::read(&text, &root, path));
    }
    let mut measured = measured(&read, &tree, &root, &mut said);
    if variable(REACHED).as_deref() == Some("1") {
        said.extend(reached(&measured));
    }
    if let Some(list) = variable(LEFT_OUT).filter(|list| !list.is_empty()) {
        let passes = left_out(&list, &root)?;
        said.extend(excused(&mut measured, &passes));
    }
    let export = variable(regions::EXPORT).filter(|export| !export.is_empty());
    let (scope, base_levels) = scope_of(asked, &root, variable, export.is_some())?;
    // The regions of critical code the lines cannot see, where the run
    // hands its region export (REQ-CI-425): the files the table of levels
    // rates critical, as the files lie -- and as the base rates them.
    let levels = Levels::read(&tree);
    let rated = regions::Higher {
        now: &levels,
        base: base_levels.as_ref().map(|(levels, _)| levels),
        moved: base_levels.as_ref().map(|(_, moved)| moved),
    };
    let unseen = export
        .map(|export| unseen_in(&export, &root, &measured, &rated))
        .transpose()?;
    // Every list read, or its absence a wrong of its own: a core of nothing,
    // or no exceptions, would pass what they hold; the regions' where the
    // whole tree's regions are judged, and not written anew from this run
    // -- a change's own regions no row grants.
    let regions_list = unseen
        .as_ref()
        .filter(|_| !write && scope == Scope::Whole)
        .map(|_| REGIONS);
    let (mut lists_tree, unread) = lists_at(
        &root,
        [
            atomos_conformance::coverage::GAPS,
            EXCEPTIONS,
            MACHINES,
            atomos_conformance::coverage::CORE,
        ]
        .into_iter()
        .chain(regions_list),
    );
    let (mut lists, mut wrong) = Lists::read(&lists_tree);
    if gaps_asked.as_deref() == Some("lower") {
        let run = variable(crate::inputs::RUN)
            .filter(|run| !run.is_empty() && asked == Asked::Whole)
            .ok_or(Error::Unlowered)?;
        said.push(lowered_into(Path::new(&run), &measured, &lists)?);
    }
    if write {
        let text = gaps_written(&measured, &lists, &root)?;
        lists_tree.insert(atomos_conformance::coverage::GAPS, text);
        if let Some((unseen, _)) = &unseen {
            lists_tree.insert(REGIONS, regions_written(unseen, &root)?);
        }
        (lists, wrong) = Lists::read(&lists_tree);
    }
    if lists.core.is_empty()
        && lists_tree
            .file(atomos_conformance::coverage::CORE)
            .is_some()
    {
        wrong.push(format!(
            "{} names no file: a core of nothing would pass at 100 % (§7)",
            atomos_conformance::coverage::CORE
        ));
    }
    wrong.extend(unread);
    said.extend(judged(&measured, &lists, &wrong, &root, ran, &scope));
    if let Some((unseen, uncovered)) = &unseen {
        said.extend(regions::judged(
            unseen, uncovered, &measured, &rated, &lists, &scope,
        ));
    }
    Ok(said)
}

#[cfg(test)]
mod tests;
