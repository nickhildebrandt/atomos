// SPDX-License-Identifier: Apache-2.0

//! The second pass over a landed range's survivors. cargo-mutants tests a
//! mutant by its own package's tests alone, so that a mutant a dependent
//! package's tests tell from the code survives there: diffmutants measured
//! 12 of 20 and 90 of 132 survivors so. Before a survivor of a landed
//! range is a red of develop, it is tested again, in the run's first copy,
//! against the tests of its package and of the workspace's packages that
//! depend on it directly (the coordinator, 2027-01-01, on archreview-r182
//! R182-5). Those tests are built and run unmutated first: cargo-mutants
//! 27.1.0's own baseline and timeout ignore `--test-package`
//! (diffmutants), so the pass's timeout is drawn from that run -- the
//! build's time and five times the tests', as cargo-mutants' own rule
//! draws it, at least 20 s -- and cargo-mutants then tests the survivors
//! alone (`--re`), its baseline skipped. A survivor the pass catches is
//! caught. A dependent whose tests fail unmutated in the copy -- one that
//! needs what no copy lays, the sysroot `cargo xtask setup` lays -- can
//! tell no mutant, and is left out of the pass by name. Where the
//! survivors' own package's tests fail unmutated, where cargo names no
//! package for a failure, or where the pass comes to no verdict on each
//! survivor, the unit has no verdict, so that its range is judged again
//! and no survivor is said that no test set judged: the first pass's list
//! of survivors is withdrawn before the pass runs, and written again only
//! by a pass that judged each. The pass runs within the range's own time,
//! counted from the first pass's start, never a time of its own.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use super::{
    Asked, Cut, Error, Scope, Tally, Verdict, ended_as, listed_anew, placed_cargo, read, stopped,
};
use crate::continuous::mutants::Mutant;
use crate::deps::metadata;
use crate::process::{Exit, Program, Waited};
use crate::replay::Setting;
use crate::run::Outcome;

/// The least a mutant's run of the pass is given.
pub const LEAST: Duration = Duration::from_secs(20);

/// How many times its unmutated run a mutant's tests may take.
pub const TIMES: u32 = 5;

/// What the pass came to.
#[derive(Debug)]
pub enum Retested {
    /// The unit's verdict after it, and what it said.
    Judged(Verdict, Vec<String>),
    /// The job's outcome where the pass ended it -- asked to end, past its
    /// time, or no program to run -- and what it said.
    Ended(Outcome, Vec<String>),
}

/// The member of `members` whose directory holds the file at `path` -- as
/// cargo-mutants names it, from the workspace's root --, the deepest where
/// several do: the package a mutant of the file is of; none where no
/// member holds it.
#[must_use]
pub fn package_of(members: &metadata::Members, path: &str) -> Option<String> {
    let root = Path::new(&members.workspace_root);
    members
        .packages
        .iter()
        .filter_map(|package| {
            let directory = Path::new(&package.manifest_path)
                .parent()?
                .strip_prefix(root)
                .ok()?;
            Path::new(path)
                .starts_with(directory)
                .then(|| (directory.components().count(), package.name.clone()))
        })
        .max()
        .map(|(_, name)| name)
}

/// The packages whose tests test the survivors of `package` again: itself,
/// and each member of `members` that depends on it directly, of any kind
/// -- a dependent's own tests too test it --, in the order of their names.
#[must_use]
pub fn testing(members: &metadata::Members, package: &str) -> Vec<String> {
    let mut named: Vec<String> = members
        .packages
        .iter()
        .filter(|member| {
            member.name != package
                && member
                    .dependencies
                    .iter()
                    .any(|dependency| dependency.name == package)
        })
        .map(|member| member.name.clone())
        .collect();
    named.sort();
    named.insert(0, package.to_owned());
    named
}

/// `name` as a regular expression that matches it alone, each character
/// the expression would read as more than itself escaped.
#[must_use]
pub fn exact(name: &str) -> String {
    let mut expression = String::from("^");
    for character in name.chars() {
        if "\\.+*?()|[]{}^$".contains(character) {
            expression.push('\\');
        }
        expression.push(character);
    }
    expression.push('$');
    expression
}

/// How long a mutant's run of the pass may take, where the set's tests took
/// `built` to build and `tested` to run unmutated: the build, and
/// [`TIMES`] the tests, at least [`LEAST`].
#[must_use]
pub fn timeout(built: Duration, tested: Duration) -> Duration {
    built
        .saturating_add(tested.saturating_mul(TIMES))
        .max(LEAST)
}

/// What cargo-mutants is handed to test `survivors` of the change `diff`
/// again against the tests of `packages`, each run within `timeout`, its
/// results under `output`: in the copy it runs in, the same mutants the
/// first pass named (`--re`), no baseline of its own.
#[must_use]
pub fn arguments(
    diff: &Path,
    survivors: &[Mutant],
    packages: &[String],
    timeout: Duration,
    output: &Path,
) -> Vec<OsString> {
    let mut words: Vec<OsString> = ["mutants", "--in-place", "--workspace", "--in-diff"]
        .map(OsString::from)
        .to_vec();
    words.push(diff.into());
    for survivor in survivors {
        words.extend(["--re".into(), exact(&survivor.name()).into()]);
    }
    for package in packages {
        words.extend(["--test-package".into(), package.into()]);
    }
    words.extend([
        "--baseline".into(),
        "skip".into(),
        "--timeout".into(),
        timeout.as_secs().max(1).to_string().into(),
        "--no-shuffle".into(),
        "--output".into(),
        output.into(),
    ]);
    words
}

/// The packages cargo's run of tests that said `said` names as failing --
/// its words to run a failed target again, `-p` and the package --, in the
/// order of their names, each once.
#[must_use]
pub fn failing(said: &str) -> Vec<String> {
    let mut named: Vec<String> = said
        .split("`-p ")
        .skip(1)
        .filter_map(|rest| rest.split([' ', '`']).next())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    named.sort();
    named.dedup();
    named
}

/// How much of `within` is left `elapsed` after it began: none once it is
/// spent.
#[must_use]
pub fn left(within: Duration, elapsed: Duration) -> Duration {
    within.saturating_sub(elapsed)
}

/// Where a pass runs, and until when: in `copy` as a copy of the run
/// `asked` runs, in `setting`, what it says written to `log`, within the
/// run's time counted from `began`, the first pass's start.
struct Placing<'a> {
    /// The checkout's setting.
    setting: &'a Setting,
    /// The job's log.
    log: &'a File,
    /// What the run's copies are asked.
    asked: &'a Asked<'a>,
    /// The copy the pass runs in.
    copy: &'a Path,
    /// When the first pass began.
    began: Instant,
}

/// `verdict` -- a unit's of the run `asked`, in `copies`, its lists under
/// `results`, where they were `gathered`, its first pass begun at `began`
/// -- after the second pass, where it is one of a landed range's survivors
/// (tested again): the first pass's list of survivors withdrawn before the
/// pass, so that none stays that the pass did not judge, and the lists
/// written anew from a pass that judged each survivor; as it is otherwise.
///
/// # Errors
///
/// Cargo could not say the first copy's workspace, or a list could not be
/// withdrawn or written anew.
pub fn after(
    setting: &Setting,
    log: &File,
    asked: &Asked<'_>,
    (copies, results, gathered): (&[std::path::PathBuf], &Path, bool),
    verdict: Verdict,
    began: Instant,
) -> Result<Retested, Error> {
    let landed = matches!(
        asked.scope,
        Scope::Changed {
            cut: Cut::Range,
            ..
        }
    );
    match (verdict, copies.first()) {
        (Verdict::Survived(tally), Some(copy)) if landed && gathered => {
            // Withdrawn first: a pass that comes to no verdict, is ended
            // or fails leaves no survivor for the job to say.
            let withdrawn = Tally {
                missed: Vec::new(),
                ..tally.clone()
            };
            listed_anew(results, &Verdict::Survived(withdrawn))?;
            let placing = Placing {
                setting,
                log,
                asked,
                copy,
                began,
            };
            let retested = retested(&placing, tally)?;
            if let Retested::Judged(verdict, _) = &retested {
                listed_anew(results, verdict)?;
            }
            Ok(retested)
        }
        (verdict, _) => Ok(Retested::Judged(verdict, Vec::new())),
    }
}

/// The survivors of `tally` -- the first pass's -- tested again as
/// `placing` places them, in the run's first copy, each package's against
/// its tests and its direct dependents' ([`testing`]): the unit's verdict
/// after it.
///
/// # Errors
///
/// Cargo could not say the copy's workspace.
fn retested(placing: &Placing<'_>, tally: Tally) -> Result<Retested, Error> {
    let Placing { setting, copy, .. } = *placing;
    let cargo = setting.within(Program::new(
        std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")),
    ));
    let members = metadata::members(copy, "the copy's workspace", &cargo)?;
    let mut groups: BTreeMap<String, Vec<Mutant>> = BTreeMap::new();
    let mut total = Tally {
        missed: Vec::new(),
        ..tally.clone()
    };
    for survivor in tally.missed {
        match package_of(&members, &survivor.path) {
            Some(package) => groups.entry(package).or_default().push(survivor),
            // No package to test it by: it stays, as the first pass said.
            None => total.missed.push(survivor),
        }
    }
    let mut lines = Vec::new();
    for (package, survivors) in groups {
        let packages = testing(&members, &package);
        let passed = match pass(placing, &packages, &survivors) {
            Ok(passed) => passed,
            Err(Short::Ended(outcome, more)) => {
                return Ok(Retested::Ended(outcome, [lines, more].concat()));
            }
            Err(Short::Unjudged(why)) => {
                lines.push(why.clone());
                return Ok(Retested::Judged(Verdict::Unfinished(why), lines));
            }
        };
        let left = if passed.left.is_empty() {
            String::new()
        } else {
            format!(
                "; the tests of {} left out, as they failed unmutated",
                passed.left.join(", ")
            )
        };
        lines.push(format!(
            "the survivors of {package} tested again against its tests and its {} direct \
             dependents' (archreview-r182 R182-5): {} of {} caught, in {} s of the clock{left}",
            packages.len() - 1,
            survivors.len() - passed.missed.len(),
            survivors.len(),
            passed.took.as_secs()
        ));
        total.caught += passed.caught;
        total.missed.extend(passed.missed);
        total.timeout.extend(passed.timeout);
        total.unviable += passed.unviable;
    }
    let verdict = if total.missed.is_empty() {
        Verdict::Caught(total)
    } else {
        Verdict::Survived(total)
    };
    Ok(Retested::Judged(verdict, lines))
}

/// What one package's pass told of its survivors, and how long it took.
struct Passed {
    /// Caught by the dependents' tests.
    caught: usize,
    /// Still survived.
    missed: Vec<Mutant>,
    /// Ran into their time, and are caught.
    timeout: Vec<Mutant>,
    /// Did not compile.
    unviable: usize,
    /// The pass's time on the clock, its unmutated run with it.
    took: Duration,
    /// The dependents whose tests failed unmutated, left out.
    left: Vec<String>,
}

/// Why a package's pass came to no verdict.
enum Short {
    /// The job's outcome: asked to end, past its time, no program to run.
    Ended(Outcome, Vec<String>),
    /// No verdict on each survivor, and why.
    Unjudged(String),
}

/// `survivors` tested again as `placing` places them against the tests of
/// `packages`, the first their own: those tests built and run unmutated,
/// then cargo-mutants over the survivors alone, against the tests of each
/// package whose tests passed.
fn pass(placing: &Placing<'_>, packages: &[String], survivors: &[Mutant]) -> Result<Passed, Short> {
    let started = Instant::now();
    let named = format!("the tests of {}", packages.join(", "));
    let mut tests: Vec<OsString> = ["test", "--locked", "--no-fail-fast"]
        .map(OsString::from)
        .to_vec();
    for package in packages {
        tests.extend(["-p".into(), package.into()]);
    }
    let mut building = tests.clone();
    building.push("--no-run".into());
    let own = packages.first().map_or("", String::as_str);
    let (built, mut left) = unmutated(placing, (building, &named), own)?;
    let (tested, more) = unmutated(placing, (tests, &named), own)?;
    left.extend(more);
    left.sort();
    left.dedup();
    let kept: Vec<String> = packages
        .iter()
        .filter(|package| !left.contains(package))
        .cloned()
        .collect();
    let output = placing.asked.work.path().join(format!("dependents-{own}"));
    let words = arguments(
        placing.asked.diff,
        survivors,
        &kept,
        timeout(built, tested),
        &output,
    );
    let (exit, _) = run_placed(placing, ("cargo-mutants", words, &named), None)?;
    let came = |tally: &Tally| tally.tested() + tally.unviable;
    match read(&output, exit) {
        Verdict::Caught(tally) | Verdict::Survived(tally) if came(&tally) == survivors.len() => {
            Ok(Passed {
                caught: tally.caught,
                missed: tally.missed,
                timeout: tally.timeout,
                unviable: tally.unviable,
                took: started.elapsed(),
                left,
            })
        }
        Verdict::Caught(tally) | Verdict::Survived(tally) => Err(Short::Unjudged(format!(
            "{named} came to {} of their {} survivors again: no verdict on the rest",
            came(&tally),
            survivors.len()
        ))),
        Verdict::Nothing => Err(Short::Unjudged(format!(
            "cargo-mutants found none of the {} survivors again for {named}",
            survivors.len()
        ))),
        Verdict::BaselineFailed(why) | Verdict::Unfinished(why) => Err(Short::Unjudged(format!(
            "{named} tested no survivor again: {why}"
        ))),
    }
}

/// `words` -- cargo's build or run of the tests `named`, the first of
/// them `own`'s -- run unmutated as `placing` places it: how long it took,
/// and the packages other than `own` whose tests failed, where cargo names
/// each failure's.
fn unmutated(
    placing: &Placing<'_>,
    (words, named): (Vec<OsString>, &str),
    own: &str,
) -> Result<(Duration, Vec<String>), Short> {
    let started = Instant::now();
    let into = placing.asked.work.path().join("unmutated.log");
    let (exit, said) = run_placed(placing, ("cargo test", words, named), Some(&into))?;
    let failed = failing(&said);
    if exit.success() {
        Ok((started.elapsed(), Vec::new()))
    } else if failed.is_empty() || failed.iter().any(|package| package == own) {
        Err(Short::Unjudged(format!(
            "{named} failed unmutated (status {}): no survivor of them can be told from a \
             failing test, so none is said",
            exit.status()
        )))
    } else {
        Ok((started.elapsed(), failed))
    }
}

/// What is said where the range's time, `within`, ran out while `program`
/// ran the pass's step over the tests `named`: the range's time, which the
/// step had only what was left of.
#[must_use]
pub fn overran(program: &str, within: Duration, named: &str) -> String {
    format!(
        "the range's {} s ran out during {program}, which was ended: {named}",
        within.as_secs()
    )
}

/// cargo with `words` -- the `program` it runs, of the tests `named` --
/// run as `placing` places it ([`placed_cargo`]), within what is left of
/// the run's time ([`left`]), its scope stopped after, what it said
/// written to the job's log -- by way of the file `into`, where one is
/// given: how it ended, and what it said into `into`; or the job's outcome
/// where it came to no end ([`ended_as`]) -- where the range's time ran out,
/// said as that, never as the step's own time, which was what was left.
fn run_placed(
    placing: &Placing<'_>,
    (program, words, named): (&str, Vec<OsString>, &str),
    into: Option<&Path>,
) -> Result<(Exit, String), Short> {
    let Placing {
        setting,
        mut log,
        asked,
        copy,
        began,
    } = *placing;
    let waited = into
        .map_or_else(|| log.try_clone(), File::create)
        .and_then(|file| {
            placed_cargo(setting, asked, copy, words)
                .start(&file, None)
                .map_err(std::io::Error::other)
        })
        .and_then(|mut running| {
            running.wait(left(asked.within, began.elapsed()), Some(&setting.stop))
        });
    stopped(setting, asked.work, copy);
    let said = into.map_or_else(Vec::new, |into| std::fs::read(into).unwrap_or_default());
    let _ = log.write_all(&said);
    if matches!(waited, Ok(Waited::Overran)) {
        let why = overran(program, asked.within, named);
        return Err(Short::Ended(Outcome::Failed(why.clone()), vec![why]));
    }
    let exit = ended_as(program, waited, asked.within, named)
        .map_err(|(outcome, lines)| Short::Ended(outcome, lines))?;
    Ok((exit, String::from_utf8_lossy(&said).into_owned()))
}
