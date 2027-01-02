// SPDX-License-Identifier: Apache-2.0

//! The rules jobs of the driver's own -- the lint, unsafe and docs stages'
//! -- each a set of the repository's rules (`atomos-conformance`) over the
//! files of the index they read; the lint stage's also the rules over a
//! change, commit by commit from the change's base ([`crate::base`]) to the
//! index, each commit read from Git's objects
//! ([`crate::repository::commits`]): among them the budgets', whose table
//! holds stage 1's bound (C-BUDGETS-2).
//! Without a base the lint stage fails, saying how to give one: never a
//! comparison with nothing that finds nothing. In the commit tier a rule
//! that judges file by file reads, of those files, only the ones the change
//! touched against its base (roadmap M0.213, step 4), the one base the run
//! works out once; where that base is develop's, it passed under its own
//! rules, and stages 2 and 3 read every file for every rule. Where the gate
//! hands the findings the base's own recorded stage 1 holds ([`Recorded`];
//! the coordinator's ruling D-R42-1 (c) of 2026-12-31, for a line whose
//! findings are the line's, with their owner), a finding of such a rule
//! the base holds as often is said as the base's and does not fail the
//! run; every other fails it as before.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;
use std::time::Duration;

use atomos_conformance::lists::identity::Identity;
use atomos_conformance::quarantine::{self, Seen};
use atomos_conformance::syntax::Ending;
use atomos_conformance::{CHANGE_RULES, Day, History, Reach, Rule, Scope, Set, Step, Tree};

use self::recorded::said_apart;
use crate::base::{self, Base, Baseless};
use crate::evidence::{self, Closing};
use crate::model::Tier;
use crate::repository;
use crate::run::Outcome;
use crate::verdict::{program, rerun};

pub use self::recorded::{Formless, Recorded};

mod recorded;

/// The rules of `set` over the index of the repository at `root`, what
/// they found written to `log`, a line each, and how the job came out: no
/// rule's verdict moves with the calendar, so a rules job makes no skip --
/// a page due to be checked again (§12e) and a look of the register of
/// technology choices are the upstream watch's date items (decision 0412
/// point 3), never a gate's. The lint set's job judges
/// the change too, against the base `named`, the one the run was given
/// (`ATOMOS_AFFECTED_BASE`, read once where it starts: the driver's, which
/// it resolved), or where none is the one Git's history says
/// ([`base::resolved`]): no environment is read here, so that a test of
/// the job in a repository of its own is given none of a run's
/// (REQ-CI-586). In a run of the commit `tier` that base is also what the
/// rules that judge file by file read the touched files against, and
/// `recorded` the file of the base's own recorded findings the run was
/// handed ([`base::FINDINGS`]), where it was. It is the body of the job's
/// own process, which ends with it: what the rules read is left to that
/// process to give back whole
/// (`atomos_conformance::syntax::Ending::WithTheProcess`).
#[must_use]
pub fn run(
    root: &Path,
    log: File,
    set: Set,
    tier: Tier,
    named: Option<&str>,
    recorded: Option<&Path>,
) -> Outcome {
    let (lines, outcome) = judged_against(
        root,
        set,
        tier,
        || base::resolved(root, named),
        crate::verdict::today(),
        recorded,
    );
    crate::run::written(log, &lines);
    outcome
}

/// The bench's pinned base beside its form (C-BENCH-2), in the lint set
/// alone: a commit the bench stage can build as it was released, which
/// only Git's objects say, so the rule's part that reads them is the
/// job's.
fn bench_pin_refused(root: &Path, set: Set, tree: &Tree) -> Vec<atomos_conformance::Finding> {
    if set != Set::Lint {
        return Vec::new();
    }
    crate::bench::base::refused(root, tree)
}

/// What [`run`] writes, the change's base worked out by `based`, once for
/// the run: the rules that judge file by file read the touched files
/// against the same base as the rules over a change and stage 1's bound
/// are held to, however Git's history moves meanwhile; and where the run
/// reads by file, the findings of the file `recorded` names that are that
/// base's ([`Recorded`]) fail nothing.
fn judged_against(
    root: &Path,
    set: Set,
    tier: Tier,
    based: impl FnOnce() -> Result<Base, Baseless>,
    today: Day,
    recorded: Option<&Path>,
) -> (Vec<String>, Outcome) {
    let rules = atomos_conformance::of(set);
    let places = atomos_conformance::places(&rules);
    let tree = match crate::repository::index(root, &places) {
        Ok(tree) => tree,
        Err(error) => {
            let why = format!(
                "the index could not be read: {}",
                atomos_error::said(&error)
            );
            return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
        }
    };
    // A rule that reads nothing is no pass (defect D8 of the CI research):
    // its places moved, or the index is not the repository's.
    let unread = unread(&rules, &tree);
    if !unread.is_empty() {
        let lines = unread.iter().map(|why| format!("  FAIL  {why}")).collect();
        return (lines, Outcome::Failed(unread.join("; ")));
    }
    let read = read_of_the_change_against(root, set, tier, &rules, based);
    let (touched, against) = match read {
        Ok(read) => read,
        Err(error) => return unread_change(&error),
    };
    let scope = touched
        .as_ref()
        .map_or(Scope::Whole, |(_, touched)| Scope::Touched(touched));
    // The rules on the threads the plan allots their job
    // (`crate::plan::rules_threads`); and beside them, on this thread, the
    // change, read from Git's objects and judged by the rules over a
    // change, which share no reading with the rules over the tree: the job
    // takes the clock of the longer of the two, not of both.
    // The rules' job is a process of its own (`cargo xtask __job
    // <stage>/rules`, `crate::plan::Work::is_own`), which ends as they do:
    // what they read -- every file's tokens and syntax tree -- is left to it
    // to give back whole, never freed a piece at a time, which cost the
    // lint set 4 s of the processor (measurement 0220, "The reading's
    // cost"). A program that goes on after the rules frees it instead
    // (`Ending::Freed`); this module's tests, which run it in their own
    // process, leave their small trees' reading to it as well.
    let (checked, change) = atomos_conformance::check_costed(
        &rules,
        &tree,
        scope,
        Ending::WithTheProcess,
        crate::plan::rules_threads(set),
        || {
            against
                .map(|base| judged_change(root, base, today))
                .transpose()
        },
    );
    let change = match change {
        Ok(change) => change,
        Err(error) => return unread_change(&error),
    };
    let held = recorded.map(|path| Recorded::handed(path, touched.as_ref().map(|(base, _)| base)));
    let over_change = change
        .as_ref()
        .map(|(_, _, judged)| judged.findings.as_slice());
    let mut found = checked.findings.clone();
    found.extend(bench_pin_refused(root, set, &tree));
    let (findings, standing, mut lines) = said_apart(&rules, &found, over_change, held.as_ref());
    // A rule the fixer writes away is red with the patch the fixer writes
    // (decision 0279 rule 4): the lane applies it, or runs the fixer.
    let fixable: BTreeSet<&str> = checked
        .findings
        .iter()
        .filter(|finding| atomos_conformance::fix::RULES.contains(&finding.rule))
        .map(|finding| finding.path.as_str())
        .collect();
    lines.extend(crate::fix::shown(root, &tree, &fixable));
    lines.extend(summary(&rules, tree.len(), findings.len() + standing));
    lines.push(costliest(&checked.spent, checked.threads, checked.took));
    if let Some((base, touched)) = &touched {
        lines.push(read_of_the_change(&rules, base.compared(), touched));
    }
    if let Some((base, history, judged)) = &change {
        lines.extend(described(base, history, &judged.introduced, today));
    }
    let outcome = if findings.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the repository's rules",
            findings.len()
        ))
    };
    (lines, outcome)
}

/// What the change is, against one base `based` works out for the run:
/// the paths the index touched against it, where the rules of `rules` --
/// of `set`, in a run of `tier` -- read only those; and the base the rules
/// over a change read the change against, the lint stage's
/// ([`judged_change`]). One job judges them both, so the base is asked for
/// once, and only where either needs it.
///
/// # Errors
///
/// [`Unread`]: no base, or Git could not say what the index touched
/// against it.
fn read_of_the_change_against(
    root: &Path,
    set: Set,
    tier: Tier,
    rules: &[Rule],
    based: impl FnOnce() -> Result<Base, Baseless>,
) -> Result<Read, Unread> {
    let by_file = tier == Tier::Commit
        && rules
            .iter()
            .any(|rule| matches!(rule.reach, Reach::File { .. }));
    if !by_file && set != Set::Lint {
        return Ok((None, None));
    }
    let base = based()?;
    let touched = if by_file {
        touched(root, &base)?.map(|touched| (base.clone(), touched))
    } else {
        None
    };
    Ok((touched, (set == Set::Lint).then_some(base)))
}

/// What a change is, as the rules read it: the base and the paths touched
/// against it, where the run reads only those; the base the change is read
/// against, where the rules over a change read it.
type Read = (Option<(Base, BTreeSet<String>)>, Option<Base>);

/// The change from `base` to the index, read ([`changed`]) and judged by
/// the rules over a change on `today`: the base, the change, and what the
/// rules found in it.
///
/// # Errors
///
/// [`Unread`]: Git could not say what the change is.
fn judged_change(
    root: &Path,
    base: Base,
    today: Day,
) -> Result<(Base, History, atomos_conformance::Judged), Unread> {
    changed(root, base, today).map(|(base, history)| {
        let judged = atomos_conformance::check_history(CHANGE_RULES, &history);
        (base, history, judged)
    })
}

/// The job's lines and its outcome where the change could not be read:
/// why, and what mends it.
fn unread_change(error: &Unread) -> (Vec<String>, Outcome) {
    let why = atomos_error::said(error);
    let lines = vec![
        format!("  FAIL  {why}"),
        format!("        \u{2192} {}", error.remedy()),
    ];
    (lines, Outcome::Failed(why))
}

/// The paths the index touched against `base`, which the rules that judge
/// file by file read in the commit tier; none, the whole tree, where
/// nothing is before.
///
/// # Errors
///
/// Git could not say what the index touched against the base.
fn touched(root: &Path, base: &Base) -> Result<Option<BTreeSet<String>>, Unread> {
    base.commit()
        .map(|commit| {
            repository::touched(root, commit).map_err(|source| Unread::Touched {
                base: commit.to_owned(),
                source,
            })
        })
        .transpose()
}

/// The line that says what the rules of `rules` that judge file by file
/// read of the change: of the paths it `touched` against `base`, those one
/// of them judges or judges by ([`Rule::reads_of_a_change`]); and how many
/// read every file, the change having touched what they judge by.
fn read_of_the_change(rules: &[Rule], base: &str, touched: &BTreeSet<String>) -> String {
    let by_file: Vec<&Rule> = rules
        .iter()
        .filter(|rule| matches!(rule.reach, Reach::File { .. }))
        .collect();
    let read = touched
        .iter()
        .filter(|path| by_file.iter().any(|rule| rule.reads_of_a_change(path)))
        .count();
    let whole = by_file
        .iter()
        .filter(|rule| touched.iter().any(|path| rule.judges_every_file_by(path)))
        .count();
    format!(
        "        {} of them, which judge file by file, read {read} of the {} path(s) the change \
         touched against {base}, and {whole} of them every file, the change having touched \
         what they judge by (roadmap M0.213); stages 2 and 3 read every file",
        by_file.len(),
        touched.len()
    )
}

/// How many rules [`costliest`] names.
const COSTLIEST: usize = 8;

/// The line that says what the rules took, together and the costliest of
/// them by name, from what each of them `spent` on the thread that ran it,
/// and the clock's time the run `took` on its `threads`: where a run's
/// time went, so that a stage over its bound is answered by the run's own
/// figures (roadmap M0.213). A rule that lexes or parses a file first on
/// its thread pays for it.
fn costliest(spent: &[(&str, Duration)], threads: usize, took: Duration) -> String {
    let mut by_cost: Vec<&(&str, Duration)> = spent.iter().collect();
    by_cost.sort_by(|(one, took), (other, taken)| taken.cmp(took).then(one.cmp(other)));
    let all: Duration = spent.iter().map(|(_, took)| *took).sum();
    let named: Vec<String> = by_cost
        .iter()
        .take(COSTLIEST)
        .map(|(id, took)| format!("{id} {:.1} s", took.as_secs_f64()))
        .collect();
    format!(
        "        the rules took {:.1} s together, {:.1} s of the clock on {threads} thread(s); \
         the costliest: {}",
        all.as_secs_f64(),
        took.as_secs_f64(),
        if named.is_empty() {
            "none".to_owned()
        } else {
            named.join(", ")
        }
    )
}

/// Each rule of `rules` that reads no file of `tree`, said as why.
fn unread(rules: &[Rule], tree: &Tree) -> Vec<String> {
    rules
        .iter()
        .filter(|rule| tree.under(rule.places).next().is_none())
        .map(|rule| {
            let places: Vec<&str> = rule
                .places
                .iter()
                .map(|place| if place.is_empty() { "the tree" } else { place })
                .collect();
            format!(
                "the rule ({}) read no file: none of {} is in the index",
                rule.cited(),
                places.join(", ")
            )
        })
        .collect()
}

/// What the rules judged, after their findings: how many over how many
/// `files`, and each rule.
fn summary(rules: &[Rule], files: usize, findings: usize) -> Vec<String> {
    let mut lines = vec![format!(
        "        {} rule(s) over {files} file(s) of the index: {findings} finding(s)",
        rules.len(),
    )];
    lines.extend(rules.iter().map(|rule| {
        format!(
            "        {} ({}): {}",
            rule.cited(),
            rule.class.letter(),
            rule.holds
        )
    }));
    lines
}

/// The lines that say the rules over `history` from `base`, the base said
/// with what it is, each step it judged, the introductions that stood
/// without a verdict, the exceptions of its lists that end soon after
/// `today`, and how many rows of the register of technology choices want a
/// look on `today` -- a lapse the calendar makes, which no gate refuses
/// (C-TECHNOLOGY-2), noted where every lane reads.
fn described(base: &Base, history: &History, introduced: &[String], today: Day) -> Vec<String> {
    let mut lines = vec![format!(
        "        {} rule(s) over the change, commit by commit from its base ({} file(s)): {} \
         step(s), each against the tree before it{}; the base: {base}",
        CHANGE_RULES.len(),
        history.base.tree.len(),
        history.steps.len(),
        match &history.start {
            Some(start) => format!(", the first against {}", start.name),
            None => ", the first the history's own start, against nothing".to_owned(),
        }
    )];
    lines.extend(
        history
            .steps
            .iter()
            .map(|step| format!("        step {}: {} file(s)", step.name, step.tree.len())),
    );
    lines.extend(introduced.iter().map(|line| format!("  NOTE  {line}")));
    for rule in CHANGE_RULES {
        lines.push(format!(
            "        {} ({}): {}",
            rule.cited(),
            rule.class.letter(),
            rule.holds
        ));
    }
    lines.extend(
        atomos_conformance::lists::ending(history.last(), today)
            .into_iter()
            .map(|ending| format!("  NOTE  {ending}")),
    );
    lines
}

/// Why the change the rules over a change read could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The change has no base to compare with.
    #[error("the change has no base to compare with")]
    Baseless(#[from] Baseless),
    /// Git could not list the change's commits.
    #[error("the change's commits could not be listed")]
    Commits(#[source] repository::Error),
    /// The base's tree could not be read.
    #[error("the base {base} could not be read")]
    BaseTree {
        /// The base.
        base: String,
        /// Why.
        #[source]
        source: repository::Error,
    },
    /// A commit of the change, or the one before its first, could not be
    /// read.
    #[error("{commit}, a commit of the change or the one before its first, could not be read")]
    Step {
        /// The commit.
        commit: String,
        /// Why.
        #[source]
        source: repository::Error,
    },
    /// A commit of the change, or the one before its first, is not in the
    /// repository.
    #[error(
        "{0}, a commit of the change or the one before its first, is not in the repository: a \
         shallow clone, or a history that is gone -- fetch the history"
    )]
    Missing(String),
    /// The index could not be read.
    #[error("the index could not be read")]
    Index(#[source] repository::Error),
    /// Git could not say what the index touched against the base.
    #[error("what the index touched against the base {base} could not be read")]
    Touched {
        /// The base.
        base: String,
        /// Why.
        #[source]
        source: repository::Error,
    },
}

impl Unread {
    /// What to do about it.
    #[must_use]
    pub fn remedy(&self) -> String {
        match self {
            Self::Baseless(baseless) => baseless.remedy(),
            Self::Missing(_) => {
                "fetch the history (git fetch --unshallow) and run the stage again".to_owned()
            }
            Self::Commits(_)
            | Self::BaseTree { .. }
            | Self::Step { .. }
            | Self::Index(_)
            | Self::Touched { .. } => {
                "make the repository readable (git status says why) and run the stage again"
                    .to_owned()
            }
        }
    }
}

/// The change the rules over a change read, and its `base`
/// ([`base::resolved`]): every place they read in the base and in the index
/// of the repository at `root`; the places they compare step by step in the
/// tree before the change's first commit and in each of its commits that
/// changes one of them; every path of the index by name, no blob read
/// ([`atomos_conformance::History::paths`]); and `today`. A base where
/// nothing is before is the start of the history alone.
///
/// # Errors
///
/// Git could not say the commits, or read a tree or the index.
fn changed(root: &Path, base: Base, today: Day) -> Result<(Base, History), Unread> {
    let places = atomos_conformance::change_places(CHANGE_RULES);
    // Of each commit and of the tree before the first, the places the rules
    // compare step by step; of the base and the index, every place.
    let compared = atomos_conformance::compared_places(CHANGE_RULES);
    let base_tree = base
        .commit()
        .map(|commit| {
            repository::committed(root, commit, &places).map_err(|source| Unread::BaseTree {
                base: commit.to_owned(),
                source,
            })
        })
        .transpose()?;
    let held = |revision: &str| {
        repository::commit(root, revision, &compared)
            .map_err(|source| Unread::Step {
                commit: revision.to_owned(),
                source,
            })?
            .ok_or_else(|| Unread::Missing(revision.to_owned()))
    };
    let mut steps = Vec::new();
    // No commit yet: no commit is the change's.
    let commits = match base.commits() {
        Some(_) => repository::commits(root, base.commit(), &compared).map_err(Unread::Commits)?,
        None => Vec::new(),
    };
    for commit in commits {
        let tree = held(&commit)?;
        steps.push(Step { name: commit, tree });
    }
    // Before the first step: its commit's parent, or HEAD where the change
    // is the index alone; at the history's start, nothing.
    let start = match (&base_tree, steps.first()) {
        (None, _) => None,
        (Some(_), first) => {
            let before =
                first.map_or_else(|| "HEAD".to_owned(), |first| format!("{}^", first.name));
            let tree = held(&before)?;
            Some(Step { name: before, tree })
        }
    };
    let last = repository::index(root, &places).map_err(Unread::Index)?;
    let paths = repository::paths(root).map_err(Unread::Index)?;
    let based = base
        .commit()
        .map_or_default(|commit| of_the_base(root, &last, commit, &rerun::runs_of(root)));
    steps.push(Step {
        name: "the index".to_owned(),
        tree: last,
    });
    let history = History {
        base: Step {
            name: base
                .commit()
                .map_or_else(|| "nothing, the history's start".to_owned(), str::to_owned),
            tree: base_tree.unwrap_or_default(),
        },
        start,
        steps,
        today,
        based,
        paths: Some(paths),
    };
    Ok((base, history))
}

/// Of the landed rows `last` holds, those the driver finds the base's red,
/// the base being the commit `commit` of the repository at `root` and the
/// runs read beneath `runs`: each first seen on a commit of the base's
/// history, as Git says, whose own run shows the red there ([`shown`]). A
/// red so seen is the base's, not the change's; a row's word alone shows
/// nothing (the coordinator's ruling of 2026-12-30 on the review of
/// landuntilone).
fn of_the_base(root: &Path, last: &Tree, commit: &str, runs: &Path) -> BTreeSet<(String, String)> {
    quarantine::cited(last)
        .into_iter()
        .filter(|(test, seen)| {
            repository::is_ancestor(root, &seen.commit, commit) && shown(root, runs, test, seen)
        })
        .map(|(test, seen)| quarantine::based(&test, &seen))
        .collect()
}

/// Whether the run a landed row names, `seen`'s, shows what it names,
/// `identity`, red on the commit it names: the run by its directory's name
/// alone beneath the runs' directory `runs`, as `cargo xtask test --record`
/// names a run -- never a path, nor a directory any file of which the
/// repository at `root` tracks, so that no change brings its own evidence
/// in its tree -- its events read whole, opened and closed on that commit's
/// tree as Git names it, and, for a test, the verdict of one of its jobs
/// naming the test failed by its crate, program and name; for a job of the
/// driver's, the job ended failed. Evidence that cannot be read here, or
/// says less, shows nothing, and the red stays the change's.
fn shown(root: &Path, runs: &Path, identity: &Identity, seen: &Seen) -> bool {
    let name = seen.run.as_str();
    if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\']) {
        return false;
    }
    let Ok(place) = runs.join(name).canonicalize() else {
        return false;
    };
    if tracked(root, &place) {
        return false;
    }
    let Ok(events) = std::fs::read_to_string(place.join(evidence::EVENTS)) else {
        return false;
    };
    let found = evidence::Evidence {
        place: place.display().to_string(),
        events,
        entered: atomos_concordance::every_image_entered(
            &place.join(atomos_concordance::RUN_DIRECTORY),
        )
        .map_err(|unread| atomos_error::said(&unread)),
    };
    let mut reds = Vec::new();
    let run = evidence::read(&found, &mut reds);
    let asked = format!("{}^{{tree}}", seen.commit);
    let Ok(tree) = repository::asked(root, &["rev-parse", "--verify", "--quiet", &asked], None)
    else {
        return false;
    };
    let tree = String::from_utf8_lossy(&tree).trim().to_owned();
    let Some(opening) = run.opening.filter(|opening| opening.tree == tree) else {
        return false;
    };
    if !reds.is_empty() || run.closed != Some(Closing::Tree(tree)) {
        return false;
    }
    // A job failed by its own red: a job the driver cancelled, or that
    // never started, shows nothing of it.
    let failed = |job: &str| {
        opening.jobs.iter().any(|ran| ran == job)
            && run
                .ended
                .get(job)
                .is_some_and(|ended| matches!(ended.outcome.as_str(), "failed" | "overran"))
    };
    let test = match identity {
        Identity::Test(test) => test,
        Identity::Job(of) => {
            // A job's row of one crate shows by that crate's failure: where
            // the job's judgement names the packages of the programs that
            // failed it, one is the row's; a job failed by no program's
            // failure -- a floor, a measurement -- shows it by its failure.
            let job = format!("{}/{}", of.stage, of.job);
            let named = failed_packages(&place, &job);
            return failed(&job)
                && of
                    .crate_name
                    .as_ref()
                    .is_none_or(|own| named.is_empty() || named.contains(own));
        }
    };
    opening.jobs.iter().any(|job| {
        std::fs::read_to_string(crate::run::named(&place, job, program::EXTENSION))
            .ok()
            .and_then(|text| atomos_json::from_str::<program::Judgement>(&text).ok())
            .is_some_and(|judgement| {
                judgement.failed.iter().any(|failed| {
                    failed.krate.as_deref() == Some(test.crate_name.as_str())
                        && failed.program == test.target.name
                        && failed.test.as_deref() == Some(test.test.as_str())
                })
            })
    })
}

/// The packages of the programs that failed the job `job` of the run kept
/// at `place`, as its judgement names them; none where it names none or
/// keeps no judgement.
fn failed_packages(place: &Path, job: &str) -> Vec<String> {
    std::fs::read_to_string(crate::run::named(place, job, program::EXTENSION))
        .ok()
        .and_then(|text| atomos_json::from_str::<program::Judgement>(&text).ok())
        .into_iter()
        .flat_map(|judgement| judgement.failed)
        .filter_map(|failed| failed.krate)
        .collect()
}

/// Whether the directory `place`, its links resolved, lies in the work
/// tree of the repository at `root` with a file of it the repository
/// tracks -- in its index, a commit's or the change's -- or Git cannot say:
/// evidence a change could bring in its own tree.
fn tracked(root: &Path, place: &Path) -> bool {
    let Ok(root) = root.canonicalize() else {
        return true;
    };
    let Ok(within) = place.strip_prefix(&root) else {
        return false;
    };
    let within = within.to_string_lossy();
    !repository::asked(&root, &["ls-files", "-z", "--", &within], None)
        .is_ok_and(|listed| listed.is_empty())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::path::Path;

    use atomos_conformance::{Class, Day, Reach, Reads, Rule, Set};

    use super::{CHANGE_RULES, changed, costliest, run, touched};
    use crate::model::Tier;
    use crate::run::Outcome;
    use crate::verdict::today;

    /// What [`run`] writes, and how the job comes out: the base `named`
    /// where one is, `today` the run's day, no recorded findings handed.
    pub(super) fn judged(
        root: &Path,
        set: Set,
        tier: Tier,
        named: Option<&str>,
        today: Day,
    ) -> (Vec<String>, Outcome) {
        super::judged_against(
            root,
            set,
            tier,
            || crate::base::resolved(root, named),
            today,
            None,
        )
    }

    /// Verifies: REQ-CI-42 (roadmap M0.213). Technique: equivalence
    /// partitioning -- more rules than the line names, two of one cost.
    /// Oracle: the line's definition -- the sum of every rule's time, the
    /// run's clock on its threads, and the costliest eight, the dearer
    /// first, a tie by id.
    #[test]
    fn the_costliest_rules_are_named_by_their_time() {
        let spent: Vec<(&str, std::time::Duration)> = (0..10_u64)
            .map(|index| std::time::Duration::from_millis(100 * index.min(8)))
            .zip([
                "A-1", "A-2", "A-3", "A-4", "A-5", "A-6", "A-7", "A-8", "B-1", "A-9",
            ])
            .map(|(took, id)| (id, took))
            .collect();
        assert_eq!(
            costliest(&spent, 3, spent[8].1 * 2),
            "        the rules took 4.4 s together, 1.6 s of the clock on 3 thread(s); the \
             costliest: A-9 0.8 s, B-1 0.8 s, A-8 0.7 s, A-7 0.6 s, A-6 0.5 s, A-5 0.4 s, A-4 \
             0.3 s, A-3 0.2 s"
        );
        assert_eq!(
            costliest(&[], 1, std::time::Duration::ZERO),
            "        the rules took 0.0 s together, 0.0 s of the clock on 1 thread(s); the \
             costliest: none"
        );
    }

    /// Git asked in `root`, which must agree, with none of a run's own
    /// repository's variables; the scheduled jobs' tests ask it too.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// `text` written to `path` under `root` and staged.
    pub(super) fn staged(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
        git(root, &["add", path]);
    }

    /// The records the rules read (§8), each at its least: a repository
    /// without them is one the records' rule fails -- CONTRIBUTING with the
    /// two tables of §7a the specification's cells are read against, the
    /// second every key of rule 13's, the impacts of a fault, and the
    /// owner's acts of §11e ([`records`]); and the roadmap's opening page, a
    /// milestone's page, its table of what was dropped or changed and its
    /// ledger of the shares done.
    const RECORDS: [(&str, &str); 8] = [
        (
            "CONTRIBUTING.md",
            "# Contributing\n\n## \u{a7}7a The test strategy\n\n\
             | Technique | 29119-4 | Its coverage items |\n| --- | --- | --- |\n\
             | `partition` | 5.2.1 | every class |\n\n\
             | Key | Quality | Its requirements state |\n| --- | --- | --- |\n\
             | `functional` | functional suitability: completeness, correctness | behaviour |\n\
             | `performance.time-behaviour`, `performance.capacity` | a | b |\n\
             | `performance.resource-utilisation` | a | b |\n| `compatibility` | a | b |\n\
             | `interaction` | a | b |\n| `reliability` | a | b |\n| `security` | a | b |\n\
             | `maintainability` | a | b |\n| `flexibility` | a | b |\n| `safety` | a | b |\n\
             | `integrity` | a | b |\n| `concurrency` | a | b |\n| `endurance` | a | b |\n\
             | `localisation` | a | b |\n| `reproducibility` | a | b |\n",
        ),
        ("docs/QUESTIONS.md", "| Q-1 | a |\n"),
        ("docs/planning/roadmap/README.md", "# Roadmap\n"),
        ("docs/planning/roadmap/M0.md", "# M0 -- A\n"),
        (
            "docs/planning/roadmap/dropped-or-changed.md",
            "# Dropped or changed\n",
        ),
        ("docs/planning/roadmap/done.tsv", "# The shares done.\n"),
        ("docs/measurements/README.md", "# Measurements\n"),
        (
            "docs/decisions/README.md",
            "# Decisions\n\n## Shape\n\n**Status:** proposed | accepted | amended | superseded \
             in part | superseded | absorbed | withdrawn\n\n## Index\n",
        ),
    ];

    /// [`RECORDS`], CONTRIBUTING's with the section of the owner's acts
    /// C-STATE-1 holds the act list to.
    fn records() -> Vec<(&'static str, String)> {
        RECORDS
            .iter()
            .map(|(path, text)| {
                let text = if *path == "CONTRIBUTING.md" {
                    format!("{text}\n{}", atomos_conformance::state::section())
                } else {
                    (*text).to_owned()
                };
                (*path, text)
            })
            .collect()
    }

    /// The day the tests judge on.
    pub(super) fn day() -> Day {
        Day::from_unix_days(20_809)
    }

    /// A list of one debt, ending on 2027-01-01, ten days after `day`.
    const LIST: &str = "# kind: exceptions\n# columns:\tpath\twhy\n\
                        a.rs\tuntil: 2027-01-01\trow: M0.8\twhy\n";

    /// The table of budgets, its head alone.
    const BUDGETS: &str = "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
                           instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n";

    /// The registry of generated files, which C-GENERATED-1 reads: a row
    /// for each file [`linted`] holds that is marked -- the terminal
    /// emulator's colour names and the files of the browser's seam protocol.
    const GENERATED: &str = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[source:]\t[held:]\twhy\n\
        crates/atomos-terminal-emulator/src/colour/names.rs\t\
        cargo xtask format (atomos_conformance::terminal_tables)\t\
        crates/atomos-terminal-emulator/data/x11/rgb.txt\t\
        source: X.Org's rgb 1.1.1's rgb.txt\theld: C-TERMINAL-1\ta fixture\n\
        crates/atomos-web-protocol/src/generated/\tcargo xtask build generated web-protocol\t\
        crates/atomos-web-protocol/protocol.cddl\tthe seam protocol's Rust\n\
        engine/web/protocol/protocol.h\tcargo xtask build generated web-protocol\t\
        crates/atomos-web-protocol/protocol.cddl\tthe seam protocol's C++\n\
        engine/web/protocol/protocol.cc\tcargo xtask build generated web-protocol\t\
        crates/atomos-web-protocol/protocol.cddl\tthe seam protocol's C++\n\
        engine/web/protocol/protocol_unittest.cc\tcargo xtask build generated web-protocol\t\
        crates/atomos-web-protocol/protocol.cddl\tthe seam protocol's C++ tests\n";

    /// The roadmap's milestone page, its row M0.8 planned.
    const ROADMAP: &str = "# M0 -- A\n| M0.8 | planned | 1 | x |\n";

    /// Verifies: REQ-CI-24. Technique: fault-injection. Oracle: specification.
    /// The job never passes what it could not read (D8): a directory that is no
    /// repository fails it, saying why.
    #[test]
    fn a_directory_that_is_no_repository_fails_saying_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("log");
        let outcome = run(
            directory.path(),
            std::fs::File::create(&log).expect("made"),
            Set::Lint,
            Tier::Feature,
            None,
            None,
        );
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the index could not be read: ")),
            "{outcome:?}"
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.starts_with("  FAIL  the index could not be read: git ls-files"),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-24. Technique: partition. Oracle: specification.
    /// Nothing to read where a rule reads is no pass (D8), said for a rule that
    /// reads every file and for one that reads named places.
    #[test]
    fn an_index_without_the_rules_places_fails_whatever_the_set() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        // Nothing to read: each rule of the set says so, in the order of
        // the one list of rules, a rule of the whole tree as "the tree".
        let (lines, outcome) = judged(root, Set::Lint, Tier::Feature, None, today());
        let Outcome::Failed(why) = outcome else {
            panic!("nothing to read is no pass: {outcome:?}");
        };
        let named: Vec<&str> = why
            .split("; ")
            .map(|unread| unread.split(" read no file: ").next().unwrap_or_default())
            .collect();
        let expected: Vec<String> = atomos_conformance::of(Set::Lint)
            .iter()
            .map(|rule| format!("the rule ({})", rule.cited()))
            .collect();
        assert_eq!(named, expected, "{why}");
        assert_eq!(lines.len(), expected.len(), "each rule said: {lines:?}");
        assert!(
            why.starts_with(
                "the rule (C-FORM-3, \u{a7}5d rule 24) read no file: none of the tree is in"
            ),
            "{why}"
        );
        // A file where some rules read and others do not: the others fail,
        // as they would with no file at all -- each rule whose places, as it
        // declares them, hold no README.md, in the order of the list.
        staged(root, "README.md", "# a page\n");
        let (lines, outcome) = judged(root, Set::Lint, Tier::Feature, None, today());
        let expected: Vec<String> = atomos_conformance::of(Set::Lint)
            .iter()
            .filter(|rule| {
                !rule
                    .places
                    .iter()
                    .any(|place| "README.md".starts_with(place))
            })
            .map(|rule| {
                format!(
                    "  FAIL  the rule ({}) read no file: none of {} is in the index",
                    rule.cited(),
                    rule.places.join(", ")
                )
            })
            .collect();
        assert_eq!(
            lines, expected,
            "each rule that reads no README.md, in the order of the list"
        );
        assert!(matches!(outcome, Outcome::Failed(_)));
    }

    /// Verifies: REQ-CI-24. Technique: state-transition. Oracle: specification.
    /// The rules pass a conformant index and fail a broken one, each finding a
    /// line and each rule named with its id, its class and its paragraph
    /// (decision 0279's form).
    #[test]
    fn the_rules_pass_a_clean_index_and_fail_a_broken_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        clean(root);
        let log = root.join("clean.log");
        let outcome = run(
            root,
            std::fs::File::create(&log).expect("made"),
            Set::Lint,
            Tier::Feature,
            None,
            None,
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(
            said.contains(&format!(
                "{} rule(s) over {} file(s) of the index: 0 finding(s)",
                atomos_conformance::of(Set::Lint).len(),
                // The records, the lock and the list it is pinned from, the
                // accuracy statement's list, the lists -- the table of budgets
                // and the bench's pinned base among them --, the registry of
                // generated files, and what the rules lint.
                records().len() + 7 + linted().len()
            )),
            "{said}"
        );
        assert!(
            said.contains(
                "        C-FORM-3, \u{a7}5d rule 24 (P): a derive lists std's traits in std's \
                 order, then serde's, then any other crate's by name, then the error derive\n"
            ),
            "{said}"
        );
        staged(
            root,
            "crates/atomos-ci/src/plan.rs",
            &format!("{PLAN}#[expect(clippy::disallowed_methods, reason = \"r\")]\nfn g() {{}}\n"),
        );
        let log = root.join("broken.log");
        assert_eq!(
            run(
                root,
                std::fs::File::create(&log).expect("made"),
                Set::Lint,
                Tier::Feature,
                None,
                None
            ),
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.starts_with(
                "  FAIL  crates/atomos-ci/src/plan.rs:6:10: lifts clippy::disallowed_methods"
            ),
            "{said}"
        );
        assert!(
            !said.contains("  FIX   "),
            "no rule the fixer writes: {said}"
        );
    }

    /// A repository of its own at `root` whose index every lint rule
    /// passes: the records at their least, which the records' rule
    /// (\u{a7}8 records) reads and finds level, the lock the catalogue's rule
    /// reads and the list it is pinned from (C-ORACLES-1), the accuracy
    /// statement's list, holding no crate, a list of `ci/`, which the rules
    /// over a change read, the table of budgets, which C-BUDGETS-1 reads,
    /// the bench's pinned base, none, which C-BENCH-2 reads, what the
    /// rules of errors and tests read ([`linted`]), and the
    /// registry of generated files, which C-GENERATED-1 reads.
    fn clean(root: &Path) {
        atomos_testkit::repository::made(root, &[]);
        for (path, text) in records() {
            staged(root, path, &text);
        }
        staged(root, "ci/oracles/packages.lock", "# The lock.\n");
        staged(root, "ci/oracles/packages", "# The packages.\n");
        staged(
            root,
            "ci/accuracy.tsv",
            "# No crate held.\n# kind: data\n# columns:\tcrate\ttypes\twhy\n",
        );
        staged(
            root,
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\ta fact\n",
        );
        staged(root, "ci/budgets.tsv", BUDGETS);
        staged(
            root,
            "ci/bench-base.tsv",
            "# kind: data\n# columns:\tbase\twhy\tdecision\n",
        );
        for (path, text) in linted() {
            staged(root, &path, &text);
        }
        staged(root, "ci/generated.tsv", GENERATED);
    }

    /// Verifies: REQ-CI-6138. Technique: scenario, a breaker of each rule
    /// the fixer writes away -- the lint stage's C-FORM-1 to C-FORM-4, the
    /// deps stage's C-MANIFEST-1, its sections and its dependencies --
    /// shown by its stage's job, applied, and passed. Oracle: the file put
    /// in order by hand, whose difference from the breaker is the patch the
    /// job shows; Git, which applies it in the repository's root; and the
    /// rule, which passes it, the fixer having nothing left to do.
    #[test]
    fn a_rule_the_fixer_writes_away_shows_the_patch_git_applies() {
        // A member manifest's package, as the deps stage's rule asks it.
        const HEAD: &str = "[package]\nname = \"atomos-secret\"\npublish.workspace = true\n";
        let plan = "crates/atomos-ci/src/plan.rs";
        let manifest = "crates/atomos-secret/Cargo.toml";
        let cases = [
            (
                "C-FORM-1",
                Set::Lint,
                manifest,
                "[package]\nversion = \"1\"\nname = \"atomos-secret\"\n".to_owned(),
                "[package]\nname = \"atomos-secret\"\nversion = \"1\"\n".to_owned(),
            ),
            (
                "C-FORM-2",
                Set::Lint,
                "crates/atomos-ci/src/main.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n#![forbid(unsafe_code)]\n//! A program.\n\n\
                 fn main() {}\n"
                    .to_owned(),
                "// SPDX-License-Identifier: Apache-2.0\n\n//! A program.\n\n#![forbid(unsafe_code)]\n\n\
                 fn main() {}\n"
                    .to_owned(),
            ),
            (
                "C-FORM-3",
                Set::Lint,
                plan,
                format!("{PLAN}\n#[derive(Clone, Debug)]\nstruct A;\n"),
                format!("{PLAN}\n#[derive(Debug, Clone)]\nstruct A;\n"),
            ),
            (
                "C-FORM-4",
                Set::Lint,
                plan,
                format!("{PLAN}\nuse crate::a;\nuse std::fmt;\n"),
                format!("{PLAN}\nuse std::fmt;\n\nuse crate::a;\n"),
            ),
            // The deps stage's: the sections, then a table of dependencies.
            (
                "C-MANIFEST-1",
                Set::Deps,
                manifest,
                format!("{HEAD}\n[lints]\nworkspace = true\n\n[dependencies]\n"),
                format!("{HEAD}\n[dependencies]\n\n[lints]\nworkspace = true\n"),
            ),
            (
                "C-MANIFEST-1",
                Set::Deps,
                manifest,
                format!(
                    "{HEAD}\n[dependencies]\nzeta = {{ workspace = true }}\nalpha = {{ workspace = true }}\n"
                ),
                format!(
                    "{HEAD}\n[dependencies]\nalpha = {{ workspace = true }}\nzeta = {{ workspace = true }}\n"
                ),
            ),
        ];
        for (rule, set, path, breaker, fixed) in cases {
            shown_applied_and_passed(rule, set, path, &breaker, &fixed);
        }
    }

    /// The breaker `breaker` of the rule `rule` of `set`, the file at
    /// `path`, shown by the job with the patch to `fixed`; the patch applied
    /// by Git; and the job's rule passing what it wrote, nothing left shown.
    fn shown_applied_and_passed(rule: &str, set: Set, path: &str, breaker: &str, fixed: &str) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        clean(root);
        staged(root, path, breaker);
        let judged = |name: &str| {
            let log = root.join(name);
            let outcome = run(
                root,
                std::fs::File::create(&log).expect("made"),
                set,
                Tier::Feature,
                None,
                None,
            );
            (outcome, std::fs::read_to_string(&log).expect("written"))
        };
        let (outcome, said) = judged("breaker.log");
        assert!(matches!(outcome, Outcome::Failed(_)), "{rule}: {said}");
        assert!(said.contains(&format!("({rule}, ")), "{rule}: {said}");
        let shown: Vec<&str> = said
            .lines()
            .skip_while(|line| !line.starts_with("  FIX   "))
            .take_while(|line| *line != "  FIX   the patch ends here")
            .collect();
        assert_eq!(
            shown.first().copied(),
            Some(
                format!(
                    "  FIX   cargo xtask format {path} writes what these rules ask; the patch it \
                     writes, for git apply in the repository's root:"
                )
                .as_str()
            ),
            "{rule}: {said}"
        );
        let wanted = crate::fix::patch(path, breaker, fixed);
        assert_eq!(shown[1..].join("\n") + "\n", wanted, "{rule}: {said}");
        std::fs::write(root.join("fix.patch"), &wanted).expect("written");
        git(root, &["apply", "--index", "fix.patch"]);
        std::fs::remove_file(root.join("fix.patch")).expect("removed");
        assert_eq!(
            std::fs::read_to_string(root.join(path)).expect("read"),
            fixed,
            "{rule}"
        );
        let (outcome, said) = judged("passer.log");
        // What the fix wrote holds the rule; the test's tree may break it
        // elsewhere, in a file the test did not write.
        assert!(
            !said
                .lines()
                .any(|line| line.contains(&format!("{path}:"))
                    && line.contains(&format!("({rule}, "))),
            "{rule}: {said}"
        );
        assert!(!said.contains("  FIX   "), "{rule}: {said}");
        // The test's tree holds every file the lint stage's other rules
        // read, not the lock and the workspace the deps stage's read.
        assert_eq!(
            outcome == Outcome::Passed,
            set == Set::Lint,
            "{rule}: {said}"
        );
    }

    /// What the rules of errors and tests pass beside the records
    /// ([`RECORDS`]): the lists they hold the tree to, a crate a secret
    /// passes through, a module with its golden cases, and the test kinds'
    /// table, a row for each crate [`linted`] holds.
    const LINTED: &[(&str, &str)] = &[
        (
            "ci/core-paths.tsv",
            "# The core.\n# kind: data\n# columns:\tpath\twhy\ncrates/atomos-ci/src/plan.rs\tthe planner\n",
        ),
        (
            "ci/oracles.tsv",
            "# The oracle groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n",
        ),
        (
            "crates/atomos-secret/Cargo.toml",
            "[package]\nname = \"atomos-secret\"\n",
        ),
        // The specification's book at its least (CONTRIBUTING §7a), which
        // levels every crate the tree holds: the one above and
        // atomos-hardware, below.
        (
            "docs/specification/README.md",
            "# The specification\n\n\
             | Code | Area | Ids | Page | Crates and modules |\n| --- | --- | --- | --- | --- |\n\
             | FIXTURE | the fixture | `REQ-FIXTURE-<n>` | -- | `atomos-secret` |\n\n\
             | Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
             | crates/atomos-hardware/ | minor | Q-1 | the crate of the baseline's guard |\n\
             | crates/atomos-secret/ | minor | Q-1 | a crate a secret passes through |\n",
        ),
        (
            "docs/specification/sources.md",
            "# Sources\n\n| Source | Newest amendment | Status | Yields |\n| --- | --- | --- | --- |\n\
             | Q-1 | - | in force | none: a fixture |\n\n## Cited standards\n\n\
             | Standard | Edition | State | Checked |\n| --- | --- | --- | --- |\n\
             | RFC 9846 | 2026-07 | current | 2026-12-01 |\n",
        ),
        (
            "crates/atomos-modules/src/time.rs",
            "//! The time module.\n\n/// Its id.\npub const ID: ModuleId = ModuleId::new(\"time\");\n",
        ),
        (
            "crates/atomos-modules/tests/golden.rs",
            "#[test]\nfn each_module_writes_its_cases() {\n    let _ = \"time\";\n}\n",
        ),
        ("crates/atomos-modules/tests/golden/time/a.txt", "x\n"),
        (
            "docs/test-kinds.md",
            "| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n\
             | atomos-ci | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-config | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-desktop-kit | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-dyndns | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-engine | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-hardware | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-keyring | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-login | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-modules | no -- a fixture | yes | no -- a fixture | no -- a fixture |\n\
             | atomos-preferences-model | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-program-manifest | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-secret | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-terminal-emulator | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-terminal-text | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-wayland-protocols | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-web-protocol | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
        ), // The places of the rules of single files: the processor's level,
        // its guards and the crate that holds them (C-PROCESSOR-2), the
        // modules' contract, and the manual's one directory the kit's Help
        // and a desktop session both name.
        (
            ".cargo/config.toml",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\
             rustdocflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n",
        ),
        (
            "crates/atomos-hardware/Cargo.toml",
            "[package]\nname = \"atomos-hardware\"\n",
        ),
        (
            "crates/atomos-hardware/src/lib.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n//!\n//! ```\n\
             //! assert_eq!(1 + 1, 2);\n//! ```\n\nmod level;\n",
        ),
        (
            "crates/atomos-hardware/src/level.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! The level.\n\n\
             #[cfg(not(all(target_feature = \"avx\", target_feature = \"avx2\", \
             target_feature = \"bmi1\", target_feature = \"bmi2\", \
             target_feature = \"cmpxchg16b\", target_feature = \"f16c\", \
             target_feature = \"fma\", target_feature = \"lzcnt\", \
             target_feature = \"movbe\", target_feature = \"popcnt\", \
             target_feature = \"sse3\", target_feature = \"sse4.1\", \
             target_feature = \"sse4.2\", target_feature = \"ssse3\", \
             target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n\
             #[cfg(any(target_feature = \"aes\", target_feature = \"pclmulqdq\", \
             target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n\
             fn f() {}\n",
        ),
        (
            "crates/atomos-modules/tests/contract.rs",
            "//! The contract.\n",
        ),
        (
            "crates/atomos-desktop-kit/src/help.rs",
            "//! Help.\n\n/// The manual's directory.\npub const DIRECTORY: &str = \"/usr/share/doc/atomos/html\";\n",
        ),
        (
            "crates/atomos-config/src/schema/desktop.rs",
            "//! The desktop.\n\n/// Where the manual is laid.\npub const MANUAL: &str = \"/usr/share/doc/atomos/html\";\n",
        ),
    ];

    /// A file of a crate's source every lint rule passes: its SPDX line and
    /// its `//!` (\u{a7}5d rule 5) above one function.
    pub(super) const PLAN: &str =
        "// SPDX-License-Identifier: Apache-2.0\n\n//! A plan.\n\nfn f() {}\n";

    /// The preferences' model with the one way of R1.8's words, whose
    /// home the rule reads whole.
    const DEFINITION: &str = "//! The model.\n\n/// The way people differ.\npub enum Way {\n    \
                              /// Each person's.\n    Own,\n}\n\nimpl Way {\n    /// The \
                              way's word.\n    #[must_use]\n    pub const fn word(self) -> \
                              &'static str {\n        match self {\n            Self::Own => \
                              \"own\",\n        }\n    }\n}\n";

    /// The program manifest's baseline of one directive, which the unit
    /// module writes (\u{a7}12, decision 0323).
    const UNITS: &str = "//! The baseline.\n\n/// The directives every unit gets.\npub const BASELINE: \
                         &[(&str, &str)] = &[(\"NoNewPrivileges\", \"yes\")];\n";

    /// What each excepted unit writer writes: a unit's section (\u{a7}12).
    const WRITER: &str = "const UNIT: &str = \"[Unit]\\nDescription=a unit\\n\";\n";

    /// The unit module's page, stating the baseline [`UNITS`] writes.
    const BASELINE: &str = "Every unit gets these:\n\n| Directive | Value | Why |\n| --- | --- | --- \
                            |\n| `NoNewPrivileges` | `yes` | |\n";

    /// What every lint rule passes beside the records ([`RECORDS`]): what
    /// [`LINTED`] and [`DECLARED`] hold, a crate's root and one file of its
    /// source, the protocols' generated code and the browser's seam
    /// protocol with its schema, the programs that write the journal, the
    /// unit module with its page and the unit writers it excepts, an owner
    /// table of the rows C-STATE-1 asks for alone -- each function that
    /// changes persistent state, granted nowhere -- with the entries it
    /// generates, a format table of no rows, a formal model in its form,
    /// which C-MODELS-1 reads, the escape ledger of no entry, and the
    /// threat model of no boundary ([`THREAT_MODEL`]).
    fn linted() -> Vec<(String, String)> {
        let mut owners = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n".to_owned();
        for change in atomos_conformance::state::CHANGES {
            let resolves = if change.starts_with("std::") {
                "everywhere"
            } else {
                "where-depended"
            };
            let _ = writeln!(
                owners,
                "method\t{change}\t-\t{resolves}\tchanges persistent state"
            );
        }
        let (table, unread) = atomos_conformance::owners::read(&owners);
        assert!(unread.is_empty(), "{unread:?}");
        [
            (
                "crates/atomos-ci/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n//!\n//! ```\n\
                 //! assert_eq!(1 + 1, 2);\n//! ```\n\nmod plan;\n"
                    .to_owned(),
            ),
            ("crates/atomos-ci/src/plan.rs", PLAN.to_owned()),
            (
                "crates/atomos-config/src/schema/users.rs",
                "//! Users.\n".to_owned(),
            ),
            (
                "crates/atomos-config/src/coherence/users.rs",
                "//! Users.\n".to_owned(),
            ),
            (
                "crates/atomos-wayland-protocols/src/generated/mod.rs",
                "//! Generated.\n".to_owned(),
            ),
            // R1.8's words have one home, which the rule reads whole.
            (
                "crates/atomos-preferences-model/src/definition.rs",
                DEFINITION.to_owned(),
            ),
            (
                "crates/atomos-program-manifest/src/baseline.rs",
                UNITS.to_owned(),
            ),
            ("docs/modules/systemd-unit.md", BASELINE.to_owned()),
            (
                "crates/atomos-config/src/expectations/unit_files.rs",
                format!("//! The expectations.\n\n{WRITER}"),
            ),
            (
                "crates/atomos-engine/src/deliver.rs",
                format!("//! The delivery.\n\n{WRITER}"),
            ),
            (
                "crates/atomos-ci/src/job_units.rs",
                format!("//! The scheduled jobs' units.\n\n{WRITER}"),
            ),
            (
                atomos_conformance::owners::TABLE,
                owners,
            ),
            (
                atomos_conformance::technologies::TABLE,
                "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t[standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t[unreached:]\twhy\n"
                    .to_owned(),
            ),
            (
                "models/link/m.pv",
                "(* SPDX-License-Identifier: Apache-2.0 *)\n(* query accepting: reached *)\n\
                 query event(Accepted).\nprocess 0\n"
                    .to_owned(),
            ),
            (
                atomos_conformance::owners::CLIPPY,
                atomos_conformance::owners::clippy_entries(&table),
            ),
            (
                atomos_conformance::owners::DENY,
                atomos_conformance::owners::deny_entries(&table),
            ),
            (atomos_conformance::escapes::LEDGER, ledger()),
            ("docs/threat-model.md", THREAT_MODEL.to_owned()),
        ]
        .into_iter()
        .map(|(path, text)| (path.to_owned(), text))
        .chain(["dyndns", "keyring", "login"].map(|program| {
            let said = "//! Saying.\n".to_owned();
            (format!("crates/atomos-{program}/src/say.rs"), said)
        }))
        .chain(
            LINTED
                .iter()
                .chain(&DECLARED)
                .map(|(path, text)| ((*path).to_owned(), (*text).to_owned())),
        )
        .chain(character_database())
        .chain(
            atomos_conformance::generated_protocols::PROTOCOL
                .map(|(path, text)| (path.to_owned(), text.to_owned())),
        )
        .chain(terminal_tables())
        .collect()
    }

    /// The product's threat model at its least (C-THREATS-1): its review's
    /// dates, one asset, and an index of no record.
    const THREAT_MODEL: &str = "# The threat model\n\n**Reviewed:** 2026-12-31 \u{b7} **Next \
                                review:** 2027-12-31\n\n| Asset | Where it lives | Level | What \
                                its loss costs |\n| --- | --- | --- | --- |\n| the vault | the \
                                ESP | critical | every secret |\n\n| Record | What it models | \
                                Boundaries |\n| --- | --- | --- |\n";

    /// The escape ledger of no entry: the words of a fault as the passer of
    /// C-ESCAPES-1 writes them, and the table of the entries with its
    /// header alone.
    fn ledger() -> String {
        let words = atomos_conformance::RULES
            .iter()
            .filter(|rule| rule.id == "C-ESCAPES-1")
            .flat_map(|rule| rule.passers)
            .flat_map(|case| case.files)
            .find(|(path, _)| *path == atomos_conformance::escapes::LEDGER)
            .map_or("", |(_, text)| text);
        let columns = atomos_conformance::escapes::ENTRIES;
        format!(
            "{words}\n| {} |\n|{}\n",
            columns.join(" | "),
            " --- |".repeat(columns.len())
        )
    }

    /// An `rgb.txt` of one colour and the table of names it makes: what the
    /// rule of the terminal emulator's tables (C-TERMINAL-1) reads; its
    /// other tables, of no file in the tree, it leaves.
    fn terminal_tables() -> Vec<(String, String)> {
        use atomos_conformance::terminal_tables::{NAMES, RGB, colour_names};
        let rgb = "255 250 250\t\tsnow\n";
        let names = colour_names(rgb).expect("a table of names");
        vec![(RGB.to_owned(), rgb.to_owned()), (NAMES.to_owned(), names)]
    }

    /// A character database of no line, and the width table it makes:
    /// what the rule of \u{a7}6b reads.
    fn character_database() -> Vec<(String, String)> {
        let database = atomos_conformance::character_database::FILES.map(|file| {
            if file == "emoji-data.txt" {
                "# emoji-data.txt\n# Version: 18.0\n".to_owned()
            } else {
                format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
            }
        });
        // Under the workspace's licence: the tree's table is in no member.
        let table = atomos_conformance::character_database::generated_under(
            database.each_ref().map(String::as_str),
            "Apache-2.0",
        )
        .expect("a table");
        atomos_conformance::character_database::FILES
            .iter()
            .zip(database.clone())
            .map(|(file, text)| {
                (
                    format!(
                        "{}{file}",
                        atomos_conformance::character_database::DIRECTORY
                    ),
                    text,
                )
            })
            .chain([(
                atomos_conformance::character_database::TABLE.to_owned(),
                table,
            )])
            .collect()
    }

    /// The lists the lint rules read beside the records, each declared and
    /// of no row but the one a breaker lays (\u{a7}10), and the fuzz
    /// targets' project of no target, holding the baseline's guard.
    const DECLARED: [(&str, &str); 13] = [
        // The fuzz targets' project, of no target, which links the crate of
        // the baseline's guard (C-PROCESSOR-2), the debts of the checksummed
        // formats' rule and of the libraries' examples, and the outermost
        // readers of no row.
        (
            "fuzz/Cargo.toml",
            "[package]\nname = \"atomos-fuzz\"\n\n[workspace]\n\n[dependencies]\n\
             atomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
        ),
        (
            "ci/fuzz-checksums.tsv",
            "# kind: exceptions\n# columns:\ttarget\twhy\n",
        ),
        (
            "ci/outermost-readers.tsv",
            "# kind: data\n# columns:\treader\traw\tbeside\twhy\n",
        ),
        (
            "ci/datagram-answers.tsv",
            "# kind: data\n# columns:\tbound\tfactor\twhy\n",
        ),
        (
            "ci/root-examples.tsv",
            "# kind: exceptions\n# columns:\tcrate\twhy\n",
        ),
        (
            "ci/macros.tsv",
            "# kind: data\n# columns:\tpath\tmacros\twhy\n",
        ),
        (
            "ci/long-files.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n",
        ),
        (
            "ci/temporary-code.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n",
        ),
        (
            "ci/own-binaries.tsv",
            "# kind: data\n# columns:\tpath\twhy\n",
        ),
        (
            "ci/foreign-words.tsv",
            "# kind: data\n# columns:\twords\twhy\nErr\tstd's Result::Err\n",
        ),
        (
            "ci/parser-names.tsv",
            "# kind: data\n# columns:\tpath\twhy\n",
        ),
        (
            "ci/cross-block-modules.tsv",
            "# kind: data\n# columns:\tpath\twhy\n\
             crates/atomos-config/src/expectations/unit_files.rs\tthe unit files a breaker lays\n",
        ),
        (
            "ci/text-readers.tsv",
            "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n",
        ),
    ];

    /// A tree every docs rule passes, its one module page in scope last
    /// checked on 2026-01-01.
    const DOCUMENTS: &[(&str, &str)] = &[
        (
            "crates/atomos-config/src/warnings/security.rs",
            "entries! {\n    S;\n    A = \"a\", S, H, C, None, \"t\";\n}\n\nfn f() {\n    A;\n}\n",
        ),
        ("docs/warnings/README.md", "- [a](a.md)\n"),
        ("docs/warnings/a.md", "# a\n"),
        (
            "docs/api/standard.md",
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n\
             | API-001 | MUST | A rule. | RFC 9110 | review |\n",
        ),
        (
            "docs/database/design.md",
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n\
             | DDS-001 | MUST | A rule. | A source | review |\n",
        ),
        (
            "docs/database/access.md",
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n\
             | DAS-001 | MUST | A rule. | A source | test |\n",
        ),
        ("docs/database/review.md", "Holds DDS-001 and DAS-001.\n"),
        (
            "crates/atomos-modules/src/kiosk.rs",
            "pub const ID: ModuleId = ModuleId::new(\"kiosk\");\n",
        ),
        (
            "docs/modules/README.md",
            "| [kiosk](kiosk.md#summary) | k |\n",
        ),
        (
            "docs/modules/kiosk.md",
            "# kiosk\n\n## Summary\n\n## Parameters\n\n## Prerequisites\n\n\
             ## Declared ports\n\n## Hardening\n\n## Tests\n\n## Pitfalls\n\n## Example\n\n\
             ## See also\n\n## Cut to atomos\n\nRead [the guide](https://example.org/guide), \
             measured in [0001](../measurements/0001-kiosk.md).\n\n**Checked:** 2026-01-01\n",
        ),
        ("docs/measurements/0001-kiosk.md", "# 0001\n"),
        // The maintainers' part: its index and a runbook of the eleven
        // sections (C-DOCS-3, decision 0412).
        (
            "docs/upkeep/README.md",
            "# Upkeep\n\n[The sources](sources.md)\n",
        ),
        (
            "docs/upkeep/sources.md",
            "# Sources\n\n## Trigger\n\n## Roles\n\n## Before\n\n## Steps\n\n\
             ## Checks after\n\n## Automatic or a person's\n\n## Undo\n\n\
             ## Records written\n\n## Signs of failure\n\n## Deadlines\n\n## Examples\n",
        ),
        // The register of technology choices, a choice of every layer
        // (C-TECHNOLOGY-1), and the records it reads.
        (
            "docs/planning/performance.md",
            "# Performance\n\n## Technology choices\n\n\
             | Layer | Choice | Chosen by | Alternatives compared | Open gap, carried by | \
             Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
             | Kernel interfaces | epoll | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Storage and compression | squashfs | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | TLS and HTTP | TLS 1.3 | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Network | nftables | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Journal and logs | journald | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Image format and updates | slots | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Start of the machine | a UKI | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Build | rust-lld | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Test | the runner | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Databases | PostgreSQL | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Rendering | GLES | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Input | libinput | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Codecs | dav1d | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Power | its service | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n",
        ),
        (
            "docs/planning/roadmap/README.md",
            "# Roadmap\n\n[M0](M0.md), [dropped or changed](dropped-or-changed.md)\n",
        ),
        ("docs/planning/roadmap/M0.md", "# M0 -- A\n"),
        (
            "docs/planning/roadmap/dropped-or-changed.md",
            "# Dropped or changed\n",
        ),
        ("docs/QUESTIONS.md", "# Questions\n"),
        // The brain's entry, every page reached from it (C-DOCS-1), and the
        // manual's.
        (
            "docs/README.md",
            "# The brain\n\n[The warnings](warnings/README.md), [a](warnings/a.md), \
             [the API](api/standard.md), [the design](database/design.md), \
             [the access](database/access.md), [the review](database/review.md), \
             [the modules](modules/README.md), [the performance](planning/performance.md), \
             [the roadmap](planning/roadmap/README.md), [the questions](QUESTIONS.md), \
             [the upkeep](upkeep/README.md)\n",
        ),
        ("manual/src/SUMMARY.md", "# Summary\n"),
    ];

    /// Verifies: REQ-CI-25. Technique: boundary of the day of the run --
    /// the day a module's page was last checked, and long past its half a
    /// year. Oracle: decision 0412 point 3 -- a page due to be checked again
    /// is the upstream watch's date item, never a skip or a finding of the
    /// docs stage, whose verdict on the same index is the same on any day.
    #[test]
    fn the_docs_stage_s_verdict_does_not_move_with_the_calendar() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        for (path, text) in DOCUMENTS {
            staged(root, path, text);
        }
        for day in ["2026-01-01", "2099-12-31"] {
            let day = Day::written(day).expect("a day");
            let (lines, outcome) = judged(root, Set::Docs, Tier::Feature, None, day);
            assert_eq!(outcome, Outcome::Passed, "{lines:?}");
            assert!(!lines.iter().any(|line| line.contains("SKIP")), "{lines:?}");
        }
    }

    /// Error guessing: what Git cannot give -- no repository, an index
    /// garbled, a base whose tree is gone -- each said, never a pass.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_change_that_cannot_be_read_says_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let refused = |named: Option<&str>| match changed_from(root, named) {
            Ok(change) => panic!("read: {change:?}"),
            Err(error @ (super::Unread::BaseTree { .. } | super::Unread::Index(_))) => {
                assert_eq!(
                    error.remedy(),
                    "make the repository readable (git status says why) and run the stage again"
                );
                atomos_error::said(&error)
            }
            Err(error) => atomos_error::said(&error),
        };
        assert!(
            refused(None).starts_with(
                "the change has no base to compare with: Git could not say where the change \
                 begins: "
            ),
            "no repository"
        );
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "one",
            ],
        );
        let asked = |revision: &str| {
            let said = atomos_testkit::run::Run::new("git")
                .args(["rev-parse", revision])
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("asked");
            String::from_utf8_lossy(&said.stdout).trim().to_owned()
        };
        let (head, tree) = (asked("HEAD"), asked("HEAD^{tree}"));
        std::fs::write(root.join(".git/index"), "garbled").expect("written");
        assert!(
            refused(Some("HEAD")).starts_with("the index could not be read: "),
            "a garbled index"
        );
        std::fs::remove_file(root.join(format!(".git/objects/{}/{}", &tree[..2], &tree[2..])))
            .expect("removed");
        assert!(
            refused(Some("HEAD")).starts_with(&format!("the base {head} could not be read: ")),
            "a tree gone"
        );
    }

    /// Verifies: C-LISTS-2, REQ-CI-654. Technique: equivalence
    /// partitioning over every way a change cannot be read. Oracle:
    /// specification -- each says what to do: the base's own remedy, a
    /// history fetched, or the repository made readable.
    #[test]
    fn every_unread_change_says_what_to_do() {
        let git_said = || crate::repository::Error::Refused {
            asked: "git".to_owned(),
            said: "fatal".to_owned(),
        };
        let readable = "make the repository readable (git status says why) and run the stage again";
        for (unread, remedy) in [
            (
                super::Unread::Baseless(crate::base::Baseless::Undeveloped),
                crate::base::Baseless::Undeveloped.remedy(),
            ),
            (
                super::Unread::Missing("c".to_owned()),
                "fetch the history (git fetch --unshallow) and run the stage again".to_owned(),
            ),
            (super::Unread::Commits(git_said()), readable.to_owned()),
            (
                super::Unread::BaseTree {
                    base: "c".to_owned(),
                    source: git_said(),
                },
                readable.to_owned(),
            ),
            (
                super::Unread::Step {
                    commit: "c".to_owned(),
                    source: git_said(),
                },
                readable.to_owned(),
            ),
            (super::Unread::Index(git_said()), readable.to_owned()),
            (
                super::Unread::Touched {
                    base: "c".to_owned(),
                    source: git_said(),
                },
                readable.to_owned(),
            ),
        ] {
            assert_eq!(unread.remedy(), remedy, "{unread:?}");
        }
    }

    /// The change of the repository at `root` against the base Git's
    /// history says, worked out as a run works it out.
    fn changed_by_history(
        root: &Path,
    ) -> Result<(crate::base::Base, atomos_conformance::History), super::Unread> {
        changed_from(root, None)
    }

    /// The change of the repository at `root` against the base `named`,
    /// or where none is, the one Git's history says, worked out as a run
    /// works it out ([`crate::base::resolved`]).
    fn changed_from(
        root: &Path,
        named: Option<&str>,
    ) -> Result<(crate::base::Base, atomos_conformance::History), super::Unread> {
        let base = crate::base::resolved(root, named)?;
        changed(root, base, day())
    }

    /// The object `revision` names in the repository at `root`, in full.
    pub(super) fn revision(root: &Path, revision: &str) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args(["rev-parse", revision])
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// State transition over the history: nothing before is the empty tree
    /// in a repository with no commit yet and after develop's first, and
    /// no base in a shallow clone, whose HEAD records a parent it does not
    /// hold; a replacement grafting HEAD onto nothing changes neither, the
    /// history read as written. The oracle is the base's rule of
    /// CONTRIBUTING \u{a7}10 and gap 8 of the noshellrule review.
    /// Verifies: C-LISTS-2, REQ-CI-654
    #[test]
    fn nothing_before_is_the_history_s_start_alone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
            git(
                root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    message,
                ],
            );
        };
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        let base_of =
            |root: &Path| changed_by_history(root).map(|(_, history)| history.base.tree.len());
        assert_eq!(base_of(root).expect("no commit yet"), 0);
        commit("one");
        assert_eq!(base_of(root).expect("the first commit"), 0);
        staged(root, "ci/b.tsv", LIST);
        commit("two");
        assert_eq!(base_of(root).expect("the last commit's parent"), 1);
        let cloned = tempfile::tempdir().expect("a directory of the test's own");
        git(
            cloned.path(),
            &[
                "clone",
                "-q",
                "--depth",
                "1",
                &format!("file://{}", root.display()),
                "shallow",
            ],
        );
        let shallow = cloned.path().join("shallow");
        match changed_by_history(&shallow) {
            Err(error @ super::Unread::Baseless(_)) => {
                let said = atomos_error::said(&error);
                assert!(said.contains("a shallow clone"), "{said}");
            }
            other => panic!("a shallow clone's base read as {other:?}"),
        }
        git(root, &["replace", "--graft", "HEAD"]);
        assert_eq!(base_of(root).expect("the parent as written"), 1);
    }

    /// The known reds' list of landed rows of `one`, a commit: tests of
    /// atomos-files' `window` -- by the run `run-1`, by a log, by a path, and
    /// one of a commit the repository does not hold -- and jobs: of
    /// atomos-files, of the whole workspace, and of atomos-other.
    fn landed_list(one: &str) -> String {
        let elsewhere = "0123456789abcdef0123456789abcdef01234567";
        let landed = |named: &str, commit: &str, run: &str| {
            format!(
                "{named}\tsrc/w.rs:1: x\tkind: landed\tcaptured: {commit} {run}\towner: o\t\
                 entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
            )
        };
        let test = |name: &str| format!("atomos-files/test/window/{name}");
        [
            "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t\
             [measures:]\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n"
                .to_owned(),
            landed(&test("a_window_opens"), one, "run-1"),
            landed(&test("a_window_shuts"), one, "e.log"),
            landed(&test("a_window_hides"), one, "kept/run-1"),
            landed(&test("a_window_waits"), elsewhere, "run-1"),
            landed("affected/legacy/atomos-files", one, "run-1"),
            landed("coverage/measured", one, "run-1")
                .replace("kind: landed\t", "kind: landed\tmeasures: README.md\t"),
            landed("affected/legacy/atomos-other", one, "run-1"),
        ]
        .concat()
    }

    /// Verifies: REQ-CI-6175, REQ-CI-6231. Technique: decision table over a
    /// landed row of a commit of the base's history -- its run's evidence
    /// not there, there and showing the test red on that commit's tree,
    /// there but of another tree, naming another test failed, named by a
    /// path, or tracked by the repository -- beside a row whose commit the
    /// repository does not hold; and a row keyed by a job, its job failed,
    /// cancelled, or not among the run's; and a job's of the whole workspace
    /// measuring `README.md`, a file of the index no rule reads, or a typo.
    /// Oracle: decision 0438 as the coordinator ruled it on 2026-12-29 and
    /// 2026-12-30: a landed red of security stands as the base's where its
    /// commit is in the base's history and that commit's own run shows the
    /// red, a row's word alone showing nothing; so the driver hands the
    /// rules the rows Git and the run's evidence read here both show, and
    /// no other, and never evidence the change could bring in its tree.
    #[test]
    fn a_landed_row_is_the_base_s_by_its_commit_and_its_own_run_s_evidence() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
            git(
                root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    message,
                ],
            );
        };
        git(root, &["init", "-q", "-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        staged(root, "README.md", "atomos\n");
        commit("one");
        let one = revision(root, "HEAD");
        staged(root, "ci/b.tsv", LIST);
        commit("two");
        let two = revision(root, "HEAD");
        staged(
            root,
            atomos_conformance::quarantine::LIST,
            &landed_list(&one),
        );
        // No run's evidence where the driver reads runs: the rows' word
        // alone shows nothing.
        let (_, history) = changed_from(root, Some(&two)).expect("the change read");
        assert_eq!(history.based, BTreeSet::new());
        assert_eq!(unplaced(&history, "README.md"), 0);
        let typo = landed_list(&one).replace("measures: README.md", "measures: READMe.md");
        staged(root, atomos_conformance::quarantine::LIST, &typo);
        let (_, typed) = changed_from(root, Some(&two)).expect("the change read");
        assert_eq!(unplaced(&typed, "READMe.md"), 1);
        let last = history.last().clone();
        let kept_ended = |runs: &Path, tree: &str, failed: &[&str], outcome: &str| {
            a_run_kept(
                runs,
                &revision(root, &format!("{tree}^{{tree}}")),
                failed,
                outcome,
            );
        };
        let kept =
            |runs: &Path, tree: &str, failed: &[&str]| kept_ended(runs, tree, failed, "failed");
        let apart = tempfile::tempdir().expect("a directory of the test's own");
        let runs = apart.path();
        let of_the_base = |runs: &Path| super::of_the_base(root, &last, &two, runs);
        kept(
            runs,
            &one,
            &["a_window_opens", "a_window_hides", "a_window_waits"],
        );
        // The job's row by its job's failure in the run; the row of a job
        // the run did not run shows nothing.
        let job = ("affected/legacy/atomos-files".to_owned(), one.clone());
        assert_eq!(
            of_the_base(runs),
            BTreeSet::from([
                (
                    "atomos-files/test/window/a_window_opens".to_owned(),
                    one.clone()
                ),
                job.clone()
            ])
        );
        kept_ended(runs, &one, &["a_window_opens"], "overran");
        assert!(of_the_base(runs).contains(&job));
        // A job's row of another crate, by a failure of atomos-files' alone:
        // nothing; by a failure naming no program: its job's.
        let other = ("affected/legacy/atomos-other".to_owned(), one.clone());
        assert!(!of_the_base(runs).contains(&other));
        kept(runs, &one, &[]);
        assert!(of_the_base(runs).contains(&other));
        assert!(of_the_base(runs).contains(&job));
        // A job the driver ended shows nothing of its own red.
        kept_ended(runs, &one, &["a_window_opens"], "cancelled");
        assert!(!of_the_base(runs).contains(&job));
        // A run of another tree, or one naming another test failed, shows
        // nothing of the row.
        kept(runs, &two, &["a_window_opens"]);
        assert_eq!(of_the_base(runs), BTreeSet::new());
        kept(runs, &one, &["a_window_shuts"]);
        assert_eq!(of_the_base(runs), BTreeSet::from([job.clone()]));
        // Evidence the repository tracks -- a change could bring it in its
        // own tree -- shows nothing.
        let inside = root.join("target/ci");
        kept(&inside, &one, &["a_window_opens"]);
        assert_eq!(
            of_the_base(&inside),
            BTreeSet::from([
                (
                    "atomos-files/test/window/a_window_opens".to_owned(),
                    one.clone()
                ),
                job
            ])
        );
        git(root, &["add", "-f", "target/ci/run-1/events.jsonl"]);
        assert_eq!(of_the_base(&inside), BTreeSet::new());
    }

    /// How often C-QUARANTINE-1 refuses `place`, a whole-workspace job's, as
    /// no path of `history`'s index (pastdaystop's second review, 1 (b)).
    fn unplaced(history: &atomos_conformance::History, place: &str) -> usize {
        assert_eq!(history.last().file("README.md"), None);
        let said = format!("measures {place}, which the tree holds neither");
        let found = atomos_conformance::check_history(CHANGE_RULES, history).findings;
        found
            .iter()
            .filter(|it| it.to_string().contains(&said))
            .count()
    }

    /// The run `run-1` beneath `runs`, written as the driver writes one:
    /// opened and closed on the tree Git names `tree`, its one job ended as
    /// `outcome` says, its verdict naming the tests `failed` of
    /// atomos-files' `window` failed.
    fn a_run_kept(runs: &Path, tree: &str, failed: &[&str], outcome: &str) {
        let run = runs.join("run-1");
        std::fs::create_dir_all(&run).expect("made");
        let opening = crate::evidence::Opening {
            tree: tree.to_owned(),
            tier: "feature".to_owned(),
            whole: true,
            part: None,
            of: None,
            revision: None,
            machine: crate::machine::Machine {
                cores: 64,
                memory: 256 * crate::plan::GIB,
                key: "build3".to_owned(),
            },
            strict: false,
            jobs: vec!["affected/legacy".to_owned()],
            planned: vec!["affected/legacy".to_owned()],
            arguments: Vec::new(),
            inputs: std::collections::BTreeMap::new(),
            base: None,
        };
        let events = [
            opening.line().expect("a line"),
            r#"{"event":"started","job":"affected/legacy"}"#.to_owned(),
            format!(r#"{{"event":"ended","job":"affected/legacy","outcome":"{outcome}"}}"#),
            crate::evidence::Closing::Tree(tree.to_owned())
                .line()
                .expect("a line"),
            crate::evidence::exited_line(1).expect("a line"),
        ];
        std::fs::write(run.join("events.jsonl"), events.join("\n") + "\n").expect("written");
        let judgement = crate::verdict::program::Judgement {
            found: true,
            quarantined: None,
            failed: failed
                .iter()
                .map(|test| crate::verdict::program::Failed {
                    krate: Some("atomos-files".to_owned()),
                    program: "window".to_owned(),
                    test: Some((*test).to_owned()),
                    unrepeated: None,
                })
                .collect(),
            foreign: Vec::new(),
            not_started: Vec::new(),
        };
        std::fs::write(
            run.join("affected-legacy.verdict.json"),
            atomos_json::to_string(&judgement).expect("a verdict"),
        )
        .expect("written");
    }

    /// A repository at `root` on develop, whose one commit breaks a rule
    /// of a file's reach -- a derive out of std's order (\u{a7}5d rule 24)
    /// in `plan.rs` -- with every other rule passing, and a change staged
    /// that touches the crate's root alone and keeps it clean.
    pub(super) fn a_base_breaking_a_file_the_change_leaves_alone(root: &Path) {
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        for (path, text) in records() {
            staged(root, path, &text);
        }
        staged(root, "ci/oracles/packages.lock", "# The lock.\n");
        staged(root, "ci/oracles/packages", "# The packages.\n");
        // The table of budgets, a list of them, which C-BUDGETS-1 reads.
        staged(root, "ci/budgets.tsv", BUDGETS);
        // The bench's pinned base, which C-BENCH-2 reads: none pinned.
        staged(
            root,
            "ci/bench-base.tsv",
            "# kind: data\n# columns:\tbase\twhy\tdecision\n",
        );
        for (path, text) in linted() {
            staged(root, &path, &text);
        }
        // The registry of generated files, which C-GENERATED-1 reads.
        staged(root, "ci/generated.tsv", GENERATED);
        // The accuracy statement's list, which its rule reads: it holds no crate.
        staged(
            root,
            "ci/accuracy.tsv",
            "# No crate held.\n# kind: data\n# columns:\tcrate\ttypes\twhy\n",
        );
        // A derive out of std's order (\u{a7}5d rule 24) at the base.
        staged(
            root,
            "crates/atomos-ci/src/plan.rs",
            &format!("{PLAN}\n/// A plan.\n#[derive(Clone, Debug)]\npub struct Plan;\n"),
        );
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "base",
            ],
        );
        // The change touches the crate's root alone, and keeps it clean: its
        // documentation runs an example (C-EXAMPLES-1).
        staged(
            root,
            "crates/atomos-ci/src/lib.rs",
            "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate, changed.\n//!\n//! ```\n\
             //! assert_eq!(1 + 1, 2);\n//! ```\n\nmod plan;\n",
        );
    }

    /// Verifies: REQ-CI-42 (roadmap M0.213, step 4; the review of oneparse,
    /// finding 2). Technique: fault injection -- a base worked out otherwise
    /// than Git's history now says, as when develop moves during a run.
    /// Oracle: the rules of a file's reach, the rules over the change and
    /// stage 1's bound read against the one base the run worked out, asked
    /// for once.
    #[test]
    fn a_run_reads_the_change_against_one_base() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        a_base_breaking_a_file_the_change_leaves_alone(root);
        // One base a run, worked out once: the rules of a file's reach, the
        // rules over the change and stage 1's bound all read against the
        // one the run worked out, where Git's history would now say another
        // (`HEAD`; the review of oneparse, finding 2).
        let head = revision(root, "HEAD");
        let asked = std::cell::Cell::new(0);
        let based = || {
            asked.set(asked.get() + 1);
            crate::base::resolved(root, Some("HEAD~0"))
        };
        let (said, outcome) =
            super::judged_against(root, Set::Lint, Tier::Commit, based, day(), None);
        assert_eq!(outcome, Outcome::Passed, "{said:?}");
        assert_eq!(asked.get(), 1);
        let against: Vec<&String> = said.iter().filter(|line| line.contains(&head)).collect();
        assert_eq!(against.len(), 2, "{said:?}");
        // The rules of a file's reach against it, and the rules over the
        // change commit by commit from it, said as the base it was named.
        assert!(
            against
                .iter()
                .all(|line| line.contains(&format!("against {head}, and "))
                    || line.ends_with(&format!(
                        "; the base: {head}, HEAD~0 as ATOMOS_AFFECTED_BASE names it"
                    ))),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-42 (roadmap M0.213, step 4). Technique: equivalence
    /// partitioning by tier, over one change against a base that breaks a
    /// rule of a file's reach in a file the change leaves alone. Oracle:
    /// CONTRIBUTING §10 -- stage 1 reads of such a rule's files only those
    /// the change touched, leaving the others as the base has them; stages
    /// 2 and 3 read every file.
    #[test]
    fn the_commit_tier_reads_the_files_a_change_touched_and_the_others_every_file() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        a_base_breaking_a_file_the_change_leaves_alone(root);
        let (said, outcome) = judged(root, Set::Lint, Tier::Commit, None, day());
        assert_eq!(outcome, Outcome::Passed, "{said:?}");
        let by_file = atomos_conformance::of(Set::Lint)
            .iter()
            .filter(|rule| matches!(rule.reach, atomos_conformance::Reach::File { .. }))
            .count();
        assert!(
            said.iter().any(|line| line.starts_with(&format!(
                "        {by_file} of them, which judge file by file, read 1 of the 1 path(s) \
                 the change touched against {}, and 0 of them every file",
                revision(root, "HEAD")
            ))),
            "{said:?}"
        );
        for tier in [Tier::Feature, Tier::Release] {
            let (said, outcome) = judged(root, Set::Lint, tier, None, day());
            assert_eq!(
                outcome,
                Outcome::Failed("1 finding(s) of the repository's rules".to_owned()),
                "{said:?}"
            );
            assert!(
                said[0].starts_with("  FAIL  crates/atomos-ci/src/plan.rs:8:"),
                "{said:?}"
            );
        }
        // Nothing before -- no commit yet: every file is read.
        let fresh = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(fresh.path(), &["-b", "develop"]);
        let unborn = crate::base::resolved(fresh.path(), None).expect("nothing before");
        assert_eq!(touched(fresh.path(), &unborn).expect("asked"), None);
        let named = crate::base::resolved(root, Some("HEAD")).expect("a base");
        assert!(touched(root, &named).expect("asked").is_some());
        // A base whose tree is gone: what the index touched against it
        // cannot be said, and the run fails saying why.
        let said = atomos_testkit::run::Run::new("git")
            .args(["rev-parse", "HEAD^{tree}"])
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        let tree = String::from_utf8_lossy(&said.stdout).trim().to_owned();
        std::fs::remove_file(root.join(format!(".git/objects/{}/{}", &tree[..2], &tree[2..])))
            .expect("removed");
        let (said, outcome) = judged(root, Set::Unsafe, Tier::Commit, Some("HEAD"), day());
        let unread = format!(
            "what the index touched against the base {} could not be read",
            revision(root, "HEAD")
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with(&unread)),
            "{said:?} {outcome:?}"
        );
        // At a tier that reads every file, the rules over a change still
        // read the base: its tree gone, the change cannot be read, and the
        // run fails saying which base, never judging without it.
        let (said, outcome) = judged(root, Set::Lint, Tier::Feature, Some("HEAD"), day());
        let unread = format!("the base {} could not be read", revision(root, "HEAD"));
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with(&unread)),
            "{said:?} {outcome:?}"
        );
    }

    /// Verifies: REQ-CI-42 (roadmap M0.213, step 4; the review of oneparse,
    /// finding 6). Technique: equivalence partitioning of what a change
    /// touched, for the unsafe set, whose one rule of a file's reach judges
    /// Rust by `ci/gtk-macros.tsv`: a Rust file it judges, its list, a page
    /// it does not read; and a rule whose list is also a file it judges.
    /// Oracle: [`atomos_conformance::Rule::reads_of_a_change`] and
    /// [`atomos_conformance::Rule::judges_every_file_by`] -- the line counts
    /// the paths read, not every path touched, and each rule a touched list
    /// makes read every file, whether or not it judges the list too.
    #[test]
    fn the_read_of_a_change_counts_the_paths_its_rules_read() {
        // A list the rule judges every file by, and one by one too (as the
        // data places' rule its own): touched, the rule reads every file.
        const LISTED: Rule = Rule {
            id: "C-OURS-1",
            paragraph: "\u{a7}0",
            holds: "every file of crates/ is listed",
            class: Class::Positive,
            set: Set::Lint,
            reach: Reach::File {
                kinds: &[],
                context: &["ci/list.tsv"],
            },
            places: &["crates/", "ci/list.tsv"],
            reads: Reads::Text,
            check: |_| Vec::new(),
            breakers: &[],
            passers: &[],
        };
        let touched = ["crates/atomos-a/src/a.rs", "ci/gtk-macros.tsv", "docs/a.md"]
            .map(str::to_owned)
            .into();
        assert_eq!(
            super::read_of_the_change(&atomos_conformance::of(Set::Unsafe), "B", &touched),
            "        1 of them, which judge file by file, read 2 of the 3 path(s) the change \
             touched against B, and 1 of them every file, the change having touched what they \
             judge by (roadmap M0.213); stages 2 and 3 read every file"
        );
        let touched = ["crates/atomos-a/src/a.rs", "docs/a.md"]
            .map(str::to_owned)
            .into();
        assert!(
            super::read_of_the_change(&atomos_conformance::of(Set::Unsafe), "B", &touched)
                .contains("read 1 of the 2 path(s) the change touched against B, and 0 of them")
        );
        let touched = ["ci/list.tsv".to_owned()].into();
        assert!(
            super::read_of_the_change(&[LISTED], "B", &touched)
                .contains("read 1 of the 1 path(s) the change touched against B, and 1 of them")
        );
        assert_eq!((LISTED.check)(&atomos_conformance::Tree::new()), Vec::new());
    }

    /// State transition over a branch of commits off develop: the first
    /// adds a breach, the second takes it out again, the third changes no
    /// place the rules read; the rules find the first commit's breach by its
    /// name though the branch's sum grows nothing, read every commit that
    /// changes a place and the index, and say each step from the base. The
    /// oracle is archreview-r47 R47-3 and CONTRIBUTING §10's C-LISTS-2:
    /// every commit is judged against the one before it.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_change_is_judged_commit_by_commit_from_its_base() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
            git(
                root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    message,
                ],
            );
        };
        let head = || revision(root, "HEAD");
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        commit("develop");
        let develop = head();
        git(root, &["checkout", "-q", "-b", "block"]);
        staged(
            root,
            "ci/a.tsv",
            &format!("{LIST}b.rs\tuntil: 2027-01-01\trow: M0.8\twhy\n"),
        );
        commit("grows");
        let grows = head();
        staged(root, "ci/a.tsv", LIST);
        commit("shrinks");
        let shrinks = head();
        staged(root, "elsewhere.txt", "nothing the rules read\n");
        commit("elsewhere");
        let (base, history) = changed_from(root, None).expect("the change read");
        assert_eq!(base.commit(), Some(develop.as_str()));
        let names: Vec<&str> = history
            .steps
            .iter()
            .map(|step| step.name.as_str())
            .collect();
        assert_eq!(names, [grows.as_str(), shrinks.as_str(), "the index"]);
        assert_eq!(
            history.start.as_ref().map(|start| start.name.clone()),
            Some(format!("{grows}^"))
        );
        let found: Vec<String> = atomos_conformance::check_history(CHANGE_RULES, &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect();
        let by_grows = format!("-- by {grows}, against {grows}^ (C-LISTS-2, \u{a7}10)");
        assert!(
            found.iter().any(|finding| finding
                .starts_with("ci/a.tsv:4:0: b.rs is a breach the list before had not")
                && finding.ends_with(&by_grows)),
            "{found:?}"
        );
        let said = super::described(&base, &history, &["C-0: introduced".to_owned()], day());
        assert_eq!(
            said[..5],
            [
                format!(
                    "        {} rule(s) over the change, commit by commit from its base (1 \
                     file(s)): 3 step(s), each against the tree before it, the first against \
                     {grows}^; the base: {develop}, where HEAD parts from develop",
                    CHANGE_RULES.len()
                ),
                format!("        step {grows}: 1 file(s)"),
                format!("        step {shrinks}: 1 file(s)"),
                "        step the index: 1 file(s)".to_owned(),
                "  NOTE  C-0: introduced".to_owned(),
            ]
        );
        // The history's start: nothing before the first commit.
        let fresh = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(fresh.path(), &["-b", "develop"]);
        staged(fresh.path(), "ci/a.tsv", LIST);
        let (unborn, history) = changed_from(fresh.path(), None).expect("no commit yet");
        assert_eq!(history.start, None);
        let said = super::described(&unborn, &history, &[], day());
        assert!(
            said[0].ends_with(
                ": 1 step(s), each against the tree before it, the first the history's own \
                 start, against nothing; the base: nothing: the repository has no commit yet, \
                 all the index holds is the change"
            ),
            "{said:?}"
        );
    }

    /// Fault injection over the history a change reads: in a shallow
    /// clone, a commit of the change whose parent the clone does not hold
    /// is no step to compare, and the change cannot be read, saying so --
    /// the base named a commit HEAD is built on by its merge's second
    /// parent, the first parents running past where the clone ends. The
    /// oracle is the rule of CONTRIBUTING §10 that a base the rules cannot
    /// read is no pass.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_change_whose_commits_the_clone_does_not_hold_says_so() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("whole");
        std::fs::create_dir(&root).expect("made");
        let commit = |message: &str| {
            git(
                &root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    message,
                ],
            );
        };
        atomos_testkit::repository::made(&root, &["-b", "develop"]);
        staged(&root, "ci/a.tsv", LIST);
        commit("one");
        git(&root, &["checkout", "-q", "-b", "side"]);
        staged(&root, "ci/b.tsv", LIST);
        commit("side");
        git(&root, &["checkout", "-q", "develop"]);
        staged(&root, "ci/c.tsv", LIST);
        commit("two");
        staged(&root, "ci/d.tsv", LIST);
        commit("three");
        git(
            &root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "merge",
                "-q",
                "--no-ff",
                "-m",
                "merged",
                "side",
            ],
        );
        git(
            directory.path(),
            &[
                "clone",
                "-q",
                "--depth",
                "2",
                &format!("file://{}", root.display()),
                "shallow",
            ],
        );
        let shallow = directory.path().join("shallow");
        match changed_from(&shallow, Some("HEAD^2")) {
            Err(error @ super::Unread::Missing(_)) => {
                let said = atomos_error::said(&error);
                assert!(
                    said.ends_with(
                        "^, a commit of the change or the one before its first, is not in the \
                         repository: a shallow clone, or a history that is gone -- fetch the \
                         history"
                    ),
                    "{said}"
                );
            }
            other => panic!("a missing parent read as {other:?}"),
        }
    }

    /// Example over the repository's own history: the commit each rule
    /// over a change names as its introduction holds what the rule
    /// compares, and its parent does not -- so that the introduction's own
    /// step stands, and a hash written wrong fails here, saying which,
    /// before any change is judged by it. The oracle is Git's history.
    /// Verifies: C-LISTS-2
    #[test]
    fn each_introduction_named_is_the_commit_that_brought_its_subject_in() {
        // Git answers from any directory of the checkout, and reads the
        // history whole: `ci/`, beneath the root, is where it is asked.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci");
        for rule in CHANGE_RULES {
            let Some(compared) = rule.compared else {
                continue;
            };
            let present = |revision: &str| {
                let tree = crate::repository::commit(&root, revision, compared.places)
                    .expect("Git read the history")
                    .unwrap_or_else(|| {
                        panic!(
                            "{}: {revision} is no commit of the repository's history",
                            rule.id
                        )
                    });
                (compared.present)(&tree)
            };
            assert_eq!(
                [
                    present(&format!("{}^", compared.introduced)),
                    present(compared.introduced)
                ],
                [false, true],
                "{}: {} is not the commit that brought {} in",
                rule.id,
                compared.introduced,
                compared.subject
            );
        }
    }

    /// Fault injection over the history a change reads: a commit of the
    /// change whose tree cannot be read -- a link where the rules read --
    /// is said as that commit, never as the base. The oracle is the rule of
    /// CONTRIBUTING §10 that a change the rules cannot read is no pass,
    /// and the review of R47-3, that the error names what it could not read.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_commit_of_the_change_that_cannot_be_read_is_said_as_that_commit() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
            git(
                root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    message,
                ],
            );
        };
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        commit("one");
        git(root, &["rm", "-q", "-r", "ci"]);
        staged(root, "elsewhere/a.tsv", LIST);
        std::os::unix::fs::symlink("elsewhere", root.join("ci")).expect("linked");
        git(root, &["add", "ci"]);
        commit("linked");
        let said = atomos_testkit::run::Run::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        let linked = String::from_utf8_lossy(&said.stdout).trim().to_owned();
        match changed_from(root, Some("HEAD~1")) {
            Err(error @ super::Unread::Step { .. }) => {
                let said = atomos_error::said(&error);
                assert!(
                    said.starts_with(&format!(
                        "{linked}, a commit of the change or the one before its first, could not \
                         be read: "
                    )),
                    "{said}"
                );
            }
            other => panic!("an unread commit read as {other:?}"),
        }
    }

    /// A repository at `root` on the branch `develop`, one commit holding
    /// the clean index of the test above, the list `ci/a.tsv` and the
    /// register of technology choices, its one row looked at on `day`: the
    /// commit, in full.
    fn develop(root: &Path) -> String {
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        staged(root, "crates/atomos-ci/src/plan.rs", "fn f() {}\n");
        staged(root, "ci/a.tsv", LIST);
        // The records at their least, which the records' rule (\u{a7}8
        // records) reads, the roadmap holding the row the list names; the
        // lock the catalogue's rule (\u{a7}13) reads and the list it is pinned
        // from (C-ORACLES-1); and what the rules of errors and tests read --
        // as the clean index of the test above holds them.
        for (path, text) in records() {
            staged(root, path, &text);
        }
        staged(root, "docs/planning/roadmap/M0.md", ROADMAP);
        staged(root, "ci/oracles/packages.lock", "# The lock.\n");
        staged(root, "ci/oracles/packages", "# The packages.\n");
        for (path, text) in linted() {
            staged(root, &path, &text);
        }
        staged(root, "ci/budgets.tsv", BUDGETS);
        // The registry of generated files, which C-GENERATED-1 reads.
        staged(root, "ci/generated.tsv", GENERATED);
        // The bench's pinned base, which C-BENCH-2 reads: none pinned.
        staged(
            root,
            "ci/bench-base.tsv",
            "# kind: data\n# columns:\tbase\twhy\tdecision\n",
        );
        // The accuracy statement's list, which its rule reads: it holds no crate.
        staged(
            root,
            "ci/accuracy.tsv",
            "# No crate held.\n# kind: data\n# columns:\tcrate\ttypes\twhy\n",
        );
        // The register of technology choices, looked at on the day of the
        // run (C-TECHNOLOGY-2).
        staged(
            root,
            "docs/planning/performance.md",
            "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
             Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
             | Build | rust-lld | Q-1 | GNU ld | none | 2026-12-22 |\n",
        );
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "develop",
            ],
        );
        revision(root, "HEAD")
    }

    /// The line `said` holds that says the rules over the change and their
    /// base, `base` as the line says it.
    fn against(said: &[String], base: &str) -> bool {
        said.iter().any(|line| {
            line.starts_with(&format!(
                "        {} rule(s) over the change, commit by commit from its base ",
                atomos_conformance::CHANGE_RULES.len()
            )) && line.ends_with(&format!("; the base: {base}"))
        })
    }

    /// The list grown by a debt: the block's change.
    fn grown(root: &Path) {
        staged(
            root,
            "ci/a.tsv",
            &format!("{LIST}b.rs\tuntil: 2027-01-01\trow: M0.8\twhy\n"),
        );
    }

    /// State transition over a change: develop's list, a debt said in its
    /// last days, the list grown on a branch stacked on develop and found
    /// against develop, and a base named that is no commit; the oracle is
    /// CONTRIBUTING §10's rules C-LISTS-1 and C-LISTS-2.
    /// Verifies: C-LISTS-1, C-LISTS-2
    #[test]
    fn a_change_is_judged_against_its_base() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let develop = develop(root);
        let (said, outcome) = judged(root, Set::Lint, Tier::Feature, None, day());
        assert_eq!(outcome, Outcome::Passed, "{said:?}");
        assert!(
            said.iter()
                .any(|line| line.starts_with("        C-LISTS-2, \u{a7}10 (B): ")),
            "{said:?}"
        );
        // Develop as committed: the last commit's change, against its
        // parent -- none, its first -- the base said with what it is.
        let first = "nothing: HEAD is develop's first commit, no tracked file changed, all of \
                     it is the change";
        assert!(against(&said, first), "{said:?}");
        assert!(
            said.contains(
                &"  NOTE  ci/a.tsv:3: a.rs ends on 2027-01-01: its row M0.8 is to end it before"
                    .to_owned()
            ),
            "{said:?}"
        );
        git(root, &["checkout", "-q", "-b", "block"]);
        grown(root);
        let (said, outcome) = judged(root, Set::Lint, Tier::Feature, None, day());
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
        );
        assert!(
            said[0].starts_with("  FAIL  ci/a.tsv:4:0: b.rs is a breach the list before had not"),
            "{said:?}"
        );
        // Against HEAD, develop's commit the block is staged on: the base
        // said with what it is.
        let staged_on =
            format!("{develop}, HEAD: a commit of develop, its tracked files' changes against it");
        assert!(against(&said, &staged_on), "{said:?}");
        let (said, outcome) = judged(root, Set::Lint, Tier::Feature, Some("nowhere"), day());
        let unknown = "the change has no base to compare with: ATOMOS_AFFECTED_BASE names \
                       nowhere, which is no commit of the repository";
        assert_eq!(outcome, Outcome::Failed(unknown.to_owned()), "{said:?}");
        assert_eq!(
            said,
            [
                format!("  FAIL  {unknown}"),
                "        \u{2192} name in ATOMOS_AFFECTED_BASE the commit the change begins at, \
                 one HEAD is built on"
                    .to_owned()
            ]
        );
        let (_, outcome) = judged(root, Set::Lint, Tier::Feature, Some(":(bad)"), day());
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.ends_with("names :(bad), which is no commit of the repository")),
            "{outcome:?}"
        );
    }

    /// State transition over the base: a block's commit on a branch whose
    /// develop is gone, no base named, then develop's commit named; the
    /// oracle is REQ-CI-654 and C-LISTS-2 -- red without a base, saying how
    /// to give one, never the last commit alone, which holds no row of the
    /// block; with one, the block's row found and the base said as the one
    /// compared with.
    /// Verifies: C-LISTS-2, REQ-CI-654
    #[test]
    fn a_change_without_a_base_is_red_and_one_given_finds_the_block_s_row() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let develop = develop(root);
        git(root, &["checkout", "-q", "-b", "block"]);
        grown(root);
        // No develop and no base named: red, saying how to give one --
        // never the last commit alone, which holds no row of the block.
        git(root, &["branch", "-q", "-m", "develop", "elsewhere"]);
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "the block",
            ],
        );
        let (said, outcome) = judged(root, Set::Lint, Tier::Feature, None, day());
        assert_eq!(
            outcome,
            Outcome::Failed(
                "the change has no base to compare with: ATOMOS_AFFECTED_BASE is not set, and \
                 the repository has no branch develop to part from"
                    .to_owned()
            ),
            "{said:?}"
        );
        assert!(
            said[1].contains("git fetch <remote> develop:develop"),
            "{said:?}"
        );
        // The base given: the new debt row found against it, and the base
        // said as the one compared with.
        let (said, outcome) = judged(root, Set::Lint, Tier::Feature, Some(&develop), day());
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned()),
            "{said:?}"
        );
        assert!(
            said[0].starts_with("  FAIL  ci/a.tsv:4:0: b.rs is a breach the list before had not"),
            "{said:?}"
        );
        let given = format!("{develop}, as ATOMOS_AFFECTED_BASE holds it");
        assert!(against(&said, &given), "{said:?}");
    }

    /// Verifies: C-TECHNOLOGY-2. Technique: boundary values of the day of
    /// the run, the 60th and the 61st after the register's one look.
    /// Oracle: specification -- a row no change touches lapses with the
    /// calendar into the upstream watch's date item, never a finding of
    /// C-TECHNOLOGY-2 nor a line of the `lint` stage (archreview-r48,
    /// R48-4); the list's debt, ended by then, is C-LISTS-1's to find.
    #[test]
    fn a_lapsed_row_of_the_register_is_refused_by_no_stage() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        develop(root);
        git(root, &["checkout", "-q", "-b", "block"]);
        // Judged against develop by name: the history of one commit has no
        // base before it, and every row of it would be the change's own.
        let (within, _) = judged(
            root,
            Set::Lint,
            Tier::Commit,
            Some("develop"),
            day().plus(60),
        );
        let (past, _) = judged(
            root,
            Set::Lint,
            Tier::Commit,
            Some("develop"),
            day().plus(61),
        );
        assert!(
            !past.iter().any(|line| line.contains("(C-TECHNOLOGY-2)")
                || line.contains("docs/planning/performance.md")),
            "{past:?}"
        );
        let said = |lines: &[String]| -> Vec<String> {
            lines
                .iter()
                .filter(|line| line.starts_with("  FAIL") || line.starts_with("  NOTE"))
                .cloned()
                .collect()
        };
        assert_eq!(said(&within), said(&past));
    }

    // Requirement: stage 1's bound, the row stage-one of the table of
    // budgets, only ever lowers against the change's base unless the owner
    // grants it (the coordinator's ruling of 2026-12-23 on review finding
    // 1; decision 0279 sections 4 and 5, the table taking the row over).
    // Technique: state transition of a branch off develop -- the bound new,
    // held, lowered, raised -- with boundary values (one second either
    // side), through the base Git's history gives. Oracle: the ruling's
    // "only ever lowers", C-BUDGETS-2's finding read where the lint job
    // reads the rules over a change.
    #[test]
    fn stage_one_s_bound_only_ever_lowers_against_the_change_s_base() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
            git(
                root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-a",
                    "-m",
                    message,
                ],
            );
        };
        let bound = |seconds: &str| {
            staged(
                root,
                "ci/budgets.tsv",
                &format!(
                    "{BUDGETS}stage-one\tprocessor time\tprocessor-seconds\tstage:commit\t\
                     cpu-gate\t<= {seconds}\tspreads\tcrates/a/src/lib.rs::said\t0220\t\
                     STD-BUILD-09\tcrates/a/src/lib.rs::fails\tmeasured\n"
                ),
            );
            let (_, history) = changed_from(root, None).expect("the change read");
            atomos_conformance::check_history(CHANGE_RULES, &history)
                .findings
                .into_iter()
                .filter(|finding| finding.rule == "C-BUDGETS-2")
                .map(|finding| finding.message)
                .collect::<Vec<String>>()
        };
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        staged(
            root,
            "crates/a/src/lib.rs",
            "pub fn said() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fails() {}\n}\n",
        );
        // Develop holds stage 1's bound in the table the table of budgets
        // took it over from: the first row is the base's to come.
        staged(
            root,
            "ci/stage-one.tsv",
            "# kind: data\n# columns:\tbound\tstep\twhy\n240\tM0.213\tmeasured\n",
        );
        commit("a start");
        assert_eq!(bound("240"), Vec::<String>::new());
        commit("the bound");
        git(root, &["checkout", "-q", "-b", "feature"]);
        assert_eq!(bound("239"), Vec::<String>::new());
        assert_eq!(bound("240"), Vec::<String>::new());
        let rose = bound("241");
        assert!(
            matches!(rose.as_slice(), [finding] if finding.starts_with(
                "stage-one: cpu-gate <= 240 processor-seconds by crates/a/src/lib.rs::said at the \
                 base, cpu-gate <= 241 processor-seconds by crates/a/src/lib.rs::said now: \
                 processor time loosens only by the owner's grant"
            )),
            "{rose:?}"
        );
    }
}
