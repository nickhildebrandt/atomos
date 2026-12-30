// SPDX-License-Identifier: Apache-2.0

//! The verdict a landing moves develop by (decision 0424 point 1): whether
//! a set of runs proves a tree for the landing's tier, `cargo xtask
//! landing verify --tree TREE --onto COMMIT RUN...` ([`judged`]).
//!
//! What lands is what was proven. The tree is named as Git names it --
//! `git rev-parse <candidate>^{tree}` -- and every run handed must have
//! opened and closed its events on that very tree
//! ([`crate::evidence::Opening`]), in the feature tier: named stages without
//! `--tier` are the commit tier's, and prove nothing of the feature tier's.
//! The jobs required are the feature tier's own plan ([`crate::plan::plan`],
//! the function `--plan` and its goldens say) for each machine the runs
//! name, as the tree's own driver makes it and every run records it --
//! never a list written by hand, nor the plan of whatever build judges; the
//! runs' ended jobs, put together, must cover it. Each run must have ended
//! every job it planned and exited 0, 2 or 4, unnarrowed: no stage handed
//! arguments, no input that makes a check do less ([`NARROWING`]) -- and
//! have judged its change against the commit the tree lands onto, `<onto>`,
//! or one before it, as the history of the repository it is asked in says;
//! each job passed, or failed by failures its run classified alone, each
//! named; a job two runs ran must be accepted by both or by neither; a
//! check that did not run proves nothing. Where the runs are parts of a stage, they are one
//! division of it, each part once, and their images one build of what they
//! share, each part's record of them whole beside its events (decision
//! 0318; [`crate::partition::parts_judged`]).
//!
//! The exit code: 0 the tree is proven; [`crate::task::CLASSIFIED`] it is
//! proven, every failure classified and named; 1 it is not, each red named
//! -- what is missing among them. A landing moves develop on 0 or 2 alone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;

use atomos_arguments::{Argument, Arity, Command, Example, Invocation, Kind, Operand, Relation};
use atomos_output::Output;
use atomos_quantity_notation::{Memory, Notation, Rounding};

use crate::evidence::{self, Ends, Evidence, Opening, Read, Verdict};
use crate::machine::Machine;
use crate::model::Tier;
use crate::plan;
use crate::task::grammar::{DONE, FAILED, FOUND, ONTO, PARTLY, TREE, USAGE};
use crate::task::{Misread, operands, required};

/// What the verdict exits with: 0 proven, 2 proven with every failure
/// classified, 4 a check did not run, 1 not proven.
static VERDICT_EXITS: &[&atomos_arguments::Exit] = &[&DONE, &FAILED, &PARTLY, &USAGE, &FOUND];

/// `landing verify`: the verdict over the runs named, whether they prove
/// the tree for the landing's tier.
pub static LANDING_VERIFY: Command = Command {
    description: "Says whether the runs whose evidence is named prove the tree for the feature \
                  tier, landing onto the commit --onto names: each run of that tree, unnarrowed, \
                  judged against that commit or one before it, the runs' jobs covering the \
                  tier's plan, every failure classified and named. Asked in the repository \
                  whose history holds the commit.",
    flags: &[&TREE, &ONTO],
    operands: &[Operand::new(
        Argument::new("RUN", Kind::Path).read_as::<String>(),
        Arity::Some,
        "a run's evidence, its directory",
    )],
    relations: &[
        Relation::AtLeastOne(&[&TREE]),
        Relation::AtLeastOne(&[&ONTO]),
    ],
    examples: &[Example {
        line: "cargo xtask landing verify --tree TREE --onto COMMIT target/ci/1797700000-1",
        says: "whether that run proves the tree landing onto the commit",
    }],
    exits: VERDICT_EXITS,
    ..Command::named(
        "verify",
        "Say whether runs prove a tree for the landing's tier",
    )
};

/// The noun `landing`.
pub static LANDING: Command = Command {
    commands: &[&LANDING_VERIFY],
    ..Command::named(
        "landing",
        "A tree moved onto develop, by the runs that prove it",
    )
};

/// The tier a landing is proven by: stage 2, the feature tier (decision
/// 0424 point 2: the queue runs the very tier the lane runs).
pub const TIER: Tier = Tier::Feature;

/// The inputs ([`crate::inputs::INPUTS`]) a value of which makes a check do
/// less than its tier's run: fewer programs, rounds, conditions, cases,
/// seconds or mutants. A run handed one proves nothing of the tree.
pub const NARROWING: &[&str] = &[
    "ATOMOS_FLAKES_PROGRAMS",
    "ATOMOS_FLAKES_ROUNDS",
    "ATOMOS_FLAKES_ROWS",
    "ATOMOS_FUZZ_SECONDS",
    "ATOMOS_PROPTEST_CASES",
];

/// What a landing is: the tree it lands, as Git names it, the commit it
/// lands onto, and whether a commit is that one or one before it, as the
/// repository's history says.
pub struct Landing<'a> {
    /// The tree it lands.
    pub tree: &'a str,
    /// The commit it lands onto, develop's.
    pub onto: &'a str,
    /// Whether a commit, by its object name, is `onto` or one before it.
    pub before: &'a dyn Fn(&str) -> bool,
}

impl std::fmt::Debug for Landing<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Landing")
            .field("tree", &self.tree)
            .field("onto", &self.onto)
            .finish_non_exhaustive()
    }
}

/// The verdict over `runs`, whether they prove the tree `landing` names
/// for the landing's tier ([`Verdict::status`]: 0, 2 or 1):
///
/// - every run opened, closed on the tree it opened on, and ended every job
///   it planned, and exited 0, 2 or 4 ([`evidence::each_judged`]);
/// - every run ran `tree`, in the feature tier, unnarrowed; a whole run's
///   jobs are the tier's plan on its machine;
/// - runs of parts of a stage make one division of it, each part once,
///   and their images one build of what they share, each part's record of
///   them whole beside its events (decision 0318);
/// - the jobs ended by the runs of `tree` in the feature tier cover the
///   tier's plan on every machine they name, as they all record it;
/// - every run judged its change against `landing.onto`, the commit the
///   tree lands onto, or a commit before it -- never against one the
///   landing brings;
/// - a job ended by two runs came out alike: accepted by both -- passed,
///   or failed by classified failures alone -- or by neither;
/// - each job passed, or failed by classified failures alone, each named;
///   a skip is a check that did not run, and a red.
#[must_use]
pub fn judged(runs: &[Evidence], landing: &Landing<'_>) -> Verdict {
    let tree = landing.tree;
    let mut verdict = Verdict::default();
    let mut places: BTreeSet<&str> = BTreeSet::new();
    for run in runs {
        if !places.insert(&run.place) {
            verdict
                .reds
                .push(format!("{}: named twice: one run counts once", run.place));
        }
    }
    let read: Vec<Read> = runs
        .iter()
        .map(|run| evidence::read(run, &mut verdict.reds))
        .collect();
    let opened = evidence::each_judged(&read, &mut verdict);
    if opened.is_empty() {
        verdict
            .reds
            .push("no run opened its events: nothing proves the tree".to_owned());
        return verdict;
    }
    // The runs that may prove the tree: of it, in the landing's tier.
    let mut proving: Vec<(&Read, &Opening)> = Vec::new();
    for &(run, opening) in &opened {
        verdict.said.push(said_run(run, opening));
        let mut proves = true;
        if opening.tree != tree {
            proves = false;
            verdict.reds.push(format!(
                "{}: it ran the tree {}, not {tree}: a run of another tree proves nothing of it",
                run.place, opening.tree
            ));
        }
        if opening.tier != TIER.word() {
            proves = false;
            verdict.reds.push(format!(
                "{}: a run of the {} tier, where a landing is proven by the {} tier's alone: \
                 stages named without --tier are the commit tier's",
                run.place,
                opening.tier,
                TIER.word()
            ));
        }
        if opening.whole && opening.jobs != opening.planned {
            proves = false;
            verdict.reds.push(format!(
                "{}: a whole run of the {} tier whose jobs are not the tier's plan on its machine",
                run.place, opening.tier
            ));
        }
        proves &= unnarrowed(run, opening, &mut verdict);
        proves &= based(run, opening, landing, &mut verdict);
        if proves {
            proving.push((run, opening));
        }
    }
    let parted: Vec<(&Read, &Opening)> = opened
        .iter()
        .copied()
        .filter(|(_, opening)| opening.parted().is_some())
        .collect();
    if !parted.is_empty() {
        crate::partition::parts_judged(&parted, &mut verdict);
    }
    // A check that did not run proves nothing.
    for skip in std::mem::take(&mut verdict.skips) {
        verdict.reds.push(format!(
            "{skip}: a check that did not run proves nothing of the tree"
        ));
    }
    agreed(&proving, &mut verdict);
    covered(&proving, &mut verdict);
    verdict
}

/// Whether `run` ran its checks whole: no stage handed arguments, no
/// input among [`NARROWING`]; each that narrowed it a red.
fn unnarrowed(run: &Read, opening: &Opening, verdict: &mut Verdict) -> bool {
    let mut whole = true;
    if !opening.arguments.is_empty() {
        whole = false;
        verdict.reds.push(format!(
            "{}: its stage was handed `{}`: a check told what to look at proves nothing of the \
             whole tree",
            run.place,
            opening.arguments.join(" ")
        ));
    }
    for (name, value) in &opening.inputs {
        if NARROWING.contains(&name.as_str()) {
            whole = false;
            verdict.reds.push(format!(
                "{}: it was handed {name}={value}, which can make a check do less than the \
                 tier's: a narrowed run proves nothing of the tree",
                run.place
            ));
        }
    }
    whole
}

/// Whether `run` judged its change against the commit `landing` lands
/// onto, or one before it: a base the landing itself brings -- the
/// candidate's last commit, where its checkout knew no develop -- leaves
/// every commit before it judged by nothing.
fn based(run: &Read, opening: &Opening, landing: &Landing<'_>, verdict: &mut Verdict) -> bool {
    match &opening.base {
        None => verdict.reds.push(format!(
            "{}: it names no commit its checks judged the change against: what it judged of \
             the landing is unknown",
            run.place
        )),
        Some(base) if !(landing.before)(base) => verdict.reds.push(format!(
            "{}: it judged the change against {base}, which is neither {}, the commit the tree \
             lands onto, nor one before it: it judged less than the landing brings",
            run.place, landing.onto
        )),
        Some(_) => return true,
    }
    false
}

/// What the verdict says of a run: where it is, what it ran, on what.
fn said_run(run: &Read, opening: &Opening) -> String {
    let ran = match opening.parted() {
        Some((part, of)) => format!("part {part} of {of} of {}", opening.jobs.join(" ")),
        None if opening.whole => "the whole tier".to_owned(),
        None => opening.jobs.join(" "),
    };
    format!(
        "{}: {ran}, the {} tier, on {} ({}, {}), the tree {}",
        run.place,
        opening.tier,
        opening.machine.key,
        plan::CORES.english_counted(opening.machine.cores as u64),
        Memory(opening.machine.memory).written_rounded(Rounding::Down, &Notation::ENGLISH),
        opening.tree
    )
}

/// Every job the runs `proving` ended in several of them -- in the same
/// part, where they ran parts -- accepted by all or by none: passed, or
/// failed by classified failures alone, is accepted (decision 0424 point
/// 4: either lands), anything else is not. Two runs of one job on one tree
/// of which one accepts it and another does not prove neither; a listed
/// chance red in one run beside a pass in another is no disagreement.
fn agreed(proving: &[(&Read, &Opening)], verdict: &mut Verdict) {
    /// A job, and its part where its run ran one.
    type Ran<'a> = (&'a str, Option<(usize, usize)>);
    /// Each run's outcome of it, with the run's place, and whether it
    /// accepts the job.
    type Outcomes<'a> = Vec<(&'a str, &'a str, bool)>;
    let mut ended: BTreeMap<Ran<'_>, Outcomes<'_>> = BTreeMap::new();
    for (run, opening) in proving {
        for job in &opening.jobs {
            if let Some(end) = run.ended.get(job) {
                ended.entry((job, opening.parted())).or_default().push((
                    &run.place,
                    &end.outcome,
                    accepted(end),
                ));
            }
        }
    }
    for ((job, part), ends) in ended {
        let accepted: BTreeSet<bool> = ends.iter().map(|(_, _, accepted)| *accepted).collect();
        if accepted.len() > 1 {
            verdict.reds.push(format!(
                "{job}{}: its runs disagree: {}",
                part.map_or_else(String::new, |(part, of)| format!(", part {part} of {of}")),
                ends.iter()
                    .map(|(place, outcome, _)| format!("{outcome} in {place}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
}

/// Whether a job's end `end` lets it land: passed, or failed by failures
/// its run classified, each named.
fn accepted(end: &crate::evidence::Ended) -> bool {
    end.outcome == "passed" || (end.outcome == "quarantined" && !end.classified.is_empty())
}

/// The tier's plan on every machine the runs `proving` name, as they record
/// it, held to the jobs they ended: a job of the plan no run of the tree in
/// the tier ended is missing from the proof. Runs on one machine that
/// record two plans of it prove nothing of it.
fn covered(proving: &[(&Read, &Opening)], verdict: &mut Verdict) {
    let ended: BTreeSet<&str> = proving
        .iter()
        .flat_map(|(run, opening)| {
            opening
                .jobs
                .iter()
                .filter(|job| run.ended.contains_key(*job))
                .map(String::as_str)
        })
        .collect();
    let mut plans: Vec<(&Machine, &[String], &str)> = Vec::new();
    for (run, opening) in proving {
        match plans
            .iter()
            .find(|(machine, _, _)| **machine == opening.machine)
        {
            None => plans.push((&opening.machine, &opening.planned, &run.place)),
            Some((_, planned, first)) if *planned != opening.planned.as_slice() => {
                verdict.reds.push(format!(
                    "{}: it records another plan of the {} tier on {} than {first} does: runs of \
                     one tree by one driver plan alike",
                    run.place,
                    TIER.word(),
                    opening.machine.key
                ));
            }
            Some(_) => {}
        }
    }
    if plans.is_empty() {
        verdict.reds.push(format!(
            "no run of the tree in the {} tier stands among the runs: nothing proves it",
            TIER.word()
        ));
    }
    let mut missing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (machine, planned, _) in plans {
        for job in planned {
            if !ended.contains(job.as_str()) {
                missing.entry(job).or_default().push(&machine.key);
            }
        }
    }
    for (job, keys) in missing {
        verdict.reds.push(format!(
            "{job}: the {} tier's plan on {} holds it, and no run of the tree in the tier ended \
             it: it is missing from the proof",
            TIER.word(),
            keys.join(", ")
        ));
    }
}

/// The last line of the landing's verdict said, by its status.
pub const ENDS: Ends = Ends {
    passed: "the runs prove the tree for the feature tier: it lands",
    classified: "the runs prove the tree for the feature tier, every failure classified as said \
                 above: it lands",
    incomplete: "the runs prove the tree but for what was skipped: it does not land",
    failed: "the runs do not prove the tree for the feature tier: it does not land",
};

/// Whether `word` is a name Git gives an object: 40 hexadecimal digits of
/// SHA-1, or 64 of SHA-256, in lower case as Git writes them.
fn is_object_name(word: &str) -> bool {
    matches!(word.len(), 40 | 64)
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// What `landing verify` takes of the tree and the commit.
const USAGE_WORDS: &str = "landing verify takes the tree Git names, as `git rev-parse \
                           <commit>^{tree}` says it, and the commit it lands onto, each in full";

/// `landing verify --tree TREE --onto COMMIT RUN...`: the verdict over the
/// runs named, said, and its status; asked in the repository whose history
/// holds the commit, said through `output`.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let tree: String = required(invocation, &TREE)?;
    let onto: String = required(invocation, &ONTO)?;
    let runs: Vec<String> = operands(invocation, 0)?;
    Ok(ExitCode::from(said_in(
        &std::env::current_dir().unwrap_or_default(),
        (&tree, &onto),
        &runs,
        output,
    )))
}

/// The verdict over the runs `runs` name, of the tree and the commit it
/// lands onto, `landed`, asked in the directory `here` -- the repository
/// whose history says which commits are before the one the tree lands onto
/// -- said through `output`, and its status: 0, 2, 4 or 1, or 3 where the
/// tree or the commit is no object's full name.
fn said_in(here: &Path, landed: (&str, &str), runs: &[String], output: &Output) -> u8 {
    let (tree, onto) = landed;
    if !(is_object_name(tree) && is_object_name(onto)) {
        output.error(&format!("{}: {USAGE_WORDS}", crate::task::grammar::NAME));
        return crate::task::USAGE;
    }
    let mut reds = Vec::new();
    let root = match crate::repository::root(here) {
        Ok(root) if crate::repository::named_commit(&root, onto).is_some() => Some(root),
        Ok(root) => {
            reds.push(format!(
                "{onto} names no commit of the repository at {}: no run's base can be held to it",
                root.display()
            ));
            None
        }
        Err(error) => {
            reds.push(format!(
                "the verdict is asked in the repository whose history holds {onto}, which says \
                 which commits are before it: {}",
                atomos_error::said(&error)
            ));
            None
        }
    };
    let before = |base: &str| {
        root.as_ref()
            .is_some_and(|root| crate::repository::is_ancestor(root, base, onto))
    };
    let (found, unread) = evidence::gathered(runs);
    let mut verdict = judged(
        &found,
        &Landing {
            tree,
            onto,
            before: &before,
        },
    );
    reds.extend(unread);
    verdict.reds.splice(0..0, reds);
    output.answer(&evidence::said(&verdict, &ENDS));
    if verdict.status() == 1 {
        output.error("the runs do not prove the tree: the reds above");
    }
    verdict.status()
}

#[cfg(test)]
mod tests;
