// SPDX-License-Identifier: Apache-2.0

//! The times of a run: what each stage took of the clock and spent of the
//! processor, kept in the machine's history, judged on the processor, and
//! stage 1 held to its bound.
//!
//! - **A stage's time** is its jobs' together: the clock's from its first
//!   job's start to its last one's end, and the processor's, the sum of
//!   what each of its jobs spent ([`crate::run::Done::processor`]) --
//!   kept as a row of the machine's [`STAGES`] ([`crate::history`]),
//!   whose clock's times the jobs' deadlines are drawn from
//!   ([`crate::deadline`]): a deadline ends what hangs, and is the clock's.
//! - **A stage's processor time is judged** against its runs before on the
//!   machine, in the tier, by the judge's moving level ([`crate::judge`],
//!   [`Time::Processor`]): what its jobs spent, never what the clock says,
//!   which counts every wait for a processor on a loaded machine
//!   (CONTRIBUTING §5d rule 45; decision 0279 section 4, the cpu gate). A
//!   stage whose work is the change's size ([`Stage::counted`]: the commits
//!   the commit stage judged, the files and versions the secrets stage
//!   read) keeps how much its jobs did beside its times, and is held to
//!   what its runs before took for that much work ([`judge::counted`],
//!   roadmap M0.440). A
//!   stage that compiles nothing fails the run where its time is none of
//!   its own ([`SLOW`]); a stage that compiles is said instead, for what
//!   it spends is what its build directory left it to compile -- all of it
//!   on a build VM that was evicted -- which is no work of the change it
//!   gates. That is provisional, until roadmap M0.213 ends it (the
//!   coordinator's ruling of 2026-12-23).
//! - **Stage 1 has a bound** ([`Bound`], written in [`STAGE_ONE`]): a
//!   whole run of the commit tier whose jobs spent more of the processor
//!   together fails; what the clock took is said beside it, and judges
//!   nothing. The bound only ever lowers ([`loosened`], a rule of the lint
//!   stage's against the change's base), from the level stage 1 was measured
//!   at to its goal, [`STAGE_ONE_GOAL`], through roadmap M0.213: the
//!   owner's grant of 2026-12-23 (decision 0279 section 5).

use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::deadline;
use crate::history::{self, Row};
use crate::judge::{self, NEW, SLOW, SLOW_AGAIN, Time, Verdict};
use crate::model::{Stage, Tier, kept_word};
use crate::plan::Plan;
use crate::run::{Done, Outcome};

/// The file of a machine's history its stages' times are kept in, and each
/// job's deadline drawn from.
pub const STAGES: &str = "stages.tsv";

/// Stage 1's goal: the most of the processor its jobs are to spend
/// together, a whole run of the commit tier (the coordinator's decision
/// 12.2 of 2026-12-22 on the owner's "one minute", decision 0279 section
/// 4), which its bound steps down to.
pub const STAGE_ONE_GOAL: Duration = Duration::from_secs(60);

/// The file of the repository stage 1's bound in force is written in.
pub const STAGE_ONE: &str = "ci/stage-one.tsv";

/// Stage 1's bound in force, as [`STAGE_ONE`] writes it: lines of `#` say
/// what it is and what was measured when it was set, and its one other
/// line is the bound, in whole seconds of the processor, and the roadmap's
/// row that steps it down to the goal and why it stands, separated by tabs:
/// a list of `ci/`'s data (CONTRIBUTING §10, `# kind: data`, its columns
/// `bound`, `step` and `why`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The most of the processor a whole run of the commit tier may spend.
    pub within: Duration,
    /// The roadmap's row that steps it down to [`STAGE_ONE_GOAL`].
    pub row: String,
}

/// The columns of [`STAGE_ONE`]'s row, as its header declares them.
const STAGE_ONE_FORM: atomos_tsv::Form<3> = atomos_tsv::Form::new(["bound", "step", "why"]);

/// A bound's file out of its form, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unbounded {
    /// A row that is no bound, its roadmap's row and why.
    #[error("{STAGE_ONE} holds a row out of a bound's form")]
    Row(#[source] atomos_tsv::Refused),
    /// No row, more than one, or a bound not in whole seconds.
    #[error(
        "{STAGE_ONE} is not one line of a bound in whole seconds, its roadmap's row and why: \
         {line:?}"
    )]
    Line {
        /// The line out of the form, or empty where there is none.
        line: String,
    },
    /// Its header does not declare a bound's columns.
    #[error("{STAGE_ONE} does not declare a bound's columns")]
    Undeclared(#[source] atomos_tsv::Undeclared),
}

impl Bound {
    /// The bound `text` writes, in [`STAGE_ONE`]'s form.
    ///
    /// # Errors
    ///
    /// A text of no bound, of more than one, or of one out of the form, or
    /// whose header declares other columns.
    pub fn read(text: &str) -> Result<Self, Unbounded> {
        let rows = STAGE_ONE_FORM
            .rows(text)
            .collect::<Result<Vec<_>, _>>()
            .map_err(Unbounded::Row)?;
        // The line a row was read from, as written, said where it is no
        // bound.
        let unbounded = |row: Option<&atomos_tsv::Fields<'_, 3>>| Unbounded::Line {
            line: row
                .and_then(|row| text.lines().nth(row.line - 1))
                .unwrap_or_default()
                .to_owned(),
        };
        let [row] = rows[..] else {
            return Err(unbounded(rows.first()));
        };
        let [seconds, step, _why] = row.values;
        let within = seconds.parse().map_err(|_| unbounded(Some(&row)))?;
        STAGE_ONE_FORM
            .declared(text)
            .map_err(Unbounded::Undeclared)?;
        Ok(Self {
            within: Duration::from_secs(within),
            row: step.to_owned(),
        })
    }
}

/// A bound of stage 1's that rose against the change's base's: only the owner
/// grants a looser one (decision 0279 sections 4 and 5).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "stage 1's bound rose from {} s at the change's base to {} s: it only lowers, and a looser \
     one is the owner's grant (decision 0279 sections 4 and 5)",
    base.as_secs(),
    tree.as_secs()
)]
pub struct Loosened {
    /// The change's base's bound.
    pub base: Duration,
    /// The change's.
    pub tree: Duration,
}

/// What a change does to stage 1's bound, `tree` its bound against
/// `base`'s, the change's base's where it had one: the line that says it
/// held.
///
/// # Errors
///
/// [`Loosened`]: a bound looser than the base's.
pub fn loosened(base: Option<&Bound>, tree: &Bound) -> Result<String, Loosened> {
    let said = |bound: &Bound| format!("{} s", bound.within.as_secs());
    match base {
        Some(base) if tree.within > base.within => Err(Loosened {
            base: base.within,
            tree: tree.within,
        }),
        Some(base) => Ok(format!(
            "stage 1's bound {}, at most the change's base's {}",
            said(tree),
            said(base)
        )),
        None => Ok(format!(
            "stage 1's bound {}, the change's base holding none",
            said(tree)
        )),
    }
}

/// A stage's time in a run whose jobs of it all ended.
#[derive(Debug, Clone, PartialEq)]
pub struct Timed {
    /// The stage.
    pub stage: Stage,
    /// When its last job ended.
    pub ended: SystemTime,
    /// What it took of the clock, from its first job's start to its last
    /// one's end.
    pub wall: Duration,
    /// What its jobs spent of the processor together; none where a job of
    /// it was not accounted.
    pub processor: Option<Duration>,
    /// How many units of work its jobs did together, where the stage
    /// counts them ([`Stage::counted`]) and each of its jobs said it.
    pub work: Option<u64>,
    /// How it is kept: `failed`, `hung`, or the judge's word on its time.
    pub kept: String,
    /// The judge's verdict on its processor time, where its jobs passed and
    /// spent one.
    pub verdict: Option<Verdict>,
}

impl Timed {
    /// Whether its time fails the run: a stage that compiles nothing whose
    /// processor time was more than twice its level in two runs of the
    /// same tree (decision 0358).
    #[must_use]
    pub fn fails(&self) -> bool {
        !self.stage.compiles()
            && self
                .verdict
                .as_ref()
                .is_some_and(|verdict| verdict.verdict == SLOW_AGAIN)
    }
}

/// The times of every stage of `plan` whose jobs all ended, or one of
/// whose jobs failed or ran past its deadline, `done` in the plan's order,
/// on the tree `tree`, each judged against the machine's `history` of
/// stages before the run.
#[must_use]
pub fn timed(plan: &Plan, done: &[Done], history: &[Row], tree: &str) -> Vec<Timed> {
    let tier = kept_word(plan.kept);
    let floors = [false, true].map(|compiles| floor(history, tier, compiles));
    let mut timed: Vec<Timed> = Vec::new();
    for job in &plan.jobs {
        if timed.iter().any(|seen| seen.stage == job.stage) {
            continue;
        }
        let of_stage: Vec<&Done> = plan
            .jobs
            .iter()
            .zip(done)
            .filter(|(other, _)| other.stage == job.stage)
            .map(|(_, done)| done)
            .collect();
        // A stage is timed once its every job ended, or once one of them
        // failed or ran past its deadline: that is its outcome whatever its
        // other jobs came to -- ended with the run, or never started --
        // and a failure is history the judge reads.
        let failed = of_stage
            .iter()
            .any(|done| matches!(done.outcome, Outcome::Failed(_) | Outcome::Overran(_)));
        let finished = of_stage.iter().all(|done| {
            matches!(
                done.outcome,
                Outcome::Passed
                    | Outcome::Skipped(_)
                    | Outcome::Quarantined(_)
                    | Outcome::Failed(_)
                    | Outcome::Overran(_)
            )
        });
        if !(failed || finished) {
            continue;
        }
        let ran: Vec<(SystemTime, Duration)> =
            of_stage.iter().filter_map(|done| done.ran).collect();
        let first = ran
            .iter()
            .map(|(at, _)| *at)
            .min()
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let last = ran
            .iter()
            .map(|(at, took)| *at + *took)
            .max()
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let processor = summed(of_stage.iter().map(|done| done.processor));
        let work = job.stage.counted().and(
            of_stage
                .iter()
                .try_fold(0, |sum: u64, done| sum.checked_add(done.work?)),
        );
        let (kept, verdict) = if of_stage
            .iter()
            .any(|done| matches!(done.outcome, Outcome::Overran(_)))
        {
            (deadline::HUNG.to_owned(), None)
        } else if of_stage.iter().any(|done| {
            // A stage whose tests were run again is no pass of its own
            // time: the deadlines are drawn from passes alone.
            matches!(done.outcome, Outcome::Failed(_) | Outcome::Quarantined(_))
        }) {
            ("failed".to_owned(), None)
        } else {
            match processor {
                Some(spent) => {
                    let runs =
                        judge::runs_of(history, tier, &plan.timed_as(job.stage), Time::Processor);
                    let floor = floors[usize::from(job.stage.compiles())];
                    let verdict = judge::judged_work(
                        &runs,
                        (spent.as_secs_f64(), work),
                        job.stage.counted(),
                        floor,
                        tree,
                    );
                    (verdict.kept.to_owned(), Some(verdict))
                }
                None => (deadline::PASSED.to_owned(), None),
            }
        };
        timed.push(Timed {
            stage: job.stage,
            ended: last,
            wall: last.duration_since(first).unwrap_or_default(),
            processor,
            work,
            kept,
            verdict,
        });
    }
    timed
}

/// The judge's floor for the stages that compile, or for those that do
/// not, as `compiles` says: pooled over the `history`'s rows of stages
/// alike in the `tier`, since a compiling stage's processor time swings
/// with its build cache, several-fold, and would widen the floor of the
/// stages whose time is their own.
fn floor(history: &[Row], tier: &str, compiles: bool) -> f64 {
    let alike: Vec<Row> = history
        .iter()
        .filter(|row| {
            row.name
                .parse::<Stage>()
                .is_ok_and(|stage| stage.compiles() == compiles)
        })
        .cloned()
        .collect();
    judge::pooled(&alike, tier, Time::Processor)
}

/// The sum of `spent`, where every one of them is known.
fn summed(spent: impl IntoIterator<Item = Option<Duration>>) -> Option<Duration> {
    spent.into_iter().try_fold(Duration::ZERO, |sum, spent| {
        Some(sum.saturating_add(spent?))
    })
}

/// What a whole run's jobs spent of the processor together: none where a
/// job of it was not accounted, or never started.
#[must_use]
pub fn spent(done: &[Done]) -> Option<Duration> {
    summed(done.iter().map(|done| done.processor))
}

/// The stages of a run to run again at once, on the same tree (decision
/// 0358; the coordinator's ruling of 2026-12-25 on the review of
/// landingrules): each of `timed` that compiles nothing and was more than
/// twice its level -- where the run's `tree` is known, without which no
/// second run is known as the same, and every job `done` passed, since a
/// run that failed fails whatever its times say.
#[must_use]
pub fn again(timed: &[Timed], done: &[Done], tree: &str) -> Vec<Stage> {
    if tree == judge::UNKNOWN_TREE
        || tree.is_empty()
        || !done.iter().all(|done| done.outcome.succeeded())
    {
        return Vec::new();
    }
    timed
        .iter()
        .filter(|stage| !stage.stage.compiles())
        .filter(|stage| {
            stage
                .verdict
                .as_ref()
                .is_some_and(|verdict| verdict.verdict == SLOW)
        })
        .map(|stage| stage.stage)
        .collect()
}

/// `plan` cut to the jobs of `stages`, in its order: their run again,
/// which is no whole tier's.
#[must_use]
pub fn planned_again(plan: &Plan, stages: &[Stage]) -> Plan {
    Plan {
        whole: false,
        jobs: plan
            .jobs
            .iter()
            .filter(|job| stages.contains(&job.stage))
            .cloned()
            .collect(),
        left_out: Vec::new(),
        ..plan.clone()
    }
}

/// A run of `plan` with the stages run again in their place: its jobs
/// `done`, those of `again` taken from `redone`, in their order; and its
/// stages' times `timed`, those of `again` taken from `retimed`.
#[must_use]
pub fn merged(
    plan: &Plan,
    (done, timed): (Vec<Done>, Vec<Timed>),
    again: &Plan,
    (redone, retimed): (Vec<Done>, Vec<Timed>),
) -> (Vec<Done>, Vec<Timed>) {
    let ran_again = |stage: Stage| again.jobs.iter().any(|job| job.stage == stage);
    let mut redone = redone.into_iter();
    let done = plan
        .jobs
        .iter()
        .zip(done)
        .map(|(job, done)| {
            if ran_again(job.stage) {
                redone.next().unwrap_or(done)
            } else {
                done
            }
        })
        .collect();
    let timed = timed
        .into_iter()
        .filter(|stage| !ran_again(stage.stage))
        .chain(retimed)
        .collect();
    (done, timed)
}

/// What a run again says of each stage of `first` that `second` holds:
/// both its times, the first more than twice its level.
#[must_use]
pub fn said_again(first: &[Timed], second: &[Timed]) -> Vec<String> {
    second
        .iter()
        .filter_map(|again| {
            let before = first.iter().find(|stage| stage.stage == again.stage)?;
            let seconds = |stage: &Timed| {
                stage.processor.map_or_else(
                    || "an unaccounted time".to_owned(),
                    |spent| format!("{:.1} s", spent.as_secs_f64()),
                )
            };
            let then = if again.verdict.is_some() {
                format!("then {} of the processor", seconds(again))
            } else {
                format!("then {}, {}", seconds(again), again.kept)
            };
            Some(format!(
                "{}: run again at once on the same tree, as it took more than twice its level \
                 (decision 0358): first {} of the processor, {then}",
                again.stage,
                seconds(before)
            ))
        })
        .collect()
}

/// The run's times kept in the machine's history `directory`: each stage
/// of `timed` -- `hung` where a job of it ran past its deadline, as the
/// deadline rule counts it, `failed` where one failed otherwise, else the
/// judge's word on its time -- and a whole run's own, of `took` on the
/// clock, where every job of it passed: `ok`, or `slow` where what the
/// run's times `said` fails it, which the deadline rule counts all the
/// same.
///
/// # Errors
///
/// A history that cannot be written.
pub fn kept(
    plan: &Plan,
    done: &[Done],
    timed: &[Timed],
    directory: &Path,
    tree: &str,
    (took, said): (Duration, &Said),
) -> Result<(), history::Error> {
    kept_stages(plan, timed, directory, tree)?;
    kept_whole(plan, done, directory, tree, (took, said))
}

/// The times of the stages `timed` of a run of `plan` kept in the
/// machine's history `directory`, as [`kept`] keeps them.
///
/// # Errors
///
/// A history that cannot be written.
pub fn kept_stages(
    plan: &Plan,
    timed: &[Timed],
    directory: &Path,
    tree: &str,
) -> Result<(), history::Error> {
    let tier = kept_word(plan.kept);
    let stages = directory.join(STAGES);
    for stage in timed {
        history::append(
            &stages,
            &Row {
                when: since_the_epoch(stage.ended),
                tier: tier.to_owned(),
                tree: tree.to_owned(),
                seconds: stage.wall.as_secs_f64(),
                result: stage.kept.clone(),
                name: plan.timed_as(stage.stage),
                processor: stage.processor.map(|spent| spent.as_secs_f64()),
                work: stage.work,
            },
        )?;
    }
    Ok(())
}

/// A whole run's own time kept in the machine's history `directory`, as
/// [`kept`] keeps it.
///
/// # Errors
///
/// A history that cannot be written.
pub fn kept_whole(
    plan: &Plan,
    done: &[Done],
    directory: &Path,
    tree: &str,
    (took, said): (Duration, &Said),
) -> Result<(), history::Error> {
    let tier = kept_word(plan.kept);
    let stages = directory.join(STAGES);
    let passed = done.iter().all(|done| done.outcome.succeeded());
    if plan.whole && passed {
        history::append(
            &stages,
            &Row {
                when: since_the_epoch(SystemTime::now()),
                tier: tier.to_owned(),
                tree: tree.to_owned(),
                seconds: took.as_secs_f64(),
                result: if said.failures.is_empty() {
                    deadline::PASSED
                } else {
                    SLOW
                }
                .to_owned(),
                name: format!("the {tier} tier"),
                processor: spent(done).map(|spent| spent.as_secs_f64()),
                work: None,
            },
        )?;
    }
    Ok(())
}

/// `at` in whole seconds since the epoch, as the history writes it.
fn since_the_epoch(at: SystemTime) -> String {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
        .to_string()
}

/// The run's own time, as its summary says it: what it `took` of the
/// clock over its jobs, from before the first started to after the last
/// was reaped, and what its jobs `done` spent of the processor together --
/// which a caller's measure around the run is not: a build VM's gate
/// counts its sync and the driver's build too.
#[must_use]
pub fn own(took: Duration, done: &[Done]) -> String {
    let spent = spent(done).map_or_else(
        || "spent a part of the processor that was not all accounted".to_owned(),
        |spent| {
            format!(
                "spent {:.1} s of the processor together",
                spent.as_secs_f64()
            )
        },
    );
    format!(
        "the run itself took {:.1} s of the clock, and its jobs {spent}: a time measured \
         around the run counts what was done before and after it too",
        took.as_secs_f64()
    )
}

/// How the note of the stages a level held nothing to judge by begins.
pub const UNLEVELLED: &str = "kept and not judged, as their level on this machine holds nothing \
                              to judge them by";

/// Whether `spent` is within `bound`: at the bound is within it.
#[must_use]
pub fn within(spent: Duration, bound: Duration) -> bool {
    spent <= bound
}

/// What a run's times say: a line for each stage the judge found above its
/// level or whose level moved, one line naming the stages whose level on
/// the machine holds nothing to judge them by -- too few runs since it was
/// set, or none of so much work ([`judge::counted`]) -- each said why
/// (`judge::NEW`, kept and failing nothing), and stage 1's processor time against its
/// bound, the clock's beside it, for a whole run of the commit tier whose
/// jobs all ran to their end and passed; and the failures among them, each
/// a line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Said {
    /// What is said and fails nothing.
    pub notes: Vec<String>,
    /// What fails the run.
    pub failures: Vec<String>,
}

/// What the times of a run of `plan` say: `timed`, its stages' times; its
/// jobs `done`; the run's `took` on the clock; `bound`, stage 1's, which a
/// whole run of the commit tier is held to.
#[must_use]
pub fn said(
    plan: &Plan,
    timed: &[Timed],
    done: &[Done],
    took: Duration,
    bound: Option<&Bound>,
) -> Said {
    let mut said = Said::default();
    let mut unlevelled = Vec::new();
    for stage in timed {
        let Some(verdict) = &stage.verdict else {
            continue;
        };
        if verdict.verdict == NEW {
            unlevelled.push(format!("{} ({})", stage.stage, verdict.words));
            continue;
        }
        let spent = stage.processor.unwrap_or_default().as_secs_f64();
        let line = format!(
            "{}: {spent:.1} s of the processor, {}",
            stage.stage, verdict.words
        );
        match verdict.verdict {
            SLOW_AGAIN if stage.fails() => said.failures.push(line),
            SLOW_AGAIN => said.notes.push(format!(
                "{line}; said, not failed, for now (until M0.213): a stage that compiles \
                 spends what its build directory left it to compile"
            )),
            SLOW | "high" | "moved" => said.notes.push(line),
            _ => {}
        }
    }
    // A stage whose level on this machine holds nothing to judge it by --
    // a fresh machine, a level just moved, work of a count its runs never
    // did -- keeps its time, and says that it judged none and why
    // (decision 0358): never a red, never silent.
    if !unlevelled.is_empty() {
        said.notes.push(format!(
            "{UNLEVELLED} (decision 0358): {}",
            unlevelled.join(", ")
        ));
    }
    // Weighed for a whole commit tier whose every job ran to its end: one
    // that failed, or was ended, spent part of what it would have.
    let whole = plan.whole
        && plan.tier == Tier::Commit
        && done
            .iter()
            .all(|done| matches!(done.outcome, Outcome::Passed | Outcome::Skipped(_)));
    if let Some((spent, bound)) = spent(done).zip(bound).filter(|_| whole) {
        let line = format!(
            "the commit tier spent {:.1} s of the processor, its bound {} s, in {:.1} s of the \
             clock; its goal {} s, which {} steps it down to (the owner's grant of 2026-12-23)",
            spent.as_secs_f64(),
            bound.within.as_secs(),
            took.as_secs_f64(),
            STAGE_ONE_GOAL.as_secs(),
            bound.row
        );
        if within(spent, bound.within) {
            said.notes.push(line);
        } else {
            said.failures.push(format!("{line}: above its bound"));
        }
    }
    said
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{
        Bound, STAGE_ONE_GOAL, UNLEVELLED, Unbounded, again, kept, loosened, merged, planned_again,
        said, said_again, spent, timed, within,
    };
    use crate::deadline::{Basis, Deadline};
    use crate::history::Row;
    use crate::machine::Machine;
    use crate::model::Stage;
    use crate::plan::{self, Asked, GIB};
    use crate::run::{Done, Outcome, Overrun};

    /// The plan of `asked` on a machine of 4 cores and 8 GiB.
    fn planned(asked: &Asked) -> plan::Plan {
        plan::plan(
            asked,
            &Machine {
                cores: 4,
                memory: 8 * GIB,
                key: "builder".to_owned(),
            },
            crate::inputs::Inputs::default(),
        )
    }

    /// A job that took `wall` of the clock and spent `processor`, as
    /// `outcome` says.
    fn done(outcome: Outcome, wall: f64, processor: f64) -> Done {
        Done {
            outcome,
            ran: Some((SystemTime::UNIX_EPOCH, Duration::from_secs_f64(wall))),
            processor: Some(Duration::from_secs_f64(processor)),
            work: None,
            foreign: Vec::new(),
        }
    }

    /// A run of `stage` kept before, in the feature tier -- the one two
    /// stages of stage 2 and 1 named together are kept under -- of
    /// `processor`.
    fn before(when: u64, stage: &str, processor: f64) -> Row {
        Row {
            when: when.to_string(),
            tier: "feature".to_owned(),
            tree: "abc1234".to_owned(),
            seconds: processor * 3.0,
            result: "ok".to_owned(),
            name: stage.to_owned(),
            processor: Some(processor),
            work: None,
        }
    }

    /// The jobs of `plan` each passed, `processor` seconds of the
    /// processor each, `wall` of the clock.
    fn passed(plan: &plan::Plan, wall: f64, processor: f64) -> Vec<Done> {
        plan.jobs
            .iter()
            .map(|_| done(Outcome::Passed, wall, processor))
            .collect()
    }

    /// What `notes` say but the note of the stages no level holds yet on
    /// the machine: what a test of another subject holds them to.
    fn levelled(notes: &[String]) -> Vec<&str> {
        notes
            .iter()
            .map(String::as_str)
            .filter(|note| !note.starts_with(UNLEVELLED))
            .collect()
    }

    /// Stage 1's bound of `seconds`, stepped down by M0.213.
    fn bound(seconds: u64) -> Bound {
        Bound {
            within: Duration::from_secs(seconds),
            row: "M0.213".to_owned(),
        }
    }

    // Requirement: stage 1's bound is the processor time its jobs spend
    // together, its goal 60 s (the coordinator's decision 12.2 of
    // 2026-12-22; decision 0279 section 4), at the bound within it.
    // Technique: boundary values -- 59.9 s, 60.0 s, 60.1 s -- at the goal,
    // and at a bound above it. Oracle: the decision's bound, "at most".
    #[test]
    fn stage_one_s_bound_holds_at_its_seconds_of_the_processor() {
        let at = Duration::from_millis;
        assert_eq!(STAGE_ONE_GOAL, Duration::from_secs(60));
        assert!(within(at(59_900), STAGE_ONE_GOAL));
        assert!(within(at(60_000), STAGE_ONE_GOAL));
        assert!(!within(at(60_100), STAGE_ONE_GOAL));
        let stepped = bound(240).within;
        assert!(within(at(239_900), stepped));
        assert!(within(at(240_000), stepped));
        assert!(!within(at(240_100), stepped));
    }

    // Requirement: the bound is written in the repository, one line of
    // whole seconds, the roadmap's row that steps it down and why, and
    // only ever lowers against the change's base (the coordinator's ruling of
    // 2026-12-23 on review finding 1; decision 0279 sections 4 and 5).
    // Technique: equivalence partitions of the file (the bound, none, two,
    // a fraction, no row, no reason) and boundary values of a change (one second
    // lower, the same, one higher, no base). Oracle: the ruling's "only
    // ever lowers".
    #[test]
    fn stage_one_s_bound_is_read_from_its_file_and_only_ever_lowers() {
        assert_eq!(
            Bound::read(
                "# what it is\n# kind: data\n# columns:\tbound\tstep\twhy\n240\tM0.213\tmeasured\n"
            ),
            Ok(bound(240))
        );
        for text in [
            "# none\n",
            "240\tM0.213\tmeasured\n200\tM0.213\tmeasured\n",
            "240.5\tM0.213\tmeasured\n",
            "240\t\tmeasured\n",
            "240\tM0.213\t\n",
            "240\tM0.213\n",
            "# kind: data\n# columns:\tbound\twhy\n240\tM0.213\tmeasured\n",
        ] {
            let refused = Bound::read(text);
            assert!(refused.is_err(), "{text:?}: {refused:?}");
        }
        assert_eq!(
            Bound::read("240\n").map_err(|unbounded| atomos_error::said(&unbounded)),
            Err(
                "ci/stage-one.tsv holds a row out of a bound's form: line 1 has no column \
                 `step`: write it, a tab before it"
                    .to_owned()
            )
        );
        assert_eq!(
            Bound::read("240.5\tM0.213\tmeasured\n"),
            Err(Unbounded::Line {
                line: "240.5\tM0.213\tmeasured".to_owned()
            })
        );
        assert_eq!(
            Bound::read("1\ta\tw\n2\tb\tw\n"),
            Err(Unbounded::Line {
                line: "1\ta\tw".to_owned()
            })
        );
        assert!(matches!(
            Bound::read("240\tM0.213\tmeasured\n"),
            Err(Unbounded::Undeclared(_))
        ));
        let base = bound(240);
        assert_eq!(
            loosened(Some(&base), &bound(239)),
            Ok("stage 1's bound 239 s, at most the change's base's 240 s".to_owned())
        );
        assert!(loosened(Some(&base), &bound(240)).is_ok());
        assert_eq!(
            loosened(Some(&base), &bound(241)).map_err(|loosened| loosened.to_string()),
            Err(
                "stage 1's bound rose from 240 s at the change's base to 241 s: it only lowers, \
                 and a looser one is the owner's grant (decision 0279 sections 4 and 5)"
                    .to_owned()
            )
        );
        assert_eq!(
            loosened(None, &bound(241)),
            Ok("stage 1's bound 241 s, the change's base holding none".to_owned())
        );
    }

    // Requirement: the summary says the run's own time, its clock and its
    // jobs' processor together, so that a time measured around it -- a
    // build VM's gate counts its sync -- is not read as the stage's
    // (roadmap M0.213; the oneparse block's third step). Technique:
    // partition by whether every job's processor time was accounted.
    // Oracle: the driver's own measures, the clock from the first job's
    // start to the last's end and the sum of the jobs' processor time.
    #[test]
    fn the_run_s_own_time_is_its_clock_and_its_jobs_processor_together() {
        let whole = planned(&Asked::default());
        let jobs = u32::try_from(whole.jobs.len()).expect("a few jobs");
        let accounted = passed(&whole, 30.0, 1.5);
        assert_eq!(
            super::own(Duration::from_millis(65_100), &accounted),
            format!(
                "the run itself took 65.1 s of the clock, and its jobs spent {:.1} s of the \
                 processor together: a time measured around the run counts what was done \
                 before and after it too",
                1.5 * f64::from(jobs)
            )
        );
        let mut unaccounted = accounted;
        unaccounted[0].processor = None;
        assert_eq!(
            super::own(Duration::from_secs(12), &unaccounted),
            "the run itself took 12.0 s of the clock, and its jobs spent a part of the processor \
             that was not all accounted: a time measured around the run counts what was done \
             before and after it too"
        );
    }

    // Requirement: the bound fails a whole run of the commit tier whose
    // jobs spent more of the processor together than it, whatever the
    // clock took, and says the clock's time beside it (12.2: "wall clock
    // shown") -- never said alone until a day (the coordinator's ruling of
    // 2026-12-23). Technique: boundary values on the sum of the stages'
    // jobs, and a partition by the clock (quick, loaded). Oracle: the
    // decision's words.
    #[test]
    fn a_commit_tier_is_said_with_its_processor_and_its_clock_and_failed_above_its_bound() {
        let whole = planned(&Asked::default());
        let jobs = whole.jobs.len();
        let each = |total: f64| total / f64::from(u32::try_from(jobs).expect("a few jobs"));
        let goal = bound(60);
        // 59.9 s together on a loaded clock of ten minutes: within.
        let within = passed(&whole, 600.0, each(59.9));
        let timed_within = timed(&whole, &within, &[], "t");
        let quick = said(
            &whole,
            &timed_within,
            &within,
            Duration::from_mins(10),
            Some(&goal),
        );
        assert_eq!(quick.failures, Vec::<String>::new());
        // A fresh machine: every stage said as held to no level.
        assert!(quick.notes[0].starts_with(UNLEVELLED), "{:?}", quick.notes);
        assert_eq!(
            levelled(&quick.notes),
            [
                "the commit tier spent 59.9 s of the processor, its bound 60 s, in 600.0 s of the \
                 clock; its goal 60 s, which M0.213 steps it down to (the owner's grant of \
                 2026-12-23)"
            ]
        );
        // 60.1 s together on a quick clock of thirty seconds: above it.
        let over = passed(&whole, 30.0, each(60.1));
        let timed_over = timed(&whole, &over, &[], "t");
        let past = said(
            &whole,
            &timed_over,
            &over,
            Duration::from_secs(30),
            Some(&goal),
        );
        assert_eq!(
            past.failures,
            [
                "the commit tier spent 60.1 s of the processor, its bound 60 s, in 30.0 s of the \
                 clock; its goal 60 s, which M0.213 steps it down to (the owner's grant of \
                 2026-12-23): above its bound"
            ]
        );
        // A bound stepped above the goal holds the same run within it.
        let stepped = said(
            &whole,
            &timed_over,
            &over,
            Duration::from_secs(30),
            Some(&bound(240)),
        );
        assert_eq!(stepped.failures, Vec::<String>::new());
        assert_eq!(levelled(&stepped.notes).len(), 1);
        // Not a whole run of the commit tier, or a job never accounted:
        // no bound weighed.
        let named = planned(&Asked {
            stages: vec![Stage::Lint],
            ..Asked::default()
        });
        let lint = passed(&named, 30.0, 100.0);
        let lint_said = said(
            &named,
            &timed(&named, &lint, &[], "t"),
            &lint,
            Duration::ZERO,
            Some(&goal),
        );
        assert_eq!(lint_said.failures, Vec::<String>::new());
        assert_eq!(levelled(&lint_said.notes), Vec::<&str>::new());
        assert_eq!(
            lint_said.notes,
            [format!(
                "{UNLEVELLED} (decision 0358): lint (0 runs before, too few to judge by)"
            )]
        );
        // A job that failed, or that the run ended: the rest spent part of
        // what they would have, and no bound is weighed.
        let mut failed = over.clone();
        failed[0].outcome = Outcome::Failed("it ended with status 1".to_owned());
        let failed_said = said(
            &whole,
            &timed(&whole, &failed, &[], "t"),
            &failed,
            Duration::ZERO,
            Some(&goal),
        );
        assert_eq!(failed_said.failures, Vec::<String>::new());
        assert_eq!(levelled(&failed_said.notes), Vec::<&str>::new());
        assert!(
            matches!(failed_said.notes.as_slice(), [note] if note.starts_with(UNLEVELLED)),
            "{:?}",
            failed_said.notes
        );
        let mut unaccounted = over.clone();
        unaccounted[0].processor = None;
        assert_eq!(spent(&unaccounted), None);
        assert_eq!(
            said(
                &whole,
                &timed(&whole, &unaccounted, &[], "t"),
                &unaccounted,
                Duration::ZERO,
                Some(&goal)
            )
            .failures,
            Vec::<String>::new()
        );
    }

    // Requirement: a stage's time is judged on its jobs' processor time
    // against its runs before (decision 0279 section 4, the cpu gate on the
    // judge's level; CONTRIBUTING §5d rule 45). Technique: metamorphic --
    // an injected slow job's run judged twice, once on a quick clock and
    // once on a loaded one, gets the same verdict; and partition by
    // whether the stage compiles. Oracle: 0279 section 4 -- the processor's
    // time fails, the clock's judges nothing -- and the judge's rule.
    #[test]
    fn an_injected_slow_job_is_judged_on_its_processor_time_whatever_the_clock() {
        let named = planned(&Asked {
            stages: vec![Stage::Format, Stage::Clippy],
            ..Asked::default()
        });
        let mut history = Vec::new();
        for when in 0..6 {
            history.push(before(when, "format", 15.0));
            history.push(before(when, "clippy", 200.0));
        }
        // Each stage at its level: nothing said.
        let usual = vec![
            done(Outcome::Passed, 20.0, 15.0),
            done(Outcome::Passed, 100.0, 200.0),
        ];
        let at_level = timed(&named, &usual, &history, "t");
        assert_eq!(at_level[0].kept, "ok");
        assert_eq!(at_level[1].kept, "ok");
        assert_eq!(
            said(&named, &at_level, &usual, Duration::ZERO, None),
            super::Said::default()
        );
        // A slow job injected in each: ninety seconds more of the
        // processor, on a quick clock and on one stretched tenfold.
        for wall in [20.0, 200.0] {
            let slow = vec![
                done(Outcome::Passed, wall, 105.0),
                done(Outcome::Passed, wall * 5.0, 290.0),
            ];
            // The first run of its tree more than twice its level: said.
            let judged = timed(&named, &slow, &history, "t");
            assert_eq!(judged[0].kept, "slow", "{wall}");
            assert!(!judged[0].fails(), "one slow run is said");
            assert_eq!(
                judged[1].kept, "high",
                "{wall}: clippy's level is far higher"
            );
            let said_once = said(&named, &judged, &slow, Duration::ZERO, None);
            assert_eq!(said_once.failures, Vec::<String>::new());
            assert!(said_once.notes[0].starts_with(
                "format: 105.0 s of the processor, its level 15.0 s of 6, +19.5 spreads: more \
                 than twice its level, said"
            ));
            // A second run of the same tree as slow: it fails the run.
            let mut again = history.clone();
            again.push(Row {
                result: "slow".to_owned(),
                tree: "t".to_owned(),
                ..before(6, "format", 105.0)
            });
            let judged = timed(&named, &slow, &again, "t");
            assert_eq!(judged[0].kept, "slow-again", "{wall}");
            assert!(judged[0].fails(), "format compiles nothing");
            let said = said(&named, &judged, &slow, Duration::ZERO, None);
            assert_eq!(
                said.failures,
                [
                    "format: 105.0 s of the processor, its level 15.0 s of 6, +19.5 spreads: more \
                     than twice its level in two runs of this tree on this machine (decision 0358)"
                ]
            );
        }
        // The same work on a loaded clock alone: nothing.
        let loaded = vec![
            done(Outcome::Passed, 900.0, 15.0),
            done(Outcome::Passed, 900.0, 200.0),
        ];
        assert_eq!(
            said(
                &named,
                &timed(&named, &loaded, &history, "t"),
                &loaded,
                Duration::ZERO,
                None
            ),
            super::Said::default()
        );
        // A stage that compiles, far above its level twice on one tree:
        // said, not failed (until M0.213).
        let cold = vec![
            done(Outcome::Passed, 20.0, 15.0),
            done(Outcome::Passed, 900.0, 2_000.0),
        ];
        let mut again = history.clone();
        again.push(Row {
            result: "slow".to_owned(),
            tree: "t".to_owned(),
            ..before(6, "clippy", 2_000.0)
        });
        let judged = timed(&named, &cold, &again, "t");
        assert_eq!(judged[1].kept, "slow-again");
        assert!(!judged[1].fails());
        let said = said(&named, &judged, &cold, Duration::ZERO, None);
        assert_eq!(said.failures, Vec::<String>::new());
        assert_eq!(said.notes.len(), 1);
        assert!(
            said.notes[0].starts_with("clippy: 2000.0 s of the processor, its level 200.0 s of 6"),
            "{:?}",
            said.notes
        );
    }

    // Requirement: a stage whose work is the change's size keeps the work
    // its jobs said beside its times and is judged for that work (roadmap
    // M0.440); work its level never saw, or work its job did not say, is
    // kept and said, failing nothing; a stage that counts nothing keeps
    // none. Technique: partition of a run's work (held, beyond its level,
    // unsaid) and of stages (counting, not). Oracle: the brief
    // commitperunit and decision 0358's rule for the same work.
    #[test]
    fn a_stage_that_counts_its_work_keeps_it_and_is_judged_for_it() {
        let named = planned(&Asked {
            stages: vec![Stage::Commit, Stage::Format],
            ..Asked::default()
        });
        let tier = crate::model::kept_word(named.kept);
        let history: Vec<Row> = (0..10)
            .map(|when| {
                let (seconds, work) = if when % 2 == 0 { (0.2, 1) } else { (4.1, 40) };
                Row {
                    when: when.to_string(),
                    tier: tier.to_owned(),
                    tree: "abc1234".to_owned(),
                    seconds,
                    result: "ok".to_owned(),
                    name: "commit".to_owned(),
                    processor: Some(seconds),
                    work: Some(work),
                }
            })
            .collect();
        let run = |work: Option<u64>| {
            let mut ran = vec![
                done(Outcome::Passed, 5.0, 4.1),
                done(Outcome::Passed, 1.0, 1.0),
            ];
            ran[0].work = work;
            // A job of a stage that counts nothing says nothing it keeps.
            ran[1].work = Some(3);
            ran
        };
        let forty = run(Some(40));
        let stages = timed(&named, &forty, &history, "t");
        assert_eq!(
            stages
                .iter()
                .map(|stage| (stage.stage, stage.work))
                .collect::<Vec<_>>(),
            [(Stage::Commit, Some(40)), (Stage::Format, None)]
        );
        let verdict = stages[0].verdict.clone().expect("judged");
        assert_eq!(
            (verdict.verdict, verdict.words.as_str()),
            ("ok", "its level 4.1 s of 10 for 40 commits, +0.0 spreads")
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        super::kept_stages(&named, &stages, directory.path(), "t").expect("kept");
        let rows = crate::history::read_file(&directory.path().join(super::STAGES)).expect("read");
        assert_eq!(
            rows.iter()
                .map(|row| (row.name.as_str(), row.work))
                .collect::<Vec<_>>(),
            [("commit", Some(40)), ("format", None)]
        );
        // More commits than its line reaches, and commits not said: kept,
        // and said in the one note of what was not judged.
        for (work, why) in [
            (
                Some(300),
                "300 commits, more than 5 times the span of its level's runs, 1 to 40, above \
                 the most, so its line extrapolated that far judges nothing",
            ),
            (None, "its commits were not counted, so none to judge by"),
        ] {
            let ran = run(work);
            let stages = timed(&named, &ran, &history, "t");
            assert_eq!(stages[0].kept, "ok");
            assert!(!stages[0].fails());
            assert_eq!(
                said(&named, &stages, &ran, Duration::ZERO, None).notes,
                [format!(
                    "{UNLEVELLED} (decision 0358): commit ({why}), format (0 runs before, too few \
                     to judge by)"
                )]
            );
        }
    }

    /// Verifies: REQ-CI-780. Technique: boundary value analysis at the
    /// fewest runs a level is made of -- four before, five before -- for a
    /// stage ten times its time before. Oracle: specification -- decision
    /// 0358 as amended on 2026-12-25: a machine with no level of its own
    /// for a stage keeps its run and says so, fails nothing and runs
    /// nothing again; from its fifth run it is held to its level.
    #[test]
    fn a_stage_with_no_level_on_the_machine_is_kept_and_said_and_fails_nothing() {
        let named = planned(&Asked {
            stages: vec![Stage::Format, Stage::Clippy],
            ..Asked::default()
        });
        // Format ten times its time before, clippy at its level, both
        // kept in the tier the two are named together under.
        let ten_times = vec![
            done(Outcome::Passed, 20.0, 150.0),
            done(Outcome::Passed, 100.0, 200.0),
        ];
        let mut four: Vec<Row> = (0..4).map(|when| before(when, "format", 15.0)).collect();
        four.extend((0..6).map(|when| before(when, "clippy", 200.0)));
        let fresh = timed(&named, &ten_times, &four, "t");
        assert_eq!(fresh[0].kept, "ok");
        assert!(!fresh[0].fails());
        assert_eq!(again(&fresh, &ten_times, "t"), Vec::<Stage>::new());
        assert_eq!(
            said(&named, &fresh, &ten_times, Duration::ZERO, None),
            super::Said {
                notes: vec![format!(
                    "{UNLEVELLED} (decision 0358): format (4 runs before, too few to judge by)"
                )],
                failures: Vec::new(),
            }
        );
        // A fifth run before: a level, and the stage held to it.
        let mut five = four;
        five.push(before(4, "format", 15.0));
        let held = timed(&named, &ten_times, &five, "t");
        assert_eq!(held[0].kept, "slow");
        assert_eq!(again(&held, &ten_times, "t"), [Stage::Format]);
    }

    /// Verifies: REQ-CI-780. Technique: decision table of what is run
    /// again -- a stage that compiles nothing or one that compiles, more
    /// than twice its level or not, on a known tree or none, in a run that
    /// passed or failed -- and state transition of the run again: slow,
    /// then slow again (fails), at its level (said), failed (said). Oracle:
    /// decision 0358 and the coordinator's ruling of 2026-12-25 -- a slow
    /// stage is run once more at once on the same tree, the first run kept
    /// before it, and both times are said.
    #[test]
    fn a_stage_slow_once_is_run_again_at_once_and_fails_only_slow_again() {
        let named = planned(&Asked {
            stages: vec![Stage::Format, Stage::Clippy],
            ..Asked::default()
        });
        let mut history = Vec::new();
        for when in 0..6 {
            history.push(before(when, "format", 15.0));
            history.push(before(when, "clippy", 200.0));
        }
        // Both more than twice their level; clippy compiles.
        let slow = vec![
            done(Outcome::Passed, 20.0, 105.0),
            done(Outcome::Passed, 900.0, 2_000.0),
        ];
        let first = timed(&named, &slow, &history, "t");
        assert_eq!(
            (first[0].kept.as_str(), first[1].kept.as_str()),
            ("slow", "slow")
        );
        assert_eq!(again(&first, &slow, "t"), [Stage::Format]);
        // No tree known, or a run that failed: nothing run again.
        assert_eq!(again(&first, &slow, "-"), Vec::<Stage>::new());
        assert_eq!(again(&first, &slow, ""), Vec::<Stage>::new());
        let mut failed = slow.clone();
        failed[1].outcome = Outcome::Failed("it ended with status 1".to_owned());
        assert_eq!(again(&first, &failed, "t"), Vec::<Stage>::new());
        // At its level, or only above it: nothing run again.
        let usual = vec![
            done(Outcome::Passed, 20.0, 15.0),
            done(Outcome::Passed, 100.0, 300.0),
        ];
        let at_level = timed(&named, &usual, &history, "t");
        assert_eq!(again(&at_level, &usual, "t"), Vec::<Stage>::new());
        // Run again: format's jobs alone, no whole tier's run.
        let cut = planned_again(&named, &[Stage::Format]);
        assert!(!cut.whole);
        assert_eq!(cut.jobs, named.jobs[..1]);
        // The first run kept before the second is judged.
        let mut kept_first = history.clone();
        kept_first.push(Row {
            result: "slow".to_owned(),
            tree: "t".to_owned(),
            ..before(6, "format", 105.0)
        });
        for (processor, verdict, fails) in [(105.0, "slow-again", true), (15.0, "ok", false)] {
            let redone = vec![done(Outcome::Passed, 20.0, processor)];
            let retimed = timed(&cut, &redone, &kept_first, "t");
            assert_eq!(retimed[0].kept, verdict);
            assert_eq!(
                said_again(&first, &retimed),
                [format!(
                    "format: run again at once on the same tree, as it took more than twice its \
                     level (decision 0358): first 105.0 s of the processor, then {processor:.1} \
                     s of the processor"
                )]
            );
            let (done_now, timed_now) = merged(
                &named,
                (slow.clone(), first.clone()),
                &cut,
                (redone.clone(), retimed.clone()),
            );
            assert_eq!(done_now, [redone[0].clone(), slow[1].clone()]);
            assert_eq!(timed_now, [first[1].clone(), retimed[0].clone()]);
            let said = said(&named, &timed_now, &done_now, Duration::ZERO, None);
            assert_eq!(said.failures.len(), usize::from(fails), "{said:?}");
        }
        // A run again that failed is said as such, and fails as a job.
        let redone = vec![done(
            Outcome::Failed("it ended with status 1".to_owned()),
            20.0,
            1.0,
        )];
        let retimed = timed(&cut, &redone, &kept_first, "t");
        assert_eq!(
            said_again(&first, &retimed),
            [
                "format: run again at once on the same tree, as it took more than twice its level \
                 (decision 0358): first 105.0 s of the processor, then 1.0 s, failed"
            ]
        );
        // One whose processor time was not accounted says so.
        let unaccounted = super::Timed {
            processor: None,
            ..retimed[0].clone()
        };
        assert!(
            said_again(&first, &[unaccounted])[0].ends_with("then an unaccounted time, failed")
        );
        let (done_now, _) = merged(&named, (slow, first), &cut, (redone, retimed));
        assert!(!done_now[0].outcome.succeeded());
    }

    // Requirement: a stage that compiles nothing is judged against a floor
    // of stages alike, so that the several-fold swings of the compiling
    // stages' processor time -- a cold build cache against a warm one --
    // never hide its slowing (decision 0279 section 4). Technique:
    // metamorphic -- the compiling stages' runs added to the history
    // change no verdict of a stage that compiles nothing. Oracle: the
    // verdict on the history of its alike alone, and the judge's rule.
    #[test]
    fn the_compiling_stages_swings_widen_no_floor_of_a_stage_that_compiles_nothing() {
        let named = planned(&Asked {
            stages: vec![Stage::Format, Stage::Clippy],
            ..Asked::default()
        });
        let mut alike = Vec::new();
        for (index, stage) in [
            "format", "lint", "unsafe", "deps", "secrets", "docs", "commit",
        ]
        .into_iter()
        .enumerate()
        {
            for when in 0..5_u32 {
                let level = 70.0 + f64::from(u32::try_from(index).expect("seven"));
                let steady = if when % 2 == 0 { level } else { level * 1.05 };
                alike.push(before(u64::from(when), stage, steady));
            }
        }
        let mut swinging = alike.clone();
        for stage in [
            "contract", "clippy", "docbuild", "replay", "coverage", "affected",
        ] {
            for when in 0..8_u32 {
                let cache = if when % 2 == 0 { 100.0 } else { 800.0 };
                swinging.push(before(u64::from(when), stage, cache));
            }
        }
        // Format at about twice its level, clippy in its swing.
        let twice = vec![
            done(Outcome::Passed, 20.0, 150.0),
            done(Outcome::Passed, 100.0, 100.0),
        ];
        let on_its_alike = timed(&named, &twice, &alike, "t");
        let beside_the_swings = timed(&named, &twice, &swinging, "t");
        assert_eq!(on_its_alike[0].kept, "slow");
        assert_eq!(on_its_alike[0].verdict, beside_the_swings[0].verdict);
        assert!(!beside_the_swings[0].fails(), "one slow run is said");
    }

    // Requirement: M0.306, a part's time is the part's, never the whole
    // stage's: kept and judged under a name of its own, so that the whole
    // stage's deadline and level are drawn from whole runs alone.
    // Technique: state, a part judged beside whole runs and its own.
    // Oracle: the row's name, and the judge's level from the part's rows.
    #[test]
    fn a_part_s_time_is_kept_and_judged_under_its_own_name() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let part = planned(&Asked {
            stages: vec![Stage::Effect],
            part: Some(crate::partition::Part::new(1, 2).expect("a part")),
            ..Asked::default()
        });
        assert_eq!(part.timed_as(Stage::Effect), "effect 1/2");
        assert_eq!(planned(&Asked::default()).timed_as(Stage::Effect), "effect");
        let ended = passed(&part, 1000.0, 1000.0);
        // Whole runs of a thousand seconds of the processor, and the
        // part's own of a hundred: a part of a thousand is level with the
        // whole runs and far above its own, by which it is judged.
        let rows: Vec<Row> = (0..10)
            .map(|when| {
                let (name, spent) = if when % 2 == 0 {
                    ("effect", 1000.0)
                } else {
                    ("effect 1/2", 100.0)
                };
                Row {
                    tier: "release".to_owned(),
                    ..before(when, name, spent)
                }
            })
            .collect();
        let stages = timed(&part, &ended, &rows, "t");
        assert_eq!(stages[0].kept, "slow", "{:?}", stages[0].verdict);
        kept(
            &part,
            &ended,
            &stages,
            directory.path(),
            "abc1234",
            (Duration::from_secs(180), &super::Said::default()),
        )
        .expect("kept");
        let kept_rows =
            std::fs::read_to_string(directory.path().join(super::STAGES)).expect("kept");
        assert_eq!(
            kept_rows
                .lines()
                .map(|line| line.split('\t').nth(5).unwrap_or_default())
                .collect::<Vec<_>>(),
            ["effect 1/2"]
        );
    }

    // Requirement: a stage that failed is history the judge reads, whatever
    // its other jobs came to -- ended with the run, or never started
    // (review of shellconstructions, finding 8). Technique: partition --
    // its second job cancelled, and never started. Oracle: the row kept.
    #[test]
    fn a_stage_one_of_whose_jobs_failed_is_kept_failed_whatever_the_others_came_to() {
        let whole = planned(&Asked::default());
        let docs: Vec<usize> = whole
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, job)| job.stage == Stage::Docs)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(docs.len(), 2, "the docs stage's two jobs");
        let mut never = done(Outcome::NotRun, 180.0, 2.0);
        never.ran = None;
        never.processor = None;
        for other in [done(Outcome::Cancelled, 180.0, 2.0), never] {
            let mut ended = passed(&whole, 180.0, 2.0);
            ended[docs[0]] = done(
                Outcome::Failed("it ended with status 1".to_owned()),
                180.0,
                2.0,
            );
            ended[docs[1]] = other;
            let stages = timed(&whole, &ended, &[], "t");
            let kept = stages
                .iter()
                .find(|timed| timed.stage == Stage::Docs)
                .map(|timed| timed.kept.as_str());
            assert_eq!(kept, Some("failed"));
        }
        // Cancelled with no job of it failed: not kept.
        let mut ended = passed(&whole, 180.0, 2.0);
        ended[docs[1]] = done(Outcome::Cancelled, 180.0, 2.0);
        assert!(
            timed(&whole, &ended, &[], "t")
                .iter()
                .all(|timed| timed.stage != Stage::Docs)
        );
    }

    #[test]
    fn a_stage_is_kept_once_its_jobs_ended_and_a_whole_tier_once_it_passed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let whole = planned(&Asked::default());
        let read = || {
            std::fs::read_to_string(directory.path().join(super::STAGES))
                .unwrap_or_default()
                .lines()
                .map(|line| line.split('\t').map(str::to_owned).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        };
        let mut ended = passed(&whole, 180.0, 2.0);
        // The lint stage's rules cancelled: lint is not kept, nor the tier.
        let rules = whole
            .jobs
            .iter()
            .position(|job| job.name == "rules")
            .expect("the lint stage's rules");
        ended[rules] = done(Outcome::Cancelled, 180.0, 2.0);
        ended[0] = done(
            Outcome::Failed("it ended with status 1".to_owned()),
            180.0,
            2.0,
        );
        let stages = timed(&whole, &ended, &[], "t");
        kept(
            &whole,
            &ended,
            &stages,
            directory.path(),
            "abc1234",
            (Duration::ZERO, &super::Said::default()),
        )
        .expect("kept");
        let rows = read();
        let mut kinds: Vec<Stage> = whole.jobs.iter().map(|job| job.stage).collect();
        kinds.dedup();
        assert_eq!(rows.len(), kinds.len() - 1, "{rows:?}");
        assert_eq!(
            rows[0],
            [
                "180", "commit", "abc1234", "180.0", "failed", "commit", "2.0"
            ]
        );
        assert!(rows.iter().all(|row| row[5] != "lint"));
        // Every job ended well: each stage kept with its processor time,
        // and the tier's own, the sum of its jobs'.
        let all = passed(&whole, 180.0, 2.0);
        std::fs::remove_file(directory.path().join(super::STAGES)).expect("removed");
        kept(
            &whole,
            &all,
            &timed(&whole, &all, &[], "t"),
            directory.path(),
            "abc1234",
            (Duration::from_secs(180), &super::Said::default()),
        )
        .expect("kept");
        let rows = read();
        let docs = rows.iter().find(|row| row[5] == "docs").expect("docs kept");
        assert_eq!(docs[6], "4.0", "its two jobs' together");
        assert_eq!(
            rows.last()
                .map(|row| (row[3].as_str(), row[5].as_str(), row[6].as_str())),
            Some((
                "180.0",
                "the commit tier",
                format!(
                    "{:.1}",
                    2.0 * f64::from(u32::try_from(whole.jobs.len()).expect("a few"))
                )
                .as_str()
            ))
        );
        // The same run failed by its times: its tier kept as slow.
        let failing = super::Said {
            notes: Vec::new(),
            failures: vec!["above it".to_owned()],
        };
        kept(
            &whole,
            &all,
            &timed(&whole, &all, &[], "t"),
            directory.path(),
            "abc1234",
            (Duration::from_secs(180), &failing),
        )
        .expect("kept");
        let rows = read();
        assert_eq!(
            rows.last().map(|row| (row[4].as_str(), row[5].as_str())),
            Some(("slow", "the commit tier"))
        );
    }

    // Requirement: a stage is kept with what it took, and its processor time
    // only where every job of it was accounted (the history's format of six
    // fields or seven). Technique: partition (jobs that never ran; a
    // history that cannot be written). Oracle: the format the history
    // module states.
    #[test]
    fn a_job_that_never_ran_keeps_no_time_and_an_unwritable_history_fails() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let whole = planned(&Asked::default());
        let all = passed(&whole, 180.0, 2.0);
        // A job that never ran keeps no time of its own, nor a processor's.
        let never: Vec<Done> = whole
            .jobs
            .iter()
            .map(|_| Done {
                outcome: Outcome::Failed("never started".to_owned()),
                ran: None,
                processor: None,
                work: None,
                foreign: Vec::new(),
            })
            .collect();
        let other = directory.path().join("other");
        kept(
            &whole,
            &never,
            &timed(&whole, &never, &[], "t"),
            &other,
            "-",
            (Duration::ZERO, &super::Said::default()),
        )
        .expect("kept");
        let other = std::fs::read_to_string(other.join(super::STAGES)).expect("read");
        assert!(
            other.lines().all(|line| line.contains("\t0.0\tfailed\t")),
            "{other}"
        );
        assert!(
            other.lines().all(|line| line.split('\t').count() == 6),
            "{other}"
        );
        // A history that cannot be written fails: its directory a file.
        let blocked = directory.path().join(super::STAGES);
        std::fs::write(&blocked, "").expect("written");
        assert!(
            kept(
                &whole,
                &all,
                &timed(&whole, &all, &[], "t"),
                &blocked,
                "-",
                (Duration::ZERO, &super::Said::default())
            )
            .is_err()
        );
        // So does the whole tier's row, where no stage of it was timed.
        assert!(
            kept(
                &whole,
                &all,
                &[],
                &blocked,
                "-",
                (Duration::ZERO, &super::Said::default())
            )
            .is_err()
        );
    }

    // Requirement: decision 0144's point 4 -- a run that hung is counted,
    // "the one that hung took its deadline at least" -- and a stage whose
    // job overran or failed judges no time. Technique: state transition (an
    // overrun kept, then drawn from). Oracle: the rule's text.
    #[test]
    fn a_stage_whose_job_overran_is_kept_as_hung_and_judges_no_time() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let whole = planned(&Asked::default());
        let overran = Outcome::Overran(Overrun {
            deadline: Deadline {
                within: Duration::from_mins(5),
                basis: Basis::Floor,
            },
            ran: Duration::from_mins(3),
            log: directory.path().join("docs-style.log"),
        });
        let mut ended = passed(&whole, 180.0, 1.0);
        // The docs stage's two jobs: one overran, one failed otherwise.
        for (index, job) in whole.jobs.iter().enumerate() {
            if job.stage == Stage::Docs {
                ended[index] = done(
                    if job.name == "rules" {
                        Outcome::Failed("it ended with status 1".to_owned())
                    } else {
                        overran.clone()
                    },
                    180.0,
                    1.0,
                );
            }
        }
        let stages = timed(&whole, &ended, &[], "t");
        let docs = stages
            .iter()
            .find(|stage| stage.stage == Stage::Docs)
            .expect("docs timed");
        assert_eq!((docs.kept.as_str(), docs.verdict.as_ref()), ("hung", None));
        kept(
            &whole,
            &ended,
            &stages,
            directory.path(),
            "abc1234",
            (Duration::ZERO, &super::Said::default()),
        )
        .expect("kept");
        let rows = crate::history::read_file(&directory.path().join(super::STAGES)).expect("read");
        assert!(
            rows.iter()
                .all(|row| row.name == "docs" || row.result == "ok")
        );
        assert!(!rows.iter().any(|row| row.name == "the commit tier"));
        // The next run's deadline counts it: three times what it took.
        assert_eq!(
            crate::deadline::of_job(
                Stage::Docs,
                "commit",
                &rows,
                &crate::deadline::Work::default()
            )
            .within,
            Duration::from_mins(9)
        );
    }
}
