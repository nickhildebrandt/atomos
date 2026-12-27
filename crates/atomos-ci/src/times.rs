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
use crate::judge::{self, SLOW, Time, Verdict};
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
    /// How it is kept: `failed`, `hung`, or the judge's word on its time.
    pub kept: String,
    /// The judge's verdict on its processor time, where its jobs passed and
    /// spent one.
    pub verdict: Option<Verdict>,
}

impl Timed {
    /// Whether its time fails the run: a stage that compiles nothing whose
    /// processor time is none of its own.
    #[must_use]
    pub fn fails(&self) -> bool {
        !self.stage.compiles()
            && self
                .verdict
                .as_ref()
                .is_some_and(|verdict| verdict.verdict == SLOW)
    }
}

/// The times of every stage of `plan` whose jobs all ended, or one of
/// whose jobs failed or ran past its deadline, `done` in the plan's order,
/// each judged against the machine's `history` of stages before the run.
#[must_use]
pub fn timed(plan: &Plan, done: &[Done], history: &[Row]) -> Vec<Timed> {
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
                    let verdict = judge::judged(&runs, spent.as_secs_f64(), floor);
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
    commit: &str,
    (took, said): (Duration, &Said),
) -> Result<(), history::Error> {
    let tier = kept_word(plan.kept);
    let stages = directory.join(STAGES);
    for stage in timed {
        history::append(
            &stages,
            &Row {
                when: since_the_epoch(stage.ended),
                tier: tier.to_owned(),
                commit: commit.to_owned(),
                seconds: stage.wall.as_secs_f64(),
                result: stage.kept.clone(),
                name: plan.timed_as(stage.stage),
                processor: stage.processor.map(|spent| spent.as_secs_f64()),
            },
        )?;
    }
    let passed = done.iter().all(|done| done.outcome.succeeded());
    if plan.whole && passed {
        history::append(
            &stages,
            &Row {
                when: since_the_epoch(SystemTime::now()),
                tier: tier.to_owned(),
                commit: commit.to_owned(),
                seconds: took.as_secs_f64(),
                result: if said.failures.is_empty() {
                    deadline::PASSED
                } else {
                    SLOW
                }
                .to_owned(),
                name: format!("the {tier} tier"),
                processor: spent(done).map(|spent| spent.as_secs_f64()),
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

/// Whether `spent` is within `bound`: at the bound is within it.
#[must_use]
pub fn within(spent: Duration, bound: Duration) -> bool {
    spent <= bound
}

/// What a run's times say: a line for each stage the judge found above its
/// level or whose level moved, and stage 1's processor time against its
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
    for stage in timed {
        let Some(verdict) = &stage.verdict else {
            continue;
        };
        let spent = stage.processor.unwrap_or_default().as_secs_f64();
        let line = format!(
            "{}: {spent:.1} s of the processor, {}",
            stage.stage, verdict.words
        );
        match verdict.verdict {
            SLOW if stage.fails() => said.failures.push(line),
            SLOW => said.notes.push(format!(
                "{line}; said, not failed, for now (until M0.213): a stage that compiles \
                 spends what its build directory left it to compile"
            )),
            "high" | "moved" => said.notes.push(line),
            _ => {}
        }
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

    use super::{Bound, STAGE_ONE_GOAL, Unbounded, kept, loosened, said, spent, timed, within};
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
        }
    }

    /// A run of `stage` kept before, in the feature tier -- the one two
    /// stages of stage 2 and 1 named together are kept under -- of
    /// `processor`.
    fn before(when: u64, stage: &str, processor: f64) -> Row {
        Row {
            when: when.to_string(),
            tier: "feature".to_owned(),
            commit: "abc1234".to_owned(),
            seconds: processor * 3.0,
            result: "ok".to_owned(),
            name: stage.to_owned(),
            processor: Some(processor),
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
        let timed_within = timed(&whole, &within, &[]);
        let quick = said(
            &whole,
            &timed_within,
            &within,
            Duration::from_mins(10),
            Some(&goal),
        );
        assert_eq!(quick.failures, Vec::<String>::new());
        assert_eq!(
            quick.notes,
            [
                "the commit tier spent 59.9 s of the processor, its bound 60 s, in 600.0 s of the \
                 clock; its goal 60 s, which M0.213 steps it down to (the owner's grant of \
                 2026-12-23)"
            ]
        );
        // 60.1 s together on a quick clock of thirty seconds: above it.
        let over = passed(&whole, 30.0, each(60.1));
        let timed_over = timed(&whole, &over, &[]);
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
        assert_eq!(stepped.notes.len(), 1);
        // Not a whole run of the commit tier, or a job never accounted:
        // no bound weighed.
        let named = planned(&Asked {
            stages: vec![Stage::Lint],
            ..Asked::default()
        });
        let lint = passed(&named, 30.0, 100.0);
        assert_eq!(
            said(
                &named,
                &timed(&named, &lint, &[]),
                &lint,
                Duration::ZERO,
                Some(&goal)
            ),
            super::Said::default()
        );
        // A job that failed, or that the run ended: the rest spent part of
        // what they would have, and no bound is weighed.
        let mut failed = over.clone();
        failed[0].outcome = Outcome::Failed("it ended with status 1".to_owned());
        let failed_said = said(
            &whole,
            &timed(&whole, &failed, &[]),
            &failed,
            Duration::ZERO,
            Some(&goal),
        );
        assert_eq!(failed_said, super::Said::default());
        let mut unaccounted = over.clone();
        unaccounted[0].processor = None;
        assert_eq!(spent(&unaccounted), None);
        assert_eq!(
            said(
                &whole,
                &timed(&whole, &unaccounted, &[]),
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
        let at_level = timed(&named, &usual, &history);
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
            let judged = timed(&named, &slow, &history);
            assert_eq!(judged[0].kept, "slow", "{wall}");
            assert!(judged[0].fails(), "format compiles nothing");
            assert_eq!(
                judged[1].kept, "high",
                "{wall}: clippy's level is far higher"
            );
            let said = said(&named, &judged, &slow, Duration::ZERO, None);
            assert_eq!(
                said.failures,
                [
                    "format: 105.0 s of the processor, its level 15.0 s of 6, +19.5 spreads: no time of \
                  its own on this machine"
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
                &timed(&named, &loaded, &history),
                &loaded,
                Duration::ZERO,
                None
            ),
            super::Said::default()
        );
        // A stage that compiles, far above its level: said, not failed.
        let cold = vec![
            done(Outcome::Passed, 20.0, 15.0),
            done(Outcome::Passed, 900.0, 2_000.0),
        ];
        let judged = timed(&named, &cold, &history);
        assert_eq!(judged[1].kept, "slow");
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
        let on_its_alike = timed(&named, &twice, &alike);
        let beside_the_swings = timed(&named, &twice, &swinging);
        assert_eq!(on_its_alike[0].kept, "slow");
        assert_eq!(on_its_alike[0].verdict, beside_the_swings[0].verdict);
        assert!(beside_the_swings[0].fails());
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
        let stages = timed(&part, &ended, &rows);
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
            let stages = timed(&whole, &ended, &[]);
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
            timed(&whole, &ended, &[])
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
        let stages = timed(&whole, &ended, &[]);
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
            &timed(&whole, &all, &[]),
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
            &timed(&whole, &all, &[]),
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
            })
            .collect();
        let other = directory.path().join("other");
        kept(
            &whole,
            &never,
            &timed(&whole, &never, &[]),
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
                &timed(&whole, &all, &[]),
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
        let stages = timed(&whole, &ended, &[]);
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
