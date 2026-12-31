// SPDX-License-Identifier: Apache-2.0

//! Every absolute budget found judged where it fails (roadmap M0.503): the
//! record the `budgets` step keeps of each run, and the check that reads it.
//!
//! A shared machine never fails an absolute budget over its limit -- it
//! says it "not judged here" (measurement 0427) -- so the step of stage 3
//! that reserves its machine is the one place a budget fails. A day without
//! a run of the step, or a budget added to `ci/budgets.tsv` that no run has
//! judged yet, leaves budgets unjudged, and no gate would say so. So each
//! run of the step keeps what became of every absolute budget it was to
//! judge, in the machine's history beside its stages' times ([`FILE`],
//! read and written by the one reader and writer of a machine's histories,
//! [`crate::history`]): a row a budget, named by its scope as the table
//! writes it ([`Tested::scope`]), its result [`Judged::word`], and then the
//! step's own row, named [`STEP`], its result whether the step passed,
//! every row of the run ending at the same second on the same tree.
//!
//! The check ([`found`]) lists the absolute budgets of the table through
//! the stage's one reader of it ([`super::read`]) and finds each judged
//! within its bound in the last run of the step the record holds: the
//! last row named [`STEP`] and the rows of its second and tree. A test the
//! table gives more than one budget is run, and kept, once a budget: each
//! of them is judged by every row of its test in the run, the worst
//! counting, and the run must keep as many rows of it as the table lists
//! budgets. It is red,
//! naming each, for a budget that run did not judge within its bound -- not
//! run, failed, or never reached by a run that failed first --, for a last
//! run that ended more than [`WITHIN`] ago, for a record that holds no run
//! of the step, and for one that cannot be read. It runs where the step
//! ends, reading back the record it kept ([`concluded`]), so that no run
//! passes whose record the daily check cannot read; and once a day on the
//! release machine, the scheduled job `budgets-judged` ([`daily`],
//! `crate::schedule`), in a checkout of the newest line, which finds a day
//! without a run of the step, and a budget the line added that no run has
//! judged. A stage 3 that skipped the step is found where a day passes
//! without a run; one run of the step within a day on an older tree
//! passes the daily check, as the record says nothing of the trees stage 3
//! ran on without it.
//!
//! A budget the last run kept no row of is younger than that run, or
//! unjudged by it: which, the run's own tree says ([`Entered`]). One the
//! run's tree did not list yet -- added by a commit that landed after the
//! run began -- waits for its first run, due a day ([`WITHIN`]) after the
//! commit that added it, as the next day's run is: until then the check
//! says it waiting and is not red for it; after, red. One the run's tree
//! listed and the run kept no row of is red at once (assurance-r1 A1,
//! 2026-12-29: two budgets landed at 16:32 named red by a run that began
//! at 14:34 on an older tree).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_conformance::budgets::Tested;

use crate::history::{self, Row};
use crate::run::Outcome;

/// The file of a machine's history the step's record is kept in, beside
/// its stages' times ([`crate::times::STAGES`]).
pub const FILE: &str = "budgets-judged.tsv";

/// The name the step's own row is kept under: the stage's word.
pub const STEP: &str = "budgets";

/// How long ago the last run of the step may have ended: a day, so that a
/// day without one is red, as the roadmap's row M0.503 asks.
pub const WITHIN: Duration = Duration::from_hours(24);

/// How far after the check's own time the last run may have ended and
/// still be read, its age none: an hour, as far as a snapshot may be ahead
/// of the machine's clock (CONTRIBUTING §10, "The snapshots, portable
/// jobs") -- a clock set back a little is no fault of the record.
pub const AHEAD: Duration = Duration::from_hours(1);

/// Where a budget the last run kept no row of entered the table, against
/// that run's tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entered {
    /// The run's tree listed it already: the run was to judge it.
    Before,
    /// A commit after the run's tree added it, committed at this second
    /// since the epoch.
    After(u64),
}

/// Where a budget the last run kept no row of entered the table: asked
/// with the run's tree, by its name, the budget's scope, and how many
/// budgets of that scope the table lists before it -- a test the table
/// gives two budgets is kept a row each, and its second may be the younger.
pub type Entry<'a> = dyn Fn(&str, &str, usize) -> Result<Entered, Untold> + 'a;

/// Why where a budget entered the table cannot be told.
#[derive(Debug, thiserror::Error)]
pub enum Untold {
    /// Git cannot read the table at a revision: the run's tree is no tree
    /// of the checkout's history, or a commit cannot be read.
    #[error("{revision} cannot be read")]
    Unread {
        /// The revision, the run's tree or a commit.
        revision: String,
        /// Why.
        #[source]
        source: crate::repository::Error,
    },
    /// The table at a revision is out of its form.
    #[error("{} of {revision} is out of its form", super::LIST)]
    Unformed {
        /// The revision.
        revision: String,
        /// Why.
        #[source]
        source: super::Error,
    },
    /// Git cannot list the commits that changed the table.
    #[error("the commits that changed {} cannot be listed", super::LIST)]
    Unlisted(#[source] crate::repository::Error),
    /// No commit of the checkout's history lists the budget: the
    /// checkout's own change alone does.
    #[error(
        "no commit of the checkout's history lists it in {}: it is the checkout's own change",
        super::LIST
    )]
    Uncommitted,
}

/// A budget younger than the last run, waiting for its first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// Its scope, as the table writes it.
    pub scope: String,
    /// When the commit that added it was committed, in seconds since the
    /// epoch.
    pub entered: u64,
    /// When a run is to have judged it: a day after.
    pub due: u64,
}

/// What became of an absolute budget in a run of the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// Its program ran its test, told the machine was reserved for it, and
    /// passed it: judged within its bound on its runs alone, as too few
    /// alone fail it there.
    Kept,
    /// Its program ran its test and failed: judged over its bound, or
    /// failed before its judgement -- which its exit code does not tell
    /// apart, so that neither is counted judged within its bound.
    Failed,
    /// It was not run: the programs did not build, or none is its, its
    /// program does not list it or ignores it, could not be started, the
    /// step's time was spent, or the machine did not become quiet.
    Unjudged,
}

impl Judged {
    /// Every outcome, in the order of the enum.
    pub const ALL: [Self; 3] = [Self::Kept, Self::Failed, Self::Unjudged];

    /// The word its row's result is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Kept => crate::deadline::PASSED,
            Self::Failed => "failed",
            Self::Unjudged => "unjudged",
        }
    }

    /// The outcome a row's result `word` writes: none where it writes none.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|judged| judged.word() == word)
    }
}

/// What became of one absolute budget in a run of the step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// The budget's test.
    pub tested: Tested,
    /// What became of it.
    pub judged: Judged,
    /// What its program took of the clock; nought where none ran.
    pub took: Duration,
}

impl Judgement {
    /// A budget of the test `tested` not run.
    #[must_use]
    pub fn unjudged(tested: &Tested) -> Self {
        Self {
            tested: tested.clone(),
            judged: Judged::Unjudged,
            took: Duration::ZERO,
        }
    }
}

/// A run of the step as its record keeps it.
#[derive(Debug, Clone, PartialEq)]
pub struct Run<'a> {
    /// When it ended.
    pub ended: SystemTime,
    /// The tier its times are kept under, as the driver handed it.
    pub tier: &'a str,
    /// The tree it ran on, by its name, as the driver handed it.
    pub tree: &'a str,
    /// What the step took of the clock.
    pub took: Duration,
    /// Whether the step passed.
    pub passed: bool,
    /// What became of each absolute budget it was to judge, in the table's
    /// order: none where the table could not be read.
    pub budgets: &'a [Judgement],
}

/// The run `run` kept in the record at `path`: a row each of its budgets,
/// then its own, each ending at its second and on its tree.
///
/// # Errors
///
/// A record that cannot be made, read or written.
pub fn kept(path: &Path, run: &Run<'_>) -> Result<(), history::Error> {
    let when = history::when(run.ended);
    let row = |name: String, seconds: Duration, result: &str| Row {
        when: when.clone(),
        tier: run.tier.to_owned(),
        tree: run.tree.to_owned(),
        seconds: seconds.as_secs_f64(),
        result: result.to_owned(),
        name,
        processor: None,
        work: None,
        load: None,
    };
    for budget in run.budgets {
        history::append(
            path,
            &row(budget.tested.scope(), budget.took, budget.judged.word()),
        )?;
    }
    let result = if run.passed {
        Judged::Kept.word()
    } else {
        Judged::Failed.word()
    };
    history::append(path, &row(STEP.to_owned(), run.took, result))
}

/// Why the absolute budgets are not found judged: each a red of the check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unfound {
    /// The table of budgets could not be read, or a row of it is out of its
    /// form.
    #[error("{0}")]
    Unlisted(String),
    /// Nothing says where the machine's history is.
    #[error("the machine's history cannot be found: {0}")]
    Unplaced(String),
    /// The record holds no run of the step: there is none, or no row of it
    /// is the step's.
    #[error(
        "{} holds no run of the budgets step: no absolute budget is known judged on a machine \
         reserved for it; run stage 3's budgets step on the release machine",
        path.display()
    )]
    Unrecorded {
        /// The record.
        path: PathBuf,
    },
    /// The record cannot be read.
    #[error("{} cannot be read: {why}", path.display())]
    Unread {
        /// The record.
        path: PathBuf,
        /// Why, said whole.
        why: String,
    },
    /// The last run of the step ended more than [`WITHIN`] ago.
    #[error(
        "the last run of the budgets step ended {} h ago, at {ended} s since the epoch: more \
         than a day, so a day passed without the absolute budgets judged",
        age.as_secs() / 3600
    )]
    Stale {
        /// When it ended, in seconds since the epoch.
        ended: u64,
        /// How long ago.
        age: Duration,
    },
    /// An absolute budget the last run did not judge within its bound.
    #[error("{scope} was not judged within its bound in the last run of the budgets step: {why}")]
    Unjudged {
        /// Its scope, as the table writes it.
        scope: String,
        /// What the run kept of it, said.
        why: String,
    },
}

/// The last run of the step, found to have judged every absolute budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Last {
    /// When it ended, in seconds since the epoch.
    pub ended: u64,
    /// How long before the check.
    pub age: Duration,
    /// The tree it ran on, by its name.
    pub tree: String,
    /// How many absolute budgets it judged within their bounds.
    pub judged: usize,
    /// The budgets younger than it, each waiting for its first run within
    /// its day, in the table's order.
    pub waiting: Vec<Waiting>,
}

impl Last {
    /// What the check says of it.
    #[must_use]
    pub fn said(&self) -> String {
        let mut said = format!(
            "every absolute budget of {} judged within its bound in the last run of the budgets \
             step, {} h ago (at {} s since the epoch) on the tree {}: {}",
            super::LIST,
            self.age.as_secs() / 3600,
            self.ended,
            self.tree,
            self.judged
        );
        for waiting in &self.waiting {
            // Writing into a String cannot fail.
            let _ = write!(
                said,
                "; {} waits for its first run, due by {} (added at {}, after that run's tree)",
                waiting.scope,
                moment(waiting.due),
                moment(waiting.entered)
            );
        }
        said
    }
}

/// Every absolute budget of the test `listed` found judged within its
/// bound in the last run of the step the record `path` holds as `record`,
/// its rows, at `now`, in seconds since the epoch: the last run, or every
/// red, in the order of the module's words. A budget the run kept no row
/// of is asked of `entered`: one younger than the run's tree waits until a
/// day after the commit that added it.
///
/// # Errors
///
/// Every red: no run of the step, its end no number of seconds or more
/// than [`AHEAD`] after `now`, an end more than [`WITHIN`] before `now`,
/// and each listed budget its rows do not say kept: one whose test's rows
/// in the run are not all kept, or are fewer than the budgets the table
/// lists of the test -- where the run's tree listed it, or its day since
/// the commit that added it is over, or `entered` cannot tell.
pub fn found(
    listed: &[Tested],
    path: &Path,
    record: &[Row],
    now: u64,
    entered: &Entry<'_>,
) -> Result<Last, Vec<Unfound>> {
    let Some(step) = record.iter().rev().find(|row| row.name == STEP) else {
        return Err(vec![Unfound::Unrecorded {
            path: path.to_owned(),
        }]);
    };
    let unread = |why: String| {
        vec![Unfound::Unread {
            path: path.to_owned(),
            why,
        }]
    };
    let Ok(ended) = step.when.parse::<u64>() else {
        return Err(unread(format!(
            "its last run of the budgets step ended at {:?}, no number of seconds since the epoch",
            step.when
        )));
    };
    if ended.saturating_sub(now) > AHEAD.as_secs() {
        return Err(unread(format!(
            "its last run of the budgets step ended at {ended} s since the epoch, more than an \
             hour after now ({now} s): the machine's clock or the record is wrong"
        )));
    }
    let age = Duration::from_secs(now.saturating_sub(ended));
    let mut unfound = Vec::new();
    if age > WITHIN {
        unfound.push(Unfound::Stale { ended, age });
    }
    let of_the_run: Vec<&Row> = record
        .iter()
        .filter(|row| row.when == step.when && row.tree == step.tree)
        .collect();
    let step_passed = Judged::of(&step.result) == Some(Judged::Kept);
    let mut waiting = Vec::new();
    let mut listed_before: BTreeMap<String, usize> = BTreeMap::new();
    for tested in listed {
        let scope = tested.scope();
        let rows: Vec<&Row> = of_the_run
            .iter()
            .copied()
            .filter(|row| row.name == scope)
            .collect();
        let before = listed_before.entry(scope.clone()).or_default();
        let among_its_scope = *before;
        *before += 1;
        // A budget the run kept no row of: younger than the run, or not
        // judged by it.
        if rows.len() <= among_its_scope {
            match unkept(entered(&step.tree, &scope, among_its_scope), &scope, now) {
                Some(Ok(waits)) => {
                    waiting.push(waits);
                    continue;
                }
                Some(Err(red)) => {
                    unfound.push(red);
                    continue;
                }
                None => {}
            }
        }
        let why = match rows.iter().copied().max_by_key(|row| worse(row)) {
            None if step_passed => {
                "the run kept no row of it: it is no budget the run was to judge".to_owned()
            }
            None => "the run failed before it judged it".to_owned(),
            Some(_) if rows.len() <= among_its_scope => format!(
                "the run kept {} row(s) of its test, fewer than the table's budgets of it: one is \
                 no budget the run was to judge",
                rows.len()
            ),
            Some(row) => match Judged::of(&row.result) {
                Some(Judged::Kept) => continue,
                Some(Judged::Failed) => "its test failed there".to_owned(),
                Some(Judged::Unjudged) => "the run did not run its test".to_owned(),
                None => format!(
                    "the run kept it as {:?}, no outcome of a budget",
                    row.result
                ),
            },
        };
        unfound.push(Unfound::Unjudged { scope, why });
    }
    if unfound.is_empty() {
        Ok(Last {
            ended,
            age,
            tree: step.tree.clone(),
            judged: listed.len() - waiting.len(),
            waiting,
        })
    } else {
        Err(unfound)
    }
}

/// What becomes, at `now`, of the budget of `scope` the last run kept no
/// row of, where it `entered` the table: nothing here where the run's
/// tree listed it -- the run was to judge it --; waiting where a commit
/// after the tree added it within a day of `now`; red past that day, or
/// where it cannot be told.
fn unkept(
    entered: Result<Entered, Untold>,
    scope: &str,
    now: u64,
) -> Option<Result<Waiting, Unfound>> {
    let red = |why: String| {
        Err(Unfound::Unjudged {
            scope: scope.to_owned(),
            why,
        })
    };
    match entered {
        Ok(Entered::Before) => None,
        Ok(Entered::After(at)) => {
            let due = at.saturating_add(WITHIN.as_secs());
            Some(if now <= due {
                Ok(Waiting {
                    scope: scope.to_owned(),
                    entered: at,
                    due,
                })
            } else {
                red(format!(
                    "it was added at {}, after the run's tree, and no run has judged it by {}, a \
                     day after",
                    moment(at),
                    moment(due)
                ))
            })
        }
        Err(untold) => Some(red(format!(
            "the run kept no row of it, and whether the run's tree listed it cannot be told: {}",
            atomos_error::said(&untold)
        ))),
    }
}

/// The moment `seconds` since the epoch, as RFC 3339 writes it in UTC, and
/// the seconds beside it.
fn moment(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .map_or_else(
            || format!("{seconds} s since the epoch"),
            |moment| format!("{moment} ({seconds} s since the epoch)"),
        )
}

/// [`Entry`] of the repository at `root`, the newest line's checkout: the
/// run's tree read for the table, and where it did not list the budget,
/// the commit that added it found among those that changed the table --
/// the oldest of the newest ones that each list it.
///
/// # Errors
///
/// Git cannot read the run's tree -- it is no tree of the checkout's
/// history -- or the commits that changed the table; a table out of its
/// form at one of them; no commit lists the budget, which the checkout
/// alone holds.
pub fn entered(root: &Path, tree: &str, scope: &str, before: usize) -> Result<Entered, Untold> {
    let listing = |revision: &str| -> Result<usize, Untold> {
        let read =
            crate::repository::committed(root, revision, &[super::LIST]).map_err(|source| {
                Untold::Unread {
                    revision: revision.to_owned(),
                    source,
                }
            })?;
        let Some(bytes) = read.file(super::LIST) else {
            return Ok(0);
        };
        let budgets =
            super::read(&String::from_utf8_lossy(bytes)).map_err(|source| Untold::Unformed {
                revision: revision.to_owned(),
                source,
            })?;
        Ok(budgets
            .iter()
            .filter(|tested| tested.scope() == scope)
            .count())
    };
    if listing(tree)? > before {
        return Ok(Entered::Before);
    }
    let changes = crate::repository::changes(root, super::LIST).map_err(Untold::Unlisted)?;
    let mut added = None;
    for (commit, at) in changes {
        if listing(&commit)? <= before {
            break;
        }
        added = Some(at);
    }
    added.map(Entered::After).ok_or(Untold::Uncommitted)
}

/// How far a budget's `row` in a run is from judged within its bound, so
/// that of the rows a run keeps of one test -- one a budget of it, as the
/// table may give a test more than one -- the worst counts: kept, not run,
/// failed, and a word of no outcome, which the record says nothing true by.
fn worse(row: &Row) -> u8 {
    match Judged::of(&row.result) {
        Some(Judged::Kept) => 0,
        Some(Judged::Unjudged) => 1,
        Some(Judged::Failed) => 2,
        None => 3,
    }
}

/// The absolute budgets of the table of the repository at `root`, read by
/// the stage's one reader of it ([`super::read`]).
///
/// # Errors
///
/// A table that cannot be read or is out of its form.
fn absolute_budgets(root: &Path) -> Result<Vec<Tested>, Vec<Unfound>> {
    std::fs::read_to_string(root.join(super::LIST))
        .map_err(super::Error::Unread)
        .and_then(|text| super::read(&text))
        .map_err(|error| vec![Unfound::Unlisted(atomos_error::said(&error))])
}

/// [`found`] over the record at `path`, read, for the budgets `listed`, at
/// `now`.
///
/// # Errors
///
/// Every red [`found`] finds, or a record that cannot be read or is of an
/// older form.
fn in_record(
    path: &Path,
    listed: &[Tested],
    now: SystemTime,
    entry: &Entry<'_>,
) -> Result<Last, Vec<Unfound>> {
    let unread = |why: String| {
        vec![Unfound::Unread {
            path: path.to_owned(),
            why,
        }]
    };
    let record = history::read_file(path).map_err(|error| unread(atomos_error::said(&error)))?;
    if record.left_behind {
        return Err(unread(format!(
            "it is of an older form, its first line not the history's header {:?}",
            history::HEADER
        )));
    }
    found(listed, path, &record.kept, history::seconds(now), entry)
}

/// [`found`] over the table of the repository at `root` and the record at
/// `path`, both read, at `now`, the last run's tree the checkout's own --
/// as where the step ends, reading back the run it kept: every budget the
/// table lists, the run was to judge ([`Entered::Before`]).
///
/// # Errors
///
/// Every red [`found`] finds, or the one that kept it from looking: a
/// table that cannot be read or is out of its form, a record that cannot
/// be read or is of an older form.
pub fn checked(root: &Path, path: &Path, now: SystemTime) -> Result<Last, Vec<Unfound>> {
    in_record(path, &absolute_budgets(root)?, now, &|_, _, _| {
        Ok(Entered::Before)
    })
}

/// The step's end: its run `run` kept in the record at `path` and read back
/// by [`checked`] over the table of the repository at `root`, each line
/// said to `say` -- so that no run passes whose record the daily check
/// cannot read, or reads otherwise than the run judged. The step's
/// `outcome`; failed where the record could not be kept, or where the step
/// passed and the record read back has any red; a step that failed already
/// says what its record finds, and keeps its own failure.
#[must_use]
pub fn concluded(
    root: &Path,
    path: &Path,
    run: &Run<'_>,
    outcome: Outcome,
    say: &mut dyn FnMut(&str),
) -> Outcome {
    if let Err(error) = kept(path, run) {
        let why = format!(
            "the record of the run could not be kept: {}",
            atomos_error::said(&error)
        );
        say(&format!("  FAIL  budgets: {why}"));
        return Outcome::Failed(match outcome.failure() {
            Some(failure) => format!("{failure}; {why}"),
            None => format!("budgets: {why}"),
        });
    }
    match checked(root, path, run.ended) {
        Ok(last) => {
            say(&format!("the record read back: {}", last.said()));
            outcome
        }
        Err(unfound) if outcome.succeeded() => {
            let reds: Vec<String> = unfound.iter().map(|red| atomos_error::said(red)).collect();
            for red in &reds {
                say(&format!("  FAIL  budgets: {red}"));
            }
            Outcome::Failed(format!("budgets: {}", reds.join("; ")))
        }
        Err(unfound) => {
            for red in &unfound {
                say(&format!(
                    "the record read back: {}",
                    atomos_error::said(red)
                ));
            }
            outcome
        }
    }
}

/// The daily check: every absolute budget of the table of the repository
/// at `root` found judged in the record this machine's history keeps --
/// in the directory `ATOMOS_CI_HISTORY` names, or the one the driver keeps
/// for the machine's name ([`crate::history::Places`]), as its runs of
/// stage 3 kept it -- at `now`.
///
/// # Errors
///
/// Every red of [`checked`], or a history that cannot be found.
pub fn daily(root: &Path, now: SystemTime) -> Result<Last, Vec<Unfound>> {
    recorded(
        root,
        crate::machine::key_of(&crate::machine::Kernel::this()),
        &history::Places::from_environment(),
        now,
    )
}

/// [`daily`]'s check, of the machine keyed `key`, its history kept where
/// `places` say: the table first, so that a checkout of no table is red
/// for it wherever the history is.
///
/// # Errors
///
/// Every red of [`checked`], or a machine or history that cannot be found.
fn recorded(
    root: &Path,
    key: Result<String, crate::machine::Error>,
    places: &history::Places,
    now: SystemTime,
) -> Result<Last, Vec<Unfound>> {
    let listed = absolute_budgets(root)?;
    let unplaced = |why: String| vec![Unfound::Unplaced(why)];
    let key = key.map_err(|error| unplaced(atomos_error::said(&error)))?;
    let directory = places
        .directory(&key)
        .map_err(|error| unplaced(atomos_error::said(&error)))?;
    in_record(
        &directory.join(FILE),
        &listed,
        now,
        &|tree, scope, before| entered(root, tree, scope, before),
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use atomos_conformance::budgets::Tested;
    use atomos_directories::Directories;

    use super::{
        AHEAD, Entered, FILE, Judged, Judgement, Last, Run, STEP, Unfound, Untold, WITHIN, Waiting,
        checked, concluded, daily, entered, found, kept, recorded,
    };
    use crate::budgets::tests::{absolute, listed};
    use crate::history::{self, Places, Row};
    use crate::run::Outcome;

    /// The moment the checks of these tests are made at, in seconds since
    /// the epoch.
    const NOW: u64 = 2_000_000_000;

    /// The record these tests name in what the check says.
    const PATH: &str = "/history/budgets-judged.tsv";

    /// The test of an absolute budget, `name`, of `atomos-a`'s target
    /// `test/speed`.
    fn test_of(name: &str) -> Tested {
        Tested {
            krate: "atomos-a".to_owned(),
            target: "test/speed".to_owned(),
            test: name.to_owned(),
        }
    }

    /// The table's row of the absolute budget of [`test_of`] `name`.
    fn listed_as(name: &str) -> String {
        absolute(name, &format!("atomos-a/test/speed/{name}"))
    }

    /// A row of a run of the step that ended at `when` on the tree `tree`:
    /// `name`, `result`.
    fn record_row(when: u64, tree: &str, name: &str, result: &str) -> Row {
        Row {
            when: when.to_string(),
            tier: "release".to_owned(),
            tree: tree.to_owned(),
            seconds: 1.0,
            result: result.to_owned(),
            name: name.to_owned(),
            processor: None,
            work: None,
            load: None,
        }
    }

    /// The rows of a run of the step that ended at `when` on the tree `t`
    /// and passed: each budget of `budgets` with its outcome, then the
    /// step's own.
    fn record_of_run(when: u64, budgets: &[(&str, Judged)]) -> Vec<Row> {
        let mut rows: Vec<Row> = budgets
            .iter()
            .map(|(name, judged)| record_row(when, "t", &test_of(name).scope(), judged.word()))
            .collect();
        rows.push(record_row(when, "t", STEP, "ok"));
        rows
    }

    /// What the check finds of the budgets "one" and "two" in `record`, at
    /// [`NOW`]: the last run, or each red said.
    fn found_of_both(record: &[Row]) -> Result<Last, Vec<String>> {
        found_of(&[test_of("one"), test_of("two")], record)
    }

    /// What the check finds of the budgets `listed` at [`NOW`] in the
    /// record `record`, each budget it kept no row of in the run's tree,
    /// as each red says itself.
    fn found_of(listed: &[Tested], record: &[Row]) -> Result<Last, Vec<String>> {
        found(listed, Path::new(PATH), record, NOW, &|_, _, _| {
            Ok(Entered::Before)
        })
        .map_err(|unfound| unfound.iter().map(|red| atomos_error::said(red)).collect())
    }

    /// The red of the budget `name` of [`test_of`] not judged within its
    /// bound in the last run, for `why`.
    fn unjudged_said(name: &str, why: &str) -> String {
        format!(
            "test:atomos-a/test/speed/{name} was not judged within its bound in the last run of \
             the budgets step: {why}"
        )
    }

    /// A run of the step that ended `ago` before [`NOW`] on the tree `t`,
    /// `passed` or not, having judged `budgets`.
    fn run_of(budgets: &[Judgement], passed: bool, ago: Duration) -> Run<'_> {
        Run {
            ended: UNIX_EPOCH + Duration::from_secs(NOW) - ago,
            tier: "release",
            tree: "t",
            took: Duration::from_secs(90),
            passed,
            budgets,
        }
    }

    /// Verifies: REQ-CI-6141. Technique: round trip over every outcome.
    /// Oracle: every outcome's word read back as itself, and the step's row
    /// named as the stage is.
    #[test]
    fn each_outcome_of_a_budget_is_kept_by_its_word() {
        for judged in Judged::ALL {
            assert_eq!(Judged::of(judged.word()), Some(judged));
        }
        assert_eq!(Judged::ALL.map(Judged::word), ["ok", "failed", "unjudged"]);
        assert_eq!(Judged::of("hung"), None);
        assert_eq!(STEP, crate::model::Stage::Budgets.word());
    }

    /// Verifies: REQ-CI-6141. Technique: decision table -- the conditions:
    /// a run of the step recorded; its end a number; its end not more than
    /// an hour after now; its age within a day -- each condition's MC/DC
    /// pair the green row against the row that differs in it alone;
    /// boundary of the age, a second either side of a day, and of the end
    /// ahead of now, a second either side of an hour. Oracle:
    /// specification -- green only where every condition holds, and each
    /// red named.
    #[test]
    fn the_budgets_are_found_judged_only_in_a_recorded_run_that_ended_within_a_day() {
        let both = [("one", Judged::Kept), ("two", Judged::Kept)];
        let at = |age: u64| NOW - age;
        // Every condition holds: green, saying the run.
        let last = found_of_both(&record_of_run(at(3600), &both));
        assert_eq!(
            last,
            Ok(Last {
                ended: at(3600),
                age: Duration::from_hours(1),
                tree: "t".to_owned(),
                judged: 2,
                waiting: Vec::new(),
            })
        );
        assert_eq!(
            last.map(|last| last.said()),
            Ok(format!(
                "every absolute budget of ci/budgets.tsv judged within its bound in the last run \
                 of the budgets step, 1 h ago (at {} s since the epoch) on the tree t: 2",
                at(3600)
            ))
        );
        // No record at all, or one with no run of the step: red.
        let unrecorded = Err(vec![format!(
            "{PATH} holds no run of the budgets step: no absolute budget is known judged on a \
             machine reserved for it; run stage 3's budgets step on the release machine"
        )]);
        assert_eq!(found_of_both(&[]), unrecorded);
        let budgets_alone = [record_row(at(60), "t", &test_of("one").scope(), "ok")];
        assert_eq!(found_of_both(&budgets_alone), unrecorded);
        // A run whose end is no number: the record cannot be read.
        let mut undated = record_of_run(at(60), &both);
        for row in &mut undated {
            row.when = "yesterday".to_owned();
        }
        assert_eq!(
            found_of_both(&undated),
            Err(vec![format!(
                "{PATH} cannot be read: its last run of the budgets step ended at \"yesterday\", \
                 no number of seconds since the epoch"
            )])
        );
        // An end ahead of now: none old up to an hour, unreadable past it.
        let hour = AHEAD.as_secs();
        for ahead in [1, hour - 1, hour] {
            let read = found_of_both(&record_of_run(NOW + ahead, &both));
            assert_eq!(read.map(|last| last.age), Ok(Duration::ZERO), "{ahead}");
        }
        assert_eq!(
            found_of_both(&record_of_run(NOW + hour + 1, &both)),
            Err(vec![format!(
                "{PATH} cannot be read: its last run of the budgets step ended at {} s since the \
                 epoch, more than an hour after now ({NOW} s): the machine's clock or the record \
                 is wrong",
                NOW + hour + 1
            )])
        );
        // A second less than a day and a day to the second are within it;
        // a second more is not.
        let day = WITHIN.as_secs();
        assert!(found_of_both(&record_of_run(at(day - 1), &both)).is_ok());
        assert!(found_of_both(&record_of_run(at(day), &both)).is_ok());
        assert_eq!(
            found_of_both(&record_of_run(at(day + 1), &both)),
            Err(vec![format!(
                "the last run of the budgets step ended 24 h ago, at {} s since the epoch: more \
                 than a day, so a day passed without the absolute budgets judged",
                at(day + 1)
            )])
        );
    }

    /// Verifies: REQ-CI-6141. Technique: decision table -- each listed
    /// budget's row in the last run and its outcome, kept, failed, not
    /// run, a word of no outcome, none in a run that failed, and every red
    /// at once. Oracle: specification -- a budget is judged only where the
    /// last run kept it within its bound, and each other is named with
    /// what the run kept of it.
    #[test]
    fn each_budget_is_found_judged_only_where_the_last_run_kept_it_within_its_bound() {
        let at = |age: u64| NOW - age;
        let mixed = record_of_run(
            at(60),
            &[("one", Judged::Failed), ("two", Judged::Unjudged)],
        );
        assert_eq!(
            found_of_both(&mixed),
            Err(vec![
                unjudged_said("one", "its test failed there"),
                unjudged_said("two", "the run did not run its test"),
            ])
        );
        let mut hung = record_of_run(at(60), &[("one", Judged::Kept), ("two", Judged::Kept)]);
        hung[1].result = "hung".to_owned();
        assert_eq!(
            found_of_both(&hung),
            Err(vec![unjudged_said(
                "two",
                "the run kept it as \"hung\", no outcome of a budget"
            )])
        );
        // A run that failed before it judged any -- its table unread, its
        // machine never quiet -- kept its own row alone.
        let failed_first = [record_row(at(60), "t", STEP, "failed")];
        assert_eq!(
            found_of_both(&failed_first),
            Err(vec![
                unjudged_said("one", "the run failed before it judged it"),
                unjudged_said("two", "the run failed before it judged it"),
            ])
        );
        // Every red at once: a stale run that judged one of the two.
        let stale = found_of_both(&record_of_run(
            at(WITHIN.as_secs() * 2),
            &[("one", Judged::Kept)],
        ));
        assert_eq!(
            stale.map_err(|reds| reds.len()),
            Err(2),
            "stale, and the budget it kept no row of"
        );
    }

    /// Verifies: REQ-CI-6141. Technique: decision table -- two budgets of
    /// one test, each pair of outcomes of their rows in both orders (kept
    /// and kept; kept and failed; not run and failed; kept and not run;
    /// failed and a word of no outcome), and a run that kept one row of the
    /// two. Oracle: specification -- each budget of the test is judged by
    /// the worst of its rows, whatever their order, and the run must keep a
    /// row a budget.
    #[test]
    fn a_test_given_two_budgets_is_judged_by_the_worst_of_its_rows_in_either_order() {
        let twice = [test_of("one"), test_of("one")];
        let of = |results: &[&str]| {
            let mut rows: Vec<Row> = results
                .iter()
                .map(|result| record_row(NOW - 60, "t", &test_of("one").scope(), result))
                .collect();
            rows.push(record_row(NOW - 60, "t", STEP, "ok"));
            found(&twice, Path::new(PATH), &rows, NOW, &|_, _, _| {
                Ok(Entered::Before)
            })
            .map(|last| last.judged)
            .map_err(|unfound| {
                unfound
                    .iter()
                    .map(|red| atomos_error::said(red))
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(of(&["ok", "ok"]), Ok(2));
        for (first, second, why) in [
            ("ok", "failed", "its test failed there"),
            ("unjudged", "failed", "its test failed there"),
            ("ok", "unjudged", "the run did not run its test"),
            (
                "failed",
                "hung",
                "the run kept it as \"hung\", no outcome of a budget",
            ),
        ] {
            for order in [[first, second], [second, first]] {
                assert_eq!(
                    of(&order),
                    Err(vec![unjudged_said("one", why); 2]),
                    "{order:?}"
                );
            }
        }
        // One row for the two budgets: the second is none the run judged.
        assert_eq!(
            of(&["ok"]),
            Err(vec![unjudged_said(
                "one",
                "the run kept 1 row(s) of its test, fewer than the table's budgets of it: one is \
                 no budget the run was to judge"
            )])
        );
    }

    /// Verifies: REQ-CI-6141. Technique: decision table -- the check's
    /// breaker, a budget added to the table alone, which only a run before
    /// the last judged; a row of it on another tree or at another second
    /// than the last run's; rows of a later run cut off before its own row.
    /// Oracle: specification -- only the last whole run counts, by its
    /// second and its tree.
    #[test]
    fn a_budget_added_to_the_table_alone_is_red_and_only_the_last_whole_run_counts() {
        let mut record = record_of_run(NOW - 7200, &[("one", Judged::Kept), ("two", Judged::Kept)]);
        record.extend(record_of_run(NOW - 3600, &[("one", Judged::Kept)]));
        assert!(found_of(&[test_of("one")], &record).is_ok());
        // The breaker: "two" added to the table alone, judged by a run
        // before the last only.
        let never = unjudged_said(
            "two",
            "the run kept no row of it: it is no budget the run was to judge",
        );
        assert_eq!(found_of_both(&record), Err(vec![never.clone()]));
        // A row of it at the last run's second on another tree, or on its
        // tree at another second, is no row of that run.
        let two = test_of("two").scope();
        for stray in [
            record_row(NOW - 3600, "other", &two, "ok"),
            record_row(NOW - 3599, "t", &two, "ok"),
        ] {
            let mut strayed = record.clone();
            strayed.insert(strayed.len() - 1, stray);
            assert_eq!(found_of_both(&strayed), Err(vec![never.clone()]));
        }
        // A run cut off as it kept its rows -- a budget's row of a later
        // second, and no step's row after it: the last whole run counts.
        let mut cut = record.clone();
        cut.push(record_row(NOW - 60, "t", &two, "failed"));
        assert_eq!(found_of_both(&cut), Err(vec![never]));
        assert!(found_of(&[test_of("one")], &cut).is_ok());
    }

    /// What the check finds of the budgets "one" and "two" at `now` in a
    /// run that ended an hour before [`NOW`] and kept a row of "one"
    /// alone, "two" having entered the table as `entered` says -- `None`
    /// where that cannot be told: the last run, or each red said. Asked of
    /// "two" alone, with the run's tree.
    fn found_where_two_entered(entered: Option<Entered>, now: u64) -> Result<Last, Vec<String>> {
        let record = record_of_run(NOW - 3600, &[("one", Judged::Kept)]);
        let asked = std::cell::RefCell::new(Vec::new());
        let found = found(
            &[test_of("one"), test_of("two")],
            Path::new(PATH),
            &record,
            now,
            &|tree: &str, scope: &str, before: usize| {
                asked
                    .borrow_mut()
                    .push((tree.to_owned(), scope.to_owned(), before));
                entered.ok_or(Untold::Uncommitted)
            },
        )
        .map_err(|unfound| {
            unfound
                .iter()
                .map(|red| atomos_error::said(red))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            asked.into_inner(),
            [("t".to_owned(), test_of("two").scope(), 0)]
        );
        found
    }

    /// Verifies: REQ-CI-6141. Technique: boundary value analysis -- a
    /// budget the last run kept no row of, added after the run's tree:
    /// during the run, and after it; a second either side of the day after
    /// its commit, and of the run's own day. Oracle: specification
    /// (assurance-r1 A1, 2026-12-29) -- it waits for its first run
    /// until a day after its commit, to the second, said with its due
    /// time, and is red a second later; the run's own day is red where it
    /// is over, whatever waits.
    #[test]
    fn a_budget_younger_than_the_last_run_waits_a_day_after_its_commit() {
        let day = WITHIN.as_secs();
        let stale = |now: u64| {
            format!(
                "the last run of the budgets step ended {} h ago, at {} s since the epoch: more \
                 than a day, so a day passed without the absolute budgets judged",
                (now - (NOW - 3600)) / 3600,
                NOW - 3600
            )
        };
        let late = |entered: u64| {
            unjudged_said(
                "two",
                &format!(
                    "it was added at {}, after the run's tree, and no run has judged it by {}, a \
                     day after",
                    super::moment(entered),
                    super::moment(entered + day)
                ),
            )
        };
        // Added half an hour before the run ended -- after its tree, in
        // the hours the run took.
        let during = NOW - 5400;
        for now in [NOW, during + day - 1, during + day] {
            let last = found_where_two_entered(Some(Entered::After(during)), now).expect("waits");
            assert_eq!(
                (last.judged, last.waiting.clone()),
                (
                    1,
                    vec![Waiting {
                        scope: test_of("two").scope(),
                        entered: during,
                        due: during + day
                    }]
                )
            );
            assert!(
                last.said().ends_with(&format!(
                    ": 1; test:atomos-a/test/speed/two waits for its first run, due by {} (added \
                     at {}, after that run's tree)",
                    super::moment(during + day),
                    super::moment(during)
                )),
                "{}",
                last.said()
            );
        }
        assert_eq!(
            found_where_two_entered(Some(Entered::After(during)), during + day + 1),
            Err(vec![late(during)])
        );
        // Added half an hour after the run ended: it waits; at its due
        // second the run's own day is over, which is red, and it is not.
        let after = NOW - 1800;
        assert_eq!(
            found_where_two_entered(Some(Entered::After(after)), NOW)
                .map(|last| last.waiting.len()),
            Ok(1)
        );
        assert_eq!(
            found_where_two_entered(Some(Entered::After(after)), after + day),
            Err(vec![stale(after + day)])
        );
        assert_eq!(
            found_where_two_entered(Some(Entered::After(after)), after + day + 1),
            Err(vec![stale(after + day + 1), late(after)])
        );
        assert_eq!(
            super::moment(1_767_000_000),
            "2025-12-29T09:20:00Z (1767000000 s since the epoch)"
        );
        assert_eq!(
            super::moment(u64::MAX),
            format!("{} s since the epoch", u64::MAX)
        );
    }

    /// Verifies: REQ-CI-6141. Technique: equivalence partitioning -- a
    /// budget the last run kept no row of that its tree listed, one of no
    /// answer, a test's second budget added after the run. Oracle:
    /// specification (assurance-r1 A1, 2026-12-29) -- the first red at once an hour
    /// after the run, the second red saying why, the third asked as the
    /// second of its scope and waiting.
    #[test]
    fn a_budget_the_run_s_tree_listed_is_red_at_once_and_one_of_no_answer_says_why() {
        assert_eq!(
            found_where_two_entered(Some(Entered::Before), NOW),
            Err(vec![unjudged_said(
                "two",
                "the run kept no row of it: it is no budget the run was to judge"
            )])
        );
        assert_eq!(
            found_where_two_entered(None, NOW),
            Err(vec![unjudged_said(
                "two",
                "the run kept no row of it, and whether the run's tree listed it cannot be \
                 told: no commit of the checkout's history lists it in ci/budgets.tsv: it is the \
                 checkout's own change"
            )])
        );
        let record = record_of_run(NOW - 3600, &[("one", Judged::Kept)]);
        let one = test_of("one").scope();
        let found = found(
            &[test_of("one"), test_of("one")],
            Path::new(PATH),
            &record,
            NOW,
            &|_, scope, before| {
                assert_eq!((scope, before), (one.as_str(), 1));
                Ok(Entered::After(NOW - 1800))
            },
        );
        assert_eq!(
            found.map(|last| (last.judged, last.waiting.len())),
            Ok((1, 1))
        );
    }

    /// Git asked in `root` at the moment `at`, as committer and author,
    /// which must agree: what it said, trimmed.
    fn git_at(root: &Path, arguments: &[&str], at: &str) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args(
                [
                    "-c",
                    "user.name=atomos",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                ]
                .iter()
                .chain(arguments),
            )
            .env("GIT_COMMITTER_DATE", at)
            .env("GIT_AUTHOR_DATE", at)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .current_dir(root)
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(said.status.success(), "git {arguments:?}");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// Verifies: REQ-CI-6141. Technique: scenario -- a repository whose
    /// first commit has no table, a commit that lays it with one budget, a
    /// run's tree taken at each, a second budget and a second budget of
    /// the first test added by later commits; a tree the history does not
    /// hold; a budget the checkout alone lists; a table out of its form; a
    /// repository of a tree and no commit. Oracle: Git's own record of the
    /// commits -- the run's tree's budgets are before it, each later one
    /// entered when the commit that added it was committed; what Git
    /// cannot answer for is said so.
    #[test]
    fn a_budget_enters_the_table_when_the_commit_that_added_it_was_committed() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let commit = |rows: Option<&str>, at: &str| {
            match rows {
                Some(rows) => listed(root, rows),
                None => std::fs::write(root.join("README"), at).expect("written"),
            }
            git_at(root, &["add", "."], at);
            git_at(root, &["commit", "-q", "-m", "the table"], at);
            git_at(root, &["rev-parse", "HEAD^{tree}"], at)
        };
        atomos_testkit::repository::made(root, &[]);
        let (one, two) = (listed_as("one"), listed_as("two"));
        let untabled = commit(None, "@1600000000 +0000");
        let tree = commit(Some(&one), "@1700000000 +0000");
        commit(Some(&format!("{one}{two}")), "@1700007200 +0000");
        let again = absolute("one-again", "atomos-a/test/speed/one");
        commit(Some(&format!("{one}{two}{again}")), "@1700010800 +0000");
        let scope = |name: &str| test_of(name).scope();
        let said = |entered: Result<Entered, Untold>| {
            entered.map_err(|untold| atomos_error::said(&untold))
        };
        assert_eq!(
            said(entered(root, &tree, &scope("one"), 0)),
            Ok(Entered::Before)
        );
        assert_eq!(
            said(entered(root, &tree, &scope("two"), 0)),
            Ok(Entered::After(1_700_007_200))
        );
        assert_eq!(
            said(entered(root, &tree, &scope("one"), 1)),
            Ok(Entered::After(1_700_010_800))
        );
        // A run's tree before the table was laid lists nothing.
        assert_eq!(
            said(entered(root, &untabled, &scope("one"), 0)),
            Ok(Entered::After(1_700_000_000))
        );
        let unknown = said(entered(root, &"0".repeat(40), &scope("two"), 0));
        assert!(
            unknown
                .as_ref()
                .is_err_and(|why| why.starts_with(&format!("{} cannot be read: ", "0".repeat(40)))),
            "{unknown:?}"
        );
        assert_eq!(
            said(entered(root, &tree, &scope("three"), 0)),
            Err(
                "no commit of the checkout's history lists it in ci/budgets.tsv: it is the \
                 checkout's own change"
                    .to_owned()
            )
        );
        // A table out of its form at a commit after the run's tree.
        commit(
            Some(&format!("{one}{two}{}", absolute("bad", "no-test"))),
            "@1700014400 +0000",
        );
        let malformed = said(entered(root, &tree, &scope("two"), 0));
        assert!(
            malformed
                .as_ref()
                .is_err_and(|why| why.starts_with("ci/budgets.tsv of ")
                    && why.contains(" is out of its form: ")),
            "{malformed:?}"
        );
        // A tree and no commit: the commits that changed the table cannot
        // be listed.
        let bare = tempfile::tempdir().expect("a directory");
        atomos_testkit::repository::made(bare.path(), &[]);
        listed(bare.path(), &one);
        git_at(bare.path(), &["add", "."], "@1000000000 +0000");
        let written = git_at(bare.path(), &["write-tree"], "@1000000000 +0000");
        let unlisted = said(entered(bare.path(), &written, &scope("two"), 0));
        assert!(
            unlisted
                .as_ref()
                .is_err_and(|why| why
                    .starts_with("the commits that changed ci/budgets.tsv cannot be listed: ")),
            "{unlisted:?}"
        );
    }

    /// Verifies: REQ-CI-6141. Technique: scenario -- a run kept by the
    /// step's writer and read back through the history's one reader, the
    /// table read from a repository: a table that cannot be read, no
    /// record, one of an older form, one that is a directory, a record
    /// kept in full, a table out of its form. Oracle: specification --
    /// what the step keeps is what the check finds.
    #[test]
    fn a_run_kept_by_the_step_is_read_back_by_the_check() {
        let root = tempfile::tempdir().expect("a directory");
        let record = root.path().join("history").join(FILE);
        let now = UNIX_EPOCH + Duration::from_secs(NOW);
        let red = |root: &Path| {
            checked(root, &record, now).map_err(|reds| {
                reds.iter()
                    .map(|red| atomos_error::said(red))
                    .collect::<Vec<_>>()
            })
        };
        // No table.
        let unlisted = red(root.path());
        assert!(
            unlisted
                .as_ref()
                .is_err_and(|reds| reds.len() == 1
                    && reds[0].starts_with("ci/budgets.tsv could not be read")),
            "{unlisted:?}"
        );
        listed(root.path(), &listed_as("one"));
        // No record yet.
        assert!(matches!(
            checked(root.path(), &record, now).err().as_deref(),
            Some([Unfound::Unrecorded { .. }])
        ));
        // A record of an older form.
        std::fs::create_dir_all(record.parent().expect("a directory")).expect("made");
        std::fs::write(&record, "an older form\n").expect("written");
        let older = red(root.path());
        assert!(
            older.as_ref().is_err_and(|reds| reds.len() == 1
                && reds[0].ends_with(&format!(
                    "cannot be read: it is of an older form, its first line not the history's \
                     header {:?}",
                    history::HEADER
                ))),
            "{older:?}"
        );
        // A record that is a directory cannot be read at all.
        std::fs::remove_file(&record).expect("removed");
        std::fs::create_dir(&record).expect("made");
        assert!(matches!(
            checked(root.path(), &record, now).err().as_deref(),
            Some([Unfound::Unread { .. }])
        ));
        std::fs::remove_dir(&record).expect("removed");
        // The step's writer keeps a run; the check finds it.
        let budgets = [Judgement {
            took: Duration::from_secs(3),
            judged: Judged::Kept,
            ..Judgement::unjudged(&test_of("one"))
        }];
        let run = Run {
            tree: "4b825dc6",
            ..run_of(&budgets, true, Duration::from_secs(60))
        };
        kept(&record, &run).expect("kept");
        assert_eq!(
            checked(root.path(), &record, now).map(|last| (last.tree, last.judged)),
            Ok(("4b825dc6".to_owned(), 1))
        );
        let rows = history::read_file(&record).expect("read").kept;
        assert_eq!(
            rows.iter()
                .map(|row| (row.name.as_str(), row.result.as_str(), row.seconds))
                .collect::<Vec<_>>(),
            [
                ("test:atomos-a/test/speed/one", "ok", 3.0),
                ("budgets", "ok", 90.0)
            ]
        );
        assert!(rows.iter().all(|row| row.when == (NOW - 60).to_string()
            && row.tier == "release"
            && row.tree == "4b825dc6"));
        // A table whose row is out of its form: a class there is none of.
        listed(root.path(), &listed_as("one").replace("cpu-gate", "gate"));
        assert!(matches!(
            checked(root.path(), &record, now).err().as_deref(),
            Some([Unfound::Unlisted(_)])
        ));
    }

    /// Verifies: REQ-CI-6141. Technique: partition (a step that passed and
    /// keeps a record that finds every budget, one that says it passed and
    /// judged none, one that failed, a record that cannot be kept after a
    /// pass and after a failure, at a budget's row and at the step's).
    /// Oracle: specification -- the step's end reads back what it kept,
    /// failing a pass its record does not bear out, and never hiding its
    /// own failure.
    #[test]
    fn the_step_reads_back_what_it_kept_and_fails_where_the_record_does_not_bear_it_out() {
        let root = tempfile::tempdir().expect("a directory");
        listed(root.path(), &listed_as("one"));
        let record = root.path().join("history").join(FILE);
        let one = |judged: Judged| {
            [Judgement {
                judged,
                ..Judgement::unjudged(&test_of("one"))
            }]
        };
        let ago = Duration::from_secs(60);
        let judged_one = one(Judged::Kept);
        let mut said = Vec::new();
        assert_eq!(
            concluded(
                root.path(),
                &record,
                &run_of(&judged_one, true, ago),
                Outcome::Passed,
                &mut |line| said.push(line.to_owned())
            ),
            Outcome::Passed
        );
        assert!(
            said.iter()
                .any(|line| line.starts_with("the record read back: every absolute budget")),
            "{said:?}"
        );
        // A step that says it passed and judged nothing: its record finds
        // the budget unjudged, and fails it.
        let mut said = Vec::new();
        let unborne = concluded(
            root.path(),
            &record,
            &run_of(&[], true, ago / 2),
            Outcome::Passed,
            &mut |line| said.push(line.to_owned()),
        );
        assert_eq!(
            unborne,
            Outcome::Failed(format!(
                "budgets: {}",
                unjudged_said(
                    "one",
                    "the run kept no row of it: it is no budget the run was to judge"
                )
            ))
        );
        assert!(
            said.iter()
                .any(|line| line.starts_with("  FAIL  budgets: "))
        );
        // A step that failed keeps its failure, and says what its record
        // finds.
        let failed_one = one(Judged::Failed);
        let own = Outcome::Failed("budgets: atomos-a test/speed one failed (exit 101)".to_owned());
        let mut said = Vec::new();
        assert_eq!(
            concluded(
                root.path(),
                &record,
                &run_of(&failed_one, false, ago / 3),
                own.clone(),
                &mut |line| said.push(line.to_owned())
            ),
            own
        );
        assert_eq!(
            said,
            [format!(
                "the record read back: {}",
                unjudged_said("one", "its test failed there")
            )]
        );
        // A record that cannot be kept -- its directory a file -- fails the
        // step, after any failure of its own: at a budget's row, or at the
        // step's own where it judged none.
        let unkept = root.path().join("ci/budgets.tsv/record.tsv");
        for (outcome, budgets, begins) in [
            (
                Outcome::Passed,
                &judged_one[..],
                "budgets: the record of the run could not be kept: ",
            ),
            (
                own,
                &[],
                "budgets: atomos-a test/speed one failed (exit 101); the record of the run could \
                 not be kept: ",
            ),
        ] {
            let mut said = Vec::new();
            let unkept = concluded(
                root.path(),
                &unkept,
                &run_of(budgets, true, ago),
                outcome,
                &mut |line| said.push(line.to_owned()),
            );
            assert!(
                matches!(&unkept, Outcome::Failed(why) if why.starts_with(begins)),
                "{unkept:?}"
            );
            assert!(
                said.iter()
                    .any(|line| line.starts_with("  FAIL  budgets: the record"))
            );
        }
    }

    /// Verifies: REQ-CI-6141. Technique: partition (a checkout of no table,
    /// a machine whose name cannot be read, a history nothing places, one
    /// the environment names holding a record, this machine's own).
    /// Oracle: specification -- the daily check reads the table first, and
    /// the record where the machine's runs keep it.
    #[test]
    fn the_daily_check_reads_the_record_where_the_machine_s_runs_keep_it() {
        let root = tempfile::tempdir().expect("a directory");
        let now = UNIX_EPOCH + Duration::from_secs(NOW);
        let key = || Ok("atomos-build4".to_owned());
        let nowhere = Places {
            named: None,
            directories: Directories::of(|_| None),
        };
        let reds = |found: Result<Last, Vec<Unfound>>| {
            found.map_err(|reds| {
                reds.iter()
                    .map(|red| atomos_error::said(red))
                    .collect::<Vec<_>>()
            })
        };
        // A checkout of no table is red for it, wherever the history is --
        // this machine's own, as the job finds it, among them.
        assert!(matches!(
            recorded(root.path(), key(), &nowhere, now).err().as_deref(),
            Some([Unfound::Unlisted(_)])
        ));
        assert!(matches!(
            daily(root.path(), SystemTime::now()).err().as_deref(),
            Some([Unfound::Unlisted(_)])
        ));
        listed(root.path(), &listed_as("one"));
        let unnamed = Err(crate::machine::Error::NoHostname {
            path: "/proc/sys/kernel/hostname".to_owned(),
            name: "-".to_owned(),
        });
        assert_eq!(
            reds(recorded(root.path(), unnamed, &nowhere, now)),
            Err(vec![
                "the machine's history cannot be found: /proc/sys/kernel/hostname says \"-\", \
                 which is no host name (RFC 1123) to keep the machine's times under"
                    .to_owned()
            ])
        );
        let homeless = reds(recorded(root.path(), key(), &nowhere, now));
        assert!(
            homeless.as_ref().is_err_and(|reds| reds.len() == 1
                && reds[0].starts_with("the machine's history cannot be found: no place")),
            "{homeless:?}"
        );
        // The history the environment names: the record kept there found.
        let history = root.path().join("history");
        let named = Places {
            named: Some(history.clone()),
            directories: Directories::of(|_| None),
        };
        let budgets = [Judgement {
            judged: Judged::Kept,
            ..Judgement::unjudged(&test_of("one"))
        }];
        kept(
            &history.join(FILE),
            &run_of(&budgets, true, Duration::from_secs(60)),
        )
        .expect("kept");
        assert_eq!(
            recorded(root.path(), key(), &named, now).map(|last| last.judged),
            Ok(1)
        );
        // A budget the run kept no row of: Git is asked whether the run's
        // tree listed it, and a checkout that is no repository cannot say.
        listed(
            root.path(),
            &format!("{}{}", listed_as("one"), listed_as("two")),
        );
        let untold = reds(recorded(root.path(), key(), &named, now));
        assert!(
            untold.as_ref().is_err_and(|reds| reds.len() == 1
                && reds[0].contains("whether the run's tree listed it cannot be told")),
            "{untold:?}"
        );
    }

    /// Verifies: REQ-CI-6141. Technique: specification walk of the job's
    /// definition -- its command, its row of the table, its place and
    /// schedule -- and partition of what its check finds (the last run, two
    /// reds, a checkout of no table). Oracle: specification -- the release
    /// VM's daily job, installed by no gate machine, saying the last run
    /// or failing with each red said.
    #[test]
    fn the_budgets_judged_job_is_the_release_vm_s_daily_check_and_fails_on_each_red() {
        use atomos_output::Output;

        use crate::schedule::{
            BUDGETS_JUDGED, Command, Failed, Misused, Place, Schedule, budgets_judged, installed,
            read, run, table,
        };
        use crate::snapshot::adopted::Given;
        let job = &BUDGETS_JUDGED;
        assert_eq!(job.command(), "cargo xtask schedule run budgets-judged");
        assert_eq!(
            read(&["run".to_owned(), job.name.to_owned()]),
            Ok(Command::Run(job, Given::Recorded))
        );
        assert_eq!(
            read(&["check".to_owned(), job.name.to_owned()]),
            Err(Misused::NoSnapshot(job.name.to_owned()))
        );
        assert!(table().contains(&format!(
            "| {} | `{}`: finds every absolute budget",
            job.title,
            job.command()
        )));
        assert_eq!(
            (job.place, job.schedule),
            (Place::ReleaseVm, Schedule::Every { hours: 24 })
        );
        assert!(
            installed(Path::new("/l"), Path::new("/u"))
                .iter()
                .all(|(path, _)| !path.to_string_lossy().contains(job.name))
        );
        let output = Output::new(false);
        let last = Last {
            ended: 1,
            age: std::time::Duration::from_hours(1),
            tree: "t".to_owned(),
            judged: 4,
            waiting: Vec::new(),
        };
        assert!(budgets_judged(Ok(last), &output).is_ok());
        let reds = vec![
            Unfound::Unplaced("no place".to_owned()),
            Unfound::Unlisted("no table".to_owned()),
        ];
        let failed = budgets_judged(Err(reds), &output).expect_err("two reds");
        assert_eq!(
            atomos_error::said(&failed),
            "2 finding(s) of the absolute budgets' record, each said above: every absolute \
             budget is judged on the release machine by stage 3's budgets step, at least once a \
             day (roadmap M0.503)"
        );
        // Run here, in the crate's directory, which holds no table.
        let here = run(
            job,
            &Given::Recorded,
            &crate::snapshot::Places::default(),
            &output,
        );
        assert!(
            matches!(here, Err(Failed::Unjudged { count: 1 })),
            "{here:?}"
        );
    }
}
