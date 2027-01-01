// SPDX-License-Identifier: Apache-2.0

//! Whether a run's time is one of its own (Q-269, Q-286; decision 0358).
//!
//! No fixed limit and no line beside a test: each is held to what it took
//! before on this machine, in this tier -- the more runs, the better the
//! measure. Which time is held is the caller's ([`Time`]): a stage's is the
//! processor time its jobs spent, which the machine's load does not decide
//! (CONTRIBUTING §5d rule 45, decision 0279 section 4's cpu gate); an
//! acceptance test's, which the shell script keeps, is still the clock's.
//! What a test takes moves on purpose now and then, so the level it is
//! held to moves too, where three runs in a row agree on another. A time
//! is judged in its logarithm, where a run twice as slow is as far as one
//! half as fast:
//!
//! - its level: the median of its last [`LEVEL`] passing runs since its
//!   level last moved;
//! - its spread: the median of how far those lie from it, as a standard
//!   deviation would be had they been normal (1.4826 times it) -- never
//!   below this machine's own, pooled across every test, so that a test
//!   that happened to take the same time five times is not said for a
//!   second more; each as every measure is said
//!   ([`atomos_statistics::Sample`], decision 0343);
//! - one of three runs in a row, each more than [`SAID`] spreads above the
//!   level before them and agreeing with each other within [`AGREED`] of
//!   its spreads, moves the level;
//! - a run more than [`TWICE`] its level, and more than its `margin`
//!   above it, is said, [`SLOW`], and fails nothing alone: a run of the
//!   same tree ([`crate::repository::tree_name`]) that was so before makes
//!   it [`SLOW_AGAIN`], which fails -- the owner's rule of 2026-12-25
//!   (decision 0358): a slower test stops a landing only where it took
//!   more than twice as long in two runs of one tree, both measured on
//!   this machine, so that one run on a loaded machine stops nothing and a
//!   tree that is slower is still stopped;
//! - any other run more than [`SAID`] spreads above its level is said.
//!
//! **A margin in seconds** (`margin`; decision 0358 as amended on
//! 2026-12-25, timejudges): twice a level far below a second is a few
//! tenths, which a time kept in tenths, a job's start and the moment's
//! load add or take away at random -- the noise of a short job is a
//! number of seconds, not a share of its level. So a run is more than
//! twice its level only where it is also more than [`SAID`] of its spreads
//! in seconds above it, that spread never below the [`TENTH`] a history
//! writes a time in, and the margin never above [`MARGIN_MOST`], a
//! second: a run more than twice a level of a second or more is more than
//! a second above it, so the margin decides only below a second, and a
//! longer test is held to twice its level whatever its spread, as the
//! decision holds it.
//!
//! A run is never judged for being quick, and fewer than [`FEWEST`] runs
//! since its level was set -- on a fresh machine, or just after its level
//! moved -- judge nothing: such a run is kept and said [`NEW`], and fails
//! nothing. A time the history wrote
//! as `0.0` -- under its [`TENTH`] -- is taken as [`SHORTEST`], half that
//! tenth: a logarithm of nought is none. The levels are a machine's -- each history is kept
//! under its host's name -- and a tier's; a test program is built with the
//! one set of features its gate names (`crate::suites`), so a test's level
//! is its features' too. An absolute bound -- stage 1's processor time
//! (the row `stage-one` of `ci/budgets.tsv`), a deadline a test holds of
//! a property of security or of real time -- is no level and is held as
//! it is.
//!
//! **Where the time went** (roadmap M0.268). A test whose run is judged
//! `slow`, `slow-again`, `high` or `moved` is said with the phase of it
//! that grew the most: its record (atomos-testkit's evidence: its own timeline, each span
//! of its time a complete event of a phase) summed by phase, each phase held
//! to its own level -- the median of its last passing runs, as the test's
//! is -- in a history of phases kept beside the test's (`<test>/<phase>`
//! each row), and the one most seconds above its level named, with its
//! seconds and its level. What of the test's judged seconds its record does
//! not hold -- the stage moving the test into its control group and
//! starting its program, the test's own work before it took its workspace,
//! and the record's keeping -- is a phase of its own, [`UNRECORDED`], so
//! that a test's phases add up to its time; waiting for room before the
//! stage admits a test is in none of its judged seconds. A phase with fewer
//! than [`FEWEST`] runs is held to nothing. Each test's phases are kept with the result the test's time
//! is kept with ([`Phases::rows`]), so that a failed run sets no level.

use std::fmt::Write as _;

use atomos_statistics::Sample;

use crate::history::{Row, UNSAID};
use crate::model::{Stage, Unit};

/// Which of a run's times the judge holds to its level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Time {
    /// The clock's: the seconds a row says first, which every row has.
    Wall,
    /// The processor's: what a row says it spent of the processor, which a
    /// row of the clock's alone does not -- such a row is no run of it.
    Processor,
}

impl Time {
    /// The time of this kind `row` says, where it says one.
    #[must_use]
    pub fn of(self, row: &Row) -> Option<f64> {
        match self {
            Self::Wall => Some(row.seconds),
            Self::Processor => row.processor,
        }
    }
}

/// The passing runs a level is the median of.
pub const LEVEL: usize = 20;
/// The fewest runs that judge anything.
pub const FEWEST: usize = 5;
/// How many times its level a run is to take, and more, to be [`SLOW`]:
/// twice (decision 0358).
pub const TWICE: f64 = 2.0;
/// How far past [`TWICE`], in the logarithm, a run is still at it: the
/// rounding of a logarithm and its inverse, never a time a clock measures,
/// so that a run of exactly twice its level is never more than twice it,
/// whatever its level.
const AT_TWICE: f64 = 1e-9;
/// Spreads above its level that are said.
pub const SAID: f64 = 3.0;
/// Spreads within which three runs in a row agree.
pub const AGREED: f64 = 3.0;
/// The spread where a machine has too few runs to say its own: about a
/// tenth.
pub const UNSAID_SPREAD: f64 = 0.1;

/// The tenth of a second a history writes a time in
/// ([`crate::history::Row::line`]): what is kept of a run is measured no
/// finer.
pub const TENTH: f64 = 0.1;

/// The least time judged: half the [`TENTH`] a history writes a time in,
/// for one written as nought.
pub const SHORTEST: f64 = TENTH / 2.0;

/// The most a run's `margin` above its level is: a second. A run more
/// than [`TWICE`] a level of a second or more lies more than a second
/// above it, so that the margin decides only for a level below a second.
pub const MARGIN_MOST: f64 = 1.0;

/// The logarithm a time is judged in: finite always, a time below
/// [`SHORTEST`] or none (a NaN) taken as it, one beyond the largest double
/// as the largest, so that every level and spread is a sample's.
fn logarithm(seconds: f64) -> f64 {
    if seconds.is_nan() {
        SHORTEST.ln()
    } else {
        seconds.clamp(SHORTEST, f64::MAX).ln()
    }
}

/// The results a level is made of; [`SLOW`] and [`SLOW_AGAIN`] are none.
pub const PASSING: [&str; 3] = ["ok", "high", "moved"];

/// The verdict on a run of a test with fewer than [`FEWEST`] runs before
/// it on this machine: no level of its own to be held to, kept `ok`, and
/// failing nothing.
pub const NEW: &str = "new";

/// The verdict on a run more than [`TWICE`] its level: said, and failing
/// nothing alone.
pub const SLOW: &str = "slow";

/// The verdict on a run more than [`TWICE`] its level where a run of the
/// same tree was so before: it fails (decision 0358).
pub const SLOW_AGAIN: &str = "slow-again";

/// Whether `result` is a passing one.
fn passing(result: &str) -> bool {
    PASSING.contains(&result)
}

/// Whether `result` is a run more than [`TWICE`] its level.
fn slow(result: &str) -> bool {
    result == SLOW || result == SLOW_AGAIN
}

/// A run of a test before, as its history says it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Run<'a> {
    /// Its seconds of the time judged.
    pub seconds: f64,
    /// How it was kept.
    pub result: &'a str,
    /// The tree it ran on.
    pub tree: &'a str,
    /// How many units of its work it did, where its stage counts them
    /// ([`counted`]).
    pub work: Option<u64>,
}

/// The sample of `logs`, logarithms of times and so finite, where they
/// are `fewest` or more: the middle one of them, or the mean of the two
/// middle ones, is their median, as the Python judge's `statistics.median`
/// took it.
fn at_least(logs: &[f64], fewest: usize) -> Option<Sample> {
    Sample::new(logs)
        .ok()
        .filter(|sample| sample.count() >= fewest)
}

/// This machine's own spread in the tier, in the logarithm: of every
/// passing run of every test from its test's median, in the `time` judged
/// -- but a stage whose work is the change's size ([`counted`]), whose
/// spread about one median is its work's, never the machine's.
#[must_use]
pub fn pooled(history: &[Row], tier: &str, time: Time) -> f64 {
    let counted: Vec<&str> = Stage::ALL
        .into_iter()
        .filter(|stage| stage.counted().is_some())
        .map(Stage::word)
        .collect();
    let mut by_test: Vec<(&str, Vec<f64>)> = Vec::new();
    for row in history {
        if row.tier == tier
            && passing(&row.result)
            && !counted.contains(&row.name.as_str())
            && let Some(seconds) = time.of(row)
        {
            let log = logarithm(seconds);
            match by_test.iter_mut().find(|(test, _)| *test == row.name) {
                Some((_, logs)) => logs.push(log),
                None => by_test.push((&row.name, vec![log])),
            }
        }
    }
    let mut away = Vec::new();
    for (_, logs) in &by_test {
        if let Some(sample) = at_least(logs, FEWEST) {
            let middle = sample.median();
            away.extend(logs.iter().map(|value| value - middle));
        }
    }
    match at_least(&away, 30).map(|away| away.spread()) {
        Some(spread) if spread > 0.0 => spread,
        _ => UNSAID_SPREAD,
    }
}

/// The test's runs in the tier, in order: its seconds of the `time`
/// judged, its result, its tree and its work; a row that says no such time
/// is none.
#[must_use]
pub fn runs_of<'a>(history: &'a [Row], tier: &str, test: &str, time: Time) -> Vec<Run<'a>> {
    history
        .iter()
        .filter(|row| row.tier == tier && row.name == test)
        .filter_map(|row| {
            Some(Run {
                seconds: time.of(row)?,
                result: row.result.as_str(),
                tree: row.tree.as_str(),
                work: row.work,
            })
        })
        .collect()
}

/// The runs a test is held to: its passing ones since its level last moved
/// -- the run that moved it and the two passing before it -- the last
/// [`LEVEL`] of them, by their places in `runs`.
fn held(runs: &[Run<'_>]) -> Vec<usize> {
    let passing_or_slow: Vec<usize> = runs
        .iter()
        .enumerate()
        .filter(|(_, run)| passing(run.result) || slow(run.result))
        .map(|(index, _)| index)
        .collect();
    let mut start = 0;
    for (position, index) in passing_or_slow.iter().enumerate() {
        if runs[*index].result == "moved" {
            start = passing_or_slow[position.saturating_sub(2)];
        }
    }
    let places: Vec<usize> = (start..runs.len())
        .filter(|index| passing(runs[*index].result))
        .collect();
    places[places.len().saturating_sub(LEVEL)..].to_vec()
}

/// The runs a test is held to ([`held`]), in the logarithm.
fn level_of(runs: &[Run<'_>]) -> Vec<f64> {
    held(runs)
        .into_iter()
        .map(|index| logarithm(runs[index].seconds))
        .collect()
}

/// How far above its level, in seconds, a run of a test held to the runs
/// `logs` ([`level_of`]) is to lie to be more than the noise of its time:
/// [`SAID`] of their spread in seconds, never below the [`TENTH`] a
/// history writes a time in, and at most [`MARGIN_MOST`].
fn margin(logs: &[f64]) -> f64 {
    let seconds: Vec<f64> = logs.iter().map(|log| log.exp()).collect();
    let spread = at_least(&seconds, 1).map_or(0.0, |sample| sample.spread());
    (SAID * spread.max(TENTH)).min(MARGIN_MOST)
}

/// The level `runs` hold a run to, in seconds: the median of the passing
/// runs of its level ([`LEVEL`] at most), where they are [`FEWEST`] or
/// more; none where they are fewer, as [`judged`] judges nothing then.
#[must_use]
pub fn level(runs: &[Run<'_>]) -> Option<f64> {
    at_least(&level_of(runs), FEWEST).map(|sample| sample.median().exp())
}

/// A level that moved: the one before, and the one its last three runs
/// agree on, in seconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Moved {
    /// The level of the runs before the three.
    pub old: f64,
    /// The level the three agree on: their median.
    pub new: f64,
}

/// Whether the level of the runs `seconds`, the oldest first, moved with
/// its last three: each of them more than [`SAID`] spreads above the level
/// of the [`LEVEL`] runs before them at most -- or below it, a gain -- and
/// the three within [`AGREED`] spreads of each other, the spread never
/// below `floor`; and [`FEWEST`] runs before them at least, so that a
/// machine new to the test moves nothing. It is the judge's own rule of a
/// moved level ([`judged`]'s `moved`, decision 0358 rule 3), read both
/// ways, so that a move is said where it happens (study qualityconcept
/// §7.1: the judge passes a moved level and says it to nobody).
#[must_use]
pub fn level_moved(seconds: &[f64], floor: f64) -> Option<Moved> {
    let (before, latest) = seconds.split_at(seconds.len().checked_sub(3)?);
    let before = &before[before.len().saturating_sub(LEVEL)..];
    let logs: Vec<f64> = before.iter().map(|seconds| logarithm(*seconds)).collect();
    let sample = at_least(&logs, FEWEST)?;
    let middle = sample.median();
    let spread = sample.spread().max(floor);
    let latest: Vec<f64> = latest.iter().map(|seconds| logarithm(*seconds)).collect();
    let away: Vec<f64> = latest.iter().map(|log| (log - middle) / spread).collect();
    let up = away.iter().all(|away| *away > SAID);
    let down = away.iter().all(|away| *away < -SAID);
    let highest = latest.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let lowest = latest.iter().copied().fold(f64::INFINITY, f64::min);
    if !(up || down) || highest - lowest > AGREED * spread {
        return None;
    }
    let agreed = at_least(&latest, 3)?.median();
    Some(Moved {
        old: middle.exp(),
        new: agreed.exp(),
    })
}

/// The verdict on one run.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// `new`, `ok`, `high`, `moved`, `slow` or `slow-again`.
    pub verdict: &'static str,
    /// The result kept for the run.
    pub kept: &'static str,
    /// What is said of it.
    pub words: String,
}

impl Verdict {
    fn of(verdict: &'static str, words: String) -> Self {
        Self {
            verdict,
            kept: verdict,
            words,
        }
    }
}

/// The verdict on a run of `seconds` on the tree `tree` after `runs`, this
/// machine's spread `floor`.
#[must_use]
pub fn judged(runs: &[Run<'_>], seconds: f64, floor: f64, tree: &str) -> Verdict {
    judged_for(runs, seconds, floor, tree, ("", Held::Moving))
}

/// Whether three runs that agree move a level wherever they lie above it
/// ([`judged_for`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// They move it wherever they lie: a test's level, and a stage's time
    /// for its work on the line of its levels ([`counted`]).
    Moving,
    /// They move it only where they are not more than twice it: a time a
    /// unit ([`counted`]), which a scan twice as slow a file does not make
    /// its own by repeating it (decision 0358, amended 2026-12-31).
    BelowTwice,
}

/// A run kept and judged by nothing, `words` saying why: its level holds
/// nothing to judge it by.
fn unjudged(words: String) -> Verdict {
    Verdict {
        verdict: NEW,
        kept: "ok",
        words,
    }
}

/// The verdict on a run of `seconds` on the tree `tree` after `runs`, this
/// machine's spread `floor`, its level said `held_for` what it is a level
/// of, where that is not the test's whole: the work of a [`counted`] run.
/// Three runs in a row above the level, agreeing, move it -- but where
/// `held` is [`Held::BelowTwice`], never runs more than twice it: a time a
/// unit twice what it was is no new level by itself ([`counted`]).
fn judged_for(
    runs: &[Run<'_>],
    seconds: f64,
    floor: f64,
    tree: &str,
    (held_for, held): (&str, Held),
) -> Verdict {
    let logs = level_of(runs);
    let Some(sample) = at_least(&logs, FEWEST) else {
        return unjudged(format!("{} runs before, too few to judge by", logs.len()));
    };
    let middle = sample.median();
    let spread = sample.spread().max(floor);
    let level = middle.exp();
    let away = (logarithm(seconds) - middle) / spread;
    let words = format!(
        "its level {level:.1} s of {}{held_for}, {away:+.1} spreads",
        logs.len()
    );
    // More than twice its level, and more than its margin above it, which
    // decides below a second alone (decision 0358, amended): once said, and
    // failed where a run before of the same tree was so too -- before the
    // level is moved by them, which would take a slowness seen twice for
    // the test's own.
    let margin = margin(&logs);
    let twice = logarithm(seconds) - middle > TWICE.ln() + AT_TWICE && seconds - level > margin;
    let beyond = if level < MARGIN_MOST {
        format!(" and {margin:.2} s above it")
    } else {
        String::new()
    };
    let known = tree != UNSAID && !tree.is_empty();
    if twice && known && runs.iter().any(|run| run.tree == tree && slow(run.result)) {
        return Verdict::of(
            SLOW_AGAIN,
            format!(
                "{words}: more than twice its level{beyond} in two runs of this tree on this \
                 machine (decision 0358)"
            ),
        );
    }
    if away <= SAID && !twice {
        return Verdict::of("ok", words);
    }
    // Three in a row above the level before them, agreeing: the level moved.
    let before: Vec<f64> = runs
        .iter()
        .filter(|run| passing(run.result) || slow(run.result))
        .map(|run| run.seconds)
        .collect();
    let mut latest: Vec<f64> = before[before.len().saturating_sub(2)..].to_vec();
    latest.push(seconds);
    let above = |seconds: &f64| (logarithm(*seconds) - middle) / spread > SAID;
    let highest = latest
        .iter()
        .map(|seconds| logarithm(*seconds))
        .fold(f64::NEG_INFINITY, f64::max);
    let lowest = latest
        .iter()
        .map(|seconds| logarithm(*seconds))
        .fold(f64::INFINITY, f64::min);
    if let Some(agreeing) = at_least(&latest, 3)
        && latest.iter().all(above)
        && highest - lowest <= AGREED * spread
        && (held == Held::Moving || !twice)
    {
        let moved = agreeing.median();
        return Verdict::of(
            "moved",
            format!("{words}: its level moved to {moved:.1} s, as its last three runs agree"),
        );
    }
    if twice {
        return Verdict::of(
            SLOW,
            format!(
                "{words}: more than twice its level{beyond}, said -- a second run of the same \
                 tree as slow fails (decision 0358)"
            ),
        );
    }
    Verdict::of("high", words)
}

/// The level of a stage whose work has a count ([`counted`]) at each count
/// its held runs did: the times those runs took, made never to fall as the
/// work grows -- more work never takes less time -- by the fewest moves
/// that keep each count's time the median of the runs it pools with, the
/// pool-adjacent-violators algorithm in its median's form (Robertson,
/// Wright and Dykstra, *Order Restricted Statistical Inference*, 1988, the
/// isotonic regression under absolute deviations). Between two of its
/// counts its level lies on the line through them: a fixed start and a time
/// per unit, of the work its runs did on either side. Below the fewest it
/// is the fewest's level -- less work never takes more time -- and above
/// the most it lies on the line through its lowest and its highest level,
/// never below the highest: the medians of the pools at either end, its
/// two ends as far apart as the held counts go, so that one run's noise at
/// either moves its slope the least -- of the lines measurement 0437
/// compared beyond the held counts the one with the fewest slow verdicts
/// and the most runs five times as slow caught. A pool at the top is often
/// one run's; ends held to pools of three runs or more made the line
/// flatter and said more runs slow (0437).
#[derive(Debug, Clone, PartialEq)]
struct Levels {
    /// Each count held, the fewest first, and its time held.
    at: Vec<(u64, f64)>,
    /// The time a unit more takes above the most held: the slope of the
    /// line through the lowest and the highest level, never falling -- or
    /// the steeper slope of its runs ([`slope`]) where they are held so
    /// ([`Levels::raised`]).
    rate: f64,
    /// The time a unit the repository accepts ([`Unit::accepted`]): each
    /// level at least the lowest one and that much a unit more; none, 0.
    rise: f64,
}

/// How far a stage's line reaches beyond its held counts, in spans of them
/// (the most less the fewest): a run more than five spans above the most
/// is kept and said extrapolated, judged by nothing -- the error of a
/// slope grows with the distance over the span it was read from, so that a
/// level of counts close together reaches as little. Within five spans its
/// line caught a run five times as slow in 414 of 417 runs, beyond them in
/// 19 of 31 (measurement 0437).
pub const REACH: u64 = 5;

impl Levels {
    /// The levels of `runs`, each its work and its seconds; none of no run,
    /// or of one whose seconds are not finite.
    fn of(runs: &[(u64, f64)]) -> Option<Self> {
        let mut sorted = runs.to_vec();
        sorted.sort_by_key(|(work, _)| *work);
        // Each count's runs together, then pooled with the count before
        // while that one's median is the higher.
        let mut pools: Vec<(Vec<u64>, Vec<f64>)> = Vec::new();
        for (work, seconds) in sorted {
            match pools.last_mut() {
                Some((counts, times)) if counts.last() == Some(&work) => times.push(seconds),
                _ => pools.push((vec![work], vec![seconds])),
            }
        }
        // Each pool with its median, the level its counts are kept at.
        let mut monotone: Vec<(Vec<u64>, Vec<f64>, f64)> = Vec::new();
        for (mut counts, mut times) in pools {
            let mut level = at_least(&times, 1)?.median();
            while let Some((before, earlier, _)) = monotone.pop_if(|(_, _, before)| *before > level)
            {
                counts = [before, counts].concat();
                times.extend(earlier);
                level = at_least(&times, 1)?.median();
            }
            monotone.push((counts, times, level));
        }
        let at: Vec<(u64, f64)> = monotone
            .iter()
            .flat_map(|(counts, _, level)| counts.iter().map(move |count| (*count, *level)))
            .collect();
        let (&(fewest, low), &(most, high)) = (at.first()?, at.last()?);
        #[expect(
            clippy::cast_precision_loss,
            reason = "a count of units of a stage's work, far below 2^52"
        )]
        let rate = if most > fewest {
            ((high - low) / (most - fewest) as f64).max(0.0)
        } else {
            0.0
        };
        Some(Self {
            at,
            rate,
            rise: 0.0,
        })
    }

    /// The levels held per unit ([`Unit::per_unit`]): above the most held
    /// on the steeper of their line and the line of the runs' own time a
    /// unit, `slope` -- so that a run of more work than its machine's runs
    /// before did is held to that work at what each unit took, never to a
    /// line flat over a lane's few files -- and each level at least the
    /// lowest one and `rise` a unit more, the time a unit the repository
    /// accepts.
    fn raised(self, slope: f64, rise: f64) -> Self {
        Self {
            rate: self.rate.max(slope),
            rise,
            ..self
        }
    }

    /// Where `work` lies among the counts held.
    fn place(&self, work: u64) -> Place {
        let (fewest, most) = self.range();
        if work < fewest.0 {
            return Place::Below(fewest);
        }
        if work > most.0 {
            return Place::Above(most);
        }
        let after = self.at.partition_point(|(count, _)| *count < work);
        let next = self.at[after];
        if next.0 == work {
            Place::Held(next)
        } else {
            Place::Between(self.at[after - 1], next)
        }
    }

    /// The fewest and the most units its runs did, each with its level.
    fn range(&self) -> ((u64, f64), (u64, f64)) {
        (self.at[0], self.at[self.at.len() - 1])
    }

    /// The level at `work`: on the line through the counts held on either
    /// side of it, the fewest's below them, and on the line of its levels
    /// above them.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of units of a stage's work, far below 2^52"
    )]
    fn at(&self, work: u64) -> f64 {
        let level = match self.place(work) {
            Place::Below((_, level)) | Place::Held((_, level)) => level,
            Place::Between((fewer, low), (more, high)) => {
                low + (high - low) * ((work - fewer) as f64 / (more - fewer) as f64)
            }
            Place::Above((most, high)) => high + self.rate * (work - most) as f64,
        };
        let (fewest, low) = self.at[0];
        level.max(low + self.rise * work.saturating_sub(fewest) as f64)
    }

    /// What the level at `work` is, of `unit`: the count it is held at, the
    /// two it lies between, or the end of the held counts it lies beyond.
    fn said(&self, work: u64, unit: Unit) -> String {
        let work_said = unit.of(work);
        match self.place(work) {
            Place::Held(_) => format!(" for {work_said}"),
            Place::Between((fewer, low), (more, high)) => format!(
                " for {work_said}, between {low:.1} s for {fewer} and {high:.1} s for {}",
                unit.of(more)
            ),
            Place::Below((fewest, low)) => format!(
                " for {work_said}, below the fewest held, {low:.1} s for {}",
                unit.of(fewest)
            ),
            Place::Above((most, high)) => format!(
                " for {work_said}, above the most held, {high:.1} s for {} and {:.3} s a {} more",
                unit.of(most),
                self.rate,
                unit.one
            ),
        }
    }
}

/// Where a count of units lies among the counts a stage's level holds
/// ([`Levels`]), each count with its level.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    /// Below the fewest.
    Below((u64, f64)),
    /// One of them.
    Held((u64, f64)),
    /// Between two of them.
    Between((u64, f64), (u64, f64)),
    /// Above the most.
    Above((u64, f64)),
}

/// The verdict on a run of a stage whose work has a count, in `unit`
/// ([`crate::model::Stage::counted`]; roadmap M0.440): `seconds` that did
/// `work` units, on the tree `tree`, after `runs`, this machine's spread
/// `floor`. Its level is what its runs held (`held`) took for that much
/// work (`Levels`), so that a train of a hundred commits is held to a
/// hundred commits' time and a lane's one commit to one's: each run before
/// is taken as it would have been at `work`, its seconds and the level's
/// difference between its work and this run's, and then judged as any run
/// is ([`judged`]) -- the owner's rule, more than twice its level in two
/// runs of one tree, is the same rule for the same work. A run before that
/// says no work is none of it. A run of less work than its held runs did is
/// held to the fewest's level, and one of more to the line of its levels,
/// up to [`REACH`] spans of the held counts above the most; beyond that the
/// line is extrapolated too far to judge by, and the run is kept and judged
/// by nothing, said `new`, the run kept giving the next one a level there
/// (the coordinator's ruling of 2026-12-26 on the review of commitperunit,
/// finding 1; measurement 0437). A stage held per unit
/// ([`Unit::per_unit`]: the secrets scan) is held above the most to the
/// steeper of that line and its runs' own time a unit (`Levels::raised`),
/// every level to at least the time a unit the repository accepts, and
/// three of its runs more than twice their level never move it (decision
/// 0358, amended 2026-12-31): a scan more than twice as slow a file stays
/// slow at every run until a rise that is wanted is accepted.
#[must_use]
pub fn counted(
    runs: &[Run<'_>],
    (seconds, work): (f64, u64),
    unit: Unit,
    floor: f64,
    tree: &str,
) -> Verdict {
    let counted: Vec<(Run<'_>, u64)> = runs
        .iter()
        .filter_map(|run| Some((*run, run.work?)))
        .collect();
    let plain: Vec<Run<'_>> = counted.iter().map(|(run, _)| *run).collect();
    let places = held(&plain);
    let pairs: Vec<(u64, f64)> = places
        .iter()
        .map(|index| (counted[*index].1, counted[*index].0.seconds))
        .collect();
    let levels = match Levels::of(&pairs) {
        Some(levels) if pairs.len() >= FEWEST => levels,
        _ => return unjudged(format!("{} runs before, too few to judge by", pairs.len())),
    };
    // Held per unit: its runs' own time a unit above the most, the time a
    // unit accepted beneath every level, and no move past twice.
    let (levels, held, accepted) = if unit.per_unit {
        let rise = unit
            .accepted
            .map_or(0.0, |accepted| f64::from(accepted.micros) / 1e6);
        let said = unit.accepted.map_or_else(String::new, |accepted| {
            format!(", accepted: {}", accepted.why)
        });
        (levels.raised(slope(&pairs), rise), Held::BelowTwice, said)
    } else {
        (levels, Held::Moving, String::new())
    };
    let ((fewest, _), (most, _)) = levels.range();
    if work.saturating_sub(most) > (most - fewest).saturating_mul(REACH) {
        return unjudged(format!(
            "{}, more than {REACH} times the span of its level's runs, {fewest} to {most}, above \
             the most, so its line extrapolated that far judges nothing",
            unit.of(work)
        ));
    }
    let level = levels.at(work);
    let taken: Vec<Run<'_>> = counted
        .iter()
        .map(|(run, did)| Run {
            seconds: (level + (run.seconds - levels.at(*did))).max(0.0),
            ..*run
        })
        .collect();
    judged_for(
        &taken,
        seconds,
        floor,
        tree,
        (&format!("{}{accepted}", levels.said(work, unit)), held),
    )
}

/// The time a unit of a stage's work its runs took, each its work and its
/// seconds: the median of the slopes between every two of them that did
/// different work (Sen, *Estimates of the regression coefficient based on
/// Kendall's tau*, 1968), never falling -- a run's noise, or a few runs far
/// off, move it the least, where the line through two levels moves with
/// either; nought of runs of one count, or of none.
#[expect(
    clippy::cast_precision_loss,
    reason = "a count of units of a stage's work, far below 2^52"
)]
fn slope(runs: &[(u64, f64)]) -> f64 {
    let slopes: Vec<f64> = runs
        .iter()
        .enumerate()
        .flat_map(|(at, (fewer, low))| {
            runs[at + 1..]
                .iter()
                .filter(move |(more, _)| more != fewer)
                .map(move |(more, high)| (high - low) / (*more as f64 - *fewer as f64))
        })
        .filter(|slope| slope.is_finite())
        .collect();
    at_least(&slopes, 1).map_or(0.0, |sample| sample.median().max(0.0))
}

/// The verdict on a run of a stage, or of a test, `unit` what its work is
/// counted in where it is counted, and `work` how much it did, where its
/// job said it: [`counted`] where both are, [`judged`] where it is not
/// counted, and kept and judged by nothing where its work was not said --
/// as the driver judges a stage's time, and the replay each row.
#[must_use]
pub fn judged_work(
    runs: &[Run<'_>],
    (seconds, work): (f64, Option<u64>),
    unit: Option<Unit>,
    floor: f64,
    tree: &str,
) -> Verdict {
    match (unit, work) {
        (None, _) => judged(runs, seconds, floor, tree),
        (Some(unit), Some(work)) => counted(runs, (seconds, work), unit, floor, tree),
        (Some(unit), None) => unjudged(format!(
            "its {} were not counted, so none to judge by",
            unit.many
        )),
    }
}

/// Each test's phases in a run, by its record, and the history of phases
/// the runs before it kept.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Phases {
    /// The history of phases: a row each phase of each run, named
    /// `<test>/<phase>` ([`phase_named`]).
    pub history: Vec<Row>,
    /// Each test that kept a record, and what its record says.
    pub of: Vec<(String, Recorded)>,
}

/// What a test's record says of its phases.
#[derive(Debug, Clone, PartialEq)]
pub enum Recorded {
    /// Each phase and its seconds.
    Phases(Vec<(String, f64)>),
    /// Nothing: the record could not be read, `why` said beside its test.
    Unread {
        /// Why, said.
        why: String,
    },
}

impl Phases {
    /// What the record of `test` says, where it kept one.
    fn of(&self, test: &str) -> Option<&Recorded> {
        self.of
            .iter()
            .find(|(named, _)| named == test)
            .map(|(_, recorded)| recorded)
    }

    /// The rows that keep this run's phases in `tier`, at `when` on the
    /// tree `tree`: each phase of each test the judge's `answer` names, kept
    /// with the result the answer keeps the test's time with.
    #[must_use]
    pub fn rows(&self, answer: &str, tier: &str, (when, tree): (&str, &str)) -> Vec<Row> {
        ANSWER_FORM
            .rows(answer)
            .filter_map(Result::ok)
            .flat_map(|row| {
                let [test, _, kept, _] = row.values;
                let own = match self.of(test) {
                    Some(Recorded::Phases(own)) => own.as_slice(),
                    Some(Recorded::Unread { .. }) | None => &[],
                };
                own.iter().map(move |(phase, seconds)| Row {
                    when: when.to_owned(),
                    tier: tier.to_owned(),
                    tree: tree.to_owned(),
                    seconds: *seconds,
                    processor: None,
                    work: None,
                    load: None,
                    result: kept.to_owned(),
                    name: phase_named(test, phase),
                })
            })
            .collect()
    }
}

/// The name a phase of a test is kept under in the history of phases:
/// the test's, a slash, which no test's name holds, and the phase's.
#[must_use]
pub fn phase_named(test: &str, phase: &str) -> String {
    format!("{test}/{phase}")
}

/// The phase of a test's time its record does not hold: the stage's start
/// of the test, the test's own work before it took its workspace, and the
/// record's keeping -- the test's judged seconds less its record's.
pub const UNRECORDED: &str = "unrecorded";

/// The phases of the test `test`, judged by its `seconds`, in its record's
/// timeline `timed`: the spans of its own track summed by phase, in the
/// order each first came, and [`UNRECORDED`] last, what of its seconds they
/// leave -- where that is a tenth of a second or more -- so that its phases
/// add up to the time it is judged by.
#[must_use]
pub fn phases_of(
    timed: &[crate::bench::timeline::Timed],
    test: &str,
    seconds: f64,
) -> Vec<(String, f64)> {
    let own: Vec<crate::bench::timeline::Timed> = timed
        .iter()
        .filter(|event| event.route == test)
        .cloned()
        .collect();
    let mut phases = crate::bench::timeline::by_phase(&own);
    let left = seconds - phases.iter().map(|(_, took)| took).sum::<f64>();
    if left >= 0.1 {
        phases.push((UNRECORDED.to_owned(), left));
    }
    phases
}

/// What is said of the phase of `phases` -- a run of `test`, each phase's
/// seconds -- that is the most seconds above its own level in `history`,
/// the history of phases in `tier`.
#[must_use]
pub fn grown(history: &[Row], tier: &str, test: &str, phases: &[(String, f64)]) -> String {
    let mut most: Option<(&str, f64, f64)> = None;
    for (phase, seconds) in phases {
        let logs = level_of(&runs_of(
            history,
            tier,
            &phase_named(test, phase),
            Time::Wall,
        ));
        let Some(sample) = at_least(&logs, FEWEST) else {
            continue;
        };
        let level = sample.median().exp();
        if most.is_none_or(|(_, above, below)| seconds - level > above - below) {
            most = Some((phase, *seconds, level));
        }
    }
    match most {
        Some((phase, seconds, level)) if seconds > level => format!(
            "the phase that grew the most: {phase}, {seconds:.1} s against its level {level:.1} s"
        ),
        Some(_) => "no phase of it is above its level".to_owned(),
        None => format!("no phase of it has {FEWEST} runs to be held to"),
    }
}

/// A run's results on the tree `tree` judged against `history` in `tier`,
/// on the clock: `results` a line a test -- the test, its seconds, `ok` or
/// another result -- and the answer a line a test: the test, the verdict,
/// the result to keep, the words. A test that did not pass judges no time.
/// With `phases`, a test judged `slow`, `slow-again`, `high` or `moved` is
/// said with the phase that grew the most ([`grown`]), or that its record
/// says no phases.
///
/// # Errors
///
/// [`Unjudged`]: a line that is not a test, its seconds and its result,
/// named; a test whose verdict is no line of the answer (`ANSWER_FORM`).
pub fn judge(
    history: &[Row],
    tier: &str,
    tree: &str,
    results: &str,
    phases: Option<&Phases>,
) -> Result<String, Unjudged> {
    let floor = pooled(history, tier, Time::Wall);
    let mut answer = String::new();
    for line in results.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let malformed = || Unjudged::Malformed {
            line: line.to_owned(),
        };
        let [test, seconds, result] = fields.as_slice() else {
            return Err(malformed());
        };
        let verdict = if *result == "ok" {
            let seconds: f64 = seconds.parse().map_err(|_| malformed())?;
            let mut verdict = judged(
                &runs_of(history, tier, test, Time::Wall),
                seconds,
                floor,
                tree,
            );
            if let Some(phases) =
                phases.filter(|_| matches!(verdict.verdict, SLOW | SLOW_AGAIN | "high" | "moved"))
            {
                let said = match phases.of(test) {
                    Some(Recorded::Phases(own)) => grown(&phases.history, tier, test, own),
                    Some(Recorded::Unread { why }) => why.clone(),
                    None => "it kept no record".to_owned(),
                };
                verdict.words = format!("{}; {said}", verdict.words);
            }
            verdict
        } else {
            Verdict::of("failed", "failed, which judges no time".to_owned())
        };
        let written = ANSWER_FORM
            .write([test, verdict.verdict, verdict.kept, &verdict.words])
            .map_err(|source| Unjudged::Unwritten {
                test: (*test).to_owned(),
                source,
            })?;
        answer.push_str(&written);
        answer.push('\n');
    }
    Ok(answer)
}

/// The columns of a line of the judge's answer ([`judge`]): the test, the
/// verdict, the result to keep, the words.
const ANSWER_FORM: atomos_tsv::Form<4> =
    atomos_tsv::Form::new(["test", "verdict", "kept", "words"]);

atomos_error::error! {
    /// Why a run's results could not be judged, each condition a variant.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unjudged {
        /// A line of results that is not a test, its seconds and its result.
        #[error("not a test, its seconds and its result: {line:?}")]
        Malformed {
            /// The line.
            line: String,
        },
        /// A test's verdict that is no line of the answer.
        #[error("the verdict of {test:?} could not be written as a line of the answer")]
        Unwritten {
            /// The test.
            test: String,
            /// Its column no line may hold.
            #[source]
            source: atomos_tsv::Unwritable,
        },
    }
}

/// Every run of `history` in `tier` judged as it would have been then, in
/// the `time` judged -- a row that says none passed over --, what each that
/// was slow, slow again or moved a level said, and how many runs would
/// have failed: the form of the Python judge's `--replay`, its rule
/// decision 0358's.
#[must_use]
pub fn replay(history: &[Row], tier: &str, time: Time) -> String {
    let mut seen: Vec<Row> = Vec::new();
    let mut counts: Vec<(&'static str, usize)> = Vec::new();
    let mut failed_runs: Vec<(&str, &str)> = Vec::new();
    let mut runs: Vec<(&str, &str)> = Vec::new();
    let mut answer = String::new();
    for entry in history {
        let Some(seconds) = time.of(entry).filter(|_| entry.tier == tier) else {
            seen.push(entry.clone());
            continue;
        };
        let run = (entry.when.as_str(), entry.tree.as_str());
        if !runs.contains(&run) {
            runs.push(run);
        }
        if entry.result == "failed" {
            seen.push(entry.clone());
            continue;
        }
        let verdict = judged_work(
            &runs_of(&seen, tier, &entry.name, time),
            (seconds, entry.work),
            entry.name.parse::<Stage>().ok().and_then(Stage::counted),
            pooled(&seen, tier, time),
            &entry.tree,
        );
        match counts.iter_mut().find(|(word, _)| *word == verdict.verdict) {
            Some((_, count)) => *count += 1,
            None => counts.push((verdict.verdict, 1)),
        }
        if verdict.verdict == SLOW_AGAIN && !failed_runs.contains(&run) {
            failed_runs.push(run);
        }
        if [SLOW, SLOW_AGAIN, "moved"].contains(&verdict.verdict) {
            let _ = writeln!(
                answer,
                "{}\t{}\t{}\t{seconds:.0} s\t{}",
                verdict.verdict, entry.tree, entry.name, verdict.words
            );
        }
        seen.push(Row {
            result: verdict.kept.to_owned(),
            ..entry.clone()
        });
    }
    let total: usize = counts.iter().map(|(_, count)| count).sum();
    let counted: Vec<String> = counts
        .iter()
        .map(|(word, count)| format!("'{word}': {count}"))
        .collect();
    let _ = writeln!(
        answer,
        "judged {total}: {{{}}}; {} of {} runs would have failed",
        counted.join(", "),
        failed_runs.len(),
        runs.len()
    );
    answer
}

#[cfg(test)]
mod tests {
    use atomos_testkit::floats;
    use proptest::prelude::*;

    use super::{
        FEWEST, Levels, MARGIN_MOST, NEW, Phases, REACH, Recorded, Run, SLOW, SLOW_AGAIN, Time,
        UNRECORDED, Unjudged, at_least, counted, grown, judge, judged, judged_work, level_of,
        phase_named, phases_of, pooled, replay, runs_of, slope,
    };
    use crate::history::{Row, UNSAID};
    use crate::model::{Accepted, Stage, Unit};

    fn row(when: u64, test: &str, seconds: f64, result: &str) -> Row {
        Row {
            when: when.to_string(),
            tier: "release".to_owned(),
            tree: format!("t{when}"),
            seconds,
            result: result.to_owned(),
            name: test.to_owned(),
            processor: None,
            work: None,
            load: None,
        }
    }

    /// Runs of `seconds`, each kept `ok` on a tree of its own.
    fn passed(seconds: &[f64]) -> Vec<Run<'static>> {
        seconds
            .iter()
            .map(|seconds| Run {
                seconds: *seconds,
                result: "ok",
                tree: "elsewhere",
                work: None,
            })
            .collect()
    }

    #[test]
    fn the_median_is_python_s_and_asked_of_enough_runs_alone() {
        let median = |logs: &[f64], fewest| at_least(logs, fewest).map(|sample| sample.median());
        assert_eq!(median(&[3.0, 1.0, 2.0], 3), Some(2.0));
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0], 3), Some(2.5));
        assert_eq!(median(&[4.0, 1.0], 3), None);
        assert_eq!(median(&[], 0), None);
    }

    #[test]
    fn a_time_written_as_nought_is_judged_as_half_a_tenth() {
        let runs = passed(&[0.0; 6]);
        let verdict = judged(&runs, 0.0, 0.1, "a");
        assert_eq!(
            (verdict.verdict, verdict.words.as_str()),
            ("ok", "its level 0.1 s of 6, +0.0 spreads")
        );
        assert!((super::logarithm(0.0) - super::SHORTEST.ln()).abs() < f64::EPSILON);
        assert!((super::logarithm(-1.0) - super::SHORTEST.ln()).abs() < f64::EPSILON);
        assert!((super::logarithm(f64::NAN) - super::SHORTEST.ln()).abs() < f64::EPSILON);
        assert!((super::logarithm(f64::INFINITY) - f64::MAX.ln()).abs() < f64::EPSILON);
    }

    #[test]
    fn too_few_runs_judge_nothing() {
        let runs = [
            Run {
                seconds: 10.0,
                result: "ok",
                tree: "a",
                work: None,
            },
            Run {
                seconds: 11.0,
                result: "failed",
                tree: "a",
                work: None,
            },
        ];
        let verdict = judged(&runs, 100.0, 0.1, "a");
        assert_eq!((verdict.verdict, verdict.kept), ("new", "ok"));
        assert_eq!(verdict.words, "1 runs before, too few to judge by");
    }

    /// Verifies: REQ-CI-780. Technique: boundary value analysis at twice
    /// the level -- just under it, at it, just over it -- and state
    /// transition over two runs of one tree: the first run more than twice
    /// its level is said, the second fails; a run of another tree, or of no
    /// tree known, said again. Oracle: specification -- decision 0358: a
    /// slower test stops a landing only where it took more than twice its
    /// level in two runs of the same tree; one slow run is said.
    #[test]
    fn more_than_twice_the_level_is_said_once_and_fails_on_a_second_run_of_the_same_tree() {
        let mut runs = passed(&[100.0, 101.0, 99.0, 100.0, 102.0, 98.0]);
        let quick = judged(&runs, 50.0, 0.1, "a");
        assert_eq!(quick.verdict, "ok", "never judged for being quick");
        assert_eq!(quick.words, "its level 100.0 s of 6, -6.9 spreads");
        // Above the level, up to twice it: said, nothing more.
        assert_eq!(judged(&runs, 140.0, 0.1, "a").verdict, "high");
        assert_eq!(judged(&runs, 199.0, 0.1, "a").verdict, "high");
        assert_eq!(
            judged(&runs, 200.0, 0.1, "a").verdict,
            "high",
            "twice is not more"
        );
        // At exactly twice any level: never more than twice it, however
        // its logarithm rounds.
        for level in [0.3, 1.1, 7.0, 33.3] {
            let even = passed(&[level; 6]);
            assert_ne!(
                judged(&even, 2.0 * level, 0.1, "a").verdict,
                SLOW,
                "{level}"
            );
        }
        // More than twice whatever the spread: a test whose times swing
        // widely is slow all the same at more than twice its level.
        let wide = judged(&runs, 201.0, 1.0, "a");
        assert_eq!(wide.verdict, SLOW, "{}", wide.words);
        // More than twice: said, the first time on its tree.
        let first = judged(&runs, 201.0, 0.1, "a");
        assert_eq!((first.verdict, first.kept), (SLOW, SLOW));
        assert!(
            first.words.ends_with(
                ": more than twice its level, said -- a second run of the same tree as slow fails \
                 (decision 0358)"
            ),
            "{}",
            first.words
        );
        runs.push(Run {
            seconds: 201.0,
            result: SLOW,
            tree: "a",
            work: None,
        });
        // A second run of the same tree, more than twice: it fails.
        let second = judged(&runs, 230.0, 0.1, "a");
        assert_eq!((second.verdict, second.kept), (SLOW_AGAIN, SLOW_AGAIN));
        assert!(
            second.words.ends_with(
                ": more than twice its level in two runs of this tree on this machine (decision \
                 0358)"
            ),
            "{}",
            second.words
        );
        // A second run of that tree within twice its level: nothing fails.
        assert_eq!(judged(&runs, 150.0, 0.1, "a").verdict, "high");
        // Another tree's run, more than twice: said once again.
        assert_eq!(judged(&runs, 230.0, 0.1, "b").verdict, SLOW);
        // No tree known is no tree's: two such runs are never one tree's.
        let mut unknown = passed(&[100.0; 6]);
        unknown.push(Run {
            seconds: 300.0,
            result: SLOW,
            tree: UNSAID,
            work: None,
        });
        assert_eq!(judged(&unknown, 300.0, 0.1, UNSAID).verdict, SLOW);
        assert_eq!(judged(&unknown, 300.0, 0.1, "").verdict, SLOW);
        // Nor is the tree a job is handed where the driver named none.
        let handed = crate::inputs::handed(None);
        assert_eq!(judged(&unknown, 300.0, 0.1, &handed).verdict, SLOW);
        // A slow run before, of the same tree, that was failed by its tests
        // judges no time and counts for nothing.
        let mut failed = passed(&[100.0; 6]);
        failed.push(Run {
            seconds: 300.0,
            result: "failed",
            tree: "a",
            work: None,
        });
        assert_eq!(judged(&failed, 300.0, 0.1, "a").verdict, SLOW);
    }

    /// Runs of `seconds` on a tree of their own, and one more than twice
    /// its level before, of the tree `tree`.
    fn slow_before(seconds: &[f64], slow: f64, tree: &'static str) -> Vec<Run<'static>> {
        let mut runs = passed(seconds);
        runs.push(Run {
            seconds: slow,
            result: SLOW,
            tree,
            work: None,
        });
        runs
    }

    /// The level runs of `seconds` hold a test to, in seconds.
    fn level(seconds: &[f64]) -> f64 {
        at_least(&level_of(&passed(seconds)), 1)
            .expect("runs that pass")
            .median()
            .exp()
    }

    /// Verifies: REQ-CI-780. Technique: boundary value analysis at a run's
    /// margin above a level below a second -- three tenths where its runs
    /// agree, three of their spreads where they do not, a second at most
    /// -- and a partition by the level, below a second and from one.
    /// Oracle: specification -- decision 0358 as amended on 2026-12-25
    /// (timejudges): below a second a run is more than twice its level only
    /// where it is also more than its margin above it; from a second on,
    /// twice its level alone holds.
    #[test]
    fn a_run_below_a_second_is_slow_only_beyond_its_margin_in_seconds() {
        // Runs that agree, 0.2 s each: the margin is three tenths, so
        // 0.49 s is within it and 0.51 s is beyond it.
        let agreeing = passed(&[0.2; 6]);
        assert_eq!(judged(&agreeing, 0.49, 0.1, "a").verdict, "high");
        let beyond = judged(&agreeing, 0.51, 0.1, "a");
        assert_eq!(beyond.verdict, SLOW, "{}", beyond.words);
        assert!(
            beyond.words.ends_with(
                ": more than twice its level and 0.30 s above it, said -- a second run of the \
                 same tree as slow fails (decision 0358)"
            ),
            "{}",
            beyond.words
        );
        // Runs between nought and six tenths, a job short and uneven: its
        // level 0.2 s, its spread 0.22 s, its margin 0.67 s. Runs of 0.4 s
        // to 0.86 s are no slowness, even on a tree slow before; 0.9 s is,
        // and fails there.
        let uneven = [0.0, 0.2, 0.2, 0.4, 0.4, 0.2, 0.6, 0.0];
        assert!((level(&uneven) - 0.2).abs() < 1e-9);
        let before = slow_before(&uneven, 0.9, "f");
        for second in [0.4, 0.5, 0.6, 0.7, 0.86] {
            let verdict = judged(&before, second, 0.1, "f");
            assert!(
                !matches!(verdict.verdict, SLOW | SLOW_AGAIN),
                "{second}: {}",
                verdict.words
            );
        }
        let again = judged(&before, 0.9, 0.1, "f");
        assert_eq!(again.verdict, SLOW_AGAIN, "{}", again.words);
        assert!(
            again.words.ends_with(
                ": more than twice its level and 0.67 s above it in two runs of this tree on \
                 this machine (decision 0358)"
            ),
            "{}",
            again.words
        );
        // Train F's seven reds (2026-12-25, atomos-build18): the commit
        // stage, "its level 0.2 s of 20, +0.4 spreads" at 0.5 s. A spread
        // of 2.1 in the logarithm about a level of 0.2 s is half the runs
        // at 0.8 s or more and half at nought -- runs of one commit and
        // runs of many: these twenty say the verdict's own figures, +0.4,
        // +0.5 and +0.6 spreads at 0.5 s, 0.6 s and 0.7 s. Its margin is
        // a second, and the seven second runs, 0.4 s to 0.7 s, are no
        // slowness; twice the level alone failed them.
        let train = [[0.0; 10], [0.8; 10]].concat();
        let slow_first = slow_before(&train, 0.8, "f");
        let said = judged(&slow_first, 0.5, 0.1, "f");
        assert!(
            said.words
                .starts_with("its level 0.2 s of 20, +0.4 spreads"),
            "{}",
            said.words
        );
        for second in [0.4, 0.5, 0.6, 0.7] {
            let verdict = judged(&slow_first, second, 0.1, "f");
            assert!(
                !matches!(verdict.verdict, SLOW | SLOW_AGAIN),
                "{second}: {}",
                verdict.words
            );
        }
        assert!(
            [0.5, 0.6, 0.7]
                .iter()
                .all(|second| *second > 2.0 * level(&train))
        );
        // Runs that swing by seconds around half a second: the margin is
        // a second at most, so that 5 s is slow however they swing.
        let swinging = passed(&[0.1, 0.5, 2.0, 0.5, 3.0, 0.1]);
        let five = judged(&swinging, 5.0, 0.1, "a");
        assert_eq!(five.verdict, SLOW, "{}", five.words);
        assert!(
            five.words.contains(" and 1.00 s above it"),
            "{}",
            five.words
        );
        assert_eq!(judged(&swinging, 1.4, 0.1, "a").verdict, "ok");
        assert_eq!(judged(&swinging, 1.6, 0.1, "a").verdict, SLOW);
        // A level of a second: twice it alone, and no margin said.
        let second = passed(&[1.0; 6]);
        assert_eq!(judged(&second, 2.0, 0.1, "a").verdict, "high");
        let past = judged(&second, 2.01, 0.1, "a");
        assert_eq!(past.verdict, SLOW);
        assert!(
            past.words.ends_with(
                ": more than twice its level, said -- a second run of the same tree as \
                            slow fails (decision 0358)"
            ),
            "{}",
            past.words
        );
    }

    /// Verifies: REQ-CI-780. Technique: fault injection -- two breakers,
    /// each run twice on one tree as the gate runs a slow one again: a
    /// test of 30 s made twice as slow and a little more, and a job of
    /// half a second that takes five. Oracle: specification -- decision
    /// 0358: a test truly slower is found at the landing, by its second
    /// run; exactly twice its level is no more than twice it.
    #[test]
    fn a_test_made_twice_as_slow_and_a_short_job_ten_times_as_slow_fail_on_their_second_run() {
        for (level, first, second) in [
            (&[29.5, 30.0, 30.5, 30.0, 29.0, 31.0, 30.0][..], 60.5, 61.0),
            (&[0.4, 0.5, 0.5, 0.6, 0.5, 0.5][..], 5.0, 5.0),
        ] {
            let runs = passed(level);
            let found = judged(&runs, first, 0.1, "broken");
            assert_eq!(found.verdict, SLOW, "{first}: {}", found.words);
            let mut kept = runs.clone();
            kept.push(Run {
                seconds: first,
                result: found.kept,
                tree: "broken",
                work: None,
            });
            let failed = judged(&kept, second, 0.1, "broken");
            assert_eq!(
                (failed.verdict, failed.kept),
                (SLOW_AGAIN, SLOW_AGAIN),
                "{second}: {}",
                failed.words
            );
        }
        // Exactly twice its level is the owner's bound, never past it.
        assert_eq!(
            judged(&passed(&[30.0; 6]), 60.0, 0.1, "broken").verdict,
            "high"
        );
    }

    #[test]
    fn three_runs_in_a_row_that_agree_move_the_level_and_the_level_starts_there() {
        let mut runs = passed(&[100.0; 6]);
        runs.push(Run {
            seconds: 200.0,
            result: SLOW,
            tree: "a",
            work: None,
        });
        runs.push(Run {
            seconds: 201.0,
            result: "high",
            tree: "b",
            work: None,
        });
        let moved = judged(&runs, 202.0, 0.1, "c");
        assert_eq!(moved.verdict, "moved");
        assert!(
            moved
                .words
                .ends_with("its level moved to 201.0 s, as its last three runs agree")
        );
        // From then on, the level is the run that moved it and the two
        // before it, and later ones: four of them judge nothing yet, five do
        // (the answers the Python judge gave on the same history).
        runs.extend(passed(&[202.0]).into_iter().map(|run| Run {
            result: "moved",
            ..run
        }));
        runs.extend(passed(&[200.0, 203.0]));
        let early = judged(&runs, 201.0, 0.1, "d");
        assert_eq!(
            (early.verdict, early.words.as_str()),
            ("new", "4 runs before, too few to judge by")
        );
        runs.extend(passed(&[204.0]));
        let after = judged(&runs, 201.0, 0.1, "d");
        assert_eq!(
            (after.verdict, after.words.as_str()),
            ("ok", "its level 202.0 s of 5, -0.0 spreads")
        );
        // A slow run again counts as a slow one in the three that move it.
        let mut again = passed(&[100.0; 6]);
        again.push(Run {
            seconds: 300.0,
            result: SLOW,
            tree: "a",
            work: None,
        });
        again.push(Run {
            seconds: 300.0,
            result: SLOW_AGAIN,
            tree: "a",
            work: None,
        });
        // Of the same tree, a third: failed, never taken for the level.
        assert_eq!(judged(&again, 300.0, 0.1, "a").verdict, SLOW_AGAIN);
        assert_eq!(judged(&again, 300.0, 0.1, "c").verdict, "moved");
        // Slow twice on one tree within three that agree: the second fails,
        // and the level stays where it was.
        let mut agreeing = passed(&[100.0; 6]);
        for tree in ["a", "b"] {
            agreeing.push(Run {
                seconds: 400.0,
                result: SLOW,
                tree,
                work: None,
            });
        }
        assert_eq!(judged(&agreeing, 400.0, 0.1, "b").verdict, SLOW_AGAIN);
    }

    #[test]
    fn the_machine_s_spread_is_pooled_across_its_tests() {
        let mut history = Vec::new();
        assert!(
            (pooled(&history, "release", Time::Wall) - 0.1).abs() < f64::EPSILON,
            "too few runs"
        );
        for test in ["a", "b", "c", "d", "e", "f"] {
            for (index, seconds) in [10.0, 11.0, 12.0, 13.0, 14.0].into_iter().enumerate() {
                history.push(row(index as u64, test, seconds, "ok"));
            }
        }
        let spread = pooled(&history, "release", Time::Wall);
        assert!(
            (spread - 0.1).abs() > 0.001 && spread > 0.05 && spread < 0.15,
            "{spread}"
        );
        assert!(
            (pooled(&history, "feature", Time::Wall) - 0.1).abs() < f64::EPSILON,
            "another tier"
        );
        let same: Vec<Row> = (0..40).map(|index| row(index, "a", 10.0, "ok")).collect();
        assert!(
            (pooled(&same, "release", Time::Wall) - 0.1).abs() < f64::EPSILON,
            "no spread at all"
        );
    }

    /// Verifies: REQ-CI-780. Technique: state transition over a test's runs
    /// as the shell keeps them -- one slow run of a tree said, the next of
    /// it failed. Oracle: specification -- decision 0358.
    #[test]
    fn a_test_judged_slower_is_said_with_the_phase_that_grew_the_most() {
        // Requirement: roadmap M0.268, the judge names beside a test it
        // calls slow the phase that grew. Technique: metamorphic -- one run
        // of a test whose phases held their levels, the next with one phase
        // made slower: that phase is named, whichever phase is longest.
        // Oracle: each phase's level, the median of its passing runs.
        let mut history: Vec<Row> = (0..6).map(|index| row(index, "t", 100.0, "ok")).collect();
        let mut kept = Vec::new();
        for index in 0..6 {
            kept.push(row(index, &phase_named("t", "build"), 60.0, "ok"));
            kept.push(row(index, &phase_named("t", "start"), 30.0, "ok"));
            // A slow run of a phase sets no level.
            kept.push(row(
                index,
                &phase_named("t", "shutdown"),
                10.0,
                if index == 5 { "slow" } else { "ok" },
            ));
        }
        history.push(row(6, "u", 100.0, "ok"));
        let phases = Phases {
            history: kept,
            of: vec![
                (
                    "t".to_owned(),
                    Recorded::Phases(vec![
                        ("build".to_owned(), 62.0),
                        ("start".to_owned(), 220.0),
                        ("shutdown".to_owned(), 18.0),
                    ]),
                ),
                (
                    "v".to_owned(),
                    Recorded::Unread {
                        why: "its record could not be read: torn".to_owned(),
                    },
                ),
            ],
        };
        let answer = judge(
            &history,
            "release",
            "x",
            "t 300 ok\nu 101 ok\n",
            Some(&phases),
        )
        .expect("judged");
        let lines: Vec<&str> = answer.lines().collect();
        assert!(
            lines[0].starts_with("t\tslow\tslow\t")
                && lines[0].ends_with(
                    "; the phase that grew the most: start, 220.0 s against its level 30.0 s"
                ),
            "{answer}"
        );
        assert_eq!(
            lines[1], "u\tnew\tok\t1 runs before, too few to judge by",
            "a verdict that is no slowdown names no phase"
        );
        let rows = phases.rows(&answer, "release", ("7", "c7"));
        assert_eq!(
            rows.iter()
                .map(|kept| (kept.name.as_str(), kept.result.as_str(), kept.seconds))
                .collect::<Vec<_>>(),
            [
                ("t/build", "slow", 62.0),
                ("t/start", "slow", 220.0),
                ("t/shutdown", "slow", 18.0)
            ]
        );
        assert!(
            rows.iter()
                .all(|kept| kept.when == "7" && kept.tree == "c7" && kept.tier == "release")
        );
        assert_eq!(
            phases.rows("not a judged line\n", "release", ("7", "c7")),
            Vec::new()
        );
        // Every phase below its level: none grew.
        assert_eq!(
            grown(
                &phases.history,
                "release",
                "t",
                &[("build".to_owned(), 55.0), ("start".to_owned(), 20.0)]
            ),
            "no phase of it is above its level"
        );
        // Too few runs of any phase, and no record at all.
        assert_eq!(
            grown(&[], "release", "t", &[("build".to_owned(), 300.0)]),
            format!("no phase of it has {FEWEST} runs to be held to")
        );
        let unrecorded = Phases::default();
        let answer =
            judge(&history, "release", "x", "t 300 ok\n", Some(&unrecorded)).expect("judged");
        assert!(answer.ends_with("; it kept no record\n"), "{answer}");
        // A record that could not be read is said beside the test it is
        // the record of, and keeps no phase.
        let torn: Vec<Row> = (0..6).map(|index| row(index, "v", 100.0, "ok")).collect();
        let answer = judge(&torn, "release", "x", "v 300 ok\n", Some(&phases)).expect("judged");
        assert!(
            answer.ends_with("; its record could not be read: torn\n"),
            "{answer}"
        );
        assert_eq!(phases.rows(&answer, "release", ("7", "c7")), Vec::new());
    }

    #[test]
    fn a_test_s_phases_are_its_own_track_s_summed_by_phase() {
        // Technique: partition of a record's events: the test's own steps,
        // a program's step on a track of its own, the test whole. Oracle:
        // the record's form (atomos-testkit's evidence) -- the test's spans
        // carry the test as their route.
        let event = |route: &str, phase: &str, took: f64| crate::bench::timeline::Timed {
            route: route.to_owned(),
            name: "a step".to_owned(),
            phase: phase.to_owned(),
            module: None,
            outcome: Some("ran".to_owned()),
            began: 0.0,
            took,
        };
        let timed = [
            event("t", "build", 50.0),
            event("Build gw01", "step", 49.0),
            event("t", "start", 20.0),
            event("t", "build", 5.0),
            event("t", "route", 75.0),
        ];
        // The time the record does not hold is its own phase: the phases
        // add up to the judged seconds.
        let phases = phases_of(&timed, "t", 80.0);
        assert_eq!(
            phases,
            [
                ("build".to_owned(), 55.0),
                ("start".to_owned(), 20.0),
                (UNRECORDED.to_owned(), 5.0)
            ]
        );
        assert!((phases.iter().map(|(_, took)| took).sum::<f64>() - 80.0).abs() < 1e-9);
        // Less than a tenth of a second left is no phase.
        assert_eq!(phases_of(&timed, "t", 75.05).len(), 2);
    }

    #[test]
    fn a_run_s_results_are_judged_line_by_line() {
        let mut history: Vec<Row> = (0..6).map(|index| row(index, "t", 100.0, "ok")).collect();
        let answer = judge(
            &history,
            "release",
            "x",
            "t 101 ok\nu 5 ok\nt 300 failed\n",
            None,
        )
        .expect("judged");
        assert_eq!(
            answer,
            "t\tok\tok\tits level 100.0 s of 6, +0.1 spreads\n\
             u\tnew\tok\t0 runs before, too few to judge by\n\
             t\tfailed\tfailed\tfailed, which judges no time\n"
        );
        let first = judge(&history, "release", "x", "t 300 ok\n", None).expect("judged");
        assert!(first.starts_with("t\tslow\tslow\t"), "{first}");
        history.push(Row {
            tree: "x".to_owned(),
            result: SLOW.to_owned(),
            ..row(6, "t", 300.0, "ok")
        });
        let again = judge(&history, "release", "x", "t 300 ok\n", None).expect("judged");
        assert!(again.starts_with("t\tslow-again\tslow-again\t"), "{again}");
        assert_eq!(
            judge(&history, "release", "x", "t 101\n", None),
            Err(Unjudged::Malformed {
                line: "t 101".to_owned()
            })
        );
        assert!(judge(&history, "release", "x", "t many ok\n", None).is_err());
    }

    /// Verifies: REQ-CI-6087. Technique: partition (a verdict written as a
    /// line of the answer, and a test whose name begins with `#`, which no
    /// row may). Oracle: invariant (the answer is rows of its form, which
    /// [`Phases::rows`] reads back; a line no row may be is refused, never
    /// written).
    #[test]
    fn the_answer_is_rows_of_its_form_and_a_test_no_row_may_name_is_refused() {
        let answer = judge(&[], "release", "x", "t 1 ok\nu 1 failed\n", None).expect("judged");
        let phases = Phases {
            history: Vec::new(),
            of: vec![(
                "u".to_owned(),
                Recorded::Phases(vec![("build".to_owned(), 0.5)]),
            )],
        };
        let rows = phases.rows(&answer, "release", ("1", "c"));
        assert_eq!(
            rows.iter()
                .map(|row| (row.name.as_str(), row.result.as_str()))
                .collect::<Vec<_>>(),
            [("u/build", "failed")]
        );
        assert_eq!(
            judge(&[], "release", "x", "#t 1 failed\n", None),
            Err(Unjudged::Unwritten {
                test: "#t".to_owned(),
                source: atomos_tsv::Unwritable::Prose("test")
            })
        );
    }

    /// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
    #[test]
    fn a_case_is_judged_by_its_own_runs_alone() {
        // The pairwise variants on 2026-12-24 and 2026-12-25: a level of
        // 177.5 s for the day's variant, then another variant's 400 s.
        let test = "a_pairwise_variant_holds_every_claim_it_makes";
        let mut history: Vec<Row> = [177.0, 178.0, 177.5, 176.5, 178.5, 177.5]
            .into_iter()
            .enumerate()
            .map(|(index, seconds)| row(index as u64, &format!("{test}[v1]"), seconds, "ok"))
            .collect();
        // The rows of before, without a case, judge none.
        history.extend((6..12).map(|index| row(index, test, 177.5, "ok")));
        // The machine's other tests, which say its own spread.
        for other in ["a", "b", "c", "d", "e"] {
            history.extend(
                [100.0, 101.0, 99.0, 100.5, 99.5, 100.0]
                    .into_iter()
                    .map(|seconds| row(12, other, seconds, "ok")),
            );
        }
        let answer = judge(
            &history,
            "release",
            "x",
            &format!("{test}[v2] 400.0 ok\n{test}[v1] 400.0 ok\n{test}[v1] 178.0 ok\n"),
            None,
        )
        .expect("judged");
        let verdicts: Vec<Vec<&str>> = super::ANSWER_FORM
            .rows(&answer)
            .map(|row| row.expect("a row of the answer").values.to_vec())
            .collect();
        // Another case, with no runs of its own: recorded, not judged.
        assert_eq!(
            verdicts[0],
            [
                &format!("{test}[v2]")[..],
                "new",
                "ok",
                "0 runs before, too few to judge by"
            ]
        );
        // The same case more than twice its own level: still a finding.
        assert_eq!(verdicts[1][..3], [&format!("{test}[v1]")[..], SLOW, SLOW]);
        assert!(
            verdicts[1][3].starts_with("its level 177.5 s of 6, "),
            "{answer}"
        );
        assert_eq!(verdicts[2][..3], [&format!("{test}[v1]")[..], "ok", "ok"]);
    }

    /// Verifies: REQ-CI-780. Technique: state transition over a history --
    /// a run more than twice its level, said; its tree again, failed; the
    /// level moved by three that agree. Oracle: specification -- decision
    /// 0358, a run failed only by a second slow run of its tree.
    #[test]
    fn a_replay_judges_each_run_by_the_runs_before_it() {
        let mut history: Vec<Row> = (0..6).map(|index| row(index, "t", 100.0, "ok")).collect();
        history.push(row(6, "t", 400.0, "ok"));
        history.push(row(7, "t", 100.0, "failed"));
        history.push(Row {
            tier: "feature".to_owned(),
            ..row(8, "t", 100.0, "ok")
        });
        history.push(Row {
            tree: "t6".to_owned(),
            ..row(9, "t", 410.0, "ok")
        });
        history.push(row(10, "t", 405.0, "ok"));
        assert_eq!(
            replay(&history, "release", Time::Wall),
            "slow\tt6\tt\t400 s\tits level 100.0 s of 6, +13.9 spreads: more than twice its level, said -- a second run of the same tree as slow fails (decision 0358)\n\
             slow-again\tt6\tt\t410 s\tits level 100.0 s of 6, +14.1 spreads: more than twice its level in two runs of this tree on this machine (decision 0358)\n\
             moved\tt10\tt\t405 s\tits level 100.0 s of 6, +14.0 spreads: its level moved to 405.0 s, as its last three runs agree\n\
             judged 9: {'new': 5, 'ok': 1, 'slow': 1, 'slow-again': 1, 'moved': 1}; 1 of 10 runs would have failed\n"
        );
    }

    #[test]
    fn a_run_of_several_tests_is_one_run_and_fails_once() {
        // Two tests in each run, both slow twice on one tree in the last
        // two: one run would have failed.
        let mut history = Vec::new();
        for when in 0..6 {
            history.push(row(when, "t", 100.0, "ok"));
            history.push(row(when, "u", 100.0, "ok"));
        }
        for when in [6, 7] {
            for test in ["t", "u"] {
                history.push(Row {
                    tree: "same".to_owned(),
                    ..row(when, test, 400.0, "ok")
                });
            }
        }
        let replayed = replay(&history, "release", Time::Wall);
        assert!(
            replayed.ends_with(
                "judged 16: {'new': 10, 'ok': 2, 'slow': 2, 'slow-again': 2}; 1 of 8 runs would \
                 have failed\n"
            ),
            "{replayed}"
        );
    }

    // Requirement: a stage's time is judged on what its jobs spent of the
    // processor, never on the clock, which a loaded machine stretches
    // (CONTRIBUTING §5d rule 45; decision 0279 section 4, the cpu gate on
    // the judge's moving level). Technique: metamorphic -- the same runs'
    // processor times judged give the verdicts their clock's times would
    // give when the clock is the processor's; a clock stretched fourfold
    // by load changes no verdict on the processor. And partition: a row of
    // the clock's alone is no run of the processor's. Oracle: the judge's
    // rule, as the module states it.
    #[test]
    fn a_time_is_judged_on_the_processor_and_a_loaded_clock_changes_nothing() {
        let measured = |when: u64, wall: f64, processor: f64| super::Row {
            processor: Some(processor),
            ..row(when, "lint", wall, "ok")
        };
        // Six runs of 40 s of the processor; the clock four times as long
        // on a loaded machine in the last three.
        let mut history: Vec<super::Row> = (0..3).map(|when| measured(when, 30.0, 40.0)).collect();
        history.extend((3..6).map(|when| measured(when, 120.0, 40.0)));
        // A row the shell script keeps, of the clock's alone: none of the
        // processor's runs.
        history.push(row(6, "lint", 500.0, "ok"));
        assert_eq!(
            runs_of(&history, "release", "lint", Time::Processor).len(),
            6
        );
        assert_eq!(runs_of(&history, "release", "lint", Time::Wall).len(), 7);
        let floor = pooled(&history, "release", Time::Processor);
        let runs = runs_of(&history, "release", "lint", Time::Processor);
        // The same work on a loaded clock: its level.
        assert_eq!(judged(&runs, 40.0, floor, "t9").verdict, "ok");
        // Work more than twice its level: said.
        let slow = judged(&runs, 110.0, floor, "t9");
        assert_eq!(slow.verdict, SLOW);
        assert!(
            slow.words
                .starts_with("its level 40.0 s of 6, +10.1 spreads: "),
            "{}",
            slow.words
        );
        // The clock's own replay finds the loaded clock, the processor's
        // none.
        assert!(
            replay(&history, "release", Time::Processor)
                .ends_with("judged 6: {'new': 5, 'ok': 1}; 0 of 6 runs would have failed\n"),
            "{}",
            replay(&history, "release", Time::Processor)
        );
        assert_eq!(Time::Wall.of(&history[6]), Some(500.0));
        assert_eq!(Time::Processor.of(&history[6]), None);
    }

    /// Verifies: REQ-CI-780. Technique: partition of a history's rows (a
    /// stage that counts its work, one that does not). Oracle: roadmap
    /// M0.440 -- the machine's own spread is pooled without the stages
    /// whose spread about one median is their work's.
    #[test]
    fn the_machine_s_spread_leaves_out_a_stage_whose_work_is_counted() {
        let steady: Vec<Row> = (0..40)
            .zip([10.0, 11.0, 9.0, 10.5].iter().cycle())
            .map(|(when, seconds)| row(when, "lint", *seconds, "ok"))
            .collect();
        let mut both = steady.clone();
        for (when, seconds) in (40..80).zip([0.1, 2.0, 0.4, 1.6].iter().cycle()) {
            both.push(row(when, "commit", *seconds, "ok"));
            both.push(row(when, "secrets", seconds * 10.0, "ok"));
        }
        let alone = pooled(&steady, "release", Time::Wall);
        assert!(alone > super::UNSAID_SPREAD / 2.0, "{alone}");
        assert!((pooled(&both, "release", Time::Wall) - alone).abs() < f64::EPSILON);
        // The same rows under a name no stage counts widen it.
        let named: Vec<Row> = both
            .iter()
            .map(|row| Row {
                name: format!("{}s", row.name),
                ..row.clone()
            })
            .collect();
        assert!(pooled(&named, "release", Time::Wall) > alone);
    }

    /// What the commit stage's work is counted in.
    fn commits() -> Unit {
        Stage::Commit
            .counted()
            .expect("the commit stage counts its commits")
    }

    /// Runs of a stage whose work is counted, each `(work, seconds)` kept
    /// `ok` on a tree of its own.
    fn worked(runs: &[(u64, f64)]) -> Vec<Run<'static>> {
        runs.iter()
            .map(|(work, seconds)| Run {
                seconds: *seconds,
                result: "ok",
                tree: "elsewhere",
                work: Some(*work),
            })
            .collect()
    }

    /// Ten runs, five of one commit and five of forty, at a fixed start of
    /// 0.1 s and 0.1 s a commit, in turn.
    fn one_and_forty() -> Vec<Run<'static>> {
        worked(&[(1, 0.2), (40, 4.1)].repeat(5))
    }

    /// Verifies: REQ-CI-780. Technique: equivalence partitions of a run's
    /// work against its level's -- at one count held, at the other, between
    /// them -- with the same history judged by one level as before roadmap
    /// M0.440. Oracle: the brief commitperunit (roadmap M0.440): a history
    /// of one and of forty commits at the same time a commit, neither
    /// slow; one level for both says the forty slow.
    #[test]
    fn a_run_of_one_commit_and_one_of_forty_at_the_same_time_a_commit_are_not_slow() {
        let runs = one_and_forty();
        let one = counted(&runs, (0.2, 1), commits(), 0.1, "a");
        assert_eq!(
            (one.verdict, one.words.as_str()),
            ("ok", "its level 0.2 s of 10 for 1 commit, +0.0 spreads")
        );
        let forty = counted(&runs, (4.1, 40), commits(), 0.1, "a");
        assert_eq!(
            (forty.verdict, forty.words.as_str()),
            ("ok", "its level 4.1 s of 10 for 40 commits, +0.0 spreads")
        );
        // Between two counts held: on the line through them.
        let twenty = counted(&runs, (2.1, 20), commits(), 0.1, "a");
        assert_eq!(
            (twenty.verdict, twenty.words.as_str()),
            (
                "ok",
                "its level 2.1 s of 10 for 20 commits, between 0.2 s for 1 and 4.1 s for 40 \
                 commits, +0.0 spreads"
            )
        );
        // One level for both, as the commit stage was judged before: the
        // forty commits more than twice it.
        assert_eq!(judged(&runs, 4.1, 0.1, "a").verdict, SLOW);
    }

    /// Verifies: REQ-CI-780. Technique: boundary values at twice the
    /// level for the work -- exactly twice the time a commit, and a little
    /// more -- of a stage with no fixed start, between counts too, each
    /// judged twice on one tree. Oracle: decision 0358's rule for the same
    /// work: more than twice its level in two runs of one tree fails.
    #[test]
    fn more_than_twice_the_time_a_commit_is_slow_and_again_fails() {
        let runs = worked(&[(1, 0.1), (40, 4.0)].repeat(5));
        assert_eq!(
            counted(&runs, (8.0, 40), commits(), 0.1, "a").verdict,
            "high"
        );
        let first = counted(&runs, (8.2, 40), commits(), 0.1, "a");
        assert_eq!(first.verdict, SLOW, "{}", first.words);
        assert!(
            first
                .words
                .starts_with("its level 4.0 s of 10 for 40 commits, +"),
            "{}",
            first.words
        );
        let mut again = runs.clone();
        again.push(Run {
            seconds: 8.2,
            result: SLOW,
            tree: "a",
            work: Some(40),
        });
        assert_eq!(
            counted(&again, (8.3, 40), commits(), 0.1, "a").verdict,
            SLOW_AGAIN
        );
        // Between the counts held: twenty commits held to 2.0 s.
        assert_eq!(
            counted(&runs, (4.0, 20), commits(), 0.1, "a").verdict,
            "high"
        );
        assert_eq!(counted(&runs, (4.2, 20), commits(), 0.1, "a").verdict, SLOW);
    }

    /// What the secrets stage's work is counted in.
    fn files() -> Unit {
        Stage::Secrets
            .counted()
            .expect("the secrets stage counts its files and versions")
    }

    /// The secrets stage's runs atomos-build21 kept, 2026-12-30 and 31, as
    /// `(work, processor seconds, result)`: lanes' changes of 17 to 3,626
    /// files and versions.
    const BUILD21: [(u64, f64, &str); 17] = [
        (17, 3.3, "slow"),
        (17, 0.4, "ok"),
        (198, 3.2, "ok"),
        (755, 4.4, "ok"),
        (671, 1.7, "ok"),
        (3626, 6.4, "ok"),
        (28, 0.5, "ok"),
        (19, 0.5, "ok"),
        (33, 0.5, "ok"),
        (91, 0.5, "ok"),
        (38, 0.5, "ok"),
        (44, 0.6, "ok"),
        (33, 0.6, "ok"),
        (62, 0.6, "ok"),
        (52, 0.6, "ok"),
        (38, 0.6, "ok"),
        (93, 0.5, "ok"),
    ];

    /// Verifies: REQ-CI-780. Technique: equivalence partitions of the runs
    /// a slope is read from -- on a line, one far off it, falling, of one
    /// count, none. Oracle: Sen (1968), the median of the pairwise slopes,
    /// computed by hand.
    #[test]
    fn a_time_a_unit_is_the_median_slope_that_a_run_far_off_does_not_move() {
        let on = [
            (10, 0.52),
            (100, 0.7),
            (1000, 2.5),
            (5000, 10.5),
            (40, 0.58),
        ];
        assert!((slope(&on) - 0.002).abs() < 1e-12, "{}", slope(&on));
        // One run five times as slow moves it not.
        let mut off = on.to_vec();
        off.push((1000, 12.5));
        assert!((slope(&off) - 0.002).abs() < 1e-12, "{}", slope(&off));
        // A falling time is no negative one; one count, or none, says none.
        assert!(slope(&[(10, 3.0), (20, 2.0), (30, 1.0)]).abs() < f64::EPSILON);
        assert!(slope(&[(7, 3.0), (7, 2.0), (7, 4.0)]).abs() < f64::EPSILON);
        assert!(slope(&[]).abs() < f64::EPSILON);
    }

    /// Verifies: REQ-CI-780. Technique: breaker -- a scan 2.2 times as slow
    /// a file, at the most a machine's runs held and at a cut's size, on
    /// three trees in a row each run twice, as the driver runs a slow stage
    /// again -- with the boundary below twice and at a lane's size, and a
    /// rise accepted. Oracle: decision 0358 as amended 2026-12-31 and the
    /// figures the runs kept: atomos-build21's of lanes, about 0.4 s and
    /// 1.8 ms a file, and the line's cuts 3 and 4 on atomos-build20, 7.4 s
    /// for 4,369 files and versions and 13.0 s for 9,476.
    #[test]
    fn a_scan_more_than_twice_as_slow_a_file_stays_slow_until_its_rise_is_accepted() {
        let recorded: Vec<Run<'static>> = BUILD21
            .iter()
            .map(|(work, seconds, result)| Run {
                seconds: *seconds,
                result,
                tree: "elsewhere",
                work: Some(*work),
            })
            .collect();
        let held: Vec<(u64, f64)> = BUILD21
            .iter()
            .filter(|(_, _, result)| *result == "ok")
            .map(|(work, seconds, _)| (*work, *seconds))
            .collect();
        let rate = slope(&held);
        assert!((0.0017..0.0019).contains(&rate), "{rate}");
        #[expect(clippy::cast_precision_loss, reason = "below 10,000")]
        let scan = |work: u64, times: f64| 0.4 + times * rate * work as f64;
        // The cuts at their size: within their time a file, never slow.
        for (work, seconds) in [(4369, 7.4), (9476, 13.0)] {
            let cut = counted(&recorded, (seconds, work), files(), 0.1, "cut");
            assert_eq!(cut.verdict, "ok", "{work}: {}", cut.words);
        }
        for work in [3626, 9476] {
            let slower = scan(work, 2.2);
            let mut runs = recorded.clone();
            for tree in ["a", "b", "c"] {
                for expected in [SLOW, SLOW_AGAIN] {
                    let verdict = counted(&runs, (slower, work), files(), 0.1, tree);
                    assert_eq!(
                        verdict.verdict, expected,
                        "{work} {tree}: {}",
                        verdict.words
                    );
                    runs.push(Run {
                        seconds: slower,
                        result: verdict.kept,
                        tree,
                        work: Some(work),
                    });
                }
            }
        }
        // Below twice at a cut's size, and a lane's change of 700 files
        // twice as slow a file, its start in it: not slow.
        assert_ne!(
            counted(&recorded, (scan(9476, 1.9), 9476), files(), 0.1, "x").verdict,
            SLOW
        );
        assert_ne!(
            counted(&recorded, (scan(700, 2.2), 700), files(), 0.1, "x").verdict,
            SLOW
        );
        // The commit stage's levels, the same runs: a cut's size is held
        // to their flatter line, three slow runs move it.
        let mut moving = recorded.clone();
        let mut said = Vec::new();
        for tree in ["a", "b", "c"] {
            let verdict = counted(&moving, (scan(3626, 2.2), 3626), commits(), 0.1, tree);
            said.push(verdict.verdict);
            moving.push(Run {
                seconds: scan(3626, 2.2),
                result: verdict.kept,
                tree,
                work: Some(3626),
            });
        }
        assert_eq!(said, [SLOW, SLOW, "moved"]);
        // A rise accepted in the repository, with why, holds the slower
        // scan; without it the same run is slow.
        let micros = format!("{:.0}", (2.2 * rate * 1e6).ceil());
        let accepted = Unit {
            accepted: Some(Accepted {
                micros: micros.parse().expect("a few thousand microseconds"),
                why: "a rule the scan is given",
            }),
            ..files()
        };
        let slower = scan(9476, 2.2);
        let held = counted(&recorded, (slower, 9476), accepted, 0.1, "new");
        assert_eq!(held.verdict, "ok", "{}", held.words);
        assert!(
            held.words.contains("accepted: a rule the scan is given"),
            "{}",
            held.words
        );
        assert_eq!(
            counted(&recorded, (slower, 9476), files(), 0.1, "new").verdict,
            SLOW
        );
        assert!(files().per_unit && !commits().per_unit);
    }

    /// Verifies: REQ-CI-780. Technique: equivalence partitions of where a
    /// run's work lies against what its level holds -- below the fewest,
    /// above the most within [`REACH`] and beyond it -- and of what a level
    /// holds: runs of one count only, runs that say no work, fewer than
    /// five, a run whose work was not said, a stage that counts none.
    /// Oracle: the coordinator's ruling of 2026-12-26 on the review of
    /// commitperunit (finding 1): less work held to the fewest's level,
    /// more to the line of its levels, beyond its reach said extrapolated
    /// and kept, failing nothing.
    #[test]
    fn work_beyond_the_held_counts_is_judged_up_to_the_reach_and_said() {
        // Runs of one commit and of two: a span of one, reaching to seven.
        let ones = worked(&[(1, 0.2), (2, 0.2)].repeat(3));
        let four = counted(&ones, (0.2, 4), commits(), 0.1, "a");
        assert_eq!(
            (four.verdict, four.words.as_str()),
            (
                "ok",
                "its level 0.2 s of 6 for 4 commits, above the most held, 0.2 s for 2 commits and \
                 0.000 s a commit more, +0.0 spreads"
            )
        );
        let forty = counted(&ones, (4.1, 40), commits(), 0.1, "a");
        assert_eq!(
            (forty.verdict, forty.kept, forty.words.as_str()),
            (
                NEW,
                "ok",
                "40 commits, more than 5 times the span of its level's runs, 1 to 2, above the \
                 most, so its line extrapolated that far judges nothing"
            )
        );
        // At the reach, judged; a unit beyond it, not.
        assert_eq!(counted(&ones, (0.2, 7), commits(), 0.1, "a").verdict, "ok");
        assert_eq!(counted(&ones, (0.2, 8), commits(), 0.1, "a").verdict, NEW);
        // One level judged the forty slow.
        assert_eq!(judged(&ones, 4.1, 0.1, "a").verdict, SLOW);
        // Runs of one count only span nothing: no count above it is judged,
        // the next run kept there giving the level its span.
        let one_count = worked(&[(1, 0.2); 6]);
        assert_eq!(
            counted(&one_count, (0.2, 1), commits(), 0.1, "a").verdict,
            "ok"
        );
        assert_eq!(
            counted(&one_count, (0.2, 2), commits(), 0.1, "a").verdict,
            NEW
        );
        let none = counted(&ones, (0.1, 0), commits(), 0.1, "a");
        assert_eq!(
            (none.verdict, none.words.as_str()),
            (
                "ok",
                "its level 0.2 s of 6 for 0 commits, below the fewest held, 0.2 s for 1 commit, \
                 -6.9 spreads"
            )
        );
        // Runs that say no work are no runs of it.
        let mut unsaid = passed(&[0.2; 6]);
        unsaid.extend(worked(&[(1, 0.2); 3]));
        assert_eq!(
            counted(&unsaid, (0.2, 1), commits(), 0.1, "a").words,
            "3 runs before, too few to judge by"
        );
        let not_counted = judged_work(&ones, (0.2, None), Some(commits()), 0.1, "a");
        assert_eq!(
            (
                not_counted.verdict,
                not_counted.kept,
                not_counted.words.as_str()
            ),
            (
                NEW,
                "ok",
                "its commits were not counted, so none to judge by"
            )
        );
        // A stage that counts nothing is judged as any test is.
        assert_eq!(
            judged_work(&passed(&[100.0; 6]), (300.0, Some(3)), None, 0.1, "a"),
            judged(&passed(&[100.0; 6]), 300.0, 0.1, "a")
        );
    }

    /// Verifies: REQ-CI-780. Technique: breakers -- a stage five times
    /// slower than its line says, at work below its held counts and above
    /// them up to [`REACH`] spans, judged twice on one tree; the same work
    /// at its line's time beside it; and the bound below the held counts,
    /// which is the fewest's level, not the line's. Oracle: the
    /// coordinator's ruling of 2026-12-26 on the review of commitperunit
    /// (finding 1): "a stage five times slower above the range and below
    /// it is red", below it judged against the lowest level.
    #[test]
    fn a_stage_five_times_slower_below_or_above_its_held_counts_fails() {
        // A fixed start of a second and a tenth a commit, ten to forty: a
        // span of thirty, reaching to 190.
        let runs = worked(&[(10, 2.0), (20, 3.0), (30, 4.0), (40, 5.0)].repeat(2));
        for (work, line) in [(2, 1.2), (100, 11.0), (190, 20.0)] {
            assert_eq!(
                counted(&runs, (line, work), commits(), 0.1, "a").verdict,
                "ok",
                "{work} commits at its line's time"
            );
            let slower = line * 5.0;
            let first = counted(&runs, (slower, work), commits(), 0.1, "a");
            assert_eq!(first.verdict, SLOW, "{}", first.words);
            let mut again = runs.clone();
            again.push(Run {
                seconds: slower,
                result: SLOW,
                tree: "a",
                work: Some(work),
            });
            let failed = counted(&again, (slower, work), commits(), 0.1, "a");
            assert_eq!(failed.verdict, SLOW_AGAIN, "{}", failed.words);
        }
        // Below: held to the fewest's level, not the line's 1.2 s.
        assert!(
            counted(&runs, (6.0, 2), commits(), 0.1, "a")
                .words
                .starts_with("its level 2.0 s of 8 for 2 commits, below the fewest held"),
        );
        // Above: on the line of its levels.
        assert!(
            counted(&runs, (55.0, 100), commits(), 0.1, "a")
                .words
                .starts_with(
                    "its level 11.0 s of 8 for 100 commits, above the most held, 5.0 s for 40 \
                     commits and 0.100 s a commit more"
                ),
        );
        // Below, five times what the line would say is slow only where it
        // is more than twice the fewest's level: held from thirty commits
        // on, two commits at five times 1.2 s are under twice 4.0 s.
        let from_thirty = worked(&[(30, 4.0), (40, 5.0)].repeat(3));
        assert_eq!(
            counted(&from_thirty, (6.0, 2), commits(), 0.1, "a").verdict,
            "high"
        );
        assert_eq!(
            counted(&from_thirty, (8.2, 2), commits(), 0.1, "a").verdict,
            SLOW
        );
    }

    /// Verifies: REQ-CI-780. Technique: example of each move of the
    /// pool-adjacent-violators algorithm -- a count quicker than the one
    /// before pooled with it, a count's runs taken together, a pool that
    /// takes the next -- and boundary values of a count: below the fewest,
    /// at one, between two, beyond the most; a level of one count, whose
    /// line is flat. Oracle: the isotonic regression under absolute
    /// deviations (Robertson, Wright and Dykstra 1988), and the line
    /// through its lowest and highest level, worked by hand.
    #[test]
    fn a_level_never_falls_as_the_work_grows_and_lies_on_a_line_between_counts() {
        let levels = Levels::of(&[
            (20, 0.9),
            (1, 0.5),
            (10, 1.0),
            (2, 0.3),
            (3, 0.4),
            (10, 1.2),
        ])
        .expect("of runs");
        assert_eq!(
            levels.at,
            [(1, 0.4), (2, 0.4), (3, 0.4), (10, 1.0), (20, 1.0)]
        );
        assert_eq!(levels.range(), ((1, 0.4), (20, 1.0)));
        assert!((levels.rate - 0.6 / 19.0).abs() < 1e-12);
        assert!((levels.at(0) - 0.4).abs() < 1e-12);
        assert!((levels.at(2) - 0.4).abs() < 1e-12);
        assert!((levels.at(5) - (0.4 + 0.6 * 2.0 / 7.0)).abs() < 1e-12);
        assert!((levels.at(15) - 1.0).abs() < 1e-12);
        assert!((levels.at(20) - 1.0).abs() < 1e-12);
        assert!((levels.at(39) - 1.6).abs() < 1e-12);
        assert_eq!(levels.said(10, commits()), " for 10 commits");
        assert_eq!(
            levels.said(5, commits()),
            " for 5 commits, between 0.4 s for 3 and 1.0 s for 10 commits"
        );
        assert_eq!(
            levels.said(0, commits()),
            " for 0 commits, below the fewest held, 0.4 s for 1 commit"
        );
        assert_eq!(
            levels.said(39, commits()),
            " for 39 commits, above the most held, 1.0 s for 20 commits and 0.032 s a commit more"
        );
        // One count held: its line is flat, never falling.
        let flat = Levels::of(&[(7, 3.0), (7, 2.0), (7, 4.0)]).expect("of runs");
        assert!(flat.rate.abs() < 1e-12 && (flat.at(70) - 3.0).abs() < 1e-12);
        assert_eq!(Levels::of(&[]), None);
    }

    /// The rows of a record of measurement 0437, `record`, whose eight
    /// columns are the first eight of a history's, as the record states
    /// them: read as a history's rows of the one form, the load unsaid.
    fn recorded(record: &str) -> Vec<Row> {
        let lines: String = record
            .lines()
            .flat_map(|line| [line, "\t", UNSAID, "\t", UNSAID, "\n"])
            .collect();
        crate::history::rows(&lines)
    }

    /// Measurement 0437's histories: the commit and the secrets stages'
    /// runs on each build VM, 2026-12-22 to 2026-12-26, read from the
    /// gates' logs, one a machine.
    const MEASURED: [&str; 17] = [
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build2.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build3.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build5.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build7.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build8.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build10.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build11.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build12.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build13.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build14.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build15.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build16.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build18.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build19.tsv"
        ),
        BUILD20,
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build21.tsv"
        ),
        include_str!(
            "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build24.tsv"
        ),
    ];

    /// Verifies: REQ-CI-780. Technique: replay of real histories, every
    /// run of measurement 0437 judged by its processor time, as the driver
    /// judges a stage ([`crate::times`]), in each tier of each machine.
    /// Oracle: a characterization of the measured replay -- the figures
    /// measurement 0437 states, which a replica of the judge in Python gave
    /// over the same rows, as the secrets stage held per unit moves them
    /// (decision 0358, amended 2026-12-31): as many runs slow, one level
    /// moved fewer -- by runs more than twice it, which now move none --,
    /// and so four runs judged that the move had left too few runs to
    /// judge by.
    #[test]
    fn the_runs_of_measurement_0437_replayed_say_its_figures() {
        let mut verdicts: Vec<(String, usize)> = Vec::new();
        let mut rows = 0;
        for history in MEASURED {
            let history = recorded(history);
            rows += history.len();
            for tier in ["commit", "feature"] {
                let replayed = replay(&history, tier, Time::Processor);
                let counts = replayed
                    .lines()
                    .last()
                    .and_then(|line| line.split_once('{'))
                    .and_then(|(_, counts)| counts.split_once('}'))
                    .map_or("", |(counts, _)| counts);
                for count in counts.split(", ").filter(|count| !count.is_empty()) {
                    let (word, many) = count.split_once(": ").expect("a verdict and its count");
                    let many: usize = many.parse().expect("a count");
                    let word = word.trim_matches('\'').to_owned();
                    match verdicts.iter_mut().find(|(said, _)| *said == word) {
                        Some((_, total)) => *total += many,
                        None => verdicts.push((word, many)),
                    }
                }
            }
        }
        verdicts.sort();
        assert_eq!(rows, 6_663);
        assert_eq!(
            verdicts,
            [
                ("high".to_owned(), 493),
                ("moved".to_owned(), 2),
                ("new".to_owned(), 356),
                ("ok".to_owned(), 5_707),
                ("slow".to_owned(), 105),
            ]
        );
    }

    /// Measurement 0437's history of atomos-build20: its commit stage's
    /// runs that judged commits and its secrets stage's, 2026-12-22 to
    /// 2026-12-26.
    const BUILD20: &str = include_str!(
        "../../../docs/measurements/0437-a-stage-s-time-for-its-work/atomos-build20.tsv"
    );

    /// Verifies: REQ-CI-780. Technique: replay of a real history, the
    /// commit stage's 90 runs of 1 to 237 commits on one build VM, judged
    /// per commit and by one level -- as the judge held them before roadmap
    /// M0.440, the machine's spread pooled over them too. Oracle: a
    /// characterization of the measured replay -- measurement 0437 replays
    /// these rows among the 1,475 such runs on sixteen build VMs, with a
    /// replica of the judge in Python the record describes, which gave
    /// these figures for them: one level says 8 and 4 of them slow in the
    /// commit and the feature tier, the level for their work 3 and none.
    /// Each `slow` is a run the gate runs again at once; its trees are
    /// unknown (`-`), so no run here is failed.
    #[test]
    fn the_commit_stage_s_runs_on_a_build_vm_replayed_are_held_to_their_commits() {
        let history: Vec<Row> = recorded(BUILD20)
            .into_iter()
            .filter(|row| row.name == "commit")
            .collect();
        assert_eq!(history.len(), 90);
        let summary = |history: &[Row], tier: &str| -> (String, usize) {
            let replayed = replay(history, tier, Time::Processor);
            let slow = replayed
                .lines()
                .filter(|line| line.starts_with("slow\t"))
                .count();
            (replayed.lines().last().unwrap_or_default().to_owned(), slow)
        };
        // As one level: kept under a name no stage counts, its work unsaid.
        let one_level: Vec<Row> = history
            .iter()
            .map(|row| Row {
                name: "messages".to_owned(),
                work: None,
                ..row.clone()
            })
            .collect();
        assert_eq!(
            summary(&history, "commit"),
            (
                "judged 69: {'new': 5, 'ok': 50, 'slow': 3, 'high': 11}; 0 of 69 runs would have \
                 failed"
                    .to_owned(),
                3
            )
        );
        assert_eq!(
            summary(&one_level, "commit"),
            (
                "judged 69: {'new': 9, 'ok': 50, 'slow': 8, 'high': 1, 'moved': 1}; 0 of 69 runs \
                 would have failed"
                    .to_owned(),
                8
            )
        );
        assert_eq!(
            summary(&history, "feature"),
            (
                "judged 21: {'new': 5, 'ok': 13, 'high': 3}; 0 of 21 runs would have failed"
                    .to_owned(),
                0
            )
        );
        assert_eq!(
            summary(&one_level, "feature"),
            (
                "judged 21: {'new': 9, 'high': 4, 'slow': 4, 'ok': 3, 'moved': 1}; 0 of 21 runs \
                 would have failed"
                    .to_owned(),
                4
            )
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_run_is_never_failed_for_being_quicker_than_its_level(
            times in proptest::collection::vec(floats::within(1.0f64..10_000.0), FEWEST..30),
            quicker in floats::within(0.01f64..1.0),
        ) {
            let runs: Vec<Run<'_>> = times
                .iter()
                .map(|seconds| Run { seconds: *seconds, result: "ok", tree: "a", work: None })
                .collect();
            let lowest = times.iter().copied().fold(f64::INFINITY, f64::min);
            let verdict = judged(&runs, lowest * quicker, 0.1, "a");
            prop_assert_eq!(verdict.verdict, "ok");
        }

        /// Verifies: REQ-CI-780. Technique: property -- whatever the runs
        /// before, short or long, and a slow run of the same tree among
        /// them, a run no more than three tenths above its level is never
        /// slow. Oracle: specification -- decision 0358 as amended: the
        /// margin is never below three tenths, the history's own grain.
        #[test]
        fn a_run_within_three_tenths_of_its_level_is_never_slow(
            times in proptest::collection::vec(floats::within(0.0f64..10.0), FEWEST..30),
            above in floats::within(0.0f64..0.3),
        ) {
            let level = level(&times);
            let runs = slow_before(&times, level * 10.0 + 1.0, "a");
            let verdict = judged(&runs, level + above, 0.1, "a");
            prop_assert!(
                !matches!(verdict.verdict, SLOW | SLOW_AGAIN),
                "{}",
                verdict.words
            );
        }

        /// Verifies: REQ-CI-780. Technique: property -- a level of a second
        /// or more, any spread, a run more than twice it on a tree slow
        /// before fails; a level below a second, a run more than twice it
        /// and more than a second above it fails too. Oracle:
        /// specification -- decision 0358: twice its level in two runs of
        /// one tree, the margin deciding only below a second.
        #[test]
        fn more_than_twice_and_a_second_above_the_level_fails_on_a_second_run(
            times in proptest::collection::vec(floats::within(0.0f64..10_000.0), FEWEST..30),
            factor in floats::within(2.001f64..20.0),
        ) {
            let level = level(&times);
            let seconds = (level * factor).max(level + MARGIN_MOST + 0.001);
            let runs = slow_before(&times, seconds, "a");
            let verdict = judged(&runs, seconds, 1.0, "a");
            prop_assert_eq!(verdict.verdict, SLOW_AGAIN, "{}", verdict.words);
        }

        /// Verifies: REQ-CI-780. Technique: property -- whatever the runs
        /// before, one run alone of a tree never seen fails nothing.
        /// Oracle: specification -- decision 0358: one slow run is said.
        #[test]
        fn one_run_of_a_tree_never_fails_whatever_it_took(
            times in proptest::collection::vec(floats::within(1.0f64..10_000.0), FEWEST..30),
            seconds in floats::within(0.01f64..1.0e6),
        ) {
            let runs: Vec<Run<'_>> = times
                .iter()
                .map(|seconds| Run { seconds: *seconds, result: SLOW, tree: "before", work: None })
                .chain(times.iter().map(|seconds| Run { seconds: *seconds, result: "ok", tree: "before", work: None }))
                .collect();
            let verdict = judged(&runs, seconds, 0.1, "new");
            prop_assert_ne!(verdict.verdict, SLOW_AGAIN);
        }

        // Requirement: a stage whose work is counted is held to what its
        // runs took for that much work (roadmap M0.440): at its level for
        // its work, or quicker, never slow; more than twice it and more
        // than a second above, on a tree slow before, failed. Technique:
        // property over histories of a fixed start and a time a unit, of
        // any counts, a run of any count from none to REACH spans of them
        // above the most -- below them held to the fewest's time, above
        // them to the line.
        // Oracle: decision 0358's rule for the same work, and the
        // coordinator's ruling of 2026-12-26 on where a level reaches.
        #[test]
        fn a_counted_run_is_held_to_its_level_for_its_work(
            start in 0u32..50,
            per_unit in 0u32..20,
            counts in proptest::collection::vec(0u64..300, FEWEST..20),
            pick in any::<proptest::sample::Index>(),
            share in floats::within(0.0f64..=1.0),
        ) {
            let line = |work: u64| {
                #[expect(clippy::cast_precision_loss, reason = "below 300")]
                let units = work as f64;
                f64::from(start) / 10.0 + f64::from(per_unit) / 100.0 * units
            };
            let runs: Vec<Run<'_>> = counts
                .iter()
                .map(|work| Run { seconds: line(*work), result: "ok", tree: "a", work: Some(*work) })
                .collect();
            let fewest = counts.iter().copied().min().expect("five counts at least");
            let most = counts.iter().copied().max().expect("five counts at least");
            let reached = usize::try_from(most + (most - fewest) * REACH + 1).expect("below 1,800");
            let work = u64::try_from(pick.index(reached)).expect("below 1,800");
            let level = line(work.max(fewest));
            let unit = commits();
            let held = counted(&runs, (level * share, work), unit, 0.1, "b");
            prop_assert_eq!(held.verdict, "ok", "{}", held.words);
            let slower = 2.0 * level + 1.1;
            let mut slow_before = runs.clone();
            slow_before.push(Run { seconds: slower, result: SLOW, tree: "b", work: Some(work) });
            let failed = counted(&slow_before, (slower, work), unit, 0.1, "b");
            prop_assert_eq!(failed.verdict, SLOW_AGAIN, "{}", failed.words);
        }
    }
}
