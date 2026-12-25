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
//!   second more;
//! - one of three runs in a row, each more than [`SAID`] spreads above the
//!   level before them and agreeing with each other within [`AGREED`] of
//!   its spreads, moves the level;
//! - a run more than [`TWICE`] its level is said, [`SLOW`], and fails
//!   nothing alone: a run of the same tree ([`crate::repository::tree_name`])
//!   that took more than twice its level before makes it [`SLOW_AGAIN`],
//!   which fails -- the owner's rule of 2026-12-25 (decision 0358): a
//!   slower test stops a landing only where it took more than twice as long
//!   in two runs of one tree, so that one run on a loaded machine stops
//!   nothing and a tree that is slower is still stopped;
//! - any other run more than [`SAID`] spreads above its level is said.
//!
//! A run is never judged for being quick, and fewer than [`FEWEST`] runs
//! judge nothing. A time the history wrote as `0.0` -- under its tenth of
//! a second -- is taken as [`SHORTEST`], half that tenth: a logarithm of
//! nought is none. The levels are a machine's -- each history is kept
//! under its host's name -- and a tier's; a test program is built with the
//! one set of features its gate names (`crate::suites`), so a test's level
//! is its features' too. An absolute bound -- stage 1's processor time
//! (`ci/stage-one.tsv`), a deadline a test holds of a property of security
//! or of real time -- is no level and is held as it is.

use std::fmt::Write as _;

use crate::history::Row;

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

/// The least time judged: half the tenth of a second a history writes a
/// time in, for one written as nought.
pub const SHORTEST: f64 = 0.05;

/// The logarithm a time is judged in.
fn logarithm(seconds: f64) -> f64 {
    seconds.max(SHORTEST).ln()
}

/// The results a level is made of; [`SLOW`] and [`SLOW_AGAIN`] are none.
pub const PASSING: [&str; 3] = ["ok", "high", "moved"];

/// The verdict on a run more than [`TWICE`] its level: said, and failing
/// nothing alone.
pub const SLOW: &str = "slow";

/// The verdict on a run more than [`TWICE`] its level where a run of the
/// same tree was so before: it fails (decision 0358).
pub const SLOW_AGAIN: &str = "slow-again";

/// The tree a run names where none was known, which is no tree's: two runs
/// of it are never one tree's.
pub const UNKNOWN_TREE: &str = "-";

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
}

/// The median of `values`, as Python's `statistics.median` takes it: the
/// middle one, or the mean of the two middle ones.
fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[middle]
    } else {
        f64::midpoint(sorted[middle - 1], sorted[middle])
    }
}

/// The median of `values`, and their spread about it.
fn robust(values: &[f64]) -> (f64, f64) {
    let middle = median(values);
    let away: Vec<f64> = values.iter().map(|value| (value - middle).abs()).collect();
    (middle, 1.4826 * median(&away))
}

/// This machine's own spread in the tier, in the logarithm: of every
/// passing run of every test from its test's median, in the `time` judged.
#[must_use]
pub fn pooled(history: &[Row], tier: &str, time: Time) -> f64 {
    let mut by_test: Vec<(&str, Vec<f64>)> = Vec::new();
    for row in history {
        if row.tier == tier
            && passing(&row.result)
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
        if logs.len() >= FEWEST {
            let middle = median(logs);
            away.extend(logs.iter().map(|value| value - middle));
        }
    }
    if away.len() < 30 {
        return UNSAID_SPREAD;
    }
    let spread = robust(&away).1;
    if spread == 0.0 { UNSAID_SPREAD } else { spread }
}

/// The test's runs in the tier, in order: its seconds of the `time`
/// judged, its result and its tree; a row that says no such time is none.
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
            })
        })
        .collect()
}

/// The runs a test is held to: its passing ones since its level last moved
/// -- the run that moved it and the two passing before it -- the last
/// [`LEVEL`] of them, in the logarithm.
fn level_of(runs: &[Run<'_>]) -> Vec<f64> {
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
    let logs: Vec<f64> = runs[start..]
        .iter()
        .filter(|run| passing(run.result))
        .map(|run| logarithm(run.seconds))
        .collect();
    logs[logs.len().saturating_sub(LEVEL)..].to_vec()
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
    let logs = level_of(runs);
    if logs.len() < FEWEST {
        return Verdict {
            verdict: "new",
            kept: "ok",
            words: format!("{} runs before, too few to judge by", logs.len()),
        };
    }
    let (middle, spread) = robust(&logs);
    let spread = spread.max(floor);
    let level = middle.exp();
    let away = (logarithm(seconds) - middle) / spread;
    let words = format!(
        "its level {level:.1} s of {}, {away:+.1} spreads",
        logs.len()
    );
    // More than twice its level, whatever its spread (decision 0358): once
    // said, and failed where a run before of the same tree was so too --
    // before the level is moved by them, which would take a slowness seen
    // twice for the test's own.
    let twice = logarithm(seconds) - middle > TWICE.ln() + AT_TWICE;
    let known = tree != UNKNOWN_TREE && !tree.is_empty();
    if twice && known && runs.iter().any(|run| run.tree == tree && slow(run.result)) {
        return Verdict::of(
            SLOW_AGAIN,
            format!(
                "{words}: more than twice its level, and so before on the same tree: no time \
                 of its own on this machine (decision 0358)"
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
    if latest.len() == 3 && latest.iter().all(above) && highest - lowest <= AGREED * spread {
        let moved = median(&latest);
        return Verdict::of(
            "moved",
            format!("{words}: its level moved to {moved:.1} s, as its last three runs agree"),
        );
    }
    if twice {
        return Verdict::of(
            SLOW,
            format!(
                "{words}: more than twice its level, said -- a second run of the same tree as \
                 slow fails (decision 0358)"
            ),
        );
    }
    Verdict::of("high", words)
}

/// A run's results on the tree `tree` judged against `history` in `tier`,
/// on the clock: `results` a line a test -- the test, its seconds, `ok` or
/// another result -- and the answer a line a test: the test, the verdict,
/// the result to keep, the words. A test that did not pass judges no time.
///
/// # Errors
///
/// A line that is not a test, its seconds and its result, named.
pub fn judge(history: &[Row], tier: &str, tree: &str, results: &str) -> Result<String, Malformed> {
    let floor = pooled(history, tier, Time::Wall);
    let mut answer = String::new();
    for line in results.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [test, seconds, result] = fields.as_slice() else {
            return Err(Malformed {
                line: line.to_owned(),
            });
        };
        if *result != "ok" {
            let _ = writeln!(
                answer,
                "{test}\tfailed\tfailed\tfailed, which judges no time"
            );
            continue;
        }
        let seconds: f64 = seconds.parse().map_err(|_| Malformed {
            line: line.to_owned(),
        })?;
        let verdict = judged(
            &runs_of(history, tier, test, Time::Wall),
            seconds,
            floor,
            tree,
        );
        let _ = writeln!(
            answer,
            "{test}\t{}\t{}\t{}",
            verdict.verdict, verdict.kept, verdict.words
        );
    }
    Ok(answer)
}

/// A line of results that is not a test, its seconds and its result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a test, its seconds and its result: {line:?}")]
pub struct Malformed {
    /// The line.
    pub line: String,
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
        let verdict = judged(
            &runs_of(&seen, tier, &entry.name, time),
            seconds,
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
        FEWEST, Malformed, Run, SLOW, SLOW_AGAIN, Time, UNKNOWN_TREE, judge, judged, median,
        pooled, replay, runs_of,
    };
    use crate::history::Row;

    fn row(when: u64, test: &str, seconds: f64, result: &str) -> Row {
        Row {
            when: when.to_string(),
            tier: "release".to_owned(),
            tree: format!("t{when}"),
            seconds,
            result: result.to_owned(),
            name: test.to_owned(),
            processor: None,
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
            })
            .collect()
    }

    #[test]
    fn the_median_is_python_s() {
        assert!((median(&[3.0, 1.0, 2.0]) - 2.0).abs() < f64::EPSILON);
        assert!((median(&[4.0, 1.0, 2.0, 3.0]) - 2.5).abs() < f64::EPSILON);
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
    }

    #[test]
    fn too_few_runs_judge_nothing() {
        let runs = [
            Run {
                seconds: 10.0,
                result: "ok",
                tree: "a",
            },
            Run {
                seconds: 11.0,
                result: "failed",
                tree: "a",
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
        });
        // A second run of the same tree, more than twice: it fails.
        let second = judged(&runs, 230.0, 0.1, "a");
        assert_eq!((second.verdict, second.kept), (SLOW_AGAIN, SLOW_AGAIN));
        assert!(
            second.words.ends_with(
                ": more than twice its level, and so before on the same tree: no time of its own \
                 on this machine (decision 0358)"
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
            tree: UNKNOWN_TREE,
        });
        assert_eq!(judged(&unknown, 300.0, 0.1, UNKNOWN_TREE).verdict, SLOW);
        assert_eq!(judged(&unknown, 300.0, 0.1, "").verdict, SLOW);
        // A slow run before, of the same tree, that was failed by its tests
        // judges no time and counts for nothing.
        let mut failed = passed(&[100.0; 6]);
        failed.push(Run {
            seconds: 300.0,
            result: "failed",
            tree: "a",
        });
        assert_eq!(judged(&failed, 300.0, 0.1, "a").verdict, SLOW);
    }

    #[test]
    fn three_runs_in_a_row_that_agree_move_the_level_and_the_level_starts_there() {
        let mut runs = passed(&[100.0; 6]);
        runs.push(Run {
            seconds: 200.0,
            result: SLOW,
            tree: "a",
        });
        runs.push(Run {
            seconds: 201.0,
            result: "high",
            tree: "b",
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
        });
        again.push(Run {
            seconds: 300.0,
            result: SLOW_AGAIN,
            tree: "a",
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
    fn a_run_s_results_are_judged_line_by_line() {
        let mut history: Vec<Row> = (0..6).map(|index| row(index, "t", 100.0, "ok")).collect();
        let answer =
            judge(&history, "release", "x", "t 101 ok\nu 5 ok\nt 300 failed\n").expect("judged");
        assert_eq!(
            answer,
            "t\tok\tok\tits level 100.0 s of 6, +0.1 spreads\n\
             u\tnew\tok\t0 runs before, too few to judge by\n\
             t\tfailed\tfailed\tfailed, which judges no time\n"
        );
        let first = judge(&history, "release", "x", "t 300 ok\n").expect("judged");
        assert!(first.starts_with("t\tslow\tslow\t"), "{first}");
        history.push(Row {
            tree: "x".to_owned(),
            result: SLOW.to_owned(),
            ..row(6, "t", 300.0, "ok")
        });
        let again = judge(&history, "release", "x", "t 300 ok\n").expect("judged");
        assert!(again.starts_with("t\tslow-again\tslow-again\t"), "{again}");
        assert_eq!(
            judge(&history, "release", "x", "t 101\n"),
            Err(Malformed {
                line: "t 101".to_owned()
            })
        );
        assert!(judge(&history, "release", "x", "t many ok\n").is_err());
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
        )
        .expect("judged");
        let verdicts: Vec<Vec<&str>> = answer
            .lines()
            .map(|line| line.split('\t').collect())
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
             slow-again\tt6\tt\t410 s\tits level 100.0 s of 6, +14.1 spreads: more than twice its level, and so before on the same tree: no time of its own on this machine (decision 0358)\n\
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

    proptest! {
        #[test]
        fn a_run_is_never_failed_for_being_quicker_than_its_level(
            times in proptest::collection::vec(floats::within(1.0f64..10_000.0), FEWEST..30),
            quicker in floats::within(0.01f64..1.0),
        ) {
            let runs: Vec<Run<'_>> = times
                .iter()
                .map(|seconds| Run { seconds: *seconds, result: "ok", tree: "a" })
                .collect();
            let lowest = times.iter().copied().fold(f64::INFINITY, f64::min);
            let verdict = judged(&runs, lowest * quicker, 0.1, "a");
            prop_assert_eq!(verdict.verdict, "ok");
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
                .map(|seconds| Run { seconds: *seconds, result: SLOW, tree: "before" })
                .chain(times.iter().map(|seconds| Run { seconds: *seconds, result: "ok", tree: "before" }))
                .collect();
            let verdict = judged(&runs, seconds, 0.1, "new");
            prop_assert_ne!(verdict.verdict, SLOW_AGAIN);
        }
    }
}
