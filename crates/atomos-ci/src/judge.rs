// SPDX-License-Identifier: Apache-2.0

//! Whether a run's time is one of its own (Q-269, Q-286).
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
//!   that happened to take the same time five times is not failed for a
//!   second more;
//! - a run more than [`FAILED`] spreads above its level, and a minute over
//!   it, fails; one more than [`SAID`] spreads above is said, not failed;
//! - one of three runs in a row, each more than [`SAID`] spreads above the
//!   level before them and agreeing with each other within [`AGREED`] of
//!   its spreads, moves the level.
//!
//! A run is never failed for being quick, and fewer than [`FEWEST`] runs
//! judge nothing. A time the history wrote as `0.0` -- under its tenth of
//! a second -- is taken as [`SHORTEST`], half that tenth: a logarithm of
//! nought is none. It is the Python judge it replaced (`ci/judge-times.py`,
//! removed with decision 0200) in Rust, word for word in what it says,
//! shown so by [`replay`] over every history the build VMs kept: the same
//! verdicts on every one, where the Python stopped with a domain error on
//! a time of nought.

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
/// Spreads above its level that fail a run, a minute over it.
pub const FAILED: f64 = 6.0;
/// Spreads above its level that are said.
pub const SAID: f64 = 3.0;
/// Spreads within which three runs in a row agree.
pub const AGREED: f64 = 3.0;
/// The seconds a run must be over its level to fail.
pub const MINUTE: f64 = 60.0;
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

/// The results a level is made of; [`SLOW`] failed its run.
pub const PASSING: [&str; 3] = ["ok", "high", "moved"];

/// The verdict on a run far above its level, which fails it.
pub const SLOW: &str = "slow";

/// Whether `result` is a passing one.
fn passing(result: &str) -> bool {
    PASSING.contains(&result)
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
/// judged and its result; a row that says no such time is none.
#[must_use]
pub fn runs_of<'a>(history: &'a [Row], tier: &str, test: &str, time: Time) -> Vec<(f64, &'a str)> {
    history
        .iter()
        .filter(|row| row.tier == tier && row.name == test)
        .filter_map(|row| Some((time.of(row)?, row.result.as_str())))
        .collect()
}

/// The runs a test is held to: its passing ones since its level last moved
/// -- the run that moved it and the two passing before it -- the last
/// [`LEVEL`] of them, in the logarithm.
fn level_of(runs: &[(f64, &str)]) -> Vec<f64> {
    let passing_or_slow: Vec<usize> = runs
        .iter()
        .enumerate()
        .filter(|(_, (_, result))| passing(result) || *result == SLOW)
        .map(|(index, _)| index)
        .collect();
    let mut start = 0;
    for (position, index) in passing_or_slow.iter().enumerate() {
        if runs[*index].1 == "moved" {
            start = passing_or_slow[position.saturating_sub(2)];
        }
    }
    let logs: Vec<f64> = runs[start..]
        .iter()
        .filter(|(_, result)| passing(result))
        .map(|(seconds, _)| logarithm(*seconds))
        .collect();
    logs[logs.len().saturating_sub(LEVEL)..].to_vec()
}

/// The verdict on one run.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// `new`, `ok`, `high`, `moved` or `slow`.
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

/// The verdict on a run of `seconds` after `runs`, this machine's spread
/// `floor`.
#[must_use]
pub fn judged(runs: &[(f64, &str)], seconds: f64, floor: f64) -> Verdict {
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
    if away <= SAID {
        return Verdict::of("ok", words);
    }
    // Three in a row above the level before them, agreeing: the level moved.
    let before: Vec<f64> = runs
        .iter()
        .filter(|(_, result)| passing(result) || *result == SLOW)
        .map(|(seconds, _)| *seconds)
        .collect();
    let mut three: Vec<f64> = before[before.len().saturating_sub(2)..].to_vec();
    three.push(seconds);
    let above = |seconds: &f64| (logarithm(*seconds) - middle) / spread > SAID;
    let highest = three
        .iter()
        .map(|seconds| logarithm(*seconds))
        .fold(f64::NEG_INFINITY, f64::max);
    let lowest = three
        .iter()
        .map(|seconds| logarithm(*seconds))
        .fold(f64::INFINITY, f64::min);
    if three.len() == 3 && three.iter().all(above) && highest - lowest <= AGREED * spread {
        let moved = median(&three);
        return Verdict::of(
            "moved",
            format!("{words}: its level moved to {moved:.1} s, as its last three runs agree"),
        );
    }
    if away > FAILED && seconds - level > MINUTE {
        return Verdict::of(SLOW, format!("{words}: no time of its own on this machine"));
    }
    Verdict::of("high", words)
}

/// A run's results judged against `history` in `tier`, on the clock:
/// `results` a line a test -- the test, its seconds, `ok` or another result
/// -- and the answer a line a test: the test, the verdict, the result to
/// keep, the words. A test that did not pass judges no time.
///
/// # Errors
///
/// A line that is not a test, its seconds and its result, named.
pub fn judge(history: &[Row], tier: &str, results: &str) -> Result<String, Malformed> {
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
        let verdict = judged(&runs_of(history, tier, test, Time::Wall), seconds, floor);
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
/// moved a level or failed said, and how many runs would have failed: what
/// the Python judge's `--replay` said, to the letter, on the clock.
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
        let run = (entry.when.as_str(), entry.commit.as_str());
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
        );
        match counts.iter_mut().find(|(word, _)| *word == verdict.verdict) {
            Some((_, count)) => *count += 1,
            None => counts.push((verdict.verdict, 1)),
        }
        if verdict.verdict == SLOW {
            if !failed_runs.contains(&run) {
                failed_runs.push(run);
            }
            let _ = writeln!(
                answer,
                "slow\t{}\t{}\t{seconds:.0} s\t{}",
                entry.commit, entry.name, verdict.words
            );
        } else if verdict.verdict == "moved" {
            let _ = writeln!(
                answer,
                "moved\t{}\t{}\t{seconds:.0} s\t{}",
                entry.commit, entry.name, verdict.words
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

    use super::{FEWEST, Malformed, SLOW, Time, judge, judged, median, pooled, replay, runs_of};
    use crate::history::Row;

    fn row(when: u64, test: &str, seconds: f64, result: &str) -> Row {
        Row {
            when: when.to_string(),
            tier: "release".to_owned(),
            commit: format!("c{when}"),
            seconds,
            result: result.to_owned(),
            name: test.to_owned(),
            processor: None,
        }
    }

    #[test]
    fn the_median_is_python_s() {
        assert!((median(&[3.0, 1.0, 2.0]) - 2.0).abs() < f64::EPSILON);
        assert!((median(&[4.0, 1.0, 2.0, 3.0]) - 2.5).abs() < f64::EPSILON);
    }

    #[test]
    fn a_time_written_as_nought_is_judged_as_half_a_tenth() {
        let runs: Vec<(f64, &str)> = vec![(0.0, "ok"); 6];
        let verdict = judged(&runs, 0.0, 0.1);
        assert_eq!(
            (verdict.verdict, verdict.words.as_str()),
            ("ok", "its level 0.1 s of 6, +0.0 spreads")
        );
        assert!((super::logarithm(0.0) - super::SHORTEST.ln()).abs() < f64::EPSILON);
        assert!((super::logarithm(-1.0) - super::SHORTEST.ln()).abs() < f64::EPSILON);
    }

    #[test]
    fn too_few_runs_judge_nothing() {
        let verdict = judged(&[(10.0, "ok"), (11.0, "failed")], 100.0, 0.1);
        assert_eq!((verdict.verdict, verdict.kept), ("new", "ok"));
        assert_eq!(verdict.words, "1 runs before, too few to judge by");
    }

    #[test]
    fn a_run_is_held_to_its_level_failed_only_far_and_a_minute_over_it() {
        let runs: Vec<(f64, &str)> = [100.0, 101.0, 99.0, 100.0, 102.0, 98.0]
            .into_iter()
            .map(|seconds| (seconds, "ok"))
            .collect();
        let quick = judged(&runs, 50.0, 0.1);
        assert_eq!(quick.verdict, "ok", "never failed for being quick");
        assert_eq!(quick.words, "its level 100.0 s of 6, -6.9 spreads");
        assert_eq!(judged(&runs, 140.0, 0.1).verdict, "high");
        let slow = judged(&runs, 200.0, 0.1);
        assert_eq!(slow.verdict, "slow");
        assert!(
            slow.words.ends_with(": no time of its own on this machine"),
            "{}",
            slow.words
        );
        // Far above, but less than a minute over it: said, not failed.
        let short: Vec<(f64, &str)> = runs
            .iter()
            .map(|(seconds, result)| (seconds / 10.0, *result))
            .collect();
        assert_eq!(judged(&short, 20.0, 0.1).verdict, "high");
    }

    #[test]
    fn three_runs_in_a_row_that_agree_move_the_level_and_the_level_starts_there() {
        let mut runs: Vec<(f64, &str)> = vec![(100.0, "ok"); 6];
        runs.push((200.0, "slow"));
        runs.push((201.0, "high"));
        let moved = judged(&runs, 202.0, 0.1);
        assert_eq!(moved.verdict, "moved");
        assert!(
            moved
                .words
                .ends_with("its level moved to 201.0 s, as its last three runs agree")
        );
        // From then on, the level is the run that moved it and the two
        // before it, and later ones: four of them judge nothing yet, five do
        // (the answers the Python judge gave on the same history).
        runs.push((202.0, "moved"));
        runs.extend([(200.0, "ok"), (203.0, "ok")]);
        let early = judged(&runs, 201.0, 0.1);
        assert_eq!(
            (early.verdict, early.words.as_str()),
            ("new", "4 runs before, too few to judge by")
        );
        runs.push((204.0, "ok"));
        let after = judged(&runs, 201.0, 0.1);
        assert_eq!(
            (after.verdict, after.words.as_str()),
            ("ok", "its level 202.0 s of 5, -0.0 spreads")
        );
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

    #[test]
    fn a_run_s_results_are_judged_line_by_line() {
        let history: Vec<Row> = (0..6).map(|index| row(index, "t", 100.0, "ok")).collect();
        let answer =
            judge(&history, "release", "t 101 ok\nu 5 ok\nt 300 failed\n").expect("judged");
        assert_eq!(
            answer,
            "t\tok\tok\tits level 100.0 s of 6, +0.1 spreads\n\
             u\tnew\tok\t0 runs before, too few to judge by\n\
             t\tfailed\tfailed\tfailed, which judges no time\n"
        );
        assert_eq!(
            judge(&history, "release", "t 101\n"),
            Err(Malformed {
                line: "t 101".to_owned()
            })
        );
        assert!(judge(&history, "release", "t many ok\n").is_err());
    }

    /// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
    #[test]
    fn a_case_is_judged_by_its_own_runs_alone() {
        // The pairwise variants on 2026-12-24 and 2026-12-25: a level of
        // 177.5 s for the day's variant, then another variant's 312.6 s.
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
            &format!("{test}[v2] 312.6 ok\n{test}[v1] 312.6 ok\n{test}[v1] 178.0 ok\n"),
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
        // The same case far slower than its own level: still a finding.
        assert_eq!(verdicts[1][..3], [&format!("{test}[v1]")[..], SLOW, SLOW]);
        assert!(
            verdicts[1][3].starts_with("its level 177.5 s of 6, "),
            "{answer}"
        );
        assert_eq!(verdicts[2][..3], [&format!("{test}[v1]")[..], "ok", "ok"]);
    }

    #[test]
    fn a_replay_judges_each_run_by_the_runs_before_it() {
        let mut history: Vec<Row> = (0..6).map(|index| row(index, "t", 100.0, "ok")).collect();
        history.push(row(6, "t", 400.0, "ok"));
        history.push(row(7, "t", 100.0, "failed"));
        history.push(Row {
            tier: "feature".to_owned(),
            ..row(8, "t", 100.0, "ok")
        });
        history.extend([row(9, "t", 410.0, "ok"), row(10, "t", 405.0, "ok")]);
        // The answer the Python judge's --replay gave on the same history.
        assert_eq!(
            replay(&history, "release", Time::Wall),
            "slow\tc6\tt\t400 s\tits level 100.0 s of 6, +13.9 spreads: no time of its own on this machine\n\
             slow\tc9\tt\t410 s\tits level 100.0 s of 6, +14.1 spreads: no time of its own on this machine\n\
             moved\tc10\tt\t405 s\tits level 100.0 s of 6, +14.0 spreads: its level moved to 405.0 s, as its last three runs agree\n\
             judged 9: {'new': 5, 'ok': 1, 'slow': 2, 'moved': 1}; 2 of 10 runs would have failed\n"
        );
    }

    #[test]
    fn a_run_of_several_tests_is_one_run_and_fails_once() {
        // Two tests in each run, both slow in the last: one run would have
        // failed, two of three judged.
        let mut history = Vec::new();
        for when in 0..6 {
            history.push(row(when, "t", 100.0, "ok"));
            history.push(row(when, "u", 100.0, "ok"));
        }
        history.push(row(6, "t", 400.0, "ok"));
        history.push(row(6, "u", 400.0, "ok"));
        let replayed = replay(&history, "release", Time::Wall);
        assert!(
            replayed.ends_with(
                "judged 14: {'new': 10, 'ok': 2, 'slow': 2}; 1 of 7 runs would have failed\n"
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
        assert_eq!(judged(&runs, 40.0, floor).verdict, "ok");
        // Work a minute and more beyond its level, far above it: failed.
        let slow = judged(&runs, 110.0, floor);
        assert_eq!(slow.verdict, "slow");
        assert_eq!(
            slow.words,
            "its level 40.0 s of 6, +10.1 spreads: no time of its own on this machine"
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
            let runs: Vec<(f64, &str)> = times.iter().map(|seconds| (*seconds, "ok")).collect();
            let lowest = times.iter().copied().fold(f64::INFINITY, f64::min);
            let verdict = judged(&runs, lowest * quicker, 0.1);
            prop_assert_eq!(verdict.verdict, "ok");
        }
    }
}
