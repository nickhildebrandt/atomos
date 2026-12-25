// SPDX-License-Identifier: Apache-2.0

//! A run's times judged against a machine's history as the CI's driver
//! judges them (decision 0200, Q-269, Q-286): the history's rows, read as
//! the driver reads its file, a line passed over where it is not six fields
//! with a number of seconds, or seven whose last is the number of seconds
//! it spent of the processor; a run's results, a test, its seconds and its
//! result a line, judged one by one; and the whole history replayed, each
//! run judged by the runs before it, on the clock and on the processor
//! (decision 0279 section 4). The input is the history, a NUL, and
//! the results. A history is written by the driver, and read again from a
//! directory anybody with the person's account may write; the results by
//! the stages it runs. Whatever they are, a result line is judged with one
//! of the judge's verdicts or refused by its line, and the replay says only
//! what moved a level or failed and its count. Judged again with each
//! test's record saying its phases (roadmap M0.268), held to the history
//! itself, the verdicts are the same: a phase changes the words alone.
//!
//! Checksums: none.

use atomos_ci::history::rows;
use atomos_ci::judge::{Phases, Recorded, Time, judge, replay};

/// The verdicts the judge gives a line of results.
const VERDICTS: [&str; 6] = ["new", "ok", "high", "slow", "moved", "failed"];

/// The tier the runs are judged in.
const TIER: &str = "feature";

/// One run: read the history, judge the results against it, replay it.
fn exercise(data: &[u8]) {
    let (history, results) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &[][..]),
    };
    let history = rows(&String::from_utf8_lossy(history));
    let results = String::from_utf8_lossy(results);
    if let Ok(answer) = judge(&history, TIER, &results, None) {
        assert_eq!(
            answer.matches('\n').count(),
            results.lines().count(),
            "a line of the answer for each line of results"
        );
        for line in answer.lines() {
            let verdict = line.split('\t').nth(1).expect("a verdict after the test");
            assert!(VERDICTS.contains(&verdict), "{verdict:?} is no verdict");
        }
        let phases = Phases {
            history: history.clone(),
            of: results
                .lines()
                .filter_map(|line| line.split_whitespace().next())
                .map(|test| {
                    (
                        test.to_owned(),
                        Recorded::Phases(vec![("build".to_owned(), 1.0)]),
                    )
                })
                .collect(),
        };
        let said = judge(&history, TIER, &results, Some(&phases)).expect("judged as before");
        let verdicts = |answer: &str| -> Vec<String> {
            answer
                .lines()
                .map(|line| line.split('\t').take(3).collect::<Vec<_>>().join("\t"))
                .collect()
        };
        assert_eq!(
            verdicts(&said),
            verdicts(&answer),
            "a phase changes no verdict"
        );
    }
    for time in [Time::Wall, Time::Processor] {
        let replayed = replay(&history, TIER, time);
        let mut lines = replayed.lines();
        let last = lines.next_back().expect("the count, at least");
        assert!(last.starts_with("judged "), "{last:?}");
        for line in lines {
            assert!(
                line.starts_with("slow\t") || line.starts_with("moved\t"),
                "{line:?}"
            );
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("judge_ci_times: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
