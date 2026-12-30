// SPDX-License-Identifier: Apache-2.0

//! A run's times judged against a kind of machine's history as the CI's driver
//! judges them (decision 0200, Q-269, Q-286): the history's rows, read as
//! the driver reads its file, a line passed over where it is not six fields
//! with a number of seconds, seven whose last is the number of seconds it
//! spent of the processor, or eight whose last is the whole number of units
//! of work a stage that counts it did (roadmap M0.440), judged for that
//! work in the replay; a run's results, a test, its seconds and its
//! result a line, judged one by one; and the whole history replayed, each
//! run judged by the runs before it, on the clock and on the processor
//! (decision 0279 section 4). The input is the history, a NUL, the
//! results, and after a second NUL what a run named taken out. A history is written by the driver, and read again from a
//! directory anybody with the person's account may write; the results by
//! the stages it runs. Whatever they are, a result line is judged with one
//! of the judge's verdicts or refused by its line -- on the tree of the
//! history's first row, so that a second slow run of one tree is reached
//! (decision 0358) -- and the replay says only what moved a level, was
//! slow or slow again, and its count. Judged again with each test's record
//! saying its phases (roadmap M0.268), held to the history itself, the
//! verdicts are the same: a phase changes the words alone. Judged with no
//! tree of `develop`'s, every time that passed is `unjudged`: only
//! `develop`'s trees make a level (decision 0358 as amended 2026-12-30).
//! And the history taken as a kind's in the shared store, handed to a run,
//! the results as what the run brought back and what follows a second NUL
//! as what it named taken out (roadmap M0.235): the merge holds whole runs
//! in the order they ended, keeps every line of the store but those named
//! that the compaction's rule lets go, and a run that brings back what it
//! was handed, naming nothing, changes nothing.
//!
//! Checksums: none.

use std::collections::HashMap;

use atomos_ci::flakes::admission::PROGRAM_TIMES;
use atomos_ci::history::rows;
use atomos_ci::history::store::merge;
use atomos_ci::judge::{Phases, Recorded, Time, Trees, UNJUDGED, judge, replay};

/// The verdicts the judge gives a line of results.
const VERDICTS: [&str; 7] = [
    UNJUDGED,
    "ok",
    "high",
    "slow",
    "slow-again",
    "moved",
    "failed",
];

/// The tier the runs are judged in.
const TIER: &str = "feature";

/// Each line of `bytes`, with its line feed where it has one, counted.
fn counted(bytes: &[u8]) -> HashMap<&[u8], usize> {
    let mut counts = HashMap::new();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        *counts.entry(line).or_default() += 1;
    }
    counts
}

/// When the run of the whole line `line` ended, where it is a run's.
fn ended(line: &[u8]) -> Option<u64> {
    let whole = line.strip_suffix(b"\n")?;
    let first = whole.split(|byte| *byte == b'\t').next()?;
    if first.is_empty() || !first.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(first).ok()?.parse().ok()
}

/// The store `history` merged with a run handed it that brought back
/// `results` and named `taken` taken out, as each file of a kind's history.
fn merged(history: &[u8], results: &[u8], taken: &[u8]) {
    for file in ["times.tsv", PROGRAM_TIMES] {
        let merged = merge(file, history, history, results, taken);
        let whens: Vec<u64> = merged
            .bytes
            .split_inclusive(|byte| *byte == b'\n')
            .filter_map(ended)
            .collect();
        assert!(whens.is_sorted(), "in the order the runs ended");
        let after = counted(&merged.bytes);
        let mut gone = 0;
        for (line, count) in counted(history) {
            gone += count.saturating_sub(after.get(line).copied().unwrap_or(0));
        }
        assert!(
            gone <= merged.removed,
            "a line leaves only where it is named"
        );
        assert!(
            merged.removed <= counted(taken).values().sum::<usize>(),
            "no more taken out than named"
        );
        if file != PROGRAM_TIMES {
            assert_eq!(merged.removed, 0, "only the programs' runs are compacted");
        }
        let unchanged = merge(file, &merged.bytes, history, history, &[]);
        assert_eq!(
            unchanged.bytes, merged.bytes,
            "a run that brings back what it was handed changes nothing"
        );
        assert_eq!((unchanged.added, unchanged.removed), (0, 0));
    }
}

/// One run: read the history, merge a run into it, judge the results
/// against it, replay it.
fn exercise(data: &[u8]) {
    let mut parts = data.splitn(3, |byte| *byte == 0);
    let history = parts.next().unwrap_or_default();
    let results = parts.next().unwrap_or_default();
    let taken = parts.next().unwrap_or_default();
    merged(history, results, taken);
    let history = rows(&String::from_utf8_lossy(history));
    let results = String::from_utf8_lossy(results);
    let tree = history.first().map_or("-", |row| row.tree.as_str());
    let develop = Trees::of(history.iter().map(|row| row.tree.clone()));
    if let Ok(answer) = judge((&history, &develop), TIER, tree, &results, None) {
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
        let said = judge((&history, &develop), TIER, tree, &results, Some(&phases))
            .expect("judged as before");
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
        let alone = judge((&history, &Trees::default()), TIER, "-", &results, None)
            .expect("judged as before");
        for line in alone.lines() {
            let verdict = line.split('\t').nth(1).expect("a verdict after the test");
            assert!(
                [UNJUDGED, "failed"].contains(&verdict),
                "{verdict:?} with no level of develop's trees"
            );
        }
    }
    for time in [Time::Wall, Time::Processor] {
        let replayed = replay(&history, TIER, time);
        let mut lines = replayed.lines();
        let last = lines.next_back().expect("the count, at least");
        assert!(last.starts_with("judged "), "{last:?}");
        for line in lines {
            assert!(
                ["slow\t", "slow-again\t", "moved\t"]
                    .iter()
                    .any(|verdict| line.starts_with(verdict)),
                "{line:?}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
