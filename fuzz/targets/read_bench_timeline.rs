// SPDX-License-Identifier: Apache-2.0

//! A run's timeline as `cargo xtask bench` reads it (roadmap M15.49): the
//! file `atomos` writes where `ATOMOS_TIMINGS` names one, in the Trace
//! Event Format, its closing bracket left off -- or what a program from
//! before the timeline, a full disk or a run ended halfway left there.
//! Whatever the bytes, the reader answers events or refuses, and what it
//! answers is a complete event each, none beginning before the command
//! nor lasting less than nothing, and the phases sum to what their events
//! took.
//!
//! Checksums: none.

use atomos_ci::bench::timeline::{by_phase, read};

/// One run: the input read as a timeline.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(timed) = read(&text) else {
        return;
    };
    for event in &timed {
        assert!(
            event.began >= 0.0 && event.took >= 0.0,
            "no event before the command or shorter than nothing: {event:?}"
        );
    }
    let summed: f64 = by_phase(&timed).iter().map(|(_, took)| took).sum();
    let steps: f64 = timed
        .iter()
        .filter(|event| event.phase != "route")
        .map(|event| event.took)
        .sum();
    assert!(
        (summed - steps).abs() <= 1e-9 * steps.max(1.0),
        "the phases hold every step and span: {summed} against {steps}"
    );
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
        eprintln!("read_bench_timeline: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
