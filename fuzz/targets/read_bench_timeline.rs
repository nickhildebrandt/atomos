// SPDX-License-Identifier: Apache-2.0

//! A run's timeline as `cargo xtask bench` reads it (roadmap M15.49), by
//! the one reader the time judge and a run's records' comparison read it
//! with too (`atomos_test_record::qemu::timeline`): the file `atomos`
//! writes where `ATOMOS_TIMINGS` names one, in the Trace Event Format, its
//! closing bracket left off -- or what a program from
//! before the timeline, a full disk or a run ended halfway left there.
//! Whatever the bytes, the reader answers events or refuses, and what it
//! answers is a complete event each, none beginning before the command
//! nor lasting less than nothing, and the phases sum to what their events
//! took; read whole, the same events, and each counter's numbers and moment
//! nought or more (a QEMU test's record, `atomos_testkit::evidence`).
//!
//! Checksums: none.

use atomos_test_record::qemu::timeline::{by_phase, read, read_whole};

/// One run: the input read as a timeline.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(whole) = read_whole(&text) {
        for counted in &whole.counted {
            assert!(
                counted.at >= 0.0 && counted.values.iter().all(|(_, value)| *value >= 0.0),
                "no counter before the command or below nought: {counted:?}"
            );
        }
        assert_eq!(
            read(&text).ok(),
            Some(whole.timed),
            "the events read whole are the events read"
        );
    }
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
