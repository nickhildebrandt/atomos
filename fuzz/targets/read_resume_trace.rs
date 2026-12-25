// SPDX-License-Identifier: Apache-2.0

//! The kernel's trace of a sleep and its resume as the hardware harness
//! reads it (§7: every parser boundary; decision 0263): tracefs's `trace`
//! file as the harness's instance writes it out, its header's account, the
//! kernel's words for lost events, the power-management tracepoints'
//! lines, DRM's delivered blanks and the harness's marks of the wall clock.
//!
//! What reads is in the order of its times, and is split against an alarm
//! and a return the input's first sixteen bytes name, without a panic:
//! where it splits, its eight phases together are the time from the alarm
//! to the return, it names at most `SLOWEST` callbacks, slowest first,
//! and its first blank comes after the thaw.
//!
//! Checksums: none.

use atomos_hardware_harness::resume::{self, SLOWEST, trace};

/// One run: the alarm and the return from the first sixteen bytes, the
/// rest read as a trace and split.
fn exercise(data: &[u8]) {
    let Some((times, text)) = data.split_first_chunk::<16>() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let Ok(trace) = trace::read(text) else {
        return;
    };
    assert!(
        trace
            .events
            .windows(2)
            .all(|pair| pair[0].time_ns <= pair[1].time_ns)
    );
    // Times as the harness measures them: within about seventy years of
    // the epoch either way (a quarter of the range), so that their
    // difference fits.
    let (alarm, back) = times.split_at(8);
    let within = |bytes: &[u8]| {
        let mut word = [0_u8; 8];
        word.copy_from_slice(bytes);
        i64::from_le_bytes(word) >> 2
    };
    let (alarm, back) = (within(alarm), within(back));
    if let Ok(split) = resume::split(&trace, alarm, back, true) {
        if split
            .phases
            .iter()
            .all(|phase| phase.unsigned_abs() < 1 << 60)
        {
            assert_eq!(
                split.phases.iter().sum::<i64>(),
                back.saturating_sub(alarm),
                "{split:?}"
            );
        }
        assert!(split.slowest.len() <= SLOWEST);
        assert!(
            split
                .slowest
                .windows(2)
                .all(|pair| pair[0].nanoseconds >= pair[1].nanoseconds)
        );
        assert!(split.first_blank.is_none_or(|first| first > 0));
        assert!(split.followed >= 0);
        let _ = split.to_string();
        let _ = split.grown(&[&split]);
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_resume_trace: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
