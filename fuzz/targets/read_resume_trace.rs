// SPDX-License-Identifier: Apache-2.0

//! The kernel's trace of a sleep and its resume as the hardware harness
//! reads it (§7: every parser boundary; decision 0263): tracefs's `trace`
//! file as the harness's instance writes it out, its header's account, the
//! kernel's words for lost events, the power-management tracepoints'
//! lines, DRM's delivered blanks, the harness's marks of the wall clock and
//! a lid's closing: systemd-sleep's start, the control groups' freezes and
//! frozen states, and the uninterruptible switches with their kernel
//! stacks.
//!
//! What reads is in the order of its times, and is split against an alarm
//! and a return the input's first sixteen bytes name, without a panic:
//! where it splits, its eight phases together are the time from the alarm
//! to the return, it names at most `SLOWEST` callbacks, slowest first,
//! and its first blank comes after the thaw. Its closing is split too,
//! the lid closed at the alarm's time: where it splits, the sleep from its
//! entry to the machine's suspend took no negative time and its sync lies
//! within it; where its phases split too, no phase is negative, the
//! closing's own part lies within the whole, PID 1 wrote the slice's own
//! freeze and the last control group froze within the freeze, and each
//! task said to have slept uninterruptibly did so at least once, the most
//! often first.

use atomos_hardware_harness::closing;
use atomos_hardware_harness::machine::Machine;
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
    if let Ok(closing) = closing::split(&trace, alarm) {
        let suspend = closing.suspend;
        assert!(suspend.to_machine.is_none_or(|length| length >= 0));
        if let closing::Synced::Took(length) = suspend.synced {
            assert!(length >= 0);
            assert!(suspend.to_machine.is_none_or(|whole| length <= whole));
        }
        if let Ok(split) = &closing.phases {
            assert!(split.phases.iter().all(|&phase| phase >= 0), "{split:?}");
            assert!((0..=split.phases[2]).contains(&split.last.after));
            assert!((0..=split.phases[2]).contains(&split.slice_written));
            assert!((0..=split.whole()).contains(&split.own()));
            assert!(split.sleepers.iter().all(|sleeper| sleeper.sleeps >= 1));
            assert!(
                split
                    .sleepers
                    .windows(2)
                    .all(|pair| pair[0].sleeps >= pair[1].sleeps)
            );
        }
        let _ = closing.measures("closing");
        // Said for a machine with no process to look at.
        let _ = closing.said(&Machine::under("/nonexistent"));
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
