// SPDX-License-Identifier: Apache-2.0

//! The kernel's trace of the display as `atomos-frametrace` reads it
//! (§7: every parser boundary; decision 0225): tracefs's `trace` file,
//! its header's account of the events and its lines of DRM's tracepoints,
//! the harness's probes and its marks.
//!
//! What reads is made into one output's frames, judged as a run -- of a
//! half-second animation at the mode's 60 Hz, and of the longest at the
//! slowest refresh, where every scale of the arithmetic is reached, each
//! counted from its trigger and from its first frame --,
//! idle and input to latch without a panic; an event's time never goes
//! back; a flip is at most every delivered event.

use atomos_frametrace::frames;
use atomos_frametrace::latency;
use atomos_frametrace::marker::Input;
use atomos_frametrace::run::{self, Settings, Start};
use atomos_frametrace::trace::{Kind, read};

/// One run: read the input as a trace, and judge what reads.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(trace) = read(text) else {
        return;
    };
    assert!(
        trace
            .events
            .windows(2)
            .all(|pair| pair[0].time_ns <= pair[1].time_ns)
    );
    let delivered = trace
        .events
        .iter()
        .filter(|event| matches!(event.kind, Kind::Delivered { .. }))
        .count();
    if let Ok(output) = frames::output(&trace) {
        assert!(output.flips.len() <= delivered);
        assert!(
            output
                .new_frames()
                .all(|flip| flip.frame_submitted_ns.is_some())
        );
    }
    for start in [Start::Trigger, Start::FirstFrame] {
        for settings in [
            Settings {
                duration_ns: 500_000_000,
                refresh_millihertz: Some(60_000),
                start,
            },
            Settings {
                duration_ns: i64::MAX,
                refresh_millihertz: Some(1),
                start,
            },
        ] {
            let _ = run::judged(&trace, &settings);
        }
    }
    let _ = run::idled(&trace);
    let _ = latency::measured(&trace, Input::Key);
    let _ = latency::measured(&trace, Input::Motion);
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
        eprintln!("read_frame_trace: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
