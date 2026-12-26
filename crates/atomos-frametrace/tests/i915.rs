// SPDX-License-Identifier: Apache-2.0

//! The harness on traces i915 recorded on the test laptop -- an
//! `HP EliteBook 650 G10`, Raptor Lake's Iris Xe driving its eDP panel at
//! 60 Hz, Linux 6.12 -- beside vkms's (decision 0225): the hardware
//! harness's `frames` capture of 2026-12-23 kept every trace its latency
//! and animation claims recorded, with what they measured on the laptop
//! (`fixtures/i915/make-fixtures.sh`). The ground truth of each is that
//! measurement: read again here, a trace must say what it said there, so
//! that a change to the judgement is seen against real hardware's frames
//! (M22.31, M22.102).

use atomos_frametrace::frames;
use atomos_frametrace::latency::{self, Unmet};
use atomos_frametrace::marker::Input;
use atomos_frametrace::run::{self, Settings, Verdict};
use atomos_frametrace::trace::{self, Trace};

/// The recorded fixture `name`.
fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/i915/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)))
}

/// The trace i915 recorded as `name`.
fn traced(name: &str) -> Trace {
    trace::read(&fixture(&format!("{name}.trace")))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
}

/// The latencies the harness measured on the laptop for `name`, a line
/// each, in nanoseconds.
fn measured_there(name: &str) -> Vec<i64> {
    fixture(&format!("{name}.ns"))
        .lines()
        .map(|line| {
            line.parse()
                .unwrap_or_else(|error| panic!("{name}: {line:?}: {}", atomos_error::said(&error)))
        })
        .collect()
}

/// The 99th percentile of `sorted`, in whole nanoseconds, by Hyndman and
/// Fan's eighth definition worked here apart from the crate that computes
/// it: the position `(n + 1/3) 0.99 + 1/3`, between the values on either
/// side.
fn eighth_p99(sorted: &[i64]) -> i64 {
    let count = u32::try_from(sorted.len()).expect("a few hundred blanks");
    let position = (f64::from(count) + 1.0 / 3.0) * 0.99 + 1.0 / 3.0;
    let below = (1..=sorted.len())
        .rev()
        .find(|rank| f64::from(u32::try_from(*rank).expect("small")) <= position)
        .expect("a rank");
    let share = position - f64::from(u32::try_from(below).expect("small"));
    let low = sorted[below - 1];
    let high = sorted.get(below).copied().unwrap_or(low);
    let low = f64::from(i32::try_from(low).expect("microseconds of lateness"));
    let high = f64::from(i32::try_from(high).expect("microseconds of lateness"));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "microseconds of lateness, a whole number far within i64"
    )]
    let whole = (low + share * (high - low)).round() as i64;
    whole
}

/// Verifies: FL-8, FL-22. Technique: scenario, real hardware's traces.
/// Oracle: what the laptop's records said -- each latency, the blanks'
/// period, and how late the vblank handlers ran at the 99th percentile,
/// which the records of 2026-12-23 said by the nearest rank (the 99th of
/// 100 values in order); read again, the trace holds the same lateness,
/// and the 99th percentile is said by the one definition (decision 0343).
/// The touchpad's trace holds an even count of periods, 102, whose middle
/// two are 16,655,767 ns, which the record said, and 16,655,784 ns: their
/// mean is now its refresh, read from the trace's blanks by hand.
#[test]
fn each_motion_s_latency_is_what_the_laptop_measured() {
    for (name, refresh_ns, nearest_rank_p99_ns) in [
        ("pointer-motion-100", 16_655_787, 75_612),
        ("touchpad-motion-100", 16_655_776, 86_441),
    ] {
        let measured = latency::measured(&traced(name), Input::Motion)
            .unwrap_or_else(|refused| panic!("{name}: {}", atomos_error::said(&refused)));
        let there = measured_there(name);
        assert_eq!(there.len(), 100, "{name}");
        assert_eq!(measured.samples_ns, there, "{name}");
        assert_eq!(measured.unanswered, 0, "{name}");
        assert_eq!(measured.refresh_ns, Some(refresh_ns), "{name}");
        let mut lateness = frames::output(&traced(name))
            .unwrap_or_else(|refused| panic!("{name}: {}", atomos_error::said(&refused)))
            .handler_lateness_ns();
        lateness.sort_unstable();
        let rank = (lateness.len() * 99).div_ceil(100);
        assert_eq!(lateness[rank - 1], nearest_rank_p99_ns, "{name}");
        let mut pooled = latency::Pooled::new(Input::Motion);
        assert_eq!(pooled.take(&measured), [], "{name}");
        assert_eq!(
            pooled.handler_p99_ns(),
            Some(eighth_p99(&lateness)),
            "{name}"
        );
        // The compositor draws the pointer into the frame: every motion
        // latched a new frame, which the claim, its idle baseline idle,
        // takes as the motion's own answer.
        assert_eq!(measured.unmet, [Unmet::Busy { new_frames: 100 }], "{name}");
    }
}

#[test]
fn an_idle_desktop_asks_for_no_blank_at_all() {
    // Two seconds between the recorder's marks, and nothing of the display
    // between them: no commit, no flip, no blank asked for.
    let idle = traced("idle");
    assert_eq!(idle.events.len(), 2, "{:?}", idle.events);
    assert_eq!(
        idle.events[1].time_ns - idle.events[0].time_ns,
        2_000_469_000
    );
}

/// Verifies: FL-3, FL-22. Technique: scenario, real hardware's traces.
/// Oracle: the night's records of the laptop.
#[test]
fn an_animation_s_second_run_drops_what_it_dropped_on_the_laptop() {
    // Judged as the capture's claims judged them, over gnome-shell's
    // 250 ms and 100 ms (since 2026-12-25 the claims judge atomos over its
    // own one duration, decision 0263's amendment); the records said of
    // each second run its new frames, the blanks they spanned, the drops
    // and the first frame's wait.
    for (name, lasting_ns, frames, blanks, dropped, first_us) in [
        ("overview-run-2", 250_000_000, 8, 15, 7, 11_082),
        ("window-switcher-run-2", 100_000_000, 3, 6, 3, 13_777),
    ] {
        let run = run::judged(&traced(name), &Settings::lasting(lasting_ns));
        let Verdict::Valid(animation) = &run.verdict else {
            panic!("{name}: {:?}", run.verdict)
        };
        assert_eq!(
            (animation.frames, animation.blanks, animation.dropped),
            (frames, blanks, dropped),
            "{name}"
        );
        assert_eq!(animation.first_frame_ns / 1_000, first_us, "{name}");
    }
}
