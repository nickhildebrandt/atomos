// SPDX-License-Identifier: Apache-2.0

//! The harness on traces the kernel recorded: vkms in a Debian 13 guest
//! (Linux 6.12.122, vkms built from Debian's `linux-source-6.12`),
//! modetest flipping at every blank, stopped for a tenth of a second where
//! a scene stalls, at 60 Hz and at the 120.05 Hz mode `video=` adds
//! (measurement 0160). The ground truth of each is the lab's own: what it
//! did to modetest and what it counted apart from the harness. The traces
//! named `e2e-` the program itself recorded in the guest (`start`, `mark`,
//! `stop`).

use atomos_frametrace::batch::{self, Finding, Policy};
use atomos_frametrace::frames::{self, Output, blanks_between};
use atomos_frametrace::latency;
use atomos_frametrace::marker::Input;
use atomos_frametrace::run::{self, Idle, Invalidity, Settings, Unmet, Verdict};
use atomos_frametrace::trace::{self, Trace};
use atomos_statistics::{Level, Sample};

/// The vkms mode's refresh: 65 MHz over 1344 by 806, 16,665,600 ns.
const VKMS_60_NS: i64 = 16_665_600;

/// The recorded trace `name`.
fn recorded(name: &str) -> Trace {
    let path = format!(
        "{}/tests/fixtures/vkms/{name}.trace",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
    trace::read(&text).unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)))
}

/// The output of a recorded trace.
fn output_of(name: &str) -> Output {
    frames::output(&recorded(name))
        .unwrap_or_else(|refused| panic!("{name}: {}", atomos_error::said(&refused)))
}

/// How often each gap between new frames came, in blanks.
fn gaps(output: &Output) -> Vec<(u32, usize)> {
    let frames: Vec<u32> = output.new_frames().map(|flip| flip.sequence).collect();
    let mut gaps: Vec<(u32, usize)> = Vec::new();
    for pair in frames.windows(2) {
        let gap = blanks_between(pair[0], pair[1]);
        match gaps.iter_mut().find(|(said, _)| *said == gap) {
            Some((_, count)) => *count += 1,
            None => gaps.push((gap, 1)),
        }
    }
    gaps.sort_unstable();
    gaps
}

#[test]
fn every_recorded_trace_reads_whole_and_lost_nothing() {
    for (name, events) in [
        ("steady-60", 543),
        ("stall-60", 551),
        ("idle", 183),
        ("motion-60", 665),
        ("steady-60-loaded", 546),
        ("atomic-steady-60", 903),
        ("atomic-stall-60", 918),
        ("steady-120", 1086),
        ("stall-120", 1100),
        ("e2e-stall-inside-60", 464),
        ("e2e-stall-inside-120", 917),
        ("e2e-idle", 363),
    ] {
        let trace = recorded(name);
        assert_eq!(trace.events.len(), events, "{name}");
        assert_eq!(
            (trace.kept, trace.written, trace.lost()),
            (events as u64, events as u64, 0)
        );
    }
}

#[test]
fn a_steady_flip_stream_shows_no_false_drop() {
    // The harness's self-test (FL-22): a client that flips at every blank.
    for (name, frames) in [
        ("steady-60", 179),
        ("steady-60-loaded", 180),
        ("steady-120", 360),
    ] {
        let output = output_of(name);
        assert_eq!(output.new_frames().count(), frames, "{name}");
        assert_eq!(gaps(&output), [(1, frames - 1)], "{name}");
    }
    // The client flipped for three seconds after the trigger: an animation
    // of 2.9 s within them, 174 refreshes, the first of them the first
    // frame's wait.
    let run = run::judged(
        &recorded("steady-60-loaded"),
        &Settings::lasting(2_900_000_000),
    );
    let Verdict::Valid(animation) = &run.verdict else {
        panic!("{:?}", run.verdict)
    };
    assert_eq!(
        (animation.frames, animation.blanks, animation.dropped),
        (173, 173, 0)
    );
    assert_eq!(animation.marginal, 0);
    // modetest flips right after a blank: its slack is nearly a refresh,
    // as niri's was in the research.
    assert_eq!(animation.slack(Level::MEDIAN), Some(16_594_622));
}

#[test]
fn the_blanks_keep_the_mode_s_actual_refresh_to_a_microsecond() {
    assert_eq!(output_of("steady-60").refresh_ns(), Some(VKMS_60_NS));
    // 139.11 MHz over 1408 by 823: 120.048 Hz.
    assert_eq!(output_of("steady-120").refresh_ns(), Some(8_329_983));
    let trace = recorded("steady-60-loaded");
    let actual = Settings {
        refresh_millihertz: Some(60_004),
        ..Settings::lasting(2_900_000_000)
    };
    assert!(matches!(
        run::judged(&trace, &actual).verdict,
        Verdict::Valid(_)
    ));
    // "60 Hz" is not the mode's refresh, which is 1.07 microseconds off.
    let nominal = Settings {
        refresh_millihertz: Some(60_000),
        ..Settings::lasting(2_900_000_000)
    };
    assert_eq!(
        run::judged(&trace, &nominal).verdict,
        Verdict::Failed(vec![Unmet::Refresh {
            measured_ns: VKMS_60_NS,
            expected_ns: 16_666_667,
        }])
    );
    let fast = Settings {
        refresh_millihertz: Some(120_048),
        ..Settings::lasting(2_900_000_000)
    };
    assert!(matches!(
        run::judged(&recorded("steady-120"), &fast).verdict,
        Verdict::Valid(_)
    ));
}

#[test]
fn a_stalled_client_s_missed_blanks_are_counted_exactly() {
    // modetest stopped for 101.8 ms at 60 Hz, 101.7 ms atomically and
    // 101.5 ms at 120 Hz: five, five and eleven blanks without a flip, as
    // the lab counted them.
    let stalled = output_of("stall-60");
    assert_eq!(gaps(&stalled), [(1, 178), (6, 1)]);
    let fast = output_of("stall-120");
    assert_eq!(gaps(&fast), [(1, 359), (12, 1)]);
    let atomic = output_of("atomic-stall-60");
    let flips: Vec<u32> = atomic.flips.iter().map(|flip| flip.sequence).collect();
    let longest = flips
        .windows(2)
        .map(|pair| blanks_between(pair[0], pair[1]))
        .max();
    assert_eq!(longest, Some(6));
}

#[test]
fn a_trigger_just_before_a_stall_waits_for_its_first_frame() {
    // The trigger was marked 7 ms after the last flip before the stop: the
    // stall is the trigger's wait, not a drop inside an animation.
    let run = run::judged(&recorded("stall-60"), &Settings::lasting(1_500_000_000));
    let Verdict::Valid(animation) = &run.verdict else {
        panic!("{:?}", run.verdict)
    };
    assert_eq!(
        (animation.dropped, animation.first_frame_ns),
        (0, 109_381_446)
    );
    let judgement = batch::judged(&[run], Policy::Gated, None);
    assert_eq!(
        judgement.findings,
        [Finding::FirstFrameLate {
            p95_ns: 109_381_446,
            budget_ns: 2 * VKMS_60_NS,
        }]
    );
}

#[test]
fn a_blocking_atomic_commit_is_the_flip_s_it_waited_for() {
    // modetest's atomic commits block until their flip: each returns after
    // the flip's event, and the next begins at once. Each is the flip's
    // that came within a refresh of its start, never the next one's.
    let output = output_of("atomic-steady-60");
    assert_eq!(output.flips.len(), 180);
    let waits: Vec<i64> = output.flips[1..]
        .iter()
        .map(|flip| flip.delivered_ns - flip.committed_ns.unwrap_or(i64::MIN / 2))
        .collect();
    assert_eq!(waits.len(), 179);
    assert!(
        waits
            .iter()
            .all(|wait| (0..VKMS_60_NS + 1_000_000).contains(wait)),
        "{waits:?}"
    );
    // It sets the one framebuffer every frame: nothing new is shown, and
    // no plane is the primary one.
    assert_eq!((output.primary, output.new_frames().count()), (None, 0));
    assert_eq!(output.unreturned, 0);
}

#[test]
fn a_noisy_host_makes_the_run_invalid() {
    // On the shared build VM, a host under load: two of 180 blanks
    // handled more than 0.5 ms late make the 99th percentile, which lies
    // between the 178th and the 179th lateness in order (decision 0343):
    // worked by hand from the trace, 769,719 ns.
    let run = run::judged(&recorded("steady-60"), &Settings::lasting(2_900_000_000));
    assert_eq!(
        run.verdict,
        Verdict::Invalid(vec![Invalidity::HandlersLate { p99_ns: 769_719 }])
    );
    let handler = run.handler.expect("blanks");
    // Each worked by hand from the trace's 180 blanks, the time each was
    // handled less its own, by Hyndman and Fan's eighth definition.
    assert_eq!((handler.p50_ns, handler.max_ns), (144_778, 1_398_578));
}

#[test]
fn an_idle_display_flips_nothing() {
    assert_eq!(
        run::idled(&recorded("idle")),
        Ok(Idle {
            flips: 0,
            new_frames: 0,
            lost: 0,
        })
    );
    // fbcon keeps the CRTC lit: its blanks are traced.
    assert_eq!(output_of("idle").vblanks.len(), 180);
}

#[test]
fn input_to_latch_is_measured_from_each_mark() {
    let measured = latency::measured(&recorded("motion-60"), Input::Motion).expect("one output");
    assert_eq!((measured.samples_ns.len(), measured.unanswered), (20, 0));
    // modetest commits once a blank, right after it: an input waits for
    // the next commit and its blank, one to two refreshes.
    assert!(
        measured
            .samples_ns
            .iter()
            .all(|sample| (VKMS_60_NS - 1_000_000..2 * VKMS_60_NS + 1_000_000).contains(sample)),
        "{:?}",
        measured.samples_ns
    );
    // The median of the twenty: the mean of the tenth and the eleventh,
    // 22,592,422 ns and the one after it (decision 0343).
    let mut sorted = measured.samples_ns.clone();
    sorted.sort_unstable();
    assert_eq!(sorted[9], 22_592_422);
    assert_eq!(
        Sample::of_integers(&measured.samples_ns).map(|sample| sample.median_rounded()),
        Ok(22_628_922)
    );
    // Their mean, a half rounded up.
    assert!((0..=1).contains(&(2 * 22_628_922 - (sorted[9] + sorted[10]))));
    // The host was noisy while it ran: the measurement is invalid. Its
    // 214 blanks' lateness at the 99th percentile, worked by hand.
    assert!(
        measured
            .invalid
            .contains(&Invalidity::HandlersLate { p99_ns: 2_040_219 }),
        "{:?}",
        measured.invalid
    );
    // And modetest drew a frame at every blank: a motion is measured in an
    // idle scene until the cursor's position is probed (M22.102).
    assert_eq!(measured.unmet, [latency::Unmet::Busy { new_frames: 213 }]);
}

#[test]
fn a_stall_inside_an_animation_is_its_dropped_frames() {
    // Recorded by the program: modetest stopped for 51.4 ms at 60 Hz and
    // 26.5 ms at 120 Hz, a second into the animation; the lab counted two
    // blanks without a flip in each.
    for (name, frames, blanks) in [
        ("e2e-stall-inside-60", 141, 143),
        ("e2e-stall-inside-120", 285, 287),
    ] {
        // The client flipped for 2.5 s after the trigger: an animation of
        // 2.4 s within them, 144 refreshes at 60 Hz and 288 at 120 Hz, the
        // first of them the first frame's wait.
        let run = run::judged(&recorded(name), &Settings::lasting(2_400_000_000));
        let Verdict::Valid(animation) = &run.verdict else {
            panic!("{name}: {:?}", run.verdict)
        };
        assert_eq!(
            (animation.frames, animation.blanks, animation.dropped),
            (frames, blanks, 2),
            "{name}"
        );
        assert_eq!(animation.gaps, [(1, frames - 2), (3, 1)], "{name}");
        assert_eq!(
            batch::judged(std::slice::from_ref(&run), Policy::Gated, None).findings,
            [Finding::Dropped {
                dropped: 2,
                runs: 1
            }],
            "{name}"
        );
        assert!(
            batch::judged(&[run], Policy::Recorded, None).passed(),
            "{name}"
        );
    }
}

#[test]
fn the_program_s_own_recording_of_idle_flips_nothing() {
    let trace = recorded("e2e-idle");
    assert_eq!(
        run::idled(&trace),
        Ok(Idle {
            flips: 0,
            new_frames: 0,
            lost: 0,
        })
    );
    // Its marks were written by the program, whose name the kernel cut to
    // fifteen bytes, and by the shell.
    let tasks: Vec<&str> = trace
        .events
        .iter()
        .filter(|event| matches!(event.kind, trace::Kind::Marker(_)))
        .map(|event| event.task.as_str())
        .collect();
    assert_eq!(tasks, ["atomos-frametra", "bash"]);
}
