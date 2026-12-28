// SPDX-License-Identifier: Apache-2.0

//! The harness's judgement of scenes written as the kernel traces them: a
//! run's animation measured, its validity and its scene, a batch gated,
//! input to latch, idle, and the compositor's records held to the trace.

use atomos_compositor_interface::frame_record::{self, Presented, Profile, Record};
use atomos_frametrace::batch::{self, Finding, Policy};
use atomos_frametrace::compositor::{self, Disagreement};
use atomos_frametrace::frames::{self, Refused};
use atomos_frametrace::latency;
use atomos_frametrace::line::LATEST_NS;
use atomos_frametrace::marker::Input;
use atomos_frametrace::run::{self, Idle, Invalidity, Run, Settings, Start, Unmet, Verdict};
use atomos_frametrace::scene::{CURSOR, FIRST, PERIOD_US, PRIMARY, Scene};
use atomos_frametrace::trace::{self, TEST_ONLY, Trace};
use atomos_statistics::Level;

/// A scene's trace, read as the harness reads the kernel's.
trait Read {
    /// The trace, read.
    fn read(&self) -> Trace;
}

impl Read for Scene {
    fn read(&self) -> Trace {
        trace::read(&self.text()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }
}

/// A frame at each of `count` blanks.
fn steady(count: usize) -> Vec<bool> {
    vec![true; count]
}

/// The run of `scene`, judged as an animation of `frames` blanks.
fn judged(scene: &Scene, frames: usize) -> Run {
    run::judged(
        &scene.read(),
        &Settings::lasting(Scene::duration_ns(frames)),
    )
}

/// The animation of a valid run.
fn animation(run: &Run) -> &run::Animation {
    match &run.verdict {
        Verdict::Valid(animation) => animation,
        other => panic!("the run is not valid: {other:?}"),
    }
}

/// A passage of twelve refreshes whose first new frame came two blanks
/// after its trigger -- its first frame, which changed nothing, shown at
/// the blank between -- with a new frame at every blank but those
/// `missing` names, by blank, judged from its trigger and from its first
/// frame: its frames and dropped frames by each.
fn from_each_start(missing: &[u32]) -> [(u32, u32, u32); 2] {
    let frames: Vec<bool> = (3..17)
        .map(|blank| blank != 3 && !missing.contains(&blank))
        .collect();
    let trace = Scene::animation(&frames, 4_000, 30).read();
    [Start::Trigger, Start::FirstFrame].map(|start| {
        let run = run::judged(
            &trace,
            &Settings {
                start,
                ..Settings::lasting(Scene::duration_ns(12))
            },
        );
        let animation = animation(&run);
        (animation.frames, animation.blanks, animation.dropped)
    })
}

/// Verifies: FL-3, M22.401. Technique: partition, boundary -- the two
/// starts' windows, and the blank at the duration past the blank before
/// the first new frame. Oracle: the blanks the scene gave a frame.
///
/// Every blank of the passage judged, no wider allowance (the
/// coordinator's ruling of 2026-12-25 on overviewframes' review, option
/// b).
#[test]
fn a_passage_from_its_first_frame_is_judged_to_its_last_changed_blank() {
    // From the trigger, the window ends a blank before the passage; from
    // its first frame, it holds the passage's last changed blank.
    assert_eq!(from_each_start(&[]), [(11, 11, 0), (12, 12, 0)]);
}

/// Verifies: FL-3, M22.401. Technique: boundary. Oracle: the blanks the
/// scene gave a frame.
///
/// The breaker of the window from the trigger: the passage's last blank,
/// past the trigger and the duration, has no new frame. Judged from the
/// trigger the run holds; from its first frame, the drop is counted.
#[test]
fn a_frame_dropped_at_the_passage_s_last_blank_is_caught_from_its_first_frame() {
    assert_eq!(from_each_start(&[15]), [(11, 11, 0), (11, 12, 1)]);
}

/// A passage of twelve refreshes from its first frame, which changed
/// nothing, shown at the blank after its trigger: its twelve new frames at
/// the blanks after it but those `missing` names, by blank, none after
/// them; judged from its first frame on a display whose trace holds every
/// blank and on an idle one whose trace holds none before the first new
/// frame's ([`Scene::animation_from_idle`]): its frames, blanks and
/// dropped frames by each.
fn from_each_display(missing: &[u32]) -> [(u32, u32, u32); 2] {
    let frames: Vec<bool> = (3..17)
        .map(|blank| (4..16).contains(&blank) && !missing.contains(&blank))
        .collect();
    [
        Scene::animation(&frames, 4_000, 30),
        Scene::animation_from_idle(&frames, 4_000, 30),
    ]
    .map(|scene| {
        let run = run::judged(
            &scene.read(),
            &Settings {
                start: Start::FirstFrame,
                ..Settings::lasting(Scene::duration_ns(12))
            },
        );
        let animation = animation(&run);
        (animation.frames, animation.blanks, animation.dropped)
    })
}

/// Verifies: FL-3, M22.614. Technique: partition -- the blank before the
/// first new frame traced, or not, as on an idle display whose vblank
/// interrupt is not running. Oracle: the blanks the scene gave a frame.
/// Escape: ESC-6.
///
/// The window ends at the passage's last changed frame on either display:
/// on the idle one it ended a refresh later, and judged the blank after
/// the passage, which shows nothing of it, a frame dropped.
#[test]
fn a_passage_from_an_idle_display_is_judged_to_its_last_changed_blank() {
    assert_eq!(from_each_display(&[]), [(12, 12, 0), (12, 12, 0)]);
}

/// Verifies: FL-3, M22.614. Technique: boundary -- the blank after the
/// first new frame's, and the passage's last. Oracle: the blanks the
/// scene gave a frame. Escape: ESC-6.
///
/// A frame dropped at either end of the passage is counted on an idle
/// display as on one whose every blank is traced.
#[test]
fn a_frame_dropped_at_either_end_is_caught_on_an_idle_display() {
    assert_eq!(from_each_display(&[15]), [(11, 12, 1), (11, 12, 1)]);
    assert_eq!(from_each_display(&[5]), [(11, 12, 1), (11, 12, 1)]);
}

/// Verifies: FL-3, M22.614. Technique: boundary -- a trace with no two
/// blanks a refresh apart, which says no refresh. Oracle: specification.
///
/// Without a refresh, the blank before an untraced one is not known: the
/// window starts at the first new frame's own blank and ends twelve
/// refreshes after it, and the blanks it lacks inside make the run
/// invalid, counted to that end.
#[test]
fn without_a_refresh_the_window_starts_at_the_first_new_frame_s_own_blank() {
    let mut scene = Scene::new();
    scene
        .mark(Scene::blank_us(0) - 500, "frametrace start")
        .mark(
            Scene::blank_us(2) + 100,
            "frametrace trigger workspace-switch",
        );
    for blank in (4..=30).step_by(2) {
        scene
            .blank(blank, 30)
            .frame(Scene::blank_us(blank) - 4_000)
            .flip(blank, 40);
    }
    scene.mark(Scene::blank_us(31), "frametrace stop");
    let run = run::judged(
        &scene.read(),
        &Settings {
            start: Start::FirstFrame,
            ..Settings::lasting(Scene::duration_ns(12))
        },
    );
    assert_eq!(run.refresh_ns, None);
    assert_eq!(
        run.verdict,
        Verdict::Invalid(vec![Invalidity::BlanksMissing(6)])
    );
}

/// Verifies: FL-3, M22.401. Technique: boundary -- no new frame within
/// the duration of the trigger. Oracle: specification.
///
/// The passage judged from its first frame is not moved past the
/// duration of its trigger.
#[test]
fn a_first_frame_past_the_duration_is_no_frame_from_either_start() {
    let frames = [vec![false; 13], vec![true; 3]].concat();
    let trace = Scene::animation(&frames, 4_000, 30).read();
    for start in [Start::Trigger, Start::FirstFrame] {
        let run = run::judged(
            &trace,
            &Settings {
                start,
                ..Settings::lasting(Scene::duration_ns(12))
            },
        );
        assert_eq!(
            run.verdict,
            Verdict::Failed(vec![Unmet::NoFrame("workspace-switch".to_owned())]),
            "{start:?}"
        );
    }
}

#[test]
fn a_steady_animation_drops_nothing_and_says_its_slack() {
    let run = judged(&Scene::animation(&steady(20), 4_000, 30), 20);
    let animation = animation(&run);
    assert_eq!(animation.trigger, "workspace-switch");
    assert_eq!(
        (
            animation.frames,
            animation.blanks,
            animation.dropped,
            animation.excluded
        ),
        (20, 20, 0, 0)
    );
    assert_eq!(animation.gaps, [(1, 19)]);
    assert_eq!(animation.slack_ns, vec![4_000_000; 20]);
    assert_eq!(animation.slack(Level::MEDIAN), Some(4_000_000));
    // The trigger was 0.1 ms after the third blank; the first frame
    // latched at the fourth.
    assert_eq!(animation.first_frame_ns, (PERIOD_US - 100) * 1000);
    assert_eq!(animation.duration_ns, 19 * PERIOD_US * 1000);
    assert_eq!(animation.marginal, 0);
    let handler = run.handler.expect("blanks were handled");
    assert_eq!(
        (handler.p50_ns, handler.p99_ns, handler.max_ns),
        (30_000, 30_000, 30_000)
    );
    assert_eq!(run.refresh_ns, Some(PERIOD_US * 1000));
}

#[test]
fn a_blank_without_a_new_frame_is_a_dropped_frame() {
    let mut frames = steady(20);
    frames[7] = false;
    frames[12] = false;
    frames[13] = false;
    let run = judged(&Scene::animation(&frames, 4_000, 30), 20);
    let animation = animation(&run);
    assert_eq!(
        (animation.frames, animation.blanks, animation.dropped),
        (17, 20, 3)
    );
    assert_eq!(animation.gaps, [(1, 14), (2, 1), (3, 1)]);
}

#[test]
fn a_stall_of_any_length_counts_its_blanks_as_dropped_frames() {
    // Seven blanks, 117 ms, without a frame, longer than any gap between
    // frames: all seven dropped.
    let mut frames = steady(30);
    for frame in &mut frames[10..17] {
        *frame = false;
    }
    let run = judged(&Scene::animation(&frames, 4_000, 30), 30);
    let stalled = animation(&run);
    assert_eq!(
        (stalled.frames, stalled.blanks, stalled.dropped),
        (23, 30, 7)
    );
    assert_eq!(stalled.gaps, [(1, 21), (8, 1)]);
    // Frames that stop before the duration ends: its last blanks dropped,
    // though no gap between two frames shows them.
    let mut frames = steady(30);
    for frame in &mut frames[25..] {
        *frame = false;
    }
    let run = judged(&Scene::animation(&frames, 4_000, 30), 30);
    let ended = animation(&run);
    assert_eq!((ended.frames, ended.blanks, ended.dropped), (25, 30, 5));
    assert_eq!(ended.gaps, [(1, 24)]);
}

#[test]
fn an_animation_with_too_few_frames_for_its_duration_failed_its_scene() {
    // An animation meant to take half a second shows ten frames of thirty:
    // animations are off, or the compositor dropped twenty.
    let mut frames = steady(30);
    for frame in &mut frames[10..] {
        *frame = false;
    }
    let run = run::judged(
        &Scene::animation(&frames, 4_000, 30).read(),
        &Settings::lasting(500_000_000),
    );
    assert_eq!(
        run.verdict,
        Verdict::Failed(vec![Unmet::Short {
            spanned: 10,
            least: 24,
            dropped: 20,
        }])
    );
}

#[test]
fn a_recording_that_stops_before_the_animation_s_end_failed_its_scene() {
    let run = run::judged(
        &Scene::animation(&steady(5), 4_000, 30).read(),
        &Settings::lasting(1_000_000_000),
    );
    assert_eq!(
        run.verdict,
        Verdict::Failed(vec![Unmet::Unfinished {
            end_ns: (Scene::blank_us(2) + 100) * 1000 + 1_000_000_000,
        }])
    );
}

#[test]
fn a_frame_submitted_closer_to_its_blank_than_the_handlers_lateness_is_marginal() {
    let run = judged(&Scene::animation(&steady(10), 200, 300), 10);
    let animation = animation(&run);
    assert_eq!(animation.marginal, 10);
    assert_eq!(animation.dropped, 0);
}

#[test]
fn late_vblank_handlers_make_a_run_invalid() {
    let run = judged(&Scene::animation(&steady(10), 4_000, 600), 10);
    assert_eq!(
        run.verdict,
        Verdict::Invalid(vec![Invalidity::HandlersLate { p99_ns: 600_000 }])
    );
}

#[test]
fn a_trace_that_lost_events_or_its_ends_is_invalid() {
    let mut scene = Scene::animation(&steady(5), 4_000, 30);
    scene.account(100, 130);
    assert_eq!(
        judged(&scene, 5).verdict,
        Verdict::Invalid(vec![Invalidity::Lost(30)])
    );
    let mut unended = Scene::new();
    unended
        .mark(Scene::blank_us(1), "frametrace trigger close")
        .blank(3, 30)
        .frame(Scene::blank_us(3) - 4_000)
        .flip(3, 40);
    assert_eq!(
        judged(&unended, 1).verdict,
        Verdict::Invalid(vec![Invalidity::Unstarted, Invalidity::Unstopped])
    );
    // Invalid without a frame, too: the noise is said, not the scene.
    let mut silent = Scene::new();
    silent
        .mark(Scene::blank_us(0), "frametrace trigger close")
        .blank(1, 30);
    assert_eq!(
        judged(&silent, 1).verdict,
        Verdict::Invalid(vec![Invalidity::Unstarted, Invalidity::Unstopped])
    );
}

#[test]
fn a_missing_blank_or_commit_return_makes_a_run_invalid() {
    let mut scene = Scene::new();
    scene
        .mark(Scene::blank_us(0) - 500, "frametrace start")
        .mark(Scene::blank_us(0) + 100, "frametrace trigger open")
        .blank(1, 30)
        .blank(3, 30)
        .frame(Scene::blank_us(1) - 4_000)
        .flip(1, 40)
        .frame(Scene::blank_us(2) - 4_000)
        .flip(2, 40)
        .frame(Scene::blank_us(3) - 4_000)
        .flip(3, 40)
        .commit(Scene::blank_us(4), 0x201, &[], None)
        .commit(Scene::blank_us(4) + 100, 0x201, &[], None)
        .commit(Scene::blank_us(4) + 200, 0x201, &[], None)
        .mark(Scene::blank_us(5), "frametrace stop");
    // The animation ends at the third blank, the last the trace holds.
    let settings = Settings::lasting((3 * PERIOD_US - 100) * 1000);
    assert_eq!(
        run::judged(&scene.read(), &settings).verdict,
        Verdict::Invalid(vec![
            Invalidity::Unreturned(2),
            Invalidity::BlanksMissing(1)
        ])
    );
}

#[test]
fn a_scene_without_one_trigger_or_a_frame_after_it_failed() {
    let mut untriggered = Scene::new();
    untriggered
        .mark(Scene::blank_us(0), "frametrace start")
        .blank(1, 30)
        .mark(Scene::blank_us(2), "frametrace stop");
    assert_eq!(
        judged(&untriggered, 1).verdict,
        Verdict::Failed(vec![Unmet::Untriggered])
    );
    let mut twice = untriggered.clone();
    twice
        .mark(Scene::blank_us(1), "frametrace trigger a")
        .mark(Scene::blank_us(1) + 10, "frametrace trigger b");
    assert_eq!(
        judged(&twice, 1).verdict,
        Verdict::Failed(vec![Unmet::Triggers(2)])
    );
    let mut frameless = untriggered.clone();
    frameless.mark(Scene::blank_us(1), "frametrace trigger quick-settings");
    assert_eq!(
        judged(&frameless, 1).verdict,
        Verdict::Failed(vec![Unmet::NoFrame("quick-settings".to_owned())])
    );
    // A frame submitted before the trigger answers nothing.
    let mut early = untriggered.clone();
    early
        .frame(Scene::blank_us(0) - 4_000)
        .flip(0, 40)
        .frame(Scene::blank_us(1) - 4_000)
        .mark(Scene::blank_us(1) - 3_000, "frametrace trigger late")
        .flip(1, 40);
    assert_eq!(
        judged(&early, 1).verdict,
        Verdict::Failed(vec![Unmet::NoFrame("late".to_owned())])
    );
}

#[test]
fn a_wrong_refresh_fails_the_scene() {
    let scene = Scene::animation(&steady(5), 4_000, 30);
    let settings = Settings {
        refresh_millihertz: Some(120_048),
        ..Settings::lasting(Scene::duration_ns(5))
    };
    assert_eq!(
        run::judged(&scene.read(), &settings).verdict,
        Verdict::Failed(vec![Unmet::Refresh {
            measured_ns: 16_667_000,
            expected_ns: 8_330_001,
        }])
    );
    let right = Settings {
        refresh_millihertz: Some(60_000),
        ..Settings::lasting(Scene::duration_ns(5))
    };
    assert!(matches!(
        run::judged(&scene.read(), &right).verdict,
        Verdict::Valid(_)
    ));
    assert_eq!(run::period_ns(0), 1_000_000_000_000);
}

#[test]
fn the_frame_at_a_blank_whose_timing_changed_is_excluded_and_the_rest_judged() {
    // The display's timing changes at the sixth blank (a mode set): from
    // there on, every blank comes 5 ms later than the period says.
    let mut scene = Scene::new();
    scene
        .mark(Scene::blank_us(0) - 500, "frametrace start")
        .mark(Scene::blank_us(0) + 100, "frametrace trigger unlock");
    for index in 0..8 {
        if index < 5 {
            scene.blank(index, 30);
        } else {
            scene.blank_shifted(index, 5_000);
        }
    }
    for index in 1..7 {
        let shift = if index < 5 { 0 } else { 5_000 };
        scene
            .frame(Scene::blank_us(index) + shift - 4_000)
            .flip(index, shift + 40);
    }
    scene.mark(Scene::blank_us(9), "frametrace stop");
    let settings = Settings::lasting((6 * PERIOD_US + 5_000 - 100) * 1000);
    let run = run::judged(&scene.read(), &settings);
    let animation = animation(&run);
    assert_eq!(
        (
            animation.frames,
            animation.blanks,
            animation.dropped,
            animation.excluded
        ),
        (5, 5, 0, 1)
    );
    assert_eq!(animation.slack_ns.len(), 5);
    assert_eq!(animation.gaps, [(1, 3), (2, 1)]);
}

#[test]
fn two_planes_changed_alike_or_two_outputs_fail_the_scene() {
    let mut alike = Scene::new();
    alike
        .mark(Scene::blank_us(0), "frametrace start")
        .mark(Scene::blank_us(0) + 10, "frametrace trigger open")
        .blank(1, 30)
        .commit(
            Scene::blank_us(1) - 4_000,
            0x201,
            &[(1, 2), (3, 4)],
            Some(0),
        )
        .flip(1, 40)
        .mark(Scene::blank_us(2), "frametrace stop");
    assert_eq!(
        judged(&alike, 1).verdict,
        Verdict::Failed(vec![Unmet::PrimaryUnknown])
    );
    let mut two = Scene::animation(&steady(3), 4_000, 30);
    two.flip_on(1, 4, 40);
    let run = judged(&two, 3);
    assert_eq!(
        run.verdict,
        Verdict::Failed(vec![Unmet::Output(Refused::SeveralOutputs {
            first: 0,
            second: 1,
        })])
    );
    assert_eq!((run.handler, run.refresh_ns), (None, None));
    assert_eq!(
        Unmet::Output(Refused::SeveralIdle {
            first: 0,
            second: 1,
        })
        .to_string(),
        "CRTCs 0 and 1 both had blanks and neither flipped"
    );
}

#[test]
fn every_reason_says_what_it_found() {
    let said: Vec<String> = [
        Invalidity::Lost(3).to_string(),
        Invalidity::Unstarted.to_string(),
        Invalidity::Unstopped.to_string(),
        Invalidity::HandlersLate { p99_ns: 600_000 }.to_string(),
        Invalidity::BlanksMissing(2).to_string(),
        Invalidity::Unreturned(1).to_string(),
        Unmet::Untriggered.to_string(),
        Unmet::Triggers(2).to_string(),
        Unmet::NoFrame("open".to_owned()).to_string(),
        Unmet::Unfinished { end_ns: 7 }.to_string(),
        Unmet::PrimaryUnknown.to_string(),
        Unmet::Refresh {
            measured_ns: 2,
            expected_ns: 1,
        }
        .to_string(),
        Unmet::Short {
            spanned: 1,
            least: 2,
            dropped: 3,
        }
        .to_string(),
    ]
    .into();
    assert_eq!(
        said,
        [
            "the trace lost 3 events",
            "the recording's start is not in the trace: it was overwritten",
            "the recording's stop is not in the trace",
            "the vblank handlers ran 600000 ns late at the 99th percentile, above 500000 ns",
            "2 blanks inside the animation are not in the trace: the vblank interrupt was off",
            "1 atomic commits' returns are not in the trace",
            "no trigger is marked in the trace",
            "2 triggers are marked in the trace, and a run has one",
            "the trigger open produced no new frame within the animation's duration",
            "the recording holds no blank at or after the animation's end, 7 ns: it stopped too early",
            "no plane changed its framebuffer more often than every other: which is primary is unknown",
            "the blanks come every 2 ns, and the mode's refresh is every 1 ns",
            "the animation's frames spanned 1 blanks, and its duration asks at least 2: animations are off, or its frames stopped early, 3 of its blanks without one",
        ]
    );
}

/// `count` runs of a steady animation, `invalid` of them with late
/// handlers, and one with `dropped` frames dropped.
fn batch_of(count: usize, invalid: usize, dropped: usize) -> Vec<Run> {
    (0..count)
        .map(|index| {
            let late = if index < invalid { 600 } else { 30 };
            let mut frames = steady(20);
            if index == count - 1 {
                for frame in frames.iter_mut().skip(5).take(dropped) {
                    *frame = false;
                }
            }
            judged(&Scene::animation(&frames, 4_000, late), 20)
        })
        .collect()
}

#[test]
fn twenty_clean_runs_pass_and_say_their_numbers() {
    let judgement = batch::judged(&batch_of(20, 0, 0), Policy::Gated, None);
    assert!(judgement.passed(), "{:?}", judgement.findings);
    assert_eq!(
        (
            judgement.runs,
            judgement.valid,
            judgement.invalid,
            judgement.failed
        ),
        (20, 20, 0, 0)
    );
    assert_eq!(
        (
            judgement.frames,
            judgement.dropped,
            judgement.runs_with_drop
        ),
        (400, 0, 0)
    );
    assert_eq!(judgement.slack_median_ns, Some(4_000_000));
    assert_eq!(judgement.first_frame_p95_ns, Some((PERIOD_US - 100) * 1000));
    assert_eq!(judgement.refresh_ns, Some(PERIOD_US * 1000));
    assert_eq!(judgement.marginal, 0);
}

#[test]
fn eighteen_valid_runs_of_twenty_count_and_seventeen_do_not() {
    assert!(batch::judged(&batch_of(20, 2, 0), Policy::Gated, None).passed());
    let noisy = batch::judged(&batch_of(20, 3, 0), Policy::Gated, None);
    assert_eq!(
        noisy.findings,
        [Finding::TooFewValid {
            valid: 17,
            runs: 20
        }]
    );
    assert!(noisy.is_infrastructure_failure());
    // A failed scene is the test's fault, never the host's.
    let mut runs = batch_of(19, 3, 0);
    let mut untriggered = Scene::new();
    untriggered
        .mark(Scene::blank_us(0), "frametrace start")
        .blank(1, 30)
        .mark(Scene::blank_us(2), "frametrace stop");
    runs.push(judged(&untriggered, 1));
    let failed = batch::judged(&runs, Policy::Gated, None);
    assert_eq!(
        failed.findings,
        [
            Finding::ScenesFailed(1),
            Finding::TooFewValid {
                valid: 16,
                runs: 20
            },
        ]
    );
    assert!(!failed.is_infrastructure_failure());
    let none = batch::judged(&[], Policy::Gated, None);
    assert_eq!(none.findings, [Finding::TooFewValid { valid: 0, runs: 0 }]);
}

#[test]
fn a_dropped_frame_fails_a_gated_batch_and_is_said_in_a_recorded_one() {
    let runs = batch_of(20, 0, 2);
    let gated = batch::judged(&runs, Policy::Gated, None);
    assert_eq!(
        gated.findings,
        [Finding::Dropped {
            dropped: 2,
            runs: 1
        }]
    );
    assert!(!gated.is_infrastructure_failure());
    let recorded = batch::judged(&runs, Policy::Recorded, None);
    assert!(recorded.passed());
    assert_eq!(recorded.dropped, 2);
}

#[test]
fn a_late_first_frame_a_failed_scene_and_a_slack_regression_fail_a_batch() {
    let mut runs = batch_of(20, 0, 0);
    let mut untriggered = Scene::new();
    untriggered
        .mark(Scene::blank_us(0), "frametrace start")
        .blank(1, 30)
        .mark(Scene::blank_us(2), "frametrace stop");
    runs.push(judged(&untriggered, 1));
    let judgement = batch::judged(&runs, Policy::Gated, Some(2_000_000));
    assert_eq!(
        judgement.findings,
        [
            Finding::ScenesFailed(1),
            Finding::SlackRegressed {
                median_ns: 4_000_000,
                baseline_ns: 2_000_000,
            },
        ]
    );
    assert!(batch::judged(&batch_of(20, 0, 0), Policy::Gated, Some(3_000_000)).passed());
    // A trigger three refreshes before the first frame's blank.
    let slow: Vec<Run> = (0..20)
        .map(|_| {
            let mut scene = Scene::animation(&steady(10), 4_000, 30);
            scene.mark(Scene::blank_us(0), "frametrace trigger workspace-switch");
            judged(&scene, 10)
        })
        .collect();
    assert_eq!(slow[0].verdict, Verdict::Failed(vec![Unmet::Triggers(2)]));
    let late: Vec<Run> = batch_of(20, 0, 0)
        .into_iter()
        .map(|mut run| {
            if let Verdict::Valid(animation) = &mut run.verdict {
                animation.first_frame_ns = 3 * PERIOD_US * 1000;
            }
            run
        })
        .collect();
    assert_eq!(
        batch::judged(&late, Policy::Gated, None).findings,
        [Finding::FirstFrameLate {
            p95_ns: 3 * PERIOD_US * 1000,
            budget_ns: 2 * PERIOD_US * 1000,
        }]
    );
}

#[test]
fn a_batch_whose_blanks_keep_no_refresh_holds_no_first_frame_to_one() {
    let runs: Vec<Run> = batch_of(20, 0, 0)
        .into_iter()
        .map(|run| Run {
            refresh_ns: None,
            ..run
        })
        .collect();
    let judgement = batch::judged(&runs, Policy::Gated, None);
    assert_eq!((judgement.refresh_ns, judgement.findings.len()), (None, 0));
}

#[test]
fn every_finding_says_what_fails_the_batch() {
    let said: Vec<String> = [
        Finding::TooFewValid {
            valid: 17,
            runs: 20,
        },
        Finding::ScenesFailed(1),
        Finding::Dropped {
            dropped: 2,
            runs: 1,
        },
        Finding::FirstFrameLate {
            p95_ns: 3,
            budget_ns: 2,
        },
        Finding::SlackRegressed {
            median_ns: 3,
            baseline_ns: 1,
        },
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        said,
        [
            "17 of 20 runs were valid, and nine tenths must be for the frames to be judged",
            "1 runs' scenes failed",
            "2 frames were dropped in 1 runs",
            "the first frame came 3 ns after the trigger at the 95th percentile, above two refreshes (2 ns)",
            "the slack's median is 3 ns, more than a millisecond above the last release's 1 ns",
        ]
    );
}

/// A scene with a frame at every blank, each committed 4 ms before it,
/// and inputs marked at `inputs` microseconds after the first blank.
fn with_inputs(kind: &str, inputs: &[i64]) -> Scene {
    let mut scene = Scene::animation(&steady(30), 4_000, 30);
    for offset in inputs {
        scene.mark(
            Scene::blank_us(0) + offset,
            &format!("frametrace input {kind}"),
        );
    }
    scene
}

#[test]
fn a_pointer_s_motion_is_answered_by_the_next_commit_and_a_key_by_the_next_frame() {
    // Blank 3 is the first with a frame; its commit was 4 ms before it.
    let base = 3 * PERIOD_US;
    let scene = with_inputs("motion", &[base - 5_000, base - 3_000]);
    let motion = latency::measured(&scene.read(), Input::Motion).expect("one output");
    assert_eq!(motion.samples_ns, [5_000_000, (3_000 + PERIOD_US) * 1000]);
    assert_eq!(motion.unanswered, 0);
    assert_eq!(motion.refresh_ns, Some(PERIOD_US * 1000));
    assert_eq!(motion.invalid, []);
    let mut pooled = latency::Pooled::new(Input::Motion);
    assert_eq!(pooled.take(&motion), []);
    assert_eq!(pooled.handler_p99_ns(), Some(30_000));
    // The scene drew a frame at every blank while the pointer moved: the
    // first commit after a motion need not carry it.
    assert_eq!(motion.unmet, [latency::Unmet::Busy { new_frames: 30 }]);
    let key = latency::measured(&scene.read(), Input::Key).expect("one output");
    assert_eq!(key.unmet, []);
    // A cursor-only commit answers a motion and no key.
    let mut cursor = with_inputs("motion", &[34 * PERIOD_US]);
    cursor
        .mark(Scene::blank_us(34), "frametrace input key")
        .commit(Scene::blank_us(35) - 2_000, 0x201, &[], Some(0))
        .flip(35, 40);
    let read = cursor.read();
    let motion = latency::measured(&read, Input::Motion).expect("one output");
    assert_eq!(motion.samples_ns, [PERIOD_US * 1000]);
    let key = latency::measured(&read, Input::Key).expect("one output");
    assert_eq!((key.samples_ns.len(), key.unanswered), (0, 1));
}

#[test]
fn a_motion_in_an_idle_scene_is_answered_by_the_cursor_s_commit() {
    // Nothing is drawn; each motion moves the cursor, whose commit sets
    // its one framebuffer again.
    let mut scene = Scene::new();
    scene.mark(Scene::blank_us(0) - 500, "frametrace start");
    for index in 0..8 {
        scene.blank(index, 30);
    }
    for index in 2..6 {
        scene
            .mark(Scene::blank_us(index) - 5_000, "frametrace input motion")
            .commit(
                Scene::blank_us(index) - 4_000,
                0x201,
                &[(CURSOR, 0xc0)],
                Some(0),
            )
            .flip(index, 40);
    }
    scene.mark(Scene::blank_us(8), "frametrace stop");
    let motion = latency::measured(&scene.read(), Input::Motion).expect("one output");
    assert_eq!(motion.samples_ns, [5_000_000; 4]);
    assert_eq!((motion.unmet, motion.invalid), (Vec::new(), Vec::new()));
    assert_eq!(
        latency::Unmet::Busy { new_frames: 3 }.to_string(),
        "3 new frames were latched while the pointer moved: a motion is measured in an idle \
         scene until the recorder probes the cursor's position (roadmap M22.102)"
    );
}

#[test]
fn inputs_measured_in_a_recording_that_lost_events_or_its_ends_are_invalid() {
    let mut lost = with_inputs("motion", &[3 * PERIOD_US]);
    lost.account(100, 130);
    let measured = latency::measured(&lost.read(), Input::Motion).expect("one output");
    assert_eq!(measured.samples_ns.len(), 1);
    assert_eq!(measured.invalid, [Invalidity::Lost(30)]);
    let mut unended = Scene::new();
    unended
        .mark(Scene::blank_us(0), "frametrace input motion")
        .frame(Scene::blank_us(1) - 4_000)
        .flip(1, 40);
    let measured = latency::measured(&unended.read(), Input::Motion).expect("one output");
    assert_eq!(
        measured.invalid,
        [Invalidity::Unstarted, Invalidity::Unstopped]
    );
}

#[test]
fn an_input_whose_answer_s_blank_is_missing_is_unanswered() {
    let mut scene = Scene::new();
    scene
        .mark(Scene::blank_us(0), "frametrace input key")
        .frame(Scene::blank_us(1) - 4_000)
        .flip(1, 40);
    let key = latency::measured(&scene.read(), Input::Key).expect("one output");
    assert_eq!(key.unanswered, 1);
    let mut two = Scene::new();
    two.flip_on(0, 1, 0).flip_on(1, 1, 0);
    assert!(latency::measured(&two.read(), Input::Key).is_err());
}

#[test]
fn idle_counts_every_flip_and_the_frames_among_them() {
    let mut scene = Scene::new();
    scene
        .mark(Scene::blank_us(0), "frametrace start")
        .blank(1, 30)
        .commit(
            Scene::blank_us(1) - 3_000,
            0x201,
            &[(PRIMARY, 0x9000)],
            Some(0),
        )
        .flip(1, 40)
        .commit(
            Scene::blank_us(2) - 3_000,
            0x201,
            &[(PRIMARY, 0x9100)],
            Some(0),
        )
        .flip(2, 40)
        .commit(Scene::blank_us(3) - 3_000, 0x201, &[], Some(0))
        .flip(3, 40)
        .mark(Scene::blank_us(4), "frametrace stop");
    assert_eq!(
        run::idled(&scene.read()),
        Ok(Idle {
            flips: 3,
            new_frames: 2,
            lost: 0,
        })
    );
    let mut two = Scene::new();
    two.flip_on(0, 1, 0).flip_on(1, 1, 0);
    assert!(run::idled(&two.read()).is_err());
}

#[test]
fn a_test_only_commit_between_frames_is_no_frame() {
    // No frame at the sixth blank of seven but a test's commit.
    let mut scene = Scene::animation(&[true, true, true, true, true, false, true], 4_000, 30);
    scene
        .commit(
            Scene::blank_us(8) - 3_000,
            TEST_ONLY,
            &[(PRIMARY, 0x7000)],
            Some(0),
        )
        .flip(8, 40);
    let run = judged(&scene, 7);
    assert_eq!((animation(&run).frames, animation(&run).dropped), (6, 1));
}

/// The compositor's record of a frame shown at the blank `index` after
/// the first, at `time_us`.
fn record(frame: u64, index: u32, time_us: i64) -> Record {
    Record {
        output: 0,
        frame,
        target_sequence: Some(FIRST + index),
        target_us: Some(time_us),
        deadline_us: Some(time_us - 2_000),
        dispatch_us: time_us - 6_000,
        lateness_us: 12,
        cpu_us: 900,
        gpu_us: None,
        submit_us: Some(time_us - 4_000),
        drawn_us: Some(time_us - 3_000),
        presented: Some(Presented {
            sequence: FIRST + index,
            time_us,
            vsync: true,
            zero_copy: false,
        }),
        missed: Some(false),
        planes: Some(vec![31]),
        rejected: Some(Vec::new()),
        profile: Some(Profile {
            cpu: Some(3),
            run_us: Some(1_500),
            render_us: 1_200,
            cpu_khz: Some(2_400_000),
            gpu_mhz: None,
        }),
        pointer_alone_us: None,
    }
}

#[test]
fn records_that_say_what_the_kernel_saw_agree() {
    let scene = Scene::animation(&steady(4), 4_000, 30);
    let output = frames::output(&scene.read()).expect("one output");
    let records: Vec<Record> = (3..7)
        .map(|index| record(u64::from(index), index, Scene::blank_us(index)))
        .collect();
    assert_eq!(compositor::compared(&output, &records), []);
    // Each line is a record's JSON, and reads back as itself.
    let lines: String = records.iter().map(|record| record.json() + "\n").collect();
    assert_eq!(
        frame_record::read(&lines).expect("the records read"),
        records
    );
}

#[test]
fn records_that_say_otherwise_than_the_kernel_are_named() {
    let mut scene = Scene::animation(&steady(4), 4_000, 30);
    scene
        .commit(Scene::blank_us(9) - 3_000, 0x201, &[], Some(0))
        .flip(9, 40);
    let output = frames::output(&scene.read()).expect("one output");
    let mut wrong_time = record(4, 4, Scene::blank_us(4) + 5);
    wrong_time.frame = 4;
    let mut other_output = record(99, 99, 0);
    other_output.output = 1;
    let mut unshown = record(98, 5, 0);
    unshown.presented = None;
    let records = [
        record(3, 3, Scene::blank_us(3)),
        wrong_time,
        // Blank 5's frame has no record; blank 6's says it is 6.
        record(6, 6, Scene::blank_us(6)),
        record(8, 8, Scene::blank_us(8)),
        record(9, 9, Scene::blank_us(9)),
        other_output,
        unshown,
    ];
    assert_eq!(
        compositor::compared(&output, &records),
        [
            Disagreement::Elsewhere {
                frame: 99,
                output: 1,
            },
            Disagreement::Time {
                frame: 4,
                sequence: FIRST + 4,
                said_us: Scene::blank_us(4) + 5,
                kernel_us: Scene::blank_us(4),
            },
            Disagreement::NotFlipped {
                frame: 8,
                sequence: FIRST + 8,
            },
            Disagreement::NotNew {
                frame: 9,
                sequence: FIRST + 9,
            },
            Disagreement::Unrecorded {
                sequence: FIRST + 5
            },
        ]
    );
    let said: Vec<String> = compositor::compared(&output, &records)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said,
        [
            "frame 99 says it was shown on output 1, where nothing flipped".to_owned(),
            format!(
                "frame 4 says blank {} was at {} us, and the kernel stamped it {} us",
                FIRST + 4,
                Scene::blank_us(4) + 5,
                Scene::blank_us(4)
            ),
            format!(
                "frame 8 says it was shown at blank {}, where nothing flipped",
                FIRST + 8
            ),
            format!(
                "frame 9 says it was shown at blank {}, whose flip latched no new frame",
                FIRST + 9
            ),
            format!("the new frame at blank {} has no record", FIRST + 5),
        ]
    );
}

#[test]
fn a_record_s_missed_flag_is_held_to_the_blank_it_was_shown_at() {
    let scene = Scene::animation(&steady(4), 4_000, 30);
    let output = frames::output(&scene.read()).expect("one output");
    let mut late = record(4, 4, Scene::blank_us(4));
    late.target_sequence = Some(FIRST + 3);
    late.missed = Some(true);
    let mut denied = record(5, 5, Scene::blank_us(5));
    denied.target_sequence = Some(FIRST + 4);
    let mut claimed = record(6, 6, Scene::blank_us(6));
    claimed.missed = Some(true);
    let mut unsaid = record(3, 3, Scene::blank_us(3));
    unsaid.missed = None;
    let records = [unsaid, late, denied, claimed];
    assert_eq!(
        compositor::compared(&output, &records),
        [
            Disagreement::Missed {
                frame: 5,
                target: FIRST + 4,
                sequence: FIRST + 5,
                said: false,
            },
            Disagreement::Missed {
                frame: 6,
                target: FIRST + 6,
                sequence: FIRST + 6,
                said: true,
            },
        ]
    );
    assert_eq!(
        Disagreement::Missed {
            frame: 5,
            target: 9,
            sequence: 10,
            said: false,
        }
        .to_string(),
        "frame 5 aimed at blank 9, was shown at blank 10 and says it missed: false"
    );
    // Its planes and the reasons elements were composited read back as
    // they were written.
    let mut composited = record(7, 7, 0);
    composited.planes = Some(vec![31, 45]);
    composited.rejected = Some(vec!["a scaled buffer".to_owned()]);
    let line = composited.json() + "\n";
    assert_eq!(
        frame_record::read(&line).expect("the record reads"),
        [composited]
    );
}

#[test]
fn records_of_frames_never_shown_name_no_new_frame_as_unrecorded() {
    let scene = Scene::animation(&steady(4), 4_000, 30);
    let output = frames::output(&scene.read()).expect("one output");
    let mut unshown = record(1, 3, 0);
    unshown.presented = None;
    assert_eq!(compositor::compared(&output, &[unshown]), []);
    assert_eq!(compositor::compared(&output, &[]), []);
}

/// Verifies: FL-15. Technique: syntax -- a field left out where it has
/// no value, an unknown field in the profile and in the record, a field of
/// the profile left out, a record of one field, a field renamed. Oracle:
/// specification.
#[test]
fn a_line_that_is_no_record_is_refused_with_its_number() {
    let line = record(1, 1, 5).json();
    let mut unshown = record(2, 2, 5);
    unshown.presented = None;
    let unshown = unshown.json();
    for wrong in [
        // A field without a value is written `null`, never left out.
        format!("{line}\n{}\n", line.replace("\"gpu_us\":null,", "")),
        format!("{line}\n{}\n", unshown.replace(",\"presented\":null", "")),
        format!(
            "{line}\n{}\n",
            line.replace("\"gpu_mhz\":null", "\"gpu_mhz\":null,\"gpu\":1")
        ),
        format!("{line}\n{}\n", line.replace("\"render_us\":1200,", "")),
        format!("{line}\n{{\"output\": 0}}\n"),
        format!("{line}\n{}\n", line.replace("\"cpu_us\"", "\"cpu\"")),
        format!("{line}\n{}\n", line.replace('}', ",\"layers\":[]}")),
    ] {
        let error = frame_record::read(&wrong).expect_err("refused");
        assert_eq!(
            error.to_string(),
            "line 2 of the frame records is no record",
            "{wrong}"
        );
    }
    assert_eq!(frame_record::read("\n  \n").expect("nothing"), []);
    // The compositor's diagnosis, said beside the records at the same
    // priority, is no record and none is read of it.
    let diagnosed = format!(
        "{line}\na frame of eDP-1 drawn in 812 us: 4 pixel(s) damaged, 4 drawn, 2 element(s)\n\
         {} ended its connection\n",
        "a client"
    );
    assert_eq!(
        frame_record::read(&diagnosed).expect("the record read"),
        [record(1, 1, 5)]
    );
}

#[test]
fn records_wrapping_the_counter_are_compared_in_its_order() {
    let output = frames::Output {
        crtc: Some(0),
        primary: Some(1),
        vblanks: Vec::new(),
        flips: [u32::MAX, 0, 1]
            .into_iter()
            .map(|sequence| frames::Flip {
                sequence,
                delivered_ns: 0,
                committed_ns: Some(0),
                new_frame: true,
                frame_submitted_ns: Some(0),
            })
            .collect(),
        unreturned: 0,
    };
    let shown = |sequence| Record {
        presented: Some(Presented {
            sequence,
            time_us: 0,
            vsync: true,
            zero_copy: false,
        }),
        ..record(0, 0, 0)
    };
    assert_eq!(
        compositor::compared(&output, &[shown(1), shown(u32::MAX)]),
        [Disagreement::Unrecorded { sequence: 0 }]
    );
}

#[test]
fn times_at_the_edge_of_what_a_trace_holds_are_measured_without_overflow() {
    // The fuzzer's seed: blanks at the clock's start and at the latest
    // time a trace holds, each handled at the other end.
    let text = std::fs::read_to_string(format!(
        "{}/../../fuzz/corpus/read_frame_trace/latest-times.trace",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("the seed");
    let trace = trace::read(&text).expect("the trace reads");
    let longest = Settings {
        duration_ns: i64::MAX,
        refresh_millihertz: Some(1),
        start: Start::Trigger,
    };
    let run = run::judged(&trace, &longest);
    assert!(
        matches!(&run.verdict, Verdict::Invalid(invalid) if matches!(invalid[..], [Invalidity::HandlersLate { .. }])),
        "{:?}",
        run.verdict
    );
    let batch = batch::judged(&[run], Policy::Gated, Some(i64::from(u32::MAX) * 1000));
    assert!(batch.is_infrastructure_failure());
    let motion = latency::measured(&trace, Input::Motion).expect("one output");
    assert_eq!(motion.samples_ns, [LATEST_NS - 3_000]);
    let key = latency::measured(&trace, Input::Key).expect("one output");
    assert_eq!(key.samples_ns, motion.samples_ns);
    let output = frames::output(&trace).expect("one output");
    let mut extreme = record(1, 1, 0);
    extreme.presented = Some(Presented {
        sequence: 2,
        time_us: i64::MIN,
        vsync: true,
        zero_copy: false,
    });
    assert_eq!(
        compositor::compared(&output, &[extreme]),
        [Disagreement::Time {
            frame: 1,
            sequence: 2,
            said_us: i64::MIN,
            kernel_us: 0,
        }]
    );
}
