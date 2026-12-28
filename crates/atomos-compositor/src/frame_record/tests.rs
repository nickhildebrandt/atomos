// SPDX-License-Identifier: GPL-3.0-or-later

//! The frame record's tests: its counts, drops and causes, the periods
//! it says, and each frame's record while detail is asked for.

#![cfg(test)]

use atomos_display_scale::Scale;
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::{FRAME_RATE_FELL, FRAMES_PRESENTED};
use atomos_journal::{Journal, Priority};
use proptest::prelude::{prop_assert, proptest};

use super::detail::tests::{detail, drawn_of};
use super::{
    BOUND, Cause, Clocks, Detail, Evidence, FrameRecord, PERIOD_US, RECHECK_US, Record, Renderer,
    Settled, Shown, WINDOW_US, cause_of, counted, hertz, line,
};
use crate::desktop::WindowNumber;
use crate::frame_clock::{Target, interval_of};
use crate::logind::DeviceNumber;
use crate::session::Head;

/// When every test's record begins.
const T0: i64 = 10_000_000;

/// A 60 Hz refresh, in microseconds.
const I: i64 = 16_667;

/// The clock's estimate of an update every test's change is given.
const ESTIMATE: i64 = 3_000;

/// A monitor `name`, numbered `serial`, refreshing at `millihertz`.
fn head(name: &str, serial: u64, millihertz: u32) -> Head {
    Head {
        name: name.to_owned(),
        description: String::new(),
        make: String::new(),
        model: String::new(),
        size_millimetres: (0, 0),
        size: atomos_graphics::Size {
            width: 1920,
            height: 1080,
        },
        refresh_millihertz: millihertz,
        vblank_duration_us: 0,
        scale: Scale::ONE,
        serial,
        crtc: 0,
        device: None,
    }
}

/// A record of one 60 Hz monitor, `eDP-1`, drawn by `renderer`.
fn record(renderer: Renderer) -> FrameRecord {
    FrameRecord::new(&[head("eDP-1", 1, 60_000)], renderer, None, T0)
}

/// One frame of the first output, drawn from `started_us` -- the
/// processor's part `processor_us`, the GPU's after it `gpu_us` -- and
/// shown at `at_us`; `failed` where the GPU failed it.
fn show(
    record: &mut FrameRecord,
    started_us: i64,
    processor_us: i64,
    gpu_us: i64,
    at_us: i64,
    failed: bool,
) {
    let mut drawn = record.drawn(0, started_us, started_us + processor_us, None);
    drawn.failed = failed;
    record.presented(
        0,
        &Shown {
            drawn,
            at_us,
            finished_us: started_us + processor_us + gpu_us,
            sequence: None,
            zero_copy: false,
        },
        at_us,
    );
}

/// Frames at every blank from `from_us` for `count` refreshes, each
/// showing a change a millisecond after the blank before, committed by
/// `window` where one gives it: a monitor that keeps up with a window
/// drawing at its refresh. Returns the last blank.
fn steady(record: &mut FrameRecord, from_us: i64, count: i64, window: Option<WindowNumber>) -> i64 {
    let mut at = from_us;
    for _ in 0..count {
        at += I;
        let changed = at - I + 1_000;
        if let Some(window) = window {
            record.committed(0, changed, window);
        }
        record.changed(0, changed, ESTIMATE);
        show(record, at - 5_000, 1_000, 2_000, at, false);
    }
    at
}

/// How the frames of [`slow`] are drawn: begun `late_us` after the frame
/// before was shown, the processor's part `processor_us` and the GPU's
/// `gpu_us`; the first failed where `failed`.
#[derive(Clone, Copy)]
struct Drawing {
    late_us: i64,
    processor_us: i64,
    gpu_us: i64,
    failed: bool,
}

/// Frames over a refresh on the GPU.
const GPU_SLOW: Drawing = Drawing {
    late_us: 0,
    processor_us: 2_000,
    gpu_us: 6 * I - 3_000,
    failed: false,
};

/// Frames of an animation that the compositor shows every six
/// refreshes from `from_us` for `seconds`, drawn as `drawing` says: each
/// shown frame asks for the next as it is drawn. Returns the last blank.
fn slow(record: &mut FrameRecord, from_us: i64, seconds: i64, drawing: Drawing) -> i64 {
    slow_on(record, 0, from_us, seconds, drawing)
}

/// [`slow`] on the output at `index`.
fn slow_on(
    record: &mut FrameRecord,
    index: usize,
    from_us: i64,
    seconds: i64,
    drawing: Drawing,
) -> i64 {
    let Drawing {
        late_us,
        processor_us,
        gpu_us,
        failed,
    } = drawing;
    let mut at = from_us;
    for frame in 0..seconds * 10 {
        record.changed(index, at, ESTIMATE);
        let started = at + late_us;
        let mut drawn = record.drawn(index, started, started + processor_us, None);
        drawn.failed = failed && frame == 0;
        // The animation asks for its next frame as this one is drawn.
        record.changed(index, started, ESTIMATE);
        at += 6 * I;
        record.presented(
            index,
            &Shown {
                drawn,
                at_us: at,
                finished_us: started + processor_us + gpu_us,
                sequence: None,
                zero_copy: false,
            },
            at,
        );
    }
    at
}

/// `count` frames of `window`, one every 50 ms after `from_us`, each
/// shown at its first chance and after the frame shown before: a game
/// at 20 frames a second. Returns the blank the last was shown at.
fn at_twenty_hertz(
    record: &mut FrameRecord,
    from_us: i64,
    count: i64,
    window: WindowNumber,
) -> i64 {
    let mut commit = from_us;
    let mut last = from_us;
    for _ in 0..count {
        commit += 50_000;
        record.committed(0, commit, window);
        record.changed(0, commit, ESTIMATE);
        let shown = (commit + ESTIMATE + I - 1 - T0) / I * I + T0;
        let shown = shown.max(last + I);
        show(record, commit + 500, 1_000, 1_000, shown, false);
        last = shown;
    }
    last
}

/// Judges by the record's own deadlines until `until_us`, as the loop
/// does where nothing is shown.
fn wait_until(record: &mut FrameRecord, until_us: i64) {
    while let Some(at) = record.deadline().filter(|at| *at <= until_us) {
        record.advance(at);
    }
}

/// The time of drops a period said.
fn dropped_us(period: &Record) -> i64 {
    period
        .field("ATOMOS_DROPPED_US")
        .and_then(|value| value.parse().ok())
        .unwrap_or(-1)
}

/// The records said, a window numbered 7 being `org.example.Game`'s.
fn said(record: &mut FrameRecord) -> Vec<Record> {
    record.take_records(|number| {
        (number == WindowNumber(7)).then(|| String::from("org.example.Game"))
    })
}

/// The causes of the `frame-rate-fell` records among `records`.
fn fell(records: &[Record]) -> Vec<String> {
    records
        .iter()
        .filter(|record| record.message == &FRAME_RATE_FELL)
        .map(|record| record.field("ATOMOS_CAUSE").unwrap_or("none").to_owned())
        .collect()
}

/// The `frames-presented` records among `records`.
fn periods(records: &[Record]) -> Vec<&Record> {
    records
        .iter()
        .filter(|record| record.message == &FRAMES_PRESENTED)
        .collect()
}

#[test]
fn the_cause_is_the_first_row_of_the_table_that_holds() {
    let waited = Evidence {
        content_waited: true,
        ..Evidence::default()
    };
    let rows = [
        (Evidence::default(), Cause::Client),
        (
            Evidence {
                failed: true,
                mode_changed: true,
                ..Evidence::default()
            },
            Cause::Client,
        ),
        (
            Evidence {
                failed: true,
                mode_changed: true,
                software: true,
                over_gpu_us: 1,
                ..waited
            },
            Cause::GpuReset,
        ),
        (
            Evidence {
                mode_changed: true,
                software: true,
                over_gpu_us: 1,
                ..waited
            },
            Cause::ModeChange,
        ),
        (
            Evidence {
                software: true,
                over_processor_us: 9,
                ..waited
            },
            Cause::SoftwareRendering,
        ),
        (
            Evidence {
                over_gpu_us: 5,
                over_processor_us: 5,
                ..waited
            },
            Cause::GpuDrawing,
        ),
        (
            Evidence {
                over_gpu_us: 4,
                over_processor_us: 5,
                ..waited
            },
            Cause::ProcessorDrawing,
        ),
        (
            Evidence {
                over_processor_us: 1,
                ..waited
            },
            Cause::ProcessorDrawing,
        ),
        (
            Evidence {
                late_starts: 2,
                late_screens: 2,
                ..waited
            },
            Cause::LateStart,
        ),
        (
            Evidence {
                late_starts: 1,
                late_screens: 2,
                ..waited
            },
            Cause::Display,
        ),
        (waited, Cause::Display),
    ];
    for (evidence, cause) in rows {
        assert_eq!(cause_of(&evidence), cause, "{evidence:?}");
    }
}

#[test]
fn each_cause_has_a_word_of_its_own_in_the_table_s_order() {
    let words: Vec<&str> = Cause::ALL.iter().map(|cause| cause.word()).collect();
    assert_eq!(
        words,
        [
            "gpu-reset",
            "mode-change",
            "software-rendering",
            "thermal-or-power",
            "gpu-drawing",
            "processor-drawing",
            "late-start",
            "display",
            "client"
        ]
    );
    for (at, cause) in Cause::ALL.iter().enumerate() {
        assert_eq!(cause.index(), at);
    }
}

/// Verifies: REQ-COMPOSITOR-27. Technique: state-transition over two
/// periods' ends and the end. Oracle: specification -- the record's text
/// and fields.
///
/// Roadmap M7.75 as the coordinator ruled it on 2026-12-31: ten minutes
/// that dropped no frame and missed no refresh say nothing; their counts go
/// on and are said at the session's end.
#[test]
fn a_monitor_that_keeps_up_misses_nothing_and_says_its_frames_at_the_end_not_every_ten_minutes() {
    let mut record = record(Renderer::Gpu);
    assert_eq!(record.deadline(), Some(T0 + PERIOD_US));
    steady(&mut record, T0, 180, None);
    assert_eq!(said(&mut record), [], "no drop");
    record.advance(T0 + PERIOD_US);
    assert_eq!(
        said(&mut record),
        [],
        "ten minutes with no drop say nothing"
    );
    assert_eq!(record.deadline(), Some(T0 + 2 * PERIOD_US));
    record.advance(T0 + 2 * PERIOD_US);
    assert_eq!(said(&mut record), [], "nor twenty");
    record.finish(T0 + 2 * PERIOD_US);
    let records = said(&mut record);
    assert_eq!(records.len(), 1);
    let period = &records[0];
    assert_eq!(period.priority, Priority::Info);
    assert_eq!(period.message, &FRAMES_PRESENTED);
    let fields: Vec<(&str, &str)> = period
        .fields
        .iter()
        .map(|(name, value)| (name.word(), value.as_str()))
        .collect();
    // Drawn in 3 ms, in the bucket whose edge is 3,008 us; shown 15,667
    // us after the change, in the one whose edge is 15,872 us.
    assert_eq!(
        fields,
        [
            ("ATOMOS_OUTPUT", "eDP-1"),
            ("ATOMOS_PERIOD_US", "1200000000"),
            ("ATOMOS_FRAMES_PRESENTED", "180"),
            ("ATOMOS_FRAMES_MISSED", "0"),
            ("ATOMOS_DRAW_P50_US", "3008"),
            ("ATOMOS_DRAW_P99_US", "3008"),
            ("ATOMOS_PRESENT_P50_US", "15872"),
            ("ATOMOS_PRESENT_P99_US", "15872"),
            ("ATOMOS_RENDERER", "gpu"),
            ("ATOMOS_REFRESH_MILLIHERTZ", "60000"),
            ("ATOMOS_VARIABLE_REFRESH", "off"),
            ("ATOMOS_DROPS", "0"),
            ("ATOMOS_DROPS_GPU_RESET", "0"),
            ("ATOMOS_DROPS_MODE_CHANGE", "0"),
            ("ATOMOS_DROPS_SOFTWARE_RENDERING", "0"),
            ("ATOMOS_DROPS_THERMAL_OR_POWER", "0"),
            ("ATOMOS_DROPS_GPU_DRAWING", "0"),
            ("ATOMOS_DROPS_PROCESSOR_DRAWING", "0"),
            ("ATOMOS_DROPS_LATE_START", "0"),
            ("ATOMOS_DROPS_DISPLAY", "0"),
            ("ATOMOS_DROPS_CLIENT", "0"),
            ("ATOMOS_DROPPED_US", "0"),
        ]
    );
    assert_eq!(
        period.text,
        "eDP-1 in 1200 s: 180 frames presented, 0 refreshes missed at 60.00 Hz, fixed; \
         drawing p50 3.01 ms, p99 3.01 ms; from a change to the screen p50 15.88 ms, \
         p99 15.88 ms; drawn on the GPU; no drop"
    );
    // The counts said are not said again.
    record.finish(T0 + 2 * PERIOD_US + 1);
    let again = said(&mut record);
    assert_eq!(again[0].field("ATOMOS_FRAMES_PRESENTED"), Some("0"));
}

/// Verifies: REQ-COMPOSITOR-27. Technique: state-transition. Oracle:
/// specification -- the records said at each period's end.
///
/// Roadmap M7.75 as the coordinator ruled it on 2026-12-31: ten minutes
/// that dropped a frame are said once, as they end, and the quiet ten
/// minutes after them say nothing.
#[test]
fn ten_minutes_that_dropped_a_frame_are_said_once_as_they_end_and_quiet_ones_after_them_not() {
    let mut record = record(Renderer::Gpu);
    let at = steady(&mut record, T0, 120, None);
    let at = slow(&mut record, at, 3, GPU_SLOW);
    steady(&mut record, at, 180, None);
    assert_eq!(fell(&said(&mut record)), ["gpu-drawing"]);
    record.advance(T0 + PERIOD_US);
    let records = said(&mut record);
    let period = periods(&records);
    assert_eq!(period.len(), 1, "said as its ten minutes end");
    assert_eq!(period[0].field("ATOMOS_DROPS_GPU_DRAWING"), Some("1"));
    assert_eq!(period[0].field("ATOMOS_PERIOD_US"), Some("600000000"));
    record.advance(T0 + 2 * PERIOD_US);
    assert_eq!(said(&mut record), [], "the quiet ten minutes after it");
    // A refresh missed is as worth saying as a drop.
    let mut record = self::record(Renderer::Gpu);
    record.outputs[0].period.missed = 1;
    record.advance(T0 + PERIOD_US);
    assert_eq!(periods(&said(&mut record)).len(), 1, "a missed refresh");
}

/// Verifies: REQ-COMPOSITOR-27. Technique: state-transition. Oracle:
/// specification -- the records said.
///
/// Roadmap M7.75 as the coordinator ruled it on 2026-12-31: the counts
/// kept are said before the machine sleeps and when an output goes.
#[test]
fn the_counts_kept_are_said_before_a_sleep_and_when_their_output_goes() {
    let mut record = FrameRecord::new(
        &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
        Renderer::Gpu,
        None,
        T0,
    );
    steady(&mut record, T0, 60, None);
    record.advance(T0 + PERIOD_US);
    assert_eq!(said(&mut record), []);
    record.set_outputs(&[head("eDP-1", 1, 60_000)], T0 + PERIOD_US + 1);
    let gone = said(&mut record);
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].field("ATOMOS_OUTPUT"), Some("DP-1"));
    // Before a sleep (session::Session's PrepareForSleep): the end's.
    record.finish(T0 + PERIOD_US + 2);
    let kept = said(&mut record);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].field("ATOMOS_OUTPUT"), Some("eDP-1"));
    assert_eq!(kept[0].field("ATOMOS_FRAMES_PRESENTED"), Some("60"));
}

#[test]
fn a_still_monitor_says_its_period_with_no_frame() {
    let mut record = record(Renderer::Software);
    // A loop that slept past two periods says nothing that held no drop,
    // and the next ends after now; the end says it.
    record.advance(T0 + 2 * PERIOD_US + 5);
    assert_eq!(said(&mut record), []);
    record.finish(T0 + 2 * PERIOD_US + 5);
    let records = said(&mut record);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].field("ATOMOS_FRAMES_PRESENTED"), Some("0"));
    assert_eq!(records[0].field("ATOMOS_DRAW_P50_US"), None);
    assert_eq!(records[0].field("ATOMOS_RENDERER"), Some("software"));
    assert!(
        records[0].text.contains(
            "0 frames presented, 0 refreshes missed at 60.00 Hz, fixed; drawing p50 none, \
             p99 none; from a change to the screen p50 none, p99 none; drawn on the \
             processor; no drop"
        ),
        "{}",
        records[0].text
    );
    assert_eq!(record.deadline(), Some(T0 + 3 * PERIOD_US));
}

#[test]
fn what_waits_for_a_slow_gpu_is_a_drop_said_once_with_its_cause_until_the_rate_is_back() {
    let mut record = record(Renderer::Gpu);
    let at = steady(&mut record, T0, 120, None);
    let at = slow(&mut record, at, 3, GPU_SLOW);
    let records = said(&mut record);
    assert_eq!(fell(&records), ["gpu-drawing"]);
    let drop = &records[0];
    assert_eq!(drop.priority, Priority::Notice);
    let presented: u64 = drop
        .field("ATOMOS_FRAMES_PRESENTED")
        .and_then(|value| value.parse().ok())
        .unwrap_or(u64::MAX);
    let wanted: u64 = drop
        .field("ATOMOS_FRAMES_WANTED")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    assert!(presented < 30 && wanted >= 30, "{presented} of {wanted}");
    assert_eq!(drop.field("ATOMOS_APP_ID"), None);
    assert!(
        drop.text.starts_with(&format!(
            "eDP-1 showed {presented} new frames in a second at 60.00 Hz, where something \
             waited at {wanted} refreshes: the compositor's frames took longer than their \
             chance allowed, mostly on the GPU"
        )),
        "{}",
        drop.text
    );
    // Back at the refresh, the episode ends within a second, and the
    // period counts it and its time.
    steady(&mut record, at, 120, None);
    assert_eq!(said(&mut record), [], "said once");
    record.finish(at + 2 * WINDOW_US);
    let records = said(&mut record);
    let period = periods(&records);
    assert_eq!(period.len(), 1);
    assert_eq!(period[0].field("ATOMOS_DROPS"), Some("1"));
    assert_eq!(period[0].field("ATOMOS_DROPS_GPU_DRAWING"), Some("1"));
    let dropped: i64 = period[0]
        .field("ATOMOS_DROPPED_US")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    assert!(
        (2 * WINDOW_US..=4 * WINDOW_US).contains(&dropped),
        "{dropped} us"
    );
    let missed: u64 = period[0]
        .field("ATOMOS_FRAMES_MISSED")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    // Each of the thirty slow frames missed five blanks.
    assert_eq!(missed, 150);
    assert!(period[0].text.ends_with(&format!(
        "1 drop (1 gpu-drawing), {} ms in all",
        dropped / 1000
    )));
}

#[test]
fn each_cause_is_found_by_what_the_slow_second_held() {
    let drawing = |late_us, processor_us, gpu_us, failed| Drawing {
        late_us,
        processor_us,
        gpu_us,
        failed,
    };
    // The processor's drawing; the same in software; the GPU's failure,
    // which its driver's reset or cancelled work both are; frames begun
    // five refreshes late, drawn in time; frames drawn in time and
    // shown late. Each said as a person reads it.
    for (renderer, drawn, cause, why) in [
        (
            Renderer::Gpu,
            drawing(0, 6 * I - 3_000, 0, false),
            "processor-drawing",
            "the compositor's frames took longer than their chance allowed, mostly on the \
             processor",
        ),
        (
            Renderer::Software,
            drawing(0, 6 * I - 3_000, 0, false),
            "software-rendering",
            "the processor draws the frames, for want of a graphics unit",
        ),
        (
            Renderer::Gpu,
            drawing(0, 2_000, 6 * I - 3_000, true),
            "gpu-reset",
            "the GPU failed a frame: its driver reset the GPU or cancelled the work",
        ),
        (
            Renderer::Gpu,
            drawing(5 * I, 1_000, 1_000, false),
            "late-start",
            "the compositor began its frames too late: its loop was busy elsewhere or not \
             given the processor",
        ),
        (
            Renderer::Gpu,
            drawing(0, 1_000, 1_000, false),
            "display",
            "frames drawn in time reached the screen late",
        ),
    ] {
        let mut record = record(renderer);
        let at = steady(&mut record, T0, 120, None);
        slow(&mut record, at, 3, drawn);
        let records = said(&mut record);
        assert_eq!(fell(&records), [cause]);
        assert!(
            records[0].text.ends_with(&format!("refreshes: {why}")),
            "{}",
            records[0].text
        );
    }
}

#[test]
fn a_mode_set_anew_is_the_cause_of_the_second_it_fell_in() {
    let mut record = record(Renderer::Gpu);
    let at = steady(&mut record, T0, 120, None);
    // The same connector, set anew.
    record.set_outputs(&[head("eDP-1", 2, 60_000)], at);
    slow(&mut record, at, 3, GPU_SLOW);
    assert_eq!(fell(&said(&mut record)), ["mode-change"]);
    // A refresh changed is a mode set anew too.
    let mut record = self::record(Renderer::Gpu);
    let at = steady(&mut record, T0, 120, None);
    record.set_outputs(&[head("eDP-1", 1, 59_940)], at);
    slow(&mut record, at, 3, GPU_SLOW);
    let records = said(&mut record);
    assert_eq!(fell(&records), ["mode-change"]);
    assert_eq!(records[0].field("ATOMOS_REFRESH_MILLIHERTZ"), Some("59940"));
}

#[test]
fn a_frame_that_never_reaches_the_screen_is_found_by_the_record_s_own_deadline() {
    let mut record = record(Renderer::Gpu);
    let at = steady(&mut record, T0, 120, None);
    // Two frames drawn, the first shown, the second never: the GPU
    // hangs on it.
    record.changed(0, at + 1_000, ESTIMATE);
    let first = record.drawn(0, at + 2_000, at + 3_000, None);
    let _second = record.drawn(0, at + 3_000, at + 4_000, None);
    record.presented(
        0,
        &Shown {
            drawn: first,
            at_us: at + I,
            finished_us: at + 3_000,
            sequence: None,
            zero_copy: false,
        },
        at + I,
    );
    let mut found = Vec::new();
    let mut checks = 0;
    while found.is_empty() {
        let due = record.deadline().unwrap_or(i64::MAX);
        assert!(due < T0 + PERIOD_US, "a check is due");
        record.advance(due);
        found = fell(&said(&mut record));
        checks += 1;
    }
    assert_eq!(found, ["gpu-drawing"]);
    // Found within a second and a half of the hang, by a few checks.
    assert!(checks <= 4, "{checks} checks");
    // While it lasts, it is judged every quarter second.
    let due = record.deadline().unwrap_or(0);
    record.advance(due);
    assert_eq!(record.deadline(), Some(due + RECHECK_US));
    assert_eq!(said(&mut record), [], "said once");
}

#[test]
fn a_window_whose_rate_fell_is_named_by_its_application() {
    let mut record = record(Renderer::Gpu);
    let window = WindowNumber(7);
    let at = steady(&mut record, T0, 120, Some(window));
    // The game gives a frame every 50 ms now, each shown at its first
    // chance.
    at_twenty_hertz(&mut record, at, 40, window);
    let records = said(&mut record);
    assert_eq!(fell(&records), ["client"]);
    assert_eq!(records[0].field("ATOMOS_APP_ID"), Some("org.example.Game"));
    // Said as personal detail, the one personal field; its output, said
    // beside it, technical.
    let mut recording = atomos_journal::Recording::default();
    records[0].say(&mut recording);
    let kept = &recording.entries[0];
    assert_eq!(kept.personal, ["ATOMOS_APP_ID"], "{kept:?}");
    assert!(
        kept.fields.iter().any(|(name, _)| name == "ATOMOS_OUTPUT"),
        "{kept:?}"
    );
    assert!(
        records[0].text.contains(
            "a window gave its frames slower while the compositor kept up: the window of \
             the application ATOMOS_APP_ID names, after "
        ) && records[0].text.ends_with(" frames the second before")
            && !records[0].text.contains("org.example.Game"),
        "{}",
        records[0].text
    );
    // A window gone, or without an id, is said as such.
    let mut record = self::record(Renderer::Gpu);
    let other = WindowNumber(8);
    let at = steady(&mut record, T0, 120, Some(other));
    at_twenty_hertz(&mut record, at, 40, other);
    let records = said(&mut record);
    assert_eq!(fell(&records), ["client"]);
    assert_eq!(records[0].field("ATOMOS_APP_ID"), None);
    assert!(
        records[0]
            .text
            .contains("a window without an application's id")
    );
}

#[test]
fn a_window_whose_rate_stays_fallen_is_one_drop_for_as_long_as_it_lasts() {
    // The game falls from the refresh to 20 frames a second for twenty
    // seconds and comes back: one drop, its time the twenty seconds.
    let mut record = record(Renderer::Gpu);
    let window = WindowNumber(7);
    let at = steady(&mut record, T0, 120, Some(window));
    let fallen = at_twenty_hertz(&mut record, at, 400, window);
    steady(&mut record, fallen, 180, Some(window));
    record.advance(T0 + PERIOD_US);
    let records = said(&mut record);
    assert_eq!(fell(&records), ["client"]);
    let period = periods(&records);
    assert_eq!(period.len(), 1);
    assert_eq!(period[0].field("ATOMOS_DROPS_CLIENT"), Some("1"));
    let dropped = dropped_us(period[0]);
    assert!(
        (fallen - at - WINDOW_US..=fallen - at + WINDOW_US).contains(&dropped),
        "{dropped} us of {} us fallen",
        fallen - at
    );
    // One that stops while its rate is fallen leaves a still picture:
    // the drop ends a second after it stopped.
    let mut record = self::record(Renderer::Gpu);
    let at = steady(&mut record, T0, 120, Some(window));
    let stopped = at_twenty_hertz(&mut record, at, 200, window);
    wait_until(&mut record, stopped + 5 * WINDOW_US);
    assert_eq!(record.deadline(), Some(T0 + PERIOD_US), "the drop ended");
    record.advance(T0 + PERIOD_US);
    let records = said(&mut record);
    assert_eq!(fell(&records), ["client"]);
    let dropped = dropped_us(periods(&records)[0]);
    assert!(
        (stopped - at - WINDOW_US..=stopped - at + 2 * WINDOW_US).contains(&dropped),
        "{dropped} us of {} us fallen",
        stopped - at
    );
}

#[test]
fn content_of_a_slow_rate_of_its_own_and_a_window_that_stops_are_no_drop() {
    // A film at 24 frames a second from its start, shown at each frame's
    // first chance; a cursor blinking twice a second; a window that
    // drew at the refresh and stopped.
    let film = WindowNumber(3);
    let mut record = record(Renderer::Gpu);
    let mut commit = T0;
    for _ in 0..24 * 4 {
        commit += 41_667;
        record.committed(0, commit, film);
        record.changed(0, commit, ESTIMATE);
        let shown = (commit + ESTIMATE + I - 1 - T0) / I * I + T0;
        show(&mut record, commit + 500, 1_000, 1_000, shown, false);
    }
    for blink in 1..=8 {
        let at = commit + blink * 500_000;
        record.committed(0, at, film);
        record.changed(0, at, ESTIMATE);
        let shown = (at + ESTIMATE + I - 1 - T0) / I * I + T0;
        show(&mut record, at + 500, 1_000, 1_000, shown, false);
    }
    let at = steady(&mut record, commit + 5 * WINDOW_US, 120, Some(film));
    record.advance(at + 3 * WINDOW_US);
    assert_eq!(fell(&said(&mut record)), Vec::<String>::new());
    assert_eq!(record.deadline(), Some(T0 + PERIOD_US), "nothing waits");
}

#[test]
fn nothing_is_judged_while_the_session_is_away_or_its_monitors_off() {
    let mut record = record(Renderer::Gpu);
    let at = steady(&mut record, T0, 120, None);
    record.set_active(false, at);
    record.set_active(false, at);
    slow(&mut record, at, 3, GPU_SLOW);
    record.changed(0, at, ESTIMATE);
    assert_eq!(record.deadline(), Some(T0 + PERIOD_US));
    assert_eq!(said(&mut record), []);
    // In front again, it is judged after a second watched; a drop that
    // goes on as the session leaves ends with its time counted.
    let at = at + 4 * WINDOW_US;
    record.set_active(true, at);
    let after = slow(&mut record, at, 2, GPU_SLOW);
    assert_eq!(fell(&said(&mut record)), ["gpu-drawing"]);
    record.set_active(false, after);
    record.finish(after);
    let records = said(&mut record);
    let dropped: i64 = records[0]
        .field("ATOMOS_DROPPED_US")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    // From a second before the drop was found, at a frame's blank.
    assert!(
        (2 * WINDOW_US..=2 * WINDOW_US + 6 * I).contains(&dropped),
        "{dropped} us"
    );
}

#[test]
fn a_monitor_gone_says_its_frames_and_one_plugged_is_watched_from_then() {
    let mut record = FrameRecord::new(
        &[head("eDP-1", 1, 60_000), head("DP-1", 2, 144_000)],
        Renderer::Gpu,
        None,
        T0,
    );
    steady(&mut record, T0, 30, None);
    let at = T0 + WINDOW_US;
    record.set_outputs(&[head("HDMI-A-1", 3, 0), head("eDP-1", 1, 60_000)], at);
    let records = said(&mut record);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].field("ATOMOS_OUTPUT"), Some("DP-1"));
    assert_eq!(
        records[0].field("ATOMOS_REFRESH_MILLIHERTZ"),
        Some("144000")
    );
    assert_eq!(records[0].field("ATOMOS_PERIOD_US"), Some("1000000"));
    // eDP-1 kept its frames, now second; HDMI-A-1 says no refresh and
    // counts at the frame clock's 60 Hz.
    record.finish(at);
    let records = said(&mut record);
    let outputs: Vec<(Option<&str>, Option<&str>, Option<&str>)> = records
        .iter()
        .map(|record| {
            (
                record.field("ATOMOS_OUTPUT"),
                record.field("ATOMOS_FRAMES_PRESENTED"),
                record.field("ATOMOS_REFRESH_MILLIHERTZ"),
            )
        })
        .collect();
    assert_eq!(
        outputs,
        [
            (Some("HDMI-A-1"), Some("0"), Some("60000")),
            (Some("eDP-1"), Some("30"), Some("60000")),
        ]
    );
    // An output the record does not have is no output of its.
    record.changed(5, at, ESTIMATE);
    record.unchanged(5, None);
    record.committed(5, at, WindowNumber(1));
    let drawn = record.drawn(5, at, at + 1, None);
    assert_eq!(drawn.carried.changed_us, at);
    record.presented(
        5,
        &Shown {
            drawn,
            at_us: at + I,
            finished_us: at + 1,
            sequence: None,
            zero_copy: false,
        },
        at + I,
    );
    assert_eq!(said(&mut record), []);
}

#[test]
fn a_window_destroyed_leaves_every_span_at_once_and_what_it_was_counted_in_stays() {
    // Partition: the record's commits by output and by window -- a game
    // and a film drawing on eDP-1, the game on DP-1 too --, let go of as
    // an output goes and as each window is destroyed. Oracle: the
    // coordinator's ruling of 2026-12-26 -- what is kept of a window
    // lives as long as the window, with no later commit to help it; a
    // frame shown and a drop said stay counted.
    let mut record = FrameRecord::new(
        &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
        Renderer::Gpu,
        None,
        T0,
    );
    let (film, game) = (WindowNumber(3), WindowNumber(7));
    let at = steady(&mut record, T0, 120, Some(game));
    let fallen = at_twenty_hertz(&mut record, at, 40, game);
    record.committed(0, fallen, film);
    record.committed(1, fallen, game);
    assert_eq!(record.windows_held(), [film, game]);
    assert_eq!(fell(&said(&mut record)), ["client"]);
    let frames = record.outputs[0].frames.clone();
    assert!(!frames.is_empty());
    // DP-1 goes, and what it held of the game with it: eDP-1 alone holds
    // the game's commits now.
    record.set_outputs(&[head("eDP-1", 1, 60_000)], fallen);
    assert_eq!(said(&mut record).len(), 1, "DP-1's period");
    assert_eq!(record.outputs.len(), 1);
    assert_eq!(record.windows_held(), [film, game]);
    record.destroyed(game);
    assert_eq!(record.windows_held(), [film]);
    // The last window destroyed, at the same instant: nothing is held,
    // though no commit came after it and no deadline passed.
    record.destroyed(film);
    assert_eq!(record.windows_held(), []);
    assert_eq!(record.outputs[0].spans.capacity(), 0, "no room held");
    // A window the record never held is destroyed: nothing changes.
    record.destroyed(WindowNumber(9));
    assert_eq!(record.windows_held(), []);
    // What their commits were counted in stays: the frames shown, the
    // drop and its episode, the period's frames.
    assert_eq!(record.outputs[0].frames, frames);
    assert!(record.outputs[0].episode_us.is_some());
    record.finish(fallen);
    let records = said(&mut record);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].field("ATOMOS_FRAMES_PRESENTED"), Some("160"));
    assert_eq!(records[0].field("ATOMOS_DROPS_CLIENT"), Some("1"));
}

#[test]
fn what_an_unchanged_frame_found_waits_no_more() {
    let mut record = record(Renderer::Gpu);
    record.changed(0, T0 + 1, ESTIMATE);
    assert!(record.deadline() < Some(T0 + PERIOD_US));
    record.unchanged(0, None);
    let drawn = record.drawn(0, T0 + 50, T0 + 60, None);
    assert_eq!(drawn.carried.changed_us, T0 + 50, "nothing waited");
    assert_eq!(drawn.carried.budget_us, 0);
}

#[test]
fn a_record_is_said_as_its_catalogue_s_entry_with_its_fields() {
    /// A journal that keeps each entry as journald's protocol takes it.
    #[derive(Default)]
    struct Kept(Vec<String>);
    impl Journal for Kept {
        fn record(&mut self, entry: &Entry<'_>) {
            self.0
                .push(String::from_utf8_lossy(&entry.native("atomos-compositor")).into_owned());
        }
    }
    let mut record = record(Renderer::Gpu);
    record.finish(T0 + 1_000_000);
    let mut kept = Kept::default();
    for said in said(&mut record) {
        said.say(&mut kept);
    }
    assert_eq!(kept.0.len(), 1);
    let entry = &kept.0[0];
    assert!(entry.starts_with("SYSLOG_IDENTIFIER=atomos-compositor\nPRIORITY=6\n"));
    assert!(entry.contains(&format!(
        "MESSAGE_ID={}\n",
        atomos_journal::message::id(&FRAMES_PRESENTED)
    )));
    assert!(entry.contains("\nATOMOS_OUTPUT=eDP-1\nATOMOS_PERIOD_US=1000000\n"));
    assert!(entry.ends_with("no drop\n"), "{entry}");
}

#[test]
fn a_refresh_is_said_in_hertz_to_two_places() {
    assert_eq!(hertz(60_000), "60.00");
    assert_eq!(hertz(59_940), "59.94");
    assert_eq!(hertz(143_998), "143.99");
    assert_eq!(interval_of(60_000), I);
}

#[test]
fn a_count_of_one_is_said_with_its_noun_in_the_singular() {
    // QEMU's software drawing shows one new frame in a second.
    assert_eq!(counted(1, "new frame", "new frames"), "1 new frame");
    assert_eq!(counted(0, "frame", "frames"), "0 frames");
    assert_eq!(counted(75, "refresh", "refreshes"), "75 refreshes");
}

#[test]
fn a_window_stopping_beside_another_whose_rate_never_was_high_is_no_drop() {
    // A game at the refresh pauses while a progress bar beside it goes
    // on at ten frames a second: the game stopped, and the bar never
    // drew at half the refresh.
    let (game, bar) = (WindowNumber(7), WindowNumber(8));
    let mut record = record(Renderer::Gpu);
    let mut at = T0;
    for frame in 0..120 {
        at = steady(&mut record, at, 1, Some(game));
        if frame % 6 == 0 {
            record.committed(0, at - 2_000, bar);
        }
    }
    for _ in 0..20 {
        let commit = at + 100_000 - 2 * I;
        record.committed(0, commit, bar);
        record.changed(0, commit, ESTIMATE);
        at += 6 * I;
        show(&mut record, commit + 500, 1_000, 1_000, at, false);
    }
    assert_eq!(fell(&said(&mut record)), Vec::<String>::new());
    // Two windows at 20 frames a second each, one stopping: neither
    // drew at half the refresh by itself.
    let (one, other) = (WindowNumber(1), WindowNumber(2));
    let mut record = self::record(Renderer::Gpu);
    let mut at = T0;
    for step in 0..80 {
        let window = if step % 2 == 0 { one } else { other };
        let commit = at + I + 1_000;
        record.committed(0, commit, window);
        record.changed(0, commit, ESTIMATE);
        // 40 commits a second, each shown two blanks on.
        at += 2 * I;
        show(&mut record, commit + 500, 1_000, 1_000, at, false);
    }
    for _ in 0..40 {
        // 20 a second, each shown at its first chance.
        let commit = at + 2 * I + 1_000;
        record.committed(0, commit, one);
        record.changed(0, commit, ESTIMATE);
        at += 3 * I;
        show(&mut record, commit + 500, 1_000, 1_000, at, false);
    }
    assert_eq!(fell(&said(&mut record)), Vec::<String>::new());
}

#[test]
fn a_frame_drawn_before_the_session_left_the_front_is_not_counted_as_it_comes_back() {
    let mut record = record(Renderer::Gpu);
    let at = steady(&mut record, T0, 60, None);
    // A frame on its way as the session leaves, shown -- answered --
    // ten minutes later, as it comes back.
    record.changed(0, at + 1_000, ESTIMATE);
    let drawn = record.drawn(0, at + 2_000, at + 3_000, None);
    record.set_active(false, at + 4_000);
    let back = at + PERIOD_US / 2;
    record.set_active(true, back);
    record.presented(
        0,
        &Shown {
            drawn,
            at_us: back,
            finished_us: at + 3_000,
            sequence: None,
            zero_copy: false,
        },
        back,
    );
    assert_eq!(record.deadline(), Some(T0 + PERIOD_US), "nothing waits");
    record.finish(back + 1);
    let records = said(&mut record);
    assert_eq!(records[0].field("ATOMOS_FRAMES_PRESENTED"), Some("60"));
    assert_eq!(records[0].field("ATOMOS_FRAMES_MISSED"), Some("0"));
    assert_eq!(records[0].field("ATOMOS_PRESENT_P99_US"), Some("15872"));
}

#[test]
fn a_period_s_end_while_a_drop_recovers_moves_none_of_its_time() {
    // The same frames twice: once with a period ending while the rate,
    // fallen, recovers -- and falls again before a second of recovery
    // --, once with none ending. The time in drops is the same.
    let run = |record: &mut FrameRecord| {
        let at = steady(record, T0, 120, None);
        let at = slow(record, at, 3, GPU_SLOW);
        let at = steady(record, at, 36, None);
        assert!(record.outputs[0].recovering_us.is_some(), "recovering");
        record.advance(at);
        let at = slow(record, at, 1, GPU_SLOW);
        assert!(record.outputs[0].recovering_us.is_none(), "fallen again");
        let at = steady(record, at, 180, None);
        record.finish(at);
        said(record)
    };
    let dropped = |records: &[Record]| -> i64 {
        periods(records)
            .iter()
            .filter_map(|record| record.field("ATOMOS_DROPPED_US")?.parse::<i64>().ok())
            .sum()
    };
    let mut unbroken = record(Renderer::Gpu);
    let whole = run(&mut unbroken);
    assert_eq!(periods(&whole).len(), 1);
    let boundary = T0 + (120 + 30 * 6 + 36) * I;
    let mut broken = FrameRecord::new(
        &[head("eDP-1", 1, 60_000)],
        Renderer::Gpu,
        None,
        boundary - PERIOD_US,
    );
    let split = run(&mut broken);
    assert_eq!(periods(&split).len(), 2);
    assert!(dropped(&whole) > 3 * WINDOW_US, "{}", dropped(&whole));
    assert_eq!(dropped(&split), dropped(&whole));
    assert_eq!(fell(&split), ["gpu-drawing"], "one episode");
}

#[test]
fn the_renderer_is_the_gpu_unless_the_processor_draws() {
    assert_eq!(Renderer::of(false), Renderer::Gpu);
    assert_eq!(Renderer::of(true), Renderer::Software);
    assert_eq!(Renderer::Gpu.word(), "gpu");
}

/// A record of one 60 Hz monitor, each frame's record said, its
/// profiles' clocks read under `root`.
fn detailed(root: &std::path::Path) -> FrameRecord {
    let mut record = record(Renderer::Gpu);
    assert_eq!(record.set_detail(Some(Clocks::under(root))), None);
    record
}

/// Verifies: FL-15. Technique: state-transition. Oracle: specification.
///
/// Off, nothing of a frame is kept, and what was kept is said as
/// detail is switched off, once.
#[test]
fn nothing_is_kept_while_off_and_what_was_kept_is_said_when_switched_off() {
    let mut record = record(Renderer::Gpu);
    assert!(!record.is_detailed());
    record.unchanged(0, Some(detail(1)));
    assert_eq!(record.take_lines(true), None);
    let root = tempfile::tempdir().expect("a directory");
    assert_eq!(record.set_detail(Some(Clocks::under(root.path()))), None);
    assert!(record.is_detailed());
    record.unchanged(0, Some(detail(2)));
    assert_eq!(record.take_lines(false), None);
    assert_eq!(
        record.set_detail(None),
        Some(line(&detail(2), Settled::Unchanged, &[]))
    );
    assert!(!record.is_detailed());
    assert_eq!(record.set_detail(None), None);
    assert_eq!(record.set_detail(Some(Clocks::under(root.path()))), None);
    assert_eq!(record.take_lines(true), None);
}

/// Verifies: FL-15. Technique: decision-table -- shown at its blank,
/// half a refresh past it, aimed at none, shown without a flip's
/// blank. Oracle: specification -- late as the statistics count late.
///
/// Each frame is said with its presentation and whether it missed the
/// blank it was aimed at, in the order each was settled.
#[test]
fn each_frame_is_said_with_its_presentation_and_whether_it_missed_its_blank() {
    let root = tempfile::tempdir().expect("a directory");
    let mut record = detailed(root.path());
    record.unchanged(0, Some(detail(1)));
    let mut untargeted = detail(4);
    untargeted.target_us = None;
    let show = |record: &mut FrameRecord, detail: Detail, at_us, sequence| {
        record.presented(
            0,
            &Shown {
                drawn: drawn_of(detail),
                at_us,
                finished_us: at_us,
                sequence,
                zero_copy: false,
            },
            at_us,
        );
    };
    show(&mut record, detail(2), 50_001, Some(7));
    show(&mut record, detail(3), 66_668 + 8_333, Some(8));
    show(&mut record, untargeted, 100_002, Some(9));
    show(&mut record, detail(5), 116_669, None);
    let said = record.take_lines(true).expect("said");
    let shown = |detail: Detail, sequence, at_us, missed| {
        line(
            &detail,
            Settled::Shown {
                drawn: drawn_of(detail),
                sequence,
                at_us,
                zero_copy: false,
                missed,
            },
            &[],
        )
    };
    assert_eq!(
        said.lines().collect::<Vec<&str>>(),
        [
            line(&detail(1), Settled::Unchanged, &[]),
            shown(detail(2), 7, 50_001, false),
            shown(detail(3), 8, 66_668 + 8_333, true),
            shown(untargeted, 9, 100_002, false),
            line(&detail(5), Settled::Unreported(drawn_of(detail(5))), &[]),
        ]
    );
    assert_eq!(record.take_lines(true), None);
}

/// Verifies: FL-15, M22.721. Technique: state-transition -- moves gone
/// alone before a line, none, and one of a monitor the record does not
/// have; detail off. Oracle: decision 0289's amendment of 2026-12-28 and
/// decision 0225's field: each move committed alone after it was left to
/// a frame is said once, by its lead, in the next line of its monitor's
/// frames.
#[test]
fn the_moves_gone_alone_after_a_carry_are_said_in_their_monitor_s_next_line() {
    let mut off = record(Renderer::Gpu);
    off.pointer_alone(0, 1_400);
    let root = tempfile::tempdir().expect("a directory");
    assert_eq!(off.set_detail(Some(Clocks::under(root.path()))), None);
    off.unchanged(0, Some(detail(1)));
    assert_eq!(
        off.take_lines(true),
        Some(line(&detail(1), Settled::Unchanged, &[])),
        "a move while detail was off is in no line"
    );
    let mut record = detailed(root.path());
    record.pointer_alone(0, 1_210);
    record.pointer_alone(0, 1_650);
    record.pointer_alone(1, 900);
    record.unchanged(0, Some(detail(2)));
    record.unchanged(0, Some(detail(3)));
    let said = record.take_lines(true).expect("said");
    assert_eq!(
        said.lines().collect::<Vec<&str>>(),
        [
            line(&detail(2), Settled::Unchanged, &[1_210, 1_650]),
            line(&detail(3), Settled::Unchanged, &[]),
        ]
    );
}

/// Verifies: FL-15. Technique: boundary -- one record below the bound
/// and at it. Oracle: specification.
///
/// The frames settled are said once [`BOUND`] are kept, not before:
/// a frame whose presentation will never be reported among them; a
/// frame without detail is none.
#[test]
fn at_the_bound_a_frame_whose_presentation_will_never_be_reported_is_said() {
    let root = tempfile::tempdir().expect("a directory");
    let mut record = detailed(root.path());
    let count = u64::try_from(BOUND).expect("small");
    record.unreported(&drawn_of(detail(0)));
    let mut undetailed = drawn_of(detail(0));
    undetailed.detail = None;
    record.unreported(&undetailed);
    for count in 1..count - 1 {
        record.unchanged(0, Some(detail(count)));
    }
    assert_eq!(record.take_lines(false), None);
    record.unchanged(0, Some(detail(count - 1)));
    let said = record.take_lines(false).expect("said at the bound");
    assert_eq!(said.lines().count(), BOUND);
    assert!(said.starts_with(&line(
        &detail(0),
        Settled::Unreported(drawn_of(detail(0))),
        &[]
    )));
    assert_eq!(record.take_lines(false), None);
}

/// Verifies: FL-15. Technique: state-transition. Oracle: specification.
///
/// At the bound, the frames whose fate is known are said; a frame on
/// its way stays with its frame, outside the record's lines, and is
/// said once it is shown.
#[test]
fn at_the_bound_the_frames_whose_fate_is_known_are_said_and_those_on_their_way_kept() {
    let root = tempfile::tempdir().expect("a directory");
    let mut record = detailed(root.path());
    let count = u64::try_from(BOUND).expect("small");
    // Drawn before the record's outputs were watched from, so that its
    // presentation counts nothing but its line.
    let dispatched = detail(count);
    let on_its_way = record.drawn(
        0,
        dispatched.dispatch_us + 900,
        dispatched.dispatch_us + 2_100,
        Some(dispatched),
    );
    for count in 0..count {
        record.unchanged(0, Some(detail(count)));
    }
    let said = record.take_lines(false).expect("said at the bound");
    assert_eq!(said.lines().count(), BOUND);
    assert!(
        said.lines().all(|line| line.contains("\"submit_us\":null")),
        "{said}"
    );
    // Shown at the blank it was aimed at.
    let aimed = on_its_way.detail.expect("its detail");
    let at_us = aimed.target_us.expect("a target");
    let shown = Shown {
        drawn: on_its_way,
        at_us,
        finished_us: dispatched.dispatch_us + 2_100,
        sequence: Some(3),
        zero_copy: false,
    };
    record.presented(0, &shown, at_us);
    assert_eq!(record.take_lines(false), None);
    assert_eq!(
        record.take_lines(true),
        Some(line(
            &aimed,
            Settled::Shown {
                drawn: on_its_way,
                sequence: 3,
                at_us,
                zero_copy: false,
                missed: false,
            },
            &[]
        ))
    );
}

/// Verifies: FL-15. Technique: state-transition -- a monitor gone with
/// a frame on its way, and a frame of the same count of the monitor
/// set anew. Oracle: specification.
///
/// A frame whose monitor went is said unreported, and is never taken
/// for a later frame of its count: the record of each goes with its
/// own frame.
#[test]
fn a_frame_whose_monitor_went_is_never_taken_for_a_later_frame_of_its_count() {
    let root = tempfile::tempdir().expect("a directory");
    let mut record = detailed(root.path());
    let gone = drawn_of(detail(5));
    record.unreported(&gone);
    let later = drawn_of(detail(5));
    record.presented(
        0,
        &Shown {
            drawn: later,
            at_us: 100_002,
            finished_us: 95_000,
            sequence: Some(3),
            zero_copy: false,
        },
        100_002,
    );
    let said = record.take_lines(true).expect("said");
    assert_eq!(
        said.lines().collect::<Vec<&str>>(),
        [
            line(&detail(5), Settled::Unreported(gone), &[]),
            line(
                &detail(5),
                Settled::Shown {
                    drawn: later,
                    sequence: 3,
                    at_us: 100_002,
                    zero_copy: false,
                    missed: false,
                },
                &[]
            ),
        ]
    );
    assert!(
        said.lines()
            .next()
            .is_some_and(|gone| gone.contains("\"presented\":null"))
    );
}

/// Verifies: FL-15. Technique: state-transition. Oracle: specification
/// -- off, nothing of a frame is read: the time of its dispatch is not
/// asked for.
///
/// The detail of a frame is read only while asked for: its output's
/// CRTC, its clock's count, aim and deadline, its dispatch and its
/// lateness against its clock's ready time; and its profile as it is
/// drawn, its GPU's clock read from its output's device.
#[test]
fn a_frame_s_detail_is_read_only_while_asked_for_and_its_profile_as_it_is_drawn() {
    let target = Target {
        count: 7,
        presentation_time_us: Some(T0 + I),
        is_target: true,
        deadline_us: Some(T0 + 15_000),
    };
    let mut gpu = head("eDP-1", 1, 60_000);
    gpu.crtc = 2;
    gpu.device = Some(DeviceNumber {
        major: 226,
        minor: 1,
    });
    let mut record = FrameRecord::new(&[gpu], Renderer::Gpu, None, T0);
    let unread = || -> i64 { panic!("read while off") };
    assert_eq!(record.detail(0, &target, Some(T0), unread), None);
    let root = tempfile::tempdir().expect("a directory");
    let file = root.path().join("dev/char/226:1/gt_act_freq_mhz");
    std::fs::create_dir_all(file.parent().expect("a parent")).expect("made");
    std::fs::write(&file, "1300\n").expect("written");
    assert_eq!(record.set_detail(Some(Clocks::under(root.path()))), None);
    let read = record
        .detail(0, &target, Some(T0 - 60), || T0)
        .expect("read");
    assert_eq!(
        (
            read.output,
            read.count,
            read.target_us,
            read.deadline_us,
            read.dispatch_us,
            read.lateness_us
        ),
        (2, 7, Some(T0 + I), Some(T0 + 15_000), T0, 60)
    );
    // A clock not yet ready is no lateness.
    let first = record.detail(0, &target, None, || T0).expect("read");
    assert_eq!(first.lateness_us, 0);
    assert_eq!(record.detail(1, &target, None, || T0), None);
    let drawn = record.drawn(0, T0 + 100, T0 + 1_300, Some(read));
    let profile = drawn
        .detail
        .and_then(|detail| detail.profile)
        .expect("a profile");
    assert_eq!((profile.render_us, profile.gpu_mhz), (1_200, Some(1_300)));
    assert!(profile.cpu.is_some(), "{profile:?}");
    assert!(
        profile.run_us.is_some_and(|run_us| run_us >= 0),
        "{profile:?}"
    );
    // Switched off between its dispatch and its drawing: no profile.
    assert!(record.set_detail(None).is_none());
    let off = record.drawn(0, T0 + 100, T0 + 1_300, Some(read));
    assert_eq!(off.detail, None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn content_shown_at_its_first_chance_is_no_drop_whatever_its_rate(
        rate in 1_i64..=60,
        phase in 0_i64..I,
    ) {
        let window = WindowNumber(2);
        let mut record = record(Renderer::Gpu);
        let mut commit = T0 + phase;
        let mut last = T0;
        while commit < T0 + 4 * WINDOW_US {
            record.committed(0, commit, window);
            record.changed(0, commit, ESTIMATE);
            let shown = ((commit + ESTIMATE + I - 1 - T0) / I * I + T0).max(last + I);
            show(&mut record, commit + 500, 1_000, 1_000, shown, false);
            last = shown;
            commit += 1_000_000 / rate;
        }
        record.advance(last + 3 * WINDOW_US);
        let records = said(&mut record);
        prop_assert!(fell(&records).is_empty(), "{:?}", records);
    }
}

/// The hardware asked as a drop begins (roadmap M7.83), its files laid
/// out under a test's root as i915 and `therm_throt.c` write them.
mod throttling {
    use std::path::Path;

    use super::{
        Cause, Evidence, FrameRecord, GPU_SLOW, I, PERIOD_US, Renderer, T0, WINDOW_US, cause_of,
        fell, head, periods, said, slow, slow_on, steady,
    };
    use crate::frame_record::Hardware;

    /// Requirement: M7.83 -- the hardware held back is the cause after
    /// software drawing and before how the frames were late. Technique:
    /// decision table, its row and the rows beside it. Oracle: the
    /// brief's order: a throttled machine draws slowly because it is
    /// throttled.
    #[test]
    fn thermal_or_power_comes_after_software_and_before_how_frames_were_late() {
        let waited = Evidence {
            content_waited: true,
            ..Evidence::default()
        };
        for (evidence, cause) in [
            (
                Evidence {
                    software: true,
                    throttled: true,
                    ..waited
                },
                Cause::SoftwareRendering,
            ),
            (
                Evidence {
                    throttled: true,
                    over_gpu_us: 5,
                    over_processor_us: 5,
                    late_starts: 3,
                    ..waited
                },
                Cause::ThermalOrPower,
            ),
            // Breaker: throttled where nothing waited is a window's.
            (
                Evidence {
                    throttled: true,
                    ..Evidence::default()
                },
                Cause::Client,
            ),
        ] {
            assert_eq!(cause_of(&evidence), cause, "{evidence:?}");
        }
    }

    /// Writes `contents` at `path` under `root`, its directories made.
    fn put(root: &Path, path: &str, contents: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
        std::fs::write(at, contents).expect("written");
    }

    /// A laptop whose i915 GPU, `card0`, is held back by its PL1
    /// where `pl1`, and whose one core of two threads counted
    /// `events` throttles for heat over `ms` milliseconds; another
    /// GPU, `card1`, always held back by heat, which the record of
    /// `card0` never asks.
    fn laptop(root: &Path, pl1: bool, (events, ms): (u64, u64)) {
        for (card, held) in [("card0", pl1), ("card1", true)] {
            let gt = format!("sys/class/drm/{card}/gt/gt0");
            let reason = if card == "card0" { "pl1" } else { "thermal" };
            put(
                root,
                &format!("{gt}/throttle_reason_status"),
                &format!("{}\n", u8::from(held)),
            );
            put(
                root,
                &format!("{gt}/throttle_reason_{reason}"),
                &format!("{}\n", u8::from(held)),
            );
        }
        for cpu in ["cpu0", "cpu1"] {
            let at = format!("sys/devices/system/cpu/{cpu}");
            put(root, &format!("{at}/topology/core_cpus_list"), "0-1\n");
            put(root, &format!("{at}/topology/package_cpus_list"), "0-1\n");
            put(
                root,
                &format!("{at}/thermal_throttle/core_throttle_count"),
                &format!("{events}\n"),
            );
            put(
                root,
                &format!("{at}/thermal_throttle/core_throttle_total_time_ms"),
                &format!("{ms}\n"),
            );
        }
    }

    /// A record of one 60 Hz monitor drawn on the GPU of `card0` under
    /// `root`, by `renderer`.
    fn on(root: &Path, renderer: Renderer) -> FrameRecord {
        FrameRecord::new(
            &[head("eDP-1", 1, 60_000)],
            renderer,
            Some(Hardware {
                root: root.to_path_buf(),
                card: "card0".to_owned(),
            }),
            T0,
        )
    }

    /// Requirement: M7.83, M7.75 -- a drop while the GPU drawn on is
    /// held back for power is `thermal-or-power`, its reason named in
    /// its field, ahead of how the frames were late; a GPU not drawn
    /// on is not asked. Technique: decision table, with its breakers:
    /// the same frames unthrottled are the GPU's drawing, and
    /// throttled frames shown on time are no drop. Oracle: the table's
    /// order (brief throttlefacts) and i915's files.
    #[test]
    fn a_drop_while_the_gpu_is_held_back_is_thermal_or_power_with_its_reasons() {
        let root = tempfile::tempdir().expect("a directory");
        laptop(root.path(), true, (0, 0));
        let mut record = on(root.path(), Renderer::Gpu);
        let at = steady(&mut record, T0, 120, None);
        slow(&mut record, at, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["thermal-or-power"]);
        assert_eq!(
            records[0].field("ATOMOS_THROTTLE_REASONS"),
            Some("card0/gt0:pl1")
        );
        assert!(
            records[0].text.ends_with(
                "refreshes: the hardware held the GPU or the processors back for heat or \
                 power: card0/gt0 pl1 (power) now"
            ),
            "{}",
            records[0].text
        );
        record.finish(at + 4 * WINDOW_US);
        let records = said(&mut record);
        assert_eq!(
            periods(&records)[0].field("ATOMOS_DROPS_THERMAL_OR_POWER"),
            Some("1")
        );
        // Breaker: the same frames, the GPU not held back.
        laptop(root.path(), false, (0, 0));
        let mut record = on(root.path(), Renderer::Gpu);
        let at = steady(&mut record, T0, 120, None);
        slow(&mut record, at, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["gpu-drawing"]);
        assert_eq!(records[0].field("ATOMOS_THROTTLE_REASONS"), None);
        // Breaker: held back, and every frame on time -- no drop.
        laptop(root.path(), true, (0, 0));
        let mut record = on(root.path(), Renderer::Gpu);
        steady(&mut record, T0, 300, None);
        assert_eq!(said(&mut record), []);
    }

    /// Requirement: M7.83 -- a processor's count tells throttling
    /// only by moving since the hardware was last asked: as the record
    /// began, a period began, or another drop did. Technique: counts
    /// moved before and after a period's start. Oracle:
    /// `therm_throt.c`'s counts, once per core.
    #[test]
    fn a_processor_counts_its_throttling_since_the_hardware_was_last_asked() {
        let root = tempfile::tempdir().expect("a directory");
        laptop(root.path(), false, (10, 4));
        let mut record = on(root.path(), Renderer::Gpu);
        laptop(root.path(), false, (13, 12));
        let at = steady(&mut record, T0, 120, None);
        slow(&mut record, at, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["thermal-or-power"]);
        assert_eq!(
            records[0].field("ATOMOS_THROTTLE_REASONS"),
            Some("core/0-1:thermal")
        );
        let (_, over) = records[0]
            .text
            .split_once(
                "heat or power: core/0-1 thermal (thermal) 3 events, 8 ms, counted over the ",
            )
            .expect("the counts and how long they were counted over");
        let seconds: i64 = over
            .strip_suffix(" s before")
            .and_then(|seconds| seconds.parse().ok())
            .expect("whole seconds");
        assert!((2..=4).contains(&seconds), "{}", records[0].text);
        // Moved before the period began: the next period's drop is the
        // GPU's drawing.
        let mut record = on(root.path(), Renderer::Gpu);
        laptop(root.path(), false, (20, 30));
        record.advance(T0 + PERIOD_US);
        said(&mut record);
        let at = steady(&mut record, T0 + PERIOD_US, 120, None);
        slow(&mut record, at, 3, GPU_SLOW);
        assert_eq!(fell(&said(&mut record)), ["gpu-drawing"]);
    }

    /// Requirement: M7.83, the coordinator's ruling 1 (d) -- a count
    /// compared with a reading older than a few seconds is named beside
    /// the cause, never as it; compared with the reading of a drop just
    /// before, it decides. Technique: boundary of the reading's age,
    /// with the breaker on each side. Oracle: `COUNTED_WITHIN_US`.
    #[test]
    fn a_count_moved_since_long_before_is_named_beside_the_cause_and_decides_after_a_drop_just_before()
     {
        let root = tempfile::tempdir().expect("a directory");
        laptop(root.path(), false, (10, 4));
        let mut record = FrameRecord::new(
            &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
            Renderer::Gpu,
            Some(Hardware {
                root: root.path().to_path_buf(),
                card: "card0".to_owned(),
            }),
            T0,
        );
        laptop(root.path(), false, (13, 12));
        let from = T0 + 20 * WINDOW_US;
        slow_on(&mut record, 0, from, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["gpu-drawing"]);
        assert_eq!(
            records[0].field("ATOMOS_THROTTLE_REASONS"),
            Some("core/0-1:thermal")
        );
        assert!(
            records[0].text.contains(
                "; held back besides: core/0-1 thermal (thermal) 3 events, 8 ms, counted \
                 over the 2"
            ),
            "{}",
            records[0].text
        );
        // The other monitor falls two seconds on, the count moved again
        // since the first drop's reading: it decides.
        laptop(root.path(), false, (14, 20));
        slow_on(&mut record, 1, from + 2 * WINDOW_US + 7 * I, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["thermal-or-power"]);
        assert!(
            records[0].text.contains(
                ": core/0-1 thermal (thermal) 1 event, 8 ms, counted over the 2 s before"
            ),
            "{}",
            records[0].text
        );
    }

    /// Requirement: M7.83, the coordinator's ruling 2 (b) -- AMD's own
    /// firmware bits set are the cause, a limit of heat or power its
    /// chip does not say which; Intel's status set with no reason known
    /// is named, never the cause. Technique: decision table, one row's
    /// evidence per driver, with the breaker of bits all clear. Oracle:
    /// `SMU_THROTTLER_*`, each bit a limit of temperature, current or
    /// power.
    #[test]
    fn amd_s_own_bits_are_the_cause_and_intel_s_unnamed_status_is_not() {
        let renoir = |status: u32| {
            let mut table = vec![0xff_u8; 120];
            table[..4].copy_from_slice(&[120, 0, 2, 1]);
            table[108..112].copy_from_slice(&status.to_le_bytes());
            table
        };
        let drop_on = |files: &[(&str, Vec<u8>)]| {
            let root = tempfile::tempdir().expect("a directory");
            for (path, contents) in files {
                let at = root.path().join(path);
                std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
                std::fs::write(at, contents).expect("written");
            }
            let mut record = on(root.path(), Renderer::Gpu);
            let at = steady(&mut record, T0, 120, None);
            slow(&mut record, at, 3, GPU_SLOW);
            let records = said(&mut record);
            (
                fell(&records),
                records[0]
                    .field("ATOMOS_THROTTLE_REASONS")
                    .map(str::to_owned),
            )
        };
        let metrics = "sys/class/drm/card0/device/gpu_metrics";
        assert_eq!(
            drop_on(&[(metrics, renoir(4))]),
            (
                vec!["thermal-or-power".to_owned()],
                Some("card0:firmware".to_owned())
            )
        );
        // Breaker: the same chip, its bits all clear.
        assert_eq!(
            drop_on(&[(metrics, renoir(0))]),
            (vec!["gpu-drawing".to_owned()], None)
        );
        // Intel's status set, no reason of it known: named, not the cause.
        assert_eq!(
            drop_on(&[(
                "sys/class/drm/card0/gt/gt0/throttle_reason_status",
                b"1\n".to_vec()
            )]),
            (
                vec!["gpu-drawing".to_owned()],
                Some("card0/gt0:unnamed".to_owned())
            )
        );
    }

    /// Requirement: M7.83 -- what a processor counted while the session
    /// was away from the front is no drop's, and a drop's finding is
    /// shared within its second though a period began between.
    /// Technique: state transitions: away and back; a period's end
    /// within a drop's second, with the breaker a second later.
    /// Oracle: the counts written, and when the hardware was asked.
    #[test]
    fn the_hardware_is_asked_anew_as_the_session_comes_back_and_a_drop_s_finding_outlives_a_period()
    {
        let root = tempfile::tempdir().expect("a directory");
        laptop(root.path(), false, (10, 4));
        let mut record = on(root.path(), Renderer::Gpu);
        record.set_active(false, T0 + WINDOW_US);
        laptop(root.path(), false, (13, 12));
        record.set_active(true, T0 + 60 * WINDOW_US);
        let found = record.throttled(T0 + 61 * WINDOW_US);
        assert_eq!(found.found, []);
        assert_eq!(found.over_us, WINDOW_US);
        // Breaker: a session that stays in front finds the count moved.
        let mut record = on(root.path(), Renderer::Gpu);
        laptop(root.path(), false, (14, 13));
        record.set_active(true, T0 + 60 * WINDOW_US);
        let found = record.throttled(T0 + 61 * WINDOW_US);
        let words: Vec<String> = found
            .found
            .iter()
            .map(atomos_hardware::throttling::Found::word)
            .collect();
        assert_eq!(words, ["core/0-1:thermal"]);
        assert_eq!(found.over_us, 61 * WINDOW_US);
        // A period begins within the drop's second: the drop of another
        // output shares its finding; a second on, nothing moved since
        // the period began.
        let mut record = on(root.path(), Renderer::Gpu);
        laptop(root.path(), false, (15, 14));
        let first = record.throttled(T0 + PERIOD_US - WINDOW_US / 2);
        record.advance(T0 + PERIOD_US);
        said(&mut record);
        assert_eq!(record.throttled(T0 + PERIOD_US + WINDOW_US / 4), first);
        assert_eq!(first.found.len(), 1);
        let later = record.throttled(T0 + PERIOD_US + WINDOW_US / 2);
        assert_eq!(later.found, []);
    }

    /// Requirement: M7.83 -- two monitors whose rates fall in the same
    /// second share what the hardware was found to do: asking again
    /// would find no count moved. Technique: two outputs, one count
    /// moved. Oracle: the first drop's reasons.
    #[test]
    fn two_monitors_falling_in_one_second_share_what_was_found() {
        let root = tempfile::tempdir().expect("a directory");
        laptop(root.path(), false, (1, 1));
        let mut record = FrameRecord::new(
            &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
            Renderer::Gpu,
            Some(Hardware {
                root: root.path().to_path_buf(),
                card: "card0".to_owned(),
            }),
            T0,
        );
        laptop(root.path(), false, (2, 3));
        let from = T0 + 2 * WINDOW_US;
        slow_on(&mut record, 0, from, 3, GPU_SLOW);
        slow_on(&mut record, 1, from, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["thermal-or-power", "thermal-or-power"]);
        let outputs: Vec<Option<&str>> = records
            .iter()
            .map(|record| record.field("ATOMOS_OUTPUT"))
            .collect();
        assert_eq!(outputs, [Some("eDP-1"), Some("DP-1")]);
        // A second later, a drop of a third kind finds nothing moved.
        let mut record = FrameRecord::new(
            &[head("eDP-1", 1, 60_000), head("DP-1", 2, 60_000)],
            Renderer::Gpu,
            Some(Hardware {
                root: root.path().to_path_buf(),
                card: "card0".to_owned(),
            }),
            T0,
        );
        laptop(root.path(), false, (3, 4));
        slow_on(&mut record, 0, from, 3, GPU_SLOW);
        slow_on(&mut record, 1, from + 2 * WINDOW_US + 7 * I, 3, GPU_SLOW);
        assert_eq!(
            fell(&said(&mut record)),
            ["thermal-or-power", "gpu-drawing"]
        );
    }

    /// Requirement: M7.83 -- what held the hardware back is named
    /// whatever the cause, and a part that said nothing is said:
    /// software drawing comes first, and AMD's processors count
    /// nothing. Technique: a higher row with throttling. Oracle: the
    /// table's order.
    #[test]
    fn what_held_the_hardware_back_is_named_beside_a_higher_cause() {
        let root = tempfile::tempdir().expect("a directory");
        put(
            root.path(),
            "sys/class/drm/card0/gt/gt0/throttle_reason_status",
            "1\n",
        );
        put(
            root.path(),
            "sys/class/drm/card0/gt/gt0/throttle_reason_prochot",
            "1\n",
        );
        let mut record = on(root.path(), Renderer::Software);
        let at = steady(&mut record, T0, 120, None);
        slow(&mut record, at, 3, GPU_SLOW);
        let records = said(&mut record);
        assert_eq!(fell(&records), ["software-rendering"]);
        assert_eq!(
            records[0].field("ATOMOS_THROTTLE_REASONS"),
            Some("card0/gt0:prochot")
        );
        assert!(
            records[0].text.ends_with(
                "for want of a graphics unit; held back besides: card0/gt0 prochot (thermal) \
                 now; processors: nothing said of its throttling"
            ),
            "{}",
            records[0].text
        );
    }
}

/// Verifies: one frame shown 720 ms after its change at a still
/// picture -- the bar's clock at a turn of its minute on a busy machine
/// -- is one drop the record judges at three deadlines: once what waits
/// could have filled half a second, once the frame leaves the second
/// judged, and once the second of its recovery is over; never at one a
/// quarter second until then (block restwakes, the coordinator's ruling
/// of 2026-12-27). The breaker: the deadline after the late frame is the
/// moment it leaves the second judged, which a record that looked every
/// quarter second misses. Technique: state transition. Oracle: the
/// record's deadlines.
#[test]
fn one_late_frame_at_a_still_picture_is_judged_at_three_deadlines() {
    let mut record = record(Renderer::Software);
    let at = steady(&mut record, T0, 120, None);
    // The picture stands still for five seconds: nothing is judged.
    let change = at + 5 * WINDOW_US;
    wait_until(&mut record, change);
    record.changed(0, change, ESTIMATE);
    let drawn = record.drawn(0, change + 1_000, change + 4_000, None);
    let flipped = change + 720_000;
    let mut deadlines = Vec::new();
    while let Some(due) = record.deadline().filter(|due| *due < flipped) {
        record.advance(due);
        deadlines.push(due - change);
    }
    record.presented(
        0,
        &Shown {
            drawn,
            at_us: flipped,
            finished_us: change + 4_000,
            sequence: None,
            zero_copy: false,
        },
        flipped,
    );
    assert_eq!(
        record.deadline(),
        Some(flipped + WINDOW_US),
        "{deadlines:?}"
    );
    while let Some(due) = record.deadline().filter(|due| *due < T0 + PERIOD_US) {
        record.advance(due);
        deadlines.push(due - change);
    }
    assert_eq!(fell(&said(&mut record)).len(), 1, "one drop");
    // Half a second from the change's first chance, a refresh at most
    // after the change; as the frame leaves the second; at the end of
    // the recovery's second.
    assert_eq!(deadlines.len(), 3, "{deadlines:?}");
    assert!(
        (WINDOW_US / 2..=WINDOW_US / 2 + I).contains(&deadlines[0]),
        "{deadlines:?}"
    );
    assert_eq!(
        deadlines[1..],
        [720_000 + WINDOW_US, 720_000 + 2 * WINDOW_US]
    );
}
