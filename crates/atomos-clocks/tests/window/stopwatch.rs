// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatch: Start, Pause, Resume, Lap and Clear, the laps and their
//! differences, Escape, and the time redrawn on every frame only while it
//! runs and is shown.

use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_clocks::clock::Clock;
use atomos_clocks::lap_item::LapItem;
use atomos_clocks::lap_row::LapRow;
use atomos_clocks::settings::keys as setting;
use atomos_clocks::stopwatch_face::StopwatchFace;
use atomos_clocks::window::Window;
use atomos_clocks_model::stopwatch::{LAP_LIMIT, State};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_testkit::timeout::Timeout;

use crate::{
    MINUTE, SECOND, TENTH, act, clock, fresh_settings, key_pressed, looks, narrowest, of_type,
    part, said, settled, test, window_with,
};

/// The tests of the stopwatch.
pub(crate) fn stopwatch_tests() -> Vec<Test> {
    vec![
        test(
            "the_stopwatch_starts_pauses_resumes_and_clears",
            started_paused_cleared,
        ),
        test(
            "the_stopwatch_s_laps_say_their_differences_newest_first",
            laps,
        ),
        test(
            "escape_pauses_the_stopwatch_then_resets_it",
            escape_pauses_then_resets,
        ),
        test(
            "the_stopwatch_is_redrawn_only_while_it_runs_and_shows",
            redrawn,
        ),
        test(
            "a_stopwatch_without_a_clock_stays_at_zero",
            unattached_stopwatch,
        ),
        test("the_stopwatch_keeps_ten_thousand_laps_at_most", lap_limit),
    ]
}

/// A window showing the stopwatch, and its clock.
fn stopwatch_window() -> (Window, Clock) {
    let settings = fresh_settings();
    settings
        .set_string(setting::PANEL, "stopwatch")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let clock = clock();
    (window_with(&clock, &settings), clock)
}

/// The time the face shows, as hours, minutes, seconds and the tenth.
fn face_time(face: &StopwatchFace) -> String {
    format!(
        "{}:{}:{}.{}",
        face.hours(),
        face.minutes(),
        face.seconds(),
        face.tenths()
    )
}

/// Runs frames until `until` holds, within an answer's bound; whether it
/// does.
fn frames(window: &Window, until: impl Fn() -> bool) -> bool {
    frames_within(window, Timeout::Answer.duration(), until)
}

/// Runs frames for a while: what a stopwatch that is not to be redrawn
/// would be redrawn in.
fn some_frames(window: &Window) {
    frames_within(window, TENTH * 3, || false);
}

/// Runs frames until `until` holds, within `bound`; whether it does.
fn frames_within(window: &Window, bound: Duration, until: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    let context = glib::MainContext::default();
    while !until() && Instant::now() < deadline {
        window.queue_draw();
        glib::timeout_add_local_once(TENTH / 10, || {});
        context.iteration(true);
    }
    until()
}

/// Draws the window until it settles, then holds it to the goldens of
/// `topic`.
pub(crate) fn pictured(window: &Window, topic: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    looks(window, topic);
}

/// The style classes of a widget.
fn classes(widget: &impl IsA<gtk::Widget>) -> Vec<String> {
    widget
        .css_classes()
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Start, Pause, Resume and Clear: the state, the labels, the styles and
/// the time, which goes on through the pause only where it runs.
fn started_paused_cleared() {
    let (window, clock) = stopwatch_window();
    let face = window.stopwatch();
    let start: gtk::Button = part(&face, "start_btn");
    let clear: gtk::Button = part(&face, "clear_btn");
    let time: gtk::Box = part(&face, "time_container");
    assert_eq!(face.state(), State::Reset);
    assert_eq!(face.primary_label(), "St_art");
    assert_eq!(face.secondary_label(), "_Lap");
    assert_eq!(face_time(&face), "00\u{200e}:00\u{200e}:00.0");
    assert!(classes(&start).contains(&"suggested-action".to_owned()));
    assert!(classes(&time).contains(&"stopped-stopwatch".to_owned()));
    assert!(!clear.is_sensitive());
    // Lap and Clear do nothing to a stopwatch at zero.
    face.secondary();
    assert_eq!(face.state(), State::Reset);

    act(&face, "stopwatch.primary", None);
    assert_eq!(face.state(), State::Running);
    assert_eq!(face.primary_label(), "_Pause");
    assert_eq!(face.secondary_label(), "_Lap");
    assert!(!classes(&start).contains(&"suggested-action".to_owned()));
    assert!(classes(&time).contains(&"running-stopwatch".to_owned()));
    assert!(!classes(&time).contains(&"stopped-stopwatch".to_owned()));
    assert!(clear.is_sensitive());

    clock.advance(MINUTE * 62 + SECOND * 3 + TENTH * 4);
    act(&face, "stopwatch.primary", None);
    assert_eq!(face.state(), State::Stopped);
    assert_eq!(face_time(&face), "01\u{200e}:02\u{200e}:03.4");
    assert_eq!(face.primary_label(), "R_esume");
    assert_eq!(face.secondary_label(), "_Clear");
    assert!(classes(&clear).contains(&"destructive-action".to_owned()));
    assert!(classes(&time).contains(&"paused-stopwatch".to_owned()));
    // A paused stopwatch does not count.
    clock.advance(SECOND * 10);
    act(&face, "stopwatch.primary", None);
    assert_eq!(face_time(&face), "01\u{200e}:02\u{200e}:03.4");
    clock.advance(TENTH * 6);
    act(&face, "stopwatch.primary", None);
    assert_eq!(face_time(&face), "01\u{200e}:02\u{200e}:04.0");

    act(&face, "stopwatch.secondary", None);
    assert_eq!(face.state(), State::Reset);
    assert_eq!(face_time(&face), "00\u{200e}:00\u{200e}:00.0");
    assert!(!classes(&clear).contains(&"destructive-action".to_owned()));
    window.destroy();
}

/// Four laps: their numbers, durations and differences, the newest first,
/// styled slower red and faster in the accent; Clear empties the list.
fn laps() {
    let (window, clock) = stopwatch_window();
    let face = window.stopwatch();
    let revealer: gtk::Revealer = part(&face, "laps_revealer");
    let container: gtk::Box = part(&face, "container");
    assert!(!revealer.reveals_child());
    assert_eq!(container.valign(), gtk::Align::Center);
    act(&face, "stopwatch.primary", None);
    for seconds in [10, 10, 5, 20] {
        clock.advance(Duration::from_secs(seconds));
        act(&face, "stopwatch.secondary", None);
    }
    assert!(revealer.reveals_child());
    assert_eq!(container.valign(), gtk::Align::Fill);
    let items: Vec<(String, String, String, String)> = face
        .lap_items()
        .iter()
        .map(|item: &LapItem| {
            (
                item.index_label(),
                item.duration_label(),
                item.delta_label(),
                item.delta_class(),
            )
        })
        .collect();
    let lap = |seconds: u8| format!("00\u{200e} \u{2236} 00\u{200e} \u{2236} {seconds:02}. 0");
    assert_eq!(
        items,
        vec![
            (
                "Lap 4".to_owned(),
                lap(20),
                format!("+ {}", lap(15)),
                "error".to_owned()
            ),
            (
                "Lap 3".to_owned(),
                lap(5),
                format!("- {}", lap(5)),
                "accent".to_owned()
            ),
            (
                "Lap 2".to_owned(),
                lap(10),
                format!("+ {}", lap(0)),
                String::new()
            ),
            ("Lap 1".to_owned(), lap(10), String::new(), String::new()),
        ]
    );
    let rows: Vec<LapRow> = of_type(&face);
    assert_eq!(rows.len(), 4);
    let difference = |row: &LapRow| -> Vec<String> {
        let label: gtk::Label = part(row, "difference_label");
        classes(&label)
    };
    assert!(difference(&rows[0]).contains(&"error".to_owned()));
    assert!(difference(&rows[1]).contains(&"accent".to_owned()));
    for row in &rows[2..] {
        let styled = difference(row);
        assert!(!styled.contains(&"error".to_owned()));
        assert!(!styled.contains(&"accent".to_owned()));
    }
    // The time stands still for the picture.
    act(&face, "stopwatch.primary", None);
    pictured(&window, "stopwatch-laps");
    narrowest(&window, "stopwatch-laps");
    act(&face, "stopwatch.secondary", None);
    assert_eq!(face.lap_items().len(), 0);
    assert!(!revealer.reveals_child());
    assert_eq!(container.valign(), gtk::Align::Center);
    window.destroy();
}

/// Escape pauses a running stopwatch, then resets it, then is left to
/// others.
fn escape_pauses_then_resets() {
    let (window, clock) = stopwatch_window();
    let face = window.stopwatch();
    let escape = || {
        key_pressed(
            &window,
            gtk::gdk::Key::Escape,
            gtk::gdk::ModifierType::empty(),
        )
    };
    assert!(!escape(), "a stopwatch at zero leaves Escape alone");
    act(&face, "stopwatch.primary", None);
    clock.advance(SECOND * 2);
    assert!(escape());
    assert_eq!(face.state(), State::Stopped);
    assert!(escape());
    assert_eq!(face.state(), State::Reset);
    assert!(!escape());
    window.destroy();
}

/// The time is redrawn on the frames while the stopwatch runs and is
/// shown; shown elsewhere, or paused, it is not.
fn redrawn() {
    let (window, clock) = stopwatch_window();
    let face = window.stopwatch();
    act(&face, "stopwatch.primary", None);
    clock.advance(TENTH * 25);
    assert!(
        frames(&window, || face.seconds() == "02" && face.tenths() == "5"),
        "the running stopwatch was not redrawn: {}",
        face_time(&face)
    );
    act(&window, "win.set-page", Some(&"world".to_variant()));
    assert!(!face.is_mapped());
    clock.advance(SECOND * 3);
    settled();
    some_frames(&window);
    assert_eq!(face.seconds(), "02", "a hidden stopwatch is not redrawn");
    act(&window, "win.set-page", Some(&"stopwatch".to_variant()));
    assert!(
        frames(&window, || face.seconds() == "05"),
        "the stopwatch shown again was not redrawn: {}",
        face_time(&face)
    );
    act(&face, "stopwatch.primary", None);
    clock.advance(SECOND);
    some_frames(&window);
    assert_eq!(face.seconds(), "05", "a paused stopwatch is not redrawn");
    pictured(&window, "stopwatch-paused");
    window.destroy();
}

/// The laps stop at the model's limit, a bound on the memory they take.
fn lap_limit() {
    let face: StopwatchFace = glib::Object::new();
    face.primary();
    for _ in 0..LAP_LIMIT {
        face.secondary();
    }
    assert_eq!(face.lap_items().len(), LAP_LIMIT);
    face.secondary();
    assert_eq!(face.lap_items().len(), LAP_LIMIT, "no lap beyond the limit");
    assert_eq!(
        face.lap_items()[0].index_label(),
        format!("Lap {LAP_LIMIT}")
    );
}

/// A stopwatch never attached to a clock counts no time.
fn unattached_stopwatch() {
    let face: StopwatchFace = glib::Object::new();
    face.primary();
    assert_eq!(face.state(), State::Running);
    face.primary();
    assert_eq!(face_time(&face), "00\u{200e}:00\u{200e}:00.0");
    assert!(face.escape());
    assert_eq!(face.state(), State::Reset);
    // A lap row built without its lap, as a template's bindings first meet
    // it, shows nothing.
    let row: LapRow = glib::Object::new();
    assert!(row.item().is_none());
}
