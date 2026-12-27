// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatches: their list -- one at first, more by New Stopwatch --
//! each row's Start, Pause and Lap; a stopwatch's page, its Start, Pause,
//! Lap and Reset, its laps and their differences, Rename, Copy Laps, Export
//! Laps and Delete with Undo; Escape on the list and on the page; the time
//! redrawn on every frame only while a stopwatch runs and is shown; and the
//! stopwatches kept across a restart, a running one counting on, within a
//! boot by the time since boot and across one by the wall clock (decision
//! 0138, section 4).

use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_clocks::clock::Clock;
use atomos_clocks::colour;
use atomos_clocks::lap_item::LapItem;
use atomos_clocks::lap_row::LapRow;
use atomos_clocks::settings::keys as setting;
use atomos_clocks::stopwatch_face::{SETTLE, StopwatchFace};
use atomos_clocks::stopwatch_item::StopwatchItem;
use atomos_clocks::stopwatch_page::{StopwatchPage, file_name};
use atomos_clocks::stopwatch_row::StopwatchRow;
use atomos_clocks::stopwatch_setup_dialog::StopwatchSetupDialog;
use atomos_clocks::window::Window;
use atomos_clocks_interface::{files, records};
use atomos_clocks_model::locale::Words;
use atomos_clocks_model::record::{self, NAME_LIMIT};
use atomos_clocks_model::stopwatch::{Kept, LAP_LIMIT, LIMIT, Named, State};
use atomos_clocks_model::{TimeZone, Timestamp};
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
<<<<<<< 0f483eae02
use atomos_desktop_testkit::main_loop::{self, ran_for};
||||||| 9cf6fc58702b
use atomos_desktop_testkit::main_loop::ran_for;
=======
>>>>>>> caa90019f4
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::wait::{
    LIVENESS, drained_on, next_frame, ran_for, until_undrained_on, waited,
};
use atomos_journal::Priority;
use atomos_palette::Accent;
use glib::translate::IntoGlib;

use crate::{
    MINUTE, SECOND, START, TENTH, act, bus_drained, clock, fresh_settings, key_pressed, looks,
    narrowest, of_type, part, said, scratch, test, toasted, until_undrained, window_with,
};

/// The tests of the stopwatches.
pub(crate) fn stopwatch_tests() -> Vec<Test> {
    vec![
        test("the_stopwatches_are_a_list_of_one_at_first", one_at_first),
        test("a_stopwatch_s_row_starts_pauses_and_laps_it", row_controls),
        test(
            "a_stopwatch_s_page_starts_pauses_resumes_and_resets",
            started_paused_reset,
        ),
        test(
            "the_stopwatch_s_laps_say_their_differences_newest_first",
            laps,
        ),
        test(
            "escape_pauses_every_stopwatch_on_the_list",
            escape_on_the_list,
        ),
        test(
            "escape_pauses_a_stopwatch_then_resets_it_then_leaves_its_page",
            escape_on_the_page,
        ),
        test(
            "a_stopwatch_is_redrawn_only_while_it_runs_and_shows",
            redrawn,
        ),
        test("a_stopwatch_keeps_ten_thousand_laps_at_most", lap_limit),
        test("a_stopwatch_is_renamed_in_a_dialog", renamed),
        test(
            "a_stopwatch_s_laps_are_copied_as_a_table_and_exported_as_csv",
            copied_and_exported,
        ),
        test(
            "a_deleted_stopwatch_comes_back_by_undo_and_is_kept_until_its_toast_ends",
            deleted_with_undo,
        ),
        test(
            "the_stopwatches_count_on_across_a_restart_of_the_program",
            restarted,
        ),
        test(
            "a_running_stopwatch_counts_on_by_the_wall_clock_across_a_reboot",
            rebooted,
        ),
        test(
            "an_unreadable_file_of_stopwatches_is_left_until_they_change",
            unreadable,
        ),
        test(
            "without_the_boot_s_identity_or_a_readable_file_the_stopwatches_are_not_kept",
            no_boot,
        ),
        test(
            "while_the_time_since_boot_is_withheld_a_stopwatch_stands_as_it_was",
            boot_withheld,
        ),
        test(
            "a_page_without_a_window_follows_one_stopwatch_and_lets_it_go",
            page_alone,
        ),
        test(
            "a_face_without_a_window_keeps_a_hundred_stopwatches_and_undoes_once",
            stopwatches_alone,
        ),
        test(
            "a_stopwatch_changed_before_those_kept_are_read_stays_beside_them",
            changed_before_read,
        ),
        test(
            "a_stopwatch_changed_before_a_full_file_is_read_takes_the_last_kept_s_place",
            changed_before_full,
        ),
        test(
            "a_change_during_a_write_waits_for_it_and_is_written_after_it",
            written_in_turn,
        ),
        test(
            "a_flush_waits_for_a_write_under_way_no_longer_than_its_bound",
            flush_bounded,
        ),
        test(
            "a_file_of_stopwatches_that_cannot_be_written_is_left_alone",
            unwritable,
        ),
        test(
            "a_waiting_write_is_given_up_once_the_stopwatches_are_not_kept",
            given_up,
        ),
        test(
            "a_waiting_write_is_given_up_with_the_window",
            closed_waiting,
        ),
        test(
            "export_laps_writes_the_laps_where_the_file_chooser_says",
            exported_by_chooser,
        ),
    ]
}

/// A boot's identity, as the kernel writes it.
const BOOT: &str = "0d7f3c6e-55aa-4f0e-9b1c-2a3b4c5d6e7f\n";

/// The identity of another boot.
const NEXT_BOOT: &str = "1e8a4d7f-66bb-4a1f-8c2d-3b4c5d6e7f80\n";

/// A window showing the stopwatches, and its clock.
fn stopwatch_window() -> (Window, Clock) {
    let clock = clock();
    (stopwatch_window_on(&clock), clock)
}

/// A window showing the stopwatches on `clock`.
fn stopwatch_window_on(clock: &Clock) -> Window {
    let settings = fresh_settings();
    settings
        .set_string(setting::PANEL, "stopwatch")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window_with(clock, &settings)
}

/// The first stopwatch of a window.
fn first(window: &Window) -> StopwatchItem {
    window
        .stopwatch()
        .stopwatches()
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no stopwatch"))
}

/// Opens the page of a window's first stopwatch, as activating its row
/// does.
fn first_page(window: &Window) -> StopwatchPage {
    let rows: Vec<StopwatchRow> = of_type(&window.stopwatch());
    rows.first()
        .unwrap_or_else(|| panic!("no row"))
        .emit_by_name::<()>("activate", &[]);
    bus_drained();
    assert_eq!(window.page(), "stopwatch");
    window.stopwatch_page()
}

/// The time an item shows, as hours, minutes, seconds and the tenth.
fn time(item: &StopwatchItem) -> String {
    format!(
        "{}:{}:{}.{}",
        item.hours(),
        item.minutes(),
        item.seconds(),
        item.tenths()
    )
}

/// Runs the frames until `drawn` holds, the liveness bound at most, and
/// dispatches nothing after: a stopwatch that ticks redraws its time on
/// each frame, a dispatch of the default main context that wakes the wait.
/// Where it does not hold, the test fails saying `unredrawn`, how the wait
/// missed it, and the time `item` shows.
#[track_caller]
fn frames(item: &StopwatchItem, unredrawn: &str, drawn: impl Fn() -> bool) {
    if let Err(missed) = waited(LIVENESS, drawn) {
        panic!("{unredrawn} ({}): {}", said(&missed), time(item));
    }
}

/// Runs the main context for three tenths, a frame of the window drawn in
/// them: what a stopwatch that is not to be redrawn would be redrawn in,
/// on its frames or otherwise.
fn some_frames(window: &Window) {
    let mut frame = next_frame(window);
    ran_for(TENTH * 3);
    frame.arrived("a frame of the window");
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

/// A file of a scratch directory, holding `text`.
fn file_holding(directory: &tempfile::TempDir, name: &str, text: &str) -> gio::File {
    let path = directory.path().join(name);
    std::fs::write(&path, text).unwrap_or_else(|error| panic!("{}", said(&error)));
    gio::File::for_path(path)
}

/// Waits until each of `readings`, a face's readings of what it keeps, has
/// ended: their ends dispatched on the main context, as each reading's
/// last step is.
fn ended(what: &str, readings: impl IntoIterator<Item = glib::JoinHandle<()>>) {
    let all: Vec<glib::JoinHandle<()>> = readings.into_iter().collect();
    let done = Rc::new(Cell::new(false));
    glib::spawn_future_local({
        let done = Rc::clone(&done);
        async move {
            for reading in all {
                reading
                    .await
                    .unwrap_or_else(|error| panic!("a reading: {}", atomos_error::said(&error)));
            }
            done.set(true);
        }
    });
    until(&format!("{what} ended"), || done.get());
}

/// Keeps a window's stopwatches in `file`, the boot's identity read from
/// `boot`, once they are read.
fn keep_in_files(window: &Window, file: &gio::File, boot: &gio::File) {
    let face = window.stopwatch();
<<<<<<< 0f483eae02
    let _reading = face.keep_in(file.clone(), boot.clone());
    until("the stopwatches read", || face.is_kept());
||||||| 9cf6fc58702b
    face.keep_in(file.clone(), boot.clone());
    until("the stopwatches read", || face.is_kept());
=======
    face.keep_in(file.clone(), boot.clone());
    until_undrained("the stopwatches read", || face.is_kept());
>>>>>>> caa90019f4
}

/// One stopwatch at zero, unnamed, in a list; "+" opens the dialog that
/// adds another, named and coloured, whose row takes the focus; Cancel adds
/// none.
fn one_at_first() {
    let (window, _clock) = stopwatch_window();
    let face = window.stopwatch();
    assert_eq!(face.stopwatches().len(), 1);
    let item = first(&window);
    assert_eq!(item.state(), State::Reset);
    assert_eq!(item.title(), "Stopwatch");
    assert_eq!(item.name(), "");
    assert_eq!(item.time(), "00\u{200e}\u{2236}00\u{200e}\u{2236}00.0");
    assert_eq!(item.laps_label(), "");
    assert_eq!(window.page(), "main");
    // Its picture is the faces' test's (`every_face`); here the narrowest.
    narrowest(&window, "stopwatch");
    act(&window, "win.new", None);
    let cancelled: StopwatchSetupDialog = crate::dialog(&window);
    act(&cancelled, "stopwatch-dialog.cancel", None);
    assert_eq!(face.stopwatches().len(), 1, "Cancel adds none");
    act(&window, "win.new", None);
    let opened: StopwatchSetupDialog = crate::dialog(&window);
    assert_eq!(opened.title(), "New Stopwatch");
    opened.name_entry().set_text("  Run ");
    colour::choose(&opened.colour_row(), Some(Accent::Purple));
    pictured(&window, "stopwatch-new");
    act(&opened, "stopwatch-dialog.add", None);
    assert!(window.visible_dialog().is_none(), "the dialog closes");
    assert_eq!(face.stopwatches().len(), 2);
    let added = &face.stopwatches()[1];
    assert_eq!(
        (added.name(), added.colour()),
        ("Run".to_owned(), "purple".to_owned())
    );
    assert_ne!(
        face.stopwatches()[0].identifier(),
        face.stopwatches()[1].identifier()
    );
    let rows: Vec<StopwatchRow> = of_type(&face);
    assert_eq!(rows.len(), 2);
    assert!(
        rows[1].is_focus(),
        "the new stopwatch's row takes the focus"
    );
    assert!(face.grab_focus());
    assert!(rows[0].is_focus(), "the face's focus is its first row");
    window.destroy();
}

/// A row's Start, Lap and Pause, its time and its count of laps.
fn row_controls() {
    let (window, clock) = stopwatch_window();
    let rows: Vec<StopwatchRow> = of_type(&window.stopwatch());
    let row = &rows[0];
    let item = row.item();
    let stack: gtk::Stack = part(row, "start_stack");
    let lap: gtk::Button = part(row, "lap_button");
    assert_eq!(stack.visible_child_name().as_deref(), Some("start"));
    assert!(!lap.is_sensitive());
    act(row, "stopwatch-row.primary", None);
    assert_eq!(item.state(), State::Running);
    assert_eq!(stack.visible_child_name().as_deref(), Some("pause"));
    assert!(lap.is_sensitive());
    clock.advance(SECOND * 4);
    act(row, "stopwatch-row.lap", None);
    assert_eq!(item.laps_label(), "1 lap");
    clock.advance(SECOND * 2);
    act(row, "stopwatch-row.lap", None);
    assert_eq!(item.laps_label(), "2 laps");
    let laps: gtk::Label = part(row, "laps_label");
    assert!(laps.is_visible());
    act(row, "stopwatch-row.primary", None);
    assert_eq!(item.state(), State::Stopped);
    assert_eq!(item.time(), "00\u{200e}\u{2236}00\u{200e}\u{2236}06.0");
    item.set_name("Intervals");
    let name: gtk::Label = part(row, "name_label");
    assert!(name.is_visible());
    assert_eq!(name.label(), "Intervals");
    pictured(&window, "stopwatch-paused");
    window.destroy();
}

/// Start, Pause, Resume and Reset on the page: the state, the buttons,
/// the styles and the time, which goes on through the pause only where it
/// runs.
fn started_paused_reset() {
    let (window, clock) = stopwatch_window();
    let page = first_page(&window);
    let item = first(&window);
    let start: gtk::Stack = part(&page, "start_stack");
    let secondary: gtk::Stack = part(&page, "secondary_stack");
    let time_box: gtk::Box = part(&page, "time_container");
    let lap: gtk::Button = part(&page, "lap_button");
    assert_eq!(start.visible_child_name().as_deref(), Some("start"));
    assert_eq!(secondary.visible_child_name().as_deref(), Some("lap"));
    assert!(classes(&time_box).contains(&"stopped-stopwatch".to_owned()));
    assert!(!lap.is_sensitive());
    // Lap and Reset do nothing to a stopwatch at zero.
    page.secondary();
    assert_eq!(item.state(), State::Reset);

    act(&page, "stopwatch.primary", None);
    assert_eq!(item.state(), State::Running);
    assert_eq!(start.visible_child_name().as_deref(), Some("pause"));
    assert!(classes(&time_box).contains(&"running-stopwatch".to_owned()));
    assert!(lap.is_sensitive());

    clock.advance(MINUTE * 62 + SECOND * 3 + TENTH * 4);
    act(&page, "stopwatch.primary", None);
    assert_eq!(item.state(), State::Stopped);
    assert_eq!(time(&item), "01\u{200e}:02\u{200e}:03.4");
    assert_eq!(secondary.visible_child_name().as_deref(), Some("reset"));
    assert!(classes(&time_box).contains(&"paused-stopwatch".to_owned()));
    // A paused stopwatch does not count.
    clock.advance(SECOND * 10);
    act(&page, "stopwatch.primary", None);
    assert_eq!(time(&item), "01\u{200e}:02\u{200e}:03.4");
    clock.advance(TENTH * 6);
    act(&page, "stopwatch.primary", None);
    assert_eq!(time(&item), "01\u{200e}:02\u{200e}:04.0");

    act(&page, "stopwatch.secondary", None);
    assert_eq!(item.state(), State::Reset);
    assert_eq!(time(&item), "00\u{200e}:00\u{200e}:00.0");
    assert_eq!(window.title().as_deref(), Some("Stopwatch"));
    window.destroy();
}

/// Four laps: their numbers, durations and differences, the newest first,
/// styled slower red and faster in the accent; Reset empties the list.
fn laps() {
    let (window, clock) = stopwatch_window();
    let page = first_page(&window);
    let item = first(&window);
    let scroller: gtk::ScrolledWindow = part(&page, "laps_scroller");
    assert!(!scroller.is_visible());
    act(&page, "stopwatch.primary", None);
    for seconds in [10, 10, 5, 20] {
        clock.advance(Duration::from_secs(seconds));
        act(&page, "stopwatch.secondary", None);
    }
    assert!(scroller.is_visible());
    let items: Vec<(String, String, String, String)> = item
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
    // From three laps on, the fastest and the slowest are marked (as
    // Android's, Apple's and Kclock's stopwatches mark them); the first of
    // two equal laps would be the one marked.
    let marks: Vec<(String, bool)> = item
        .lap_items()
        .iter()
        .map(|item| (item.mark(), item.marked()))
        .collect();
    assert_eq!(
        marks,
        vec![
            ("Slowest".to_owned(), true),
            ("Fastest".to_owned(), true),
            (String::new(), false),
            (String::new(), false),
        ]
    );
    let rows: Vec<LapRow> = of_type(&page);
    assert_eq!(rows.len(), 4);
    let mark = |row: &LapRow| -> bool {
        let label: gtk::Label = part(row, "mark_label");
        label.is_visible()
    };
    assert_eq!(
        rows.iter().map(mark).collect::<Vec<_>>(),
        [true, true, false, false]
    );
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
    act(&page, "stopwatch.primary", None);
    pictured(&window, "stopwatch-laps");
    narrowest(&window, "stopwatch-laps");
    act(&page, "stopwatch.secondary", None);
    assert_eq!(item.lap_items().len(), 0);
    assert!(!scroller.is_visible());
    window.destroy();
}

/// Escape on the list pauses every running stopwatch, then is left to
/// others.
fn escape_on_the_list() {
    let (window, clock) = stopwatch_window();
    let face = window.stopwatch();
    let escape = || {
        key_pressed(
            &window,
            gtk::gdk::Key::Escape,
            gtk::gdk::ModifierType::empty(),
        )
    };
    assert!(!escape(), "no stopwatch runs");
    let second = face.add().unwrap_or_else(|| panic!("no second stopwatch"));
    first(&window).primary();
    second.primary();
    clock.advance(SECOND * 2);
    assert!(escape());
    assert!(
        face.stopwatches()
            .iter()
            .all(|item| item.state() == State::Stopped)
    );
    assert!(!escape(), "Escape on the list resets nothing");
    window.destroy();
}

/// Escape on a stopwatch's page pauses it, then resets it, then leaves the
/// page.
fn escape_on_the_page() {
    let (window, clock) = stopwatch_window();
    let page = first_page(&window);
    let item = first(&window);
    let escape = || {
        key_pressed(
            &window,
            gtk::gdk::Key::Escape,
            gtk::gdk::ModifierType::empty(),
        )
    };
    act(&page, "stopwatch.primary", None);
    clock.advance(SECOND * 2);
    assert!(escape());
    assert_eq!(item.state(), State::Stopped);
    assert_eq!(window.page(), "stopwatch");
    assert!(escape());
    assert_eq!(item.state(), State::Reset);
    assert_eq!(window.page(), "stopwatch");
    assert!(escape());
    bus_drained();
    assert_eq!(window.page(), "main");
    window.destroy();
}

/// The time is redrawn on the frames while the stopwatch runs and is
/// shown -- on its row, or on its page -- and not when shown elsewhere, or
/// paused.
fn redrawn() {
    let (window, clock) = stopwatch_window();
    let item = first(&window);
    let rows: Vec<StopwatchRow> = of_type(&window.stopwatch());
    item.primary();
    bus_drained();
    assert!(rows[0].is_ticking());
    clock.advance(TENTH * 25);
    frames(&item, "the running stopwatch's row was not redrawn", || {
        item.seconds() == "02" && item.tenths() == "5"
    });
    act(&window, "win.set-page", Some(&"world".to_variant()));
    assert!(!rows[0].is_mapped());
    assert!(!rows[0].is_ticking());
    clock.advance(SECOND * 3);
    bus_drained();
    some_frames(&window);
    assert_eq!(item.seconds(), "02", "a hidden stopwatch is not redrawn");
    act(&window, "win.set-page", Some(&"stopwatch".to_variant()));
    let page = first_page(&window);
    frames(&item, "the stopwatch's page was not redrawn", || {
        item.seconds() == "05"
    });
    assert!(page.is_ticking());
    // Shown, the page drew the time at once; on its frames it draws it
    // again as the time runs.
    clock.advance(SECOND);
    frames(
        &item,
        "the running stopwatch's page was not redrawn on its frames",
        || item.seconds() == "06",
    );
    act(&page, "stopwatch.primary", None);
    assert!(!page.is_ticking());
    clock.advance(SECOND);
    some_frames(&window);
    assert_eq!(item.seconds(), "06", "a paused stopwatch is not redrawn");
    act(&page, "stopwatch.primary", None);
    assert!(page.is_ticking());
    let other = window
        .stopwatch()
        .add()
        .unwrap_or_else(|| panic!("no second stopwatch"));
    page.set_item(Some(&other));
    assert!(
        !page.is_ticking(),
        "another stopwatch shown, the running one is no longer redrawn"
    );
    window.destroy();
}

/// The laps stop at the model's limit, a bound on the memory they take.
fn lap_limit() {
    let item = StopwatchItem::new(&clock());
    item.primary();
    for _ in 0..LAP_LIMIT {
        item.lap();
    }
    assert_eq!(item.lap_items().len(), LAP_LIMIT);
    item.lap();
    assert_eq!(item.lap_items().len(), LAP_LIMIT, "no lap beyond the limit");
    assert_eq!(
        item.lap_items()[0].index_label(),
        format!("Lap {LAP_LIMIT}")
    );
    // A face never attached to a clock adds no stopwatch, and a page
    // without one does nothing.
    let face: StopwatchFace = glib::Object::new();
    assert!(face.add().is_none());
    let page: StopwatchPage = glib::Object::new();
    assert_eq!(page.state(), State::Reset);
    assert!(!page.escape());
    assert!(page.edit().is_none());
    assert!(face.activate_new().is_none());
    let row: LapRow = glib::Object::new();
    assert!(row.item().is_none());
}

/// The page's Edit opens the dialog with the stopwatch's name and colour;
/// Cancel leaves them, Done sets them, the name trimmed, and the page's
/// title and the window's follow, the row its colour.
fn renamed() {
    let (window, _clock) = stopwatch_window();
    let page = first_page(&window);
    let item = first(&window);
    let answer = |name: &str, colour: Option<Accent>, action: &str| {
        act(&page, "stopwatch.edit", None);
        let dialog: StopwatchSetupDialog = crate::dialog(&window);
        assert_eq!(dialog.title(), "Edit Stopwatch");
        assert_eq!(dialog.name_entry().text(), item.name());
        dialog.name_entry().set_text(name);
        colour::choose(&dialog.colour_row(), colour);
        act(&dialog, action, None);
        assert!(window.visible_dialog().is_none(), "the dialog closes");
    };
    answer(
        "Laps of the park",
        Some(Accent::Blue),
        "stopwatch-dialog.cancel",
    );
    assert_eq!((item.name(), item.colour()), (String::new(), String::new()));
    act(&page, "stopwatch.edit", None);
    pictured(&window, "stopwatch-rename");
    window.visible_dialog().iter().for_each(|dialog| {
        dialog.force_close();
    });
    bus_drained();
    answer(
        "  Laps of the park ",
        Some(Accent::Blue),
        "stopwatch-dialog.add",
    );
    assert_eq!(item.name(), "Laps of the park");
    assert_eq!(item.title(), "Laps of the park");
    assert_eq!(item.colour(), "blue");
    let title: adw::WindowTitle = part(&page, "title");
    assert_eq!(title.title(), "Laps of the park");
    let rows: Vec<StopwatchRow> = of_type(&window.stopwatch());
    let content: gtk::Box = part(&rows[0], "content");
    assert!(content.has_css_class("colour-blue"));
    answer("", None, "stopwatch-dialog.add");
    assert_eq!(item.title(), "Stopwatch");
    assert!(!content.has_css_class("colour-blue"));
    // A colour of no word is none, and the same colour again no change.
    item.set_colour("ochre");
    assert_eq!(item.colour(), "");
    // A name longer than a record holds is cut, so that it reads back.
    item.set_name("x".repeat(NAME_LIMIT + 5));
    assert_eq!(item.name().chars().count(), NAME_LIMIT);
    // A name it has is no change; one its title reads already changes the
    // name alone.
    item.set_name("");
    let changes = Rc::new(Cell::new(0_u32));
    item.connect_changed(glib::clone!(
        #[strong]
        changes,
        move |_| changes.set(changes.get() + 1)
    ));
    let retitled = Rc::new(Cell::new(0_u32));
    item.connect_title_notify(glib::clone!(
        #[strong]
        retitled,
        move |_| retitled.set(retitled.get() + 1)
    ));
    item.set_name("Stopwatch");
    assert_eq!(item.name(), "Stopwatch");
    assert_eq!((changes.get(), retitled.get()), (1, 0));
    item.set_name("Stopwatch");
    assert_eq!(changes.get(), 1, "the same name again is no change");
    window.destroy();
}

/// Copy Laps puts a table on the clipboard; Export Laps writes RFC 4180's
/// CSV, under a name of the stopwatch's title and the day; a file that
/// cannot be written is said in a toast.
fn copied_and_exported() {
    let (window, clock) = stopwatch_window();
    let page = first_page(&window);
    let item = first(&window);
    act(&page, "stopwatch.primary", None);
    clock.advance(SECOND * 5 + TENTH * 3);
    act(&page, "stopwatch.secondary", None);
    clock.advance(MINUTE + TENTH);
    act(&page, "stopwatch.secondary", None);
    act(&page, "stopwatch.primary", None);
    act(&page, "stopwatch.copy-laps", None);
    toasted(&window, "Laps copied");
    let copied = glib::MainContext::default()
        .block_on(page.clipboard().read_text_future())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .map(|text| text.to_string());
    assert_eq!(
        copied.as_deref(),
        Some("Lap\tLap time\tTotal\n1\t0:00:05.3\t0:00:05.3\n2\t0:01:00.1\t0:01:05.4\n")
    );
    assert_eq!(file_name(&item), "Stopwatch 2024-03-05.csv");
    let directory = scratch("stopwatch-export");
    let file = gio::File::for_path(directory.path().join("laps.csv"));
    glib::MainContext::default().block_on(page.export_to(&file));
    let exported = std::fs::read_to_string(directory.path().join("laps.csv"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        exported,
        "lap,lap seconds,total seconds\r\n1,5.300,5.300\r\n2,60.100,65.400\r\n"
    );
    let nowhere = gio::File::for_path(directory.path().join("missing").join("laps.csv"));
    glib::MainContext::default().block_on(page.export_to(&nowhere));
    toasted(&window, "The laps could not be written");
    window.destroy();
}

/// Delete leaves the page, the stopwatch gone from the list; Undo brings
/// it back where it was, still counting; a deleted stopwatch is kept while
/// its toast shows, and no more once it ends.
fn deleted_with_undo() {
    let (window, clock) = stopwatch_window();
    let directory = scratch("stopwatch-delete");
    let file = gio::File::for_path(directory.path().join("stopwatches"));
    keep_in_files(&window, &file, &file_holding(&directory, "boot_id", BOOT));
    let face = window.stopwatch();
    let second = face.add().unwrap_or_else(|| panic!("no second stopwatch"));
    let item = first(&window);
    item.primary();
    let page = first_page(&window);
    act(&page, "stopwatch.delete", None);
    assert_eq!(window.page(), "main");
    assert_eq!(face.stopwatches(), vec![second.clone()]);
    toasted(&window, "1 stopwatch deleted");
    until_undrained("the stopwatches written", || face.is_written());
    let read = std::fs::read(directory.path().join("stopwatches"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let kept = atomos_clocks::stopwatches::read(&read).unwrap_or_default();
    assert_eq!(
        kept.len(),
        2,
        "a deleted stopwatch is kept while it may come back"
    );

    let toast = face
        .delete(std::slice::from_ref(&second))
        .unwrap_or_else(|| panic!("no toast"));
    toast.emit_by_name::<()>("button-clicked", &[]);
    bus_drained();
    toast.dismiss();
    bus_drained();
    assert_eq!(
        face.stopwatches(),
        vec![second.clone()],
        "Undo brought it back"
    );
    clock.advance(SECOND * 3);
    assert_eq!(item.state(), State::Running);
    assert_eq!(
        item.elapsed(),
        Some(SECOND * 3),
        "a deleted stopwatch counts on"
    );

    let toast = face
        .delete(std::slice::from_ref(&second))
        .unwrap_or_else(|| panic!("no toast"));
    toast.dismiss();
    bus_drained();
    assert_eq!(face.stopwatches(), Vec::<StopwatchItem>::new());
    let empty = part::<EmptyState>(&face, "empty_view").button();
    assert!(empty.is_mapped(), "the page without stopwatches");
    assert!(face.grab_focus());
    assert!(
        empty.is_focus(),
        "the face's focus is the button that adds one"
    );
    until_undrained("the stopwatches written", || face.is_written());
    let read = std::fs::read(directory.path().join("stopwatches"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let kept = atomos_clocks::stopwatches::read(&read).unwrap_or_default();
    assert!(
        kept.iter()
            .flatten()
            .all(|named| named.id != second.identifier()),
        "a stopwatch whose toast ended is kept no more"
    );
    window.destroy();
}

/// The stopwatches kept as the program ends -- one running, with its laps,
/// one paused and named -- are read as it starts again, in the same boot,
/// the running one counted on by the time since boot.
fn restarted() {
    let clock = clock();
    let directory = scratch("stopwatch-restart");
    let file = gio::File::for_path(directory.path().join("state").join("stopwatches"));
    let boot = file_holding(&directory, "boot_id", BOOT);
    let window = stopwatch_window_on(&clock);
    keep_in_files(&window, &file, &boot);
    let face = window.stopwatch();
    let running = first(&window);
    running.primary();
    clock.advance(SECOND * 4);
    running.lap();
    let paused = face.add().unwrap_or_else(|| panic!("no second stopwatch"));
    paused.primary();
    clock.advance(SECOND * 2);
    assert!(paused.pause());
    paused.set_name("Tea");
    // A stopwatch deleted while its toast shows is gone from the file as
    // the program ends.
    let gone = face.add().unwrap_or_else(|| panic!("no third stopwatch"));
    gone.set_name("Gone");
    face.flush();
    let kept = directory.path().join("state").join("stopwatches");
    assert!(names_kept(&kept).contains(&"Gone".to_owned()));
    assert!(
        face.delete(std::slice::from_ref(&gone)).is_some(),
        "its toast"
    );
    face.flush();
    assert!(
        !names_kept(&kept).contains(&"Gone".to_owned()),
        "gone for good"
    );
    assert!(face.is_written());
    let ids: Vec<String> = face
        .stopwatches()
        .iter()
        .map(StopwatchItem::identifier)
        .collect();
    window.destroy();
    bus_drained();

    clock.advance(SECOND * 10);
    let again = stopwatch_window_on(&clock);
    keep_in_files(&again, &file, &boot);
    let restored = again.stopwatch().stopwatches();
    assert_eq!(
        restored
            .iter()
            .map(StopwatchItem::identifier)
            .collect::<Vec<_>>(),
        ids,
        "the fresh stopwatch gave way to those kept"
    );
    assert_eq!(restored[0].state(), State::Running);
    assert_eq!(restored[0].elapsed(), Some(SECOND * 16));
    assert_eq!(restored[0].laps().len(), 1);
    assert_eq!(restored[0].laps()[0].duration, SECOND * 4);
    assert_eq!(restored[1].state(), State::Stopped);
    assert_eq!(restored[1].elapsed(), Some(SECOND * 2));
    assert_eq!(restored[1].name(), "Tea");
    again.destroy();
}

/// A stopwatch running as the machine stops counts on, after the next
/// boot, by the wall clock: the time since boot starts again from zero.
fn rebooted() {
    let clock = clock();
    let directory = scratch("stopwatch-reboot");
    let file = gio::File::for_path(directory.path().join("stopwatches"));
    let window = stopwatch_window_on(&clock);
    keep_in_files(&window, &file, &file_holding(&directory, "boot_id", BOOT));
    first(&window).primary();
    clock.advance(SECOND * 30);
    until_undrained("the stopwatches written", || {
        window.stopwatch().is_written()
    });
    window.destroy();
    bus_drained();

    // Five minutes later by the wall clock, a minute into the next boot.
    let zone = TimeZone::get("Europe/Berlin").unwrap_or_else(|error| panic!("{}", said(&error)));
    let wall = Timestamp::from_second(START + 30 + 5 * 60)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let next = Clock::fixed(wall, zone, MINUTE, Words::english());
    let again = stopwatch_window_on(&next);
    keep_in_files(
        &again,
        &file,
        &file_holding(&directory, "next_boot_id", NEXT_BOOT),
    );
    let item = first(&again);
    assert_eq!(item.state(), State::Running);
    assert_eq!(item.elapsed(), Some(SECOND * 30 + MINUTE * 5));
    next.advance(SECOND);
    assert_eq!(item.elapsed(), Some(SECOND * 31 + MINUTE * 5));
    again.destroy();
}

/// A file that does not read is said to the journal and left as it is:
/// one fresh stopwatch is shown, and the file is written over only once
/// the stopwatches change.
fn unreadable() {
    let (window, _clock) = stopwatch_window();
    let directory = scratch("stopwatch-unreadable");
    let file = file_holding(&directory, "stopwatches", "not a variant");
    keep_in_files(&window, &file, &file_holding(&directory, "boot_id", BOOT));
    let face = window.stopwatch();
    assert_eq!(face.stopwatches().len(), 1);
    assert_eq!(first(&window).state(), State::Reset);
    ran_for(SETTLE * 2);
    assert_eq!(
        std::fs::read_to_string(directory.path().join("stopwatches")).ok(),
        Some("not a variant".to_owned())
    );
    first(&window).primary();
    until_undrained("the stopwatches written", || face.is_written());
    let read = std::fs::read(directory.path().join("stopwatches"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        atomos_clocks::stopwatches::read(&read).map(|all| all.len()),
        Ok(1)
    );
    window.destroy();
}

/// Where the boot's identity cannot be read, or is no UUID, or the file is
/// there but cannot be read, the stopwatches are not kept: they work, and
/// nothing is written.
fn no_boot() {
    let (window, clock) = stopwatch_window();
    let directory = scratch("stopwatch-no-boot");
    let file = gio::File::for_path(directory.path().join("stopwatches"));
    let face = window.stopwatch();
    // A directory where the file is: there, and not readable.
    let unread = directory.path().join("unread");
    std::fs::create_dir(&unread).unwrap_or_else(|error| panic!("{}", said(&error)));
    ended(
        "the three readings",
        [
            face.keep_in(
                file.clone(),
                gio::File::for_path(directory.path().join("missing")),
            ),
            face.keep_in(file, file_holding(&directory, "boot_id", "not a boot\n")),
            face.keep_in(
                gio::File::for_path(&unread),
                file_holding(&directory, "good_boot_id", BOOT),
            ),
        ],
    );
<<<<<<< 0f483eae02
||||||| 9cf6fc58702b
    let mut waited = std::time::Duration::ZERO;
    while waited < TENTH * 5 {
        settled();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the three reads of the boot's identity and the file to fail; the event would be the face's word that its reading ended, which it does not give"
        )]
        std::thread::sleep(TENTH);
        waited += TENTH;
    }
=======
    let mut waited = std::time::Duration::ZERO;
    while waited < TENTH * 5 {
        bus_drained();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the three reads of the boot's identity and the file to fail; the event would be the face's word that its reading ended, which it does not give"
        )]
        std::thread::sleep(TENTH);
        waited += TENTH;
    }
>>>>>>> caa90019f4
    assert!(!face.is_kept());
    let item = first(&window);
    item.primary();
    clock.advance(SECOND);
    assert_eq!(item.elapsed(), Some(SECOND));
    face.flush();
    assert!(!directory.path().join("stopwatches").exists());
    assert!(unread.is_dir(), "left alone");
    window.destroy();
}

/// While the kernel would not say the time since boot, a stopwatch is
/// neither started nor lapped nor counted, and shows the time it showed;
/// once it says it again, the stopwatch works as before.
fn boot_withheld() {
    let (window, clock) = stopwatch_window();
    let item = first(&window);
    item.primary();
    clock.advance(SECOND);
    item.redraw();
    let shown = time(&item);
    clock.withhold_boot(true);
    assert_eq!(item.elapsed(), None);
    clock.advance(SECOND);
    item.redraw();
    item.lap();
    item.primary();
    assert_eq!(time(&item), shown, "nothing is drawn without a time");
    assert!(item.laps().is_empty(), "no lap without a time");
    assert_eq!(item.state(), State::Running, "not paused without a time");
    clock.withhold_boot(false);
    item.redraw();
    assert_eq!(item.elapsed(), Some(SECOND * 2));
    assert_ne!(time(&item), shown);
    window.destroy();
}

/// A paused stopwatch of two seconds, named, as a file keeps it.
fn kept_paused() -> Named {
    Named {
        id: "0123456789abcdef0123456789abcdef".to_owned(),
        name: "Tea".to_owned(),
        colour: Some(Accent::Orange),
        kept: Kept {
            state: State::Stopped,
            counted: SECOND * 2,
            started: None,
            laps: Vec::new(),
        },
    }
}

/// The text on the clipboard of a widget's display.
fn clipboard_text(widget: &impl IsA<gtk::Widget>) -> Option<String> {
    glib::MainContext::default()
        .block_on(widget.clipboard().read_text_future())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .map(|text| text.to_string())
}

/// Runs the main context for twice the time the changes settle in: what a
/// write that is not to happen would be made in.
fn settles_twice() {
    ran_for(SETTLE * 2);
}

/// A page outside a window: without a stopwatch its controls and its menu
/// do nothing; given one, it is shown once however often it is given, its
/// laps are copied without a toast to say so; let go of, it follows the
/// stopwatch no more.
fn page_alone() {
    let clock = clock();
    let page: StopwatchPage = glib::Object::new();
    let deleted = Rc::new(Cell::new(0_u32));
    page.connect_delete(glib::clone!(
        #[strong]
        deleted,
        move |_, _| deleted.set(deleted.get() + 1)
    ));
    page.primary();
    page.secondary();
    assert_eq!(page.state(), State::Reset);
    page.clipboard().set_text("before");
    page.copy_laps();
    assert_eq!(clipboard_text(&page).as_deref(), Some("before"));
    let directory = scratch("stopwatch-page-alone");
    let file = gio::File::for_path(directory.path().join("laps.csv"));
    glib::MainContext::default().block_on(page.export_to(&file));
    assert!(!directory.path().join("laps.csv").exists());
    page.export_laps();
    bus_drained();
    assert!(choosers().is_empty(), "no file asked for");
    act(&page, "stopwatch.delete", None);
    assert_eq!(deleted.get(), 0);

    let item = StopwatchItem::new(&clock);
    let shown = Rc::new(Cell::new(0_u32));
    page.connect_item_notify(glib::clone!(
        #[strong]
        shown,
        move |_| shown.set(shown.get() + 1)
    ));
    page.set_item(Some(&item));
    page.set_item(Some(&item));
    assert_eq!(shown.get(), 1, "the same stopwatch again is no change");
    item.primary();
    clock.advance(SECOND * 2);
    item.lap();
    item.primary();
    page.copy_laps();
    assert_eq!(
        clipboard_text(&page).as_deref(),
        Some("Lap\tLap time\tTotal\n1\t0:00:02.0\t0:00:02.0\n")
    );
    act(&page, "stopwatch.delete", None);
    assert_eq!(deleted.get(), 1);

    page.set_item(None::<&StopwatchItem>);
    assert_eq!(page.state(), State::Reset);
    item.set_name("Tea");
    let title: adw::WindowTitle = part(&page, "title");
    assert_eq!(
        title.title(),
        "Stopwatch",
        "a stopwatch let go of is not followed"
    );
}

/// A face outside a window: a hundred stopwatches at most, and no dialog
/// beyond them; one deleted is gone at once, as no toast can offer Undo; a
/// face never attached to a clock reads the stopwatches kept but shows
/// none.
fn stopwatches_alone() {
    let clock = clock();
    let face: StopwatchFace = glib::Object::new();
    face.attach(&clock);
    for _ in 1..LIMIT {
        assert!(face.add().is_some());
    }
    assert!(face.add().is_none(), "no stopwatch beyond the limit");
    assert_eq!(face.stopwatches().len(), LIMIT);
    let item = face.stopwatches().remove(0);
    assert!(
        face.delete(std::slice::from_ref(&item)).is_none(),
        "no toast outside a window"
    );
    assert_eq!(face.stopwatches().len(), LIMIT - 1, "gone at once");
    assert!(face.delete(&[]).is_none(), "nothing to delete");
    face.remove("no stopwatch's");
    assert_eq!(
        face.stopwatches().len(),
        LIMIT - 1,
        "none of that identifier"
    );
    assert!(face.add().is_some());
    assert!(face.activate_new().is_none(), "at the limit, no dialog");

    let directory = scratch("stopwatch-unattached");
    let file = gio::File::for_path(directory.path().join("stopwatches"));
    std::fs::write(
        directory.path().join("stopwatches"),
        &atomos_clocks::stopwatches::written(&[kept_paused()])[..],
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let unattached: StopwatchFace = glib::Object::new();
<<<<<<< 0f483eae02
    let _reading = unattached.keep_in(file, file_holding(&directory, "boot_id", BOOT));
    until("the stopwatches read", || unattached.is_kept());
    settled();
||||||| 9cf6fc58702b
    unattached.keep_in(file, file_holding(&directory, "boot_id", BOOT));
    until("the stopwatches read", || unattached.is_kept());
    settled();
=======
    unattached.keep_in(file, file_holding(&directory, "boot_id", BOOT));
    until_undrained("the stopwatches read", || unattached.is_kept());
    bus_drained();
>>>>>>> caa90019f4
    assert_eq!(unattached.stopwatches(), Vec::<StopwatchItem>::new());
}

/// A stopwatch changed before the file is read is not given up for those
/// kept: it stays first, those kept after it, but for a record that does
/// not read, and all are written.
fn changed_before_read() {
    let (window, _clock) = stopwatch_window();
    let directory = scratch("stopwatch-changed-first");
    let path = directory.path().join("stopwatches");
    let mut broken = record::stopwatch_record(&kept_paused());
    broken.retain(|(key, _)| key != "state");
    let kept = records::written(&[broken, record::stopwatch_record(&kept_paused())]);
    std::fs::write(&path, &files::encoded(&kept)[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let face = window.stopwatch();
    let fresh = first(&window);
    let _reading = face.keep_in(
        gio::File::for_path(&path),
        file_holding(&directory, "boot_id", BOOT),
    );
    fresh.primary();
    until_undrained("the stopwatches read", || face.is_kept());
    let shown: Vec<String> = face
        .stopwatches()
        .iter()
        .map(StopwatchItem::identifier)
        .collect();
    assert_eq!(shown, vec![fresh.identifier(), kept_paused().id]);
    until_undrained("the stopwatches written", || face.is_written());
    let read = std::fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let written: Vec<String> = atomos_clocks::stopwatches::read(&read)
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .map(|named| named.id)
        .collect();
    assert_eq!(written, shown);
    window.destroy();
}

/// A stopwatch changed before a file of [`LIMIT`] stopwatches is read
/// stays, and the last of them is left out: no more are kept than a file
/// may hold.
fn changed_before_full() {
    let (window, _clock) = stopwatch_window();
    let directory = scratch("stopwatch-changed-before-full");
    let path = directory.path().join("stopwatches");
    let full: Vec<Named> = (0..LIMIT)
        .map(|index| Named {
            id: format!("{index:032x}"),
            ..kept_paused()
        })
        .collect();
    let kept = records::written(
        &full
            .iter()
            .map(record::stopwatch_record)
            .collect::<Vec<_>>(),
    );
    std::fs::write(&path, &files::encoded(&kept)[..])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let face = window.stopwatch();
    let fresh = first(&window);
    let _reading = face.keep_in(
        gio::File::for_path(&path),
        file_holding(&directory, "boot_id", BOOT),
    );
    fresh.primary();
    until_undrained("the stopwatches read", || face.is_kept());
    let shown: Vec<String> = face
        .stopwatches()
        .iter()
        .map(StopwatchItem::identifier)
        .collect();
    let mut expected = vec![fresh.identifier()];
    expected.extend(full.iter().take(LIMIT - 1).map(|named| named.id.clone()));
    assert_eq!(shown, expected);
    until_undrained("the stopwatches written", || face.is_written());
    let read = std::fs::read(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        atomos_clocks::stopwatches::read(&read).map(|kept| kept.len()),
        Ok(LIMIT),
        "the file written reads back"
    );
    window.destroy();
}

/// The names of the stopwatches a file holds.
fn names_kept(path: &Path) -> Vec<String> {
    let read = std::fs::read(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_clocks::stopwatches::read(&read)
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .map(|named| named.name)
        .collect()
}

/// Runs the main context, with `held` the thread's own, until the write
<<<<<<< 0f483eae02
/// of a change that settles is begun there: the settling's timer, on the
/// main context, begins it, and its first step is put on `held`, the
/// thread's own context then; the write stays under way until `held` is
/// run.
||||||| 9cf6fc58702b
/// of a change that settles is begun there: the write stays under way until
/// `held` is run.
=======
/// of a change that settles is begun there: the write stays under way until
/// `held` is run. The change settles on a timer of the main context, whose
/// dispatch begins the write: its future, spawned on `held`, the thread's
/// own, is ready there at once.
>>>>>>> caa90019f4
fn write_begun_on(held: &glib::MainContext) {
<<<<<<< 0f483eae02
    held.with_thread_default(|| until("the write begun", || held.pending()))
||||||| 9cf6fc58702b
    held.with_thread_default(|| {
        let context = glib::MainContext::default();
        // The kit's wait would add its tick to `held`, the thread's own
        // context now, and find it pending at once: the look is by hand.
        let within = Within::new(Timeout::Answer.duration());
        while !held.pending() {
            assert!(!within.passed(), "the write did not begin in time");
            context.iteration(false);
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the write's first step to complete onto the held context; the event would be that context's own wakeup, which a wait on the default context does not see"
            )]
            std::thread::sleep(TENTH / 10);
        }
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
=======
    held.with_thread_default(|| until_undrained("the write begun", || held.pending()))
>>>>>>> caa90019f4
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

<<<<<<< 0f483eae02
/// Runs `held`, the thread's own meanwhile, until `done` holds, an
/// answer's bound at most: woken by its own wakeup -- a step's end a worker
/// puts there -- or by the bound (`main_loop::waited_on`).
fn until_on(held: &glib::MainContext, what: &str, done: impl Fn() -> bool) {
    held.with_thread_default(|| main_loop::waited_on(held, Timeout::Answer, done))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .unwrap_or_else(|missed| panic!("{what} {}", said(&missed)));
||||||| 9cf6fc58702b
/// Runs `held`, the thread's own meanwhile, until nothing is pending.
fn ran_dry(held: &glib::MainContext) {
    held.with_thread_default(|| while held.iteration(false) {})
        .unwrap_or_else(|error| panic!("{}", said(&error)));
=======
/// Runs `held`, the thread's own meanwhile, until nothing is pending.
fn ran_dry(held: &glib::MainContext) {
    held.with_thread_default(|| drained_on(held))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
>>>>>>> caa90019f4
}

/// A change that settles while a write is under way waits for it, and is
/// written after it. The first write is begun on a context of its own,
/// which runs only once the second change has settled.
fn written_in_turn() {
    let (window, _clock) = stopwatch_window();
    let directory = scratch("stopwatch-in-turn");
    let path = directory.path().join("stopwatches");
    keep_in_files(
        &window,
        &gio::File::for_path(&path),
        &file_holding(&directory, "boot_id", BOOT),
    );
    let face = window.stopwatch();
    let item = first(&window);
    item.set_name("Tea");
    let held = glib::MainContext::new();
    write_begun_on(&held);
    item.set_name("Coffee");
    settles_twice();
    assert!(
        !path.exists(),
        "the second change waits for the first write"
    );
<<<<<<< 0f483eae02
    // The first write's steps go to `held`, which the test runs itself: its
    // end comes back there, woken by its worker. The second is begun on the
    // main context once its change settled, and ends there.
    until_on(&held, "the first write's end", || !face.is_writing());
    assert_eq!(names_kept(&path), ["Tea"]);
    until("the stopwatches written", || face.is_written());
||||||| 9cf6fc58702b
    // The write's steps go to `held`, which the test runs itself: a wait on
    // the default context is not woken by them.
    let within = Within::new(Timeout::Answer.duration());
    loop {
        ran_dry(&held);
        if face.is_written() {
            break;
        }
        assert!(!within.passed(), "the stopwatches were not written in time");
        glib::MainContext::default().iteration(false);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the write's steps on the held context, which the test runs itself, to end; the event would be that context's own wakeup, which a wait on the default context does not see"
        )]
        std::thread::sleep(TENTH / 10);
    }
=======
    // The first write's steps go to `held`, which the test runs itself, the
    // thread's own: its worker writes the file and comes back onto `held`,
    // which that wakes. Something ready there once the file is written is
    // the worker's return, and what it makes ready -- `held` had nothing
    // else -- and run dry, the write is ended, and the second is scheduled
    // on the main context.
    held.with_thread_default(|| {
        until_undrained_on(&held, "the first write back on its context", || {
            path.exists() && held.pending()
        });
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    ran_dry(&held);
    until_undrained("the stopwatches written", || face.is_written());
>>>>>>> caa90019f4
    assert_eq!(names_kept(&path), ["Coffee"]);
    window.destroy();
}

/// A flush waits for a write under way no longer than its bound, then
/// writes what changed since. The write is begun on a context of its own,
/// which nothing runs after, so that it stays under way, as one on a disk
/// that does not answer would.
fn flush_bounded() {
    let (window, _clock) = stopwatch_window();
    let directory = scratch("stopwatch-flush-bounded");
    let path = directory.path().join("stopwatches");
    keep_in_files(
        &window,
        &gio::File::for_path(&path),
        &file_holding(&directory, "boot_id", BOOT),
    );
    let face = window.stopwatch();
    let item = first(&window);
    item.set_name("Tea");
    let held = glib::MainContext::new();
    write_begun_on(&held);
    item.set_name("Coffee");
    face.flush();
    assert_eq!(names_kept(&path), ["Coffee"]);
    assert!(
        face.is_writing() && !face.is_written(),
        "the write left on its own context is still under way"
    );
    window.destroy();
}

/// Where the file cannot be written -- a file stands where its directory
/// is to be -- neither a write nor a flush writes anything, and what
/// stands there is left as it is.
fn unwritable() {
    let (window, _clock) = stopwatch_window();
    let directory = scratch("stopwatch-unwritable");
    let state = directory.path().join("state");
    keep_in_files(
        &window,
        &gio::File::for_path(state.join("stopwatches")),
        &file_holding(&directory, "boot_id", BOOT),
    );
    std::fs::write(&state, "in the way").unwrap_or_else(|error| panic!("{}", said(&error)));
    let face = window.stopwatch();
    let item = first(&window);
    item.primary();
    until_undrained("the write tried", || face.is_written());
    item.primary();
    face.flush();
    assert!(face.is_written());
    assert_eq!(
        std::fs::read_to_string(&state).ok().as_deref(),
        Some("in the way")
    );
    window.destroy();
}

/// A write waiting as the stopwatches stop being kept -- read again from a
/// file that cannot be read -- writes nothing.
fn given_up() {
    let (window, _clock) = stopwatch_window();
    let directory = scratch("stopwatch-given-up");
    let path = directory.path().join("stopwatches");
    let boot = file_holding(&directory, "boot_id", BOOT);
    keep_in_files(&window, &gio::File::for_path(&path), &boot);
    let face = window.stopwatch();
    first(&window).primary();
    let unread = directory.path().join("unread");
    std::fs::create_dir(&unread).unwrap_or_else(|error| panic!("{}", said(&error)));
<<<<<<< 0f483eae02
    let _reading = face.keep_in(gio::File::for_path(&unread), boot);
    until("the stopwatches no longer kept", || !face.is_kept());
||||||| 9cf6fc58702b
    face.keep_in(gio::File::for_path(&unread), boot);
    until("the stopwatches no longer kept", || !face.is_kept());
=======
    face.keep_in(gio::File::for_path(&unread), boot);
    until_undrained("the stopwatches no longer kept", || !face.is_kept());
>>>>>>> caa90019f4
    settles_twice();
    assert!(!path.exists(), "nothing written once they are not kept");
    window.destroy();
}

/// A write waiting as the window closes goes with the face: nothing is
/// written after.
fn closed_waiting() {
    let (window, _clock) = stopwatch_window();
    let directory = scratch("stopwatch-closed");
    let path = directory.path().join("stopwatches");
    keep_in_files(
        &window,
        &gio::File::for_path(&path),
        &file_holding(&directory, "boot_id", BOOT),
    );
    let face = window.stopwatch().downgrade();
    first(&window).primary();
    window.destroy();
    drop(window);
    bus_drained();
    assert!(face.upgrade().is_none(), "the face went with its window");
    settles_twice();
    assert!(!path.exists(), "nothing written after the window closed");
}

/// The file choosers GTK shows without a portal.
fn choosers() -> Vec<gtk::Window> {
    gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Window>().ok())
        .filter(|shown| shown.is_visible() && shown.type_().name() == "GtkFileChooserDialog")
        .collect()
}

/// Answers the file chooser GTK shows without a portal with `response`,
/// its folder `folder` where one is given.
#[expect(
    deprecated,
    reason = "GTK shows GtkFileChooserDialog where no portal answers, and its folder is set only through GtkFileChooser"
)]
fn chooser_answered(response: gtk::ResponseType, folder: Option<&Path>) {
    until_undrained("the file chooser shows", || !choosers().is_empty());
    for shown in choosers() {
        if let Some(folder) = folder {
            shown
                .dynamic_cast_ref::<gtk::FileChooser>()
                .unwrap_or_else(|| panic!("no file chooser"))
                .set_current_folder(Some(&gio::File::for_path(folder)))
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        shown.emit_by_name::<()>("response", &[&response.into_glib()]);
    }
    until_undrained("the file chooser closes", || choosers().is_empty());
}

/// Export Laps asks GTK's file chooser where to write: cancelled, or
/// failing, nothing is written, a failure said in the journal as a
/// warning; accepted, the laps are written in the folder chosen, under the
/// name offered.
fn exported_by_chooser() {
    let (window, clock) = stopwatch_window();
    let page = first_page(&window);
    act(&page, "stopwatch.primary", None);
    clock.advance(SECOND * 5);
    act(&page, "stopwatch.secondary", None);
    act(&page, "stopwatch.primary", None);
    let directory = scratch("stopwatch-chooser");
    let listed = || {
        std::fs::read_dir(directory.path())
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .count()
    };
    act(&page, "stopwatch.export-laps", None);
    chooser_answered(gtk::ResponseType::Cancel, Some(directory.path()));
    act(&page, "stopwatch.export-laps", None);
    chooser_answered(gtk::ResponseType::Close, Some(directory.path()));
    // GTK answers a chooser closed by its application as cancelled, which
    // is no dismissal by the person.
    let failure = journal::awaited(Sought::Failure("no file to export to"));
    assert_eq!(failure.priority(), Priority::Warning);
    bus_drained();
    assert_eq!(listed(), 0, "nothing exported unless a file is chosen");
    act(&page, "stopwatch.export-laps", None);
    chooser_answered(gtk::ResponseType::Accept, Some(directory.path()));
    let exported = directory.path().join("Stopwatch 2024-03-05.csv");
    until_undrained("the laps exported", || {
        std::fs::read_to_string(&exported).ok().as_deref()
            == Some("lap,lap seconds,total seconds\r\n1,5.000,5.000\r\n")
    });
    assert_eq!(listed(), 1);
    window.destroy();
}
