// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's readings: the timers' rhythms and their intervals' changes,
//! a refresh without a source, a reading that panics, a sample too soon
//! after the last one, the files the columns shown ask for, the file
//! systems unreadable, processes the list cannot hold, and the sampler.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::PoisonError;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_journal::Priority;
use atomos_system_monitor::graph;
use atomos_system_monitor::sampler::Sampler;
use atomos_system_monitor::settings::keys;
use atomos_system_monitor::window::Window;
use atomos_system_monitor_model::processes::Column;
use atomos_system_monitor_model::sample::{Extra, Extras};

use super::source::Scripted;
use super::{descendants, fresh_settings, read, registered, said, until, window};

/// The tests of this module.
pub(crate) fn readings_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_window_without_a_source_reads_nothing",
            refreshed_sourceless,
        ),
        Test::new("a_reading_that_panics_is_passed_over", panicking),
        Test::new("a_refresh_asked_while_reading_follows_it", queued),
        Test::new("each_reading_keeps_its_own_interval", timed),
        Test::new("a_changed_interval_restarts_its_timer", interval_changed),
        Test::new(
            "the_readings_pause_while_the_window_is_suspended_and_catch_up_on_its_return",
            suspended,
        ),
        Test::new("the_columns_shown_ask_for_their_files", extras),
        Test::new("a_busy_monitor_reads_its_table_less_often", smoothed),
        Test::new("a_sample_too_soon_adds_no_graph_point", too_soon),
        Test::new("a_table_too_soon_keeps_the_last_one", table_too_soon),
        Test::new("a_file_system_that_does_not_answer_holds_up_nothing", held),
        Test::new(
            "unreadable_file_systems_are_said_once",
            unreadable_file_systems,
        ),
        Test::new("processes_left_out_are_said_once", omitted),
        Test::new("the_sampler_says_whose_it_is", sampler),
    ]
}

/// The labels under `window` whose text is `text`, as its toasts show.
fn shown(window: &Window, text: &str) -> usize {
    descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(|label| label.label() == text)
        .count()
}

/// The points of the processors' graph's first line; none before the
/// graphs are drawn.
fn processor_points(window: &Window) -> usize {
    descendants(window.resources_page().upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<graph::Graph>().ok())
        .and_then(|graph| graph.lines().first().map(|line| line.values.len()))
        .unwrap_or(0)
}

/// A refresh of a window without a source starts no reading.
fn refreshed_sourceless() {
    let window = window(None);
    window.refresh();
    assert!(!window.is_reading());
    window.destroy();
}

/// The third reading panics on its worker: the window goes on, and the
/// next reading is shown.
fn panicking() {
    let window = window(Some(Box::new(Scripted::panicking_at(3))));
    read(&window);
    assert!(!window.is_reading());
    read(&window);
    assert_eq!(processor_points(&window), 2);
    assert_eq!(window.processes_page().rows().len(), 3);
    window.destroy();
}

/// A refresh asked while a reading runs is made after it: two readings
/// from two refreshes in a row.
fn queued() {
    let window = window(Some(Box::new(Scripted::new())));
    window.refresh();
    window.refresh();
    until("both readings are shown", || {
        !window.is_reading() && processor_points(&window) == 3
    });
    window.destroy();
}

/// The timers read at the shortest intervals the schema allows: the
/// graphs twice a second, the table and the file systems each second. The
/// graphs gain their points, and the build that ended after the fourth
/// reading leaves the list.
fn timed() {
    let settings = fresh_settings();
    settings
        .set_int(keys::GRAPH_UPDATE_INTERVAL, 500)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_int(keys::UPDATE_INTERVAL, 1000)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settings
        .set_int(keys::DISKS_INTERVAL, 1000)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = Window::new(&registered(), &settings, Some(Box::new(Scripted::new())));
    window.present();
    window.start();
    until("the table without the build is shown", || {
        processor_points(&window) >= 4 && window.processes_page().rows().len() == 2
    });
    assert_eq!(window.file_systems_page().rows().len(), 3);
    assert_eq!(window.table_interval(), 1000);
    window.destroy();
}

/// A changed interval restarts its reading's timer at once, the table's
/// with the smooth refresh begun anew; one changed before the window
/// started starts no timer.
fn interval_changed() {
    let settings = fresh_settings();
    let window = Window::new(&registered(), &settings, Some(Box::new(Scripted::new())));
    window.present();
    settings
        .set_int(keys::UPDATE_INTERVAL, 4000)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(window.table_interval(), 4000);
    assert!(!window.is_reading(), "no timer read before the start");
    window.start();
    until("the first table is shown", || {
        !window.processes_page().rows().is_empty()
    });
    settings
        .set_int(keys::GRAPH_UPDATE_INTERVAL, 500)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let points = processor_points(&window);
    until("the graphs read at the new interval", || {
        processor_points(&window) >= points + 2
    });
    settings
        .set_int(keys::UPDATE_INTERVAL, 1000)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(window.table_interval(), 1000);
    settings
        .set_int(keys::DISKS_INTERVAL, 2000)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
}

/// Runs the main context for `long`, as a person leaves a window alone:
/// each of its sources dispatched as it comes due, until a timer at the
/// end.
fn left_alone(long: Duration) {
    let context = glib::MainContext::default();
    let over = Rc::new(Cell::new(false));
    let ending = over.clone();
    let _timer = glib::timeout_add_local_once(long, move || ending.set(true));
    while !over.get() {
        context.iteration(true);
    }
}

/// Suspended, the window reads nothing and draws nothing new -- its
/// timers stopped, an interval changed meanwhile starting none -- and back,
/// it reads everything at once and goes on at its intervals. The
/// compositor's word is followed: not suspended, it reads on; a window
/// started while suspended reads once it is back.
fn suspended() {
    let settings = fresh_settings();
    settings
        .set_int(keys::GRAPH_UPDATE_INTERVAL, 500)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = Window::new(&registered(), &settings, Some(Box::new(Scripted::new())));
    window.present();
    window.start();
    until("the graphs read twice", || processor_points(&window) >= 2);
    // The compositor says the window is not suspended: it reads on.
    window.notify("suspended");
    assert!(!window.is_paused());
    window.suspension_changed(true);
    assert!(window.is_paused());
    until("the reading under way is shown", || !window.is_reading());
    let points = processor_points(&window);
    settings
        .set_int(keys::GRAPH_UPDATE_INTERVAL, 600)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    left_alone(Duration::from_millis(1500));
    assert!(!window.is_reading(), "a reading while suspended");
    assert_eq!(
        processor_points(&window),
        points,
        "a point drawn while suspended"
    );
    window.suspension_changed(false);
    assert!(!window.is_paused());
    assert!(window.is_reading(), "no reading at the return");
    until("the graphs read at their interval again", || {
        processor_points(&window) >= points + 3
    });
    // Suspended twice over, or back when it was never paused: nothing
    // more to do.
    window.suspension_changed(true);
    window.suspension_changed(true);
    assert!(window.is_paused());
    window.destroy();
    let later = Window::new(
        &registered(),
        &fresh_settings(),
        Some(Box::new(Scripted::new())),
    );
    later.present();
    later.suspension_changed(true);
    later.start();
    assert!(later.is_paused());
    assert!(!later.is_reading(), "a window started suspended read");
    later.suspension_changed(false);
    assert!(later.is_reading());
    until("the first reading is shown", || !later.is_reading());
    later.destroy();
}

/// A reading asks for the files beyond those every table reads only where
/// a column shown needs them: none at first, the writable memory once its
/// column is shown, and the control group's beside it.
fn extras() {
    let machine = Scripted::new();
    let wanted = machine.wanted();
    let window = window(Some(Box::new(machine)));
    let last = || {
        wanted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .copied()
            .unwrap_or_default()
    };
    assert_eq!(last().extras, Extras::default());
    assert!(last().processes);
    for word in ["writable-memory", "control-group"] {
        WidgetExt::activate_action(&window, &format!("processes.column-{word}"), None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    read(&window);
    assert_eq!(
        last().extras,
        [Extra::Writable, Extra::ControlGroup].into_iter().collect()
    );
    let firefox = window
        .processes_page()
        .rows()
        .into_iter()
        .find(|row| row.pid() == super::source::FIREFOX)
        .unwrap_or_else(|| panic!("no firefox"));
    assert_eq!(firefox.text(Column::WritableMemory), "536.9\u{a0}MB");
    assert_eq!(
        firefox.text(Column::ControlGroup),
        "0::/scripted/firefox.scope"
    );
    window.destroy();
}

/// A monitor that takes more than a fifth of the machine reads its table
/// less often, a tenth longer each busy table after the first, as
/// upstream's smooth refresh; in Irix mode its share is still measured
/// against the whole machine; with the smooth refresh off, the table is
/// read at the interval the person chose again, and stays there however
/// busy the monitor is.
fn smoothed() {
    let window = window(Some(Box::new(Scripted::busy_self(160))));
    // The first table measures nothing, the second 40 %: one busy look is
    // a spike.
    assert_eq!(window.table_interval(), 3000);
    read(&window);
    assert_eq!(window.table_interval(), 3300);
    window
        .settings()
        .set_boolean(keys::SOLARIS_MODE, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    read(&window);
    assert_eq!(window.table_interval(), 3630);
    window
        .settings()
        .set_boolean(keys::SMOOTH_REFRESH, false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(window.table_interval(), 3000);
    read(&window);
    assert_eq!(window.table_interval(), 3000);
    window.destroy();
}

/// Samples a fifth of a second apart: two of them add no point to the
/// graphs, the third half a second after the first one recorded does.
fn too_soon() {
    let window = window(Some(Box::new(Scripted::spaced(20))));
    assert_eq!(processor_points(&window), 0);
    read(&window);
    assert_eq!(processor_points(&window), 0);
    read(&window);
    assert_eq!(processor_points(&window), 1);
    window.destroy();
}

/// Readings a fifth of a second apart, the table read each second and the
/// graphs each ten: a table measured against a base less than half a
/// second old is not shown, so a process's share is never measured over
/// hundredths of a second, and the graphs' longer interval holds no table
/// back. Tables come with the first, fourth and seventh
/// readings; the build ends after the fourth, so the fifth and sixth,
/// which no longer list it, are not shown, and the seventh is.
fn table_too_soon() {
    let window = window(Some(Box::new(Scripted::spaced(20))));
    let settings = window.settings();
    for (key, milliseconds) in [
        (keys::UPDATE_INTERVAL, 1000),
        (keys::GRAPH_UPDATE_INTERVAL, 10_000),
    ] {
        settings
            .set_int(key, milliseconds)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    assert_eq!(window.table_interval(), 1000);
    let names = || -> Vec<String> {
        window
            .processes_page()
            .rows()
            .iter()
            .map(|row| row.text(Column::Name))
            .collect()
    };
    for _ in 3..=6 {
        read(&window);
    }
    assert!(names().contains(&"cargo".to_owned()), "{:?}", names());
    read(&window);
    assert!(!names().contains(&"cargo".to_owned()), "{:?}", names());
    window.destroy();
}

/// A file system that does not answer holds up its own reading alone: the
/// graphs and the table go on, and a refresh is no wait.
fn held() {
    let (machine, hold) = Scripted::file_systems_held();
    let window = Window::new(&registered(), &fresh_settings(), Some(Box::new(machine)));
    window.present();
    for points in 0..3 {
        window.refresh();
        until("the reading is shown", || {
            processor_points(&window) == points
        });
    }
    assert_eq!(window.processes_page().rows().len(), 3);
    assert_eq!(window.file_systems_page().rows().len(), 0);
    assert!(window.is_reading(), "the file systems' reading waits");
    hold.release();
    until("the file systems are shown", || !window.is_reading());
    assert_eq!(window.file_systems_page().rows().len(), 3);
    window.destroy();
}

/// File systems that cannot be read are said once, however often they
/// are read, and warned of in the journal; the graphs go on.
fn unreadable_file_systems() {
    let window = window(Some(Box::new(Scripted::file_systems_unreadable())));
    read(&window);
    assert_eq!(shown(&window, "The system's state could not be read"), 1);
    let failure = journal::awaited(Sought::Failure("the system could not be read"));
    assert_eq!(failure.priority(), Priority::Warning);
    assert_eq!(window.file_systems_page().rows().len(), 0);
    assert_eq!(processor_points(&window), 2);
    window.destroy();
}

/// Processes the list cannot hold are said once while they are left out:
/// to the person, and in the journal, with their count.
fn omitted() {
    let window = window(Some(Box::new(Scripted::omitting(3))));
    read(&window);
    assert_eq!(
        shown(
            &window,
            "Not every process is listed: more run than the list holds"
        ),
        1
    );
    let message = "3 processes are not listed: more run than the list holds";
    let left_out = journal::awaited(Sought::Field("MESSAGE", message));
    assert_eq!(left_out.priority(), Priority::Warning);
    assert_eq!(journal::count(Sought::Field("MESSAGE", message)), 1);
    window.destroy();
}

/// The sampler names the person whose processes it reads.
fn sampler() {
    let sampler = Sampler::new(Box::new(Scripted::new()));
    assert_eq!(sampler.own_uid(), super::source::ADA);
    assert_eq!(format!("{sampler:?}"), "Sampler { own_uid: 1000, .. }");
}
