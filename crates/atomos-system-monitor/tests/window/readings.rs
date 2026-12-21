// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's readings: the timer's rhythm, a refresh without a source,
//! a reading that panics, a sample too soon after the last one, the file
//! systems unreadable, processes the list cannot hold, and the sampler.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_system_monitor::graph;
use atomos_system_monitor::sampler::Sampler;
use atomos_system_monitor::window::Window;

use super::source::Scripted;
use super::{descendants, fresh_settings, read, registered, until, window};

/// The tests of this module.
pub(crate) fn readings_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_window_without_a_source_reads_nothing",
            refreshed_sourceless,
        ),
        Test::new("a_reading_that_panics_is_passed_over", panicking),
        Test::new("a_refresh_asked_while_reading_follows_it", queued),
        Test::new("the_timer_reads_the_table_every_third_time", timed),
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

/// The timer reads the system each period, the table every third
/// reading: by the seventh, the build that ended after the fourth is
/// gone from the list.
fn timed() {
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        Some(Box::new(Scripted::new())),
    );
    window.present();
    // The program's own pace, a hundred times faster.
    window.start(atomos_system_monitor::window::PERIOD / 100);
    until("the table of the seventh reading is shown", || {
        processor_points(&window) >= 6 && window.processes_page().rows().len() == 2
    });
    assert_eq!(window.file_systems_page().rows().len(), 3);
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

/// Readings a fifth of a second apart: a table measured against a base
/// less than half a second old is not shown, so a process's share is
/// never measured over hundredths of a second. Tables come with the
/// first, fourth and seventh readings; the build ends after the fourth,
/// so the fifth and sixth, which no longer list it, are not shown, and
/// the seventh is.
fn table_too_soon() {
    let window = window(Some(Box::new(Scripted::spaced(20))));
    let names = || -> Vec<String> {
        window
            .processes_page()
            .rows()
            .iter()
            .map(atomos_system_monitor::process::Process::name)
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
/// are read; the graphs go on.
fn unreadable_file_systems() {
    let window = window(Some(Box::new(Scripted::file_systems_unreadable())));
    read(&window);
    assert_eq!(shown(&window, "The system's state could not be read"), 1);
    assert_eq!(window.file_systems_page().rows().len(), 0);
    assert_eq!(processor_points(&window), 2);
    window.destroy();
}

/// Processes the list cannot hold are said once while they are left out.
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
    window.destroy();
}

/// The sampler names the person whose processes it reads.
fn sampler() {
    let sampler = Sampler::new(Box::new(Scripted::new()));
    assert_eq!(sampler.own_uid(), super::source::ADA);
    assert_eq!(format!("{sampler:?}"), "Sampler { own_uid: 1000, .. }");
}
