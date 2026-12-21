// SPDX-License-Identifier: GPL-3.0-or-later

//! The Resources page and the File Systems page: each graph's lines and
//! legend, a machine of one processor, a machine that cannot be read, and
//! the file systems listed and sorted.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_system_monitor::graph;
use atomos_system_monitor::resources_page::ResourcesPage;
use atomos_system_monitor_model::resources::Resources;
use atomos_system_monitor_model::sample::Source;

use super::source::Scripted;
use super::{descendants, labels, read, said, scripted, settled, window};

/// The tests of this module.
pub(crate) fn resources_tests() -> Vec<Test> {
    vec![
        Test::new("the_graphs_draw_what_was_measured", graphs),
        Test::new("a_machine_of_one_processor_names_it_cpu", one_processor),
        Test::new("an_unreadable_machine_is_said_once", unreadable),
        Test::new("the_file_systems_are_listed_by_directory", file_systems),
        Test::new("a_page_before_any_reading_says_not_available", unmeasured),
        Test::new("a_changed_count_of_processors_renews_the_legend", renewed),
    ]
}

/// The graphs of `window`'s Resources page, in their order.
fn graphs_of(window: &atomos_system_monitor::window::Window) -> Vec<graph::Graph> {
    descendants(window.resources_page().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<graph::Graph>().ok())
        .collect()
}

/// After three readings, each graph has its lines of one point a reading
/// after the first, and each legend says the latest.
fn graphs() {
    let window = scripted();
    read(&window);
    let drawn = graphs_of(&window);
    assert_eq!(drawn.len(), 4);
    let lines: Vec<usize> = drawn.iter().map(|graph| graph.lines().len()).collect();
    assert_eq!(lines, [4, 2, 2, 2]);
    let cpus: Vec<Vec<f64>> = drawn[0]
        .lines()
        .iter()
        .map(|line| line.values.clone())
        .collect();
    assert_eq!(cpus[0], [0.25, 0.35]);
    assert_eq!(cpus[3], [0.7, 0.8]);
    let texts = labels(&window.resources_page());
    for expected in [
        "CPU1",
        "CPU4",
        "35.0 %",
        "80.0 %",
        "6.4\u{a0}GB (37.5%) of 17.2\u{a0}GB\nCache 4.8\u{a0}GB",
        "1.1\u{a0}GB (25.0%) of 4.3\u{a0}GB",
        "2.5\u{a0}MB/s",
        "400.0\u{a0}kB/s",
        "10.2\u{a0}MB/s",
        "3.1\u{a0}MB/s",
    ] {
        assert!(
            texts.iter().any(|text| text == expected),
            "{expected:?} is not in {texts:?}"
        );
    }
    window.destroy();
}

/// A machine of one processor calls its line CPU, as upstream does.
fn one_processor() {
    let window = window(Some(Box::new(Scripted::with_cpus(1))));
    let texts = labels(&window.resources_page());
    assert!(texts.iter().any(|text| text == "CPU"), "{texts:?}");
    assert!(!texts.iter().any(|text| text == "CPU1"), "{texts:?}");
    window.destroy();
}

/// A machine that cannot be read is said once in a toast, however often
/// it is read.
fn unreadable() {
    let window = window(Some(Box::new(Scripted::unreadable())));
    read(&window);
    let toasts = descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(|label| label.label() == "The system's state could not be read")
        .count();
    assert_eq!(toasts, 1);
    assert_eq!(window.processes_page().rows().len(), 0);
    window.destroy();
}

/// The file systems, by directory; each column sorts them.
fn file_systems() {
    let window = scripted();
    let page = window.file_systems_page();
    let directories = || -> Vec<String> {
        page.rows()
            .iter()
            .map(atomos_system_monitor::file_system::FileSystem::directory)
            .collect()
    };
    assert_eq!(directories(), ["/", "/boot/efi", "/home"]);
    let rows = page.rows();
    assert_eq!(rows[2].device(), "rpool/home");
    assert_eq!(rows[2].kind(), "zfs");
    assert!((rows[2].fraction() - 0.3).abs() < 1e-9);
    WidgetExt::activate_action(&window, "win.show-page", Some(&"disks".to_variant()))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    settled();
    let texts = labels(&page);
    assert!(
        texts.iter().any(|text| text == "429.5\u{a0}GB"),
        "{texts:?}"
    );
    window.destroy();
}

/// A page shown what nothing was recorded in says its memory and swap
/// are not available, in upstream's words.
fn unmeasured() {
    let page: ResourcesPage = glib::Object::new();
    page.show(&Resources::new(graph::POINTS));
    let holder = gtk::Window::new();
    holder.set_child(Some(&page));
    holder.present();
    settled();
    let texts = labels(&page);
    holder.destroy();
    assert_eq!(
        texts
            .iter()
            .filter(|text| text.as_str() == "not available")
            .count(),
        2,
        "{texts:?}"
    );
}

/// A machine whose processors were four and are one -- one taken
/// offline -- names its one line CPU, its four entries gone.
fn renewed() {
    let window = scripted();
    let mut one = Scripted::with_cpus(1);
    let first = one
        .sample(false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let second = one
        .sample(false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut resources = Resources::new(graph::POINTS);
    resources.record(&first, &second);
    window.resources_page().show(&resources);
    let texts = labels(&window.resources_page());
    assert!(texts.iter().any(|text| text == "CPU"), "{texts:?}");
    assert!(!texts.iter().any(|text| text == "CPU4"), "{texts:?}");
    window.destroy();
}
