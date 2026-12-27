// SPDX-License-Identifier: GPL-3.0-or-later

//! The preferences: drawn and named at the window's size and at the
//! smallest, opened on the window's page, and each row bound to its
//! setting both ways -- a row changed writes its setting, a setting changed
//! moves its row -- with the effect on the window it has.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, layout, picture};
use atomos_layout::MINIMUM_SIZE;
use atomos_system_monitor::preferences::{self, Preferences};
use atomos_system_monitor::settings::keys;
use atomos_system_monitor::window::Window;

use super::{drained, golden, said, scripted};

/// The tests of this module.
pub(crate) fn preferences_tests() -> Vec<Test> {
    vec![
        Test::new("the_preferences_are_drawn_and_named", drawn),
        Test::new("the_preferences_speak_german", german_preferences),
        Test::new(
            "the_preferences_fit_the_smallest_window",
            smallest_preferences,
        ),
        Test::new(
            "the_preferences_open_on_the_window_s_page",
            opened_on_the_page,
        ),
        Test::new("each_switch_writes_its_setting_and_follows_it", switches),
        Test::new("each_interval_is_kept_in_milliseconds", intervals),
        Test::new("the_chart_data_points_reach_every_graph", data_points),
        Test::new(
            "preferences_over_another_window_show_nothing",
            another_window,
        ),
    ]
}

/// The switches and the settings they are bound to.
const SWITCHED: [&str; 7] = [
    keys::RESOURCES_MEMORY_IN_IEC,
    keys::NETWORK_IN_BITS,
    keys::NETWORK_TOTAL_IN_BITS,
    keys::SMOOTH_REFRESH,
    keys::KILL_DIALOG,
    keys::SOLARIS_MODE,
    keys::PROCESS_MEMORY_IN_IEC,
];

/// The preferences shown over `window`, open: they hold the focus, which
/// they take as their sheet opens, on their second frame. A window resized
/// before then opened them in its new shape, as a bottom sheet that passed
/// the focus through the update interval's text (measurement 0201).
fn shown_preferences(window: &Window) -> Preferences {
    preferences::present(window.upcast_ref());
    let shown = window
        .visible_dialog()
        .and_downcast::<Preferences>()
        .unwrap_or_else(|| panic!("the preferences are not shown"));
    picture::dialog_opened(&shown).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    shown
}

/// `window` with its preferences, drawn and named, compared with the
/// goldens of `name`.
fn compared_preferences(window: &Window, name: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("preferences", &format!("{name}.png")))
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden("preferences", &format!("{name}.txt")))
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{name}"
    );
}

/// The preferences at the window's own size: every page's rows named.
fn drawn() {
    let window = scripted();
    let preferences = shown_preferences(&window);
    compared_preferences(&window, "resources");
    preferences.set_visible_page_name("processes");
    compared_preferences(&window, "processes");
    preferences.set_visible_page_name("disks");
    compared_preferences(&window, "file-systems");
    preferences.close();
    window.destroy();
}

/// At the smallest size the preferences are a bottom sheet that fits.
fn smallest_preferences() {
    let window = scripted();
    let _preferences = shown_preferences(&window);
    assert_eq!(
        layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
        Vec::<String>::new()
    );
    compared_preferences(&window, "narrow");
    window.destroy();
}

/// The preferences in German, drawn and named (the rulebook, R15.3).
fn german_preferences() {
    super::pages::in_german(|| {
        let window = scripted();
        let preferences = shown_preferences(&window);
        compared_preferences(&window, "german");
        preferences.close();
        drained();
        window.destroy();
    });
}

/// The preferences open on the page of the page the window shows, as
/// upstream's do.
fn opened_on_the_page() {
    let window = scripted();
    for page in ["processes", "disks", "resources"] {
        WidgetExt::activate_action(&window, "win.show-page", Some(&page.to_variant()))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let preferences = shown_preferences(&window);
        assert_eq!(preferences.visible_page_name().as_deref(), Some(page));
        preferences.close();
        drained();
    }
    window.destroy();
}

/// Each switch writes its setting the moment it is changed (R8.3), and
/// follows a setting changed elsewhere.
fn switches() {
    let window = scripted();
    let preferences = shown_preferences(&window);
    let settings = window.settings();
    for key in SWITCHED {
        let row = preferences
            .switch(key)
            .unwrap_or_else(|| panic!("no switch shows {key}"));
        let before = settings.boolean(key);
        assert_eq!(row.is_active(), before, "{key}");
        row.set_active(!before);
        assert_eq!(settings.boolean(key), !before, "{key}");
        settings
            .set_boolean(key, before)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(row.is_active(), before, "{key}");
    }
    assert!(preferences.switch(keys::CURRENT_TAB).is_none());
    // How the graphs are drawn is view state, the Resources page's view
    // options, never a preference (R23.10).
    for key in [
        keys::CPU_SMOOTH_GRAPH,
        keys::CPU_STACKED_AREA_CHART,
        keys::LOGARITHMIC_SCALE,
    ] {
        assert!(preferences.switch(key).is_none(), "{key}");
    }
    preferences.close();
    window.destroy();
}

/// The intervals are shown in seconds and kept in milliseconds, each
/// within its key's range.
fn intervals() {
    let window = scripted();
    let preferences = shown_preferences(&window);
    let settings = window.settings();
    for (key, shown, kept, lowest) in [
        (keys::GRAPH_UPDATE_INTERVAL, 2.55, 2550, 0.5),
        (keys::UPDATE_INTERVAL, 4.25, 4250, 1.0),
        (keys::DISKS_INTERVAL, 7.0, 7000, 1.0),
    ] {
        let row = preferences
            .interval(key)
            .unwrap_or_else(|| panic!("no row shows {key}"));
        row.set_value(shown);
        assert_eq!(settings.int(key), kept, "{key}");
        settings
            .set_int(key, 12_000)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert!((row.value() - 12.0).abs() < 1e-9, "{key}");
        row.set_value(0.0);
        assert!((row.value() - lowest).abs() < 1e-9, "{key}");
        assert_eq!(f64::from(settings.int(key)), lowest * 1000.0, "{key}");
        settings.reset(key);
    }
    assert!(preferences.interval(keys::CPU_COLOURS).is_none());
    preferences.close();
    window.destroy();
}

/// The scale of the chart's points writes its setting, which every graph
/// holds its points by.
fn data_points() {
    let window = scripted();
    let preferences = shown_preferences(&window);
    let settings = window.settings();
    let scale = preferences.data_points();
    assert!((scale.value() - 60.0).abs() < 1e-9);
    scale.set_value(120.4);
    assert_eq!(settings.int(keys::GRAPH_DATA_POINTS), 120);
    settings
        .set_int(keys::GRAPH_DATA_POINTS, 30)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!((scale.value() - 30.0).abs() < 1e-9);
    let graphs: Vec<i32> = super::descendants(window.resources_page().upcast_ref())
        .into_iter()
        .filter_map(|widget| {
            widget
                .downcast::<atomos_system_monitor::graph::Graph>()
                .ok()
        })
        .map(|graph| graph.points())
        .collect();
    assert_eq!(graphs, [30, 30, 30, 30]);
    settings.reset(keys::GRAPH_DATA_POINTS);
    preferences.close();
    window.destroy();
}

/// The preferences are the System Monitor's window's alone: over any
/// other window, nothing is shown.
fn another_window() {
    let other = adw::ApplicationWindow::new(&super::registered());
    other.present();
    preferences::present(other.upcast_ref());
    drained();
    assert!(other.visible_dialog().is_none());
    other.destroy();
}
