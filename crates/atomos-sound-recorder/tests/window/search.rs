// SPDX-License-Identifier: GPL-3.0-or-later

//! The search of the recordings (the rulebook, R23.4): opened by its
//! toggle or `Ctrl+F`, and by typing where there are recordings; the rows
//! it finds shown, the kit's no-results state where it finds none, a
//! rename followed; no search where there is nothing to search or a
//! recording is being made, and none left open over a new recording;
//! `Ctrl+F` at the compact width too, where the toggle hides; no handler
//! left behind by a row the search hid.

use adw::prelude::*;
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
use atomos_desktop_kit::layout::{MINIMUM_HEIGHT, MINIMUM_WIDTH};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::layout;
use atomos_sound_recorder::recording::Recording;
use atomos_sound_recorder::row::Row;
use atomos_sound_recorder::window::Window;

use super::recording::{finished, started};
use super::{act, drawn_and_named, part, places, scratch, settled, three, until, window};

/// The tests of this module.
pub(crate) fn search_tests() -> Vec<Test> {
    vec![
        Test::new("the_search_shows_the_recordings_it_finds", searched),
        Test::new(
            "the_search_is_only_where_there_is_something_to_search",
            unsearchable,
        ),
        Test::new(
            "the_search_opens_at_the_compact_width_and_closes_for_a_recording",
            narrow_then_recorded,
        ),
    ]
}

/// The names of the rows the search shows, in order: those it finds are
/// the list box's rows.
fn found_names(window: &Window) -> Vec<String> {
    window
        .rows()
        .into_iter()
        .map(|row| row.recording().name())
        .collect()
}

/// `Ctrl+F` opens the search with the focus in it; what is typed filters
/// the rows by name, any case; nothing found is the kit's no-results state
/// in upstream's words, drawn; a rename into the search shows its row;
/// closed, every row shows again, and Space typed into it is the search's.
fn searched() {
    let root = scratch("search-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    let toggle = part::<gtk::ToggleButton>(&window, "search_button");
    let bar = part::<gtk::SearchBar>(&window, "search_bar");
    let entry = part::<gtk::SearchEntry>(&window, "search_entry");
    assert!(toggle.is_visible());
    assert_eq!(
        bar.key_capture_widget().as_ref(),
        Some(window.upcast_ref::<gtk::Widget>()),
        "typing searches"
    );
    act(&window, "win.search", None);
    assert!(bar.is_search_mode() && toggle.is_active());
    assert!(entry.has_focus() || entry.focus_child().is_some());
    assert!(!window.play_pause(), "a space is the search's");
    entry.set_text("LECT");
    until("the search is heard", || {
        found_names(&window) == ["Lecture"]
    });
    assert_eq!(window.page(), "recordings");
    entry.set_text("Interviews");
    until("nothing is found", || window.page() == "no-results");
    let none = part::<adw::ViewStack>(&window, "main_stack")
        .visible_child()
        .and_then(|child| child.downcast::<EmptyState>().ok())
        .unwrap_or_else(|| panic!("no empty state where nothing is found"));
    assert_eq!(
        (none.kind(), none.title(), none.description()),
        (
            Kind::NoResults,
            "No Results Found".to_owned(),
            "Try a different search".to_owned()
        )
    );
    drawn_and_named(&window, "no-results");
    super::interaction::narrowest(&window, "no-results");
    window.set_default_size(780, 480);
    let interview = window
        .recordings()
        .recordings()
        .into_iter()
        .find(|recording| recording.name() == "Interview")
        .unwrap_or_else(|| panic!("no Interview"));
    glib::MainContext::default()
        .block_on(window.recordings().rename(&interview, "Interviews.ogg"))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    until("the renamed row is found", || {
        found_names(&window) == ["Interviews"]
    });
    assert_eq!(window.page(), "recordings");
    toggle.set_active(false);
    settled();
    assert_eq!(
        found_names(&window),
        ["Interviews", "Lecture", "Recording 1"]
    );
    assert_eq!(window.page(), "recordings");
    window.destroy();
}

/// Without recordings the toggle is hidden, `Ctrl+F` and typing open
/// nothing; while a recording is made, typing searches nothing.
fn unsearchable() {
    let root = scratch("unsearchable-");
    let places = places(root.path());
    let window = window(&places);
    let toggle = part::<gtk::ToggleButton>(&window, "search_button");
    let bar = part::<gtk::SearchBar>(&window, "search_bar");
    assert!(!toggle.is_visible());
    assert!(bar.key_capture_widget().is_none());
    let _ = WidgetExt::activate_action(&window, "win.search", None);
    window.search();
    assert!(!bar.is_search_mode());
    started(&window);
    assert!(bar.key_capture_widget().is_none(), "not while recording");
    act(&window, "recorder.stop", None);
    finished(&window);
    until("the recording is listed", || window.rows().len() == 1);
    assert!(toggle.is_visible());
    assert!(bar.key_capture_widget().is_some());
    // The last recording deleted closes the search.
    act(&window, "win.search", None);
    assert!(bar.is_search_mode());
    act(&window.rows()[0], "recording.delete", None);
    settled();
    assert!(!bar.is_search_mode());
    assert!(!toggle.is_visible());
    window.destroy();
}

/// Whether `recording` has a handler of its property `property`'s
/// notification.
fn notified(recording: &Recording, property: &str) -> bool {
    let notify = glib::subclass::SignalId::lookup("notify", glib::Object::static_type())
        .unwrap_or_else(|| panic!("GObject has notify"));
    glib::signal::signal_has_handler_pending(
        recording,
        notify,
        Some(glib::Quark::from_str(property)),
        true,
    )
}

/// At 360 pixels the toggle hides, and `Ctrl+F` still opens the search; a
/// row the search hides leaves no handler on its recording; a recording
/// started closes the search, so that the new one is listed and opened
/// for its name, whatever the search was.
fn narrow_then_recorded() {
    let root = scratch("search-narrow-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    let toggle = part::<gtk::ToggleButton>(&window, "search_button");
    let bar = part::<gtk::SearchBar>(&window, "search_bar");
    let entry = part::<gtk::SearchEntry>(&window, "search_entry");
    let interview = window
        .recordings()
        .recordings()
        .into_iter()
        .find(|recording| recording.name() == "Interview")
        .unwrap_or_else(|| panic!("no Interview"));
    assert!(notified(&interview, "peaks-state"), "its row follows it");
    assert_eq!(
        layout::fits(&window, MINIMUM_WIDTH, MINIMUM_HEIGHT),
        Vec::<String>::new()
    );
    until("the window is narrow", || window.narrow());
    assert!(!toggle.is_visible(), "the title keeps its width");
    act(&window, "win.search", None);
    assert!(bar.is_search_mode(), "Ctrl+F searches at the compact width");
    entry.set_text("Lect");
    until("the search is heard", || {
        found_names(&window) == ["Lecture"]
    });
    assert!(
        !notified(&interview, "peaks-state"),
        "a hidden row leaves no handler"
    );
    assert!(notified(&interview, "name"), "the search follows its name");
    window.set_default_size(780, 480);
    started(&window);
    assert!(!bar.is_search_mode(), "a recording closes the search");
    act(&window, "recorder.stop", None);
    finished(&window);
    until("the new recording is opened for its name", || {
        window.rows().len() == 4 && window.rows().iter().any(Row::editing)
    });
    assert!(
        notified(&interview, "peaks-state"),
        "shown again, followed again"
    );
    // Taken from the list, it is let go.
    let lecture = window
        .recordings()
        .recordings()
        .into_iter()
        .find(|recording| recording.name() == "Lecture")
        .unwrap_or_else(|| panic!("no Lecture"));
    assert!(window.recordings().remove(&lecture));
    settled();
    assert!(
        !notified(&lecture, "name"),
        "an unlisted recording is let go"
    );
    window.destroy();
}
