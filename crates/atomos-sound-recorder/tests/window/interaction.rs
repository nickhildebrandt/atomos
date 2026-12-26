// SPDX-License-Identifier: GPL-3.0-or-later

//! The window held to the rulebook's interaction patterns (§23): every
//! check of the test kit at once -- its primary menu, its key table, its
//! breakpoints, its page of the manual and its empty page at the smallest
//! size -- its other pages at that size, its keys -- Space and Delete the
//! window's own -- its size remembered, its preferences and its about
//! dialog.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::layout::{MINIMUM_HEIGHT, MINIMUM_WIDTH};
use atomos_desktop_kit::{about, program, window_state};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, conformance, layout, picture};
use atomos_sound_recorder::application::PROGRAM;
use atomos_sound_recorder::preferences::{self, Preferences};
use atomos_sound_recorder::recorder::Status;
use atomos_sound_recorder::settings::{AudioChannel, AudioProfile, AudioQuality, keys as setting};
use atomos_sound_recorder::window::Window;
use atomos_sound_recorder_model::profile::Profile;

use super::recording::{finished, kept, started, undo_clicked};
use super::rows::opened;
use super::{
    TONE, act, descendants, drained, fresh_settings, golden, names, part, places, registered, said,
    scratch, three, until,
};

/// The tests of this module.
pub(crate) fn interaction_tests() -> Vec<Test> {
    vec![
        Test::new("the_window_keeps_every_interaction_pattern", conforms),
        Test::new(
            "every_page_fits_the_smallest_size_in_every_shipped_language",
            every_language,
        ),
        Test::new("the_primary_menu_is_the_standard_group_alone", menu_kept),
        Test::new("the_empty_page_fits_the_smallest_size", empty_narrowest),
        Test::new("the_list_fits_the_smallest_size", list_narrowest),
        Test::new("the_recorder_fits_the_smallest_size", recorder_narrowest),
        Test::new(
            "a_row_s_options_fold_only_at_the_compact_width",
            folded_when_compact,
        ),
        Test::new("space_and_delete_act_on_the_focused_row_or_go_on", row_keys),
        Test::new(
            "space_and_delete_pause_resume_and_delete_a_recording",
            recorder_keys,
        ),
        Test::new(
            "the_preferences_choose_the_next_recording_s_format",
            preferences_chosen,
        ),
        Test::new(
            "the_preferences_show_only_over_the_recorder_s_window",
            preferences_elsewhere,
        ),
        Test::new("the_window_s_size_is_remembered", remembered),
        Test::new(
            "the_about_dialog_names_upstream_as_its_dialog_does",
            about_upstream,
        ),
    ]
}

/// The labels of `model`'s items, group by group.
fn labels(model: &gio::MenuModel) -> Vec<Vec<String>> {
    (0..model.n_items())
        .filter_map(|index| model.item_link(index, gio::MENU_LINK_SECTION))
        .map(|group| {
            (0..group.n_items())
                .filter_map(|index| {
                    group
                        .item_attribute_value(index, gio::MENU_ATTRIBUTE_LABEL, None)
                        .and_then(|label| label.get::<String>())
                })
                .collect()
        })
        .collect()
}

/// The window keeps every rule the test kit checks: its primary menu, its
/// key table with every common key -- Space and Delete rows without an
/// action, which the window handles -- its templates' breakpoints, its page
/// of the manual, and its empty page at the smallest size.
fn conforms() {
    let application = registered();
    let root = scratch("conforms-");
    let window = super::window(&places(root.path()));
    assert_eq!(
        conformance::violations(
            &PROGRAM,
            &application,
            &window,
            Path::new(env!("CARGO_MANIFEST_DIR"))
        ),
        Vec::<String>::new()
    );
    window.destroy();
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// The window at 360 by 294 in every language the Sound Recorder ships --
/// its empty page, its list of three recordings and a recording's row
/// opened -- fits and draws nothing GTK or libadwaita warns of (the test
/// kit's `conformance::every_language`). Each window's recordings are
/// kept until the test ends.
fn every_language() {
    let roots = std::cell::RefCell::new(Vec::new());
    let empty = || {
        let root = scratch("languages-");
        let window = super::window(&places(root.path()));
        roots.borrow_mut().push(root);
        window
    };
    let list = || {
        let root = scratch("languages-");
        let places = places(root.path());
        three(&places);
        let window = super::window(&places);
        roots.borrow_mut().push(root);
        window
    };
    let row = || {
        let (root, window, _) = opened("Interview");
        roots.borrow_mut().push(root);
        window
    };
    let views: [conformance::View<'_, Window>; 3] = [
        ("the empty page", &empty),
        ("the list", &list),
        ("a row opened", &row),
    ];
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &views,
    );
    assert_eq!(found, Vec::<String>::new());
}

/// The primary menu is the kit's standard group alone, each item with its
/// access key.
fn menu_kept() {
    let root = scratch("menu-");
    let window = super::window(&places(root.path()));
    let button = part::<gtk::MenuButton>(&window, "menu_button");
    let model = button
        .menu_model()
        .unwrap_or_else(|| panic!("no primary menu"));
    assert_eq!(
        labels(&model),
        [[
            "_Preferences",
            "_Keyboard Shortcuts",
            "_Help",
            "_About Sound Recorder"
        ]]
    );
    window.destroy();
}

/// The header of `window` at the compact width: Record its icon alone, its
/// words kept in its tooltip and accessible name, and the window's title
/// whole, not cut by an ellipsis.
fn compact_header(window: &Window, topic: &str) {
    let shown: Vec<gtk::Widget> = descendants(window.upcast_ref())
        .into_iter()
        .filter(gtk::Widget::is_mapped)
        .collect();
    let records: Vec<&gtk::Button> = shown
        .iter()
        .filter_map(|widget| widget.downcast_ref::<gtk::Button>())
        .filter(|button| button.action_name().as_deref() == Some("recorder.start"))
        .collect();
    let [record] = records.as_slice() else {
        panic!("{topic}: {} Record buttons shown", records.len());
    };
    assert_eq!(record.buildable_id().as_deref(), Some("record_icon_button"));
    assert_eq!(
        record.icon_name().as_deref(),
        Some("media-record-symbolic"),
        "{topic}: the icon alone"
    );
    assert_eq!(record.tooltip_text().as_deref(), Some("Record"), "{topic}");
    // GTK tells a test whether a name is set, not what it is: the template
    // gives it the tooltip's words.
    assert!(
        gtk::test_accessible_has_property(*record, gtk::AccessibleProperty::Label),
        "{topic}: Record has no accessible name"
    );
    let title = window.title().unwrap_or_else(|| panic!("no title"));
    let titles: Vec<&gtk::Label> = shown
        .iter()
        .filter(|widget| widget.ancestor(adw::HeaderBar::static_type()).is_some())
        .filter_map(|widget| widget.downcast_ref::<gtk::Label>())
        .filter(|label| label.label() == title)
        .collect();
    let [shown_title] = titles.as_slice() else {
        panic!("{topic}: the header shows the title {} times", titles.len());
    };
    assert!(
        !shown_title.layout().is_ellipsized(),
        "{topic}: the title is cut, {} pixels wide",
        shown_title.width()
    );
}

/// `window` given the smallest size, which it keeps without a warning, its
/// header compact, and its picture there compared with `topic`'s
/// `narrowest.png`.
pub(crate) fn narrowest(window: &Window, topic: &str) {
    assert_eq!(
        layout::fits(window, MINIMUM_WIDTH, MINIMUM_HEIGHT),
        Vec::<String>::new(),
        "{topic}"
    );
    drained();
    compact_header(window, topic);
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// The empty page at 360 by 294.
fn empty_narrowest() {
    let root = scratch("empty-narrowest-");
    let window = super::window(&places(root.path()));
    assert_eq!(window.page(), "empty");
    narrowest(&window, "empty");
    window.destroy();
}

/// The list of three recordings at 360 by 294, a row's options folded.
fn list_narrowest() {
    let root = scratch("list-narrowest-");
    let places = places(root.path());
    three(&places);
    let window = super::window(&places);
    narrowest(&window, "list");
    assert!(window.narrow());
    window.destroy();
}

/// The recorder's page at 360 by 294, the header bar hidden: no picture,
/// as its waveform and clock never stand still.
fn recorder_narrowest() {
    let root = scratch("recorder-narrowest-");
    let window = super::window(&places(root.path()));
    started(&window);
    assert_eq!(window.page(), "recorder");
    assert_eq!(
        layout::fits(&window, MINIMUM_WIDTH, MINIMUM_HEIGHT),
        Vec::<String>::new()
    );
    act(&window, "recorder.stop", None);
    finished(&window);
    window.destroy();
}

/// An open row's options are buttons and Record is labelled from just above
/// the compact width to the narrow one, and fit; at 360 the options fold
/// into a menu and Record is its icon alone.
fn folded_when_compact() {
    let (_root, window, row) = opened("Interview");
    let labelled = part::<gtk::Button>(&window, "record_button");
    let icon = part::<gtk::Button>(&window, "record_icon_button");
    for width in [401, 450, 600] {
        assert_eq!(
            layout::fits(&window, width, 480),
            Vec::<String>::new(),
            "{width}"
        );
        assert!(!window.narrow(), "{width}");
        assert!(!row.narrow(), "{width}");
        assert!(labelled.is_mapped(), "{width}");
        assert!(!icon.is_visible(), "{width}");
    }
    assert_eq!(
        layout::fits(&window, MINIMUM_WIDTH, 480),
        Vec::<String>::new()
    );
    assert!(window.narrow());
    assert!(row.narrow());
    assert!(!labelled.is_visible());
    compact_header(&window, "an open row");
    window.destroy();
}

/// Presses `key` as the window's own keys take it, before any widget:
/// whether the window took it.
fn pressed(window: &Window, key: &str) -> bool {
    let shortcuts: Vec<gtk::Shortcut> = window
        .observe_controllers()
        .iter::<glib::Object>()
        .filter_map(|controller| controller.ok()?.downcast::<gtk::ShortcutController>().ok())
        .filter(|controller| controller.propagation_phase() == gtk::PropagationPhase::Capture)
        .flat_map(|controller| {
            controller
                .iter::<glib::Object>()
                .filter_map(|shortcut| shortcut.ok()?.downcast::<gtk::Shortcut>().ok())
                .collect::<Vec<_>>()
        })
        .filter(|shortcut| {
            shortcut
                .trigger()
                .is_some_and(|trigger| trigger.to_str() == key)
        })
        .collect();
    let [shortcut] = shortcuts.as_slice() else {
        panic!("the window's own keys take {key} {} times", shortcuts.len());
    };
    let action = shortcut
        .action()
        .unwrap_or_else(|| panic!("{key} does nothing"));
    let taken = action.activate(gtk::ShortcutActionFlags::EXCLUSIVE, window, None);
    drained();
    taken
}

/// Space plays and pauses the row the focus is in, Delete deletes it;
/// without a row in focus, or with the focus in a name being typed, both
/// go on to the focused widget.
fn row_keys() {
    let (_root, window, row) = opened("Lecture");
    gtk::prelude::GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
    assert!(!pressed(&window, "space"), "no row has the focus");
    assert!(!pressed(&window, "Delete"), "no row has the focus");
    gtk::prelude::GtkWindowExt::set_focus(&window, Some(&row));
    assert!(pressed(&window, "space"));
    until("it plays", || row.playing());
    assert!(pressed(&window, "space"));
    until("it pauses", || !row.playing());
    act(&row, "recording.rename", None);
    let entry = part::<gtk::Entry>(&row, "entry");
    assert!(entry.has_focus() || entry.focus_child().is_some());
    assert!(!pressed(&window, "space"), "a space is typed into the name");
    assert!(!pressed(&window, "Delete"), "a deletion in the name");
    row.set_editing(false);
    gtk::prelude::GtkWindowExt::set_focus(&window, Some(&row));
    assert!(pressed(&window, "Delete"));
    assert_eq!(names(&window), ["Interview", "Recording 1"]);
    window.destroy();
}

/// While a recording runs, Space pauses and resumes it and Delete deletes
/// it, a toast undoing it, wherever the focus is.
fn recorder_keys() {
    let root = scratch("recorder-keys-");
    let places = places(root.path());
    let window = super::window(&places);
    started(&window);
    assert!(pressed(&window, "space"));
    assert_eq!(window.recorder().status(), Status::Paused);
    assert!(pressed(&window, "space"));
    assert_eq!(window.recorder().status(), Status::Recording);
    assert!(pressed(&window, "Delete"));
    finished(&window);
    until("the empty page shows again", || window.page() == "empty");
    undo_clicked(&window, "deleted");
    assert_eq!(names(&window), ["Recording 1"]);
    window.destroy();
}

/// Preferences shows the format, the quality and the channels the settings
/// hold; a choice is written at once and is the next recording's, a change
/// from elsewhere shows, and the quality is not offered for FLAC.
fn preferences_chosen() {
    let settings = fresh_settings();
    let root = scratch("preferences-");
    let places = places(root.path());
    let window = super::window(&places);
    // A folder of its own, the same in every run, for the tree.
    settings
        .set_string(
            setting::RECORDINGS_FOLDER,
            "file:///srv/atomos-test/Recordings",
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    registered().activate_action("preferences", None);
    drained();
    let dialog = window
        .visible_dialog()
        .and_downcast::<Preferences>()
        .unwrap_or_else(|| panic!("no preferences"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    // The test tone's level is the same each tenth of a second.
    until("the level shows", || dialog.level().value() > 0.0);
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("preferences", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("preferences", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&dialog), Vec::<String>::new());
    narrowest(&window, "preferences");
    settings
        .set_string(
            setting::RECORDINGS_FOLDER,
            &gio::File::for_path(places.recordings()).uri(),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for (row, choice) in dialog.rows() {
        let items = row.model().map_or(0, |model| model.n_items());
        assert_eq!(
            usize::try_from(items).ok(),
            Some(choice.nicks.len()),
            "{}",
            choice.key
        );
    }
    let [(format, _), (quality, _), (channels, _)] = dialog.rows();
    assert_eq!(
        (format.selected(), quality.selected(), channels.selected()),
        (0, 1, 0),
        "Opus, Standard, Automatic"
    );
    assert!(quality.is_sensitive());
    quality.set_selected(2);
    assert_eq!(settings.string(setting::AUDIO_QUALITY), "high");
    assert_eq!(window.audio_quality(), AudioQuality::High);
    format.set_selected(1);
    channels.set_selected(1);
    assert_eq!(settings.string(setting::AUDIO_PROFILE), "flac");
    assert_eq!(settings.string(setting::AUDIO_CHANNEL), "mono");
    assert_eq!(window.audio_profile(), AudioProfile::Flac);
    assert_eq!(window.audio_channel(), AudioChannel::Mono);
    assert!(!quality.is_sensitive(), "FLAC has no steps");
    settings
        .set_string(setting::AUDIO_PROFILE, "mp3")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(format.selected(), 3, "MP3");
    assert!(quality.is_sensitive());
    format.set_selected(1);
    dialog.close();
    drained();
    started(&window);
    act(&window, "recorder.stop", None);
    kept(&window);
    let recording = &window.recordings().recordings()[0];
    assert_eq!(recording.profile(), Some(Profile::Flac));
    fresh_settings();
    window.destroy();
}

/// Over a window that is not the Sound Recorder's, the preferences show
/// nothing: no window more is made.
fn preferences_elsewhere() {
    let other = gtk::Window::new();
    let before = gtk::Window::list_toplevels().len();
    preferences::present(&other);
    drained();
    assert_eq!(gtk::Window::list_toplevels().len(), before);
    other.destroy();
}

/// The size a window closed in is the next one's, and a maximised one is
/// maximised again, in the settings the kit keeps them in; a schema without
/// the keys leaves a window its template's size.
fn remembered() {
    let settings = fresh_settings();
    program::set_settings(&registered(), &settings);
    let root = scratch("remembered-");
    let places = places(root.path());
    let first = Window::new(&registered(), &settings, &places, TONE);
    assert_eq!(first.default_size(), (780, 480), "the template's size");
    first.set_default_size(620, 410);
    picture::presented(&first).unwrap_or_else(|error| panic!("{}", said(&error)));
    first.close();
    drained();
    assert_eq!(
        (
            settings.int(window_state::WIDTH),
            settings.int(window_state::HEIGHT),
            settings.boolean(window_state::MAXIMIZED)
        ),
        (620, 410, false)
    );
    settings
        .set_boolean(window_state::MAXIMIZED, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let second = Window::new(&registered(), &settings, &places, TONE);
    assert_eq!(second.default_size(), (620, 410));
    picture::presented(&second).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("a window remembered maximised is maximised", || {
        second.is_maximized()
    });
    second.destroy();
    program::set_settings(
        &registered(),
        &gio::Settings::new("org.gnome.desktop.a11y.interface"),
    );
    let plain = Window::new(&registered(), &settings, &places, TONE);
    assert_eq!(plain.default_size(), (780, 480), "the template's size");
    plain.destroy();
    program::set_settings(&registered(), &fresh_settings());
}

/// The about dialog's legal section of upstream says its copyright as
/// upstream's own dialog shows it.
fn about_upstream() {
    let root = scratch("about-");
    let window = super::window(&places(root.path()));
    let dialog = about::dialog(&PROGRAM);
    dialog.present(Some(&window));
    drained();
    let texts: Vec<String> = descendants(dialog.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.text().to_string())
        .collect();
    assert!(
        texts
            .iter()
            .any(|text| text.contains("Copyright 2019-2020 Bilal Elmoussaoui & Felipe Borges")),
        "{texts:?}"
    );
    dialog.close();
    drained();
    window.destroy();
}
