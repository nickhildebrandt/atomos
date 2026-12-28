// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell in German: the overview's search, the close dialog, the date
//! menu's buttons, the quick settings -- an end an app's work holds off
//! and an end refused when chosen among them -- and the clock's format
//! from gnome-shell's and gnome-desktop's catalogues and atomos's own
//! translations, compiled from `po/de.po` and bound for the test, then
//! bound back.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::program::LOCALE_DIRECTORY;
use atomos_desktop_kit::translation;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::translations;
use atomos_shell::close_dialog::CloseDialog;
use atomos_shell::messages::{self, DOMAIN};
use atomos_shell::overview::Overview;
use atomos_shell_model::desktop::{Client, Event};

use crate::panel::{clock, menu_window, opened, panel};
use crate::{
    descendants, looks, overview_told, registered, said, state, test, texts, told, until_undrained,
    window,
};

pub(crate) fn translations_tests() -> Vec<Test> {
    vec![test(
        "translations::the_shell_in_german",
        the_shell_in_german,
    )]
}

fn the_shell_in_german() {
    let po = Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po");
    let compiled = translations::compiled(&po, DOMAIN, Path::new(env!("CARGO_TARGET_TMPDIR")))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    translation::bind(DOMAIN, compiled.path()).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (state, _) = state();
    let overview = Overview::new(&registered(), &state);
    overview.set_default_size(1024, 640);
    let mut client = Client::new();
    told(
        &state,
        &mut client,
        vec![
            window(1, "test.atomos.Files", "Pers\u{f6}nlicher Ordner", 0),
            Event::Workspaces {
                count: 2,
                active: 0,
                position: 0,
            },
            overview_told(1),
        ],
    );
    until_undrained("the overview shown", || overview.is_visible());
    assert_eq!(
        overview.search().placeholder_text().as_deref(),
        Some("Suchbegriff eingeben")
    );
    looks(&overview, "overview-de");
    overview.search().set_text("zzzz");
    until_undrained("no results", || state.no_results());
    assert!(texts(&overview).contains(&"Keine Ergebnisse".to_owned()));
    overview.destroy();
    the_close_dialog_in_german();
    // The clock in German's format: the day before the month.
    let clock = clock();
    clock.set_format(atomos_shell_model::clock::Format {
        date: true,
        weekday: true,
        ..atomos_shell_model::clock::Format::default()
    });
    assert!(clock.text().starts_with("Tue, 5. Mar"), "{}", clock.text());
    let (panel, _, _) = panel(&crate::state().0);
    let menu = opened(&panel);
    let window = menu_window(&menu);
    looks(&window, "date-menu-de");
    window.destroy();
    panel.destroy();
    the_quick_settings_in_german();
    // A directory GLib cannot take is said, and the messages stay as they
    // were bound.
    atomos_desktop_kit::translation::bind_or_warn(
        atomos_shell::messages::DOMAIN,
        Path::new("in\0valid"),
    );
    assert_eq!(overview_placeholder(), "Suchbegriff eingeben");
    atomos_desktop_kit::translation::bind_or_warn(
        atomos_shell::messages::DOMAIN,
        Path::new(LOCALE_DIRECTORY),
    );
}

/// The quick settings in gnome-shell's German, their power menu open: the
/// session's acts, an end an app's work holds off and an end refused.
fn the_quick_settings_in_german() {
    // The quick settings in gnome-shell's German, their power menu open.
    let owners = crate::quick_settings::laptop();
    let (settings_state, _) = crate::state();
    let model = crate::quick_settings::followed(&settings_state);
    let (window, menu) = crate::quick_settings::quick_settings_window(&model, &settings_state);
    menu.set_submenu(atomos_shell_model::quick_settings::Item::System, true);
    until_undrained("the power menu revealed", || {
        menu.submenu_of(atomos_shell_model::quick_settings::Item::System)
            .is_some_and(|(_, power)| power.is_child_revealed())
    });
    let shown = texts(&menu);
    // The session's acts in gnome-shell's German, the ellipsis gnome-shell
    // wrote ("Neustart \u{2026}") dropped with the English one.
    for (label, german) in [
        (messages::SUSPEND, "Bereitschaft"),
        (messages::RESTART, "Neustart"),
        (messages::POWER_OFF, "Ausschalten"),
        (messages::LOG_OUT, "Abmelden"),
    ] {
        assert_eq!(messages::text(&label.message()), german);
        assert!(shown.contains(&german.to_owned()), "{german} in {shown:?}");
    }
    // The menu's one name, in gnome-shell's German.
    assert_eq!(messages::text(&messages::SYSTEM), "System");
    // The charge in German's percent pattern, as Settings' Power page
    // writes the same battery: the one writer of a share (§5d rule 55).
    assert_eq!(model.percentage(), "57\u{a0}%");
    looks(&window, "quick-settings-de");
    // The devices' headings are the desktop's nouns, in the Settings'
    // German (clarity round 3, root D1), where gnome-shell's says
    // "Tonausgang": the headings of the devices' menus, which are closed,
    // the input's laid while an app records.
    crate::quick_settings::sound_changed(&owners.power.0, &[("Recording", true.to_variant())]);
    until_undrained("recording", || model.input_shown());
    let shown: Vec<String> = descendants(menu.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.label().to_string())
        .collect();
    for noun in ["Ausgabeger\u{e4}t", "Eingabeger\u{e4}t"] {
        assert!(shown.contains(&noun.to_owned()), "{noun}: {shown:?}");
    }
    // An end an app's work holds off, said under its entry in German: the
    // app by its entry's name and its own words, then what to do next.
    let held = crate::quick_settings::Held::by("test.atomos.Files", "Vorg\u{e4}nge laufen", 1);
    until_undrained("the hold said in German", || {
        model.log_out_hindrance()
            == "Files: Vorg\u{e4}nge laufen\nErledigen Sie zuerst die Arbeit in der Anwendung, \
                oder schlie\u{df}en Sie sie."
    });
    drop(held);
    until_undrained("let go", || model.can_log_out());
    // An end refused when chosen, said under its entry in German.
    owners
        .session
        .end(atomos_desktop_testkit::session::Ending::Ungranted);
    model.act(atomos_shell_model::quick_settings::Action::LogOut);
    until_undrained("the refusal said in German", || {
        model.log_out_hindrance() == "Auf diesem Computer nicht erlaubt"
    });
    window.destroy();
    drop(owners);
}

/// The close dialog in gnome-shell's German, bound as
/// [`the_shell_in_german`] binds it.
fn the_close_dialog_in_german() {
    let (dialog_state, _) = crate::state();
    let dialog = CloseDialog::new(&registered(), &dialog_state);
    told(
        &dialog_state,
        &mut Client::new(),
        vec![
            window(1, "test.atomos.Files", "", 0),
            Event::CloseDialog { window: 1 },
        ],
    );
    let shown = texts(&dialog);
    for text in [
        "\u{bb}Files\u{ab} antwortet nicht",
        "Warten",
        "Beenden erzwingen",
    ] {
        assert!(shown.contains(&text.to_owned()), "{text:?} in {shown:?}");
    }
    dialog.destroy();
}

/// The search's placeholder in the language bound now.
fn overview_placeholder() -> String {
    atomos_desktop_kit::translation::text(DOMAIN, "Type to search")
}
