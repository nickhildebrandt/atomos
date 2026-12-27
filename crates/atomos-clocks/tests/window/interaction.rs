// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks held to the desktop's interaction patterns (the rulebook,
//! §23): every check of the test kit at once -- the primary menu, the key
//! table, the widths the templates rearrange at, the manual's page and the
//! world face at the smallest size -- the help that opens the page, and
//! the about dialog. Each other face at the smallest size is held in its
//! own test (`narrowest`), and Ctrl+Q's quitting in the application's run.

use std::path::Path;

use adw::prelude::*;
use atomos_clocks::application::PROGRAM;
use atomos_clocks::panel::Panel;
use atomos_desktop_kit::help;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{conformance, picture, warnings};
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_HELP_NOT_SHOWN;

use crate::{registered, said, scratch, test, toasted, window};

/// The tests of the interaction patterns.
pub(crate) fn interaction_tests() -> Vec<Test> {
    vec![
        test("the_clocks_keep_every_interaction_pattern", conforms),
        test(
            "every_face_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
        ),
        test("a_manual_not_installed_is_said_in_the_window", help_said),
        test(
            "the_about_dialog_names_the_clocks_and_shows_their_icon",
            about,
        ),
    ]
}

/// The Clocks keep every rule the test kit checks. Their primary menu is
/// the standard group alone, which the kit adds (Clocks have no
/// preferences, no new window and no tabs). Ctrl+N and Escape stand in
/// their key table under every face they mean something on, as upstream's
/// dialog listed them: one key, one action or one widget's key, in
/// several rows, which the check allows.
fn conforms() {
    let application = registered();
    let window = window("world");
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
/// Every face at 360 by 294 in every language the Clocks ship fits and
/// draws nothing GTK or libadwaita warns of (the test kit's
/// `conformance::every_language`).
fn every_language() {
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &Panel::ALL.map(|face| (face.word(), move || window(face.word()))),
    );
    assert_eq!(found, Vec::<String>::new());
}

/// Help where the manual is not installed says so in a toast of the
/// Clocks' window and in the journal.
fn help_said() {
    let window = window("world");
    let nowhere = scratch("clocks-help-");
    glib::spawn_future_local(help::said(
        Some(window.clone().upcast()),
        &PROGRAM,
        help::page(nowhere.path(), &PROGRAM),
    ));
    toasted(&window, "The manual is not installed");
    let failure = journal::awaited(Sought::Message(&APP_HELP_NOT_SHOWN));
    assert_eq!(failure.priority, Priority::Warning);
    window.destroy();
}

/// The about dialog is the kit's, of the Clocks: their name and icon,
/// found in the app's data, and nothing warned of while it is shown.
fn about() {
    let application = registered();
    let window = window("world");
    let _ = warnings::taken();
    application.activate_action("about", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AboutDialog>()
        .unwrap_or_else(|| panic!("no about dialog"));
    assert_eq!(dialog.application_name(), "Clocks");
    assert_eq!(dialog.application_icon(), PROGRAM.identifier.word());
    let theme = gtk::IconTheme::for_display(&WidgetExt::display(&window));
    assert!(
        theme.has_icon(PROGRAM.identifier.word()),
        "the app's icon is found"
    );
    assert_eq!(warnings::taken(), Vec::<String>::new());
    dialog.force_close();
    window.destroy();
}
