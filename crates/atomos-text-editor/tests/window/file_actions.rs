// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on the file shown, in the main menu (decision
//! 0329, rulebook R23.17): offered for the file's type and none for a
//! draft, an impostor of the menu's own item withheld; and run on the
//! person's choice with that file alone, a file the action may not change
//! never handed.
//!
//! The apps are `tests/fixtures/file-actions/applications/`: a speller and
//! a formatter, which changes the file, for plain text; a rotation for
//! every picture; an impostor named "Print..." for every file; and one
//! that declares no number of files, refused whole and offered nowhere.

use std::os::unix::fs::PermissionsExt as _;

use adw::prelude::*;
use atomos_desktop_testkit::activation::App;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{accessibility, picture};
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_FILE_ACTION_NOT_RUN;
use atomos_text_editor::file_actions::ACTION;
use atomos_text_editor::messages::{self, filled};
use atomos_text_editor::window::Window;

use super::{
    activate, descendants, drained, golden, opened, said, scratch, until, window, windows,
};

/// The fixtures' apps, by their desktop file IDs' names.
const SPELLER: &str = "de.ts13.atomos.test.Speller";
const FORMATTER: &str = "de.ts13.atomos.test.Formatter";
const PRINTER: &str = "de.ts13.atomos.test.Printer";

/// The tests of this part.
pub(super) fn file_action_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_main_menu_offers_the_actions_that_take_the_file_shown",
            offered,
        ),
        Test::new(
            "an_action_chosen_is_handed_the_file_shown_alone",
            run_on_choice,
        ),
        Test::new(
            "an_action_the_file_may_not_take_is_said_in_the_window",
            refused_drawn,
        ),
    ]
}

/// A window with a draft, once the installed apps' actions are read.
fn read_window() -> Window {
    let window = window();
    let catalogue = windows().file_actions();
    until("the installed apps' actions are read", || {
        catalogue.reads() > 0
    });
    window
}

/// The labels of the main menu's items that run a file action, those
/// under its submenu after them, as the menu shows them opened; the menu
/// closed again.
fn actions_offered(window: &Window) -> Vec<String> {
    activate(window, "win.show-primary-menu");
    let mut labels = Vec::new();
    collected(&window.primary_menu_model(), &mut labels);
    for button in descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::MenuButton>().ok())
    {
        button.popdown();
    }
    drained();
    labels
}

/// The labels of `menu`'s items that run a file action, depth first.
fn collected(menu: &gio::MenuModel, labels: &mut Vec<String>) {
    for index in 0..menu.n_items() {
        let text = |attribute: &str| {
            menu.item_attribute_value(index, attribute, None)
                .and_then(|value| value.str().map(str::to_owned))
        };
        if text(gio::MENU_ATTRIBUTE_ACTION).as_deref() == Some(ACTION) {
            labels.push(text(gio::MENU_ATTRIBUTE_LABEL).unwrap_or_default());
        }
        let links = menu.iterate_item_links(index);
        while let Some((_, linked)) = links.next() {
            collected(&linked, labels);
        }
    }
}

/// Verifies: R23.17, R18.9. Technique: decision table, a draft, a text
/// file and a picture. Oracle: specification (decision 0329's offer for
/// the file shown; the impostor of "_Print..." withheld).
fn offered() {
    let window = read_window();
    assert_eq!(actions_offered(&window), [] as [String; 0]);
    let scratch = scratch();
    opened(&window, scratch.path(), "notes.txt", b"notes\n");
    assert_eq!(actions_offered(&window), ["Check Spelling", "Format"]);
    // The menu opened again offers the same, not its earlier offer twice.
    assert_eq!(actions_offered(&window), ["Check Spelling", "Format"]);
    opened(&window, scratch.path(), "photo.png", b"not a picture\n");
    assert_eq!(actions_offered(&window), ["Rotate"]);
    window.destroy();
}

/// The URIs `app` was handed by each `ActivateAction`, once it was asked
/// `count` times.
fn uris_received(app: &App, count: usize) -> Vec<(String, Vec<String>)> {
    until(&format!("{count} actions asked"), || {
        app.action_parameters().len() >= count
    });
    app.action_parameters()
        .into_iter()
        .map(|(name, parameter)| {
            let uris = parameter
                .and_then(|parameter| parameter.get::<Vec<String>>())
                .unwrap_or_default();
            (name, uris)
        })
        .collect()
}

/// Chooses `window`'s action on the file shown of the app `app`.
fn action_chosen(window: &Window, app: &str) {
    WidgetExt::activate_action(window, ACTION, Some(&format!("{app}.desktop").to_variant()))
        .unwrap_or_else(|error| panic!("{ACTION}: {}", said(&error)));
    drained();
}

/// Verifies: R18.9, R23.17. Technique: scenario, a text file chosen, a
/// draft, a withheld action, and a file the person may not change.
/// Oracle: specification (that file alone; a grant to write only where
/// the person may).
fn run_on_choice() {
    let window = read_window();
    let speller = App::served(SPELLER).unwrap_or_else(|error| panic!("{}", said(&error)));
    let formatter = App::served(FORMATTER).unwrap_or_else(|error| panic!("{}", said(&error)));
    let printer = App::served(PRINTER).unwrap_or_else(|error| panic!("{}", said(&error)));
    // A draft has no file to hand.
    action_chosen(&window, SPELLER);
    let scratch = scratch();
    let (_, file) = opened(&window, scratch.path(), "notes.txt", b"notes\n");
    // The impostor's action, which the menu withholds, runs nothing.
    action_chosen(&window, PRINTER);
    action_chosen(&window, SPELLER);
    assert_eq!(
        uris_received(&speller, 1),
        [("check".to_owned(), vec![file.uri().to_string()])]
    );
    // A file the person may only read: the formatter, which changes it, is
    // not handed it.
    let path = file.path().unwrap_or_else(|| panic!("no path"));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the file this test wrote, read-only to provoke"
    )]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    action_chosen(&window, FORMATTER);
    let words = filled(messages::COULD_NOT_RUN, &["Format"]);
    until(&format!("a toast saying {words:?}"), || {
        descendants(window.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains(&words))
    });
    assert_eq!(formatter.action_parameters().len(), 0);
    assert_eq!(printer.action_parameters().len(), 0);
    assert_eq!(speller.action_parameters().len(), 1);
    window.destroy();
}

/// Verifies: R23.17. Technique: scenario, a file the person may only read
/// and an action that changes it. Oracle: specification (a grant to write
/// only where the person may; the refusal said in the window and to the
/// journal). The window as a person sees it then: `shopping.txt` of
/// `~/Lists` shown, and at its foot the toast that says Format could not
/// run. The file lies in the home folder, so that the header names its
/// folder alike on every machine.
fn refused_drawn() {
    let window = read_window();
    let formatter = App::served(FORMATTER).unwrap_or_else(|error| panic!("{}", said(&error)));
    let folder = glib::home_dir().join("Lists");
    std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (shown, file) = opened(&window, &folder, "shopping.txt", b"milk\nbread\n");
    let path = file.path().unwrap_or_else(|| panic!("no path"));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the file it just opened to provoke a refusal"
    )]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    action_chosen(&window, FORMATTER);
    let words = filled(messages::COULD_NOT_RUN, &["Format"]);
    until(&format!("a toast saying {words:?}"), || {
        descendants(window.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains(&words))
    });
    let refused = journal::awaited(Sought::Message(&APP_FILE_ACTION_NOT_RUN));
    assert_eq!(refused.priority, Priority::Warning);
    assert_eq!(shown.title(), "shopping.txt");
    assert_eq!(shown.subtitle(), "~/Lists");
    assert_eq!(formatter.action_parameters().len(), 0);
    // The picture and the tree, not the names: the toast's close button is
    // libadwaita's own, unnamed in its 1.7.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("file-action-refused", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let tree = accessibility::tree(&window);
    accessibility::compare(&tree, &golden("file-action-refused", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    std::fs::remove_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
}
