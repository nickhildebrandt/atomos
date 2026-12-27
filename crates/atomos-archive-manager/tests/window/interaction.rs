// SPDX-License-Identifier: GPL-3.0-or-later

//! The window held to the desktop's interaction patterns (the rulebook,
//! §23): every check of the test kit at once -- its primary menu, its key
//! table, its breakpoints, its sidebar, its path bar, its long work, its
//! page of the manual and its narrowest size, with work shown and without
//! -- empty and showing an archive, its pictures at that size, its
//! narrowest size in every language it ships, its about dialog and its
//! remembered size.

use std::path::Path;

use adw::prelude::*;
use atomos_archive_manager::application::PROGRAM;
use atomos_archive_manager::window::Window;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::operations::Operations;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::until;
use atomos_desktop_testkit::{conformance, layout, picture};

use super::{
    descendants, dialog, dismissed, fresh_settings, golden, linked_reader, made, opened, pictured,
    registered, said, scratch,
};

/// The tests of this module.
pub(crate) fn interaction_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_window_keeps_every_pattern_empty_and_with_an_archive",
            conforms,
        ),
        Test::new(
            "the_primary_menu_is_the_template_s_groups_then_the_kit_s",
            primary_menu,
        ),
        Test::new(
            "the_window_at_its_narrowest_and_widest_fits_and_is_drawn",
            narrowest,
        ),
        Test::new(
            "the_window_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
        ),
        Test::new("a_toast_of_any_length_fits_the_narrowest_window", any_toast),
        Test::new("the_about_dialog_names_the_archive_manager", about),
        Test::new(
            "a_schema_without_the_window_s_keys_leaves_its_size",
            unremembered,
        ),
    ]
}

/// The groups of a menu, each the actions of its items.
fn groups(model: &gio::MenuModel) -> Vec<Vec<String>> {
    (0..model.n_items())
        .filter_map(|index| model.item_link(index, gio::MENU_LINK_SECTION))
        .map(|group| {
            (0..group.n_items())
                .map(|index| {
                    group
                        .item_attribute_value(index, gio::MENU_ATTRIBUTE_ACTION, None)
                        .and_then(|action| action.get::<String>())
                        .unwrap_or_default()
                })
                .collect()
        })
        .collect()
}

/// The window keeps every rule the test kit checks, empty and showing an
/// archive with its sidebar: the kit's checks resize it to its narrowest,
/// where the sidebar collapses, and back.
fn conforms() {
    let application = registered();
    let checked = |made: &dyn Fn() -> Window| {
        conformance::violations(
            &PROGRAM,
            &application,
            made,
            Path::new(env!("CARGO_MANIFEST_DIR")),
        )
    };
    let (window, found) = checked(&super::window);
    assert_eq!(found, Vec::<String>::new());
    window.destroy();
    let root = scratch("conforms-");
    let path = made(root.path(), "project.tar.gz");
    let (window, found) = checked(&|| {
        let window = pictured();
        opened(&window, &path);
        window
    });
    assert_eq!(found, Vec::<String>::new());
    window.destroy();
}

/// The primary menu: the template's groups, then the kit's standard one.
/// The view's items are the View Options'.
fn primary_menu() {
    let window = super::window();
    let model = atomos_desktop_kit::menu::primary(&window)
        .and_then(|button| button.menu_model())
        .unwrap_or_else(|| panic!("no primary menu"));
    assert_eq!(
        groups(&model),
        [
            vec!["app.new", "app.open"],
            vec!["win.save-as", "win.test-archive", "win.view-properties"],
            vec!["app.shortcuts", "app.help", "app.about"],
        ]
    );
    window.destroy();
}

/// The window given the rulebook's smallest size and a wide screen's,
/// empty and showing an archive with its sidebar, fitting both and drawn.
fn narrowest() {
    let window = super::window();
    assert_eq!(
        (window.width_request(), window.height_request()),
        (
            atomos_layout::MINIMUM_SIZE.width,
            atomos_layout::MINIMUM_SIZE.height
        )
    );
    narrowest_of(&window, "empty");
    widest_of(&window, "empty");
    window.destroy();
    let root = scratch("narrowest-");
    let path = made(root.path(), "project.tar.gz");
    let window = pictured();
    opened(&window, &path);
    narrowest_of(&window, "archive");
    widest_of(&window, "archive");
    window.destroy();
}

/// `window` at 360 by 294: it fits, its sidebar collapsed and hidden, its
/// list narrow, and its picture is the golden `<topic>/narrowest.png`.
#[track_caller]
fn narrowest_of(window: &Window, topic: &str) {
    assert_eq!(
        layout::fits(
            window,
            atomos_layout::MINIMUM_SIZE.width,
            atomos_layout::MINIMUM_SIZE.height
        ),
        Vec::<String>::new(),
        "{topic}"
    );
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(window.narrow(), "{topic}");
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// `window` at 1280 by 720, a wide screen's: it fits, its sidebar beside
/// the list with every column, and its picture is the golden
/// `<topic>/wide.png`.
#[track_caller]
fn widest_of(window: &Window, topic: &str) {
    assert_eq!(
        layout::fits(window, 1280, 720),
        Vec::<String>::new(),
        "{topic}"
    );
    assert!(!window.narrow(), "{topic}");
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "wide.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// The window at 360 by 294 in every language the program ships, empty
/// and showing an archive, fits and draws nothing GTK or libadwaita warns
/// of (the test kit's `conformance::every_language`): the empty window's
/// two buttons side by side were wider than the window in German and
/// fourteen other languages. The archive's open is waited out of the
/// operations indicator, so that the window is laid out alike on a slow
/// machine; the indicator's own mode is the conformance's.
fn every_language() {
    let root = scratch("languages-");
    let path = made(root.path(), "project.tar.gz");
    let archive = || {
        let window = pictured();
        opened(&window, &path);
        let operations = Operations::shown_by(&window)
            .unwrap_or_else(|| panic!("the window shows no operations"));
        until("the indicator lets the open go", || !operations.active());
        window
    };
    let views: [conformance::View<'_, Window>; 2] =
        [("empty", &super::window), ("an archive", &archive)];
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &views,
    );
    assert_eq!(found, Vec::<String>::new());
}

/// Verifies: R13.2, R23.7. Technique: boundary. Oracle: specification.
/// A toast fits the window at 360 by 294 whatever its words, and is shown
/// in it shortened: every toast of the program is a libadwaita toast of
/// its title and, where it offers one, its action (`Window::toast` and
/// `Window::toast_with`), whose title libadwaita cuts short with an
/// ellipsis where it is longer than the window -- so a message in any
/// language fits. The toasts' title and action here are each one word,
/// which no line break can part, wider than the window; the test kit's
/// own test holds that a toast too wide is said.
fn any_toast() {
    let root = scratch("toast-");
    let path = made(root.path(), "project.tar.gz");
    let window = pictured();
    opened(&window, &path);
    // The action a label of the program's, as every action's is (the kit's
    // `Label`): its words made as the test runs, kept as long as its process.
    let action: &'static str = "W".repeat(100).leak();
    let title = "W".repeat(400);
    window.toast_with(&title, Label::new(action), || ());
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    shortened(&window, &title);
    let button = descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().is_some_and(|label| label.as_str() == action))
        .unwrap_or_else(|| panic!("the toast's action is not in the window"));
    assert!(button.is_mapped(), "the toast's action is shown");
    assert!(
        button.width() < 360,
        "the action is {} wide",
        button.width()
    );
    let alone = "V".repeat(400);
    window.toast(&alone);
    assert_eq!(layout::fits(&window, 360, 294), Vec::<String>::new());
    shortened(&window, &alone);
    window.destroy();
}

/// Asserts that the toast saying `title` is shown in `window`, its title
/// given less than its natural width: cut short.
#[track_caller]
fn shortened(window: &Window, title: &str) {
    let label = descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .find(|label| label.label().as_str() == title)
        .unwrap_or_else(|| panic!("the toast's title is not in the window"));
    assert!(label.is_mapped(), "the toast's title is shown");
    let (_, natural, _, _) = label.measure(gtk::Orientation::Horizontal, -1);
    assert!(
        label.width() < natural,
        "the title is {} wide, its words {natural}",
        label.width()
    );
}

/// The about dialog, the kit's, names the Archive Manager with its icon and
/// the atomos Desktop's copyright.
fn about() {
    let application = registered();
    let window = super::window();
    application.activate_action("about", None);
    let shown: adw::AboutDialog = dialog(&window);
    assert_eq!(shown.application_name(), "Archive Manager");
    assert_eq!(shown.application_icon(), "de.ts13.atomos.ArchiveManager");
    assert_eq!(shown.copyright(), atomos_desktop_kit::about::COPYRIGHT);
    dismissed(&window);
    window.destroy();
}

/// A window whose settings lack the keys of its size keeps the size its
/// template gives it (data/ui/window.ui), and closes without writing them.
fn unremembered() {
    let application = registered();
    program::set_settings(
        &application,
        &gio::Settings::new("org.gnome.desktop.a11y.interface"),
    );
    let window = Window::new(&application, &fresh_settings(), &linked_reader());
    assert_eq!(window.default_size(), (960, 480));
    window.close();
    window.destroy();
    program::set_settings(&application, &fresh_settings());
}
