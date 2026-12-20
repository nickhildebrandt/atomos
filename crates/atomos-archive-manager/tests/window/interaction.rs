// SPDX-License-Identifier: GPL-3.0-or-later

//! The window held to the desktop's interaction patterns (the rulebook,
//! §23): every check of the test kit at once -- its primary menu, its key
//! table, its breakpoints, its page of the manual and its narrowest size,
//! with the departures step 3 removes -- its pictures at that size, its
//! about dialog and its remembered size.

use std::path::Path;

use adw::prelude::*;
use atomos_archive_manager::application::PROGRAM;
use atomos_archive_manager::window::{Window, remembered};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{conformance, layout, picture};

use super::{dialog, dismissed, golden, made, opened, pictured, registered, said, scratch};

/// The tests of this module.
pub(crate) fn interaction_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_window_keeps_every_pattern_but_its_view_items_and_width",
            conforms,
        ),
        Test::new(
            "the_primary_menu_is_the_template_s_groups_then_the_kit_s",
            primary_menu,
        ),
        Test::new(
            "the_window_at_its_narrowest_is_drawn_as_it_is_today",
            narrowest,
        ),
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

/// The window keeps every rule the test kit checks but two, which step 3
/// of the desktop's unification removes. The view items -- View All Files
/// and View as a Folder, a radio pair, and Sidebar, a toggle -- are
/// settings in the primary menu until step 3 moves them into the View
/// Options menu beside the list (the design's K10). And the window has no
/// breakpoint yet, so at the smallest size it is as wide as its content
/// asks ([`narrowest_of`] says what). Its key table lists the kit's common
/// keys, and its templates break at no width the kit does not give.
fn conforms() {
    let application = registered();
    let window = super::window();
    assert_eq!(
        conformance::violations(
            &PROGRAM,
            &application,
            &window,
            Path::new(env!("CARGO_MANIFEST_DIR"))
        ),
        [
            "\"View All _Files\" is a setting, which belongs in Preferences or beside the content",
            "\"View as a F_older\" is a setting, which belongs in Preferences or beside the content",
            "\"Side_bar\" is a setting, which belongs in Preferences or beside the content",
            "the window is drawn 431 by 294, larger than 360 by 294: its content asks for more",
        ]
    );
    window.destroy();
}

/// The primary menu: the template's groups, then the kit's standard one.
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
            vec!["win.list-mode", "win.list-mode", "win.view-sidebar"],
            vec!["app.shortcuts", "app.help", "app.about"],
        ]
    );
    window.destroy();
}

/// The window given the rulebook's smallest size, empty and showing an
/// archive with its sidebar, drawn as it is.
fn narrowest() {
    let window = super::window();
    assert_eq!(
        (window.width_request(), window.height_request()),
        (
            atomos_desktop_kit::layout::MINIMUM_WIDTH,
            atomos_desktop_kit::layout::MINIMUM_HEIGHT
        )
    );
    narrowest_of(&window, "empty", 431);
    window.destroy();
    let root = scratch("narrowest-");
    let path = made(root.path(), "project.tar.gz");
    let window = pictured();
    opened(&window, &path);
    narrowest_of(&window, "archive", 431);
    window.destroy();
}

/// `window` at 360 by 294, held to what it reports -- drawn `width` wide,
/// its content asking for more -- and its picture to the golden
/// `<topic>/narrowest.png`.
#[track_caller]
fn narrowest_of(window: &Window, topic: &str, width: i32) {
    // The window has no breakpoint: nothing of it folds, and it is as wide
    // as its content asks -- the header bar's labelled Extract button, Add,
    // the title, Search, the menu and the window's controls, and with an
    // archive the location bar and a sidebar that never collapses. Step 3 of
    // the desktop's unification gives it the kit's breakpoints, the header's
    // new layout and the narrow list; until then this is its one departure
    // from R23.7, and the picture documents it.
    assert_eq!(
        layout::fits(window, 360, 294),
        [format!(
            "the window is drawn {width} by 294, larger than 360 by 294: its content asks for more"
        )],
        "{topic}"
    );
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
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

/// A window whose settings lack the keys of its size keeps the size it was
/// made with, and closes without writing them.
fn unremembered() {
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    let window = gtk::Window::builder()
        .default_width(321)
        .default_height(222)
        .build();
    remembered(&window, &settings);
    assert_eq!(window.default_size(), (321, 222));
    window.close();
}
