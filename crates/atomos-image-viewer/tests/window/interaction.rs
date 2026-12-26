// SPDX-License-Identifier: GPL-3.0-or-later

//! The window held to the desktop's interaction patterns (the rulebook,
//! §23): every check of the test kit at once -- its primary menu, its key
//! table, its breakpoints, its page of the manual and its narrowest size
//! -- empty and showing a picture; its primary menu's groups; its pictures
//! at its narrowest; its about dialog; its shortcuts dialog; the window in
//! German, in the dark style and in high contrast.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::{program, shortcuts};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::{drained, until};
use atomos_desktop_testkit::{accessibility, conformance, layout, picture, translations};
use atomos_image_viewer::application::{self, PROGRAM};
use atomos_image_viewer::window::Window;

use super::pictures;
use super::{golden, opened, registered, said, scratch, window};

/// The tests of this module.
pub(crate) fn interaction_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_window_keeps_every_pattern_empty_and_with_a_picture",
            conforms,
        ),
        Test::new(
            "the_primary_menu_is_the_template_s_groups_then_the_kit_s",
            primary_menu,
        ),
        Test::new("the_window_at_its_narrowest_fits_and_is_drawn", narrowest),
        Test::new("the_about_dialog_names_the_image_viewer", about),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts_listed),
        Test::new("the_window_speaks_german", german),
        Test::new("the_dark_style_is_drawn", dark),
        Test::new("the_high_contrast_style_is_drawn", high_contrast),
    ]
}

/// Every widget under `root`, depth first.
pub(crate) fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(descendants(&widget));
        found.push(widget);
    }
    found
}

/// A part of a widget's template, by its identifier.
#[track_caller]
pub(crate) fn part<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, identifier: &str) -> T {
    let found = descendants(root.upcast_ref())
        .into_iter()
        .filter(|widget| widget.buildable_id().as_deref() == Some(identifier))
        .find_map(|widget| widget.downcast::<T>().ok());
    let Some(found) = found else {
        panic!("no {identifier}");
    };
    found
}

/// A window showing a picture of quadrants, 1200 by 800, from `folder`.
fn showing(folder: &Path) -> Window {
    let path = pictures::written(
        folder,
        "landscape.png",
        &pictures::png(1200, 800, &pictures::quadrant_pixels(1200, 800)),
    );
    let window = window();
    opened(&window, &path);
    window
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

/// Verifies: R23.2, R23.7, R23.9, R23.11, R20.8. Technique: partition.
/// Oracle: specification (the rulebook, as
/// `atomos_desktop_testkit::conformance` holds it).
///
/// The window keeps every rule the test kit checks, empty and showing a
/// picture (the rulebook, §23).
fn conforms() {
    let application = registered();
    let checked = |window: &Window| {
        conformance::violations(
            &PROGRAM,
            &application,
            window,
            Path::new(env!("CARGO_MANIFEST_DIR")),
        )
    };
    let window = window();
    assert_eq!(checked(&window), Vec::<String>::new());
    window.destroy();
    let folder = scratch("conforms-");
    let window = showing(folder.path());
    assert_eq!(checked(&window), Vec::<String>::new());
    window.destroy();
}

/// Verifies: M22.27, R23.2. Technique: partition. Oracle: specification
/// (Loupe 48.1's `image_window.ui` less what later slices bring, and
/// R23.2's groups).
///
/// The primary menu: the template's groups -- opening, turning -- then the
/// kit's standard one, compared group by group.
fn primary_menu() {
    let window = window();
    let button =
        atomos_desktop_kit::menu::primary(&window).unwrap_or_else(|| panic!("no primary menu"));
    let model = atomos_desktop_kit::menu::model(&button).unwrap_or_else(|| panic!("no menu"));
    assert_eq!(
        groups(&model),
        [
            vec!["win.open"],
            vec!["win.rotate-ccw", "win.rotate-cw"],
            vec!["app.shortcuts", "app.help", "app.about"],
        ]
    );
    window.destroy();
}

/// Verifies: R23.7. Technique: boundary. Oracle: specification
/// (`layout::fits`), approved (the goldens `<topic>/narrowest.png`).
///
/// The window at the rulebook's smallest size, 360 by 294, empty and
/// showing a picture: it fits, and its picture is the golden
/// `<topic>/narrowest.png`.
fn narrowest() {
    let window = window();
    assert_eq!(
        (window.width_request(), window.height_request()),
        (
            atomos_desktop_kit::layout::MINIMUM_WIDTH,
            atomos_desktop_kit::layout::MINIMUM_HEIGHT
        )
    );
    narrowest_of(&window, "empty");
    window.destroy();
    let folder = scratch("narrowest-");
    let window = showing(folder.path());
    narrowest_of(&window, "shown");
    assert!(
        window
            .viewer()
            .viewport()
            .is_some_and(|viewport| viewport.is_fitted()),
        "the picture fits the narrow window anew"
    );
    window.destroy();
}

/// `window` at 360 by 294: it fits, and its picture is the golden
/// `<topic>/narrowest.png`.
#[track_caller]
fn narrowest_of(window: &Window, topic: &str) {
    assert_eq!(
        layout::fits(window, 360, 294),
        Vec::<String>::new(),
        "{topic}"
    );
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// Verifies: R23.12. Technique: partition. Oracle: specification (the
/// program's declaration and the kit's copyright).
///
/// The about dialog, the kit's, names the Image Viewer with its icon, the
/// atomos Desktop's copyright and Loupe as its origin (decision 0103).
fn about() {
    let application = registered();
    let window = window();
    application.activate_action("about", None);
    until("the about dialog", || {
        window
            .visible_dialog()
            .and_downcast::<adw::AboutDialog>()
            .is_some()
    });
    let shown = window
        .visible_dialog()
        .and_downcast::<adw::AboutDialog>()
        .unwrap_or_else(|| panic!("no about dialog"));
    assert_eq!(shown.application_name(), "Image Viewer");
    assert_eq!(shown.application_icon(), "de.ts13.atomos.ImageViewer");
    assert_eq!(shown.copyright(), atomos_desktop_kit::about::COPYRIGHT);
    shown.close();
    until("the dialog closes", || window.visible_dialog().is_none());
    window.destroy();
}

/// Verifies: R7.3, R7.4, R23.9. Technique: exhaustive. Oracle:
/// specification (the key table), approved (the golden
/// `shortcuts/tree.txt`).
///
/// Every accelerator the whole table sets -- the kit's common rows and the
/// app's own -- is in the shortcuts dialog, its tree held to its golden.
fn shortcuts_listed() {
    let application = registered();
    let window = window();
    application.activate_action("shortcuts", None);
    until("the shortcuts dialog", || window.visible_dialog().is_some());
    let shown = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    let tree = accessibility::tree(&shown);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for row in shortcuts::table(&application::PROGRAM) {
        if let Some(action) = row.action {
            assert_eq!(
                application
                    .accels_for_action(action)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                row.keys
                    .iter()
                    .map(|key| (*key).to_owned())
                    .collect::<Vec<_>>(),
                "{action}"
            );
        }
    }
    shown.close();
    until("the dialog closes", || window.visible_dialog().is_none());
    window.destroy();
}

/// Verifies: M22.27, R9.6. Technique: partition. Oracle: approved (the
/// goldens `german/`, drawn from `po/de.po`).
///
/// The window showing a picture in German, as its catalogue translates it:
/// a reference picture and tree in a second language.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_image_viewer::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let folder = scratch("german-");
    let window = showing(folder.path());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window);
    let tree = accessibility::tree(&window);
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    let drawn = drawn.unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("german", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    accessibility::compare(&tree, &golden("german", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A window showing a picture, drawn and held to `golden(topic,
/// "window.png")`.
fn drawn_in(topic: &str) {
    let folder = scratch("styled-");
    let window = showing(folder.path());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Verifies: R11.6. Technique: partition. Oracle: approved (the golden
/// `dark/`).
///
/// The dark style, drawn with Adwaita's named colours and classes (R10.2).
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
}

/// Verifies: R11.6. Technique: partition. Oracle: approved (the golden
/// `high-contrast/`).
///
/// The high contrast style, which libadwaita reads from the desktop's own
/// setting without a portal.
fn high_contrast() {
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(adw::StyleManager::default().is_high_contrast());
    drawn_in("high-contrast");
    settings.reset("high-contrast");
    drained();
}
