// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator held to the desktop's interaction patterns (the
//! rulebook, §23): every check of the test kit at once -- its primary
//! menu, its key table, its widths, its page of the manual and its basic
//! view at the smallest size -- every other view at that size, its menu's
//! groups, its preferences and its about dialog. How the window works at that smallest size is
//! `tests/window/small.rs`'s.

use std::path::Path;

use adw::prelude::*;
use atomos_calculator::application::PROGRAM;
use atomos_calculator::preferences::without_access_key;
use atomos_calculator::settings::{self, NumberFormat, View, keys as setting};
use atomos_desktop_kit::{help, program};
use atomos_desktop_testkit::{conformance, layout, picture, translations};
use atomos_layout::MINIMUM_SIZE;

use super::{descendants, drained, golden, on, registered, said, window};

/// The smallest window of every view is the kit's, 360 by 294: the window
/// asks for no more in any view, and at that size nothing is drawn beyond
/// it and nothing is warned of. At 360 the wide views' keys are pages.
pub(crate) fn narrowest() {
    for view in View::ALL {
        let window = window(view);
        let word = view.word();
        assert_eq!(
            (window.width_request(), window.height_request()),
            (MINIMUM_SIZE.width, MINIMUM_SIZE.height),
            "{word}"
        );
        assert_eq!(
            layout::fits(&window, MINIMUM_SIZE.width, MINIMUM_SIZE.height),
            Vec::<String>::new(),
            "{word}"
        );
        assert_eq!(
            (window.width(), window.height()),
            (MINIMUM_SIZE.width, MINIMUM_SIZE.height),
            "{word}"
        );
        if let Some(panel) = on(&window).visible_panel() {
            let layout = descendants(&panel)
                .into_iter()
                .find_map(|widget| widget.downcast::<adw::MultiLayoutView>().ok())
                .and_then(|view| view.layout_name());
            let two_columns =
                matches!(view, View::Scientific | View::Financial | View::Programming);
            assert_eq!(
                layout.as_deref(),
                two_columns.then_some("carousel"),
                "{word}: the keys are pages below the two-column width"
            );
        }
        let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        picture::compare(&drawn, &golden(word, "narrowest.png"))
            .unwrap_or_else(|error| panic!("{word}: {}", said(&error)));
        window.destroy();
    }
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// Every view at 360 by 294 in every language the Calculator ships fits
/// and draws nothing GTK or libadwaita warns of (the test kit's
/// `conformance::every_language`): words differ in length from language
/// to language.
pub(crate) fn every_language() {
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &View::ALL.map(|view| (view.word(), move || window(view))),
    );
    assert_eq!(found, Vec::<String>::new());
}

/// A wide view opens wider than the two-column width, with its keys side
/// by side, and becomes pages at it.
pub(crate) fn two_columns() {
    let window = window(View::Scientific);
    let view = || {
        let panel = on(&window)
            .visible_panel()
            .unwrap_or_else(|| panic!("no panel"));
        descendants(&panel)
            .into_iter()
            .find_map(|widget| widget.downcast::<adw::MultiLayoutView>().ok())
            .unwrap_or_else(|| panic!("no layouts"))
    };
    assert!(window.width() > 720, "{}", window.width());
    assert_eq!(view().layout_name().as_deref(), Some("box"));
    assert_eq!(layout::fits(&window, 720, 616), Vec::<String>::new());
    assert_eq!(view().layout_name().as_deref(), Some("carousel"));
    window.destroy();
}

/// The Calculator keeps every rule the test kit checks, in the basic view
/// it opens in: its key table lists every common key with the kit's key,
/// Preferences' among them, and F10; its templates break only at the
/// desktop's widths; F1 opens a page the manual has. One departure, of the
/// tests' own making: the application of the window tests runs apart
/// (`application::prepared`); the program, the one instance a launcher
/// reaches on the bus, answers a launcher as every app does
/// (`application_run::answers_a_launcher`, decision 0239).
pub(crate) fn conforms() {
    let application = registered();
    let (window, found) = conformance::violations(
        &PROGRAM,
        &application,
        &|| window(View::Basic),
        Path::new(env!("CARGO_MANIFEST_DIR")),
    );
    assert_eq!(
        found,
        [
            "the application runs apart: it registers no name on the bus, and no launcher \
             reaches it"
        ]
    );
    assert_eq!(
        help::page(Path::new(help::DIRECTORY), &PROGRAM),
        Path::new("/usr/share/doc/atomos/html/desktop/calculator.html")
    );
    window.destroy();
}

/// The actions of each group of a menu.
fn groups(menu: &gio::MenuModel) -> Vec<Vec<String>> {
    (0..menu.n_items())
        .filter_map(|index| menu.item_link(index, gio::MENU_LINK_SECTION))
        .map(|group| {
            (0..group.n_items())
                .filter_map(|index| {
                    group.item_attribute_value(index, gio::MENU_ATTRIBUTE_ACTION, None)
                })
                .filter_map(|action| action.get::<String>())
                .collect()
        })
        .collect()
}

/// The primary menu is New Window and New Tab, Clear History and the
/// kit's standard group, Preferences first.
pub(crate) fn primary_menu() {
    let window = window(View::Basic);
    let model = atomos_desktop_kit::menu::primary(&window)
        .and_then(|button| button.menu_model())
        .unwrap_or_else(|| panic!("no primary menu"));
    assert_eq!(
        groups(&model),
        [
            vec!["app.new-window", "win.new-tab"],
            vec!["win.clear"],
            vec!["app.preferences", "app.shortcuts", "app.help", "app.about"],
        ]
    );
    window.destroy();
}

/// The about dialog is the kit's, with the Calculator's icon, which the
/// icon theme finds.
pub(crate) fn about() {
    let application = registered();
    let window = window(View::Basic);
    application.activate_action("about", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AboutDialog>()
        .unwrap_or_else(|| panic!("no about dialog"));
    assert_eq!(dialog.application_name(), "Calculator");
    assert_eq!(dialog.application_icon(), settings::SCHEMA.word());
    assert!(
        gtk::IconTheme::for_display(&WidgetExt::display(&window)).has_icon(settings::SCHEMA.word()),
        "the icon theme finds the Calculator's icon"
    );
    dialog.close();
    drained();
    window.destroy();
}

/// The preferences shown over a window that is not a Calculator's: nothing
/// is shown, for nothing binds them.
pub(crate) fn preferences_elsewhere() {
    let shown = PROGRAM
        .preferences
        .unwrap_or_else(|| panic!("the Calculator has preferences"));
    let other = adw::ApplicationWindow::new(&registered());
    shown(other.upcast_ref());
    drained();
    assert!(other.visible_dialog().is_none());
    other.destroy();
    let window = window(View::Basic);
    shown(window.upcast_ref());
    drained();
    assert!(
        window
            .visible_dialog()
            .and_downcast::<atomos_calculator::preferences::Preferences>()
            .is_some()
    );
    window.destroy();
}

/// The result format's row: the equation's format, both ways, and the
/// settings with it; a position past the last is the automatic format.
pub(crate) fn result_format() {
    let window = window(View::Basic);
    registered().activate_action("preferences", None);
    drained();
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no preferences"));
    let row = super::part::<adw::ComboRow>(&dialog, "row_number_format");
    let settings = window.settings();
    assert_eq!(row.selected(), 0);
    let shown: Vec<String> = descendants(row.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.label().to_string())
        .collect();
    assert!(
        shown.contains(&"Automatic".to_owned()),
        "the format is shown without its access key: {shown:?}"
    );
    let formats = [
        (1, NumberFormat::Fixed),
        (2, NumberFormat::Scientific),
        (3, NumberFormat::Engineering),
        (0, NumberFormat::Automatic),
    ];
    for (position, format) in formats {
        row.set_selected(position);
        assert_eq!(on(&window).equation().number_format(), format);
        assert_eq!(
            settings::enumerated::<NumberFormat>(&settings, setting::NUMBER_FORMAT),
            Some(format)
        );
    }
    for (position, format) in formats.into_iter().rev() {
        settings
            .set_string(setting::NUMBER_FORMAT, format.word())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(row.selected(), position, "{format:?}");
        assert_eq!(on(&window).equation().number_format(), format);
    }
    assert_eq!(
        NumberFormat::at(gtk::INVALID_LIST_POSITION),
        NumberFormat::Automatic
    );
    settings.reset(setting::NUMBER_FORMAT);
    dialog.close();
    drained();
    window.destroy();
}

/// The result format's row in German: upstream's menu items, translated,
/// without their access keys; and a result's forms and marker in German
/// (Q-601, [`super::forms::in_german`]).
pub(crate) fn result_format_german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_calculator::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    PROGRAM.translate_from(compiled.path());
    let window = window(View::Basic);
    window.show_preferences();
    drained();
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no preferences"));
    let row = super::part::<adw::ComboRow>(&dialog, "row_number_format");
    let title = row.title();
    let model = row
        .model()
        .unwrap_or_else(|| panic!("no formats"))
        .downcast::<gtk::StringList>()
        .unwrap_or_else(|_| panic!("the formats are no strings"));
    let formats: Vec<String> = (0..model.n_items())
        .filter_map(|index| model.string(index))
        .map(|format| without_access_key(&format))
        .collect();
    dialog.close();
    drained();
    window.destroy();
    PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    assert_eq!(title, "Ergebnisformat");
    assert_eq!(
        formats,
        [
            "Automatisch",
            "Festkomma",
            "Wissenschaftlich",
            "Ingenieurwissenschaftlich"
        ]
    );
    super::forms::in_german();
}

/// A label's access key is taken out, as a list shows it, whichever way
/// the language writes it.
pub(crate) fn access_keys() {
    for (label, shown) in [
        ("_Automatic", "Automatic"),
        // Czech, Korean and Chinese, written by their code points (§1).
        ("In\u{17e}_en\u{fd}rsk\u{fd}", "In\u{17e}en\u{fd}rsk\u{fd}"),
        ("\u{c790}\u{b3d9}(_A)", "\u{c790}\u{b3d9}"),
        (
            "\u{5de5}\u{7a0b} (_E) \u{2026}",
            "\u{5de5}\u{7a0b} \u{2026}",
        ),
        ("snake__case", "snake_case"),
        ("ends with (_", "ends with ("),
        ("(_ab)", "(ab)"),
        ("Plain", "Plain"),
    ] {
        assert_eq!(without_access_key(label), shown, "{label}");
    }
}

/// A window's size and maximised state are in the session, which opens
/// the window again with them (the rulebook, R23.13: one mechanism, the
/// session's, not the kit's `window_state`).
pub(crate) fn size_remembered() {
    let application = registered();
    let window = window(View::Basic);
    window.set_default_size(400, 500);
    let kept = window
        .kept()
        .unwrap_or_else(|| panic!("a window with a tab is kept"));
    assert_eq!((kept.width, kept.height, kept.maximised), (400, 500, false));
    window.destroy();
    let next = atomos_calculator::window::Window::restored(
        &application,
        &super::fresh_settings(),
        &atomos_calculator::session::Session::detached(),
        &kept,
    );
    assert_eq!((next.default_width(), next.default_height()), (400, 500));
    next.destroy();
}
