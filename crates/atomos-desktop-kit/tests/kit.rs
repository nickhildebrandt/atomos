// SPDX-License-Identifier: Apache-2.0

//! The kit on a headless display: an app made of a program, its actions and
//! their keys, its primary menu, its help, its about and shortcuts dialogs,
//! its windows' state, its stylesheet, its settings and its translations,
//! each as a person and a screen reader meet them; and the proof of the
//! workspace's ban of in-process picture decoders (`kit/decoders.rs`).

mod common;
#[path = "kit/decoders.rs"]
mod decoders;
#[path = "common/language.rs"]
mod language;
#[path = "common/pictures.rs"]
mod pictures;
#[path = "common/waiting.rs"]
mod waiting;

use std::path::Path;
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Keyboard, Library, Licence, Origin, Program, Source};
use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::{
    about, help, layout, menu, order, settings, toast, translation, window_state,
};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{accessibility, keys, picture, translations};
use atomos_gettext::Message;
use atomos_journal::Priority;
use atomos_testkit::timeout::Timeout;

use common::fixture;
use pictures::golden;

/// The sections of the test app's shortcuts dialog.
const GENERAL: Message = Message::new("General");
const NOTHING: Message = Message::new("Nothing");

/// The test app's keys: an action with keys, keys written out, an action
/// without keys and keys nobody can read.
static KEYS: [Shortcut; 4] = [
    Shortcut {
        action: Some("app.quit"),
        keys: &["<Control>q"],
        section: GENERAL,
        title: Message::new("Quit"),
    },
    Shortcut {
        action: None,
        keys: &["<Control>z"],
        section: GENERAL,
        title: Message::new("Undo"),
    },
    Shortcut {
        action: Some("app.nothing"),
        keys: &[],
        section: NOTHING,
        title: Message::new("No keys"),
    },
    Shortcut {
        action: None,
        keys: &["<Bogus"],
        section: NOTHING,
        title: Message::new("Unreadable keys"),
    },
];

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: "de.ts13.atomos.KitTest",
    name: "Kit Test",
    summary: "Tests the kit",
    about: "_About Kit Test",
    domain: "atomos-kit-test",
    stylesheet: ".kit-test { color: rgb(255, 0, 0); }",
    licence: Licence::Apache20,
    origin: Origin {
        project: "Upstream",
        version: "1.0",
        copyright: "Copyright The Upstream Authors",
        authors: &["First Author", "Second Author"],
        licence: Licence::Gpl2OrLater,
    },
    libraries: &[Library {
        name: "MPFR",
        package: "libmpfr6",
    }],
    sources: &[Source {
        name: "Data Provider",
        notice: "Data licensed under the <a href=\"%s\">Creative Commons Attribution 4.0</a>.",
        licence: "CC-BY-4.0",
    }],
    manual: "desktop/kit-test",
    preferences: Some(preferences),
    close: program::CLOSE_WINDOW,
    keys: &KEYS,
    keyboard: Keyboard::Application,
};

/// The program without preferences.
static PLAIN: Program = Program {
    identifier: "de.ts13.atomos.KitTest.Plain",
    preferences: None,
    ..PROGRAM
};

/// The program with tabs, whose own action closes a tab.
static TABBED: Program = Program {
    identifier: "de.ts13.atomos.KitTest.Tabbed",
    close: "win.close-tab",
    ..PROGRAM
};

/// A terminal, whose keys every program in it may read but Shift+Ctrl's.
static TERMINAL: Program = Program {
    identifier: "de.ts13.atomos.KitTest.Terminal",
    close: "win.close-tab",
    keyboard: Keyboard::Terminal,
    ..PROGRAM
};

/// The test app's preferences: an empty dialog over the window.
fn preferences(window: &gtk::Window) {
    adw::PreferencesDialog::new().present(Some(window));
}

fn main() -> ExitCode {
    let mut tests = vec![
        Test::new(
            "the_application_has_the_common_actions_and_their_keys",
            common_actions,
        ),
        Test::new("a_tabbed_app_s_ctrl_w_closes_its_tab", tabbed),
        Test::new(
            "a_terminal_leaves_control_keys_and_f1_to_its_programs",
            terminal,
        ),
        Test::new(
            "the_about_dialog_names_atomos_its_developer_and_the_origin",
            about_dialog,
        ),
        Test::new(
            "every_licence_is_named_with_its_text_on_the_machine",
            licences,
        ),
        Test::new(
            "the_about_dialog_is_in_the_user_s_language",
            about_translated,
        ),
        Test::new(
            "the_shortcuts_dialog_shows_the_keys_the_application_has",
            shortcuts_dialog,
        ),
        Test::new("the_stylesheets_are_on_the_display", stylesheets),
        Test::new(
            "settings_open_an_installed_schema_and_say_a_missing_one",
            settings_opened,
        ),
        Test::new("messages_are_translated_in_the_domain", messages),
        Test::new(
            "every_window_s_primary_menu_ends_with_the_standard_group_and_each_toggle_is_named",
            menu_completed,
        ),
        Test::new(
            "a_menu_is_completed_once_and_a_window_without_one_is_left",
            menu_edges,
        ),
        Test::new(
            "the_window_s_menu_is_completed_and_not_its_tab_overview_s",
            menu_under_overview,
        ),
        Test::new(
            "a_menu_shown_in_a_popover_menu_of_the_app_s_is_completed",
            menu_in_popover,
        ),
        Test::new("a_missing_manual_is_said_in_a_toast", help_missing),
        Test::new(
            "a_manual_nothing_can_show_is_said_in_a_toast",
            help_unopened,
        ),
        Test::new("f1_looks_for_the_installed_manual", help_installed),
        Test::new("a_window_without_a_toast_overlay_shows_none", toastless),
        Test::new(
            "preferences_are_shown_over_the_active_window",
            preferences_shown,
        ),
        Test::new(
            "quitting_closes_every_window_through_its_close_request",
            quitting,
        ),
        Test::new(
            "a_window_s_size_is_remembered_when_it_closes",
            window_remembered,
        ),
        Test::new(
            "a_schema_without_a_window_s_keys_is_refused",
            window_unremembered,
        ),
        Test::new("the_breakpoints_are_three_named_widths", widths),
        Test::new(
            "a_list_s_sorter_of_names_orders_in_the_desktop_s_one_order",
            names_sorted,
        ),
        Test::ignored(
            "a_sort_of_many_names_by_each_sorter",
            "a measurement: run it with --ignored when measurement 0393 is taken again, alone, in a release build",
            names_sorted_measured,
        ),
        Test::new(
            "a_domain_the_c_library_cannot_take_is_refused",
            refused_domain,
        ),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ];
    tests.extend(decoders::decoders_tests());
    Harness::new(tests)
        .language(|directory| language::bound(PROGRAM.domain, directory))
        .schemas(fixture("settings"))
        .data(fixture("help/broken"))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

thread_local! {
    /// The test app: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application =
        program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE);
}

/// The test app, registered: its startup has run.
fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| {
            panic!(
                "the test app could not be registered: {}",
                atomos_error::said(&error)
            )
        });
    application
}

/// A window of the test app, presented and drawn.
fn window(application: &adw::Application) -> adw::ApplicationWindow {
    let window = adw::ApplicationWindow::builder()
        .application(application)
        .default_width(800)
        .default_height(640)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window
}

/// The dialog an action shows over `window`, once it is drawn.
fn shown(
    application: &adw::Application,
    window: &adw::ApplicationWindow,
    action: &str,
) -> adw::Dialog {
    application.activate_action(action, None);
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("app.{action} showed no dialog over the window"));
    picture::presented(window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    dialog
}

fn tabbed() {
    // Ctrl+W is the tab's; the title bar's window.close keeps no key.
    let application = program::application(&TABBED, gio::ApplicationFlags::NON_UNIQUE);
    assert_eq!(TABBED.common_keys()[1], ("win.close-tab", "<Control>w"));
    assert_eq!(
        application.accels_for_action("win.close-tab"),
        ["<Control>w"]
    );
    assert_eq!(
        application.accels_for_action(program::CLOSE_WINDOW),
        Vec::<glib::GString>::new()
    );
}

fn terminal() {
    // Ctrl+Q, Ctrl+W and F1 are the programs'; Shift+Ctrl closes and
    // quits, and Help keeps its menu item without a key.
    let application = program::application(&TERMINAL, gio::ApplicationFlags::NON_UNIQUE);
    assert_eq!(
        TERMINAL.common_keys(),
        [
            ("app.quit", "<Shift><Control>q"),
            ("win.close-tab", "<Shift><Control>w"),
            ("app.shortcuts", "<Control>question"),
            ("app.preferences", "<Control>comma"),
        ]
    );
    for (action, key) in TERMINAL.common_keys() {
        assert_eq!(application.accels_for_action(action), [key], "{action}");
    }
    assert_eq!(
        application.accels_for_action("app.help"),
        Vec::<glib::GString>::new()
    );
}

fn common_actions() {
    let application = registered();
    for action in ["quit", "about", "shortcuts", "help", "preferences"] {
        assert!(application.has_action(action), "app.{action}");
    }
    assert_eq!(
        PROGRAM.common_keys(),
        [
            ("app.quit", "<Control>q"),
            ("window.close", "<Control>w"),
            ("app.shortcuts", "<Control>question"),
            ("app.help", "F1"),
            ("app.preferences", "<Control>comma"),
        ]
    );
    for (action, key) in PROGRAM.common_keys() {
        assert_eq!(application.accels_for_action(action), [key], "{action}");
    }
    let table: Vec<keys::Row<'_>> = KEYS.iter().map(|row| (row.action, row.keys)).collect();
    // The table names Quit alone of the common keys; the others are said.
    assert_eq!(
        keys::violations(&application, &table, &PROGRAM.common_keys()),
        [
            "the table does not list window.close with its key <Control>w",
            "the table does not list app.shortcuts with its key <Control>question",
            "the table does not list app.help with its key F1",
            "the table does not list app.preferences with its key <Control>comma",
            "a key without an action: \"<Bogus\" is no key",
        ]
    );
    application.activate_action("quit", None);
}

fn about_dialog() {
    let application = registered();
    let window = window(&application);
    let dialog = shown(&application, &window, "about");
    let about = dialog
        .downcast_ref::<adw::AboutDialog>()
        .unwrap_or_else(|| panic!("app.about showed a {}", dialog.type_().name()));
    assert_eq!(about.application_name(), "Kit Test");
    assert_eq!(
        about.comments(),
        "Tests the kit\n\nPart of the atomos Desktop."
    );
    assert_eq!(about.application_icon(), PROGRAM.identifier);
    // The release alone, as every GNOME app shows its version; the commit
    // it was built from is the debug info's.
    assert_eq!(about.version(), atomos_version::VERSION);
    assert!(
        !about.version().contains('(') && !about.version().contains("dirty"),
        "{}",
        about.version()
    );
    assert_eq!(about.developer_name(), "Nick Hildebrandt");
    assert_eq!(about.developers(), ["Nick Hildebrandt"]);
    assert_eq!(about.copyright(), "\u{a9} 2026 Nick Hildebrandt");
    assert_eq!(about.website(), about::WEBSITE);
    assert_eq!(about.license_type(), gtk::License::Custom);
    assert_eq!(
        about.license(),
        "This program comes with absolutely no warranty. You may share and change it under the terms of the \
         <a href=\"file:///usr/share/common-licenses/Apache-2.0\">Apache License, Version 2.0</a>."
    );
    let debug = about.debug_info();
    assert!(
        debug.starts_with(&format!(
            "atomos {}\nde.ts13.atomos.KitTest\nGTK 4.",
            atomos_version::STATED
        )),
        "{debug}"
    );
    assert!(debug.contains("\nlibadwaita 1."), "{debug}");
    // The exact build is there, for a bug report: the commit and its day
    // after the version, as every atomos program says them.
    assert!(
        debug.starts_with(&format!("atomos {} (", atomos_version::VERSION)),
        "{debug}"
    );
    // Untranslated, the language has no translator to credit.
    assert_eq!(about.translator_credits(), "");
    // The credits and the legal notices are drawn on pages of their own:
    // every notice is a label of the dialog's.
    let shown: Vec<String> = labels(about.upcast_ref());
    for expected in [
        "Authors of Upstream",
        "First Author",
        "Upstream 1.0",
        "Copyright The Upstream Authors",
        "Licensed under the <a href=\"file:///usr/share/common-licenses/GPL-2\">GNU General Public License, version 2 or later</a>. \
         The atomos Desktop changed it in 2026, and the changed version is licensed under the \
         <a href=\"file:///usr/share/common-licenses/Apache-2.0\">Apache License, Version 2.0</a>.",
        "GTK",
        "libadwaita",
        "GLib",
        "Graphene",
        "MPFR",
        "Its licences and authors are named in <a href=\"file:///usr/share/doc/libmpfr6/copyright\">its copyright file</a>.",
        "Data Provider",
        "Data licensed under the <a href=\"file:///usr/share/common-licenses/CC-BY-4.0\">Creative Commons Attribution 4.0</a>.",
    ] {
        assert!(
            shown.iter().any(|label| label.contains(expected)),
            "{expected:?} is not in {shown:#?}"
        );
    }
    // Every library's copyright file is where the notice points.
    for library in program::TOOLKIT.iter().chain(PROGRAM.libraries) {
        let file = about::copyright_file(library);
        assert!(
            Path::new(file.trim_start_matches("file://")).is_file(),
            "{file}"
        );
    }
    // And every source's licence is where its notice points.
    for source in PROGRAM.sources {
        let file = source.uri();
        assert!(
            Path::new(file.trim_start_matches("file://")).is_file(),
            "{file}"
        );
    }
    assert!(dialog.close());
    window.destroy();
}

/// The text of every label under `root`, as it is written: markup where it
/// has any.
fn labels(root: &gtk::Widget) -> Vec<String> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        if let Some(label) = widget.downcast_ref::<gtk::Label>() {
            found.push(label.label().to_string());
        }
        found.extend(labels(&widget));
        child = widget.next_sibling();
    }
    found
}

fn licences() {
    let all = [
        (
            Licence::Gpl2OrLater,
            "GPL-2.0-or-later",
            "GPL-2",
            "GNU General Public License, version 2 or later",
        ),
        (
            Licence::Gpl3OrLater,
            "GPL-3.0-or-later",
            "GPL-3",
            "GNU General Public License, version 3 or later",
        ),
        (
            Licence::Lgpl2OrLater,
            "LGPL-2.0-or-later",
            "LGPL-2",
            "GNU Library General Public License, version 2 or later",
        ),
        (
            Licence::Lgpl21OrLater,
            "LGPL-2.1-or-later",
            "LGPL-2.1",
            "GNU Lesser General Public License, version 2.1 or later",
        ),
        (
            Licence::Lgpl3OrLater,
            "LGPL-3.0-or-later",
            "LGPL-3",
            "GNU Lesser General Public License, version 3 or later",
        ),
        (
            Licence::Apache20,
            "Apache-2.0",
            "Apache-2.0",
            "Apache License, Version 2.0",
        ),
    ];
    for (licence, spdx, file, name) in all {
        assert_eq!(licence.spdx(), spdx);
        assert_eq!(licence.file(), file);
        assert_eq!(licence.name().identifier, name);
        assert_eq!(
            licence.uri(),
            format!("file:///usr/share/common-licenses/{file}")
        );
        // Debian's base-files installs every one of them.
        assert!(
            Path::new(program::COMMON_LICENCES).join(file).is_file(),
            "{file}"
        );
        assert!(translation::MESSAGES.contains(&licence.name()), "{name}");
    }
}

fn about_translated() {
    let german = translations::compiled(
        &fixture("translation").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let about = atomos_desktop_kit::about::dialog(&PROGRAM);
    let read = (
        about.application_name(),
        about.comments(),
        about.translator_credits(),
    );
    // Bound back to where the image keeps it -- no catalogue there -- so
    // that the tests after this one read English.
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (read.0.as_str(), read.1.as_str(), read.2.as_str()),
        (
            "Kit-Test",
            "Testet den Bausatz\n\nTeil des atomos-Desktops.",
            "Die \u{dc}bersetzer"
        )
    );
}

fn shortcuts_dialog() {
    let application = registered();
    let window = window(&application);
    let dialog = shown(&application, &window, "shortcuts");
    assert_eq!(dialog.title(), "Keyboard Shortcuts");
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(tree.contains("\"Ctrl+Q\""), "{tree}");
    assert!(tree.contains("\"Ctrl+Z\""), "{tree}");
    assert!(
        !tree.contains("No keys") && !tree.contains("Unreadable keys"),
        "{tree}"
    );
    assert_eq!(accessibility::unnamed(&dialog), Vec::<String>::new());
    // A dialog is drawn as part of its window, over the window dimmed.
    let drawn =
        picture::rendered(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    picture::compare(&drawn, &golden("shortcuts", "dialog.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(dialog.close());
    window.destroy();
}

fn stylesheets() {
    let _application = registered();
    let label = gtk::Label::builder()
        .label("styled")
        .css_classes(["kit-test"])
        .build();
    let window = gtk::Window::builder().child(&label).build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let colour = label.color();
    assert_eq!(
        (colour.red(), colour.green(), colour.blue()),
        (1.0, 0.0, 0.0)
    );
    let key = gtk::Label::builder()
        .label("Ctrl")
        .css_classes(["keycap"])
        .build();
    window.set_child(Some(&key));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        key.height() >= 25,
        "a key cap is at least 25 pixels high: {}",
        key.height()
    );
    window.destroy();
}

fn settings_opened() {
    let opened = settings::open("de.ts13.atomos.KitTest")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(opened.int("accuracy"), 9);
    opened.set_int("accuracy", 12).unwrap_or_else(|error| {
        panic!(
            "the accuracy could not be set: {}",
            atomos_error::said(&error)
        )
    });
    assert_eq!(opened.int("accuracy"), 12);
    assert!(!opened.boolean("show-zeroes"));
    // At their defaults alone: a memory backend of their own, which holds
    // nothing of what was set above.
    let defaults = settings::open_at_defaults("de.ts13.atomos.KitTest")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(defaults.int("accuracy"), 9);
    assert_eq!(
        settings::open_at_defaults("de.ts13.atomos.Absent").map(|_| ()),
        Err(settings::Error::Missing {
            schema: "de.ts13.atomos.Absent".to_owned()
        })
    );
    assert_eq!(
        settings::open("de.ts13.atomos.Absent").map(|_| ()),
        Err(settings::Error::Missing {
            schema: "de.ts13.atomos.Absent".to_owned()
        })
    );
    assert_eq!(
        settings::open("de.ts13.atomos.KitTest.Relocatable").map(|_| ()),
        Err(settings::Error::Relocatable {
            schema: "de.ts13.atomos.KitTest.Relocatable".to_owned()
        })
    );
}

fn messages() {
    let german = translations::compiled(
        &fixture("translation").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let matches = Message {
        context: Some("search"),
        identifier: "%d match",
        plural: Some("%d matches"),
    };
    let hits = Message {
        context: Some("search"),
        identifier: "%d hit",
        plural: Some("%d hits"),
    };
    let read = [
        translation::text(PROGRAM.domain, "Open"),
        translation::in_context(PROGRAM.domain, "menu", "Open"),
        translation::text(PROGRAM.domain, "Not in the catalogue"),
        translation::plural(PROGRAM.domain, "%d result", "%d results", 1),
        translation::plural(PROGRAM.domain, "%d result", "%d results", 2),
        translation::message(PROGRAM.domain, &translation::MENU_HELP),
        translation::message(PROGRAM.domain, &Message::in_context("menu", "Open")),
        translation::message(PROGRAM.domain, &Message::counted("%d result", "%d results")),
        translation::counted(PROGRAM.domain, &matches, 1),
        translation::counted(PROGRAM.domain, &matches, 2),
        translation::counted(PROGRAM.domain, &hits, 1),
        translation::counted(PROGRAM.domain, &hits, 2),
        translation::counted(PROGRAM.domain, &Message::new("Open"), 2),
    ];
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        read,
        [
            "Offen",
            "\u{d6}ffnen",
            "Not in the catalogue",
            "%d Ergebnis",
            "%d Ergebnisse",
            "_Hilfe",
            "\u{d6}ffnen",
            "%d Ergebnis",
            "%d Treffer",
            "%d Treffer insgesamt",
            "%d hit",
            "%d hits",
            "Offen",
        ]
    );
    // Every message with placeholders tells its translators what they are.
    for message in translation::MESSAGES {
        assert_eq!(
            translation::note(&message).is_some(),
            message.identifier.contains('%'),
            "{message:?}"
        );
    }
    assert_eq!(translation::text(PROGRAM.domain, "Open"), "Open");
}

fn refused_domain() {
    for domain in ["", "atomos\0kit"] {
        let error = translation::bind(domain, Path::new(program::LOCALE_DIRECTORY))
            .map(|()| "bound")
            .expect_err(domain);
        assert!(
            matches!(&error.source, atomos_textdomain::Error::Domain { domain: named } if named == domain),
            "{}",
            atomos_error::said(&error)
        );
    }
    let error = translation::bind(PROGRAM.domain, Path::new("/usr/share/\0locale"))
        .map(|()| "bound")
        .expect_err("a directory with a zero byte");
    assert!(
        matches!(error.source, atomos_textdomain::Error::Directory { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        "the app's translations could not be bound: the directory \"/usr/share/\\0locale\" holds \
         a zero byte, which the C library cannot be told",
        "each name said once"
    );
}

fn compiled_schema() {
    atomos_desktop_testkit::compiled::schemas(
        &fixture("settings"),
        &fixture("settings"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}

/// Runs the main loop until `done` holds, within the time something running
/// here answers in.
fn until(done: impl Fn() -> bool) -> bool {
    atomos_desktop_testkit::main_loop::waited(Timeout::Answer, done).is_ok()
}

/// A window of the test app whose header holds a primary menu showing
/// `menu`, under a toast overlay.
fn menu_window(application: &adw::Application, menu: &gio::Menu) -> adw::ApplicationWindow {
    let header = adw::HeaderBar::new();
    let button = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main Menu")
        .primary(true)
        .menu_model(menu)
        .build();
    button.update_property(&[gtk::accessible::Property::Label("Main Menu")]);
    header.pack_end(&button);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    let overlay = adw::ToastOverlay::new();
    overlay.set_child(Some(&view));
    adw::ApplicationWindow::builder()
        .application(application)
        .content(&overlay)
        .build()
}

/// The actions of `menu`'s last group.
fn last_group(menu: &gio::Menu) -> Vec<String> {
    let last = menu
        .item_link(menu.n_items() - 1, gio::MENU_LINK_SECTION)
        .unwrap_or_else(|| panic!("the menu's last item is no group"));
    (0..last.n_items())
        .map(|index| {
            last.item_attribute_value(index, gio::MENU_ATTRIBUTE_ACTION, None)
                .and_then(|action| action.get::<String>())
                .unwrap_or_default()
        })
        .collect()
}

fn menu_completed() {
    let application = registered();
    let menu = gio::Menu::new();
    let first = gio::Menu::new();
    first.append(Some("_New Window"), Some("app.new-window"));
    menu.append_section(None, &first);
    // A window of the application has its menu completed before it is
    // first drawn.
    let window = menu_window(&application, &menu);
    assert_eq!(menu.n_items(), 1);
    // A view not shown yet has its own header and primary button, with the
    // one menu.
    let other = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .primary(true)
        .menu_model(&menu)
        .build();
    other.update_property(&[gtk::accessible::Property::Label("Main Menu")]);
    let footer = adw::HeaderBar::builder().visible(false).build();
    footer.pack_end(&other);
    window
        .content()
        .and_downcast::<adw::ToastOverlay>()
        .and_then(|overlay| overlay.child())
        .and_downcast::<adw::ToolbarView>()
        .unwrap_or_else(|| panic!("no toolbar view"))
        .add_bottom_bar(&footer);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Every primary button's toggle is labelled by its button: the one
    // shown, which the window's check holds, and the other's.
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    let toggle = other
        .first_child()
        .and_downcast::<gtk::ToggleButton>()
        .unwrap_or_else(|| panic!("the menu button holds no toggle first"));
    assert!(gtk::test_accessible_has_relation(
        &toggle,
        gtk::AccessibleRelation::LabelledBy
    ));
    assert_eq!(
        last_group(&menu),
        ["app.preferences", "app.shortcuts", "app.help", "app.about"]
    );
    assert_eq!(
        atomos_desktop_testkit::menu::violations(&window),
        Vec::<String>::new()
    );
    let standard = menu::standard(&PLAIN);
    let labelled: Vec<String> = (0..standard.n_items())
        .map(|index| {
            standard
                .item_attribute_value(index, gio::MENU_ATTRIBUTE_LABEL, None)
                .and_then(|label| label.get::<String>())
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(
        labelled,
        ["_Keyboard Shortcuts", "_Help", "_About Kit Test"]
    );
    window.destroy();
}

fn menu_under_overview() {
    let application = registered();
    let menu = gio::Menu::new();
    let first = gio::Menu::new();
    first.append(Some("_New Window"), Some("app.new-window"));
    menu.append_section(None, &first);
    let window = menu_window(&application, &menu);
    let content = window
        .content()
        .unwrap_or_else(|| panic!("the window has no content"));
    let tabs = adw::TabView::new();
    let overview = adw::TabOverview::builder().view(&tabs).build();
    // The overview's own primary button stands before the window's in a
    // breadth-first search; its menu is another than the window's.
    let own = gio::Menu::new();
    overview.set_secondary_menu(Some(&own));
    window.set_content(Some(&overview));
    overview.set_child(Some(&content));
    let found = menu::primary(&window).unwrap_or_else(|| panic!("no primary menu"));
    assert!(!menu::in_tab_overview(&found));
    assert_eq!(found.menu_model(), Some(menu.clone().upcast()));
    assert!(
        atomos_desktop_testkit::menu::violations(&window)
            .contains(&"the tab overview shows a menu other than the primary menu".to_owned())
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        last_group(&menu),
        ["app.preferences", "app.shortcuts", "app.help", "app.about"]
    );
    assert_eq!(own.n_items(), 0, "the overview's menu was completed");
    // Its button, which libadwaita gives no words, and the button's toggle
    // are labelled by the window's primary menu button: the check, run on
    // the button the open overview shows, finds each labelled (GTK tells a
    // test that a relation is set, not to what). An overview opens on a
    // view with a page.
    tabs.append(&adw::Bin::new());
    overview.set_open(true);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let buttons = overview_buttons(window.upcast_ref());
    assert!(!buttons.is_empty(), "the overview holds no primary button");
    for button in buttons {
        assert!(
            button.is_mapped(),
            "the open overview does not show its primary button"
        );
        assert_eq!(accessibility::unnamed(&button), Vec::<String>::new());
    }
    window.destroy();
}

/// The tab overviews' own primary buttons under `root`.
fn overview_buttons(root: &gtk::Widget) -> Vec<gtk::MenuButton> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        found.extend(
            widget
                .downcast_ref::<gtk::MenuButton>()
                .filter(|button| button.is_primary() && menu::in_tab_overview(button))
                .cloned(),
        );
        found.extend(overview_buttons(&widget));
        child = widget.next_sibling();
    }
    found
}

fn menu_in_popover() {
    let application = registered();
    let window = menu_window(&application, &gio::Menu::new());
    let button = menu::primary(&window).unwrap_or_else(|| panic!("no primary menu"));
    let menu = gio::Menu::new();
    button.set_popover(Some(&gtk::PopoverMenu::from_model(Some(&menu))));
    assert_eq!(button.menu_model(), None);
    assert_eq!(menu::model(&button), Some(menu.clone().upcast()));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        last_group(&menu),
        ["app.preferences", "app.shortcuts", "app.help", "app.about"]
    );
    // A popover that is no menu shows none.
    button.set_popover(Some(&gtk::Popover::new()));
    assert_eq!(menu::model(&button), None);
    window.destroy();
}

fn menu_edges() {
    let application = registered();
    let menu = gio::Menu::new();
    let window = menu_window(&application, &menu);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Once is enough: a menu that ends with About is left as it is.
    let items = menu.n_items();
    assert_eq!(items, 1);
    menu::complete(&window, &PROGRAM);
    assert_eq!(menu.n_items(), items);
    // A menu whose last item is no group, or an empty group, is completed.
    for last in ["item", "empty group"] {
        let other = gio::Menu::new();
        if last == "item" {
            other.append(Some("_Loose"), Some("app.loose"));
        } else {
            other.append_section(None, &gio::Menu::new());
        }
        let button = menu::primary(&window).unwrap_or_else(|| panic!("no primary menu"));
        button.set_menu_model(Some(&other));
        menu::complete(&window, &PROGRAM);
        assert_eq!(
            last_group(&other),
            ["app.preferences", "app.shortcuts", "app.help", "app.about"],
            "{last}"
        );
    }
    window.destroy();
    // A window without a primary menu, or with one without a menu, is left
    // as it is.
    let plain = adw::ApplicationWindow::builder()
        .application(&application)
        .build();
    assert_eq!(menu::primary(&plain), None);
    menu::complete(&plain, &PROGRAM);
    plain.set_content(Some(&gtk::MenuButton::builder().primary(true).build()));
    menu::complete(&plain, &PROGRAM);
    plain.destroy();
}

/// The toasts `window` shows, by their titles.
fn toasted(window: &impl IsA<gtk::Widget>, title: &str) -> bool {
    labels(window.upcast_ref())
        .iter()
        .any(|label| label == title)
}

fn help_missing() {
    let application = registered();
    let window = menu_window(&application, &gio::Menu::new());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let page = help::page(&fixture("help/absent"), &PROGRAM);
    assert_eq!(page, fixture("help/absent/desktop/kit-test.html"));
    glib::MainContext::default().block_on(help::said(
        Some(window.clone().upcast()),
        &PROGRAM,
        page,
    ));
    assert!(
        until(|| toasted(&window, "The manual is not installed")),
        "{:#?}",
        labels(window.upcast_ref())
    );
    unshown_help("is not installed");
    window.destroy();
    // Without a window, the journal alone says it.
    glib::MainContext::default().block_on(help::said(
        None,
        &PROGRAM,
        help::page(&fixture("help/absent"), &PROGRAM),
    ));
    unshown_help("is not installed");
}

/// Waits for the journal's entry of a manual's page not shown, at
/// warning, whose cause after the page's name `cause` begins.
#[track_caller]
fn unshown_help(cause: &str) {
    let entry = journal::awaited(Sought::Failure("help"));
    assert_eq!(entry.priority(), Priority::Warning);
    let page = entry
        .message()
        .strip_prefix("help: the manual's page ")
        .unwrap_or_else(|| panic!("the entry names the page: {entry}"));
    assert!(page.contains(&format!(" {cause}: ")), "{entry}");
}

fn help_unopened() {
    let application = registered();
    let window = menu_window(&application, &gio::Menu::new());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let page = help::page(&fixture("help/manual"), &PROGRAM);
    let opened =
        glib::MainContext::default().block_on(help::opened(Some(window.upcast_ref()), &page));
    let error = opened
        .map(|()| "opened")
        .expect_err("the browser cannot start");
    assert_eq!(error.message(), translation::MANUAL_UNOPENED);
    assert!(
        atomos_error::said(&error).starts_with("the manual's page file://"),
        "{}",
        atomos_error::said(&error)
    );
    glib::MainContext::default().block_on(help::said(
        Some(window.clone().upcast()),
        &PROGRAM,
        page,
    ));
    assert!(until(|| toasted(&window, "The manual could not be opened")));
    unshown_help("could not be opened");
    window.destroy();
}

fn help_installed() {
    let application = registered();
    let window = menu_window(&application, &gio::Menu::new());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        help::page(Path::new(help::DIRECTORY), &PROGRAM),
        Path::new("/usr/share/doc/atomos/html/desktop/kit-test.html")
    );
    // The machine the tests run on has no manual of the test app: F1 looks
    // where an image installs it, and says that it is not there.
    window.present();
    application.activate_action("help", None);
    assert!(until(|| toasted(&window, "The manual is not installed")));
    window.destroy();
}

fn toastless() {
    let window = gtk::Window::new();
    assert!(!toast::show(&window, "nowhere"));
    let overlay = adw::ToastOverlay::new();
    window.set_child(Some(&overlay));
    // Text, never markup: an ampersand is shown as it is.
    assert!(toast::show(&window, "Tom & Jerry <here>"));
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        until(|| toasted(&window, "Tom & Jerry <here>")),
        "{:#?}",
        labels(window.upcast_ref())
    );
    window.destroy();
}

fn preferences_shown() {
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    // With no window, there is nothing to show them over.
    application.activate_action("preferences", None);
    let window = window(&application);
    let dialog = shown(&application, &window, "preferences");
    assert!(
        dialog.is::<adw::PreferencesDialog>(),
        "{}",
        dialog.type_().name()
    );
    assert!(dialog.close());
    window.destroy();
}

fn quitting() {
    let application = registered();
    let closed = window(&application);
    // Dialogs over a window, one over the other, go with it.
    adw::AlertDialog::new(Some("Below"), None).present(Some(&closed));
    adw::AlertDialog::new(Some("Above"), None).present(Some(&closed));
    let refusing = window(&application);
    refusing.connect_close_request(|_| glib::Propagation::Stop);
    // A plain GTK window, with no dialogs of libadwaita's, is closed too.
    let plain = gtk::Window::builder().application(&application).build();
    picture::presented(&plain).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    application.activate_action("quit", None);
    assert!(!closed.is_visible());
    assert_eq!(closed.dialogs().n_items(), 0);
    assert!(!plain.is_visible());
    // A window that refuses to close keeps itself, and the application.
    assert!(refusing.is_visible());
    refusing.destroy();
}

fn window_remembered() {
    let settings = settings::open("de.ts13.atomos.KitTest")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let first = gtk::Window::builder()
        .default_width(400)
        .default_height(300)
        .build();
    window_state::remember(&first, &settings)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Never written, the window keeps its own size.
    assert_eq!(first.default_size(), (400, 300));
    first.set_default_size(520, 410);
    picture::presented(&first).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first.close();
    assert_eq!(
        (
            settings.int(window_state::WIDTH),
            settings.int(window_state::HEIGHT),
            settings.boolean(window_state::MAXIMIZED)
        ),
        (520, 410, false)
    );
    settings
        .set_boolean(window_state::MAXIMIZED, true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let second = gtk::Window::new();
    window_state::remember(&second, &settings)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(second.default_size(), (520, 410));
    picture::presented(&second).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        until(|| second.is_maximized()),
        "a window remembered maximised is maximised"
    );
    second.destroy();
    for key in [
        window_state::WIDTH,
        window_state::HEIGHT,
        window_state::MAXIMIZED,
    ] {
        settings.reset(key);
    }
}

fn window_unremembered() {
    let settings = gio::Settings::with_path(
        "de.ts13.atomos.KitTest.Relocatable",
        "/de/ts13/atomos/KitTest/Relocatable/",
    );
    let window = gtk::Window::new();
    let error = window_state::remember(&window, &settings)
        .map(|()| "remembered")
        .expect_err("the schema has no window keys");
    assert_eq!(
        atomos_error::said(&error),
        "the settings schema de.ts13.atomos.KitTest.Relocatable has no key window-width, which a window's state is kept in"
    );
    window.destroy();
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (the one
/// order of names, decision 0205: numbers by value, accents and case after
/// the letters, lower case first); an item without a text as an empty one.
fn names_sorted() {
    let store = gio::ListStore::new::<glib::Object>();
    for name in ["file10", "\u{C9}t\u{E9}", "file2", "ete", "Ete"] {
        store.append(&gtk::StringObject::new(name));
    }
    store.append(&glib::Object::new::<glib::Object>());
    let expression = gtk::ClosureExpression::with_callback(
        [] as [gtk::Expression; 0],
        |values: &[glib::Value]| {
            values
                .first()
                .and_then(|value| value.get::<gtk::StringObject>().ok())
                .map(|text| text.string().to_string())
        },
    );
    let sorted = gtk::SortListModel::new(Some(store), Some(order::names(expression)));
    let names: Vec<String> = (0..sorted.n_items())
        .filter_map(|index| sorted.item(index))
        .map(|item| {
            item.downcast_ref::<gtk::StringObject>()
                .map_or_default(|text| text.string().to_string())
        })
        .collect();
    assert_eq!(
        names,
        ["", "ete", "Ete", "\u{C9}t\u{E9}", "file2", "file10"]
    );
    // A value of another type is no text: every item is alike, and the
    // list keeps the order it came in (GTK's sort is stable).
    let store = gio::ListStore::new::<gtk::StringObject>();
    for name in ["b", "a"] {
        store.append(&gtk::StringObject::new(name));
    }
    let sorted = gtk::SortListModel::new(
        Some(store),
        Some(order::names(gtk::ConstantExpression::new(7_u32))),
    );
    let names: Vec<String> = (0..sorted.n_items())
        .filter_map(|index| sorted.item(index).and_downcast::<gtk::StringObject>())
        .map(|text| text.string().to_string())
        .collect();
    assert_eq!(names, ["b", "a"]);
}

/// The distinct names of the files beneath `directory`, gathered into
/// `names`.
fn gathered(directory: &Path, names: &mut std::collections::BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            names.insert(name.to_owned());
        }
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            gathered(&entry.path(), names);
        }
    }
}

/// How long sorting a list of `names` by `sorter` takes: the shortest of
/// five sorts, in milliseconds.
fn sort_time(names: &[String], sorter: &gtk::Sorter) -> f64 {
    let store = gio::ListStore::new::<gtk::StringObject>();
    let objects: Vec<gtk::StringObject> = names
        .iter()
        .map(|name| gtk::StringObject::new(name))
        .collect();
    store.extend_from_slice(&objects);
    (0..5)
        .map(|_| {
            let started = std::time::Instant::now();
            let model = gtk::SortListModel::new(Some(store.clone()), Some(sorter.clone()));
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(model.n_items(), store.n_items());
            elapsed
        })
        .fold(f64::INFINITY, f64::min)
}

/// Measurement 0393: a list of the names beneath `/usr/share` and
/// `/usr/lib`, in an order of its own, sorted by GTK's string sorter as
/// the lists had it, by a sorter that compares the names in the one order,
/// and by the kit's sorter of names; each sorted list in the one order.
#[expect(
    clippy::print_stdout,
    reason = "a measurement's own lines, which the test harness shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn names_sorted_measured() {
    let mut gathered_names = std::collections::BTreeSet::new();
    for directory in ["/usr/share", "/usr/lib"] {
        gathered(Path::new(directory), &mut gathered_names);
    }
    let mut names: Vec<String> = gathered_names.into_iter().collect();
    // An order of its own, the same in every run: a Fisher-Yates shuffle
    // by a xorshift generator.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for index in (1..names.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bound = u64::try_from(index + 1).unwrap_or(u64::MAX);
        let other = usize::try_from(state % bound).unwrap_or(0);
        names.swap(index, other);
    }
    let text = gtk::PropertyExpression::new(
        gtk::StringObject::static_type(),
        None::<&gtk::Expression>,
        "string",
    );
    let glib_sorter: gtk::Sorter = gtk::StringSorter::new(Some(text.clone())).upcast();
    let comparing = {
        let text = text.clone();
        gtk::CustomSorter::new(move |one, other| {
            let name = |item: &glib::Object| {
                text.evaluate(Some(item))
                    .and_then(|value| value.get::<Option<String>>().ok().flatten())
                    .unwrap_or_default()
            };
            atomos_matching::compare_names(&name(one), &name(other)).into()
        })
        .upcast::<gtk::Sorter>()
    };
    let kit = order::names(&text);
    println!("names {}", names.len());
    for count in [1_000, 50_000, names.len()] {
        let some = names.get(..count).unwrap_or(&names);
        println!(
            "{count} names: string sorter {:.1} ms, comparing sorter {:.1} ms, kit sorter {:.1} ms",
            sort_time(some, &glib_sorter),
            sort_time(some, &comparing),
            sort_time(some, &kit),
        );
    }
    // The kit's sorter keeps the one order.
    let store = gio::ListStore::new::<gtk::StringObject>();
    for name in &names {
        store.append(&gtk::StringObject::new(name));
    }
    let sorted = gtk::SortListModel::new(Some(store), Some(kit));
    let listed: Vec<String> = (0..sorted.n_items())
        .filter_map(|index| sorted.item(index).and_downcast::<gtk::StringObject>())
        .map(|text| text.string().to_string())
        .collect();
    names.sort_by(|one, other| atomos_matching::compare_names(one, other));
    assert_eq!(listed, names);
}

fn widths() {
    assert_eq!(
        layout::CONDITIONS,
        ["max-width: 400sp", "max-width: 600sp", "max-width: 720sp"]
    );
    assert_eq!((layout::MINIMUM_WIDTH, layout::MINIMUM_HEIGHT), (360, 294));
}
