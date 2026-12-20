// SPDX-License-Identifier: Apache-2.0

//! The kit on a headless display: an app made of a program, its actions and
//! their keys, its about and shortcuts dialogs, its stylesheet, its settings
//! and its translations, each as a person and a screen reader meet them.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Origin, Program};
use atomos_desktop_kit::shortcuts::{Item, Keys, Section};
use atomos_desktop_kit::{settings, translation};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::{accessibility, picture, translations};

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: "de.ts13.atomos.KitTest",
    name: "Kit Test",
    summary: "Tests the kit",
    domain: "atomos-kit-test",
    stylesheet: ".kit-test { color: rgb(255, 0, 0); }",
    licence: gtk::License::Apache20,
    origin: Origin {
        project: "Upstream",
        version: "1.0",
        website: "https://example.org",
        copyright: "Copyright The Upstream Authors",
        licence: gtk::License::Gpl30,
    },
};

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "the_application_has_the_common_actions_and_their_keys",
            common_actions,
        ),
        Test::new("the_about_dialog_names_atomos_and_the_origin", about_dialog),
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
            "a_domain_the_c_library_cannot_take_is_refused",
            refused_domain,
        ),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ];
    Harness::new(tests)
        .schemas(fixture("settings"))
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// A fixture directory of this target's.
fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// A golden of this target's.
fn golden(id: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(id)
        .join(file)
}

/// The sections of the test app's shortcuts dialog: an action with keys,
/// keys written out, an action without keys and keys nobody can read.
fn sections() -> Vec<Section> {
    vec![
        Section {
            title: "General".to_owned(),
            items: vec![
                Item {
                    title: "Quit".to_owned(),
                    keys: Keys::Action("app.quit".to_owned()),
                },
                Item {
                    title: "Undo".to_owned(),
                    keys: Keys::Written("<Control>z".to_owned()),
                },
            ],
        },
        Section {
            title: "Nothing".to_owned(),
            items: vec![
                Item {
                    title: "No keys".to_owned(),
                    keys: Keys::Action("app.nothing".to_owned()),
                },
                Item {
                    title: "Unreadable keys".to_owned(),
                    keys: Keys::Written("<Bogus".to_owned()),
                },
            ],
        },
    ]
}

thread_local! {
    /// The test app: one per process, as GApplication exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application =
        program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE, sections);
}

/// The test app, registered: its startup has run.
fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| {
            panic!(
                "the test app could not be registered: {}",
                atomos_journal::said(&error)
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
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
    picture::presented(window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    dialog
}

fn common_actions() {
    let application = registered();
    for action in ["quit", "about", "shortcuts"] {
        assert!(application.has_action(action), "app.{action}");
    }
    for (action, key) in program::COMMON_KEYS {
        assert_eq!(application.accels_for_action(action), [key], "{action}");
    }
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
    assert_eq!(about.comments(), "Tests the kit");
    assert_eq!(about.application_icon(), PROGRAM.identifier);
    assert_eq!(about.version(), atomos_version::STATED);
    assert_eq!(about.developer_name(), atomos_desktop_kit::about::DEVELOPER);
    assert_eq!(about.website(), atomos_desktop_kit::about::WEBSITE);
    assert_eq!(about.license_type(), gtk::License::Apache20);
    // Untranslated, the language has no translator to credit.
    assert_eq!(about.translator_credits(), "");
    assert!(dialog.close());
    window.destroy();
}

fn about_translated() {
    let german = translations::compiled(
        &fixture("translation").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let about = atomos_desktop_kit::about::dialog(&PROGRAM);
    let read = (
        about.application_name(),
        about.comments(),
        about.translator_credits(),
    );
    // Bound back to where the image keeps it -- no catalogue there -- so
    // that the tests after this one read English.
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(
        (read.0.as_str(), read.1.as_str(), read.2.as_str()),
        ("Kit-Test", "Testet den Bausatz", "Die \u{dc}bersetzer")
    );
}

fn shortcuts_dialog() {
    let application = registered();
    let window = window(&application);
    let dialog = shown(&application, &window, "shortcuts");
    assert_eq!(dialog.title(), "Keyboard Shortcuts");
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(tree.contains("\"Ctrl+Q\""), "{tree}");
    assert!(tree.contains("\"Ctrl+Z\""), "{tree}");
    assert!(
        !tree.contains("No keys") && !tree.contains("Unreadable keys"),
        "{tree}"
    );
    assert_eq!(accessibility::unnamed(&dialog), Vec::<String>::new());
    // A dialog is drawn as part of its window, over the window dimmed.
    let drawn = picture::rendered(&window)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    picture::compare(&drawn, &golden("shortcuts", "dialog.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(
        key.height() >= 25,
        "a key cap is at least 25 pixels high: {}",
        key.height()
    );
    window.destroy();
}

fn settings_opened() {
    let opened = settings::open("de.ts13.atomos.KitTest")
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(opened.int("accuracy"), 9);
    opened.set_int("accuracy", 12).unwrap_or_else(|error| {
        panic!(
            "the accuracy could not be set: {}",
            atomos_journal::said(&error)
        )
    });
    assert_eq!(opened.int("accuracy"), 12);
    assert!(!opened.boolean("show-zeroes"));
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
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let read = [
        translation::text(PROGRAM.domain, "Open"),
        translation::in_context(PROGRAM.domain, "menu", "Open"),
        translation::text(PROGRAM.domain, "Not in the catalogue"),
        translation::plural(PROGRAM.domain, "%d result", "%d results", 1),
        translation::plural(PROGRAM.domain, "%d result", "%d results", 2),
    ];
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(
        read,
        [
            "Offen",
            "\u{d6}ffnen",
            "Not in the catalogue",
            "%d Ergebnis",
            "%d Ergebnisse"
        ]
    );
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
            atomos_journal::said(&error)
        );
    }
    let error = translation::bind(PROGRAM.domain, Path::new("/usr/share/\0locale"))
        .map(|()| "bound")
        .expect_err("a directory with a zero byte");
    assert!(
        matches!(error.source, atomos_textdomain::Error::Directory { .. }),
        "{}",
        atomos_journal::said(&error)
    );
    assert_eq!(
        atomos_journal::said(&error),
        "the app's translations could not be bound: the directory \"/usr/share/\\0locale\" holds \
         a zero byte, which the C library cannot be told",
        "each name said once"
    );
}

fn compiled_schema() {
    let directory = tempfile::Builder::new()
        .prefix("schemas-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let status = std::process::Command::new("/usr/bin/glib-compile-schemas")
        .arg("--strict")
        .arg("--targetdir")
        .arg(directory.path())
        .arg(fixture("settings"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-schemas could not be started: {}",
                atomos_journal::said(&error)
            )
        });
    assert!(status.success(), "glib-compile-schemas: {status}");
    let compiled = |path: &Path| {
        std::fs::read(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_journal::said(&error)))
    };
    assert!(
        compiled(&directory.path().join("gschemas.compiled"))
            == compiled(&fixture("settings").join("gschemas.compiled")),
        "the committed gschemas.compiled is not the schema's: run tests/fixtures/settings/make-fixtures.sh"
    );
}
