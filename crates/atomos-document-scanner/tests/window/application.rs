// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! window, its keys and shortcuts dialog, its about dialog and its
//! schema.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::shortcuts;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, picture, window_state};
use atomos_desktop_vocabulary::acts;
use atomos_document_scanner::application;
use atomos_document_scanner::keys;
use atomos_document_scanner::messages;
use atomos_document_scanner::page_item::PageItem;
use atomos_document_scanner::scanning::Scanning;
use atomos_document_scanner::settings::{SCHEMA, keys as setting};
use atomos_document_scanner::window::Window;

use super::service::{ScanService, Script, Shade, Step, paper};
use super::{
    application_socket, chooser_answered, drained, fixture, golden, idle, opened_with, pressed,
    registered, respond, said, scratch, text, until,
};

/// The tests that run before any window of the application opens.
pub(crate) fn before_window_tests() -> Vec<Test> {
    vec![Test::new(
        "before_the_command_line_nothing_opens",
        before_the_command_line,
    )]
}

/// The tests of this module.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new("the_about_dialog_names_the_document_scanner", about),
        Test::new("every_key_of_the_table_does_its_action", keys_pressed),
        Test::new("the_command_line_says_its_version", version),
        Test::new("a_state_folder_not_absolute_keeps_no_draft", relative_state),
        Test::new(
            "a_refused_translation_binding_keeps_english",
            refused_translations,
        ),
        Test::new("the_command_line_without_settings_fails", without_settings),
        Test::new("the_application_opens_one_window_and_quits", runs),
        Test::new(
            "the_main_window_opens_at_the_size_the_last_one_closed_at",
            reopened,
        ),
        Test::new(
            "a_setting_s_action_follows_its_key_in_the_next_window_after_one_closed",
            setting_followed,
        ),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ]
}

/// Before the command line is read, an activation opens no window.
fn before_the_command_line() {
    let application = registered();
    let before = application.windows().len();
    application.activate();
    drained();
    assert_eq!(application.windows().len(), before);
}

/// The application run as the program is: one window, scanning through the
/// service it was given, which a second activation shows again; quitting
/// closes it, and the run ends.
fn runs() {
    let application = registered();
    let left: Vec<String> = application
        .windows()
        .iter()
        .map(|window| format!("{} {:?}", window.type_().name(), window.title()))
        .collect();
    assert!(left.is_empty(), "windows left by earlier tests: {left:?}");
    let service = ScanService::serving_at(&application_socket(), Script::one_scanner());
    let seen = Rc::new(RefCell::new((0, 0, false)));
    let held = seen.clone();
    let body = RefCell::new(Some(move |application: &adw::Application| {
        let first = application.windows().len();
        application.activate();
        drained();
        let ready = application
            .windows()
            .first()
            .and_then(|window| window.downcast_ref::<Window>().cloned())
            .is_some_and(|window| {
                idle(&window);
                window.stack_page() == "startup"
            });
        held.replace((first, application.windows().len(), ready));
        application.activate_action("quit", None);
    }));
    let handler = application.connect_window_added(move |application, _| {
        if let Some(body) = body.borrow_mut().take() {
            let application = application.clone();
            glib::idle_add_local_once(move || body(&application));
        }
    });
    let code = application.run_with_args(&["atomos-document-scanner"]);
    application.disconnect(handler);
    assert_eq!(code, glib::ExitCode::SUCCESS);
    assert_eq!(*seen.borrow(), (1, 1, true));
    assert_eq!(service.calls("ListScanners").len(), 1);
}

/// Every key of the table is in the shortcuts dialog, as GTK names it.
fn shortcuts() {
    let application = registered();
    let service = ScanService::serving(Script::one_scanner());
    let window = opened_with(&service, &super::fresh_settings());
    application.activate_action("shortcuts", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for row in &shortcuts::table(&application::PROGRAM) {
        let first = row
            .keys
            .first()
            .unwrap_or_else(|| panic!("a row without keys"));
        let (key, modifiers) = gtk::accelerator_parse(first.to_string())
            .unwrap_or_else(|| panic!("{first} is no accelerator"));
        let label = gtk::accelerator_get_label(key, modifiers);
        assert!(
            tree.contains(&label.escape_default().to_string()),
            "{first} ({label}) is not in the dialog"
        );
    }
    dialog.close();
    drained();
    window.destroy();
}

/// The about dialog is the kit's, with the Document Scanner's icon, which
/// the icon theme finds, and the crop's.
fn about() {
    let application = registered();
    let service = ScanService::serving(Script::one_scanner());
    let window = opened_with(&service, &super::fresh_settings());
    application.activate_action("about", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AboutDialog>()
        .unwrap_or_else(|| panic!("no about dialog"));
    assert_eq!(dialog.application_name(), text(messages::DOCUMENT_SCANNER));
    assert_eq!(dialog.application_icon(), SCHEMA.word());
    let theme = gtk::IconTheme::for_display(&WidgetExt::display(&window));
    for icon in [
        SCHEMA.word(),
        "de.ts13.atomos.DocumentScanner-symbolic",
        "de.ts13.atomos.DocumentScanner.crop-symbolic",
    ] {
        assert!(theme.has_icon(icon), "the icon theme finds {icon}");
    }
    dialog.close();
    drained();
    window.destroy();
}

/// The number of pages of `window`'s document.
fn pages_of(window: &Window) -> usize {
    window.pages().len()
}

/// Each key of the table is set for its action; each key of the window's
/// does what its action does, pressed as GTK delivers it.
fn keys_pressed() {
    let application = registered();
    for row in &shortcuts::table(&application::PROGRAM) {
        let Some(action) = row.action else {
            continue;
        };
        for key in row.keys {
            assert!(
                application
                    .actions_for_accel(&key.to_string())
                    .iter()
                    .any(|set| set == action),
                "{key} sets {action}"
            );
        }
    }
    let service = ScanService::serving(Script::one_scanner());
    service.script(|script| {
        script.scans.push_back(vec![
            Step::Page("image/png", paper(Shade::Blue)),
            Step::Finished(false),
        ]);
        script.scans.push_back(vec![
            Step::Page("image/png", paper(Shade::Green)),
            Step::Page("image/png", paper(Shade::Red)),
            Step::Finished(false),
        ]);
        script.scans.push_back(vec![Step::Held]);
    });
    let settings = super::fresh_settings();
    settings
        .set_int(setting::PAGE_DELAY, 0)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = opened_with(&service, &settings);
    assert!(pressed(&window, "<Control>1"));
    idle(&window);
    assert_eq!(pages_of(&window), 1);
    assert!(pressed(&window, "<Control>2"));
    idle(&window);
    assert_eq!(pages_of(&window), 3);
    assert!(pressed(&window, "<Control>m"));
    until("the batch's page is held", || service.holding());
    assert!(pressed(&window, "Escape"));
    until("the batch stops", || !window.scanning());
    idle(&window);
    assert_eq!(pages_of(&window), 3);
    super::select(&window, 2);
    let original = window.pages();
    assert!(pressed(&window, "less"));
    assert_eq!(
        window.pages(),
        [
            original[0].clone(),
            original[2].clone(),
            original[1].clone()
        ]
    );
    assert!(pressed(&window, "greater"));
    assert_eq!(window.pages(), original);
    assert!(pressed(&window, "bracketright"));
    assert_eq!(window.items().get(2).map(PageItem::rotation), Some(90));
    assert!(pressed(&window, "bracketleft"));
    assert!(pressed(&window, "bracketleft"));
    assert_eq!(window.items().get(2).map(PageItem::rotation), Some(270));
    assert!(pressed(&window, "Delete"));
    assert_eq!(pages_of(&window), 2);
    // Save As: its key, its button, its dialog and its shortcut say the
    // catalogue's word (R23.6).
    let save = super::descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.action_name().as_deref() == Some("win.save"))
        .unwrap_or_else(|| panic!("no Save As button"));
    assert_eq!(
        save.tooltip_text().as_deref(),
        Some(acts::SAVE_AS.name.identifier)
    );
    let shortcut = keys::TABLE
        .iter()
        .find(|shortcut| shortcut.action == Some("win.save"))
        .unwrap_or_else(|| panic!("no Save As row"));
    assert_eq!(shortcut.title.message(), acts::SAVE_AS.name);
    assert_eq!(shortcut.keys, acts::SAVE_AS.keys);
    assert!(pressed(&window, "<Shift><Control>s"));
    until("the file chooser shows", || !super::choosers().is_empty());
    assert_eq!(
        super::choosers()
            .first()
            .and_then(gtk::prelude::GtkWindowExt::title)
            .as_deref(),
        Some(acts::SAVE_AS.name.identifier)
    );
    chooser_answered(gtk::ResponseType::Cancel, None, None);
    // Ctrl+N opens a new window across the desktop (R23.9), and so is no
    // key of a new document.
    assert!(!pressed(&window, "<Control>n"));
    gtk::prelude::WidgetExt::activate_action(&window, "win.new-document", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    respond(&window, &text(messages::DISCARD.message()));
    assert_eq!(pages_of(&window), 0);
    window.destroy();
}

/// Runs the program with `arguments` and the environment's schemas, or
/// those under `schemas`.
fn program(arguments: &[&str], schemas: Option<&Path>) -> std::process::Output {
    let run = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-document-scanner"))
        .args(arguments)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    match schemas {
        Some(schemas) => run.env("GSETTINGS_SCHEMA_DIR", schemas),
        None => run,
    }
    .output()
    .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A window closed at a size leaves it in the settings, and the window
/// opened next opens at it (the rulebook, R23.13): the kit's, through the
/// Document Scanner's own window.
fn reopened() {
    let application = registered();
    let service = ScanService::serving(Script::no_scanner());
    let settings = super::fresh_settings();
    assert_eq!(
        window_state::reopened(&application, &settings, || {
            Window::new(&application, &settings, Scanning::at(service.socket())).upcast()
        }),
        Vec::<String>::new()
    );
    super::fresh_settings();
}

/// A setting's action follows its key in the window opened after one
/// closed: the key written once the first window is gone reaches the next
/// window's action, and the application runs on (camerafeatures' M22.181,
/// a handler the settings' own action left behind).
fn setting_followed() {
    let service = ScanService::serving(Script::no_scanner());
    let settings = super::fresh_settings();
    let first = opened_with(&service, &settings);
    first.close();
    first.destroy();
    settings
        .set_string(setting::DOCUMENT_TYPE, "text")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let second = opened_with(&service, &settings);
    assert_eq!(
        second.action_state(setting::DOCUMENT_TYPE),
        Some("text".to_variant())
    );
    settings
        .set_string(setting::DOCUMENT_TYPE, "photo")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(
        second.action_state(setting::DOCUMENT_TYPE),
        Some("photo".to_variant())
    );
    second.destroy();
    super::fresh_settings();
}

/// `--version` prints the program's name and version, and opens nothing.
fn version() {
    let output = program(&["--version"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("atomos-document-scanner "));
}

/// Where the state folder is no absolute path, the program keeps no draft
/// in it, nor anywhere relative to where it is run.
fn relative_state() {
    let working = scratch("relative-state-");
    let output = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-document-scanner"))
        .args(["--version"])
        .current_dir(working.path())
        .env("HOME", "home")
        .env("XDG_STATE_HOME", "state")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let left: Vec<PathBuf> = std::fs::read_dir(working.path())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    assert_eq!(left, Vec::<PathBuf>::new());
}

/// The program without its schema says so and fails, before any window.
fn without_settings() {
    let empty = scratch("schemas-");
    let output = program(&[], Some(empty.path()));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(SCHEMA.word()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A directory the C library cannot take leaves the messages as written.
fn refused_translations() {
    application::PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(
        messages::translated(messages::DOCUMENT_SCANNER),
        "Document Scanner"
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    atomos_desktop_testkit::compiled::schemas(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("data"),
        &fixture("settings"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}
