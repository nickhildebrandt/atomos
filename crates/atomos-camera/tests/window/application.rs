// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! window, its shortcuts dialog, its schema, and the window held to the
//! rulebook's interaction patterns (§23).

use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_camera::application::PROGRAM;
use atomos_camera::keys;
use atomos_camera::messages::{self, translated};
use atomos_camera::settings::{self, keys as setting};
use atomos_desktop_kit::layout::{MINIMUM_HEIGHT, MINIMUM_WIDTH};
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, conformance, layout, picture, window_state};

use super::{
    Answers, FRONT, TESTED, closed, drained, fixture, fresh_settings, golden, opened, opened_with,
    part, places, registered, said, scratch, streaming, until,
};

/// The tests of this module.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        // Before the run: an activation the command line did not start.
        Test::new(
            "an_activation_before_the_command_line_opens_nothing",
            unlaunched,
        ),
        Test::new("the_application_opens_one_window_and_quits", runs),
        Test::new(
            "the_main_window_opens_at_the_size_the_last_one_closed_at",
            reopened,
        ),
        Test::new(
            "a_setting_s_action_follows_its_key_in_the_next_window_after_one_closed",
            setting_followed,
        ),
        Test::new(
            "a_window_without_a_session_bus_shows_the_failure_page",
            disconnected,
        ),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new("the_window_keeps_the_interaction_patterns", conforms),
        Test::new(
            "the_window_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
        ),
        Test::new("the_primary_menu_is_the_kit_s_standard_group", menu),
        Test::new("the_viewfinder_works_at_the_smallest_size", narrowest),
        Test::new("the_command_line_says_its_version", version),
        Test::new("the_command_line_without_settings_fails", without_settings),
        Test::new(
            "refused_translations_leave_the_messages_english",
            translations_refused,
        ),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
    ]
}

/// An activation of the application whose command line was not read --
/// the settings not yet opened -- opens no window.
fn unlaunched() {
    let application = registered();
    let before = application.windows().len();
    application.activate();
    drained();
    assert_eq!(application.windows().len(), before);
}

/// The main window opens at the size the last one closed at, as the kit
/// keeps it in the settings a launch opened (R23.13).
fn reopened() {
    let application = registered();
    let root = scratch("reopened-");
    let settings = fresh_settings();
    assert_eq!(
        window_state::reopened(&application, &settings, || {
            opened_with(
                places(root.path()),
                &[],
                Answers::Granted,
                TESTED,
                &settings,
            )
            .upcast()
        }),
        Vec::<String>::new()
    );
    program::set_settings(&application, &fresh_settings());
}

/// A setting's action follows its key in the window opened after one
/// closed: the key written once the first window is gone reaches the next
/// window's action, and the application runs on (camerafeatures' M22.181,
/// a handler the settings' own action left behind, found here).
fn setting_followed() {
    let root = scratch("followed-");
    let settings = fresh_settings();
    let open = || {
        opened_with(
            places(root.path()),
            &[],
            Answers::Granted,
            TESTED,
            &settings,
        )
    };
    let first = open();
    closed(&first);
    let write = |key: &str, value: &glib::Variant| {
        settings
            .set_value(key, value)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        drained();
    };
    write(setting::COUNTDOWN, &"three-seconds".to_variant());
    write(setting::GUIDELINES, &true.to_variant());
    let second = open();
    assert_eq!(
        (
            second.action_state(setting::COUNTDOWN),
            second.action_state(setting::GUIDELINES)
        ),
        (Some("three-seconds".to_variant()), Some(true.to_variant()))
    );
    write(setting::COUNTDOWN, &"ten-seconds".to_variant());
    write(setting::GUIDELINES, &false.to_variant());
    assert_eq!(
        (
            second.action_state(setting::COUNTDOWN),
            second.action_state(setting::GUIDELINES)
        ),
        (Some("ten-seconds".to_variant()), Some(false.to_variant()))
    );
    closed(&second);
    fresh_settings();
}

/// A window of an application that is not registered has no session bus:
/// it cannot ask the portal, and says so.
fn disconnected() {
    let root = scratch("disconnected-");
    let application = adw::Application::builder()
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    let window = atomos_camera::window::Window::new(
        &application,
        &fresh_settings(),
        places(root.path()),
        TESTED,
    );
    window.open();
    assert_eq!(window.state(), atomos_camera_model::capture::State::Failed);
    assert_eq!(window.page(), "failed");
    // No portal was asked: the page says what is missing, not that a
    // portal failed.
    let page: adw::StatusPage = part(&window, "failed_page");
    assert_eq!(
        page.description().as_deref(),
        Some(translated(messages::NO_SESSION_BUS).as_str())
    );
    window.destroy();
    drained();
}

/// The application run as the program is: one window, which a second
/// activation shows again, asking the portal; quitting closes it, and the
/// run ends.
fn runs() {
    // The application's window asks the portal itself: its answer is this
    // test's, not one an earlier test left.
    let _portal = super::portal::answering(Answers::Granted);
    let application = registered();
    let windows = Rc::new(Cell::new((0, 0)));
    let seen = windows.clone();
    let body = std::cell::RefCell::new(Some(move |application: &adw::Application| {
        let first = application.windows().len();
        application.activate();
        drained();
        seen.set((first, application.windows().len()));
        application.activate_action("quit", None);
    }));
    let handler = application.connect_window_added(move |application, _| {
        if let Some(body) = body.borrow_mut().take() {
            let application = application.clone();
            glib::idle_add_local_once(move || body(&application));
        }
    });
    let code = application.run_with_args(&["atomos-camera"]);
    application.disconnect(handler);
    assert_eq!(code, glib::ExitCode::SUCCESS);
    assert_eq!(windows.get(), (1, 1));
    assert!(adw::StyleManager::default().is_dark());
    adw::StyleManager::default().set_color_scheme(adw::ColorScheme::Default);
    drained();
}

/// Every key of the table is in the shortcuts dialog, as GTK names it.
fn shortcuts() {
    let application = registered();
    let root = scratch("shortcuts-");
    let window = opened(places(root.path()), &[FRONT]);
    application.activate_action("shortcuts", None);
    // The dialog's opening is the event waited for: the window under it
    // never stands still, its viewfinder drawing each of the camera's
    // frames, so a wait for two equal frames ends only where two draws fall
    // within one frame of the camera's (2026-12-23: "the window did not
    // settle within 30s" on a loaded gate machine).
    until("the shortcuts dialog is shown", || {
        window.visible_dialog().is_some()
    });
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    picture::dialog_opened(&dialog).unwrap_or_else(|error| panic!("{}", said(&error)));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for row in &keys::TABLE {
        let first = row
            .keys
            .first()
            .unwrap_or_else(|| panic!("a row without keys"));
        let (key, modifiers) =
            gtk::accelerator_parse(*first).unwrap_or_else(|| panic!("{first} is no accelerator"));
        let label = gtk::accelerator_get_label(key, modifiers);
        assert!(
            tree.contains(&label.escape_default().to_string()),
            "{first} ({label}) is not in the dialog"
        );
    }
    dialog.close();
    drained();
    closed(&window);
}

/// The window, its camera shown, held to §23 by the test kit.
fn conforms() {
    let application = registered();
    let root = scratch("conforms-");
    let window = opened(places(root.path()), &[FRONT]);
    assert_eq!(
        conformance::violations(
            &PROGRAM,
            &application,
            &window,
            Path::new(env!("CARGO_MANIFEST_DIR"))
        ),
        Vec::<String>::new()
    );
    closed(&window);
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// The window at 360 by 294 in every language the Camera ships, without
/// a camera and with one shown, fits and draws nothing GTK or libadwaita
/// warns of (the test kit's `conformance::every_language`).
fn every_language() {
    let root = scratch("languages-");
    let (none, front) = (
        || opened(places(root.path()), &[]),
        || opened(places(root.path()), &[FRONT]),
    );
    let views: [conformance::View<'_, atomos_camera::window::Window>; 2] =
        [("no camera", &none), ("a camera", &front)];
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &views,
    );
    drained();
    assert_eq!(found, Vec::<String>::new());
}

/// The labels of a menu's sections.
fn labels(model: &gio::MenuModel) -> Vec<Vec<String>> {
    (0..model.n_items())
        .filter_map(|section| model.item_link(section, gio::MENU_LINK_SECTION))
        .map(|section| {
            (0..section.n_items())
                .filter_map(|item| {
                    section
                        .item_attribute_value(item, gio::MENU_ATTRIBUTE_LABEL, None)
                        .and_then(|label| label.get::<String>())
                })
                .collect()
        })
        .collect()
}

/// The primary menu is the kit's standard group, with the Camera's
/// preferences.
fn menu() {
    let root = scratch("menu-");
    let window = opened(places(root.path()), &[FRONT]);
    let button = part::<gtk::MenuButton>(&window, "menu_button");
    let model = button
        .menu_model()
        .unwrap_or_else(|| panic!("no primary menu"));
    assert_eq!(
        labels(&model),
        [[
            "_Preferences",
            "_Keyboard Shortcuts",
            "_Help",
            "_About Camera"
        ]]
    );
    closed(&window);
}

/// The viewfinder at 360 by 294, which it keeps without a warning: its
/// picture there.
fn narrowest() {
    let root = scratch("narrowest-");
    let window = opened(places(root.path()), &[FRONT]);
    assert_eq!(
        layout::fits(&window, MINIMUM_WIDTH, MINIMUM_HEIGHT),
        Vec::<String>::new()
    );
    streaming(&window);
    // Drawn at once, as `drawn_and_named` draws a live viewfinder.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("viewfinder", "narrowest.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    closed(&window);
}

/// Runs the program with `arguments` and the environment's schemas, or
/// those under `schemas`.
fn program(arguments: &[&str], schemas: Option<&Path>) -> std::process::Output {
    let run = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-camera"))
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

/// `--version` prints the program's name and version, and opens nothing.
fn version() {
    let output = program(&["--version"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("atomos-camera "));
}

/// The program without its schema says so and fails, before any window.
fn without_settings() {
    let empty = scratch("schemas-");
    let output = program(&[], Some(empty.path()));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(settings::SCHEMA.word()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Translations whose directory cannot be bound are refused, and the
/// messages stay English.
fn translations_refused() {
    PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(
        atomos_camera::messages::translated(atomos_camera::messages::CAMERA),
        "Camera"
    );
}

/// The committed schema fixture is what GLib's compiler makes of the
/// schema.
fn compiled_schema() {
    atomos_desktop_testkit::compiled::schemas(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("data"),
        &fixture("settings"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}
