// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! window on activation, its actions before a window is open, and what it
//! says where its icons or its translations cannot be had.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::window_state;
use atomos_weather::application::{self, PROGRAM};
use atomos_weather::window::Window;

use crate::service::{Answer, fake};
use crate::{drained, fresh_settings, registered, said, sources, test};

/// The tests of the application before anything gave it its settings.
pub(crate) fn unlaunched_tests() -> Vec<Test> {
    vec![test(
        "before_the_command_line_nothing_opens",
        before_the_command_line,
    )]
}

/// The tests of the application.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        test("the_application_runs_and_quits", runs),
        test(
            "the_main_window_opens_at_the_size_the_last_one_closed_at",
            reopened,
        ),
        test("resources_that_do_not_register_are_said", unregistered),
        test(
            "refused_translations_leave_the_messages_english",
            translations,
        ),
        test("the_command_line_says_the_version", version),
        test("the_command_line_without_settings_fails", without_settings),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
        Test::ignored(
            "the_compiled_resource_is_glib_s",
            "an oracle: needs glib-compile-resources and xmllint, and the mechanism stage runs it",
            compiled_resource,
        ),
    ]
}

/// The application, without the windows the tests before left open.
fn alone() -> adw::Application {
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    drained();
    application
}

/// The Weather's windows.
fn windows(application: &adw::Application) -> Vec<Window> {
    application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Window>().ok())
        .collect()
}

/// Before the command line has opened the settings, an activation and the
/// search provider's actions open no window.
fn before_the_command_line() {
    let application = application::application(&sources());
    // An identifier of its own: the target's application, which a launch
    // would have given its settings, holds the program's on the bus.
    application.set_application_id(Some("de.ts13.atomos.Weather.Unlaunched"));
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application.activate();
    application.activate_action("show-place", Some(&"current".to_variant()));
    application.activate_action("show-search", Some(&"oslo".to_variant()));
    drained();
    assert_eq!(windows(&application), Vec::<Window>::new());
    // Not finalised while it is registered, as a program's application is
    // not either.
    std::mem::forget(application);
}

/// The program's run: its window, the same window for a second
/// activation, and `app.quit` ending the run.
fn runs() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    fresh_settings();
    let application = alone();
    let seen = Rc::new(RefCell::new(None::<usize>));
    let held = seen.clone();
    let body = RefCell::new(Some(move |application: &adw::Application| {
        application.activate();
        drained();
        held.replace(Some(windows(application).len()));
        application.activate_action("quit", None);
    }));
    let handler = application.connect_window_added(move |application, _| {
        if let Some(body) = body.borrow_mut().take() {
            let application = application.clone();
            glib::idle_add_local_once(move || body(&application));
        }
    });
    let code = application.run_with_args(&["atomos-weather"]);
    application.disconnect(handler);
    assert_eq!(code, glib::ExitCode::SUCCESS);
    assert_eq!(
        *seen.borrow(),
        Some(1),
        "a second activation shows the same window"
    );
    for window in application.windows() {
        window.destroy();
    }
    drained();
}

/// Icons that do not register leave the window without them.
fn unregistered() {
    application::started(Err(glib::Error::new(
        gio::ResourceError::Internal,
        "no bundle",
    )));
    application::started(Ok(()));
}

/// A directory the C library cannot take leaves the messages as written.
fn translations() {
    PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(
        atomos_weather::messages::translated(atomos_weather::messages::WEATHER),
        "Weather"
    );
    PROGRAM.translate_from(Path::new(atomos_desktop_kit::program::LOCALE_DIRECTORY));
}

/// The main window opens at the size the last one closed at, which the
/// kit keeps in the settings (R23.13).
fn reopened() {
    fake().answer(Answer::CURRENT, Answer::CURRENT);
    let application = alone();
    let settings = fresh_settings();
    assert_eq!(
        window_state::reopened(&application, &settings, || {
            Window::new(&application, &settings, &sources()).upcast()
        }),
        Vec::<String>::new()
    );
    drained();
}

/// The program, run with `arguments` and the environment's settings.
fn program(arguments: &[&str], schemas: Option<&Path>) -> std::process::Output {
    let run = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-weather"))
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

/// `--version` says the program and its version, and opens nothing.
fn version() {
    let output = program(&["--version"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.starts_with("atomos-weather "), "{said}");
    assert_eq!(said.lines().count(), 1, "{said}");
}

/// The program without its schema says so and fails, before any window.
fn without_settings() {
    let empty = crate::scratch("schemas-");
    let output = program(&[], Some(empty.path()));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(atomos_weather::settings::SCHEMA),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    let directory = crate::scratch("schemas-");
    let status = atomos_testkit::run::command("/usr/bin/glib-compile-schemas")
        .arg("--strict")
        .arg("--targetdir")
        .arg(directory.path())
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("data"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-schemas could not be started: {}",
                said(&error)
            )
        });
    assert!(status.success(), "glib-compile-schemas: {status}");
    let compiled = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
    };
    assert!(
        compiled(&directory.path().join("gschemas.compiled"))
            == compiled(&crate::fixture("settings").join("gschemas.compiled")),
        "the committed gschemas.compiled is not the schema's: run tests/fixtures/settings/make-fixtures.sh"
    );
}

/// The committed resource bundle is what `glib-compile-resources` makes of
/// its list.
fn compiled_resource() {
    let directory = crate::scratch("resources-");
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/resources");
    let made = directory.path().join("weather.gresource");
    let status = atomos_testkit::run::command("/usr/bin/glib-compile-resources")
        .env_clear()
        .env("XMLLINT", "/usr/bin/xmllint")
        .arg("--sourcedir")
        .arg(&data)
        .arg("--target")
        .arg(&made)
        .arg(data.join("de.ts13.atomos.Weather.gresource.xml"))
        .status()
        .unwrap_or_else(|error| {
            panic!(
                "glib-compile-resources could not be started: {}",
                said(&error)
            )
        });
    assert!(status.success(), "glib-compile-resources: {status}");
    let read = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
    };
    assert!(
        read(&made) == read(&data.join("weather.gresource")),
        "the committed weather.gresource is not its list's: run data/resources/make-resource.sh"
    );
}
