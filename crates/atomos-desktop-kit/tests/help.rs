// SPDX-License-Identifier: Apache-2.0

//! Help with a browser (the desktop's rulebook, R23.11): F1's page of the
//! manual, installed, handed to the default browser of the page's type --
//! here one that writes the address it was asked to show where the test
//! reads it -- with nothing said in the window.

mod common;
#[path = "common/shortcut_rows.rs"]
mod shortcut_rows;

use std::path::Path;
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_kit::help;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::wait::until_within;
use atomos_testkit::timeout::Timeout;

use common::fixture;
use shortcut_rows::actions_with_keys;

/// The program whose page is opened.
static PROGRAM: Program = Program {
    identifier: "de.ts13.atomos.KitTest",
    name: "Kit Test",
    summary: "Tests the kit",
    about: Label::new("_About Kit Test"),
    domain: "atomos-kit-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        project: "Upstream",
        version: "1.0",
        copyright: "Copyright The Upstream Authors",
        authors: &[],
        licence: Licence::Gpl2OrLater,
    },
    sources: &[],
    manual: "desktop/kit-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
};

fn main() -> ExitCode {
    Harness::new(vec![Test::new(
        "the_page_is_shown_by_the_default_browser",
        opened,
    )])
    .data(fixture("help/browser"))
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn opened() {
    // An app without preferences has no action and no key for them.
    let application = program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!application.has_action("preferences"));
    assert!(
        actions_with_keys(&PROGRAM)
            .iter()
            .all(|(action, _)| *action != "app.preferences")
    );
    assert_eq!(
        application.accels_for_action("app.preferences"),
        Vec::<glib::GString>::new()
    );
    let window = adw::ApplicationWindow::new(&application);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let page = help::page(&fixture("help/manual"), &PROGRAM);
    // The browser runs as a process of its own, and moves its word into
    // place when it has started: the directory's monitor, watching before
    // the first launch, says so on the main context.
    let runtime =
        std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_else(|| panic!("no runtime directory"));
    let launched = Path::new(&runtime).join("launched");
    let monitor = gio::File::for_path(&runtime)
        .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let asked = || {
        until_within("the browser's start", Timeout::Start, || launched.is_file());
        let asked = std::fs::read_to_string(&launched).unwrap_or_else(|error| {
            panic!("{}: {}", launched.display(), atomos_error::said(&error))
        });
        std::fs::remove_file(&launched).unwrap_or_else(|error| {
            panic!("{}: {}", launched.display(), atomos_error::said(&error))
        });
        asked
    };
    glib::MainContext::default()
        .block_on(help::opened(Some(window.upcast_ref()), &page))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // GIO hands a browser a page on the machine by its path, as the
    // desktop entry specification allows of `%u`.
    assert_eq!(Path::new(&asked()), page);
    // Opened as F1 opens it: nothing to say in the window, the same page.
    glib::MainContext::default().block_on(help::said(
        Some(window.clone().upcast()),
        &PROGRAM,
        page.clone(),
    ));
<<<<<<< 0f483eae02
    // The browser runs as a process of its own, and writes when it has
    // started.
    let runtime =
        std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_else(|| panic!("no runtime directory"));
    let launched = Path::new(&runtime).join("launched");
    // It moves its file in whole, which the kernel tells the watch of.
    assert!(
        atomos_testkit::watched::made(&launched, Timeout::Start),
        "the browser did not start within a start's bound"
    );
    let asked = std::fs::read_to_string(&launched)
        .unwrap_or_else(|error| panic!("{}: {}", launched.display(), atomos_error::said(&error)));
    // GIO hands a browser a page on the machine by its path, as the
    // desktop entry specification allows of `%u`.
    assert_eq!(Path::new(&asked), page);
||||||| 9cf6fc58702b
    // The browser runs as a process of its own, and writes when it has
    // started.
    let runtime =
        std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_else(|| panic!("no runtime directory"));
    let launched = Path::new(&runtime).join("launched");
    // It moves its file in whole, which the kernel tells the watch of.
    assert!(
        atomos_testkit::watched::made(&launched, Timeout::Start.duration()),
        "the browser did not start within a start's bound"
    );
    let asked = std::fs::read_to_string(&launched)
        .unwrap_or_else(|error| panic!("{}: {}", launched.display(), atomos_error::said(&error)));
    // GIO hands a browser a page on the machine by its path, as the
    // desktop entry specification allows of `%u`.
    assert_eq!(Path::new(&asked), page);
=======
    assert_eq!(Path::new(&asked()), page);
    drop(monitor);
>>>>>>> caa90019f4
    window.destroy();
}
