// SPDX-License-Identifier: Apache-2.0

//! The kit's inhibitor on a headless display (the desktop's rulebook,
//! R23.15): what the session is asked for each reason, through GTK's
//! standard path, and that it is let go on every path -- dropped, dropped
//! as a panic unwinds -- holding its application weakly; and that an app
//! the session refuses, or one not registered, holds nothing and goes on.
//!
//! The session manager is the test kit's fake on the display's own session
//! bus (`session::Services`). GTK asks it for an inhibition synchronously
//! and gives the cookie back asynchronously, so a drop is awaited seen.

#[path = "common/line.rs"]
mod line;

use std::panic::AssertUnwindSafe;
use std::process::ExitCode;

use adw::prelude::*;
use atomos_attribution::{Licence, Origin, Point, Upstream};
use atomos_desktop_kit::inhibit::{Inhibitor, Reason};
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Program, WindowState};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::session::{Answer, Inhibition, Services};
use atomos_desktop_testkit::wait::until_undrained;

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Inhibit"),
    name: "Inhibit Test",
    summary: "Tests the inhibitor",
    about: Label::new("_About Inhibit Test"),
    domain: "atomos-kit-inhibit-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        upstream: Upstream {
            title: "Upstream",
            point: Point::Release("1.0"),
            licence: Licence::Gpl2OrLater,
        },
        copyright: "Copyright The Upstream Authors",
        authors: &["An Author"],
    },
    sources: &[],
    manual: "desktop/inhibit-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

/// A program the tests make an app of and never register.
static UNREGISTERED: Program = Program {
    identifier: atomos_namespace::name!("KitTest", "Inhibit", "Unregistered"),
    ..PROGRAM
};

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "the_session_holds_each_reason_s_flags_until_it_is_dropped",
            held_and_dropped,
        ),
        Test::new("an_inhibitor_shown_in_a_window_is_asked_with_it", windowed),
        Test::new("an_inhibitor_is_let_go_as_a_panic_unwinds", unwound),
        Test::new(
            "an_inhibitor_the_session_refuses_holds_nothing_and_gives_nothing_back",
            refused,
        ),
        Test::new(
            "an_app_not_registered_asks_nothing_and_goes_on",
            unregistered,
        ),
        Test::new("an_inhibitor_holds_its_application_weakly", weakly),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

thread_local! {
    /// The test app: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application =
        program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE);
}

/// The test app, registered after the fakes started -- GTK looks for the
/// session manager as the application starts up -- with what the fakes
/// were asked before forgotten.
fn registered_afresh() -> adw::Application {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("not registered: {}", atomos_error::said(&error)));
    application
}

/// The fakes of the process.
fn services() -> Services {
    Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The inhibition the session manager holds for `reason`, said `why`, of
/// the test app.
fn seen(reason: Reason, why: &str) -> Inhibition {
    Inhibition {
        application: PROGRAM.identifier.word().to_owned(),
        why: why.to_owned(),
        flags: reason.flags().bits(),
    }
}

fn held_and_dropped() {
    let application = registered_afresh();
    let services = services();
    for (reason, why) in [
        (Reason::Writing, "A recording is in progress"),
        (Reason::Playing, "A video is playing"),
        (Reason::Unsaved, "There are unsaved documents"),
        (
            Reason::KeptAwake,
            "Keep awake turned on in the quick settings",
        ),
    ] {
        let inhibitor = Inhibitor::hold(&application, None::<&gtk::Window>, reason, why);
        assert_eq!(services.held(), [seen(reason, why)]);
        drop(inhibitor);
        until_undrained("the session lets it go", || services.held().is_empty());
    }
    assert_eq!(services.inhibited().len(), 4);
    assert_eq!(services.uninhibited().len(), 4);
}

fn windowed() {
    let application = registered_afresh();
    let services = services();
    let window = gtk::Window::builder().application(&application).build();
    window.present();
    let inhibitor = Inhibitor::hold(&application, Some(&window), Reason::Playing, "Playing");
    assert_eq!(services.held(), [seen(Reason::Playing, "Playing")]);
    let cookie = services.cookie();
    drop(inhibitor);
    until_undrained("the cookie given back", || {
        services.uninhibited().contains(&cookie)
    });
    assert_eq!(services.held(), []);
    window.destroy();
}

fn unwound() {
    let application = registered_afresh();
    let services = services();
    let unwinding = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _inhibitor = Inhibitor::hold(
            &application,
            None::<&gtk::Window>,
            Reason::Writing,
            "Unwound",
        );
        assert_eq!(services.held(), [seen(Reason::Writing, "Unwound")]);
        std::panic::resume_unwind(Box::new("the work failed"));
    }));
    assert!(unwinding.is_err());
    until_undrained("the session lets it go past the panic", || {
        services.held().is_empty()
    });
}

fn refused() {
    let application = registered_afresh();
    let services = services();
    services.answer(Answer::Refused);
    let inhibitor = Inhibitor::hold(
        &application,
        None::<&gtk::Window>,
        Reason::Writing,
        "Refused",
    );
    assert_eq!(services.inhibited(), [seen(Reason::Writing, "Refused")]);
    assert_eq!(services.held(), []);
    drop(inhibitor);
    // Nothing is given back to the session, which holds nothing of it --
    // GTK keeps a cookie of its own on Wayland all the same, and warns. A
    // later inhibition's cookie is given back alone.
    services.answer(Answer::Held);
    let after = Inhibitor::hold(&application, None::<&gtk::Window>, Reason::Writing, "After");
    let cookie = services.cookie();
    drop(after);
    until_undrained("the later cookie given back", || {
        !services.uninhibited().is_empty()
    });
    assert_eq!(services.uninhibited(), [cookie]);
    services.forget();
}

fn unregistered() {
    let _ = registered_afresh();
    let services = services();
    let application = program::application(&UNREGISTERED, gio::ApplicationFlags::NON_UNIQUE);
    assert!(!application.is_registered());
    let inhibitor = Inhibitor::hold(
        &application,
        None::<&gtk::Window>,
        Reason::Playing,
        "Unregistered",
    );
    drop(inhibitor);
    assert_eq!(services.inhibited(), []);
    assert_eq!(services.uninhibited(), Vec::<u32>::new());
}

fn weakly() {
    let application = registered_afresh();
    let services = services();
    let before = application.ref_count();
    let inhibitor = Inhibitor::hold(
        &application,
        None::<&gtk::Window>,
        Reason::Writing,
        "Weakly",
    );
    assert_eq!(services.held(), [seen(Reason::Writing, "Weakly")]);
    assert_eq!(
        application.ref_count(),
        before,
        "the inhibitor holds its application"
    );
    drop(inhibitor);
    until_undrained("the session lets it go", || services.held().is_empty());
}
