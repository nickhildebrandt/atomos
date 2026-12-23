// SPDX-License-Identifier: Apache-2.0

//! The test app of the kit's test targets that show its widgets in a
//! window: made once per process of the target's own program, registered
//! so that the kit's stylesheet is on the display; a window of it; and the
//! main context run until a condition holds or nothing is pending. A module
//! apart from `common`, so that a target that shows no window compiles
//! none of it (CONTRIBUTING 5d rule 30).

use std::cell::OnceCell;
use std::time::Instant;

use adw::prelude::*;
use atomos_desktop_kit::program::{self, Program};
use atomos_desktop_testkit::{picture, warnings};
use atomos_error::said;
use atomos_testkit::timeout::Timeout;

thread_local! {
    /// The test app: one per process, as GApplication exports one object
    /// per identifier on the bus.
    static APPLICATION: OnceCell<adw::Application> = const { OnceCell::new() };
}

/// The test app of `program`, registered: its startup has run, and the
/// kit's stylesheet is on the display.
pub(crate) fn started(program: &'static Program) -> adw::Application {
    let application = APPLICATION.with(|made| {
        made.get_or_init(|| {
            program::application(program, gio::ApplicationFlags::NON_UNIQUE).upcast()
        })
        .clone()
    });
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("the test app could not be registered: {}", said(&error)));
    application
}

/// A window of the test app of `program` holding `child`, `width` by
/// `height`, shown.
pub(crate) fn in_window(
    program: &'static Program,
    child: &impl IsA<gtk::Widget>,
    width: i32,
    height: i32,
) -> adw::ApplicationWindow {
    let window = adw::ApplicationWindow::builder()
        .application(&started(program))
        .default_width(width)
        .default_height(height)
        .content(child)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window
}

/// Runs the main context until `done`, an answer's time at most; whether
/// it is done.
pub(crate) fn eventually(done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while !done() && Instant::now() < deadline {
        context.iteration(false);
    }
    done()
}

/// Runs the main context until nothing is pending.
pub(crate) fn drained() {
    let context = glib::MainContext::default();
    while context.iteration(false) {}
}

/// Asserts that nothing was warned of since the last look.
#[track_caller]
pub(crate) fn unwarned() {
    assert_eq!(warnings::taken(), Vec::<String>::new());
}
