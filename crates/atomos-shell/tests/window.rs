// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's four components on a headless display: the top bar and its
//! date menu, the overview with its search, captions and dock, the window
//! switcher and the close dialog, as a person and a screen reader meet
//! them; what apps provide them, from fakes on the test's bus; the quick
//! settings, against fakes of their owners there; the protocol's client
//! against the compositor's own server; the command line through the
//! built binary; and the dock's progress from two apps of the kit, each a
//! process of its own on the test's bus, and from forgers beside them.
//!
//! The apps are the fixture's desktop entries (`tests/fixtures/data`), the
//! machine's own hidden by the harness; the clock stands at Tuesday, 5
//! March 2024, 09:41 in Berlin. The reference pictures and accessibility
//! trees are under `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them
//! anew.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::{Harness, Test};
// The app's tests read the state a wait ended on, before what else was
// ready by then is run.
use atomos_desktop_testkit::{accessibility, picture};
use atomos_shell::application;
use atomos_shell::connection::Request;
use atomos_shell::state::State;
use atomos_shell_model::desktop::{Client, Event};

pub(crate) use atomos_desktop_testkit::wait::{drained, until_undrained};
pub(crate) use common::fixture;

#[path = "window/close_dialog.rs"]
mod close_dialog;
#[path = "window/command_line.rs"]
mod command_line;
mod common;
#[path = "window/conformance.rs"]
mod conformance;
#[path = "window/dock_progress.rs"]
mod dock_progress;
#[path = "window/keep_awake.rs"]
mod keep_awake;
#[path = "window/launching.rs"]
mod launching;
#[path = "window/leaving.rs"]
mod leaving;
#[path = "window/overview.rs"]
mod overview;
#[path = "window/panel.rs"]
mod panel;
#[path = "window/protocol.rs"]
mod protocol;
#[path = "window/providers.rs"]
mod providers;
#[path = "window/quick_settings.rs"]
mod quick_settings;
#[path = "window/switcher.rs"]
mod switcher;
#[path = "window/translations.rs"]
mod translations;

fn main() -> ExitCode {
    // Started under the peer's name, this program is an app or a forger of
    // the dock's test.
    if std::env::current_exe().is_ok_and(|path| {
        path.file_name()
            .is_some_and(|name| name == dock_progress::PEER)
    }) {
        dock_progress::peer();
    }
    let mut tests = Vec::new();
    tests.extend(switcher::switcher_tests());
    tests.extend(close_dialog::close_dialog_tests());
    tests.extend(overview::overview_tests());
    tests.extend(panel::panel_tests());
    tests.extend(protocol::protocol_tests());
    tests.extend(command_line::command_line_tests());
    tests.extend(translations::translations_tests());
    tests.extend(conformance::conformance_tests());
    tests.extend(launching::launching_tests());
    tests.extend(leaving::leaving_tests());
    tests.extend(providers::providers_tests());
    tests.extend(quick_settings::quick_settings_tests());
    tests.extend(keep_awake::keep_awake_tests());
    tests.extend(dock_progress::dock_progress_tests());
    Harness::new(tests)
        .language(|directory| {
            atomos_desktop_kit::translation::bind_or_warn(
                atomos_shell::messages::DOMAIN,
                directory,
            );
        })
        .data(fixture("data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// An error said whole.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

/// A golden of this target's.
pub(crate) fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

thread_local! {
    /// The shell's application: one per process.
    static APPLICATION: adw::Application = application::application();
}

/// The application, registered: its startup, which styles the display,
/// has run. The testkit's session manager serves before it is: GTK looks
/// for one as the application starts up, and asks it the inhibitions the
/// shell holds -- keeping awake's (decision 0209) -- from then on.
pub(crate) fn registered() -> adw::Application {
    atomos_desktop_testkit::session::Services::get()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

thread_local! {
    /// An application without an identifier, for the tests that quit one:
    /// quitting it ends nothing the other tests share.
    static QUITTING: adw::Application = adw::Application::builder()
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
}

/// The application the tests that quit one quit, registered.
pub(crate) fn quitting() -> adw::Application {
    let application = QUITTING.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// A state with the fixture's apps, its requests recorded in the list
/// returned.
pub(crate) fn state() -> (State, Rc<RefCell<Vec<Request>>>) {
    let state = State::new();
    let asked = Rc::new(RefCell::new(Vec::new()));
    let recorded = asked.clone();
    state.set_sink(Box::new(move |request| {
        recorded.borrow_mut().push(request.clone());
    }));
    application::read_apps(&state);
    // Apps are activated over the test's bus.
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    state.set_bus(&bus);
    (state, asked)
}

/// The window event of `window`.
pub(crate) fn window(window: u32, app_id: &str, title: &str, workspace: u32) -> Event {
    Event::Window {
        window,
        app_id: app_id.to_owned(),
        title: title.to_owned(),
        workspace,
        attention: 0,
        program: 0,
    }
}

/// The overview event of `shown` -- 2 shown with a window dragged, 1
/// shown, 0 left --, wholly open where it is shown and wholly left
/// otherwise.
pub(crate) fn overview_told(shown: u32) -> Event {
    Event::Overview {
        shown,
        progress: if shown == 0 { 0 } else { 256 },
    }
}

/// The switcher event of `windows`, `chosen` chosen.
pub(crate) fn switcher_of(windows: &[u32], chosen: u32) -> Event {
    Event::Switcher {
        windows: windows
            .iter()
            .flat_map(|window| window.to_ne_bytes())
            .collect(),
        chosen,
    }
}

/// The captions event of `windows`, each a window's number and its
/// slot's width.
pub(crate) fn captions_of(windows: &[(u32, u32)]) -> Event {
    Event::Captions {
        windows: windows
            .iter()
            .flat_map(|(window, width)| [window.to_ne_bytes(), width.to_ne_bytes()].concat())
            .collect(),
    }
}

/// Tells `state` a group of `events`, as a connection does at its `done`.
pub(crate) fn told(state: &State, client: &mut Client, events: Vec<Event>) {
    for event in events {
        client
            .receive(event)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let changes = client.done();
    state.apply(client.desktop(), changes);
    drained();
}

/// Compares a widget's picture and accessibility tree with the goldens of
/// `topic`, and finds no control unnamed.
///
/// Verifies: R11.1.
pub(crate) fn looks(widget: &(impl IsA<gtk::Widget> + IsA<gtk::Accessible>), topic: &str) {
    if let Some(window) = widget
        .upcast_ref::<gtk::Widget>()
        .root()
        .and_downcast::<gtk::Window>()
    {
        picture::presented(&window).unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    }
    let drawn = picture::rendered(widget).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(widget);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(widget),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// Every widget under `root`, `root` first.
pub(crate) fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = vec![root.clone()];
    let mut child = root.first_child();
    while let Some(widget) = child {
        found.extend(descendants(&widget));
        child = widget.next_sibling();
    }
    found
}

/// The texts of the labels under `root` that are drawn.
pub(crate) fn texts(root: &impl IsA<gtk::Widget>) -> Vec<String> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter(gtk::prelude::WidgetExt::is_drawable)
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.label().to_string())
        .collect()
}

/// A test, by its name and body.
pub(crate) const fn test(name: &'static str, body: fn()) -> Test {
    Test::new(name, body)
}
