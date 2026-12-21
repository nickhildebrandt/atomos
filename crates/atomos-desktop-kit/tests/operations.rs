// SPDX-License-Identifier: Apache-2.0

//! The operations of an app and their indicator on a headless display
//! (the desktop's rulebook, R23.5): when an operation shows and leaves,
//! what it says, its Cancel, the application held and the session's
//! logout inhibited while work runs, the one notification of work that
//! ended with no window open, and the indicator in a header bar and at a
//! sidebar's bottom, as a person and a screen reader meet it.
//!
//! The session manager and the notification server are fakes of the
//! test's own on the harness's private bus, served from a thread of their
//! own: GTK asks the session manager synchronously, which the main thread
//! could not answer while it waits.

mod common;
#[path = "common/pictures.rs"]
mod pictures;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use adw::prelude::*;
use atomos_desktop_kit::operations::{
    DELAY, Indicator, LINGER, Operation, Operations, Placement, State,
};
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program};
use atomos_desktop_kit::translation;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::{accessibility, layout, picture, translations};
use atomos_testkit::timeout::Timeout;

use common::fixture;
use pictures::golden;

/// The program the tests make an app of.
static PROGRAM: Program = Program {
    identifier: "de.ts13.atomos.KitTest.Operations",
    name: "Operations Test",
    summary: "Tests the operations",
    about: "_About Operations Test",
    domain: "atomos-kit-operations-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        project: "Upstream",
        version: "1.0",
        copyright: "Copyright The Upstream Authors",
        authors: &["An Author"],
        licence: Licence::Gpl2OrLater,
    },
    libraries: &[],
    manual: "desktop/operations-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
};

/// The cookie the fake session manager hands out.
const COOKIE: u32 = 7;

/// The fake session manager's interface: what GTK asks of GNOME's.
const SESSION_MANAGER: &str = r#"<node>
  <interface name="org.gnome.SessionManager">
    <method name="Inhibit">
      <arg type="s" direction="in"/>
      <arg type="u" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="u" direction="in"/>
      <arg type="u" direction="out"/>
    </method>
    <method name="Uninhibit">
      <arg type="u" direction="in"/>
    </method>
  </interface>
</node>"#;

/// The fake notification server's interface: what GIO's freedesktop
/// back-end asks.
const NOTIFICATIONS: &str = r#"<node>
  <interface name="org.freedesktop.Notifications">
    <method name="Notify">
      <arg type="s" direction="in"/>
      <arg type="u" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="as" direction="in"/>
      <arg type="a{sv}" direction="in"/>
      <arg type="i" direction="in"/>
      <arg type="u" direction="out"/>
    </method>
  </interface>
</node>"#;

/// What the fakes were asked, in order.
#[derive(Debug, Default)]
struct Asked {
    /// Each inhibition: its reason and its flags.
    inhibited: Vec<(String, u32)>,
    /// Each cookie given back.
    uninhibited: Vec<u32>,
    /// Each notification: its summary and body.
    notified: Vec<(String, String)>,
}

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "an_operation_shows_after_a_second_and_leaves_after_it_ends",
            shown_and_left,
        ),
        Test::new("work_under_a_second_is_never_shown", never_shown),
        Test::new(
            "progress_and_status_are_said_while_it_runs_and_not_after",
            progress_said,
        ),
        Test::new(
            "the_aggregate_is_the_mean_of_the_shown_work_that_knows",
            aggregate,
        ),
        Test::new(
            "cancel_asks_the_work_and_cancelled_ends_it_in_the_app_s_words",
            cancelling,
        ),
        Test::new(
            "the_application_is_held_and_logout_inhibited_while_work_runs",
            held_and_inhibited,
        ),
        Test::new(
            "work_that_ends_with_no_window_is_told_in_one_notification",
            notified,
        ),
        Test::new(
            "quitting_with_work_running_cancels_it_and_ends_with_it",
            quit_with_work,
        ),
        Test::new(
            "operations_whose_application_is_gone_start_and_end",
            orphaned,
        ),
        Test::new(
            "the_header_indicator_shows_while_work_is_shown",
            header_indicator,
        ),
        Test::new(
            "the_sidebar_face_lists_three_operations_and_an_ellipsis",
            sidebar_indicator,
        ),
        Test::new(
            "a_row_s_cancel_cancels_its_operation_and_goes_when_it_ends",
            row_cancelled,
        ),
        Test::new(
            "an_indicator_outside_an_app_s_window_shows_nothing",
            outside,
        ),
        Test::new("the_indicator_speaks_the_app_s_language", german),
        Test::new(
            "an_indicator_whose_window_gets_its_app_later_shows_its_work",
            late_application,
        ),
        Test::new("the_indicator_is_drawn_in_both_placements", pictures),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// The fakes, started once, before the application: GTK looks for the
/// session manager as the application starts up.
fn fakes() -> Arc<Mutex<Asked>> {
    static ASKED: OnceLock<Arc<Mutex<Asked>>> = OnceLock::new();
    ASKED
        .get_or_init(|| {
            let asked = Arc::new(Mutex::new(Asked::default()));
            let (ready, started) = mpsc::channel();
            let served = asked.clone();
            std::thread::spawn(move || serve(&served, &ready));
            started
                .recv_timeout(Timeout::Answer.duration())
                .unwrap_or_else(|error| {
                    panic!("the fakes did not start: {}", atomos_journal::said(&error))
                });
            asked
        })
        .clone()
}

/// Serves the fakes on a connection and a main context of this thread's
/// own, and says when both names are taken.
fn serve(asked: &Arc<Mutex<Asked>>, ready: &mpsc::Sender<()>) {
    let context = glib::MainContext::new();
    let main_loop = glib::MainLoop::new(Some(&context), false);
    context
        .with_thread_default(|| {
            let address =
                gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
                    .unwrap_or_else(|error| {
                        panic!("no session bus: {}", atomos_journal::said(&error))
                    });
            let connection = gio::DBusConnection::for_address_sync(
                &address,
                gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                    | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
                None,
                gio::Cancellable::NONE,
            )
            .unwrap_or_else(|error| panic!("no connection: {}", atomos_journal::said(&error)));
            served(
                &connection,
                asked,
                SESSION_MANAGER,
                "/org/gnome/SessionManager",
            );
            served(
                &connection,
                asked,
                NOTIFICATIONS,
                "/org/freedesktop/Notifications",
            );
            for name in ["org.gnome.SessionManager", "org.freedesktop.Notifications"] {
                connection
                    .call_sync(
                        Some("org.freedesktop.DBus"),
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "RequestName",
                        Some(&(name, 4_u32).to_variant()),
                        None,
                        gio::DBusCallFlags::NONE,
                        -1,
                        gio::Cancellable::NONE,
                    )
                    .unwrap_or_else(|error| {
                        panic!("{name} not taken: {}", atomos_journal::said(&error))
                    });
            }
            let _ = ready.send(());
            main_loop.run();
        })
        .unwrap_or_else(|error| panic!("the fakes' context: {}", atomos_journal::said(&error)));
}

/// Serves the one interface of `node` at `path`, writing what it is asked
/// into `asked`.
fn served(connection: &gio::DBusConnection, asked: &Arc<Mutex<Asked>>, node: &str, path: &str) {
    let info = gio::DBusNodeInfo::for_xml(node)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let interface = info
        .interfaces()
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("no interface in {path}'s node"));
    let asked = asked.clone();
    connection
        .register_object(path, &interface)
        .method_call(move |_, _, _, _, method, parameters, invocation| {
            let mut asked = asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match method {
                "Inhibit" => {
                    let (_, _, reason, flags) = parameters
                        .get::<(String, u32, String, u32)>()
                        .unwrap_or_default();
                    asked.inhibited.push((reason, flags));
                    invocation.return_value(Some(&(COOKIE,).to_variant()));
                }
                "Uninhibit" => {
                    let (cookie,) = parameters.get::<(u32,)>().unwrap_or_default();
                    asked.uninhibited.push(cookie);
                    invocation.return_value(None);
                }
                "Notify" => {
                    let summary = parameters
                        .child_value(3)
                        .get::<String>()
                        .unwrap_or_default();
                    let body = parameters
                        .child_value(4)
                        .get::<String>()
                        .unwrap_or_default();
                    asked.notified.push((summary, body));
                    invocation.return_value(Some(&(1_u32,).to_variant()));
                }
                _ => {
                    invocation
                        .return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", method);
                }
            }
        })
        .build()
        .unwrap_or_else(|error| panic!("{path} not served: {}", atomos_journal::said(&error)));
}

thread_local! {
    /// The test app: one per process, as GApplication exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application =
        program::application(&PROGRAM, gio::ApplicationFlags::NON_UNIQUE);
}

/// The test app, registered after the fakes started.
fn test_app() -> adw::Application {
    let _ = fakes();
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("not registered: {}", atomos_journal::said(&error)));
    application
}

/// The test app's operations.
fn operations() -> Operations {
    Operations::of(&test_app()).unwrap_or_else(|| panic!("the kit's app has no operations"))
}

/// Runs the main context until `done`, an answer's timeout at most.
#[track_caller]
fn awaited(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    // A tick, so that an iteration that waits for nothing else returns.
    let tick = glib::timeout_add_local(DELAY / 20, || glib::ControlFlow::Continue);
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(true);
    }
    tick.remove();
}

/// Runs the main context for `long`, through a timeout of its own.
fn waited(long: std::time::Duration) {
    let over = std::rc::Rc::new(std::cell::Cell::new(false));
    let flag = over.clone();
    glib::timeout_add_local_once(long, move || flag.set(true));
    awaited("the wait", || over.get());
}

/// Ends every operation still shown and waits until none is: a test
/// leaves the indicator as it found it.
fn emptied(operations: &Operations) {
    let shown: Vec<Operation> = operations.model().iter::<Operation>().flatten().collect();
    for operation in &shown {
        operation.finish();
    }
    awaited("the indicator emptied", || !operations.active());
}

/// Every widget under `root`, depth first.
fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(descendants(&widget));
        found.push(widget);
    }
    found
}

/// The widgets of type `T` under `root`, depth first.
fn all<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.as_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<T>().ok())
        .collect()
}

/// A window of the test app with `indicator` at its header bar's end, as
/// wide as `width`, presented.
fn window_with(indicator: &Indicator, width: i32) -> adw::ApplicationWindow {
    let header = adw::HeaderBar::new();
    header.pack_end(indicator);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&gtk::Label::new(Some("Content"))));
    let window = adw::ApplicationWindow::builder()
        .application(&test_app())
        .default_width(width)
        .default_height(294)
        .width_request(360)
        .height_request(294)
        .content(&view)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    window
}

/// A window of the test app with a sidebar whose bottom holds `indicator`,
/// as wide as `width`, presented.
fn sidebar_window(indicator: &Indicator, width: i32) -> adw::ApplicationWindow {
    let sidebar = adw::ToolbarView::new();
    sidebar.add_top_bar(&adw::HeaderBar::new());
    sidebar.set_content(Some(&gtk::Label::new(Some("Places"))));
    sidebar.add_bottom_bar(indicator);
    let content = adw::ToolbarView::new();
    content.add_top_bar(&adw::HeaderBar::new());
    content.set_content(Some(&gtk::Label::new(Some("Content"))));
    let split = adw::OverlaySplitView::builder()
        .sidebar(&sidebar)
        .content(&content)
        .build();
    let window = adw::ApplicationWindow::builder()
        .application(&test_app())
        .default_width(width)
        .default_height(400)
        .content(&split)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    window
}

fn shown_and_left() {
    let operations = operations();
    let operation = operations.start("Extracting “photos.zip”");
    assert_eq!(operation.title(), "Extracting “photos.zip”");
    assert_eq!(operations.count(), 1);
    assert!(!operations.active(), "shown before a second");
    assert_eq!(operations.model().n_items(), 0);
    let started = Instant::now();
    awaited("the operation shown", || operations.active());
    assert!(started.elapsed() >= DELAY.saturating_sub(DELAY / 10));
    assert_eq!(operations.model().n_items(), 1);
    operation.finish();
    assert_eq!(operation.state(), State::Finished);
    assert!(!operation.running());
    assert_eq!(operation.icon_name(), "object-select-symbolic");
    assert_eq!(operation.status(), "Finished");
    assert_eq!(operations.count(), 0);
    assert!(operations.active(), "gone at once after it ended");
    let ended = Instant::now();
    awaited("the operation gone", || !operations.active());
    assert!(ended.elapsed() >= LINGER.saturating_sub(LINGER / 10));
    assert_eq!(operations.model().n_items(), 0);
}

fn never_shown() {
    let operations = operations();
    let operation = operations.start("Opening “small.zip”");
    operation.fail("“small.zip” could not be read");
    assert_eq!(operation.state(), State::Failed);
    assert_eq!(operation.icon_name(), "dialog-warning-symbolic");
    waited(DELAY * 2);
    assert!(!operations.active());
    assert_eq!(operations.model().n_items(), 0);
}

fn progress_said() {
    let operations = operations();
    let operation = operations.start("Saving");
    assert!(!operation.determinate());
    assert_eq!(State::Running.icon_name(), "");
    operation.progress(0.5);
    assert!(operation.determinate());
    assert!((operation.fraction() - 0.5).abs() < f64::EPSILON);
    operation.progress(0.5);
    operation.progress(f64::NAN);
    assert!(operation.fraction().abs() < f64::EPSILON);
    operation.progress(1.7);
    assert!((operation.fraction() - 1.0).abs() < f64::EPSILON);
    operation.progress(-1.0);
    assert!(operation.fraction().abs() < f64::EPSILON);
    operation.say("12 MB of 40 MB");
    operation.say("12 MB of 40 MB");
    assert_eq!(operation.status(), "12 MB of 40 MB");
    operation.finish();
    operation.progress(0.9);
    operation.say("later");
    operation.fail("too late");
    assert_eq!(operation.state(), State::Finished);
    assert_eq!(operation.status(), "Finished");
    assert!(operation.fraction().abs() < f64::EPSILON);
    waited(DELAY * 2);
}

fn aggregate() {
    let operations = operations();
    let known = operations.start("Known");
    let unknown = operations.start("Unknown");
    awaited("both shown", || operations.model().n_items() == 2);
    assert!(!operations.determinate());
    assert!(operations.fraction().abs() < f64::EPSILON);
    known.progress(0.2);
    assert!(operations.determinate());
    assert!((operations.fraction() - 0.2).abs() < f64::EPSILON);
    unknown.progress(0.6);
    assert!((operations.fraction() - 0.4).abs() < f64::EPSILON);
    known.finish();
    assert!((operations.fraction() - 0.6).abs() < f64::EPSILON);
    unknown.finish();
    assert!(!operations.determinate());
    assert!(operations.fraction().abs() < f64::EPSILON);
    emptied(&operations);
}

fn cancelling() {
    let operations = operations();
    let one = operations.start("One");
    let other = operations.start("Other");
    one.cancel();
    assert!(one.cancellable().is_cancelled());
    assert!(!other.cancellable().is_cancelled());
    assert_eq!(one.state(), State::Running, "running until the work stops");
    one.cancelled();
    assert_eq!(one.state(), State::Cancelled);
    assert_eq!(one.status(), "Cancelled");
    assert_eq!(one.icon_name(), "process-stop-symbolic");
    operations.cancel_all();
    assert!(other.cancellable().is_cancelled());
    other.cancelled();
    assert_eq!(operations.count(), 0);
    waited(DELAY * 2);
}

fn held_and_inhibited() {
    let asked = fakes();
    let operations = operations();
    {
        let mut asked = asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        asked.inhibited.clear();
        asked.uninhibited.clear();
    }
    let inhibitions = || {
        asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .inhibited
            .len()
    };
    // Work under a second is held for, but never asks the session to wait.
    assert!(!operations.holds());
    let short = operations.start("Short");
    assert!(operations.holds());
    short.finish();
    assert!(!operations.holds());
    waited(DELAY * 2);
    assert_eq!(inhibitions(), 0, "logout inhibited for work under a second");
    // Work that is shown inhibits logout once, however much of it there is.
    let first = operations.start("First");
    let second = operations.start("Second");
    assert!(operations.holds());
    assert_eq!(inhibitions(), 0, "logout inhibited before work is shown");
    awaited("both shown", || operations.model().n_items() == 2);
    awaited("logout inhibited", || inhibitions() == 1);
    let uninhibitions = || {
        asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .uninhibited
            .clone()
    };
    first.finish();
    assert!(operations.holds(), "let go with work still running");
    // The session is asked over D-Bus: a while for a wrong answer to come.
    waited(DELAY / 5);
    assert_eq!(uninhibitions(), [], "logout let go with work still running");
    second.finish();
    assert!(!operations.holds());
    awaited("the cookie given back", || !uninhibitions().is_empty());
    assert_eq!(uninhibitions(), [COOKIE]);
    let asked = asked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(
        asked.inhibited,
        [(
            "Operations are running".to_owned(),
            gtk::ApplicationInhibitFlags::LOGOUT.bits()
        )]
    );
    drop(asked);
    emptied(&operations);
}

/// The notifications the fake server was sent since `from`.
fn notifications(asked: &Arc<Mutex<Asked>>, from: usize) -> Vec<(String, String)> {
    asked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .notified[from..]
        .to_vec()
}

fn notified() {
    let asked = fakes();
    let operations = operations();
    let from = asked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .notified
        .len();
    // One operation ended with no window: its title and result are told.
    operations
        .start("Extracting “photos.zip”")
        .fail("The disk is full");
    awaited("told of one", || notifications(&asked, from).len() == 1);
    assert_eq!(
        notifications(&asked, from),
        [(
            "Extracting “photos.zip”".to_owned(),
            "The disk is full".to_owned()
        )]
    );
    // Two ended: how many is told, once, as the last ends.
    let one = operations.start("One");
    let two = operations.start("Two");
    one.finish();
    two.fail("");
    awaited("told of two", || notifications(&asked, from).len() == 2);
    assert_eq!(
        notifications(&asked, from)[1],
        (
            "Operations Test".to_owned(),
            "2 operations have ended".to_owned()
        )
    );
    // Cancelled work is not told: the person cancelled it, or the app quit.
    let cancelled = operations.start("Cancelled");
    cancelled.cancel();
    cancelled.cancelled();
    waited(DELAY);
    assert_eq!(notifications(&asked, from).len(), 2);
    // Work that ends while a window is shown is seen, and told of by the
    // app's own toast, not a notification.
    let window = window_with(&Indicator::default(), 600);
    operations.start("Seen").finish();
    waited(DELAY);
    assert_eq!(notifications(&asked, from).len(), 2);
    window.destroy();
    emptied(&operations);
}

fn quit_with_work() {
    let application = test_app();
    let operations = operations();
    let window = window_with(&Indicator::default(), 600);
    let operation = operations.start("Running on");
    program::quit(&application);
    assert!(!window.is_visible());
    assert!(operation.cancellable().is_cancelled());
    assert!(operations.holds(), "held until the work has ended");
    operation.cancelled();
    assert!(!operations.holds());
    emptied(&operations);
}

fn orphaned() {
    static GONE: Program = Program {
        identifier: "de.ts13.atomos.KitTest.Operations.Gone",
        ..PROGRAM
    };
    let application = program::application(&GONE, gio::ApplicationFlags::NON_UNIQUE);
    let operations =
        Operations::of(&application).unwrap_or_else(|| panic!("the kit's app has no operations"));
    let weak = application.downgrade();
    drop(application);
    assert!(weak.upgrade().is_none(), "the application lives on");
    let asked = fakes();
    let inhibitions = || {
        asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .inhibited
            .len()
    };
    let before = inhibitions();
    let operation = operations.start("Alone");
    assert!(!operations.holds());
    // Shown, it asks no session to wait: there is no app to ask through.
    awaited("the operation shown", || operations.active());
    waited(DELAY / 5);
    assert_eq!(inhibitions(), before, "logout inhibited with no app");
    operation.finish();
    assert_eq!(operations.count(), 0);
    emptied(&operations);
    assert!(Operations::of(&gtk::Application::default()).is_none());
}

fn header_indicator() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let window = window_with(&indicator, 600);
    assert_eq!(indicator.operations(), Some(operations.clone()));
    assert_eq!(indicator.placement(), Placement::Header);
    assert!(!indicator.is_visible());
    let operation = operations.start("Saving “notes.txt”");
    operation.progress(0.25);
    awaited("the indicator shown", || indicator.is_visible());
    let button = all::<gtk::MenuButton>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no button"));
    assert_eq!(button.tooltip_text().as_deref(), Some("Operations"));
    indicator.popup();
    let popover = all::<gtk::Popover>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no popover"));
    // The headless compositor grants no popup a grab: the popover is shown,
    // not mapped.
    assert!(popover.is_visible());
    let titles: Vec<String> = all::<gtk::Label>(&popover)
        .iter()
        .filter(|label| label.is_visible())
        .map(|label| label.label().to_string())
        .collect();
    assert_eq!(
        titles,
        ["Saving “notes.txt”", ""],
        "the row's title and status"
    );
    operation.say("1 MB of 4 MB");
    let titles: Vec<String> = all::<gtk::Label>(&popover)
        .iter()
        .filter(|label| label.is_visible())
        .map(|label| label.label().to_string())
        .collect();
    assert_eq!(titles, ["Saving “notes.txt”", "1 MB of 4 MB"]);
    // Its pie is a progress bar to assistive technology, named by the
    // operation's title, with how far the work is.
    let bars: Vec<gtk::Widget> = descendants(popover.upcast_ref())
        .into_iter()
        .filter(|widget| widget.accessible_role() == gtk::AccessibleRole::ProgressBar)
        .collect();
    let [bar] = bars.as_slice() else {
        panic!("{} progress bars", bars.len());
    };
    let has = |property| gtk::test_accessible_has_property(bar, property);
    assert!(gtk::test_accessible_has_relation(
        bar,
        gtk::AccessibleRelation::LabelledBy
    ));
    assert!(has(gtk::AccessibleProperty::ValueMin) && has(gtk::AccessibleProperty::ValueMax));
    assert!(has(gtk::AccessibleProperty::ValueNow), "how far, unsaid");
    popover.popdown();
    assert_eq!(accessibility::unnamed(&window), Vec::<String>::new());
    // The button's own pie is drawn, not told: the button is named. (The
    // sidebar's face, not drawn here, tells each operation's.)
    let faces: Vec<gtk::AccessibleRole> = descendants(button.upcast_ref())
        .iter()
        .filter(|widget| widget.is_drawable() && !widget.is_ancestor(&popover))
        .map(gtk::prelude::AccessibleExt::accessible_role)
        .filter(|role| *role == gtk::AccessibleRole::ProgressBar)
        .collect();
    assert_eq!(faces, [], "an unnamed progress bar on the button");
    operation.finish();
    awaited("the indicator gone", || !indicator.is_visible());
    // Taken out of its window, it lets the operations go.
    indicator
        .ancestor(adw::HeaderBar::static_type())
        .and_downcast::<adw::HeaderBar>()
        .unwrap_or_else(|| panic!("no header bar"))
        .remove(&indicator);
    assert_eq!(indicator.operations(), None);
    window.destroy();
}

fn sidebar_indicator() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Sidebar);
    let window = sidebar_window(&indicator, 1024);
    assert!(indicator.has_css_class("sidebar"));
    // Work that knows how far it is: nothing turns in the window. The first
    // has done nothing yet: its pie is drawn empty.
    let started: Vec<Operation> = (1..=4)
        .map(|number| {
            let operation = operations.start(&format!("Operation {number}"));
            operation.progress(if number == 1 { 0.0 } else { 0.5 });
            operation
        })
        .collect();
    awaited("four shown", || operations.model().n_items() == 4);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let drawn: Vec<String> = all::<gtk::Label>(&indicator)
        .iter()
        .filter(|label| label.is_drawable())
        .map(|label| label.label().to_string())
        .collect();
    assert_eq!(
        drawn,
        ["Operation 1", "Operation 2", "Operation 3", "…"],
        "the face's labels"
    );
    // The ellipsis is drawn, not told: the popover lists every operation.
    let ellipsis: Vec<gtk::AccessibleRole> = all::<gtk::Label>(&indicator)
        .iter()
        .filter(|label| label.label() == "…")
        .map(gtk::prelude::AccessibleExt::accessible_role)
        .collect();
    assert_eq!(ellipsis, [gtk::AccessibleRole::Presentation]);
    started[3].finish();
    awaited("one left out", || operations.model().n_items() == 3);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(
        !all::<gtk::Label>(&indicator)
            .iter()
            .any(|label| label.is_drawable() && label.label() == "…"),
        "the ellipsis with three shown"
    );
    indicator.set_placement(Placement::Header);
    assert!(!indicator.has_css_class("sidebar"));
    indicator.set_placement(Placement::Header);
    for operation in &started {
        operation.finish();
    }
    emptied(&operations);
    window.destroy();
}

fn row_cancelled() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let window = window_with(&indicator, 600);
    let operation = operations.start("Printing");
    operation.progress(0.5);
    let unknown = operations.start("Counting");
    awaited("both shown", || operations.model().n_items() == 2);
    let popover = all::<gtk::Popover>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no popover"));
    // Work that does not know how far it is has a progress bar with its
    // range and no value, as GTK's own while it pulses.
    let bars: Vec<bool> = descendants(popover.upcast_ref())
        .iter()
        .filter(|widget| widget.accessible_role() == gtk::AccessibleRole::ProgressBar)
        .map(|bar| gtk::test_accessible_has_property(bar, gtk::AccessibleProperty::ValueNow))
        .collect();
    assert_eq!(bars, [true, false], "how far each is, said");
    unknown.finish();
    let cancel = all::<gtk::Button>(&popover)
        .into_iter()
        .find(|button| button.action_name().as_deref() == Some("operation.cancel"))
        .unwrap_or_else(|| panic!("no Cancel"));
    assert_eq!(cancel.tooltip_text().as_deref(), Some("Cancel"));
    // Its own visibility: the popover around it is not shown.
    assert!(cancel.get_visible());
    assert!(cancel.activate_action("operation.cancel", None).is_ok());
    assert!(operation.cancellable().is_cancelled());
    operation.cancelled();
    assert!(!cancel.get_visible(), "a Cancel once it ended");
    emptied(&operations);
    window.destroy();
}

fn outside() {
    let indicator = Indicator::default();
    let window = gtk::Window::builder().child(&indicator).build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(indicator.operations(), None);
    assert!(!indicator.is_visible());
    let button = all::<gtk::MenuButton>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no button"));
    assert_eq!(button.tooltip_text().as_deref(), Some("Operations"));
    window.destroy();
}

fn german() {
    let german = translations::compiled(
        &fixture("operations").join("de.po"),
        PROGRAM.domain,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    translation::bind(PROGRAM.domain, german.path())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let window = window_with(&indicator, 600);
    let operation = operations.start("Arbeit");
    operation.progress(0.5);
    awaited("the indicator shown", || indicator.is_visible());
    operation.cancelled();
    let button = all::<gtk::MenuButton>(&indicator)
        .pop()
        .unwrap_or_else(|| panic!("no button"));
    let read = (button.tooltip_text(), operation.status());
    let cancel = all::<gtk::Popover>(&indicator)
        .pop()
        .and_then(|popover| {
            all::<gtk::Button>(&popover)
                .into_iter()
                .find(|button| button.action_name().as_deref() == Some("operation.cancel"))
        })
        .and_then(|button| button.tooltip_text());
    emptied(&operations);
    window.destroy();
    // Bound back to where the image keeps it -- no catalogue there -- so
    // that the tests after this one read English.
    translation::bind(PROGRAM.domain, Path::new(program::LOCALE_DIRECTORY))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(read.0.as_deref(), Some("Aufgaben"));
    assert_eq!(read.1, "Abgebrochen");
    assert_eq!(cancel.as_deref(), Some("Abbrechen"));
}

/// An indicator rooted in a window before the window has its application
/// -- as a window made of a template roots its widgets -- shows the app's
/// work once the window gets it, lets the window go as it leaves it, and
/// never keeps the window alive.
fn late_application() {
    let operations = operations();
    let indicator = Indicator::new(Placement::Header);
    let header = adw::HeaderBar::new();
    header.pack_end(&indicator);
    let window = adw::ApplicationWindow::builder()
        .default_width(600)
        .content(&header)
        .build();
    assert_eq!(indicator.operations(), None, "no app yet");
    window.set_application(Some(&test_app()));
    assert_eq!(indicator.operations().as_ref(), Some(&operations));
    let operation = operations.start("Late");
    operation.progress(0.5);
    awaited("the indicator shown", || indicator.get_visible());
    header.remove(&indicator);
    assert_eq!(indicator.operations(), None, "left with its window");
    window.set_application(None::<&gtk::Application>);
    operation.finish();
    emptied(&operations);
    window.destroy();
    // A window that keeps its indicator to its end is let go: the
    // indicator watches it, and holds it only weakly.
    let header = adw::HeaderBar::new();
    header.pack_end(&Indicator::new(Placement::Header));
    let window = adw::ApplicationWindow::builder().content(&header).build();
    window.set_application(Some(&test_app()));
    let gone = window.downgrade();
    window.destroy();
    drop((window, header));
    assert!(gone.upgrade().is_none(), "the window lives on");
}

/// `widget` drawn as it is now, held to `golden(topic, picture)`.
#[track_caller]
fn drawn(widget: &impl IsA<gtk::Widget>, topic: &str, picture: &str) {
    let drawn = picture::rendered(widget)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    picture::compare(&drawn, &golden(topic, picture))
        .unwrap_or_else(|error| panic!("{topic} {picture}: {}", atomos_journal::said(&error)));
}

fn pictures() {
    let operations = operations();
    // Work that knows how far it is, so that nothing turns in a picture.
    let fractions = [0.25, 0.5, 0.75, 1.0];
    let started: Vec<Operation> = fractions
        .iter()
        .enumerate()
        .map(|(index, fraction)| {
            let operation = operations.start(&format!("Extracting “archive-{index}.tar.xz”"));
            operation.progress(*fraction);
            operation.say(&format!("{} MB of 40 MB", fraction * 40.0));
            operation
        })
        .collect();
    awaited("all shown", || operations.model().n_items() == 4);
    started[3].finish();
    let header = Indicator::new(Placement::Header);
    let narrow = window_with(&header, 360);
    assert_eq!(layout::fits(&narrow, 360, 294), Vec::<String>::new());
    drawn(&narrow, "operations-header", "narrowest.png");
    header.popup();
    let popover = all::<gtk::Popover>(&header)
        .pop()
        .unwrap_or_else(|| panic!("no popover"));
    accessibility::compare(
        &accessibility::tree(&popover),
        &golden("operations-header", "tree.txt"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(accessibility::unnamed(&popover), Vec::<String>::new());
    popover.popdown();
    narrow.destroy();
    let sidebar = Indicator::new(Placement::Sidebar);
    let wide = sidebar_window(&sidebar, 1024);
    drawn(&wide, "operations-sidebar", "window.png");
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    picture::presented(&wide).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    drawn(&wide, "operations-sidebar", "dark.png");
    styles.set_color_scheme(adw::ColorScheme::Default);
    let contrast = gio::Settings::new("org.gnome.desktop.a11y.interface");
    contrast
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    awaited("high contrast", || styles.is_high_contrast());
    picture::presented(&wide).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    drawn(&wide, "operations-sidebar", "high-contrast.png");
    contrast.reset("high-contrast");
    awaited("normal contrast", || !styles.is_high_contrast());
    for operation in &started {
        operation.finish();
    }
    emptied(&operations);
    wide.destroy();
}
