// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! windows, its actions, its styles, and what it does when its settings,
//! its translations or the manual fail it.

use std::cell::{Cell, RefCell};
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::ExitStatus;
use std::rc::Rc;

use adw::prelude::*;
use atomos_activation::Request;
use atomos_calculator::application::PROGRAM;
use atomos_calculator::session::Session;
use atomos_calculator::settings::View;
use atomos_calculator::window::Window;
use atomos_desktop_testkit::{activation, picture, wait};
use atomos_testkit::timeout::Timeout;

use super::{drained, golden, on, registered, said, window};

/// What a run saw of its windows.
#[derive(Debug, Default)]
struct Seen {
    /// The first window's view and display.
    first: Option<(View, String)>,
    /// The first window's tabs after a second activation.
    tabs: usize,
    /// The windows after `app.new-window`.
    windows: usize,
    /// The windows of an activation after every window was closed.
    reopened: usize,
}

/// Runs the application with `arguments`, and calls `body` once its window
/// is shown; the run ends as the application quits. Its exit code, and
/// whether it ended by itself within an answer's bound: one that has not is
/// ended then, its windows destroyed.
fn run(
    arguments: &[&str],
    body: impl FnOnce(&adw::Application) + 'static,
) -> (glib::ExitCode, bool) {
    let application = registered();
    let left: Vec<String> = application
        .windows()
        .iter()
        .map(|window| {
            format!(
                "{} {:?} {}",
                window.type_().name(),
                window.title(),
                window.is_visible()
            )
        })
        .collect();
    assert!(left.is_empty(), "windows left by earlier tests: {left:?}");
    let overdue = Rc::new(Cell::new(false));
    let guard: Rc<RefCell<Option<glib::SourceId>>> = Rc::default();
    let held = application.clone();
    let body = RefCell::new(Some(body));
    // The first window is added as the activation makes it; the body runs
    // once the activation has given it its view and equation.
    let handler = application.connect_window_added({
        let (overdue, guard) = (overdue.clone(), guard.clone());
        move |_, _| {
            let Some(body) = body.borrow_mut().take() else {
                return;
            };
            let held = held.clone();
            let (overdue, taken) = (overdue.clone(), guard.clone());
            let late = held.clone();
            guard.replace(Some(glib::timeout_add_local_once(
                Timeout::Answer.duration(),
                move || {
                    taken.replace(None);
                    overdue.set(true);
                    late.windows().iter().for_each(gtk::Window::destroy);
                    late.quit();
                },
            )));
            glib::idle_add_local_once(move || body(&held));
        }
    });
    let mut all = vec!["atomos-calculator"];
    all.extend_from_slice(arguments);
    let code = application.run_with_args(&all);
    application.disconnect(handler);
    if let Some(source) = guard.take() {
        source.remove();
    }
    (code, !overdue.get())
}

/// The windows of the application.
fn windows(application: &adw::Application) -> Vec<Window> {
    application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Window>().ok())
        .collect()
}

/// Before the command line is read, an activation opens no window, and
/// the actions that need a window do nothing.
pub(crate) fn before_the_command_line() {
    let application = registered();
    assert_eq!(application.windows().len(), 0);
    application.activate();
    application.activate_action("new-window", None);
    drained();
    assert_eq!(application.windows().len(), 0);
}

/// `--view` and `--equation` open the window in that view with that
/// equation; a second activation shows the same window, without a new
/// tab; a new window comes from the action. An activation after every window closed opens
/// one. Then, with two windows and the preferences open over the first,
/// Ctrl+Q pressed in them closes both windows, the preferences with
/// theirs, and ends the application -- which a `GApplication` does once
/// in its process. Quitting asks nothing: the session keeps the windows.
pub(crate) fn runs() {
    let seen = Rc::new(RefCell::new(Seen::default()));
    let held = seen.clone();
    let (code, ended) = run(
        &["--view", "scientific", "--equation", "1+2"],
        move |application| {
            let window = application
                .active_window()
                .and_downcast::<Window>()
                .unwrap_or_else(|| panic!("no window"));
            held.borrow_mut().first = Some((window.view(), on(&window).equation().display()));
            application.activate();
            drained();
            held.borrow_mut().tabs = window.sheets().len();
            application.activate_action("new-window", None);
            drained();
            held.borrow_mut().windows = windows(application).len();
            let kept_alive = application.hold();
            for window in windows(application) {
                window.close();
            }
            drained();
            application.activate();
            drained();
            held.borrow_mut().reopened = windows(application).len();
            drop(kept_alive);
            let first = application
                .active_window()
                .and_downcast::<Window>()
                .unwrap_or_else(|| panic!("no window"));
            application.activate_action("new-window", None);
            drained();
            first.show_preferences();
            drained();
            let preferences = first
                .visible_dialog()
                .unwrap_or_else(|| panic!("no preferences"));
            assert_eq!(
                application.accels_for_action("app.quit"),
                ["<Control>q"],
                "Ctrl+Q is the quit action's key"
            );
            // The key, pressed in the dialog, activates the action there.
            preferences
                .activate_action("app.quit", None)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            drained();
        },
    );
    assert_eq!(code, glib::ExitCode::SUCCESS);
    assert!(ended, "a window with a dialog kept the application running");
    assert!(
        registered().windows().is_empty(),
        "the application ended with windows left"
    );
    let seen = seen.borrow();
    assert_eq!(seen.first, Some((View::Scientific, "1+2".to_owned())));
    assert_eq!(seen.tabs, 1, "an activation opens no tab");
    assert_eq!(
        seen.windows, 2,
        "the action opens a second window, activation none"
    );
    assert_eq!(seen.reopened, 1, "an activation without a window opens one");
}

/// Ctrl+Q with the preferences open over the only window closes them and
/// the window: none is left, where the kit's quit ends the application
/// (the kit's own test). A run cannot show the end again: the application
/// quit at the end of [`runs`], and a `GApplication` that has quit never
/// runs again in its process.
pub(crate) fn quit_over_preferences() {
    let application = registered();
    assert!(application.windows().is_empty(), "windows left");
    let window = window(View::Basic);
    application.activate_action("preferences", None);
    drained();
    let preferences = window
        .visible_dialog()
        .and_downcast::<atomos_calculator::preferences::Preferences>()
        .unwrap_or_else(|| panic!("no preferences"));
    preferences
        .activate_action("app.quit", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(!preferences.is_mapped(), "the preferences are open");
    assert!(
        application.windows().is_empty(),
        "the preferences kept their window"
    );
}

/// A directory the C library cannot take leaves the messages as written.
pub(crate) fn translations() {
    PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(
        atomos_calculator::messages::translated(atomos_calculator::messages::CALCULATOR),
        "Calculator"
    );
}

/// The settings of a window, on a backend that takes no writes.
fn unwritable_settings() -> gio::Settings {
    let source = gio::SettingsSchemaSource::default().unwrap_or_else(|| panic!("no schemas"));
    let schema = source
        .lookup(atomos_calculator::settings::SCHEMA, true)
        .unwrap_or_else(|| panic!("no schema"));
    gio::Settings::new_full(
        &schema,
        Some(&gio::functions::null_settings_backend_new()),
        None,
    )
}

/// A window whose settings take no writes still answers, and closes.
pub(crate) fn unwritable() {
    let application = registered();
    let window = Window::new(&application, &unwritable_settings(), &Session::detached());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.set_view(View::Scientific);
    super::keyed(&window, "2+3=");
    assert_eq!(on(&window).equation().display(), "5");
    // The history's toggle writes its setting, which is refused.
    window.set_default_size(1100, 700);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    WidgetExt::activate_action(&window, "win.show-history", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    window.close();
    drained();
}

/// The basic window, drawn in a style, compared with its golden.
fn drawn_in(topic: &str) {
    let window = window(View::Basic);
    super::keyed(&window, "1\u{f7}0=");
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.destroy();
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The dark style's rules are on while it is.
pub(crate) fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
    assert!(!styles.is_dark());
}

/// The high contrast style's rules are on while it is.
pub(crate) fn high_contrast() {
    // Without a portal, libadwaita reads the desktop's own setting.
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(
        adw::StyleManager::default().is_high_contrast(),
        "libadwaita follows the desktop's setting"
    );
    drawn_in("high-contrast");
    settings.reset("high-contrast");
    drained();
}

/// The program run as the bus starts it, without arguments -- started as
/// the testkit starts a program, given the test's own buses -- is the one
/// instance a launcher reaches by the Calculator's name: `Activate` with a
/// token is answered, `Open` refused as unsupported -- the Calculator
/// opens no files -- and `ActivateAction` of `quit` ends it (decision
/// 0239).
pub(crate) fn answers_a_launcher() {
    let child = Started(
        atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-calculator"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("{}", said(&error))),
<<<<<<< 0f483eae02
    ));
    let running = || matches!(atomos_testkit::run::has_ended(&child.borrow().0), Ok(false));
||||||| 9cf6fc58702b
    ));
    let running = || matches!(child.borrow_mut().0.try_wait(), Ok(None));
=======
    );
    // The program's end, said on the main context by GLib's watch of the
    // child, which reaps it and keeps its wait status: a program that ends
    // before it takes its name ends the wait for the name, and is said by
    // how it ended.
    let status = Rc::new(Cell::new(None));
    let pid = i32::try_from(child.0.id()).unwrap_or_else(|error| panic!("{}", said(&error)));
    let _watch = glib::child_watch_add_local(glib::Pid(pid), {
        let status = Rc::clone(&status);
        move |_, waited| status.set(Some(ExitStatus::from_raw(waited)))
    });
>>>>>>> caa90019f4
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let owned = || {
        bus.call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameHasOwner",
            Some(&(PROGRAM.identifier,).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
        )
        .is_ok_and(|answer| answer.get::<(bool,)>() == Some((true,)))
    };
    // The bus says when the name is taken: its watcher's `appeared`, on
    // the main context.
    let appeared = Rc::new(Cell::new(false));
    let watcher = gio::bus_watch_name_on_connection(
        &bus,
        PROGRAM.identifier,
        gio::BusNameWatcherFlags::NONE,
        {
            let appeared = Rc::clone(&appeared);
            move |_, _, _| appeared.set(true)
        },
        |_, _| {},
    );
    let took = wait::waited(Timeout::Start, || appeared.get() || status.get().is_some());
    gio::bus_unwatch_name(watcher);
    assert!(
        took.is_ok() && appeared.get() && owned(),
        "the program took no name ({took:?}); its end: {:?}",
        status.get()
    );
    let asked = |request, token| {
        activation::ask(PROGRAM.identifier, request, token).map_err(|error| said(&error))
    };
    assert_eq!(asked(Request::Activate, Some(activation::TOKEN)), Ok(()));
    let uris = ["file:///nothing".to_owned()];
    let refused = activation::ask(PROGRAM.identifier, Request::Open(&uris), None);
    assert!(
        refused
            .as_ref()
            .is_err_and(|error| error.matches(gio::DBusError::NotSupported)),
        "{refused:?}"
    );
    let quit = Request::Action {
        name: "quit",
        parameter: None,
    };
    assert_eq!(asked(quit, None), Ok(()));
<<<<<<< 0f483eae02
    assert!(
        atomos_testkit::run::ended(&child.borrow().0, Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "the program did not quit"
    );
    let status = atomos_testkit::run::reaped(&mut child.borrow_mut().0, Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(status.code(), Some(0), "{status:?}");
||||||| 9cf6fc58702b
    assert!(
        atomos_testkit::run::ended(&child.borrow().0, Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "the program did not quit"
    );
    let status = child
        .borrow_mut()
        .0
        .wait()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(status.code(), Some(0), "{status:?}");
=======
    wait::until("the program's end", || status.get().is_some());
    let ended = status.get();
    assert_eq!(ended.and_then(|ended| ended.code()), Some(0), "{ended:?}");
>>>>>>> caa90019f4
}

/// A program the test started, killed and reaped where the test ends
/// before it does -- a failed assertion -- so that no window of it is left.
struct Started(std::process::Child);

impl Drop for Started {
    fn drop(&mut self) {
        atomos_testkit::run::stopped(&mut self.0);
    }
}

/// The program without its schema says so and fails, before any window.
pub(crate) fn without_settings() {
    let empty = super::scratch("schemas-");
    let output = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-calculator"))
        .env("GSETTINGS_SCHEMA_DIR", empty.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(atomos_calculator::settings::SCHEMA),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
