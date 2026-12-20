// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! windows, its actions, its styles, and what it does when its settings,
//! its translations or the manual fail it.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_calculator::application;
use atomos_calculator::names::Names;
use atomos_calculator::settings::{Mode, keys as setting};
use atomos_calculator::window::Window;
use atomos_desktop_testkit::picture;
use atomos_testkit::timeout::Timeout;

use super::{fresh_settings, golden, registered, said, settled, window};

/// What a run saw of its windows.
#[derive(Debug, Default)]
struct Seen {
    /// The first window's mode and display.
    first: Option<(Mode, String)>,
    /// The windows after `app.new-window`.
    windows: usize,
    /// The windows after the quit was cancelled.
    cancelled: usize,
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
    // once the activation has given it its mode and equation.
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
    settled();
    assert_eq!(application.windows().len(), 0);
}

/// `--mode` and `--equation` open the window in that mode with that
/// equation, the mode not saved; a second activation shows the same
/// window; a new window comes from the action; quitting asks while two
/// windows are open, and a cancel keeps them: the Calculator's `app.quit`
/// replaced the kit's. An activation after every window closed opens one.
/// Then, with two windows and the preferences open over the first, Ctrl+Q
/// pressed in them asks, and "Close All" closes both windows, the
/// preferences with theirs, and ends the application -- which a
/// `GApplication` does once in its process.
pub(crate) fn runs() {
    let settings = fresh_settings();
    let seen = Rc::new(RefCell::new(Seen::default()));
    let held = seen.clone();
    let (code, ended) = run(
        &["--mode", "advanced", "--equation", "1+2"],
        move |application| {
            let window = application
                .active_window()
                .and_downcast::<Window>()
                .unwrap_or_else(|| panic!("no window"));
            held.borrow_mut().first = Some((window.mode(), window.equation().display()));
            application.activate();
            settled();
            application.activate_action("new-window", None);
            settled();
            held.borrow_mut().windows = windows(application).len();
            application.activate_action("quit", None);
            settled();
            respond(&window_of_dialog(application), "_Cancel");
            settled();
            held.borrow_mut().cancelled = windows(application).len();
            let kept_alive = application.hold();
            for window in windows(application) {
                window.close();
            }
            settled();
            application.activate();
            settled();
            held.borrow_mut().reopened = windows(application).len();
            drop(kept_alive);
            let first = application
                .active_window()
                .and_downcast::<Window>()
                .unwrap_or_else(|| panic!("no window"));
            application.activate_action("new-window", None);
            settled();
            first.show_preferences();
            settled();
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
            settled();
            respond(&window_of_dialog(application), "Close _All");
        },
    );
    assert_eq!(code, glib::ExitCode::SUCCESS);
    assert!(ended, "a window with a dialog kept the application running");
    assert!(
        registered().windows().is_empty(),
        "the application ended with windows left"
    );
    let seen = seen.borrow();
    assert_eq!(seen.first, Some((Mode::Advanced, "1+2".to_owned())));
    assert_eq!(
        seen.windows, 2,
        "the action opens a second window, activation none"
    );
    assert_eq!(seen.cancelled, 2);
    assert_eq!(seen.reopened, 1, "an activation without a window opens one");
    assert_eq!(
        settings.string(setting::BUTTON_MODE),
        "basic",
        "the command line's mode is not saved"
    );
}

/// Ctrl+Q with the preferences open over the only window closes them and
/// the window: none is left, where the kit's quit ends the application
/// (the kit's own test). A run cannot show the end again: the application
/// quit at the end of [`runs`], and a `GApplication` that has quit never
/// runs again in its process.
pub(crate) fn quit_over_preferences() {
    let application = registered();
    assert!(application.windows().is_empty(), "windows left");
    let window = window(Mode::Basic);
    application.activate_action("preferences", None);
    settled();
    let preferences = window
        .visible_dialog()
        .and_downcast::<atomos_calculator::preferences::Preferences>()
        .unwrap_or_else(|| panic!("no preferences"));
    preferences
        .activate_action("app.quit", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(!preferences.is_mapped(), "the preferences are open");
    assert!(
        application.windows().is_empty(),
        "the preferences kept their window"
    );
}

/// Answers an alert dialog as a person does, by its button `label`.
fn respond(dialog: &adw::AlertDialog, label: &str) {
    super::descendants(dialog.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
        .emit_clicked();
}

/// The alert dialog shown over the active window.
fn window_of_dialog(application: &adw::Application) -> adw::AlertDialog {
    application
        .active_window()
        .and_downcast::<adw::ApplicationWindow>()
        .and_then(|window| window.visible_dialog())
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no alert dialog"))
}

/// A directory the C library cannot take leaves the messages as written.
pub(crate) fn translations() {
    application::translate_from(Path::new("in\0valid"));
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
    let window = Window::new(&application, &unwritable_settings(), &Names::detached());
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.set_mode(Mode::Advanced);
    super::keyed(&window, "2+3=");
    assert_eq!(window.equation().display(), "5");
    window.close();
    settled();
}

/// The basic window, drawn in a style, compared with its golden.
fn drawn_in(topic: &str) {
    let window = window(Mode::Basic);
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
    settled();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    settled();
    assert!(!styles.is_dark());
}

/// The high contrast style's rules are on while it is.
pub(crate) fn high_contrast() {
    // Without a portal, libadwaita reads the desktop's own setting.
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    assert!(
        adw::StyleManager::default().is_high_contrast(),
        "libadwaita follows the desktop's setting"
    );
    drawn_in("high-contrast");
    settings.reset("high-contrast");
    settled();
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
