// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its command line, its
//! windows, its actions, its styles, and what it does when its settings,
//! its translations or the manual fail it.

use std::cell::RefCell;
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
/// is shown; the run ends when every window is closed.
fn run(arguments: &[&str], body: impl FnOnce(&adw::Application) + 'static) -> glib::ExitCode {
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
    let held = application.clone();
    let body = RefCell::new(Some(body));
    // The first window is added as the activation makes it; the body runs
    // once the activation has given it its mode and equation.
    let handler = application.connect_window_added(move |_, _| {
        if let Some(body) = body.borrow_mut().take() {
            let held = held.clone();
            glib::idle_add_local_once(move || body(&held));
        }
    });
    let mut all = vec!["atomos-calculator"];
    all.extend_from_slice(arguments);
    let code = application.run_with_args(&all);
    application.disconnect(handler);
    code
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
    application.activate_action("help", None);
    settled();
    assert_eq!(application.windows().len(), 0);
}

/// `--mode` and `--equation` open the window in that mode with that
/// equation, the mode not saved; a second activation shows the same
/// window; a new window comes from the action; quitting asks while two
/// windows are open, and a cancel keeps them.
pub(crate) fn runs() {
    let settings = fresh_settings();
    let seen = Rc::new(RefCell::new(Seen::default()));
    let held = seen.clone();
    let code = run(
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
            application.activate_action("quit", None);
            settled();
            let kept_alive = application.hold();
            respond(&window_of_dialog(application), "Close _All");
            let deadline = std::time::Instant::now() + Timeout::Answer.duration();
            while !application.windows().is_empty() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the windows did not close"
                );
                glib::MainContext::default().iteration(true);
            }
            application.activate();
            settled();
            held.borrow_mut().reopened = windows(application).len();
            application.activate_action("quit", None);
            settled();
            drop(kept_alive);
        },
    );
    assert_eq!(code, glib::ExitCode::SUCCESS);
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

/// The manual, where the system cannot open it, is said in a toast. The
/// person's default handler of web addresses is made a program that only
/// the session bus could start, and this bus cannot.
pub(crate) fn manual() {
    let data = glib::user_data_dir().join("applications");
    std::fs::create_dir_all(&data).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        data.join("de.ts13.atomos.UnreachableBrowser.desktop"),
        "[Desktop Entry]\nType=Application\nName=Unreachable\nExec=true %u\nDBusActivatable=true\nMimeType=x-scheme-handler/https;\n",
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let config = glib::user_config_dir();
    std::fs::create_dir_all(&config).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(
        config.join("mimeapps.list"),
        "[Default Applications]\nx-scheme-handler/https=de.ts13.atomos.UnreachableBrowser.desktop\n",
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window(Mode::Basic);
    registered().activate_action("help", None);
    super::toasted(&window, "manual");
    window.destroy();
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
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_atomos-calculator"))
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
