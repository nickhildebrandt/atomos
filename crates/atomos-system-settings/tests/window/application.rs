// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it: its window held to the
//! rulebook, its command line, its shortcuts dialog, its styles and
//! translations, the keyboard's walk, and its compiled schema and icons.

use std::cell::RefCell;
use std::ffi::OsString;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::{program, settings, shortcuts};
use atomos_desktop_testkit::display::Display;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::{accessibility, conformance, picture, translations, window_state};
use atomos_journal::Priority;
use atomos_system_settings::application::{self, PROGRAM};
use atomos_system_settings::search_provider::{SHOW_PANEL, SHOW_SEARCH};
use atomos_system_settings::window::Window;
use atomos_system_settings_model::panel::{ALL, Panel};

use super::{
    descendants, drained, drawn_and_named, fixture, fresh_interface, fresh_settings, golden,
    nowhere, registered, said, scratch, until, window_on,
};

/// The tests of this module.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        Test::new("the_window_keeps_the_desktop_s_rules", conformance_kept),
        Test::new(
            "every_panel_at_its_narrowest_fits_in_every_shipped_language",
            every_language,
        ),
        Test::new(
            "an_activation_shows_the_window_or_says_why",
            activation_shown,
        ),
        Test::new(
            "before_a_launch_the_search_s_actions_open_nothing",
            before_a_launch,
        ),
        Test::new("the_application_opens_one_window_at_the_panel_named", runs),
        Test::new(
            "the_main_window_opens_at_the_size_the_last_one_closed_at",
            reopened,
        ),
        Test::new(
            "a_setting_s_action_follows_its_key_in_the_next_window_after_one_closed",
            setting_action_after_a_window,
        ),
        Test::new("the_shortcuts_dialog_lists_every_key_set", shortcuts),
        Test::new("the_window_speaks_german", german),
        Test::new(
            "refused_translations_leave_the_messages_english",
            translations_refused,
        ),
        Test::new("the_dark_style_is_drawn", dark),
        Test::new("the_high_contrast_style_is_drawn", high_contrast),
        Test::new("the_keyboard_reaches_every_control", keyboard_walk),
        Test::new("the_command_line_says_its_version", version),
        Test::new("the_command_line_lists_the_panels", list),
        Test::new("the_command_line_refuses_a_panel_it_does_not_know", unknown),
        Test::new("the_command_line_without_settings_fails", without_settings),
        Test::new(
            "the_command_line_outside_the_person_s_session_says_so",
            outside_the_session,
        ),
        Test::new(
            "the_command_line_without_the_desktop_settings_fails",
            without_the_desktop_settings,
        ),
        Test::ignored(
            "the_compiled_schema_fixture_is_glib_s",
            "an oracle: needs glib-compile-schemas, and the mechanism stage runs it",
            compiled_schema,
        ),
        Test::ignored(
            "the_compiled_icons_are_glib_s",
            "an oracle: needs glib-compile-resources and xmllint, and the mechanism stage runs it",
            compiled_resource,
        ),
    ]
}

/// The main window as it first opens, held to §23 in one call.
fn conformance_kept() {
    let application = registered();
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    window.opened_at(Panel::Network);
    assert_eq!(
        conformance::violations(
            &PROGRAM,
            &application,
            &window,
            Path::new(env!("CARGO_MANIFEST_DIR"))
        ),
        Vec::<String>::new()
    );
    window.destroy();
}

/// Verifies: R23.7. Technique: partition. Oracle: specification.
/// Every panel at 360 by 294 in every language System Settings ships fits
/// and draws nothing GTK or libadwaita warns of (the test kit's
/// `conformance::every_language`).
fn every_language() {
    let directory = scratch("languages-");
    let found = conformance::every_language(
        &PROGRAM,
        Path::new(env!("CARGO_MANIFEST_DIR")),
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &ALL.map(|panel| {
            (panel.word(), {
                let directory = directory.path();
                move || {
                    let window = window_on(nowhere(directory));
                    window.show_panel(panel);
                    window
                }
            })
        }),
    );
    assert_eq!(found, Vec::<String>::new());
}

/// An activation -- a launcher's `Activate` on the bus (decision 0239) --
/// presents the window; where the settings a window needs are not
/// installed, it opens none, and says why to the journal.
fn activation_shown() {
    let application = registered();
    let before = application.windows().len();
    application::shown(Err(settings::Error::Missing {
        schema: "de.ts13.atomos.SystemSettings.Missing".to_owned(),
    }));
    drained();
    assert_eq!(application.windows().len(), before);
    let unshown = journal::awaited(Sought::Failure("the Settings could not be shown"));
    assert_eq!(unshown.priority, Priority::Error);
    assert_eq!(
        unshown.text,
        "the Settings could not be shown: the settings schema \
         de.ts13.atomos.SystemSettings.Missing is not installed"
    );
    let directory = scratch("activated-");
    let window = window_on(nowhere(directory.path()));
    window.set_visible(false);
    application::shown(Ok(window.clone()));
    assert!(window.is_visible());
    window.destroy();
}

/// Before a launch has opened the settings, the search's actions --
/// a panel shown, a search opened -- find none and open no window. An
/// application of its own, never registered, so that the one the other
/// tests share, which holds its settings, is not touched.
fn before_a_launch() {
    let directory = scratch("unlaunched-");
    let unlaunched = application::application(nowhere(directory.path()));
    for (action, parameter) in [(SHOW_PANEL, "datetime"), (SHOW_SEARCH, "time")] {
        unlaunched
            .lookup_action(action)
            .unwrap_or_else(|| panic!("no action {action}"))
            .activate(Some(&parameter.to_variant()));
    }
    drained();
    assert!(program::settings(&unlaunched).is_none());
    assert_eq!(unlaunched.windows().len(), 0);
}

/// What a run saw.
#[derive(Debug, Default)]
struct Seen {
    /// The windows after the command line, and the panel shown.
    windows: usize,
    /// The panel the window shows.
    panel: Option<Panel>,
    /// What the search holds.
    query: String,
    /// The windows and the panel shown after a second command line named
    /// Keyboard, and after a third named nothing.
    forwarded: Vec<(usize, Option<Panel>)>,
    /// The panel a window opened at by a command line naming none, after
    /// the first was closed.
    reopened: Option<Panel>,
}

/// The application run as the program is, with a panel and a search on
/// its command line: one window, at that panel, searching; a second
/// launch, naming a panel or none, shows the same window, at that panel or
/// where it was; a window closed and opened again by a command line naming
/// none opens at the panel last shown; quitting closes it, and the run
/// ends.
fn runs() {
    let application = registered();
    let left: Vec<String> = application
        .windows()
        .iter()
        .map(|window| format!("{} {:?}", window.type_().name(), window.title()))
        .collect();
    assert!(left.is_empty(), "windows left by earlier tests: {left:?}");
    // No panel shown before: the first window looks for the first panel
    // that shows the machine, until the command line's panel is shown.
    fresh_settings();
    let seen = Rc::new(RefCell::new(Seen::default()));
    let held = seen.clone();
    let body = RefCell::new(Some(move |application: &adw::Application| {
        drained();
        let window = application
            .active_window()
            .and_downcast::<Window>()
            .unwrap_or_else(|| panic!("no window"));
        let entry: gtk::SearchEntry = super::part(&window, "search_entry");
        let mut seen = Seen {
            windows: application.windows().len(),
            panel: window.shown(),
            query: entry.text().to_string(),
            forwarded: Vec::new(),
            reopened: None,
        };
        for arguments in [&["keyboard"][..], &[]] {
            forwarded(arguments);
            seen.forwarded
                .push((application.windows().len(), window.shown()));
        }
        // Closed, and opened again by a command line naming no panel: at
        // the panel last shown. The application is held meanwhile, as it
        // would end with its last window.
        let running = application.hold();
        window.destroy();
        drained();
        forwarded(&[]);
        seen.reopened = application
            .active_window()
            .and_downcast::<Window>()
            .and_then(|window| window.shown());
        drop(running);
        *held.borrow_mut() = seen;
        application.activate_action("quit", None);
    }));
    let handler = application.connect_window_added(move |application, _| {
        if let Some(body) = body.borrow_mut().take() {
            let application = application.clone();
            glib::idle_add_local_once(move || body(&application));
        }
    });
    let code = application.run_with_args(&["atomos-system-settings", "--search", "batt", "power"]);
    application.disconnect(handler);
    assert_eq!(code, glib::ExitCode::SUCCESS);
    let seen = seen.borrow();
    assert_eq!(seen.windows, 1);
    assert_eq!(seen.panel, Some(Panel::Power));
    assert_eq!(seen.query, "batt");
    assert_eq!(
        seen.forwarded,
        [(1, Some(Panel::Keyboard)), (1, Some(Panel::Keyboard))]
    );
    assert_eq!(seen.reopened, Some(Panel::Keyboard));
    fresh_settings();
}

/// The program run again with `arguments` while the application runs: a
/// second instance, which hands its command line to the first and ends.
/// The main loop runs while it does, as the first answers it there; the
/// second's end is told to it by a call dispatched on it, as a thread's
/// end is no event of the main loop's and nothing else need come to wake
/// it after the command line was answered.
fn forwarded(arguments: &[&str]) {
    let arguments: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
    let ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let second = std::thread::spawn({
        let ended = std::sync::Arc::clone(&ended);
        move || {
            let output =
                atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-system-settings"))
                    .args(arguments)
                    .output()
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
            ended.store(true, std::sync::atomic::Ordering::SeqCst);
            glib::MainContext::default().invoke(|| ());
            output
        }
    });
    until("the second instance ends", || {
        ended.load(std::sync::atomic::Ordering::SeqCst)
    });
    let output = second
        .join()
        .unwrap_or_else(|_| panic!("the second instance's thread panicked"));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

/// The main window opens at the size the last one closed at, which the
/// kit keeps in the settings (R23.13).
fn reopened() {
    let application = registered();
    let directory = scratch("sources-");
    let settings = fresh_settings();
    let interface = fresh_interface();
    assert_eq!(
        window_state::reopened(&application, &settings, || {
            Window::new(
                &application,
                &settings,
                &interface,
                nowhere(directory.path()),
            )
            .upcast()
        }),
        Vec::<String>::new()
    );
    drained();
}

/// The desktop's clock format, which a window shows as its action, changed
/// after a window closed, is followed by the window opened next, and the
/// application runs on (camerafeatures' M22.181: the settings' own action
/// outlived its window).
fn setting_action_after_a_window() {
    let application = registered();
    let directory = scratch("sources-");
    let interface = fresh_interface();
    let key = atomos_system_settings::settings::keys::CLOCK_FORMAT;
    let opened = || {
        Window::new(
            &application,
            &fresh_settings(),
            &interface,
            nowhere(directory.path()),
        )
    };
    let first = opened();
    picture::presented(&first).unwrap_or_else(|error| panic!("{}", said(&error)));
    first.close();
    first.destroy();
    interface
        .set_string(key, "12h")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let next = opened();
    picture::presented(&next).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(next.action_state(key), Some("12h".to_variant()));
    interface
        .set_string(key, "24h")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(next.action_state(key), Some("24h".to_variant()));
    next.destroy();
    interface.reset(key);
    drained();
}

/// Every key of the whole table -- the kit's common rows and the Settings'
/// own -- is in the shortcuts dialog, as GTK names it.
fn shortcuts() {
    let application = registered();
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    application.activate_action("shortcuts", None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let dialog = window
        .visible_dialog()
        .unwrap_or_else(|| panic!("no shortcuts dialog"));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("shortcuts", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for row in &shortcuts::table(&PROGRAM) {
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
    window.destroy();
}

/// The System page in German: its picture and its tree.
fn german() {
    let compiled = translations::compiled(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("po/de.po"),
        atomos_system_settings::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    PROGRAM.translate_from(compiled.path());
    application::layouts_from(compiled.path());
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    window.show_panel(Panel::System);
    drawn_and_named(&window, "german");
    window.destroy();
    PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    application::layouts_from(Path::new(program::LOCALE_DIRECTORY));
}

/// A directory the C library cannot take leaves the messages as written.
fn translations_refused() {
    PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(
        atomos_system_settings::messages::translated(atomos_system_settings::messages::SETTINGS),
        "Settings"
    );
}

/// The System page drawn in a style, compared with its golden.
fn drawn_in(topic: &str) {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    window.show_panel(Panel::System);
    drawn_and_named(&window, topic);
    window.destroy();
}

/// The dark style.
fn dark() {
    let styles = adw::StyleManager::default();
    styles.set_color_scheme(adw::ColorScheme::ForceDark);
    drained();
    assert!(styles.is_dark());
    drawn_in("dark");
    styles.set_color_scheme(adw::ColorScheme::Default);
    drained();
}

/// The high contrast style.
fn high_contrast() {
    // Without a portal, libadwaita reads the desktop's own setting.
    let settings = gio::Settings::new("org.gnome.desktop.a11y.interface");
    settings
        .set_boolean("high-contrast", true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert!(adw::StyleManager::default().is_high_contrast());
    drawn_in("high-contrast");
    settings.reset("high-contrast");
    drained();
}

/// Whether a widget is a control a person acts on, shown and enabled: a
/// control by its role, or a list's row that is activated.
fn is_control(widget: &gtk::Widget) -> bool {
    let acted_on = accessibility::CONTROLS.contains(&widget.accessible_role())
        || widget
            .downcast_ref::<gtk::ListBoxRow>()
            .is_some_and(gtk::ListBoxRow::is_activatable);
    acted_on
        && widget.is_visible()
        && widget.is_sensitive()
        && widget.is_child_visible()
        && widget.is_focusable()
        && widget.can_focus()
        && widget.is_mapped()
}

/// The widgets directly under `parent`.
fn children(parent: &gtk::Widget) -> Vec<gtk::Widget> {
    std::iter::successors(parent.first_child(), gtk::Widget::next_sibling).collect()
}

/// Tab around the System page once: every control is reached -- the
/// search toggle, the menu, the sidebar's items and the page's rows -- a
/// list's rows as GTK's list box offers them, Tab entering the list at a
/// row and the arrow keys moving between its rows.
fn keyboard_walk() {
    let directory = scratch("sources-");
    let window = window_on(nowhere(directory.path()));
    window.show_panel(Panel::System);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let wanted: Vec<gtk::Widget> = descendants(window.upcast_ref())
        .into_iter()
        .filter(is_control)
        .collect();
    assert!(wanted.iter().any(ObjectExt::is::<adw::ActionRow>));
    let mut reached: Vec<gtk::Widget> = Vec::new();
    // A list box's row Tab leaves in an active window, but a test's window
    // has no seat's focus, and GTK's row, asking whether it has the focus,
    // takes it again: once Tab stays on a row, its list's rows are left out
    // of the walk, as Tab leaves them, until the walk ends.
    let mut passed: Vec<gtk::Widget> = Vec::new();
    let mut before: Option<gtk::Widget> = None;
    for _ in 0..2000 {
        if !window.child_focus(gtk::DirectionType::TabForward) {
            gtk::prelude::GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
            continue;
        }
        drained();
        let Some(focused) = gtk::prelude::GtkWindowExt::focus(&window) else {
            continue;
        };
        if before.as_ref() == Some(&focused) && focused.is::<gtk::ListBoxRow>() {
            let rows = focused
                .parent()
                .map_or_else(Vec::new, |list| children(&list));
            for row in &rows {
                row.set_focusable(false);
            }
            passed.extend(rows);
        }
        before = Some(focused.clone());
        let control = std::iter::successors(Some(focused), gtk::Widget::parent)
            .find(|widget| wanted.contains(widget));
        if let Some(control) = control {
            let rows = if control.is::<gtk::ListBoxRow>() {
                control
                    .parent()
                    .map_or_else(Vec::new, |list| children(&list))
            } else {
                vec![control]
            };
            for row in rows {
                if wanted.contains(&row) && !reached.contains(&row) {
                    reached.push(row);
                }
            }
        }
        if reached.len() == wanted.len() {
            break;
        }
    }
    for row in &passed {
        row.set_focusable(true);
    }
    let missed: Vec<String> = wanted
        .iter()
        .filter(|widget| !reached.contains(widget))
        .map(|widget| format!("{} {:?}", widget.type_().name(), widget.buildable_id()))
        .collect();
    assert!(missed.is_empty(), "not reached by Tab: {missed:?}");
    window.destroy();
}

/// Runs the program with `arguments`, in the environment with `variables`
/// set.
fn program(arguments: &[&str], variables: Vec<(OsString, OsString)>) -> std::process::Output {
    variables
        .into_iter()
        .fold(
            atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-system-settings"))
                .args(arguments)
                .env_remove("DISPLAY")
                .env_remove("WAYLAND_DISPLAY"),
            |run, (name, value)| run.env(name, value),
        )
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Runs the program without arguments as the first instance on a display
/// and a session bus of its own -- the tests' application is the first on
/// theirs, and would be handed the command line -- in the environment with
/// `variables` set.
fn alone(variables: &[(&str, &Path)]) -> std::process::Output {
    let display = Display::start().unwrap_or_else(|error| panic!("{}", said(&error)));
    let output = program(
        &[],
        display
            .environment()
            .into_iter()
            .chain(
                variables
                    .iter()
                    .map(|(name, value)| (OsString::from(name), value.as_os_str().to_owned())),
            )
            .collect(),
    );
    display
        .end()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    output
}

/// `--version` prints the program's name and version, and opens nothing.
fn version() {
    let output = program(&["--version"], Vec::new());
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("atomos-system-settings "));
}

/// `--list` prints every panel's name, one a line.
fn list() {
    let output = program(&["--list"], Vec::new());
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let words: Vec<&str> = ALL.iter().map(|panel| panel.word()).collect();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .collect::<Vec<_>>(),
        words
    );
}

/// A panel the program does not know is said, and the program fails.
fn unknown() {
    let output = program(&["nightlight"], Vec::new());
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("“nightlight”"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The program without its schema says so and fails.
fn without_settings() {
    let empty = scratch("schemas-");
    let output = alone(&[("GSETTINGS_SCHEMA_DIR", empty.path())]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains(atomos_system_settings::settings::SCHEMA.word()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The program started where nothing names the desktop's schemas -- from a
/// login by ssh, outside the person's session -- says in one line that it
/// is started from the session, and ends with 1, not by a signal.
fn outside_the_session() {
    let output = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-system-settings"))
        .args(["power"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove(atomos_desktop_kit::settings::SCHEMA_DIRECTORY)
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    let why = String::from_utf8_lossy(&output.stderr);
    assert_eq!(why.lines().count(), 1, "{why}");
    assert!(
        why.starts_with(atomos_system_settings::settings::SCHEMA.word())
            && why.contains("the person's session"),
        "{why}"
    );
}

/// The program with its own schema but not the desktop's, whose clock
/// format the Date & Time page shows and sets, says so and fails.
fn without_the_desktop_settings() {
    let schemas = fixture("settings");
    let empty = scratch("data-");
    let output = alone(&[
        ("GSETTINGS_SCHEMA_DIR", schemas.as_path()),
        ("XDG_DATA_DIRS", empty.path()),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains(atomos_system_settings::settings::DESKTOP_INTERFACE.word()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The committed compiled schema is what `glib-compile-schemas` makes of
/// the schema.
fn compiled_schema() {
    atomos_desktop_testkit::compiled::schemas(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("data"),
        &fixture("settings"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}

/// The committed icons' resource is what `glib-compile-resources` makes of
/// its list.
fn compiled_resource() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/resources");
    atomos_desktop_testkit::compiled::resource(
        &data.join("de.ts13.atomos.SystemSettings.gresource.xml"),
        &data.join("settings.gresource"),
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
}
