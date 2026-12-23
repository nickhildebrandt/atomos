// SPDX-License-Identifier: GPL-3.0-or-later

//! The System Monitor on a headless display: its three pages as a person
//! and a screen reader meet them, fed by a scripted machine of the tests'
//! own; the processes listed, sorted, filtered and searched; the signals
//! confirmed, sent and refused; the graphs and their legends; the file
//! systems; the keys, the dialogs, the command line; and the window held
//! to the rulebook's interaction patterns (§23).
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Harness;
use atomos_desktop_testkit::warnings;
use atomos_system_monitor::application;
use atomos_system_monitor::settings;
use atomos_system_monitor::window::Window;
use atomos_system_monitor_model::sample::Source;
use atomos_testkit::timeout::Timeout;

#[path = "window/application.rs"]
mod application_run;
#[path = "window/columns.rs"]
mod columns;
#[path = "window/dialogs.rs"]
mod dialogs;
#[path = "window/pages.rs"]
mod pages;
#[path = "window/preferences.rs"]
mod preferences;
#[path = "window/processes.rs"]
mod processes;
#[path = "window/readings.rs"]
mod readings;
#[path = "window/resources.rs"]
mod resources;
#[path = "window/signals.rs"]
mod signals;
#[path = "window/source.rs"]
mod source;
#[path = "window/tree.rs"]
mod tree;

fn main() -> ExitCode {
    let mut tests = Vec::new();
    tests.extend(pages::pages_tests());
    tests.extend(processes::processes_tests());
    tests.extend(tree::tree_tests());
    tests.extend(columns::columns_tests());
    tests.extend(dialogs::dialogs_tests());
    tests.extend(signals::signals_tests());
    tests.extend(resources::resources_tests());
    tests.extend(readings::readings_tests());
    tests.extend(application_run::application_tests());
    tests.extend(preferences::preferences_tests());
    // The app's own data first, where its icons are found.
    Harness::new(tests)
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A fixture directory of this target's.
pub(crate) fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}

/// A golden of this target's.
pub(crate) fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}

/// An error said whole.
pub(crate) fn said(error: &dyn std::error::Error) -> String {
    atomos_error::said(error)
}

thread_local! {
    /// The System Monitor: one per process, as `GApplication` exports one
    /// object per identifier on the bus. Its windows are the tests'.
    static APPLICATION: adw::Application = application::application(|| None);
}

/// The System Monitor, registered: its startup has run.
pub(crate) fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The settings, reset to their defaults, the tables' child schemas too.
pub(crate) fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(settings::SCHEMA);
    reset(&settings);
    for child in [settings::PROCESSES, settings::FILE_SYSTEMS] {
        reset(&settings.child(child));
    }
    settings
}

/// Resets every key of `settings` to its default.
fn reset(settings: &gio::Settings) {
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
}

/// A window of fresh settings fed by `source`, shown and read twice, so
/// that its graphs and its table have a second to measure.
pub(crate) fn window(source: Option<Box<dyn Source>>) -> Window {
    let window = Window::new(&registered(), &fresh_settings(), source);
    window.present();
    read(&window);
    read(&window);
    window
}

/// A window of the scripted machine.
pub(crate) fn scripted() -> Window {
    window(Some(Box::new(source::Scripted::new())))
}

/// A window of the scripted machine read for half a minute, its graphs
/// drawn half across: for the reference pictures.
pub(crate) fn scripted_half_minute() -> Window {
    let window = scripted();
    for _ in 0..28 {
        read(&window);
    }
    window
}

/// Reads the system once and waits for the reading to be shown.
pub(crate) fn read(window: &Window) {
    window.refresh();
    until("the reading is shown", || !window.is_reading());
}

/// Runs the main context until nothing is pending.
pub(crate) fn settled() {
    let context = glib::MainContext::default();
    while context.iteration(false) {}
}

/// Runs the main context until `done`, within an answer's bound.
pub(crate) fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let context = glib::MainContext::default();
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(false);
        std::thread::sleep(Duration::from_millis(5));
    }
    settled();
}

/// Presses `key` with `modifiers` in `window` as GTK 4.18 delivers a key
/// press, over the shortcuts of the controllers its widgets really hold:
/// the press goes to the window's focus (`gtk/gtkmain.c`,
/// `handle_key_event`, 1560-1570); it runs the capture phase from the
/// window down to the focus, then the target phase on the focus and the
/// bubble phase from the focus up (`gtk_propagate_event_internal`,
/// 1909ff; `gtk/gtkwidget.c` 4861-4876 and 4895-4907), each widget's
/// controllers of that phase in turn (`gtk_widget_run_controllers`,
/// 4673ff), until one takes it. Only a controller of the local scope
/// takes a key itself (`gtk/gtkshortcutcontroller.c` 454); the managed
/// and global ones -- the application's accelerators among them, a
/// capture-phase controller of the window (`gtk/gtkwindow.c` 2882-2886)
/// -- are taken through the window's shortcut manager's own controllers
/// (`gtk/gtkshortcutmanager.c` 50-60). Whether a shortcut took the key.
pub(crate) fn pressed(
    window: &Window,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
) -> bool {
    let root: gtk::Widget = window.clone().upcast();
    let target = gtk::prelude::RootExt::focus(window).unwrap_or_else(|| root.clone());
    let mut path = vec![target.clone()];
    while let Some(parent) = path.last().and_then(WidgetExt::parent) {
        path.push(parent);
    }
    let capture = path
        .iter()
        .rev()
        .map(|widget| (widget, gtk::PropagationPhase::Capture));
    let bubble = path.iter().flat_map(|widget| {
        let own = (*widget == target).then_some((widget, gtk::PropagationPhase::Target));
        own.into_iter()
            .chain([(widget, gtk::PropagationPhase::Bubble)])
    });
    let taken = capture
        .chain(bubble)
        .any(|(widget, phase)| shortcut_taken(widget, phase, key, modifiers));
    settled();
    taken
}

/// Whether a shortcut of `widget`'s local-scope controllers of `phase`
/// took `key` with `modifiers`.
fn shortcut_taken(
    widget: &gtk::Widget,
    phase: gtk::PropagationPhase,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
) -> bool {
    widget
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::ShortcutController>().ok())
        .filter(|controller| {
            controller.scope() == gtk::ShortcutScope::Local
                && controller.propagation_phase() == phase
        })
        .flat_map(|controller| {
            controller
                .iter::<glib::Object>()
                .flatten()
                .filter_map(|shortcut| shortcut.downcast::<gtk::Shortcut>().ok())
                .collect::<Vec<_>>()
        })
        .filter(|shortcut| {
            shortcut
                .trigger()
                .is_some_and(|trigger| triggered(&trigger, key, modifiers))
        })
        .any(|shortcut| {
            shortcut.action().is_some_and(|action| {
                action.activate(
                    gtk::ShortcutActionFlags::EXCLUSIVE,
                    widget,
                    shortcut.arguments().as_ref(),
                )
            })
        })
}

/// Whether `trigger` is `key` with `modifiers`: a key's own, or either of
/// an alternative's.
fn triggered(
    trigger: &gtk::ShortcutTrigger,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
) -> bool {
    if let Some(alternative) = trigger.downcast_ref::<gtk::AlternativeTrigger>() {
        return triggered(&alternative.first(), key, modifiers)
            || triggered(&alternative.second(), key, modifiers);
    }
    trigger
        .downcast_ref::<gtk::KeyvalTrigger>()
        .is_some_and(|keyed| keyed.keyval() == key && keyed.modifiers() == modifiers)
}

/// Runs `body`, and fails where GLib, GTK or libadwaita warned of
/// anything meanwhile -- a critical above all: what earlier tests left
/// unsaid is taken first.
pub(crate) fn silent(body: fn()) {
    let _ = warnings::taken();
    body();
    settled();
    assert_eq!(warnings::taken(), Vec::<String>::new());
}

/// Activates the window's action `name`, with `target` where it takes
/// one, and runs what follows.
pub(crate) fn activated(window: &Window, name: &str, target: Option<&glib::Variant>) {
    WidgetExt::activate_action(window, name, target)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
}

/// Activates in `window` the action the application's accelerator `accel`
/// sets, as the window's shortcut manager does when the key is pressed;
/// the action's detailed name.
pub(crate) fn accelerated(window: &Window, accel: &str) -> String {
    let action = registered()
        .actions_for_accel(accel)
        .first()
        .map_or_else(|| panic!("{accel} sets no action"), ToString::to_string);
    let (name, target) = gio::Action::parse_detailed_name(&action)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    WidgetExt::activate_action(window, &name, target.as_ref())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    settled();
    action
}

/// Every widget under `root`, depth first.
pub(crate) fn descendants(root: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut found = Vec::new();
    let mut child = root.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        found.extend(descendants(&widget));
        found.push(widget);
    }
    found
}

/// The texts of every label under `root`, in order.
pub(crate) fn labels(root: &impl IsA<gtk::Widget>) -> Vec<String> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_drawable)
        .map(|label| label.label().to_string())
        .collect()
}

/// A directory of the test's own under the target directory, removed
/// when it ends (CONTRIBUTING.md section 5d, rule 31).
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}
