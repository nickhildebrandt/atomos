// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks on a headless display: the window's four faces, the
//! standalone and ringing pages and every dialog, as a person and a screen
//! reader meet them; the world clocks, alarms, stopwatch and timers acting
//! on a clock the tests set and move; the settings, the translations and
//! the command line.
//!
//! Every test but the system clock's runs on a fixed clock: Tuesday, 5
//! March 2024, 09:41 in Berlin, so that every picture shows the same time.
//! The alarms and timers are the alarm service's (decision 0138): the
//! service itself, its library's, runs in the test's process on the bus the
//! harness gives it, under its own name, on fixed clocks of another boot
//! that [`serve`] sets to the window's clock and [`advance`] moves with it.
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_clocks::application;
use atomos_clocks::clock::Clock;
use atomos_clocks::settings::{self, keys as setting};
use atomos_clocks::window::Window;
use atomos_clocks_alarms::bell::Sink;
use atomos_clocks_alarms::clocks::Clocks;
use atomos_clocks_alarms::engine::Engine;
use atomos_clocks_alarms::service::{Service, Setup};
use atomos_clocks_interface::interface::{self, Call};
use atomos_clocks_model::alarm::Identifiers;
use atomos_clocks_model::locale::Words;
use atomos_clocks_model::{TimeZone, Timestamp};
use atomos_desktop_kit::layout as widths;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{drained, until};
// The app's tests read the state a wait ended on, before what else was
// ready by then is run.
use atomos_desktop_testkit::{accessibility, layout, picture};

pub(crate) use atomos_desktop_testkit::wait::until_undrained;

#[path = "window/alarms.rs"]
mod alarms;
#[path = "window/application.rs"]
mod application_run;
#[path = "window/faces.rs"]
mod faces;
#[path = "window/interaction.rs"]
mod interaction;
#[path = "window/overview.rs"]
mod overview;
#[path = "window/provider.rs"]
mod provider;
#[path = "window/search.rs"]
mod search;
#[path = "window/stopwatch.rs"]
mod stopwatch;
#[path = "window/timers.rs"]
mod timers;
#[path = "window/world.rs"]
mod world;

fn main() -> ExitCode {
    // GStreamer first, before the harness starts GTK or GLib's loop, as the
    // program's own main starts it (atomos_gstreamer). It starts in both of
    // the harness's processes: in the one that holds the display, before
    // its first other thread, at the cost of one start.
    atomos_gstreamer::start();
    let mut tests = application_run::unlaunched_tests();
    tests.extend(faces::face_tests());
    tests.extend(interaction::interaction_tests());
    tests.extend(world::tests());
    tests.extend(alarms::alarm_tests());
    // Before the stopwatches' and timers' tests, whose windows stay open:
    // these close every window of the application first.
    tests.extend(provider::provider_tests());
    tests.extend(search::search_tests());
    tests.extend(stopwatch::stopwatch_tests());
    tests.extend(timers::timer_tests());
    tests.extend(overview::overview_tests());
    tests.extend(application_run::application_tests());
    tests.extend(faces::last_tests());
    Harness::new(tests)
        .language(|directory| atomos_clocks::application::PROGRAM.translate_from(directory))
        .schemas(fixture("settings"))
        // The app's icons, which the about dialog shows.
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The instant every fixed clock starts at: Tuesday, 5 March 2024, 08:41
/// UTC, 09:41 in Berlin.
pub(crate) const START: i64 = 1_709_628_060;

/// The seconds of an hour.
const HOUR: u64 = 60 * 60;

/// The time since boot every fixed clock starts at: an hour.
pub(crate) const BOOT: Duration = Duration::from_secs(HOUR);

/// A minute: the unit a fixed clock is moved by, an alarm's.
pub(crate) const MINUTE: Duration = Duration::from_mins(1);

/// A second: the unit a fixed clock is moved by, a timer's.
pub(crate) const SECOND: Duration = Duration::from_secs(1);

/// A tenth of a second: the stopwatch's resolution, and a moment of the
/// system clock's tests.
pub(crate) const TENTH: Duration = Duration::from_millis(100);

/// Identifiers of a key drawn from the kernel's randomness, as the
/// system's clock draws its own.
pub(crate) fn identifiers() -> Identifiers {
    Identifiers::drawn().unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A new identifier of the tests' own, never given before.
pub(crate) fn new_id() -> String {
    static IDENTIFIERS: std::sync::LazyLock<Identifiers> = std::sync::LazyLock::new(identifiers);
    IDENTIFIERS.new_id()
}

/// A fixed clock at [`START`] in Berlin, its words English.
pub(crate) fn clock() -> Clock {
    clock_in("Europe/Berlin")
}

/// A fixed clock at [`START`] in a zone.
pub(crate) fn clock_in(zone: &str) -> Clock {
    let zone = TimeZone::get(zone).unwrap_or_else(|error| panic!("{zone}: {}", said(&error)));
    let wall = Timestamp::from_second(START).unwrap_or_else(|error| panic!("{}", said(&error)));
    Clock::fixed(wall, zone, BOOT, Words::english(), identifiers())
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
    /// The Clocks: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application = {
        let application = application::application();
        // The settings a launch opens, which the tests' application, never
        // launched, is given as the launch would give them, before its
        // start-up serves the lists on them.
        program::set_settings(
            &application,
            &gio::Settings::new(atomos_clocks::settings::SCHEMA.word()),
        );
        application
    };
}

/// The boot the alarm service's fixed clocks are of: another than the
/// window's, so that Clocks counts the service's timers by the wall clock,
/// which [`serve`] sets alike.
const SERVICE_BOOT: &str = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

thread_local! {
    /// The alarm service, registered under its own name on the harness's
    /// bus: one per process, as the bus gives a name one owner.
    static SERVICE: Service = served();
}

/// The alarm service on fixed clocks at [`START`] in Berlin, silent,
/// keeping nothing, registered after the Clocks.
fn served() -> Service {
    let _ = registered();
    let zone = TimeZone::get("Europe/Berlin").unwrap_or_else(|error| panic!("{}", said(&error)));
    let wall = Timestamp::from_second(START).unwrap_or_else(|error| panic!("{}", said(&error)));
    let service = Service::new(
        interface::NAME.word(),
        Setup {
            clocks: Clocks::fixed(SERVICE_BOOT, wall, BOOT, zone)
                .unwrap_or_else(|error| panic!("{}", said(&error))),
            sink: Sink::Silent,
            wake: None,
            file: None,
        },
    );
    service
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // Never finalised while it is registered, as its program does not
    // finalise it either.
    std::mem::forget(service.clone());
    service
}

/// The alarm service's object path on the harness's bus, its
/// application's, where it serves its live items.
pub(crate) fn service_path() -> String {
    SERVICE
        .with(ApplicationExt::dbus_object_path)
        .map_or_else(|| panic!("the alarm service is on no bus"), String::from)
}

/// What the alarm service does.
pub(crate) fn engine() -> Rc<Engine> {
    SERVICE
        .with(Service::engine)
        .unwrap_or_else(|| panic!("the alarm service has not started"))
}

/// The alarm service holding nothing, its clocks at `clock`'s wall clock
/// and in its zone.
pub(crate) fn serve(clock: &Clock) {
    let engine = engine();
    let schedule = engine.schedule();
    for alarm in schedule.alarms() {
        let _ = engine.call(Call::RemoveAlarm(alarm.id.clone()));
    }
    for timer in schedule.timers() {
        let _ = engine.call(Call::RemoveTimer(timer.id.clone()));
    }
    let clocks = engine.clocks();
    let now = clocks
        .reading()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .moment
        .wall;
    clocks.set_wall(clock.timestamp().duration_since(now));
    clocks.set_zone(clock.zone());
    bus_drained();
}

/// Moves `clock` and the alarm service's clocks on by `by` -- once what
/// was asked of the service is done -- and runs the main context until
/// what that changed is shown.
pub(crate) fn advance(clock: &Clock, by: Duration) {
    bus_drained();
    clock.advance(by);
    engine().clocks().pass(by);
    bus_drained();
}

/// The Clocks, registered: its startup has run.
pub(crate) fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The settings, reset to their defaults.
pub(crate) fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(settings::SCHEMA.word());
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// A window on `clock` with `settings`, presented and drawn, the alarm
/// service holding nothing at its time. The settings are the application's
/// too, as a launch opens them: the kit keeps the window's size in them.
pub(crate) fn window_with(clock: &Clock, settings: &gio::Settings) -> Window {
    let window = window_unread(clock, settings);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let world = window.world();
    until_undrained("the world clocks' zones", || world.is_ready());
    bus_drained();
    window
}

/// A window on `clock` with `settings`, made and not yet presented: the
/// main context has not run since, so the world clocks' zones, read off the
/// main thread, are not yet handed to the face.
pub(crate) fn window_unread(clock: &Clock, settings: &gio::Settings) -> Window {
    let application = registered();
    program::set_settings(&application, settings);
    serve(clock);
    Window::new(&application, settings, clock, None)
}

/// A window on the fixed clock, its settings fresh, showing a face.
pub(crate) fn window(face: &str) -> Window {
    let settings = fresh_settings();
    settings
        .set_string(setting::PANEL, face)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window_with(&clock(), &settings)
}

/// Runs the main context until nothing is pending ([`drained`]): the calls
/// on the bus too, which its answer to a call of the tests' own follows, as
/// the bus keeps the order of a connection's messages.
pub(crate) fn bus_drained() {
    drained();
    let answered = Rc::new(Cell::new(false));
    let connection = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    connection.call(
        Some(interface::NAME.word()),
        interface::PATH,
        interface::INTERFACE.word(),
        Call::Get.method(),
        Some(&Call::Get.parameters()),
        None,
        gio::DBusCallFlags::NO_AUTO_START,
        -1,
        gio::Cancellable::NONE,
        glib::clone!(
            #[strong]
            answered,
            move |_| answered.set(true)
        ),
    );
    until("the bus's answer", || answered.get());
}

/// Activates an action of a widget, by its detailed name.
pub(crate) fn act(widget: &impl IsA<gtk::Widget>, action: &str, target: Option<&glib::Variant>) {
    widget
        .activate_action(action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    bus_drained();
}

/// Emits a key press on each key controller of `widget`, in the order they
/// were added; whether one handled it.
pub(crate) fn key_pressed(
    widget: &impl IsA<gtk::Widget>,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
) -> bool {
    let controllers = widget.as_ref().observe_controllers();
    let mut handled = false;
    for position in 0..controllers.n_items() {
        let controller = controllers
            .item(position)
            .and_downcast::<gtk::EventControllerKey>();
        if let Some(controller) = controller.filter(|_| !handled) {
            handled = controller.emit_by_name::<bool>("key-pressed", &[&key, &0_u32, &modifiers]);
        }
    }
    bus_drained();
    handled
}

/// Routes a key press through `window` as GTK routes one, and answers
/// whether a widget took it: first the capture phase, from the window down
/// to the widget with the focus, then the target's and the bubble phase,
/// from that widget up -- each widget's controllers in the order they were
/// added, a key controller by its `key-pressed`, a shortcut controller of
/// the widget's own scope by a shortcut of the key, whose action it
/// activates -- until one takes it. GTK makes no key event a test could
/// hand it, so the walk follows its documentation ("The event system"),
/// and leaves the key controllers of the target and bubble phases out:
/// GTK's own, an entry's among them, ask the event itself, which a test
/// has not. A widget's own keys are shortcuts, such as a list's Ctrl+A.
pub(crate) fn routed(
    window: &impl IsA<gtk::Window>,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
) -> bool {
    let window = window.as_ref();
    let target =
        gtk::prelude::GtkWindowExt::focus(window).unwrap_or_else(|| window.clone().upcast());
    let path: Vec<gtk::Widget> =
        std::iter::successors(Some(target.clone()), gtk::Widget::parent).collect();
    let handled = path.iter().rev().any(|widget| {
        takes(
            widget,
            key,
            modifiers,
            |phase| phase == gtk::PropagationPhase::Capture,
            true,
        )
    }) || path.iter().any(|widget| {
        takes(
            widget,
            key,
            modifiers,
            |phase| {
                phase == gtk::PropagationPhase::Bubble
                    || (phase == gtk::PropagationPhase::Target && *widget == target)
            },
            false,
        )
    });
    bus_drained();
    handled
}

/// Whether one of `widget`'s controllers of a phase `phase` admits takes
/// the key: a shortcut controller of the widget's own scope by a shortcut
/// of the key, and a key controller where `keyed`.
fn takes(
    widget: &gtk::Widget,
    key: gtk::gdk::Key,
    modifiers: gtk::gdk::ModifierType,
    phase: impl Fn(gtk::PropagationPhase) -> bool,
    keyed: bool,
) -> bool {
    let controllers = widget.observe_controllers();
    let wanted = gtk::KeyvalTrigger::new(key, modifiers);
    (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::EventController>()
        })
        .filter(|controller| phase(controller.propagation_phase()))
        .any(|controller| {
            if let Some(keys) = controller.downcast_ref::<gtk::EventControllerKey>() {
                return keyed
                    && keys.emit_by_name::<bool>("key-pressed", &[&key, &0_u32, &modifiers]);
            }
            let Some(shortcuts) = controller
                .downcast_ref::<gtk::ShortcutController>()
                .filter(|shortcuts| shortcuts.scope() == gtk::ShortcutScope::Local)
            else {
                return false;
            };
            (0..shortcuts.n_items())
                .filter_map(|position| shortcuts.item(position).and_downcast::<gtk::Shortcut>())
                .any(|shortcut| {
                    shortcut
                        .trigger()
                        .is_some_and(|trigger| trigger.equal(&wanted))
                        && shortcut.action().is_some_and(|action| {
                            action.activate(
                                gtk::ShortcutActionFlags::EXCLUSIVE,
                                widget,
                                shortcut.arguments().as_ref(),
                            )
                        })
                })
        })
}

/// Compares a widget's picture and accessibility tree with the goldens of
/// `topic`, and finds no control unnamed.
pub(crate) fn looks(widget: &(impl IsA<gtk::Widget> + IsA<gtk::Accessible>), topic: &str) {
    // The picture is the last frame drawn: a change since, such as a page
    // replaced, is drawn first.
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

/// Holds the window to the rulebook's smallest size (R23.7): given 360 by
/// 294 pixels, it is drawn no larger and nothing warns of content wider
/// than it, and its picture is the golden `<topic>/narrowest.png`.
pub(crate) fn narrowest(window: &Window, topic: &str) {
    assert_eq!(
        layout::fits(window, widths::MINIMUM_WIDTH, widths::MINIMUM_HEIGHT),
        Vec::<String>::new(),
        "{topic}"
    );
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// The dialog a widget's window shows, of a type.
pub(crate) fn dialog<T: IsA<adw::Dialog>>(window: &Window) -> T {
    window
        .visible_dialog()
        .and_downcast::<T>()
        .unwrap_or_else(|| panic!("no {} shown", T::static_type().name()))
}

/// A test, by its name and body.
pub(crate) const fn test(name: &'static str, body: fn()) -> Test {
    Test::new(name, body)
}

/// A directory of the target's own, removed when dropped.
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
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

/// Every widget of the type `T` under `root`, `root` included, in the
/// order of the tree.
pub(crate) fn of_type<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<T>().ok())
        .collect()
}

/// The widget under `root`, `root` included, its template names `id`.
pub(crate) fn part<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, id: &str) -> T {
    descendants(root.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some(id))
        .and_downcast::<T>()
        .unwrap_or_else(|| panic!("no {id} of the type {}", T::static_type().name()))
}

/// Answers the toast the window shows by its Undo.
pub(crate) fn undo(window: &Window) {
    let button = descendants(window.upcast_ref())
        .into_iter()
        .filter(|widget| widget.ancestor(adw::ToastOverlay::static_type()).is_some())
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some("_Undo"))
        .unwrap_or_else(|| panic!("no toast offers Undo"));
    button.emit_clicked();
    bus_drained();
}

/// Runs the main context until a toast of the window says `words`.
pub(crate) fn toasted(window: &Window, words: &str) {
    until_undrained(&format!("a toast saying {words:?}"), || {
        descendants(window.upcast_ref())
            .into_iter()
            .filter(|widget| widget.ancestor(adw::ToastOverlay::static_type()).is_some())
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains(words))
    });
}
