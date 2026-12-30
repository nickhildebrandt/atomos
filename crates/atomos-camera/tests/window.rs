// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera on a headless display: the portal's answers and the pages
//! they lead to, the viewfinder of a camera the tests' provider lists,
//! pictures and videos taken from a live test pattern and a test tone,
//! cameras plugged in, out and switched, a camera on a `PipeWire` daemon of
//! the test's own reached through the portal's remote, a window closed
//! while it records,
//! the failures a person is told of, the keys, the command line, and the
//! window held to the rulebook's interaction patterns (§23).
//!
//! Pictures and videos go to a directory of the test's own. The reference
//! pictures and the accessibility trees are under `tests/golden/<topic>/`;
//! `ATOMOS_BLESS=1` writes them anew.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use adw::prelude::*;
use atomos_camera::application;
use atomos_camera::devices::Devices;
use atomos_camera::places::Places;
use atomos_camera::settings;
use atomos_camera::window::Window;
use atomos_camera_model::capture::State;
use atomos_camera_model::path::JPEG_DECODERS;
use atomos_desktop_testkit::harness::Harness;
use atomos_desktop_testkit::wait::ran_for;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_system_clock::SystemClock;

pub(crate) use atomos_desktop_testkit::wait::{drained, until};
pub(crate) use common::portal::{self, Answers};
pub(crate) use common::provider::{self, Plugged, Sends};

#[path = "window/access.rs"]
mod access;
#[path = "window/application.rs"]
mod application_run;
#[path = "window/capture.rs"]
mod capture;
mod common;
#[path = "window/devices.rs"]
mod devices;
#[path = "window/features.rs"]
mod features;
#[path = "window/path.rs"]
mod path;
#[path = "window/pipewire.rs"]
mod pipewire;
#[path = "window/rest.rs"]
mod rest;

fn main() -> ExitCode {
    // GStreamer first, before the harness starts GTK or GLib's loop, as the
    // program's own main starts it (atomos_gstreamer). It starts in both of
    // the harness's processes: in the one that holds the display, before
    // its first other thread, at the cost of one start.
    atomos_gstreamer::start();
    let mut tests = Vec::new();
    tests.extend(access::access_tests());
    tests.extend(capture::capture_tests());
    tests.extend(devices::devices_tests());
    tests.extend(path::path_tests());
    tests.extend(features::features_tests());
    tests.extend(features::encoder_tests());
    tests.extend(features::gallery_tests());
    tests.extend(pipewire::pipewire_tests());
    tests.extend(rest::rest_tests());
    tests.extend(application_run::application_tests());
    // The app's own data first, where its icons are found.
    Harness::new(tests)
        .language(|directory| atomos_camera::application::PROGRAM.translate_from(directory))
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
    /// The Camera: one per process, as `GApplication` exports one object per
    /// identifier on the bus.
    static APPLICATION: adw::Application = application::application(&clock());
}

/// The machine's clock, as the program makes it: in the zone the machine
/// is in, followed.
pub(crate) fn clock() -> SystemClock {
    application::clock(jiff::tz::TimeZone::system())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The Camera, registered: its startup has run. The session's fakes are
/// started first, which GTK looks for as the application starts up.
pub(crate) fn registered() -> adw::Application {
    let _ = atomos_desktop_testkit::session::Services::get()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    provider::registered();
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

/// A directory of the test's own under the target directory, removed
/// when it ends (CONTRIBUTING.md section 5d, rule 31).
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The places of a test under `root`.
pub(crate) fn places(root: &Path) -> Places {
    Places::new(root.join("Pictures"), root.join("Videos"))
}

/// The tests' devices: their providers, a live test tone for the
/// microphone, a sink that counts what the shutter sounds, and no converter
/// of the graphics processor's -- the machines that run the tests have
/// none, and whether `GStreamer`'s GL reaches one there is the machine's:
/// the processor's way, the same on every one. The graphics processor's
/// converters are the tests of their own (`window/path.rs`).
pub(crate) const TESTED: Devices = Devices {
    provider: provider::NAME,
    microphone: tone,
    microphones: provider::MICROPHONES,
    speaker: provider::speaker,
    jpeg_decoders: &JPEG_DECODERS,
    converters: &[],
};

/// A live test tone, for the microphone of any name: the name asked for
/// kept for the test to read ([`provider::asked`]).
pub(crate) fn tone(name: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    provider::ask(name);
    gstreamer::ElementFactory::make("audiotestsrc")
        .property("is-live", true)
        .property("volume", 0.1)
        .build()
}

/// A front camera.
pub(crate) const FRONT: Plugged = Plugged {
    location: Some("front"),
    ..Plugged::camera("libcamera_front", "Front Camera")
};

/// A back camera, mounted a quarter turn.
pub(crate) const BACK: Plugged = Plugged {
    location: Some("back"),
    rotation: Some("90"),
    ..Plugged::camera("libcamera_back", "Back Camera")
};

/// A USB camera, of no known location.
pub(crate) const USB: Plugged = Plugged::camera("v4l2_input.usb", "USB Camera");

/// A window of the Camera on `places`, with `cameras` plugged in and the
/// portal answering `answers`, presented and its camera asked for, from
/// the given `settings`.
pub(crate) fn opened_with(
    places: Places,
    cameras: &[Plugged],
    answers: Answers,
    devices: Devices,
    settings: &gio::Settings,
) -> Window {
    opened_by(places, cameras, answers, devices, settings, clock())
}

/// [`opened_with`], its captures named by `clock`.
pub(crate) fn opened_by(
    places: Places,
    cameras: &[Plugged],
    answers: Answers,
    devices: Devices,
    settings: &gio::Settings,
    clock: SystemClock,
) -> Window {
    let application = registered();
    provider::stopped();
    provider::plug(cameras);
    portal::answer(answers);
    let window = Window::new(&application, settings, places, devices, clock);
    // Not drawn until it settles: the page asking the portal spins.
    window.present();
    window.open();
    until("the portal answers", || window.state() != State::Asking);
    window
}

/// A window of the Camera on `places`, with `cameras` plugged in and no
/// portal on the session bus, presented and its camera asked for: on the
/// page of a bus without the portal once the bus said so.
pub(crate) fn opened_unserved(places: Places, cameras: &[Plugged]) -> Window {
    let application = registered();
    provider::stopped();
    provider::plug(cameras);
    portal::withdrawn();
    let window = Window::new(&application, &fresh_settings(), places, TESTED, clock());
    window.present();
    window.open();
    until("the bus says it has no portal", || {
        window.state() == State::Unserved
    });
    window
}

/// A window with `cameras` and the portal granting them, its camera shown.
pub(crate) fn opened(places: Places, cameras: &[Plugged]) -> Window {
    let window = opened_with(places, cameras, Answers::Granted, TESTED, &fresh_settings());
    if !cameras.is_empty() {
        streaming(&window);
    }
    window
}

/// Runs the main context until the window's camera streams.
pub(crate) fn streaming(window: &Window) {
    until(
        &format!("the camera streams (from {:?})", window.state()),
        || window.state() == State::Viewing,
    );
}

/// Runs the main context until the video `window` records holds
/// `seconds` seconds of the camera's frames: what a person filming that
/// long gets, whatever the machine's load (a wait of the clock's seconds
/// found no frame recorded on a loaded machine, 2026-12-23).
pub(crate) fn recorded_for(window: &Window, seconds: u64) {
    until(&format!("{seconds} s of video recorded"), || {
        window
            .pipeline()
            .and_then(|pipeline| pipeline.recorded())
            .is_some_and(|length| length >= gstreamer::ClockTime::from_seconds(seconds))
    });
}

/// Runs the main context for `seconds` seconds, as a recording runs.
pub(crate) fn running(seconds: u64) {
    ran_for(Duration::from_secs(seconds));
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

/// A part of a widget's template, by its identifier.
pub(crate) fn part<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, identifier: &str) -> T {
    descendants(root.upcast_ref())
        .into_iter()
        .find(|widget| widget.buildable_id().as_deref() == Some(identifier))
        .and_then(|widget| widget.downcast::<T>().ok())
        .unwrap_or_else(|| panic!("no {identifier}"))
}

/// The turn the viewfinder's paintable draws its frames in, as the
/// program names it ([`atomos_camera::pipeline::drawn`]): its value's nick,
/// compared without dashes as the program compares it.
pub(crate) fn turn(viewfinder: &gtk::Picture) -> String {
    let paintable = viewfinder
        .paintable()
        .unwrap_or_else(|| panic!("the viewfinder shows no paintable"));
    let value = paintable.property_value("orientation");
    let (_, turn) = glib::EnumValue::from_value(&value)
        .unwrap_or_else(|| panic!("the paintable's orientation is no enumeration"));
    turn.nick().replace('-', "")
}

/// The turn the program asks of the paintable for `orientation`, spelled
/// as [`turn`] reads it.
pub(crate) fn asked_turn(orientation: atomos_camera_model::orientation::Orientation) -> String {
    atomos_camera::pipeline::drawn(orientation).replace('-', "")
}

/// Runs the main context until a toast of the window says `words`.
pub(crate) fn toasted(window: &Window, words: &str) {
    until(&format!("a toast saying {words:?}"), || {
        descendants(window.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains(words))
    });
}

/// Activates `action` on `widget`, as its key or button does.
pub(crate) fn act(widget: &impl IsA<gtk::Widget>, action: &str, target: Option<&glib::Variant>) {
    WidgetExt::activate_action(widget, action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// The files in `directory`, by name.
pub(crate) fn files(directory: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

/// The window's picture and tree compared with the goldens of `topic`, and
/// no control unnamed.
pub(crate) fn drawn_and_named(window: &Window, topic: &str) {
    pictured(window, topic);
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic}"
    );
}

/// The window's picture and tree compared with the goldens of `topic`.
pub(crate) fn pictured(window: &Window, topic: &str) {
    // Drawn at once: a live viewfinder's next frame is drawn while the main
    // context runs, and a window waiting for it draws nothing of its own.
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
}

/// Where `widget` is drawn in `window`, in the window's units: its border
/// box, without its margins.
pub(crate) fn bounds(widget: &impl IsA<gtk::Widget>, window: &Window) -> gtk::graphene::Rect {
    widget.compute_bounds(window).unwrap_or_else(|| {
        panic!(
            "{} {:?} is not drawn in the window",
            widget.type_().name(),
            widget.as_ref().buildable_id()
        )
    })
}

/// What a press at the middle of `widget` reaches in `window`: the part
/// drawn uppermost there, which takes presses.
pub(crate) fn pressed_at(widget: &impl IsA<gtk::Widget>, window: &Window) -> gtk::Widget {
    let place = bounds(widget, window);
    window
        .pick(
            f64::from(place.x() + place.width() / 2.0),
            f64::from(place.y() + place.height() / 2.0),
            gtk::PickFlags::DEFAULT,
        )
        .unwrap_or_else(|| {
            panic!(
                "a press at the middle of {} reaches nothing",
                widget.type_().name()
            )
        })
}

/// Whether a press at the middle of `widget` reaches it, or a part of it:
/// nothing the window draws over it takes the press.
pub(crate) fn reached(widget: &impl IsA<gtk::Widget>, window: &Window) -> bool {
    let pressed = pressed_at(widget, window);
    pressed.is_ancestor(widget) || pressed == *widget.as_ref()
}

/// Closes `window` and runs the main context until it is gone.
pub(crate) fn closed(window: &Window) {
    window.close();
    until("the window closes", || !window.is_visible());
    window.destroy();
    drained();
}
