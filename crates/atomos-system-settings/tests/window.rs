// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings on a headless display: the window held to the rulebook's
//! interaction patterns (§23), every page as a person and a screen reader
//! meet it, each fed by its service played in the tests' process -- the
//! power service, the Network Manager and the settings daemon's Bluetooth
//! on Varlink sockets of the test's own, the time service by its
//! interface's own server, PipeWire's `PulseAudio` server as a daemon of the
//! test's own, localed and accountsservice on the run's own system bus,
//! where their names and no others may be owned, as on a machine -- the
//! changes a person makes asked of those services, the search, the keys,
//! the dialogs, the styles, the translations and the command line.
//!
//! The reference pictures and the accessibility trees are under
//! `tests/golden/<topic>/`; `ATOMOS_BLESS=1` writes them anew.

use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicI64, Ordering};

use adw::prelude::*;
use atomos_desktop_kit::program;
use atomos_desktop_testkit::harness::Harness;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_syscall_process::limit::{Resource, Rlimit, setrlimit};
use atomos_system_settings::application;
use atomos_system_settings::settings;
use atomos_system_settings::sources::Sources;
use atomos_system_settings::window::Window;
use atomos_system_settings_model::system::Release;
use atomos_testkit::bus::Configuration;
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_desktop_testkit::wait::{drained, until, until_telling};
pub(crate) use services::{Buses, Place, Service, TimeService, standing};

#[path = "window/application.rs"]
mod application_run;
#[path = "window/bluetooth.rs"]
mod bluetooth;
#[path = "window/daemon.rs"]
mod daemon;
#[path = "window/pages.rs"]
mod pages;
#[path = "window/provider.rs"]
mod provider;
#[path = "window/search.rs"]
mod search;
#[path = "window/services.rs"]
mod services;
#[path = "window/sound.rs"]
mod sound;
#[path = "window/sound_streams.rs"]
mod sound_streams;
#[path = "window/time.rs"]
mod time;
#[path = "window/users.rs"]
mod users;

/// The decode helper's name: this program, started under it, is the
/// helper.
const DECODE_HELPER: &str = "atomos-picture-loader";

/// A decode helper that crashes on every picture: this program, started
/// under it, aborts, as a decoder a picture broke would.
const CRASHING_HELPER: &str = "atomos-picture-crash";

/// A decode helper held at its start: this program, started under it,
/// says it started and waits at the gate before it decodes.
const GATED_HELPER: &str = "atomos-picture-gated";

fn main() -> ExitCode {
    match std::env::current_exe()
        .ok()
        .and_then(|path| path.file_name().map(std::ffi::OsStr::to_os_string))
    {
        Some(name) if name == DECODE_HELPER => decode_helper(),
        Some(name) if name == CRASHING_HELPER => crashing_helper(),
        Some(name) if name == GATED_HELPER => gated_helper(),
        _ => {}
    }
    let mut tests = Vec::new();
    tests.extend(pages::pages_tests());
    tests.extend(bluetooth::bluetooth_tests());
    tests.extend(sound::sound_tests());
    tests.extend(sound_streams::sound_streams_tests());
    tests.extend(time::time_tests());
    tests.extend(users::users_tests());
    tests.extend(search::search_tests());
    tests.extend(provider::provider_tests());
    tests.extend(application_run::application_tests());
    // The app's own data first, where its icons are found.
    Harness::new(tests)
        .language(|directory| {
            atomos_system_settings::application::PROGRAM.translate_from(directory);
        })
        .schemas(fixture("settings"))
        .data(concat!(env!("CARGO_MANIFEST_DIR"), "/data"))
        .system_bus(
            Configuration::system()
                .owning(services::LOCALE)
                .owning(services::ACCOUNTS),
        )
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The decode helper's `main`, as `atomos-picture-loader` runs it: its
/// descriptors taken, confined by its own layers and list, and its work
/// done until its channel ends.
fn decode_helper() -> ! {
    let mut given = atomos_picture_loader::given();
    atomos_picture_loader::confine();
    atomos_picture_loader::work(&mut given);
    std::process::exit(0);
}

/// A decode helper a picture broke: it ends by `SIGABRT`, as a decoder's
/// failed check ends a process, before it answers; without a dump of its
/// memory, which the machine would keep. Beside its program it leaves a
/// file of its own first ([`crashes`]), by which a test knows it ran.
fn crashing_helper() -> ! {
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    // A limit that could not be lowered leaves a dump; the abort is the same.
    let _ = setrlimit(Resource::Core, none);
    if let Some(folder) = beside() {
        let _ = std::fs::write(folder.join(format!("{CRASHED}{}", std::process::id())), b"");
    }
    std::process::abort()
}

/// A decode helper held at its start: beside its program it leaves a file
/// named for the length of the picture it was given and its process's ID
/// ([`gated_starts`]), then waits for a byte at the gate, a named pipe
/// beside it ([`gate`]), and decodes as the decode helper does -- so that
/// a test knows which picture a decode began on, and holds it in flight
/// for as long as it wants.
fn gated_helper() -> ! {
    if let Some(folder) = beside() {
        let length = std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map(std::fs::File::from)
            .and_then(|picture| picture.metadata())
            .map_or(0, |metadata| metadata.len());
        let _ = std::fs::write(
            folder.join(format!("{STARTED}{length}-{}", std::process::id())),
            b"",
        );
        let mut byte = [0];
        let _ =
            std::fs::File::open(folder.join(GATE)).and_then(|mut gate| gate.read_exact(&mut byte));
    }
    decode_helper()
}

/// The folder this program was started from: the test's folder of
/// helpers, when it is one of them.
fn beside() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
}

/// The name a crashing helper's file begins with, its process's ID after.
const CRASHED: &str = "crashed-";

/// The name a gated helper's file begins with, the length of its picture
/// and its process's ID after.
const STARTED: &str = "started-";

/// The gate the gated helpers wait at, beside them.
const GATE: &str = "gate";

/// The folder of a test's helpers, in its own directory.
const HELPERS: &str = "helpers";

/// The files of `directory`'s helpers that begin with `prefix`, without it.
fn left(directory: &Path, prefix: &str) -> Vec<String> {
    std::fs::read_dir(directory.join(HELPERS)).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .filter_map(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .strip_prefix(prefix)
                        .map(str::to_owned)
                })
                .collect()
        },
    )
}

/// How many times the crashing helper in `directory` has run: the files it
/// left beside its program.
pub(crate) fn crashes(directory: &Path) -> usize {
    left(directory, CRASHED).len()
}

/// The lengths of the pictures the gated helper in `directory` was
/// started on, one for each start, the shortest first.
pub(crate) fn gated_starts(directory: &Path) -> Vec<u64> {
    let mut lengths: Vec<u64> = left(directory, STARTED)
        .iter()
        .filter_map(|said| said.split_once('-'))
        .filter_map(|(length, _)| length.parse().ok())
        .collect();
    lengths.sort_unstable();
    lengths
}

/// Runs the main loop until `done`, woken by every file the helpers in
/// `directory` leave beside them. A gated helper's start is a process of
/// its own that dispatches nothing on the main context until its gate lets
/// it through, so a monitor of their folder tells the wait (the test kit's
/// `wait`).
pub(crate) fn helpers_until(directory: &Path, what: &str, done: impl FnMut() -> bool) {
    let monitor = gio::File::for_path(directory.join(HELPERS))
        .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    monitor.connect_changed(|_, _, _, _| ());
    until(what, done);
    monitor.cancel();
}

/// The gate the gated helpers in `directory` wait at, made as a named pipe
/// and held open for reading and writing -- which opens at once, as no
/// other end is waited for -- so that a helper's open never waits and its
/// read waits for a byte [`let_through`] writes.
pub(crate) fn gate(directory: &Path) -> std::fs::File {
    let path = directory.join(HELPERS).join(GATE);
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &path,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// One gated helper let through `gate`.
pub(crate) fn let_through(gate: &mut std::fs::File) {
    gate.write_all(b"!")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// This program linked under `name` into the folder of helpers in
/// `directory`, a test's own: the decode helper the test's windows start,
/// the one that crashes, or the one held at its start -- removed with the
/// test's directory, so that no link keeps a test binary a build replaced.
pub(crate) fn helper_in(directory: &Path, name: &str) -> PathBuf {
    let path = directory.join(HELPERS).join(name);
    if !path.exists() {
        let program = std::env::current_exe().unwrap_or_else(|error| panic!("{}", said(&error)));
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        // A hard link, never a copy: a copy written by this process could
        // be held open for writing by a fork on another thread when it is
        // started (§5d rule 36). A test's directory is under the target
        // directory, one file system with the program.
        std::fs::hard_link(&program, &path).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    path
}

/// The decode helper that crashes, in `directory`.
pub(crate) fn crashing_helper_in(directory: &Path) -> PathBuf {
    helper_in(directory, CRASHING_HELPER)
}

/// The decode helper held at its start, in `directory`.
pub(crate) fn gated_helper_in(directory: &Path) -> PathBuf {
    helper_in(directory, GATED_HELPER)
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
    /// The Settings: one per process, as `GApplication` exports one object
    /// per identifier on the bus.
    static APPLICATION: adw::Application = application::application(Sources::machine());
}

/// The Settings, registered: its startup has run.
pub(crate) fn registered() -> adw::Application {
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The settings, reset to their defaults.
pub(crate) fn fresh_settings() -> gio::Settings {
    reset(gio::Settings::new(settings::SCHEMA.word()))
}

/// The desktop's clock settings, reset to their defaults.
pub(crate) fn fresh_interface() -> gio::Settings {
    reset(gio::Settings::new(settings::DESKTOP_INTERFACE.word()))
}

/// `settings`, every key reset.
fn reset(settings: gio::Settings) -> gio::Settings {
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

/// A window of the Settings on `sources`, presented.
pub(crate) fn window_on(sources: Sources) -> Window {
    let application = registered();
    let settings = fresh_settings();
    // The settings a launch opens, which the kit keeps the window's size in
    // and hands an activation.
    program::set_settings(&application, &settings);
    let window = Window::new(&application, &settings, &fresh_interface(), sources);
    window.set_default_size(980, 640);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window
}

/// Sources no service answers on: sockets in `directory` nobody listens
/// on -- the time service's among them --, the run's system bus, the
/// fixture's list of layouts, and this program as the decode helper.
pub(crate) fn nowhere(directory: &Path) -> Sources {
    Sources {
        power: directory.join("power"),
        network: directory.join("network"),
        bluetooth: directory.join("bluetooth"),
        time: directory.join("time"),
        sound: directory.join("sound"),
        bus: gio::BusType::System,
        layouts: fixture("xkb").join("evdev.lst"),
        decode_helper: helper_in(directory, DECODE_HELPER),
        answer: Timeout::Answer.duration(),
        // Longer than any of a test's waits: the Sound page's streams,
        // which the test's daemon never starts, are given up only where a
        // test sets a bound of its own to see it.
        linked: Timeout::Start.duration(),
        clock,
        zone,
        release,
    }
}

/// The image version About states in the tests: one of their own, as the
/// machine's changes with every image.
pub(crate) const BUILD: &str = "20261221t0930z";

/// What the tests' machine says of itself.
fn release() -> Release {
    Release {
        name: Some(String::from("atomos")),
        version: Some(String::from(BUILD)),
    }
}

/// The tests' machine's time zone, whatever the machine running them has.
fn zone() -> String {
    String::from("Europe/Berlin")
}

/// The moment the tests' clock first says: 2026-12-21, 09:30:59 UTC, a
/// second before a minute begins.
pub(crate) const MOMENT: i64 = 1_797_845_459;

/// The time the tests' clock says, in seconds since 1970: [`MOMENT`]
/// until a test moves it.
pub(crate) static NOW: AtomicI64 = AtomicI64::new(MOMENT);

/// The tests' clock: [`NOW`], in UTC.
fn clock() -> Result<glib::DateTime, glib::BoolError> {
    glib::DateTime::from_unix_utc(NOW.load(Ordering::SeqCst))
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

/// The texts of the labels shown under `root`, in order.
pub(crate) fn texts(root: &impl IsA<gtk::Widget>) -> Vec<String> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter(gtk::prelude::WidgetExt::is_drawable)
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.text().to_string())
        .filter(|text| !text.is_empty())
        .collect()
}

/// Activates `action` on `widget`, as its key or button does.
pub(crate) fn act(widget: &impl IsA<gtk::Widget>, action: &str, target: Option<&glib::Variant>) {
    WidgetExt::activate_action(widget, action, target)
        .unwrap_or_else(|error| panic!("{action}: {}", said(&error)));
    drained();
}

/// The window's picture and tree compared with the goldens of `topic`, and
/// no control unnamed.
pub(crate) fn drawn_and_named(window: &Window, topic: &str) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "window.png"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    let tree = accessibility::tree(window);
    accessibility::compare(&tree, &golden(topic, "tree.txt"))
        .unwrap_or_else(|error| panic!("{topic}: {}", said(&error)));
    assert_eq!(
        accessibility::unnamed(window),
        Vec::<String>::new(),
        "{topic}"
    );
}
