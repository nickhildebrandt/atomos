// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder on a headless display: its pages as a person and a
//! screen reader meet them, a recording made from a live test tone, paused,
//! resumed, kept, named and cancelled, the rows played, sought, renamed,
//! exported and deleted and undeleted, the search, the keys, the dialogs,
//! the preferences with the microphones, the level and the folder, the
//! styles, the translations and the command line; and the
//! window held to the rulebook's interaction patterns (§23).
//!
//! Recordings are made for a test by `GStreamer` from a test tone, of a
//! known length and age, in a directory of the test's own. The reference
//! pictures and the accessibility trees are under `tests/golden/<topic>/`;
//! `ATOMOS_BLESS=1` writes them anew.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_kit::empty_state::{EmptyState, Kind};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::session::Services;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_sound_recorder::application;
use atomos_sound_recorder::places::Places;
use atomos_sound_recorder::recording::Recording;
use atomos_sound_recorder::row::Row;
use atomos_sound_recorder::settings;
use atomos_sound_recorder::window::Window;
use atomos_syscall_process::replacement::{self, Existing, Name};
use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_desktop_testkit::wait::{drained, until};
pub(crate) use common::elements::{
    TONE, asked, kept_tone, missing, no_source, posted, silence, tone, unreadable,
};
pub(crate) use common::files::chmod;
pub(crate) use common::provider::{self, Plugged};

#[path = "window/application.rs"]
mod application_run;
mod common;
#[path = "window/failures.rs"]
mod failures;
#[path = "window/interaction.rs"]
mod interaction;
#[path = "window/preferences.rs"]
mod preferences_dialog;
#[path = "window/recording.rs"]
mod recording;
#[path = "window/rows.rs"]
mod rows;
#[path = "window/search.rs"]
mod search;
#[path = "window/sound_server.rs"]
mod sound_server;

fn main() -> ExitCode {
    // GStreamer first, before the harness starts GTK or GLib's loop, as the
    // program's own main starts it (atomos_gstreamer). It starts in both of
    // the harness's processes: in the one that holds the display, before
    // its first other thread, at the cost of one start.
    atomos_gstreamer::start();
    let mut tests = vec![
        Test::new("the_empty_page_is_drawn_and_named", empty_page),
        Test::new("the_list_is_drawn_and_named", list_page),
        Test::new("an_opened_row_is_drawn_and_named", opened_row),
        Test::new("a_narrow_window_folds_a_row_s_options", narrow),
        Test::new("the_keyboard_reaches_every_control", keyboard_walk),
        Test::new("the_list_follows_its_directory", monitored),
        Test::new("a_waveform_is_read_once_and_kept", waveform_cache),
    ];
    tests.extend(recording::recording_tests());
    tests.extend(rows::rows_tests());
    tests.extend(application_run::application_tests());
    tests.extend(failures::failures_tests());
    tests.extend(interaction::interaction_tests());
    tests.extend(preferences_dialog::preferences_tests());
    tests.extend(search::search_tests());
    tests.extend(sound_server::sound_server_tests());
    // The app's own data first, where its icons are found.
    Harness::new(tests)
        .language(|directory| atomos_sound_recorder::application::PROGRAM.translate_from(directory))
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
    /// The Sound Recorder: one per process, as `GApplication` exports one
    /// object per identifier on the bus.
    static APPLICATION: adw::Application = application::application();
}

/// The Sound Recorder, registered: its startup has run.
pub(crate) fn registered() -> adw::Application {
    // GStreamer started first in this target's main.
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", said(&error)));
    provider::registered();
    // the session manager's and the notification server's fakes, before GTK looks for the
    // session manager as the application starts up.
    let _ = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let application = APPLICATION.with(Clone::clone);
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    application
}

/// The settings, reset to their defaults.
pub(crate) fn fresh_settings() -> gio::Settings {
    let settings = gio::Settings::new(settings::SCHEMA);
    if let Some(schema) = settings.settings_schema() {
        for key in schema.list_keys() {
            settings.reset(&key);
        }
    }
    settings
}

/// A directory of the test's own in the person's home -- the harness's --
/// removed when it ends. Not under the target directory: a recording the
/// window deletes goes to the person's trash, which GIO takes from the
/// home only for a file on the home's file system, and for one elsewhere
/// from its mount, or none, as the place of the checkout decides
/// (CONTRIBUTING.md section 5d, rule 31).
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(glib::home_dir())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The places of a test: its recordings and its caches under `root`.
pub(crate) fn places(root: &Path) -> Places {
    Places::new(root.join("data"), root.join("cache"))
}

/// The file of the recording `name` that [`made`] makes in `places`.
pub(crate) fn file(places: &Places, name: &str) -> PathBuf {
    places.recordings().join(format!("{name}.ogg"))
}

/// A day.
pub(crate) const DAY: Duration = Duration::from_hours(24);

/// Makes a recording of the test tone named `name` in `places`, `tenths`
/// tenths of a second long and last modified `age` before today's noon:
/// Ogg Vorbis, mono, as `GStreamer` encodes it, with its extension, as the
/// recorder names its files.
pub(crate) fn made(places: &Places, name: &str, tenths: u32, age: Duration) -> PathBuf {
    use gstreamer::prelude::{ElementExt, GstBinExt};
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir_all(places.recordings()).unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = file(places, name);
    let pipeline = gstreamer::parse::launch(&format!(
        "audiotestsrc num-buffers={tenths} samplesperbuffer=4410 volume=0.5 \
         ! audio/x-raw,rate=44100,channels=1 ! audioconvert ! vorbisenc ! oggmux \
         ! filesink name=sink"
    ))
    .unwrap_or_else(|error| panic!("{}", said(&error)))
    .downcast::<gstreamer::Bin>()
    .unwrap_or_else(|_| panic!("no bin"));
    pipeline
        .by_name("sink")
        .unwrap_or_else(|| panic!("no sink"))
        .set_property("location", &path);
    ElementExt::set_state(&pipeline, gstreamer::State::Playing)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let bus = pipeline.bus().unwrap_or_else(|| panic!("no bus"));
    let message = bus
        .timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(Timeout::Answer.duration().as_secs()),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
        .unwrap_or_else(|| panic!("{name} was not made in time"));
    assert_eq!(
        message.type_(),
        gstreamer::MessageType::Eos,
        "{name}: {message:?}"
    );
    ElementExt::set_state(&pipeline, gstreamer::State::Null)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    aged(&path, age);
    path
}

/// Sets `path`'s modification time to `age` before today's noon, so that
/// its calendar day is the same at any time of the day the test runs.
pub(crate) fn aged(path: &Path, age: Duration) {
    let now = glib::DateTime::now_local().unwrap_or_else(|error| panic!("{}", said(&error)));
    let noon = glib::DateTime::from_local(now.year(), now.month(), now.day_of_month(), 12, 0, 0.0)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let noon = u64::try_from(noon.to_unix()).unwrap_or_else(|error| panic!("{}", said(&error)));
    gio::File::for_path(path)
        .set_attribute_uint64(
            "time::modified",
            noon.saturating_sub(age.as_secs()),
            gio::FileQueryInfoFlags::NOFOLLOW_SYMLINKS,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The three recordings of the list's pictures, newest first.
pub(crate) fn three(places: &Places) {
    made(places, "Interview", 25, DAY * 3);
    made(places, "Lecture", 40, DAY * 40);
    made(places, "Recording 1", 10, DAY * 400);
}

/// The microphone a window of [`window`] finds: the default, as a machine
/// with a sound card has one.
pub(crate) const MICROPHONE: Plugged = Plugged {
    default: true,
    ..Plugged::microphone("alsa_input.test-microphone", "Test Microphone", "1")
};

/// A window of the Sound Recorder on `places`, presented, its list read and
/// every duration discovered, with [`MICROPHONE`] plugged in.
pub(crate) fn window(places: &Places) -> Window {
    window_with(places, &[MICROPHONE])
}

/// [`window`], with `microphones` plugged in instead: each test's own,
/// whatever the test before it left plugged in.
pub(crate) fn window_with(places: &Places, microphones: &[Plugged]) -> Window {
    provider::plug(microphones);
    let application = registered();
    let window = Window::new(&application, &fresh_settings(), places, TONE);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.load();
    let expected = std::fs::read_dir(places.recordings()).map_or(0, Iterator::count);
    until("the list is read", || {
        let recordings = window.recordings().recordings();
        recordings.len() == expected && recordings.iter().all(|recording| recording.duration() > 0)
    });
    window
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

/// Runs the main context until a toast of the window says `words`.
pub(crate) fn toasted(window: &Window, words: &str) {
    let overlay = window.toasts();
    until(&format!("a toast saying {words:?}"), || {
        descendants(overlay.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.label().contains(words))
    });
}

/// The row of the recording named `name`.
pub(crate) fn row(window: &Window, name: &str) -> Row {
    window
        .rows()
        .into_iter()
        .find(|row| row.recording().name() == name)
        .unwrap_or_else(|| panic!("no row {name}"))
}

/// The names of the listed recordings, in order.
pub(crate) fn names(window: &Window) -> Vec<String> {
    window
        .recordings()
        .recordings()
        .iter()
        .map(Recording::name)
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

/// Without recordings, the empty page: the kit's empty state in the
/// owner's pattern (R23.6, decision 0267) -- the app's icon, "No
/// Recordings" and the button that records, as the header's Record does --,
/// its picture and tree.
fn empty_page() {
    let root = scratch("empty-");
    let window = window(&places(root.path()));
    assert_eq!(window.page(), "empty");
    let empty = part::<EmptyState>(&window, "empty_page");
    assert_eq!(
        (
            empty.kind(),
            empty.icon_name(),
            empty.title(),
            empty.label(),
            empty.action_name()
        ),
        (
            Kind::Empty,
            "de.ts13.atomos.SoundRecorder-symbolic".to_owned(),
            "No Recordings".to_owned(),
            "Record".to_owned(),
            Some("recorder.start".to_owned())
        )
    );
    assert!(window.header_shown());
    drawn_and_named(&window, "empty");
    window.destroy();
}

/// Three recordings, newest first, with their ages and durations.
fn list_page() {
    let root = scratch("list-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    assert_eq!(window.page(), "recordings");
    assert_eq!(names(&window), ["Interview", "Lecture", "Recording 1"]);
    let durations: Vec<u64> = window
        .recordings()
        .recordings()
        .iter()
        .map(|recording| recording.duration() / 100_000_000)
        .collect();
    assert_eq!(durations, [25, 40, 10], "tenths of a second");
    drawn_and_named(&window, "list");
    window.destroy();
}

/// A row opened by activation reads its waveform and shows its controls;
/// another opened closes it; activated again it closes.
fn opened_row() {
    let root = scratch("opened-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    let interview = row(&window, "Interview");
    interview.activate();
    drained();
    assert!(interview.expanded());
    until("the waveform is read", || {
        !interview.recording().peaks().is_empty()
    });
    let peaks = interview.recording().peaks().len();
    assert!(
        (25..=26).contains(&peaks),
        "a peak a tenth of a second: {peaks}"
    );
    drawn_and_named(&window, "opened");
    let lecture = row(&window, "Lecture");
    lecture.activate();
    drained();
    assert!(lecture.expanded());
    assert!(!interview.expanded(), "one row is open at a time");
    lecture.activate();
    drained();
    assert!(!lecture.expanded());
    window.destroy();
}

/// At the compact width a row's options are a menu.
fn narrow() {
    let root = scratch("narrow-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    window.set_default_size(360, 600);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the breakpoint applies", || window.narrow());
    let interview = row(&window, "Interview");
    assert!(interview.narrow());
    interview.activate();
    until("the waveform is read", || {
        !interview.recording().peaks().is_empty()
    });
    drawn_and_named(&window, "narrow");
    window.destroy();
}

/// Whether a widget is a control a person acts on, shown and enabled.
fn is_control(widget: &gtk::Widget) -> bool {
    (accessibility::CONTROLS.contains(&widget.accessible_role())
        || widget.accessible_role() == gtk::AccessibleRole::Slider)
        && widget.is_visible()
        && widget.is_sensitive()
        && widget.is_child_visible()
        && widget.is_focusable()
        && widget.can_focus()
}

/// The controls under a widget, shown and enabled.
fn controls(root: &gtk::Widget, found: &mut Vec<gtk::Widget>) {
    if !root.is_visible() || !root.is_child_visible() {
        return;
    }
    if is_control(root) && root.is_mapped() {
        found.push(root.clone());
    }
    let mut child = root.first_child();
    while let Some(widget) = child {
        controls(&widget, found);
        child = widget.next_sibling();
    }
}

/// Tab from the window around once, a row open: every control is reached,
/// the waveform among them.
fn keyboard_walk() {
    let root = scratch("walk-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    let interview = row(&window, "Interview");
    interview.activate();
    until("the waveform is read", || {
        !interview.recording().peaks().is_empty()
    });
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut wanted = Vec::new();
    controls(window.upcast_ref(), &mut wanted);
    let mut reached: Vec<gtk::Widget> = Vec::new();
    let mut rows: Vec<gtk::Widget> = Vec::new();
    for _ in 0..500 {
        // A row's own focus handling asks whether the row has the focus,
        // which a window the headless compositor never activates does not
        // say, and so takes the focus back each time: from a row, Tab goes
        // into its child, as in an active window.
        let into_row = GtkWindowExt::focus(&window)
            .and_downcast::<gtk::ListBoxRow>()
            .and_then(|row| row.child())
            .is_some_and(|child| child.child_focus(gtk::DirectionType::TabForward));
        if !into_row && !window.child_focus(gtk::DirectionType::TabForward) {
            GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
            continue;
        }
        drained();
        let Some(focused) = GtkWindowExt::focus(&window) else {
            continue;
        };
        // Tab out of a row goes to the next row, not out of the list, in
        // such a window: a row met again starts the walk over at the top.
        if focused.is::<gtk::ListBoxRow>() {
            if rows.contains(&focused) {
                GtkWindowExt::set_focus(&window, None::<&gtk::Widget>);
                rows.clear();
                continue;
            }
            rows.push(focused.clone());
        }
        let control = std::iter::successors(Some(focused), gtk::Widget::parent)
            .find(|widget| wanted.contains(widget));
        if let Some(control) = control.filter(|control| !reached.contains(control)) {
            reached.push(control);
        }
        if reached.len() == wanted.len() {
            break;
        }
    }
    let missed: Vec<String> = wanted
        .iter()
        .filter(|widget| !reached.contains(widget))
        .map(|widget| format!("{} {:?}", widget.type_().name(), widget.buildable_id()))
        .collect();
    assert!(missed.is_empty(), "not reached by Tab: {missed:?}");
    assert!(
        wanted
            .iter()
            .any(|widget| widget.accessible_role() == gtk::AccessibleRole::Slider),
        "the waveform is a control"
    );
    window.destroy();
}

/// A recording moved into the directory is listed in its place, one moved
/// out is not; the list's close stops it.
fn monitored() {
    let root = scratch("monitored-");
    let places = places(root.path());
    three(&places);
    let elsewhere = scratch("elsewhere-");
    let outside = crate::places(elsewhere.path());
    let moved = made(&outside, "Moved In", 10, DAY * 20);
    let window = window(&places);
    replacement::moved(
        Name::path(&moved),
        Name::path(&file(&places, "Moved In")),
        Existing::Refused,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the moved recording is listed", || {
        names(&window).len() == 4
    });
    assert_eq!(
        names(&window),
        ["Interview", "Moved In", "Lecture", "Recording 1"]
    );
    replacement::moved(
        Name::path(&file(&places, "Lecture")),
        Name::path(&elsewhere.path().join("Lecture.ogg")),
        Existing::Refused,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the moved-out recording is gone", || {
        names(&window).len() == 3
    });
    assert_eq!(names(&window), ["Interview", "Moved In", "Recording 1"]);
    std::fs::remove_file(file(&places, "Interview"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the deleted recording is gone", || {
        names(&window).len() == 2
    });
    assert_eq!(names(&window), ["Moved In", "Recording 1"]);
    window.destroy();
}

/// A waveform decoded once is kept in its cache and read from it by the
/// next window; a cache of another file is decoded again.
fn waveform_cache() {
    let root = scratch("cache-");
    let places = places(root.path());
    made(&places, "Kept", 15, DAY * 2);
    let first = window(&places);
    let kept = row(&first, "Kept");
    kept.activate();
    until("the waveform is decoded", || {
        !kept.recording().peaks().is_empty()
    });
    let decoded = kept.recording().peaks();
    first.destroy();
    let cache = places.cache_of("Kept.ogg");
    until("the cache is written", || cache.exists());
    let second = window(&places);
    let again = row(&second, "Kept");
    again.activate();
    until("the waveform is read", || {
        !again.recording().peaks().is_empty()
    });
    let read = again.recording().peaks();
    assert_eq!(read.len(), decoded.len());
    for (read, decoded) in read.iter().zip(&decoded) {
        assert!(
            (read - decoded).abs() <= 1.0 / 255.0,
            "{read} {decoded}: a byte a peak"
        );
    }
    second.destroy();
    // The file changes: the cache is of another one, and is decoded anew.
    made(&places, "Kept", 5, DAY);
    let third = window(&places);
    let changed = row(&third, "Kept");
    changed.activate();
    until("the waveform is decoded again", || {
        !changed.recording().peaks().is_empty()
    });
    let peaks = changed.recording().peaks().len();
    assert!((5..=6).contains(&peaks), "{peaks}");
    third.destroy();
}
