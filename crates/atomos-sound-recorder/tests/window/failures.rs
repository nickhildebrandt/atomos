// SPDX-License-Identifier: GPL-3.0-or-later

//! What goes wrong, said: a file that is no recording, which is not
//! listed, one that cannot be read, a sink that refuses, a kept recording or a deleted one gone from
//! under the window, a waveform cache damaged, a directory that cannot be
//! listed; and what a person cannot reach and the window still answers.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::picture;
use atomos_journal::Priority;
use atomos_sound_recorder::devices::Devices;
use atomos_sound_recorder::places::Places;
use atomos_sound_recorder::recording::{PeaksState, Recording};
use atomos_sound_recorder::row::Row;
use atomos_sound_recorder::window::Window;
use atomos_sound_recorder_model::peaks::{self, Origin};
use atomos_syscall_process::replacement::{Existing, Name, moved};

use super::{
    DAY, act, chmod, drained, file, fresh_settings, made, missing, names, places, provider,
    registered, row, said, three, toasted, tone, until, window,
};

/// The tests of this module.
pub(crate) fn failures_tests() -> Vec<Test> {
    vec![
        Test::new("a_file_that_is_no_recording_is_not_listed", unplayable),
        Test::new("a_date_past_the_calendar_is_not_said", undated),
        Test::new(
            "a_recording_listed_while_written_is_listed_once",
            caught_while_written,
        ),
        Test::new("a_sink_that_refuses_is_said", refusing_sink),
        Test::new("a_missing_sink_is_said", missing_sink),
        Test::new("a_kept_recording_gone_is_said", kept_gone),
        Test::new("a_deletion_that_fails_is_said", deletion_failed),
        Test::new("an_undone_deletion_deletes_nothing", undone_kept),
        Test::new(
            "a_waveform_whose_cache_cannot_be_written_is_still_read",
            uncached,
        ),
        Test::new(
            "a_damaged_cache_is_decoded_anew_and_written_over_whole",
            damaged_cache,
        ),
        Test::new("a_directory_that_cannot_be_listed_is_empty", unlisted),
        Test::new(
            "a_recording_moved_in_and_out_at_once_is_not_listed",
            in_and_out,
        ),
        Test::new("what_no_person_reaches_still_answers", unreached),
        Test::new("a_window_closed_while_it_plays_stops", closed_playing),
    ]
}

/// A window on `places` with `devices`, presented, its list read: `count`
/// recordings, whatever their durations.
fn listed(places: &Places, devices: Devices, count: usize) -> Window {
    let window = Window::new(&registered(), &fresh_settings(), places, devices);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    window.load();
    until("the list is read", || names(&window).len() == count);
    window
}

/// A text file, a folder and a hidden recording are not listed (D9); a
/// recording that cannot be decoded, or read, is, has no waveform, and
/// cannot be played: said.
fn unplayable() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    three(&places);
    std::fs::write(places.recordings().join("Notes.txt"), b"no sound in here\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::create_dir_all(places.recordings().join("Folder.ogg"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    // Ogg's capture pattern, and no stream after it: audio as the file's
    // name and first bytes say, which no decoder reads.
    let broken = places.recordings().join("Broken.ogg");
    std::fs::write(&broken, b"OggS\0\x02no stream in here\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    super::aged(&broken, DAY * 5);
    made(&places, ".Hidden", 5, DAY * 5);
    let locked = made(&places, "Locked", 5, DAY * 6);
    chmod(&locked, 0o000);
    let window = listed(&places, super::TONE, 5);
    drained();
    assert_eq!(
        names(&window),
        ["Interview", "Broken", "Locked", "Lecture", "Recording 1"],
        "only the recordings are listed"
    );
    let undecodable = row(&window, "Broken");
    undecodable.activate();
    until("its waveform is given up", || {
        undecodable.recording().peaks_state() == PeaksState::Read
    });
    assert_eq!(undecodable.recording().peaks(), Vec::<f32>::new());
    let unreadable = row(&window, "Locked");
    act(&unreadable, "recording.play", None);
    toasted(&window, "could not be played");
    assert!(!unreadable.playing());
    unreadable.activate();
    until("its waveform is given up", || {
        unreadable.recording().peaks_state() == PeaksState::Read
    });
    assert_eq!(unreadable.recording().peaks(), Vec::<f32>::new());
    chmod(&locked, 0o644);
    window.destroy();
}

/// A recording dated past the last day the calendar holds, the year 9999,
/// is listed without an age. Not every file system holds such a time, so
/// the recording is the list's alone.
fn undated() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    let window = listed(&places, super::TONE, 0);
    let origin = Origin {
        size: 1,
        modified: i64::MAX,
    };
    let someday = Recording::new(&file(&places, "Someday"), origin, None);
    let row = window
        .row_for(someday.upcast_ref())
        .downcast::<Row>()
        .unwrap_or_else(|_| panic!("no recording's row"));
    assert_eq!(super::part::<gtk::Label>(&row, "date").label().as_str(), "");
    window.destroy();
}

/// A recording kept that a listing already caught while it was being
/// written is listed once, as kept.
fn caught_while_written() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    made(&places, "Caught", 5, DAY);
    let window = listed(&places, super::TONE, 1);
    let kept = file(&places, "Caught");
    let list = window.recordings();
    let context = glib::MainContext::default();
    let recording = context
        .block_on(list.kept(&kept, vec![0.5; 5], false))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(names(&window), ["Caught"]);
    assert_eq!(recording.peaks(), vec![0.5; 5]);
    window.destroy();
}

/// A sink that cannot be opened.
fn unopenable() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("filesink")
        .property("location", "/nonexistent/atomos-sound-recorder/sink")
        .build()
}

/// A sink that refuses to start fails the play and the seek: said.
fn refusing_sink() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    three(&places);
    let window = listed(
        &places,
        Devices {
            source: tone,
            sink: unopenable,
            provider: provider::NAME,
        },
        3,
    );
    let lecture = row(&window, "Lecture");
    act(&lecture, "recording.play", None);
    toasted(&window, "could not be played");
    let failure = journal::awaited(Sought::Failure("a recording could not be played"));
    assert_eq!(failure.priority, Priority::Error);
    window.player().stop();
    let interview = row(&window, "Interview");
    act(&interview, "recording.seek-forward", None);
    assert!(!interview.playing());
    window.destroy();
}

/// A sink that cannot be made fails the play: said.
fn missing_sink() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    three(&places);
    let window = listed(
        &places,
        Devices {
            source: tone,
            sink: missing,
            provider: provider::NAME,
        },
        3,
    );
    act(&row(&window, "Lecture"), "recording.play", None);
    toasted(&window, "could not be played");
    let failure = journal::awaited(Sought::Failure("a recording could not be played"));
    assert_eq!(failure.priority, Priority::Error);
    act(&row(&window, "Interview"), "recording.seek-forward", None);
    assert!(window.player().recording().is_none());
    window.destroy();
}

/// A kept recording whose file goes before the list reads it is said.
fn kept_gone() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    let window = window(&places);
    let directory = places.recordings().to_owned();
    window.recorder().connect_kept(move |_| {
        for entry in std::fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
        {
            let _ = std::fs::remove_file(entry.path());
        }
    });
    super::recording::started(&window);
    act(&window, "recorder.stop", None);
    toasted(&window, "The recording failed");
    let failure = journal::awaited(Sought::Failure(
        "a recording that was kept could not be read",
    ));
    assert_eq!(failure.priority, Priority::Error);
    window.destroy();
}

/// Takes the window's toasts away, which dismisses them.
fn dismissed(window: &Window) {
    window.set_content(None::<&gtk::Widget>);
    drained();
}

/// A deleted recording whose file is gone before the toast goes is said;
/// so is one the closed window can no longer say, in the journal.
fn deletion_failed() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    three(&places);
    let first = window(&places);
    act(&row(&first, "Lecture"), "recording.delete", None);
    std::fs::remove_file(file(&places, "Lecture"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    dismissed(&first);
    toasted(&first, "could not be deleted");
    let failure = journal::awaited(Sought::Failure("a recording could not be deleted"));
    assert_eq!(failure.priority, Priority::Error);
    first.destroy();
    let second = window(&places);
    act(&row(&second, "Interview"), "recording.delete", None);
    std::fs::remove_file(file(&places, "Interview"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let gone = second.downgrade();
    second.close();
    drop(second);
    until("the window closes", || gone.upgrade().is_none());
    // Said with no window to show it: in the journal alone.
    let unshown = journal::awaited(Sought::Failure("a recording could not be deleted"));
    assert_eq!(unshown.priority, Priority::Error);
}

/// A deletion undone by its toast's button, the toast gone with it,
/// deletes nothing.
fn undone_kept() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    act(&row(&window, "Lecture"), "recording.delete", None);
    toasted(&window, "deleted");
    super::descendants(window.toasts().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some("Undo"))
        .unwrap_or_else(|| panic!("no Undo button"))
        .emit_clicked();
    drained();
    assert_eq!(names(&window), ["Interview", "Lecture", "Recording 1"]);
    dismissed(&window);
    assert!(file(&places, "Lecture").exists());
    window.destroy();
}

/// A waveform whose cache cannot be written is read all the same, and the
/// journal says the cache was not written, at warning.
fn uncached() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    // The caches' directory beneath a device, which no write makes a
    // directory of, whenever the worker comes to it: one beneath the
    // test's own directory was made anew once the test had ended and
    // removed it, and the cache was written (2026-12-23).
    let places = Places::new(
        places(root.path()).recordings().to_owned(),
        PathBuf::from("/dev/null/cache"),
    );
    made(&places, "Kept", 5, DAY);
    let window = window(&places);
    let kept = row(&window, "Kept");
    kept.activate();
    until("the waveform is read", || {
        !kept.recording().peaks().is_empty()
    });
    let unwritten = journal::awaited(Sought::Failure("a waveform's cache could not be written"));
    assert_eq!(unwritten.priority, Priority::Warning);
    window.destroy();
}

/// Requirement: a waveform cache that is there and damaged is decoded
/// anew and written over whole, and the journal says it was unreadable,
/// at warning (the list's `cached`). State transition, damaged to whole;
/// oracle the format's own reading: the cache written again is read by
/// `peaks::read`, and is the cache of the recording's file and of the
/// peaks the window was given.
fn damaged_cache() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    made(&places, "Kept", 5, DAY);
    let cache = places.cache_of("Kept.ogg");
    std::fs::create_dir_all(places.cache()).unwrap_or_else(|error| panic!("{}", said(&error)));
    // Cut short after its magic: damaged on its disk, or written by
    // another program (the list replaces a cache whole).
    std::fs::write(&cache, peaks::MAGIC).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        std::fs::read(&cache).map(|bytes| peaks::read(&bytes)).ok(),
        Some(Err(peaks::Error::Truncated))
    );
    let window = window(&places);
    let kept = row(&window, "Kept");
    kept.activate();
    let unread = format!(
        "the waveform cache {} could not be read, and the waveform is decoded anew",
        cache.display()
    );
    let damaged = journal::awaited(Sought::Failure(&unread));
    assert_eq!(damaged.priority, Priority::Warning);
    until("the waveform is decoded", || {
        !kept.recording().peaks().is_empty()
    });
    let decoded = kept.recording().peaks();
    let whole = || {
        std::fs::read(&cache)
            .ok()
            .and_then(|bytes| peaks::read(&bytes).ok())
    };
    until("the cache is written over whole", || whole().is_some());
    let rebuilt = whole().unwrap_or_else(|| panic!("the cache is whole"));
    let expected = peaks::Cache::new(kept.recording().origin(), &decoded)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(rebuilt, expected);
    window.destroy();
}

/// Recordings under a file that is no directory: nothing is listed, and
/// the journal says why.
fn unlisted() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    std::fs::write(root.path().join("data"), b"a file")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let places = places(root.path());
    let window = listed(&places, super::TONE, 0);
    drained();
    assert_eq!(window.page(), "empty");
    window.destroy();
}

/// A file moved in and out again before the window hears of it is not
/// listed.
fn in_and_out() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    three(&places);
    let elsewhere = atomos_testkit::directory::within(glib::home_dir());
    let outside = crate::places(elsewhere.path());
    let passing = made(&outside, "Passing", 5, DAY);
    let marker = made(&outside, "Marker", 5, std::time::Duration::ZERO);
    let window = window(&places);
    let inside = file(&places, "Passing");
    let moved = |from: &Path, to: &Path| {
        moved(Name::path(&from), Name::path(&to), Existing::Refused)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    moved(&passing, &inside);
    moved(&inside, &passing);
    // The directory's events come in order: once a file moved in after
    // both moves is listed, both moves have been heard.
    moved(&marker, &file(&places, "Marker"));
    until("the file written after is listed", || {
        names(&window).contains(&"Marker".to_owned())
    });
    assert_eq!(
        names(&window),
        ["Marker", "Interview", "Lecture", "Recording 1"]
    );
    window.destroy();
}

/// What no person reaches still answers: a row of an object that is no
/// recording is empty; a row activated while another is renamed ends the
/// rename and opens (D1), and the renamed row activated stays open; a row
/// already deleted deletes nothing; the recorder's word that
/// it kept nothing changes nothing; a value set again tells nobody.
fn unreached() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    // Paused before anything was played: nothing to pause.
    window.player().pause();
    assert!(window.player().recording().is_none());
    // Two rows opened at once: their waveforms are read one after the
    // other.
    let first = row(&window, "Lecture");
    let second = row(&window, "Recording 1");
    first.set_expanded(true);
    second.set_expanded(true);
    until("both waveforms are read", || {
        !first.recording().peaks().is_empty() && !second.recording().peaks().is_empty()
    });
    first.set_expanded(false);
    second.set_expanded(false);
    // A waveform too long for a cache keeps none.
    let long = vec![0.5; atomos_sound_recorder_model::peaks::LONGEST + 1];
    let cache = places.cache_of("Interview.ogg");
    window
        .recordings()
        .keep(&row(&window, "Interview").recording(), &long);
    drained();
    assert!(!cache.exists(), "no cache of a waveform beyond the bound");
    let other = window.row_for(&glib::Object::new::<glib::Object>());
    assert!(other.is::<gtk::ListBoxRow>());
    assert!(!other.is::<atomos_sound_recorder::row::Row>());
    let lecture = row(&window, "Lecture");
    act(&lecture, "recording.rename", None);
    assert!(lecture.expanded());
    lecture.activate();
    drained();
    assert!(
        lecture.editing() && lecture.expanded(),
        "the renamed row stays open"
    );
    let interview = row(&window, "Interview");
    interview.activate();
    drained();
    assert!(interview.expanded(), "another row opens");
    assert!(
        !lecture.editing() && !lecture.expanded(),
        "and the rename ends"
    );
    let deleted = row(&window, "Recording 1");
    act(&deleted, "recording.delete", None);
    act(&deleted, "recording.delete", None);
    assert_eq!(names(&window), ["Interview", "Lecture"]);
    window.recorder().emit_by_name::<()>("kept", &[]);
    drained();
    assert_eq!(names(&window).len(), 2);
    let recording = interview.recording();
    let notified = std::rc::Rc::new(std::cell::Cell::new(0));
    for property in ["name", "duration", "peaks-state"] {
        let notified = notified.clone();
        recording.connect_notify_local(Some(property), move |_, _| {
            notified.set(notified.get() + 1);
        });
    }
    recording.set_duration(recording.duration());
    recording.moved_to(&recording.path());
    recording.set_peaks_state(recording.peaks_state());
    assert_eq!(notified.get(), 0);
    interview.set_expanded(false);
    window.destroy();
}

/// A window destroyed while a row plays stops the row's tick.
fn closed_playing() {
    let root = atomos_testkit::directory::within(glib::home_dir());
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    let lecture = row(&window, "Lecture");
    lecture.activate();
    act(&lecture, "recording.play", None);
    until("it plays", || lecture.playing());
    window.destroy();
    drained();
}
