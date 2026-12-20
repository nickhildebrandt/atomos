// SPDX-License-Identifier: GPL-3.0-or-later

//! Recording through the window: started, paused, resumed, stopped and
//! named, cancelled after asking, failed, and finished as the window
//! closes.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::{accessibility, picture};
use atomos_sound_recorder::devices::Devices;
use atomos_sound_recorder::recorder::Status;
use atomos_sound_recorder::recorder_page::RecorderPage;
use atomos_sound_recorder::window::Window;

use super::{
    act, fresh_settings, golden, missing, names, part, places, registered, said, scratch, settled,
    silence, toasted, until, window,
};

/// The tests of this module.
pub(crate) fn recording_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_recording_is_paused_resumed_kept_and_named",
            paused_kept_named,
        ),
        Test::new(
            "a_cancelled_recording_asks_and_resumes_or_is_deleted",
            cancelled,
        ),
        Test::new("a_failed_recording_is_said", failed),
        Test::new(
            "a_window_closed_while_recording_keeps_the_recording",
            closed_while_recording,
        ),
        Test::new("the_recorder_s_page_is_named", recorder_tree),
    ]
}

/// The recorder's actions the window enables now, in their order: as
/// their buttons show them, sensitive or not.
fn enabled(window: &Window) -> Vec<&'static str> {
    let buttons: Vec<gtk::Button> = super::descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .collect();
    ["start", "pause", "resume", "stop", "cancel"]
        .into_iter()
        .filter(|command| {
            let action = format!("recorder.{command}");
            let button = buttons
                .iter()
                .find(|button| button.action_name().as_deref() == Some(action.as_str()))
                .unwrap_or_else(|| panic!("no button of {action}"));
            button.is_sensitive()
        })
        .collect()
}

/// Starts a recording and waits for its first peaks.
pub(crate) fn started(window: &Window) -> RecorderPage {
    act(window, "recorder.start", None);
    until("the recording starts", || {
        window.recorder().status() == Status::Recording
    });
    let page = part::<RecorderPage>(window, "recorder_page");
    until("the waveform moves", || {
        !page.waveform().live_peaks().is_empty()
    });
    page
}

/// Waits until the recording the recorder kept is the list's first, with
/// the recorder's own peaks: a listing that read the directory while the
/// file was being written may have listed it before, as it was then.
pub(crate) fn kept(window: &Window) {
    until("the kept recording is listed", || {
        window
            .recordings()
            .recordings()
            .first()
            .is_some_and(|recording| !recording.peaks().is_empty())
    });
}

/// Waits until the recorder is idle again.
pub(crate) fn finished(window: &Window) {
    until("the recording is finished", || {
        window.recorder().status() == Status::Idle
    });
}

/// Ctrl+R starts; the header bar hides and the recorder's page shows; Space
/// pauses, and the clock blinks; resumed and stopped, the recording is the
/// list's first, its name being edited; typed and confirmed, the file is
/// renamed.
fn paused_kept_named() {
    let root = scratch("recorded-");
    let places = places(root.path());
    let window = window(&places);
    assert_eq!(enabled(&window), ["start"]);
    let page = started(&window);
    assert_eq!(window.page(), "recorder");
    assert!(!window.header_shown());
    assert_eq!(enabled(&window), ["pause", "stop", "cancel"]);
    act(&window, "recorder.pause", None);
    assert_eq!(window.recorder().status(), Status::Paused);
    let bin = part::<adw::Bin>(&page, "time_bin");
    assert!(bin.has_css_class("paused"));
    assert_eq!(enabled(&window), ["resume", "stop", "cancel"]);
    act(&window, "recorder.resume", None);
    assert_eq!(window.recorder().status(), Status::Recording);
    assert!(!bin.has_css_class("paused"));
    act(&window, "recorder.stop", None);
    finished(&window);
    kept(&window);
    assert_eq!(names(&window), ["Recording 1"]);
    assert_eq!(window.page(), "recordings");
    assert!(window.header_shown());
    let row = super::row(&window, "Recording 1");
    until("its name is edited", || row.editing());
    assert!(row.expanded(), "the row opens to name it");
    assert!(
        !row.recording().peaks().is_empty(),
        "the recorder's own peaks"
    );
    let entry = part::<gtk::Entry>(&row, "entry");
    entry.set_text("Meeting");
    entry.emit_activate();
    until("the recording is renamed", || !row.editing());
    assert_eq!(names(&window), ["Meeting"]);
    assert!(places.recordings().join("Meeting").exists());
    until("its cache follows", || places.cache_of("Meeting").exists());
    // The next recording takes the next free number.
    started(&window);
    act(&window, "recorder.stop", None);
    finished(&window);
    until("the second is listed", || names(&window).len() == 2);
    assert_eq!(names(&window)[0], "Recording 1");
    window.destroy();
}

/// The alert dialog shown over `window`.
fn alert(window: &Window) -> adw::AlertDialog {
    window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no alert dialog"))
}

/// Answers an alert dialog as a person does, by its button `label`.
pub(crate) fn respond(dialog: &adw::AlertDialog, label: &str) {
    super::descendants(dialog.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(label))
        .unwrap_or_else(|| panic!("no button {label}"))
        .emit_clicked();
    settled();
}

/// Delete pauses the recording and asks: Resume records on, Delete deletes
/// it, and the empty page shows again.
fn cancelled() {
    let root = scratch("cancelled-");
    let places = places(root.path());
    let window = window(&places);
    started(&window);
    act(&window, "recorder.cancel", None);
    assert_eq!(window.recorder().status(), Status::Paused);
    let dialog = alert(&window);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let tree = accessibility::tree(&dialog);
    accessibility::compare(&tree, &golden("cancel", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(accessibility::unnamed(&dialog), Vec::<String>::new());
    respond(&dialog, "Resume");
    assert_eq!(window.recorder().status(), Status::Recording);
    act(&window, "recorder.cancel", None);
    respond(&alert(&window), "Delete");
    finished(&window);
    // Deleted as the recorder goes idle, by GIO's own thread: waited for.
    until("the cancelled recording is deleted", || {
        std::fs::read_dir(places.recordings()).map_or(0, Iterator::count) == 0
    });
    // The list hears of the deletion from its directory's monitor, whose
    // event the main context is handed when GLib's own thread has read it:
    // waited for, never assumed come.
    until("the empty page shows again", || window.page() == "empty");
    window.destroy();
}

/// A recording that cannot start is said, and the recorder is idle.
fn failed() {
    let root = scratch("failed-");
    let places = places(root.path());
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        &places,
        Devices {
            source: missing,
            sink: silence,
        },
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "recorder.start", None);
    toasted(&window, "The recording failed");
    finished(&window);
    // Its file made and removed again: as a cancelled one's, heard of by
    // the list's monitor.
    until("the empty page shows again", || window.page() == "empty");
    window.destroy();
}

/// A window closed while it records stops the recording, keeps it, and
/// closes once it is finished.
fn closed_while_recording() {
    let root = scratch("closing-");
    let places = places(root.path());
    let window = window(&places);
    started(&window);
    window.close();
    // Refused as it is asked, the recording stopping: whether its end is
    // heard before the main context next idles is the pipeline's timing,
    // not the window's.
    assert!(window.is_visible(), "the window waits for the recording");
    assert_ne!(window.recorder().status(), Status::Idle);
    let gone = window.downgrade();
    drop(window);
    until("the window closes", || {
        gone.upgrade().is_none_or(|window| !window.is_visible())
    });
    let kept = std::fs::read_dir(places.recordings()).map_or(0, Iterator::count);
    assert_eq!(kept, 1, "the recording is kept");
}

/// The recorder's page as a screen reader meets it: its tree, without the
/// clock, which moves, and no control unnamed.
fn recorder_tree() {
    let root = scratch("tree-");
    let places = places(root.path());
    let window = window(&places);
    started(&window);
    act(&window, "recorder.pause", None);
    let page = part::<RecorderPage>(&window, "recorder_page");
    assert_eq!(accessibility::unnamed(&page), Vec::<String>::new());
    let time = part::<gtk::Label>(&page, "time");
    time.set_label("");
    let tree = accessibility::tree(&page);
    accessibility::compare(&tree, &golden("recorder", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "recorder.stop", None);
    finished(&window);
    window.destroy();
}
