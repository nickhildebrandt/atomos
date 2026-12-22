// SPDX-License-Identifier: GPL-3.0-or-later

//! The camera and the window's main thread (decision 0266): the window is
//! not held while a camera's source waits in its start, as `pipewiresrc`
//! waits for the session manager to link it; and the camera rests while
//! the window is suspended -- stopped, its countdown cancelled, a
//! recording kept until it ends -- and opens again as the window returns.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_camera::settings::keys;
use atomos_camera::window::Window;
use atomos_camera_model::capture::State;
use atomos_desktop_testkit::harness::Test;
use gstreamer::prelude::ElementExtManual as _;

use super::{
    Answers, FRONT, TESTED, act, closed, files, fresh_settings, opened, opened_with, places,
    provider, running, said, scratch, streaming, until,
};

/// The tests of this module.
pub(crate) fn rest_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_window_is_not_held_while_a_camera_s_source_waits_in_its_start",
            waiting_start,
        ),
        Test::new(
            "the_camera_rests_while_the_window_is_suspended_and_opens_again_on_its_return",
            suspended,
        ),
        Test::new(
            "a_countdown_is_cancelled_and_a_recording_kept_while_the_window_is_suspended",
            suspended_captures,
        ),
    ]
}

/// A camera's source waits in its start, on `GStreamer`'s thread: the
/// window's main loop turns meanwhile -- a timer of its own fires, and the
/// window says the camera is opening -- and the camera streams once the
/// source goes on. A start on the main thread would hold the loop until
/// the wait was over, [`provider::HOLD`], longer than the test looks.
fn waiting_start() {
    let root = scratch("waiting-");
    provider::hold_starts(true);
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        TESTED,
        &fresh_settings(),
    );
    until(
        "the camera's source waits in its start",
        provider::start_waits,
    );
    let ticks = Rc::new(Cell::new(0_u32));
    let ticking = glib::timeout_add_local(
        Duration::from_millis(10),
        glib::clone!(
            #[strong]
            ticks,
            move || {
                ticks.set(ticks.get() + 1);
                glib::ControlFlow::Continue
            }
        ),
    );
    running(1);
    ticking.remove();
    assert!(provider::start_waits(), "the source still waits");
    assert!(
        ticks.get() >= 10,
        "the main loop turned {} times",
        ticks.get()
    );
    assert_eq!(window.state(), State::Opening);
    provider::hold_starts(false);
    streaming(&window);
    assert!(!provider::start_waits());
    closed(&window);
}

/// Suspends `window` as the compositor would, or brings it back.
fn suspend(window: &Window, suspended: bool) {
    window.suspension_changed(suspended);
    super::settled();
}

/// Suspended, the window stops the camera -- its source stopped, the
/// screen no longer held -- and opens it again on its return; a camera
/// unplugged meanwhile is not opened again. The compositor's word is
/// followed: the window, not suspended, reads its own.
fn suspended() {
    let root = scratch("suspended-");
    let window = opened(places(root.path()), &[FRONT]);
    assert!(window.holds_the_screen());
    // The compositor says the window is not suspended.
    window.notify("suspended");
    assert!(!window.is_resting());
    assert_eq!(window.state(), State::Viewing);
    let source = provider::made_source();
    assert_eq!(source.current_state(), gstreamer::State::Playing);
    suspend(&window, true);
    assert!(window.is_resting());
    assert!(window.pipeline().is_none());
    assert_eq!(window.state(), State::Opening);
    assert!(!window.holds_the_screen());
    until("the camera's source stops", || {
        source.current_state() == gstreamer::State::Null
    });
    suspend(&window, false);
    assert!(!window.is_resting());
    streaming(&window);
    assert_eq!(window.current().as_deref(), Some(FRONT.name));
    assert!(window.holds_the_screen());
    // Unplugged while the window is suspended: nothing to open again.
    suspend(&window, true);
    provider::plug(&[]);
    until("the camera is gone", || window.state() == State::Absent);
    suspend(&window, false);
    assert!(!window.is_resting());
    assert_eq!(window.state(), State::Absent);
    assert!(window.pipeline().is_none());
    closed(&window);
}

/// A countdown is cancelled as the window is suspended, and takes nothing;
/// a recording goes on while it is, and the camera rests once it is
/// finished.
fn suspended_captures() {
    let root = scratch("suspended-captures-");
    let settings = fresh_settings();
    settings
        .set_string(keys::COUNTDOWN, "three-seconds")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = opened_with(
        places(root.path()),
        &[FRONT],
        Answers::Granted,
        TESTED,
        &settings,
    );
    streaming(&window);
    act(&window, "win.shutter", None);
    assert_eq!(window.state(), State::Counting);
    suspend(&window, true);
    assert!(window.is_resting());
    assert_eq!(window.state(), State::Opening);
    running(4);
    assert_eq!(
        files(&root.path().join("Pictures")),
        Vec::<std::path::PathBuf>::new()
    );
    suspend(&window, false);
    streaming(&window);
    // A recording is kept while the window is suspended.
    settings
        .set_string(keys::COUNTDOWN, "off")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.mode", Some(&"video".to_variant()));
    act(&window, "win.shutter", None);
    assert_eq!(window.state(), State::Recording);
    suspend(&window, true);
    assert!(!window.is_resting());
    assert_eq!(window.state(), State::Recording);
    assert_eq!(provider::source_state(), gstreamer::State::Playing);
    running(2);
    act(&window, "win.shutter", None);
    until("the video is finished and the camera rests", || {
        window.is_resting() && window.state() == State::Opening
    });
    assert_eq!(files(&root.path().join("Videos")).len(), 1);
    suspend(&window, false);
    streaming(&window);
    closed(&window);
}
