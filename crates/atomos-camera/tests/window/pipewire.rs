// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera on `PipeWire` itself: a daemon of the test's own with a
//! camera node on it, the portal handing over a connection to that daemon,
//! and the session's device provider (`pipewiredeviceprovider`) and its
//! `pipewiresrc` in the tests' provider's place -- the descriptor, the
//! provider, the source, a picture and a video, as in a session.

use atomos_camera::devices::{Devices, SESSION};
use atomos_desktop_testkit::harness::Test;
use gstreamer::prelude::{Cast as _, ElementExtManual as _, GstObjectExt as _};

use super::capture::{Image, discovered, distance, photographed, sent, started};
use super::common::pipewire::{DESCRIPTION, Daemon};
use super::{
    Answers, TESTED, act, closed, files, fresh_settings, opened_with, places, portal, recorded_for,
    scratch, streaming, until,
};

/// The tests of this module.
pub(crate) fn pipewire_tests() -> Vec<Test> {
    vec![Test::new(
        "a_pipewire_camera_through_the_portal_s_remote_takes_pictures_and_videos",
        through_pipewire,
    )]
}

/// The session's provider with the tests' microphone: `PipeWire`'s cameras,
/// and a test tone for the sound.
const PIPEWIRE: Devices = Devices {
    microphone: TESTED.microphone,
    speaker: TESTED.speaker,
    ..SESSION
};

/// A camera node on a daemon of the test's own: listed through the
/// portal's remote under its description, streamed once linked, a picture
/// of the frame it sends and a VP9 video of it.
fn through_pipewire() {
    let daemon = Daemon::started().with_camera();
    // The portal's remote reaches this daemon for this test alone: the
    // guard gives the portal back before the daemon, and its socket, go.
    let _remote = portal::remote_at(&daemon.socket());
    // The session manager's part, played as the Camera starts its stream.
    let linking = daemon.linking();
    let root = scratch("pipewire-");
    let window = opened_with(
        places(root.path()),
        &[],
        Answers::Remote,
        PIPEWIRE,
        &fresh_settings(),
    );
    streaming(&window);
    linking
        .join()
        .unwrap_or_else(|_| panic!("the linking thread panicked"))
        .unwrap_or_else(|why| panic!("{why}"));
    // The camera is the one listed through the portal's remote.
    let names: Vec<String> = window
        .cameras()
        .into_iter()
        .map(|camera| camera.name)
        .collect();
    assert_eq!(names, [DESCRIPTION]);
    let taken = Image::read(&photographed(&window, &root.path().join("Pictures")));
    assert_eq!((taken.width, taken.height), (640, 480));
    let frame = sent(root.path());
    let unmirrored = distance(&taken, &frame, |x, y| (x, y));
    let mirrored = distance(&taken, &frame, |x, y| (639 - x, y));
    assert!(
        unmirrored * 4 < mirrored,
        "{unmirrored} against {mirrored} mirrored: the picture is the camera's frame"
    );
    started(&window);
    recorded_for(&window, 2);
    act(&window, "win.shutter", None);
    until("the video is finished", || {
        window.state() == atomos_camera_model::capture::State::Viewing
    });
    let written = files(&root.path().join("Videos"));
    assert_eq!(written.len(), 1, "{written:?}");
    let (container, codecs, _, length) = discovered(&written[0]);
    assert_eq!(container, "video/webm");
    assert_eq!(codecs, ["audio/x-opus", "video/x-vp9"]);
    assert!(length >= 1000, "{length} ms");
    let camera = window
        .pipeline()
        .unwrap_or_else(|| panic!("the camera shows"));
    // The camera's stream stops before the Camera's stream leaves it: the
    // test's camera is GStreamer's sink, which a stream leaving it under a
    // frame crashes ([`Daemon::stop_streaming`]).
    daemon.stop_streaming();
    closed(&window);
    // The camera stops on `GStreamer`'s thread (decision 0266), its source
    // still leaving the daemon after the window closed: the daemon goes
    // only once it left, as `pipewiresrc` does not outlive a daemon that
    // vanishes under its disconnection.
    let graph = camera
        .viewfinder()
        .parent()
        .and_then(|parent| parent.downcast::<gstreamer::Element>().ok())
        .unwrap_or_else(|| panic!("the viewfinder is in the camera's pipeline"));
    until("the camera's source left the daemon", || {
        graph.current_state() == gstreamer::State::Null
            && graph.pending_state() == gstreamer::State::VoidPending
    });
}
