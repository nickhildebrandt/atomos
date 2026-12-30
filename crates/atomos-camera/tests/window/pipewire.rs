// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera on `PipeWire` itself: a daemon of the test's own with a
//! camera node on it, the portal handing over a connection to that daemon,
//! and the session's device provider (`pipewiredeviceprovider`) and its
//! `pipewiresrc` in the tests' provider's place -- the descriptor, the
//! provider, the source, a picture and a video, as in a session.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use atomos_camera::devices::{Devices, SESSION};
use atomos_desktop_testkit::harness::Test;

use super::capture::{
    Image, discovered, distance, graph_of, photographed, sent, started, until_stopped,
};
use super::common::held;
use super::common::pipewire::{DESCRIPTION, Daemon, LENDING};
use super::{
    Answers, TESTED, act, closed, files, fresh_settings, opened_with, places, portal, recorded_for,
    scratch, streaming, until,
};

/// The tests of this module.
pub(crate) fn pipewire_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_pipewire_camera_through_the_portal_s_remote_takes_pictures_and_videos",
            through_pipewire,
        ),
        Test::new(
            "a_frame_kept_as_the_camera_keeps_one_keeps_its_bytes_on_a_node_that_lends_its_buffers",
            lent_and_kept,
        ),
    ]
}

/// Verifies: M22.347. Technique: fault-injection. Oracle: specification --
/// a picture is the frame as it was taken. Escape: ESC-18.
///
/// A camera's node lends its buffers: `PipeWire`'s own test pattern takes
/// each back at its next cycle and draws a later picture into it, whoever
/// holds it, as the V4L2 node of the test laptop's camera does (roadmap
/// M22.347). Its first frame held across 150 frames by reference is
/// written into -- the node lends as a camera's does --, and the same
/// frame kept as the Camera keeps one ([`atomos_camera::pipeline::Owned`])
/// keeps every byte: the twin, without a camera, of the laptop's
/// measurement (`tests/held_frame.rs`), through the same `pipewiresrc`,
/// declared as the Camera declares its own, and the same `PipeWire`. That
/// the Camera's pipeline keeps no lent frame but as such a copy is held by
/// a capture test (`capture.rs`,
/// `a_raw_camera_s_lent_frames_enter_no_queue_but_the_viewfinder_s`).
fn lent_and_kept() {
    let daemon = Daemon::lending();
    // The source connects through a copy of the descriptor it is given.
    let connection = UnixStream::connect(daemon.socket())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let camera = gstreamer::ElementFactory::make("pipewiresrc")
        .property("fd", connection.as_raw_fd())
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_camera::devices::declared(&camera)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The session manager's part, played as the stream starts.
    let linking = daemon.linking_from(LENDING);
    let seen = held::held(&camera);
    linking
        .join()
        .unwrap_or_else(|_| panic!("the linking thread panicked"))
        .unwrap_or_else(|why| panic!("{why}"));
    let said = seen.said();
    assert!(seen.unlike > 0, "the pattern changes: {said}");
    assert!(seen.lent_changed > 0, "the node lends its buffers: {said}");
    assert_eq!(seen.kept_changed, 0, "{said}");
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
    let (container, codecs, length) = discovered(&written[0]);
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
    // vanishes under its disconnection. Nothing of the stop is dispatched
    // on the main context once the window is gone, so the stop is heard
    // where it happens ([`until_stopped`]): a wait on the pipeline's state
    // alone was woken by its bound wherever the stop ended after the
    // window's last dispatch, and failed as late under load and under
    // coverage's instrumentation (2026-12-24 and 25).
    until_stopped(&graph_of(camera.viewfinder().clone()));
}
