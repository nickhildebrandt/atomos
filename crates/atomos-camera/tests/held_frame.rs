// SPDX-License-Identifier: GPL-3.0-or-later

//! A frame the Camera holds across a turn of the camera's ring keeps its
//! bytes (roadmap M22.347; measurement 0246, point 4). A raw camera's node
//! lends its buffers: `PipeWire` 1.4.2's V4L2 node takes each back the
//! cycle after it sent it and has the device write a later picture into
//! it, whoever holds it -- on the test laptop's camera 178,927 of a held
//! frame's 219,875 bytes changed (2026-12-29). So the Camera keeps a copy
//! made as the frame passes ([`atomos_camera::pipeline::Owned`]). No build
//! machine has a camera, so this is a measurement run by hand, on the test
//! laptop, in the person's session -- whose `PipeWire` serves the camera's
//! own node (V4L2 or libcamera's) -- with one command, its exit the
//! verdict:
//!
//! ```text
//! cargo test -p atomos-camera --test held_frame -- --ignored --nocapture
//! ```
//!
//! or the test's binary, built elsewhere, run there with `--ignored`. It
//! takes the camera `PipeWire` links a client to by default -- its stream
//! declared as the Camera declares its own
//! ([`atomos_camera::devices::declared`]), a camera's video capture, by
//! which the session manager finds it the person's default camera
//! (`WirePlumber` 0.5.8 answered a stream that declared nothing "target
//! not found", 2026-12-29) -- and holds its first frame both ways, as
//! lent and as the Camera keeps it, across 150 frames (`common/held.rs`,
//! which the window tests' twin on a node of `PipeWire`'s own that lends
//! as a camera's does shares). It holds where the Camera's frame kept its
//! bytes; what the lent frame suffered and the camera's ring are said
//! beside it. It is no measurement where no later frame
//! differed from the held one: a camera whose picture does not change --
//! covered, or dark -- would show no write into the held frame either.

#[path = "common/held.rs"]
mod held;

/// Verifies: M22.347. Technique: scenario. Oracle: specification -- a
/// frame kept is the frame as it came. Escape: ESC-18.
#[test]
#[ignore = "a measurement: run it with --ignored when a camera's own node serves the person's PipeWire, on the test laptop in the person's session"]
fn a_frame_held_across_a_turn_of_the_ring_keeps_its_bytes() {
    atomos_gstreamer::start();
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let camera = gstreamer::ElementFactory::make("pipewiresrc")
        .name("camera")
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_camera::devices::declared(&camera)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let seen = held::held(&camera);
    println!("{}", seen.said());
    assert!(
        seen.unlike > 0,
        "no frame differed from the held one: the camera's picture does not change -- uncover it, or light it -- and the measurement shows nothing"
    );
    assert_eq!(
        seen.kept_changed, 0,
        "the frame the Camera kept was written into while it was held"
    );
}
