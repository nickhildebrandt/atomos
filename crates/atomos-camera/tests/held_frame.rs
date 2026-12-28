// SPDX-License-Identifier: GPL-3.0-or-later

//! A frame held across a turn of `PipeWire`'s ring keeps its bytes (roadmap
//! M22.347; measurement 0246, point 4): the Camera keeps the frame a
//! picture is taken from by a reference, no copy, and holds its first
//! frame for half a second as the viewfinder starts. Measurement 0246
//! saw `PipeWire`'s link refuse a producer a buffer the consumer still
//! held, as busy; a camera's node that writes into such a buffer anyway
//! would change a frame under the Camera. No build machine has a camera,
//! so it is a measurement run by hand, on the test laptop, in the
//! person's session -- whose `PipeWire` serves the camera's own node
//! (V4L2 or libcamera's) -- with one command, its exit the verdict:
//!
//! ```text
//! cargo test -p atomos-camera --test held_frame -- --ignored --nocapture
//! ```
//!
//! or the test's binary, built elsewhere, run there with `--ignored`. It
//! takes the camera `PipeWire` links a client to by default, holds its
//! first frame -- the buffer `pipewiresrc` hands over, as the Camera holds
//! it -- with a copy of its bytes beside it, lets [`FRAMES`] more pass,
//! more than any ring of buffers a camera's node negotiates, and compares
//! the held frame's bytes with the copy. It holds where they are the
//! same, and is no measurement where no later frame differed from the held
//! one: a camera whose picture does not change -- covered, or dark --
//! would show no write into the held frame either.

use std::sync::Mutex;
use std::sync::mpsc::SyncSender;

use atomos_testkit::timeout::Timeout;
use gstreamer::prelude::*;

/// The frames let pass while the first is held: five seconds at 30 a
/// second, beyond every ring of buffers a camera's node negotiates (16 on
/// the link measurement 0246 read; `uvcvideo` and libcamera use fewer).
const FRAMES: usize = 150;

/// What the probe saw.
#[derive(Default)]
struct Seen {
    /// The frame held, and a copy of its bytes as it came.
    held: Option<(gstreamer::Buffer, Vec<u8>)>,
    /// The frames that came after it.
    after: usize,
    /// Of them, those whose bytes are not the held frame's.
    unlike: usize,
}

/// The bytes of `buffer`.
fn bytes(buffer: &gstreamer::BufferRef) -> Vec<u8> {
    buffer
        .map_readable()
        .unwrap_or_else(|error| panic!("a frame maps: {}", atomos_error::said(&error)))
        .as_slice()
        .to_vec()
}

/// Takes `buffer` into `seen`: the first is held, the rest counted and
/// compared with it; `done` is told once [`FRAMES`] came after it.
fn seen(seen: &Mutex<Seen>, buffer: &gstreamer::BufferRef, done: &SyncSender<()>) {
    let mut seen = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let unlike = match &seen.held {
        None => {
            seen.held = Some((buffer.to_owned(), bytes(buffer)));
            return;
        }
        Some((_, copy)) => bytes(buffer) != *copy,
    };
    seen.after += 1;
    seen.unlike += usize::from(unlike);
    if seen.after == FRAMES {
        let _ = done.try_send(());
    }
}

#[test]
#[ignore = "a measurement: run it with --ignored when a camera's own node serves the person's PipeWire, on the test laptop in the person's session"]
fn a_frame_held_across_a_turn_of_the_ring_keeps_its_bytes() {
    atomos_gstreamer::start();
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pipeline = gstreamer::parse::launch("pipewiresrc name=camera ! fakesink sync=false")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .downcast::<gstreamer::Pipeline>()
        .unwrap_or_else(|_| panic!("a pipeline"));
    let pad = pipeline
        .by_name("camera")
        .and_then(|camera| camera.static_pad("src"))
        .unwrap_or_else(|| panic!("pipewiresrc has its pad"));
    let watched = std::sync::Arc::new(Mutex::new(Seen::default()));
    let (done, finished) = std::sync::mpsc::sync_channel(1);
    let probed = std::sync::Arc::clone(&watched);
    let probe = pad.add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
        if let Some(buffer) = info.buffer() {
            seen(&probed, buffer, &done);
        }
        gstreamer::PadProbeReturn::Ok
    });
    pipeline
        .set_state(gstreamer::State::Playing)
        .unwrap_or_else(|error| panic!("the camera streams: {}", atomos_error::said(&error)));
    let came = atomos_testkit::waited::received(&finished, Timeout::Start);
    if let Some(probe) = probe {
        pad.remove_probe(probe);
    }
    let seen = std::mem::take(
        &mut *watched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let (frame, copy) = seen
        .held
        .unwrap_or_else(|| panic!("no frame came from the person's camera through PipeWire"));
    let changed = bytes(&frame)
        .iter()
        .zip(&copy)
        .filter(|(now, then)| now != then)
        .count();
    drop(frame);
    pipeline
        .set_state(gstreamer::State::Null)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        came.is_ok(),
        "{} of {FRAMES} frames came after the held one",
        seen.after
    );
    assert!(
        seen.unlike > 0,
        "no frame differed from the held one: the camera's picture does not change -- uncover it, or light it -- and the measurement shows nothing"
    );
    println!(
        "a frame of {} bytes held across {FRAMES} frames, {} of them unlike it: {changed} of its bytes changed",
        copy.len(),
        seen.unlike
    );
    assert_eq!(
        changed, 0,
        "the held frame was written into while it was held"
    );
}
