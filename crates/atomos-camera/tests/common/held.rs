// SPDX-License-Identifier: GPL-3.0-or-later

//! A camera's first frame held across a turn of its ring of buffers, two
//! ways: as the camera's node lends it -- a reference to the buffer
//! `pipewiresrc` hands over -- and as the Camera keeps a frame
//! ([`atomos_camera::pipeline::Owned`], copied as it passes), each with a
//! copy of its bytes as they came beside it, [`FRAMES`] more let pass and
//! the bytes compared. The measurement of the test laptop's camera
//! (`tests/held_frame.rs`, roadmap M22.347) and its twin on a node of
//! `PipeWire`'s own that lends its buffers as a camera's does (the window
//! tests', `window/pipewire.rs`) share it.

use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};

use atomos_camera::pipeline::{Owned, roots};
use atomos_testkit::timeout::Timeout;
use gstreamer::prelude::*;

/// The frames let pass while the first is held: five seconds at 30 a
/// second, beyond every ring of buffers a camera's link was measured with
/// (16, on the test laptop's V4L2 node and on `PipeWire`'s own test
/// pattern alike: roadmap M22.347).
pub(crate) const FRAMES: usize = 150;

/// What a run saw.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    /// The size of the frame held, in bytes.
    pub size: usize,
    /// The frames that came after it, at most [`FRAMES`].
    pub after: usize,
    /// Of them, those whose bytes are not the held frame's.
    pub unlike: usize,
    /// The bytes of the frame held by reference, lent, that changed while
    /// it was held.
    pub lent_changed: usize,
    /// The bytes of the frame held as the Camera keeps one that changed.
    pub kept_changed: usize,
    /// The buffers of the camera's ring: the places in memory its frames
    /// lay in, each counted once.
    pub ring: usize,
}

/// The frame held, both ways, and the copy of its bytes as it came.
struct Hold {
    /// As lent.
    lent: gstreamer::Buffer,
    /// As the Camera keeps it.
    kept: Owned,
    /// Its bytes as it came.
    then: Vec<u8>,
}

/// What the probe gathers.
#[derive(Default)]
struct Gathered {
    /// The frame held, once the first came.
    hold: Option<Hold>,
    /// What is counted.
    seen: Seen,
    /// The places in memory the frames lay in.
    places: Vec<usize>,
}

/// The bytes of `buffer`.
fn bytes(buffer: &gstreamer::BufferRef) -> Vec<u8> {
    buffer
        .map_readable()
        .unwrap_or_else(|error| panic!("a frame maps: {}", atomos_error::said(&error)))
        .as_slice()
        .to_vec()
}

/// How many bytes of `now` differ from `then`.
fn changed(now: &[u8], then: &[u8]) -> usize {
    now.iter()
        .zip(then)
        .filter(|(now, then)| now != then)
        .count()
}

/// Takes `buffer` into
/// `gathered`: the first held both ways, the rest counted and compared
/// with it; `done` is told once [`FRAMES`] came after it.
fn gather(gathered: &Mutex<Gathered>, buffer: &gstreamer::BufferRef, done: &SyncSender<()>) {
    let mut gathered = gathered
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for place in roots(buffer) {
        if !gathered.places.contains(&place) {
            gathered.places.push(place);
        }
    }
    let unlike = match &gathered.hold {
        None => {
            let kept = Owned::copied(buffer)
                .unwrap_or_else(|error| panic!("a frame copies: {}", atomos_error::said(&error)));
            gathered.hold = Some(Hold {
                lent: buffer.to_owned(),
                kept,
                then: bytes(buffer),
            });
            return;
        }
        Some(hold) => bytes(buffer) != hold.then,
    };
    if gathered.seen.after == FRAMES {
        return;
    }
    gathered.seen.after += 1;
    gathered.seen.unlike += usize::from(unlike);
    if gathered.seen.after == FRAMES {
        let _ = done.try_send(());
    }
}

/// What `pipeline`'s elements said of their failure on its bus -- where
/// `pipewiresrc` says what `PipeWire` answered it, such as "target not
/// found" -- as `: ` and the error, its details after it; nothing where
/// none was said.
pub(crate) fn refusal(pipeline: &gstreamer::Pipeline) -> String {
    let said = pipeline
        .bus()
        .and_then(|bus| bus.pop_filtered(&[gstreamer::MessageType::Error]));
    match said.as_deref().map(gstreamer::MessageRef::view) {
        Some(gstreamer::MessageView::Error(error)) => format!(
            ": {} ({})",
            atomos_error::said(&error.error()),
            error.debug().as_deref().unwrap_or("no details")
        ),
        _ => String::new(),
    }
}

/// Streams `camera`, a `pipewiresrc` declared as the Camera declares its
/// own ([`atomos_camera::devices::declared`]), into a sink that holds
/// nothing, holds its first frame both ways while [`FRAMES`] more pass, a
/// start's timeout at most, and says what it saw. Where the stream does
/// not start, or no frame comes, it panics with what the pipeline said.
pub(crate) fn held(camera: &gstreamer::Element) -> Seen {
    let sink = gstreamer::ElementFactory::make("fakesink")
        .property("sync", false)
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pipeline = gstreamer::Pipeline::with_name("held-frame");
    pipeline
        .add_many([camera, &sink])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    camera
        .link(&sink)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pad = camera
        .static_pad("src")
        .unwrap_or_else(|| panic!("pipewiresrc has its pad"));
    let gathered = Arc::new(Mutex::new(Gathered::default()));
    let (done, finished) = std::sync::mpsc::sync_channel(1);
    let probed = Arc::clone(&gathered);
    let probe = pad.add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
        if let Some(buffer) = info.buffer() {
            gather(&probed, buffer, &done);
        }
        gstreamer::PadProbeReturn::Ok
    });
    if let Err(error) = pipeline.set_state(gstreamer::State::Playing) {
        panic!(
            "the camera streams: {}{}",
            atomos_error::said(&error),
            refusal(&pipeline)
        );
    }
    let came = finished.recv_timeout(Timeout::Start.duration());
    if let Some(probe) = probe {
        pad.remove_probe(probe);
    }
    let said = refusal(&pipeline);
    let gathered = std::mem::take(
        &mut *gathered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let mut seen = gathered.seen;
    seen.ring = gathered.places.len();
    let hold = gathered
        .hold
        .unwrap_or_else(|| panic!("no frame came from the camera through PipeWire{said}"));
    seen.size = hold.then.len();
    seen.lent_changed = changed(&bytes(&hold.lent), &hold.then);
    seen.kept_changed = changed(&bytes(hold.kept.frame()), &hold.then);
    drop(hold);
    pipeline
        .set_state(gstreamer::State::Null)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        came.is_ok(),
        "{} of {FRAMES} frames came after the held one{said}",
        seen.after
    );
    seen
}

impl Seen {
    /// The run said in one line.
    pub(crate) fn said(&self) -> String {
        format!(
            "a frame of {} bytes held across {} frames, {} of them unlike it; a ring of {} buffers; \
             held by reference, as lent, {} of its bytes changed; kept as the Camera keeps it, {} \
             changed",
            self.size, self.after, self.unlike, self.ring, self.lent_changed, self.kept_changed,
        )
    }
}
