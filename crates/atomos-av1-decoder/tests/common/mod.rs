// SPDX-License-Identifier: Apache-2.0

//! What the tests share: a stream of `tests/fixtures/libaom/` decoded through a
//! pipeline of its container's reader, `av1parse` where asked, and a
//! decoder, every frame it gives read out plane by plane -- the visible
//! samples alone, without the padding a decoder's strides may leave -- and
//! the MD5 libaom's test set publishes for each frame.

#![allow(dead_code, reason = "each test target uses a part of it")]

pub(crate) mod sequence;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atomos_testkit::timeout::Timeout;
use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_video as video;
use gstreamer_video::prelude::*;

/// A stream of `tests/fixtures/libaom/`.
#[must_use]
pub(crate) fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/libaom")
        .join(name)
}

/// One decoded frame: its format, its visible size, and the visible
/// samples of each component, row after row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Frame {
    /// The format the decoder gave it in.
    pub(crate) format: video::VideoFormat,
    /// Its visible width and height.
    pub(crate) size: (u32, u32),
    /// The samples of each component, in the format's order.
    pub(crate) components: Vec<Vec<u8>>,
}

impl Frame {
    /// The frame's MD5 as libaom's test set lists it: every component's
    /// visible rows in turn, samples above 8 bits as two bytes,
    /// little-endian; in lower-case hexadecimal.
    #[must_use]
    pub(crate) fn md5(&self) -> String {
        let digest = atomos_cryptography::digest::md5_listed(&self.components.concat())
            .unwrap_or_else(|error| panic!("MD5: {}", atomos_error::said(&error)));
        hex::encode(digest)
    }
}

/// The MD5 of each frame of `stream`, as libaom's test set publishes
/// them, `<stream>.md5`, one line a frame.
#[must_use]
pub(crate) fn published(stream: &str) -> Vec<String> {
    let path = fixture(&format!("{stream}.md5"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// How a pipeline ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    /// At the end of the stream.
    Whole,
    /// With an error, said by the element that posted it.
    Refused(String),
    /// With a panic of an element's, said by the element it ended:
    /// gstreamer-rs catches it, in a test built to unwind, and posts it
    /// as an error of its own ([`panicked`]). A program built as atomos
    /// releases them, which aborts on a panic, ends there.
    Panicked(String),
    /// None of them, within the bound.
    Stalled,
}

/// Whether `error`, an error an element posted, is gstreamer-rs's word
/// for a panic it caught in one of the element's functions: a library's
/// failure said `Panicked`, with what the panic said after a colon or
/// alone (gstreamer 0.25's `post_panic_error_message`).
#[must_use]
pub(crate) fn panicked(error: &gst::glib::Error) -> bool {
    error.matches(gst::LibraryError::Failed)
        && (error.message() == "Panicked" || error.message().starts_with("Panicked: "))
}

/// `path` decoded by `decoder` -- through `av1parse` where `parsed`, else
/// straight from the container's reader, as a project without `GStreamer`'s
/// bad set has it -- into a sink that reads a video meta where `described`,
/// as every player's does, and else into one that does not: the frames it
/// gave, and how it ended within `bound`: a video stream the chain cannot
/// take ends refused by the container's reader.
///
/// # Panics
///
/// Where the pipeline cannot be made.
#[must_use]
pub(crate) fn decoded(
    path: &std::path::Path,
    parsed: bool,
    described: bool,
    decoder: &gst::Element,
    bound: Duration,
) -> (Vec<Frame>, Ended) {
    let pipeline = gst::Pipeline::new();
    let source = gst::ElementFactory::make("filesrc")
        .property("location", path)
        .build()
        .unwrap_or_else(|error| panic!("filesrc: {}", atomos_error::said(&error)));
    let container = if path.extension().is_some_and(|extension| extension == "mkv") {
        "matroskademux"
    } else {
        "ivfparse"
    };
    let reader = make(container);
    let factory = if described {
        "fakevideosink"
    } else {
        "fakesink"
    };
    let sink = gst::ElementFactory::make(factory)
        .property("sync", false)
        .property("signal-handoffs", true)
        .build()
        .unwrap_or_else(|error| panic!("{factory}: {}", atomos_error::said(&error)));
    let frames = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&frames);
    sink.connect("handoff", false, move |values| {
        let buffer = values[1].get::<gst::Buffer>().ok()?;
        let pad = values[2].get::<gst::Pad>().ok()?;
        let caps = pad.current_caps()?;
        if let Some(frame) = read(&buffer, &caps) {
            kept.lock().ok()?.push(frame);
        }
        None
    });
    let mut chain = Vec::new();
    if parsed {
        chain.push(make("av1parse"));
    }
    chain.push(decoder.clone());
    chain.push(sink);
    pipeline
        .add_many([&source, &reader])
        .unwrap_or_else(|error| panic!("the pipeline: {}", atomos_error::said(&error)));
    pipeline
        .add_many(&chain)
        .unwrap_or_else(|error| panic!("the pipeline: {}", atomos_error::said(&error)));
    source
        .link(&reader)
        .unwrap_or_else(|error| panic!("{container}: {}", atomos_error::said(&error)));
    gst::Element::link_many(&chain)
        .unwrap_or_else(|error| panic!("the decoder: {}", atomos_error::said(&error)));
    let first = chain[0]
        .static_pad("sink")
        .unwrap_or_else(|| panic!("the chain's first element has no sink pad"));
    if let Some(output) = reader.static_pad("src") {
        output
            .link(&first)
            .unwrap_or_else(|error| panic!("{container}: {}", atomos_error::said(&error)));
    } else {
        // A video stream the chain cannot take -- a container whose codec
        // is broken, say -- is the reader's error, as a player's graph
        // makes it, never a pad left to wait unlinked; other streams are
        // not this chain's.
        reader.connect_pad_added(move |reader, pad| {
            if first.is_linked() || !pad.name().starts_with("video") {
                return;
            }
            if let Err(refused) = pad.link(&first) {
                let caps = pad.current_caps().map_or_default(|caps| caps.to_string());
                let said =
                    gst::error_msg!(gst::StreamError::CodecNotFound, ["{refused:?}: {caps}"]);
                reader.post_error_message(said);
            }
        });
    }
    let ended = run(&pipeline, bound);
    let frames = frames.lock().map_or_default(|frames| frames.clone());
    (frames, ended)
}

/// The frames of `stream`, a file of `tests/fixtures/` in IVF, as
/// `av1parse` hands them to a decoder, and the caps it says them in.
///
/// # Panics
///
/// Where the pipeline cannot be made, or the file is not read whole.
#[must_use]
pub(crate) fn parsed(stream: &str) -> (gst::Caps, Vec<gst::Buffer>) {
    gst::init().unwrap_or_else(|error| panic!("GStreamer: {}", atomos_error::said(&error)));
    let pipeline = gst::Pipeline::new();
    let source = gst::ElementFactory::make("filesrc")
        .property("location", fixture(stream))
        .build()
        .unwrap_or_else(|error| panic!("filesrc: {}", atomos_error::said(&error)));
    let sink = gst::ElementFactory::make("fakesink")
        .property("sync", false)
        .property("signal-handoffs", true)
        .build()
        .unwrap_or_else(|error| panic!("fakesink: {}", atomos_error::said(&error)));
    let taken = Arc::new(Mutex::new((None, Vec::new())));
    let kept = Arc::clone(&taken);
    sink.connect("handoff", false, move |values| {
        let buffer = values[1].get::<gst::Buffer>().ok()?;
        let pad = values[2].get::<gst::Pad>().ok()?;
        let mut taken = kept.lock().ok()?;
        taken.0 = pad.current_caps();
        taken.1.push(buffer);
        None
    });
    let chain = [source, make("ivfparse"), make("av1parse"), sink];
    pipeline
        .add_many(&chain)
        .unwrap_or_else(|error| panic!("the pipeline: {}", atomos_error::said(&error)));
    gst::Element::link_many(&chain)
        .unwrap_or_else(|error| panic!("{stream}: {}", atomos_error::said(&error)));
    assert_eq!(
        run(&pipeline, Timeout::Start.duration()),
        Ended::Whole,
        "{stream}"
    );
    let (caps, buffers) = std::mem::take(
        &mut *taken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    (caps.unwrap_or_else(|| panic!("{stream}: no caps")), buffers)
}

/// The caps `description` says.
///
/// # Panics
///
/// Where it says none.
#[must_use]
pub(crate) fn caps(description: &str) -> gst::Caps {
    description
        .parse()
        .unwrap_or_else(|error| panic!("{description}: {}", atomos_error::said(&error)))
}

/// atomos's decoder as a player makes it.
///
/// # Panics
///
/// Where it cannot be made.
#[must_use]
pub(crate) fn atomos() -> gst::Element {
    atomos_av1_decoder::software().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// atomos's element's count `name`: the pictures a buffer downstream
/// holds now (`held`), or those it copied (`copied`).
#[must_use]
pub(crate) fn counted(decoder: &gst::Element, name: &str) -> u64 {
    decoder.property::<u64>(name)
}

/// An element of `factory`, which the test machine's `GStreamer` has.
///
/// # Panics
///
/// Where it has none.
#[must_use]
pub(crate) fn make(factory: &str) -> gst::Element {
    gst::ElementFactory::make(factory)
        .build()
        .unwrap_or_else(|error| panic!("{factory}: {}", atomos_error::said(&error)))
}

/// `pipeline` played to its end, an error, or `bound`; then stopped.
pub(crate) fn run(pipeline: &gst::Pipeline, bound: Duration) -> Ended {
    let bus = pipeline
        .bus()
        .unwrap_or_else(|| panic!("a pipeline without a bus"));
    if pipeline.set_state(gst::State::Playing).is_err() {
        let ended = bus
            .timed_pop_filtered(gst::ClockTime::ZERO, &[gst::MessageType::Error])
            .map_or_else(
                || Ended::Refused("it would not play".to_owned()),
                |message| ended_by(&message),
            );
        let _ = pipeline.set_state(gst::State::Null);
        return ended;
    }
    let nanoseconds = u64::try_from(bound.as_nanos()).unwrap_or(u64::MAX);
    let ended = match bus.timed_pop_filtered(
        gst::ClockTime::from_nseconds(nanoseconds),
        &[gst::MessageType::Eos, gst::MessageType::Error],
    ) {
        None => Ended::Stalled,
        Some(message) => ended_by(&message),
    };
    let _ = pipeline.set_state(gst::State::Null);
    ended
}

/// How `message`, the end of the stream or an error, ended a pipeline: an
/// error gstreamer-rs posted for a panic it caught a panic, any other a
/// refusal.
fn ended_by(message: &gst::Message) -> Ended {
    match message.view() {
        gst::MessageView::Error(error) if panicked(&error.error()) => {
            Ended::Panicked(error_of(message))
        }
        gst::MessageView::Error(_) => Ended::Refused(error_of(message)),
        _ => Ended::Whole,
    }
}

/// What an error message says, with the element that posted it.
fn error_of(message: &gst::Message) -> String {
    let source = message
        .src()
        .map_or_default(|source| source.name().to_string());
    match message.view() {
        gst::MessageView::Error(error) => format!("{source}: {}", error.error()),
        _ => source,
    }
}

/// The visible samples of `buffer`, a frame of `caps`.
fn read(buffer: &gst::Buffer, caps: &gst::Caps) -> Option<Frame> {
    let info = video::VideoInfo::from_caps(caps).ok()?;
    let frame = video::VideoFrameRef::from_buffer_ref_readable(buffer.as_ref(), &info).ok()?;
    let format = info.format_info();
    let components = (0..info.n_components())
        .map(|component| {
            let index = component as usize;
            let plane = format.plane()[index];
            let offset = usize::try_from(format.poffset()[index]).unwrap_or(0);
            let step = usize::try_from(format.pixel_stride()[index]).unwrap_or(1);
            let bytes = if format.depth()[index] > 8 { 2 } else { 1 };
            let scaled = u8::try_from(component).unwrap_or(0);
            let width = usize::try_from(format.scale_width(scaled, info.width())).unwrap_or(0);
            let height = format.scale_height(scaled, info.height());
            let stride = usize::try_from(frame.plane_stride()[plane as usize]).unwrap_or(0);
            let data = frame.plane_data(plane).unwrap_or(&[]);
            let mut samples = Vec::with_capacity(width * bytes * height as usize);
            for row in 0..height as usize {
                for column in 0..width {
                    let at = row * stride + column * step + offset;
                    samples.extend_from_slice(&data[at..at + bytes]);
                }
            }
            samples
        })
        .collect();
    Some(Frame {
        format: info.format(),
        size: (info.width(), info.height()),
        components,
    })
}
