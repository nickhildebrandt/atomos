// SPDX-License-Identifier: Apache-2.0

//! Verifies: R22.18. Technique: fault-injection. Oracle: invariant.
//!
//! An AV1 stream from anyone's file, decoded by atomos's own AV1 element
//! (`atomos-av1-decoder`, decision 0272 point 5) as a player's graph hands
//! a stream to it: temporal units of OBUs, one a buffer, pushed straight
//! into the element's sink pad -- no demuxer, no `av1parse` before it --
//! and its pictures taken at a pad of the target's own (CONTRIBUTING.md
//! 7: every parser boundary).
//!
//! The input is read as IVF lays a stream out, so that libaom's test
//! vectors are its seeds as they are: a header of 32 bytes, then frames,
//! each after a header of 12 -- its size, four bytes little-endian, and
//! its time -- one temporal unit; a size past the end takes the rest. Of
//! the file's header one byte is read, its fifth (IVF's version, 0 in
//! every seed), which chooses what the pad downstream offers and so how a
//! picture is handed on: 0, a video meta and no pool, and the picture is
//! lent in dav1d's memory, as to every player's sink; 1, neither, and it
//! is written into the decoder's own pool; 2, a pool of its own, which it
//! is written into, as `glupload`'s.
//!
//! What is checked, and nothing more: the element never panics, as a
//! program built as atomos releases them (`panic = "abort"`) would abort
//! there. Under AFL -- the campaigns, and the replay stage, which runs the
//! same instrumented build -- `afl::fuzz!`'s panic hook aborts at the
//! panic itself, before gstreamer-rs's `catch_unwind` around the element's
//! function is reached: a crash. In the build that reads one input from
//! its standard input, which reproduces a crash, gstreamer-rs catches the
//! panic and posts it as the element's error, a library's failure said
//! `Panicked`, and the bus's check below fails on it. Every other error is
//! the stream's.
//!
//! A hang is not judged: AFL saves an input that runs past its `-t` under
//! `hangs/`, but the CI's judge of a campaign (`ci/fuzz-seeds.py judge`)
//! fails on saved crashes alone, for every target (roadmap M0.473). A
//! stall of the element is held by the crate's robustness test instead,
//! whose run of each mutant ends `Stalled` past its bound and fails.
//!
//! dav1d itself, a C library linked as Debian ships it, is no more than a
//! black box here: its own code is reached without coverage feedback
//! until roadmap M24.23 builds dav1d from its release, with AFL's
//! instrumentation and its sanitizers, for this target.
//!
//! Seeds: four of libaom's test vectors of `atomos-av1-decoder`'s
//! `tests/fixtures/libaom/`, unchanged -- 16 by 16 and 66 by 66 at 8 bits,
//! the coarsest quantiser at 10 bits, monochrome at 8 bits -- under
//! libaom's licence (their notice and SHA-256s are in that crate's
//! `ATTRIBUTION.md`); the 16 by 16 vector twice more, its fifth byte 1
//! and 2, so that every way downstream takes a picture is seeded; and the
//! crash AFL found on the `dav1d` wrapper 0.11.1, a reserved chroma sample
//! position (measurement 0422), as its regression.

use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_video as video;

/// The caps a stream of temporal units is told in, as a demuxer says them
/// without `av1parse`.
const UNITS: &str = "video/x-av1, stream-format=(string)obu-stream, alignment=(string)tu";

/// The bytes of IVF's file header, and of a frame's.
const HEADERS: (usize, usize) = (32, 12);

/// What the pad downstream offers the element, chosen by the input.
#[derive(Debug, Clone, Copy)]
enum Downstream {
    /// A video meta read, and no pool: the picture lent.
    Described,
    /// Neither: the picture written into the decoder's pool.
    Plain,
    /// A pool of its own: the picture written into it.
    Pooled,
}

/// The temporal units of `data`, read as IVF lays them out, and the
/// downstream its fifth byte chooses.
fn units(data: &[u8]) -> (Downstream, Vec<&[u8]>) {
    let downstream = match data.get(4).map_or(0, |byte| byte % 3) {
        0 => Downstream::Described,
        1 => Downstream::Plain,
        _ => Downstream::Pooled,
    };
    let mut rest = data.get(HEADERS.0..).unwrap_or_default();
    let mut units = Vec::new();
    while let Some(size) = rest.first_chunk::<4>() {
        let size = usize::try_from(u32::from_le_bytes(*size)).unwrap_or(usize::MAX);
        let unit = rest.get(HEADERS.1..).unwrap_or_default();
        let unit = &unit[..size.min(unit.len())];
        rest = &rest[(HEADERS.1 + unit.len()).min(rest.len())..];
        units.push(unit);
    }
    (downstream, units)
}

/// A pad of the target's own that takes every picture the element hands
/// on and offers what `downstream` says.
fn catcher(downstream: Downstream) -> gst::Pad {
    gst::Pad::builder(gst::PadDirection::Sink)
        .name("catcher")
        .chain_function(|_, _, _| Ok(gst::FlowSuccess::Ok))
        .query_function(move |pad, parent, query| match query.view_mut() {
            gst::QueryViewMut::Caps(caps) => {
                caps.set_result(&gst::Caps::new_any());
                true
            }
            gst::QueryViewMut::AcceptCaps(accept) => {
                accept.set_result(true);
                true
            }
            gst::QueryViewMut::Allocation(allocation) => {
                match downstream {
                    Downstream::Described => {
                        allocation.add_allocation_meta::<video::VideoMeta>(None);
                    }
                    Downstream::Plain => {}
                    Downstream::Pooled => {
                        let (caps, _) = allocation.get();
                        let size = caps
                            .and_then(|caps| video::VideoInfo::from_caps(caps).ok())
                            .map_or(0, |info| u32::try_from(info.size()).unwrap_or(u32::MAX));
                        let pool = video::VideoBufferPool::new().upcast::<gst::BufferPool>();
                        allocation.add_allocation_pool(Some(&pool), size, 0, 0);
                    }
                }
                true
            }
            _ => gst::Pad::query_default(pad, parent, query),
        })
        .event_function(|_, _, _| true)
        .build()
}

/// The panics gstreamer-rs caught in the element and said as its errors:
/// a library's failure, `Panicked`, with what the panic said or alone.
fn panics(bus: &gst::Bus) -> Vec<String> {
    std::iter::from_fn(|| bus.pop_filtered(&[gst::MessageType::Error]))
        .filter_map(|message| match message.view() {
            gst::MessageView::Error(error)
                if error.error().matches(gst::LibraryError::Failed)
                    && (error.error().message() == "Panicked"
                        || error.error().message().starts_with("Panicked: ")) =>
            {
                Some(format!("{} ({:?})", error.error(), error.debug()))
            }
            _ => None,
        })
        .collect()
}

/// One run.
fn exercise(data: &[u8]) {
    let (downstream, units) = units(data);
    let element = atomos_av1_decoder::software()
        .unwrap_or_else(|error| panic!("the element: {}", atomos_error::said(&error)));
    let bus = gst::Bus::new();
    element.set_bus(Some(&bus));
    let catcher = catcher(downstream);
    catcher
        .set_active(true)
        .unwrap_or_else(|error| panic!("the catcher: {error}"));
    let output = element
        .static_pad("src")
        .unwrap_or_else(|| panic!("the element has no output"));
    output
        .link(&catcher)
        .unwrap_or_else(|error| panic!("the catcher: {error:?}"));
    element
        .set_state(gst::State::Playing)
        .unwrap_or_else(|error| panic!("playing: {error:?}"));
    let input = element
        .static_pad("sink")
        .unwrap_or_else(|| panic!("the element has no input"));
    let caps: gst::Caps = UNITS
        .parse()
        .unwrap_or_else(|error| panic!("{UNITS}: {error:?}"));
    let told = input.send_event(gst::event::StreamStart::new("fuzzed"))
        && input.send_event(gst::event::Caps::new(&caps))
        && input.send_event(gst::event::Segment::new(&gst::FormattedSegment::<
            gst::ClockTime,
        >::new()));
    // As a demuxer does: every unit pushed until the element answers with
    // an error, then the end of the stream where none came.
    let taken = told
        && units.iter().all(|unit| {
            input
                .chain(gst::Buffer::from_mut_slice(unit.to_vec()))
                .is_ok()
        });
    if taken {
        let _ = input.send_event(gst::event::Eos::new());
    }
    let _ = element.set_state(gst::State::Null);
    let panicked = panics(&bus);
    assert!(panicked.is_empty(), "the element panicked: {panicked:?}");
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's;
/// `GStreamer` is started once, before it.
#[cfg(fuzzing)]
fn main() {
    gst::init().unwrap_or_else(|error| panic!("GStreamer: {error}"));
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("decode_av1_stream: could not read the input from stdin");
        std::process::exit(3);
    }
    gst::init().unwrap_or_else(|error| panic!("GStreamer: {error}"));
    exercise(&data);
}
