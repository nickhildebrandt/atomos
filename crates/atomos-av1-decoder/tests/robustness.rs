// SPDX-License-Identifier: Apache-2.0

//! A broken AV1 file through atomos's element, in a graph of one branch,
//! ends -- whole, or refused with the element that refused it named -- and
//! never hangs, nor panics: a panic in the element, which gstreamer-rs
//! catches in a test built to unwind and says as an error of its own, is a
//! failure, for a program built as atomos releases them aborts there. That
//! a stall of a graph of several branches becomes a named error is the
//! graph's to show (decision 0272, point 3; measurement 0236: the element
//! drops a broken stream's frames without an error). The files are
//! conformance streams -- 0189 changed files of its own -- changed as
//! measurement 0189's `mutate.py` changed them, one to three times, each
//! change drawn by `mutate.py`'s weights 45, 25, 15 and 15: 1 to 32 single
//! bytes set (39 % of the changes), the edge of a count written over
//! (22 %), a run of 16 to 4,096 bytes copied over another (13 %), and the
//! tail cut, never before byte 64 (13 %) -- and a fifth kind of atomos's
//! own, weighted as a cut is (13 %): a field of the sequence headers set
//! (`common::sequence`) -- a colour code point to any of its 256, the
//! chroma sample position to any of its four, the largest picture's width
//! or height to any of AV1's -- so that the reserved code points and
//! pictures past the element's bound are drawn too (an IVF file's headers;
//! a Matroska file stays as it is). The Matroska file goes through
//! `av1parse` and, as a project without `GStreamer`'s bad set has it,
//! straight into the element. The oracle's own two ends -- gstreamer-rs's
//! panic error a panic, any other error a refusal -- are held by tests of
//! their own, which post each error into a graph and read how it ended.

mod common;

use atomos_testkit::timeout::Timeout;
use gstreamer as gst;
use gstreamer::prelude::*;
use proptest::prelude::*;

use common::sequence::{Field, file_rewritten};
use common::{Ended, atomos, decoded, fixture, make, run};

/// The streams mutated -- 8 and 10 bits, film grain, a growing size in
/// Matroska -- and whether `av1parse` reads each before the element.
const SEEDS: [(&str, bool); 5] = [
    ("av1-1-b8-23-film_grain-50.ivf", true),
    ("av1-1-b10-23-film_grain-50.ivf", true),
    ("av1-1-b8-04-cdfupdate.ivf", true),
    ("av1-1-b8-03-sizeup.mkv", true),
    ("av1-1-b8-03-sizeup.mkv", false),
];

/// How long a mutant may take before it counts as a stall: the testkit's
/// strictest category, which every valid one of these files ends far
/// within (decision 0272's 10 s are the graph's deadline, M22.170's).
const DEADLINE: Timeout = Timeout::Answer;

/// The values measurement 0189's mutants wrote over a file's bytes: the
/// edges of 32-bit and 16-bit counts and sizes, and a 64-bit one.
const INTERESTING: [&[u8]; 8] = [
    &[0xff, 0xff, 0xff, 0xff],
    &[0x00, 0x00, 0x00, 0x00],
    &[0x7f, 0xff, 0xff, 0xff],
    &[0x80, 0x00, 0x00, 0x00],
    &[0x00, 0x00, 0x00, 0x01],
    &[0xff, 0xff],
    &[0x00, 0x00],
    &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
];

/// One change to a file: of the four measurement 0189's mutants were made
/// of, or a field of its sequence headers set.
#[derive(Debug, Clone)]
enum Change {
    /// Single bytes, each at its place as a fraction of the file, set.
    Scattered(Vec<(u16, u8)>),
    /// One of [`INTERESTING`] written at a place.
    Interesting(u16, usize),
    /// A run copied from one place over another.
    Copied(u16, u16, u16),
    /// The file cut at a place.
    Cut(u16),
    /// A field of every sequence header set to a value.
    Coded(Field, u32),
}

/// A place in a file of `length` bytes, from a fraction in 65,536ths.
fn place(at: u16, length: usize) -> usize {
    length * usize::from(at) / 65_536
}

/// `data` with `change` made.
fn changed(mut data: Vec<u8>, change: &Change) -> Vec<u8> {
    match change {
        Change::Scattered(bytes) => {
            for (at, byte) in bytes {
                let at = place(*at, data.len());
                data[at] = *byte;
            }
        }
        Change::Interesting(at, which) => {
            let value = INTERESTING[*which];
            let from = place(*at, data.len() - value.len());
            data[from..from + value.len()].copy_from_slice(value);
        }
        Change::Copied(from, to, length) => {
            let length = usize::from(*length).min(data.len());
            let from = place(*from, data.len() - length);
            let to = place(*to, data.len() - length);
            let run = data[from..from + length].to_vec();
            data[to..to + length].copy_from_slice(&run);
        }
        Change::Cut(at) => data.truncate(64 + place(*at, data.len().saturating_sub(64))),
        Change::Coded(field, value) => return file_rewritten(&data, *field, *value),
    }
    data
}

/// One change of those the measurement's mutants were made of, or a field
/// of the sequence headers set.
fn change() -> impl Strategy<Value = Change> {
    let colour = prop_oneof![
        Just(Field::Primaries),
        Just(Field::Transfer),
        Just(Field::Matrix)
    ];
    let side = prop_oneof![Just(Field::Width), Just(Field::Height)];
    prop_oneof![
        45 => prop::collection::vec((any::<u16>(), any::<u8>()), 1..=32)
            .prop_map(Change::Scattered),
        25 => (any::<u16>(), 0..INTERESTING.len())
            .prop_map(|(at, which)| Change::Interesting(at, which)),
        15 => (any::<u16>(), any::<u16>(), 16..=4096_u16)
            .prop_map(|(from, to, length)| Change::Copied(from, to, length)),
        15 => any::<u16>().prop_map(Change::Cut),
        15 => prop_oneof![
            (colour, any::<u8>()).prop_map(|(field, value)| Change::Coded(field, u32::from(value))),
            (0..4_u32).prop_map(|value| Change::Coded(Field::ChromaPosition, value)),
            (side, 1..=65_536_u32).prop_map(|(field, value)| Change::Coded(field, value)),
        ],
    ]
}

/// `name`, a file of `tests/fixtures/libaom/`, with `changes` made, decoded
/// by atomos's element -- through `av1parse` where `parsed` -- into a sink
/// that reads a video meta: how it ended.
fn ended(name: &str, parsed: bool, changes: &[Change]) -> Ended {
    let original = std::fs::read(fixture(name))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    let mutant = changes.iter().fold(original, changed);
    let directory =
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let path = directory.path().join(name);
    std::fs::write(&path, &mutant).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (_, ended) = decoded(&path, parsed, true, &atomos(), DEADLINE.duration());
    ended
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: invariant.
#[test]
fn the_mutant_that_aborts_the_project_s_element_ends_whole_or_refused() {
    // av1element's sixth fix round found it, straight from the demuxer:
    // the project's `dav1ddec` aborts on it 60 times of 60, at
    // `set_output_buffer`'s assertion that the buffer it is handed is
    // writable (gstreamer-video 0.25.4, `video_codec_frame.rs:206`), for
    // its picture allocator hands a buffer on that another holds. Ours
    // has no allocator; one that hands dav1d's pictures on in buffers of
    // its own must hand on writable ones, and this case holds it to that.
    let changes = [
        Change::Copied(20_139, 43_804, 1733),
        Change::Interesting(6827, 4),
    ];
    let ended = ended("av1-1-b8-03-sizeup.mkv", false, &changes);
    assert!(
        matches!(ended, Ended::Whole | Ended::Refused(_)),
        "{ended:?}"
    );
}

/// How a graph of a test source and a sink ends where the sink posts, on
/// its first buffer, the error `posted` makes of it.
fn ended_by_posting(posted: fn(&gst::Element)) -> Ended {
    gst::init().unwrap_or_else(|error| panic!("GStreamer: {}", atomos_error::said(&error)));
    let pipeline = gst::Pipeline::new();
    let source = make("videotestsrc");
    source.set_property("num-buffers", 4_i32);
    let sink = make("fakesink");
    sink.set_property("sync", false);
    pipeline
        .add_many([&source, &sink])
        .unwrap_or_else(|error| panic!("the pipeline: {}", atomos_error::said(&error)));
    source
        .link(&sink)
        .unwrap_or_else(|error| panic!("fakesink: {}", atomos_error::said(&error)));
    let element = sink.clone();
    sink.static_pad("sink")
        .unwrap_or_else(|| panic!("fakesink has no sink pad"))
        .add_probe(gst::PadProbeType::BUFFER, move |_, _| {
            posted(&element);
            gst::PadProbeReturn::Remove
        });
    run(&pipeline, Timeout::Answer.duration())
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
#[test]
fn a_panic_gstreamer_rs_caught_ends_the_run_panicked_and_never_refused() {
    // The error gstreamer-rs's own `post_panic_error_message` posts for a
    // panic it caught in an element's function -- with what the panic
    // said, and without -- is the oracle's failure: a program built as
    // atomos releases them aborts there. Should gstreamer-rs say it
    // otherwise, this fails before the robustness test goes blind to it.
    fn said(sink: &gst::Element) {
        gst::subclass::post_panic_error_message(
            sink,
            sink.upcast_ref(),
            Some(Box::new("index out of bounds")),
        );
    }
    fn unsaid(sink: &gst::Element) {
        gst::subclass::post_panic_error_message(sink, sink.upcast_ref(), None);
    }
    for (posted, expected) in [
        (said as fn(&gst::Element), "Panicked: index out of bounds"),
        (unsaid, "Panicked"),
    ] {
        match ended_by_posting(posted) {
            Ended::Panicked(why) => {
                assert!(why.ends_with(&format!(": {expected}")), "{why}");
            }
            other => panic!("{expected}: {other:?}"),
        }
    }
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
#[test]
fn an_error_of_the_stream_ends_the_run_refused_by_the_element_that_said_it() {
    // A decoder's error of the stream -- and a library's failure that is
    // no caught panic -- is a refusal, named by the element that posted
    // it.
    fn decode(sink: &gst::Element) {
        sink.post_error_message(gst::error_msg!(gst::StreamError::Decode, ("broken")));
    }
    fn failed(sink: &gst::Element) {
        sink.post_error_message(gst::error_msg!(gst::LibraryError::Failed, ("Panickedly")));
    }
    for (posted, said) in [
        (decode as fn(&gst::Element), "broken"),
        (failed, "Panickedly"),
    ] {
        match ended_by_posting(posted) {
            Ended::Refused(why) => assert!(
                why.starts_with("fakesink") && why.ends_with(&format!(": {said}")),
                "{why}"
            ),
            other => panic!("{said}: {other:?}"),
        }
    }
}

proptest! {
    // Each case decodes a whole file through a pipeline: 96, about
    // 0189's 120 mutants of a seed, keep the test within its tier's time.
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Verifies: R22.18. Technique: property, fault-injection. Oracle: invariant.
    #[test]
    fn a_broken_av1_file_ends_whole_or_refused_and_never_stalls(
        seed in 0..SEEDS.len(),
        changes in prop::collection::vec(change(), 1..4),
    ) {
        let (name, parsed) = SEEDS[seed];
        let ended = ended(name, parsed, &changes);
        prop_assert!(
            matches!(ended, Ended::Whole | Ended::Refused(_)),
            "{} (parsed: {}) changed by {:?}: {:?}", name, parsed, changes, ended
        );
    }
}
