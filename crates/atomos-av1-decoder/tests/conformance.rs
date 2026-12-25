// SPDX-License-Identifier: Apache-2.0

//! AV1's conformance streams of libaom's test set (`tests/fixtures/libaom/`,
//! `ATTRIBUTION.md`), decoded by atomos's element as a player makes it:
//! every frame's MD5 the one the test set publishes for it, in order, and
//! as many frames. AV1's decoding is exact by its specification, so any
//! difference is a fault, of dav1d or of how the element hands the frame
//! on. Monochrome is handed on as 4:2:0 with neutral chroma, as libaom
//! hands it on and its checksums count it; of two spatial layers, the
//! highest alone. Both ways a picture goes downstream are read: in dav1d's
//! own memory, its strides and padding as dav1d left them, to a sink that
//! reads a video meta, as every player's does; and copied, to one that
//! does not.

mod common;

use atomos_av1_decoder::SOFTWARE;
use atomos_testkit::timeout::Timeout;

use common::{Ended, atomos, counted, decoded, fixture, published};

/// Each stream, and what it exercises.
const STREAMS: &[(&str, &str)] = &[
    ("av1-1-b8-01-size-16x16.ivf", "the smallest frame"),
    (
        "av1-1-b8-01-size-66x66.ivf",
        "a size of no whole superblock",
    ),
    ("av1-1-b8-01-size-196x198.ivf", "odd superblock edges"),
    (
        "av1-1-b8-01-size-226x226.ivf",
        "the largest of the size set",
    ),
    (
        "av1-1-b8-00-quantizer-63.ivf",
        "the coarsest quantiser, 8 bits",
    ),
    (
        "av1-1-b10-00-quantizer-63.ivf",
        "the coarsest quantiser, 10 bits",
    ),
    ("av1-1-b8-03-sizeup.mkv", "a size that grows, in Matroska"),
    (
        "av1-1-b8-03-sizedown.mkv",
        "a size that shrinks, in Matroska",
    ),
    ("av1-1-b8-04-cdfupdate.ivf", "the entropy coder's updates"),
    ("av1-1-b8-05-mv.ivf", "motion vectors"),
    ("av1-1-b8-06-mfmv.ivf", "motion field projection"),
    (
        "av1-1-b8-16-intra_only-intrabc-extreme-dv.ivf",
        "intra-only frames, intra block copy at its limits",
    ),
    ("av1-1-b8-22-svc-L1T2.ivf", "two temporal layers"),
    ("av1-1-b8-22-svc-L2T1-2.ivf", "two spatial layers"),
    (
        "av1-1-b8-22-svc-L2T2-2.ivf",
        "two spatial and two temporal layers",
    ),
    ("av1-1-b8-23-film_grain-50.ivf", "film grain, 8 bits"),
    ("av1-1-b10-23-film_grain-50.ivf", "film grain, 10 bits"),
    ("av1-1-b8-24-monochrome.ivf", "monochrome, 8 bits"),
    ("av1-1-b10-24-monochrome.ivf", "monochrome, 10 bits"),
];

/// What a conformance stream may take to decode, on a loaded machine: a
/// pipeline the test starts runs through.
const BOUND: Timeout = Timeout::Start;

/// The streams of `STREAMS` decoded `parsed` or not, into a sink that
/// reads a video meta where `described`, whose frames are not the ones the
/// test set publishes -- or were not handed on as the sink reads them --
/// each with what was found; and a line on each stream, what the test
/// says of it.
fn differing(
    streams: &[(&str, &str)],
    parsed: bool,
    described: bool,
) -> (Vec<String>, Vec<String>) {
    let mut differing = Vec::new();
    let mut said = Vec::new();
    for (stream, exercises) in streams {
        let decoder = atomos();
        let (frames, ended) = decoded(
            &fixture(stream),
            parsed,
            described,
            &decoder,
            BOUND.duration(),
        );
        let expected = published(stream);
        let found: Vec<String> = frames.iter().map(common::Frame::md5).collect();
        let copied = counted(&decoder, "copied");
        let held = counted(&decoder, "held");
        said.push(format!(
            "{stream} ({exercises}), parsed {parsed}, described {described}: {} frames of {SOFTWARE}, {} published, {copied} copied, {held} held at the end, {:?}, {ended:?}",
            frames.len(),
            expected.len(),
            frames.first().map(|frame| (frame.format, frame.size)),
        ));
        let wanted = if described { 0 } else { frames.len() };
        if usize::try_from(copied) != Ok(wanted) || held != 0 {
            differing.push(format!("{stream}: {copied} copied, {held} held"));
        }
        if ended != Ended::Whole || found != expected {
            let first = found
                .iter()
                .zip(&expected)
                .position(|(one, other)| one != other);
            differing.push(format!(
                "{stream}: {ended:?}, first differing frame {first:?}"
            ));
        }
    }
    (differing, said)
}

/// Verifies: R22.18. Technique: partition. Oracle: specification.
#[test]
fn every_conformance_stream_decodes_in_dav1d_s_memory_to_the_frames_its_checksums_publish() {
    assert!(expected_count_is_whole(), "a fixture without its checksums");
    let (differing, said) = differing(STREAMS, true, true);
    println!("{}", said.join("\n"));
    assert!(
        differing.is_empty(),
        "decoded otherwise than published: {differing:?}"
    );
}

/// Verifies: R22.18. Technique: partition. Oracle: specification.
#[test]
fn every_conformance_stream_copied_for_a_sink_without_video_meta_is_the_frames_published() {
    let (differing, said) = differing(STREAMS, true, false);
    println!("{}", said.join("\n"));
    assert!(
        differing.is_empty(),
        "decoded otherwise than published: {differing:?}"
    );
}

/// Verifies: R22.18. Technique: partition. Oracle: specification.
#[test]
fn a_matroska_stream_decodes_without_a_parser_as_without_gstreamer_s_bad_set() {
    let matroska: Vec<(&str, &str)> = STREAMS
        .iter()
        .copied()
        .filter(|(stream, _)| {
            std::path::Path::new(stream)
                .extension()
                .is_some_and(|extension| extension == "mkv")
        })
        .collect();
    assert_eq!(matroska.len(), 2);
    let (differing, said) = differing(&matroska, false, true);
    println!("{}", said.join("\n"));
    assert!(
        differing.is_empty(),
        "decoded otherwise than published: {differing:?}"
    );
}

/// Whether every stream has its published checksums, at least one.
fn expected_count_is_whole() -> bool {
    STREAMS
        .iter()
        .all(|(stream, _)| !published(stream).is_empty())
}
