// SPDX-License-Identifier: GPL-3.0-or-later

//! The tests of the camera's pipeline: its recordings' spans, the ways
//! its frames take to the viewfinder, the pictures, the videos and the
//! codes read, and its failures, each against GStreamer's own elements.

#![cfg(test)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_camera_model::mode::{Choice, Encoding, Rate};
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_camera_model::path::{self as way, CONVERTERS, Drawing, Memory, Shown};
use atomos_encoding::codec::VideoCodec;
use atomos_encoding::encoder::POST_PROCESSOR;
use atomos_encoding::recording;
use atomos_encoding::unit::Unit;
use atomos_journal::Priority;
use atomos_journal::message::camera::Counted;
use atomos_qr::{CharacterSet, Segment};
use atomos_statistics::Sample;
use gstreamer::prelude::*;

use super::{
    CODE, Error, Failure, Frames, Kept, LONGEST_SIDE_READ, OFFERED, Owned, PART_INDEX, PART_PARITY,
    PART_TOTAL, Read, STALL_FLOOR, Span, TEXT, UNTAKEN, Uncopied, captured, carried, codes_branch,
    codes_of, configured, conversion, copied, counted, decoder, delivered, downloader, drawn,
    flow_failure, held, held_way, linked, made, needs_parser, owned, owned_at, played, plays,
    priority, recordable, roots, sample_taken, shielded, shown, stall_bound, stalled, turns_by,
    turns_on_card, uncopied_for_codes, untaken_bound, untaken_watched, withdrawn, withheld,
};
use crate::codes::tests::{drawn as picture, symbol};
use crate::codes::{Reasons, Unread};

/// Technique: decision table of the frame's time, the sound's first
/// sample and the microphone's silence. Oracle: the rule of
/// [`super::Beginning`] -- a picture begins no earlier than its sound, and
/// a microphone silent for `STALL_FLOOR` of the picture is not waited for.
#[test]
fn a_frame_is_withheld_until_the_sound_begins_unless_the_microphone_stays_silent() {
    let at = |milliseconds| Some(gstreamer::ClockTime::from_mseconds(milliseconds));
    let mut offered = None;
    // The sound not blocked -- no microphone, or it went on: never.
    assert!(!withheld(false, &mut offered, None, at(0), at(33)));
    assert_eq!(offered, None);
    // A frame without a time is never held, and sets no first frame.
    assert!(!withheld(true, &mut offered, None, None, None));
    assert_eq!(offered, None);
    // Before the first sample: held, the first frame's time kept.
    assert!(withheld(true, &mut offered, None, at(1_000), at(1_033)));
    assert_eq!(offered, at(1_000));
    assert!(withheld(true, &mut offered, None, at(5_999), at(6_032)));
    // Silent for the floor of the picture's time: taken without it.
    let silent = 1_000 + u64::try_from(STALL_FLOOR.as_millis()).unwrap_or(u64::MAX);
    assert!(!withheld(
        true,
        &mut offered,
        None,
        at(silent),
        at(silent + 33)
    ));
    // After the first sample: held only while it ends no later than it.
    let mut offered = None;
    assert!(withheld(true, &mut offered, at(500), at(400), at(500)));
    assert!(!withheld(true, &mut offered, at(500), at(480), at(513)));
    // A frame with a time but none of its end is taken.
    assert!(!withheld(true, &mut offered, at(500), at(480), None));
}

/// Technique: state transition of a recording, open and closed, before
/// and after its first frame. Oracle: [`super::Pipeline::stop_recording`]'s
/// rule -- a recording closed before its first frame takes none, one
/// begun counts on.
#[test]
fn a_recording_closed_before_its_first_frame_counts_none_and_one_begun_counts_on() {
    let at = |seconds| Some(gstreamer::ClockTime::from_seconds(seconds));
    let open = std::sync::atomic::AtomicBool::new(false);
    let closed = std::sync::atomic::AtomicBool::new(true);
    let span = Mutex::new(None);
    assert!(!counted(&span, &closed, at(1)));
    assert_eq!(*span.lock().expect("the span"), None);
    assert!(counted(&span, &open, at(1)));
    assert!(counted(&span, &closed, at(3)));
    assert_eq!(
        span.lock().expect("the span").map(Span::length),
        Some(gstreamer::ClockTime::from_seconds(2))
    );
}

/// Technique: decision table of the picture's beginning and the sample's
/// time. Oracle: the sound begins with the picture's first frame
/// ([`super::Beginning`]).
#[test]
fn a_sample_before_the_picture_s_first_frame_is_dropped_and_the_first_after_it_passes() {
    let at = |milliseconds| Some(gstreamer::ClockTime::from_mseconds(milliseconds));
    let lasting = at(20);
    // The picture begun with a frame at 1 s.
    let begun = Some(Span::with(None, at(1_000)));
    // No sample: passed on untouched.
    assert_eq!(sample_taken(None, begun), gstreamer::PadProbeReturn::Ok);
    // A picture that ended without a frame has no sound.
    assert_eq!(
        sample_taken(Some((at(0), lasting)), None),
        gstreamer::PadProbeReturn::Drop
    );
    // Before the first frame, ending no later than it: dropped.
    assert_eq!(
        sample_taken(Some((at(980), lasting)), begun),
        gstreamer::PadProbeReturn::Drop
    );
    // One without a time: passed, the probe kept.
    assert_eq!(
        sample_taken(Some((None, lasting)), begun),
        gstreamer::PadProbeReturn::Ok
    );
    // The first reaching into the picture: passed, the probe removed; so
    // is a picture whose frames carry no time.
    assert_eq!(
        sample_taken(Some((at(990), lasting)), begun),
        gstreamer::PadProbeReturn::Remove
    );
    assert_eq!(
        sample_taken(Some((at(0), None)), Some(Span::with(None, None))),
        gstreamer::PadProbeReturn::Remove
    );
}

#[test]
fn a_recording_runs_from_its_first_frame_to_its_last() {
    let second = |seconds| Some(gstreamer::ClockTime::from_seconds(seconds));
    let first = Span::with(None, second(5));
    assert_eq!(first.length(), gstreamer::ClockTime::ZERO);
    let later = Span::with(Some(first), second(7));
    assert_eq!(later.length(), gstreamer::ClockTime::from_seconds(2));
    // A frame stamped before the last, as a reordered one, moves
    // neither end back.
    assert_eq!(Span::with(Some(later), second(6)), later);
    // A frame that carries no time is recorded, and leaves the length.
    assert_eq!(Span::with(Some(later), None), later);
}

/// Equivalence class of frames without a presentation time (a source
/// that stamps none): the first begins the recording, so that its stop
/// finishes the file, and its length stands at nought until frames
/// with a time come.
#[test]
fn a_frame_without_a_time_begins_a_recording_of_no_length() {
    let untimed = Span::with(None, None);
    assert_eq!(untimed, Span { times: None });
    assert_eq!(untimed.length(), gstreamer::ClockTime::ZERO);
    assert_eq!(
        Span::with(Some(untimed), None).length(),
        gstreamer::ClockTime::ZERO
    );
    let timed = Span::with(Some(untimed), Some(gstreamer::ClockTime::from_seconds(3)));
    assert_eq!(timed.length(), gstreamer::ClockTime::ZERO);
    assert_eq!(
        Span::with(Some(timed), Some(gstreamer::ClockTime::from_seconds(4))).length(),
        gstreamer::ClockTime::from_seconds(1)
    );
}

/// The catalogue of encodings' containers held to `GStreamer` 1.26's
/// muxers (roadmap M22.213: what each container accepts): every
/// stream a container accepts, in its caps and fields, intersects a
/// sink pad template of the container's muxer. Example-based over the
/// catalogue's whole table, the oracle the muxers' own templates.
#[test]
fn every_container_s_muxer_takes_every_stream_the_catalogue_says_it_accepts() {
    use atomos_encoding::codec::Stream;
    use atomos_encoding::container::Container;

    atomos_gstreamer::start();
    if let Err(error) = atomos_gstreamer::started() {
        panic!("GStreamer does not start: {}", atomos_error::said(&error));
    }
    let mut checked = Vec::new();
    for container in Container::ALL {
        let Some(muxer) = container.muxer() else {
            continue;
        };
        let factory = gstreamer::ElementFactory::find(muxer)
            .unwrap_or_else(|| panic!("{muxer} is installed"));
        let templates: Vec<gstreamer::Caps> = factory
            .static_pad_templates()
            .into_iter()
            .filter(|template| template.direction() == gstreamer::PadDirection::Sink)
            .map(|template| template.caps())
            .collect();
        for stream in Stream::all()
            .into_iter()
            .filter(|stream| container.accepts(*stream))
        {
            let mut taken = caps(stream.caps());
            if let Some(structure) = taken.make_mut().structure_mut(0) {
                for (field, value) in stream.fields() {
                    structure.set(*field, *value);
                }
            }
            assert!(
                templates
                    .iter()
                    .any(|template| template.can_intersect(&taken)),
                "{muxer} takes {taken}"
            );
            checked.push((muxer, stream));
        }
    }
    assert!(checked.len() > Container::ALL.len(), "{checked:?}");
}

/// GStreamer started, as the camera starts it, before a test makes
/// anything of it: a buffer is made only once it is (gstreamer-rs refuses
/// one before), and a test of its own process may run first.
fn started() {
    atomos_gstreamer::start();
    if let Err(error) = atomos_gstreamer::started() {
        panic!("GStreamer does not start: {}", atomos_error::said(&error));
    }
}

/// The caps `written` in `GStreamer`'s own notation.
fn caps(written: &str) -> gstreamer::Caps {
    started();
    written
        .parse()
        .unwrap_or_else(|error| panic!("{written} is no caps: {}", atomos_error::said(&error)))
}

/// A pipeline `appsrc ! identity ! appsink`, playing: frames pushed in,
/// taken out, and the identity between the two ends of a part of a branch.
struct Through {
    /// The pipeline.
    graph: gstreamer::Pipeline,
    /// Its `appsrc`.
    source: gstreamer::Element,
    /// The identity between.
    between: gstreamer::Element,
    /// Its `appsink`.
    sink: gstreamer::Element,
}

impl Through {
    /// The pipeline, not yet playing.
    fn new() -> Self {
        let _ = caps("video/x-raw");
        let graph = gstreamer::parse::launch(
            "appsrc name=source caps=application/x-frame format=time \
             ! identity name=between ! appsink name=sink sync=false",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .downcast::<gstreamer::Pipeline>()
        .unwrap_or_else(|_| panic!("a pipeline"));
        let named = |name: &str| {
            graph
                .by_name(name)
                .unwrap_or_else(|| panic!("the pipeline has its {name}"))
        };
        let (source, between, sink) = (named("source"), named("between"), named("sink"));
        Self {
            graph,
            source,
            between,
            sink,
        }
    }

    /// The identity's pad `name`.
    fn pad(&self, name: &str) -> gstreamer::Pad {
        self.between
            .static_pad(name)
            .unwrap_or_else(|| panic!("identity has its {name} pad"))
    }

    /// Plays it.
    fn played(&self) {
        if let Err(error) = played(&self.graph) {
            panic!("{}", atomos_error::said(&error));
        }
    }

    /// Pushes `frame` in.
    fn push(&self, frame: &gstreamer::Buffer) {
        let _ = self
            .source
            .emit_by_name::<gstreamer::FlowReturn>("push-buffer", &[frame]);
    }

    /// The sample that came out, waiting `within` at most.
    fn taken(&self, within: gstreamer::ClockTime) -> Option<gstreamer::Sample> {
        self.sink
            .emit_by_name::<Option<gstreamer::Sample>>("try-pull-sample", &[&within])
    }

    /// The sample that came out, an answer's timeout at most.
    fn came(&self) -> gstreamer::Sample {
        self.taken(answer())
            .unwrap_or_else(|| panic!("a frame came out of the pipeline"))
    }

    /// The text of the error said on its bus, an answer's timeout at most.
    fn error(&self) -> String {
        let message = self
            .graph
            .bus()
            .and_then(|bus| bus.timed_pop_filtered(answer(), &[gstreamer::MessageType::Error]))
            .unwrap_or_else(|| panic!("an error is said on the bus"));
        match message.view() {
            gstreamer::MessageView::Error(error) => error.error().to_string(),
            _ => panic!("{message:?} is no error"),
        }
    }
}

impl Drop for Through {
    fn drop(&mut self) {
        let _ = self.graph.set_state(gstreamer::State::Null);
    }
}

/// An answer's timeout, as the pipeline's clock counts.
fn answer() -> gstreamer::ClockTime {
    gstreamer::ClockTime::from_nseconds(
        u64::try_from(
            atomos_testkit::timeout::Timeout::Answer
                .duration()
                .as_nanos(),
        )
        .unwrap_or(u64::MAX),
    )
}

/// A frame of `bytes`.
fn frame_of(bytes: &[u8]) -> gstreamer::Buffer {
    started();
    gstreamer::Buffer::from_slice(bytes.to_vec())
}

/// The bytes of `frame`.
fn bytes_of(frame: &gstreamer::BufferRef) -> Vec<u8> {
    frame
        .map_readable()
        .unwrap_or_else(|error| panic!("a frame maps: {}", atomos_error::said(&error)))
        .as_slice()
        .to_vec()
}

/// The picture of `kept` waiting first, which is `picture`, readied with
/// `through`'s source.
fn readied(kept: &mut Kept, picture: u64, through: &Through) {
    kept.ready(picture, through.source.clone(), caps("application/x-frame"));
}

/// A picture asked of `kept`, which has a frame: which it is.
fn asked(kept: &mut Kept) -> u64 {
    kept.wait()
        .unwrap_or_else(|| panic!("a picture is asked for once a frame came"))
}

/// The frame a picture of `through` came with, and that it was its only
/// one: its end follows it.
fn pictured(through: &Through) -> gstreamer::Buffer {
    let picture = through.came();
    let frame = picture
        .buffer_owned()
        .unwrap_or_else(|| panic!("the picture's sample holds its frame"));
    assert!(through.taken(answer()).is_none());
    assert!(through.sink.property::<bool>("eos"));
    frame
}

/// Verifies: M22.347. Technique: state-transition. Oracle: specification. Escape: ESC-18.
///
/// The frames that pass the tee are timed while the camera runs; the
/// first after a picture is asked for is kept for it as a copy of its own
/// -- the same bytes in other memory -- whether its pipeline plays before
/// that frame passes or after, handed to it with its end once both are
/// there; once the camera stopped a frame is taken by nothing.
/// Each frame taken while the camera runs is counted.
#[test]
fn the_frames_are_timed_and_the_next_is_copied_for_each_picture_waiting() {
    let start = Instant::now();
    let later = start + STALL_FLOOR;
    let mut kept = Kept::new(Frames::Lent);
    kept.keep(None, start);
    assert_eq!(kept.arrived, None);
    kept.keep(
        Some(&gstreamer::PadProbeData::Buffer(frame_of(&[1, 2, 3]))),
        start,
    );
    assert_eq!(kept.arrived, Some(start));
    // Played before its frame.
    let early = Through::new();
    early.played();
    let first = asked(&mut kept);
    readied(&mut kept, first, &early);
    assert_eq!(kept.waiting.len(), 1);
    let lent = frame_of(&[4, 5, 6, 7]);
    kept.keep(Some(&gstreamer::PadProbeData::Buffer(lent.clone())), later);
    assert_eq!(kept.arrived, Some(later));
    assert_eq!(kept.waiting.len(), 0);
    let copy = pictured(&early);
    assert_eq!(bytes_of(&copy), [4, 5, 6, 7]);
    assert!(
        roots(&copy).iter().all(|root| !roots(&lent).contains(root)),
        "the picture's frame lies in memory of its own"
    );
    // Played after its frame: the frame kept meanwhile is the one handed.
    let late = Through::new();
    late.played();
    let second = asked(&mut kept);
    let passed = frame_of(&[8, 9]);
    kept.keep(
        Some(&gstreamer::PadProbeData::Buffer(passed.clone())),
        later,
    );
    kept.keep(
        Some(&gstreamer::PadProbeData::Buffer(frame_of(&[10]))),
        later,
    );
    readied(&mut kept, second, &late);
    assert_eq!(kept.waiting.len(), 0);
    let copy = pictured(&late);
    assert_eq!(bytes_of(&copy), [8, 9]);
    assert!(
        roots(&copy)
            .iter()
            .all(|root| !roots(&passed).contains(root))
    );
    // Given up, or cut off before its pipeline played: handed nothing, not
    // the frame that passes after either.
    let given_up = Through::new();
    given_up.played();
    let forgotten = asked(&mut kept);
    kept.forget(forgotten);
    readied(&mut kept, forgotten, &given_up);
    let cut_off = Through::new();
    cut_off.played();
    let cut = asked(&mut kept);
    kept.waiting.clear();
    readied(&mut kept, cut, &cut_off);
    assert_eq!(kept.waiting.len(), 0);
    kept.keep(
        Some(&gstreamer::PadProbeData::Buffer(frame_of(&[11]))),
        later,
    );
    for through in [&given_up, &cut_off] {
        assert!(
            through
                .taken(gstreamer::ClockTime::from_mseconds(500))
                .is_none()
        );
    }
    assert_eq!(kept.received, 5);
    // Asked for as the camera stops: no frame is taken for it, and no
    // picture is asked for once it stopped.
    let mut stopped = Kept::new(Frames::Lent);
    stopped.arrived = Some(start);
    stopped.received = 7;
    let _ = asked(&mut stopped);
    stopped.stopped = true;
    assert_eq!(stopped.wait(), None);
    stopped.keep(
        Some(&gstreamer::PadProbeData::Buffer(frame_of(&[8]))),
        later,
    );
    assert_eq!(stopped.arrived, Some(start));
    assert!(
        stopped
            .waiting
            .iter()
            .all(|waiting| waiting.frame.is_none())
    );
    assert_eq!(stopped.received, 7);
}

/// Verifies: M22.347. Technique: partition. Oracle: specification.
///
/// A JPEG camera's frame, the decoder's, is kept for a picture as it is,
/// in its own memory, no copy; of a list of frames the last is kept.
#[test]
fn a_decoded_frame_is_kept_as_it_is_and_of_a_list_the_last() {
    let through = Through::new();
    through.played();
    let mut kept = Kept::new(Frames::Own);
    assert_eq!(kept.wait(), None, "no picture before the first frame");
    kept.keep(
        Some(&gstreamer::PadProbeData::Buffer(frame_of(&[9]))),
        Instant::now(),
    );
    let picture = asked(&mut kept);
    readied(&mut kept, picture, &through);
    let decoded = frame_of(&[1, 2]);
    let mut list = gstreamer::BufferList::new();
    {
        let into = list.make_mut();
        into.add(frame_of(&[0]));
        into.add(decoded.clone());
    }
    kept.keep(
        Some(&gstreamer::PadProbeData::BufferList(list)),
        Instant::now(),
    );
    let held = pictured(&through);
    assert_eq!(roots(&held), roots(&decoded));
}

/// Verifies: M22.347. Technique: fault-injection. Oracle: specification. Escape: ESC-18.
///
/// A frame that could not be copied fails the picture waiting for it,
/// said on its pipeline's bus with the reason.
#[test]
fn a_frame_that_cannot_be_copied_fails_the_picture_with_its_reason() {
    let through = Through::new();
    through.played();
    let unread = glib::BoolError::new(
        "its memory is mapped for writing",
        file!(),
        module_path!(),
        line!(),
    );
    delivered(&through.source, &caps("application/x-frame"), Err(&unread));
    assert_eq!(
        through.error(),
        "the camera's frame could not be copied for the picture: its memory is mapped for writing"
    );
}

/// Verifies: M22.347. Technique: partition. Oracle: specification.
///
/// A memory shared from another lies where that other lies: the root of
/// every share is the memory it was made from.
#[test]
fn a_shared_memory_lies_where_its_root_lies() {
    let _ = caps("video/x-raw");
    let memory = gstreamer::Memory::from_slice(vec![1_u8, 2, 3, 4]);
    let shared = memory.share(1..3).share(..1);
    let mut whole = gstreamer::Buffer::new();
    let mut part = gstreamer::Buffer::new();
    if let (Some(whole), Some(part)) = (whole.get_mut(), part.get_mut()) {
        whole.append_memory(memory);
        part.append_memory(shared);
    }
    assert_eq!(roots(&part), roots(&whole));
    assert_ne!(roots(&frame_of(&[1, 2, 3, 4])), roots(&whole));
}

/// Verifies: M22.347. Technique: decision-table. Oracle: specification. Escape: ESC-18.
///
/// Every branch that holds frames takes the one way, over whose the
/// frames are and which unit converts them: its queue first, the
/// conversion behind it, and a lent frame copied as it enters the queue
/// -- the pad the tee feeds -- where a decoder's is copied nowhere.
#[test]
fn a_branch_s_frames_are_copied_into_its_queue_and_converted_behind_it() {
    let _ = caps("video/x-raw");
    let named = |factory: &str, name: &str| {
        gstreamer::ElementFactory::make(factory)
            .name(name)
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    // The graphics processor's post-processor stands in by its name: no
    // build machine has VA.
    let units: [(&str, &[&str]); 2] = [
        ("graphics", &["vapostproc"]),
        ("processor", &["videoconvert", "videoflip"]),
    ];
    for whose in [Frames::Lent, Frames::Own] {
        for (unit, converting) in units {
            let queue = named("queue", "queue");
            let conversion = converting
                .iter()
                .map(|name| named("identity", name))
                .collect();
            let way = held_way(whose, queue.clone(), conversion)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let order: Vec<String> = way
                .elements
                .iter()
                .map(|element| element.name().to_string())
                .collect();
            let mut expected = vec!["queue"];
            expected.extend(converting);
            assert_eq!(order, expected, "{whose:?} on the {unit}");
            assert_eq!(way.entry.parent_element(), Some(queue.clone()));
            assert_eq!(
                way.copied,
                (whose == Frames::Lent).then(|| way.entry.clone()),
                "{whose:?} on the {unit}"
            );
        }
    }
}

/// Verifies: M22.347. Technique: partition. Oracle: specification. Escape: ESC-18.
///
/// Every lent frame leaving a pad that copies is a copy of its own, a
/// list's each; the pipeline's own frames leave as they came.
#[test]
fn every_lent_frame_leaves_a_copying_pad_as_a_copy_and_a_list_s_each() {
    let lent = Through::new();
    owned_at(Frames::Lent, &lent.pad("src"), Uncopied::posted());
    lent.played();
    let frame = frame_of(&[1, 2, 3]);
    lent.push(&frame);
    let sample = lent.came();
    let copy = sample
        .buffer()
        .unwrap_or_else(|| panic!("the sample holds its frame"));
    assert_eq!(bytes_of(copy), [1, 2, 3]);
    assert!(roots(copy).iter().all(|root| !roots(&frame).contains(root)));
    let frames = [frame_of(&[4]), frame_of(&[5, 6])];
    let mut list = gstreamer::BufferList::new();
    {
        let into = list.make_mut();
        for frame in &frames {
            into.add(frame.clone());
        }
    }
    let mut data = Some(gstreamer::PadProbeData::BufferList(list));
    copied(&mut data, Owned::copied)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let copies: Vec<gstreamer::Buffer> = carried(data.as_ref()).map(ToOwned::to_owned).collect();
    assert_eq!(copies.len(), 2);
    for (copy, frame) in copies.iter().zip(&frames) {
        assert_eq!(bytes_of(copy), bytes_of(frame));
        assert!(roots(copy).iter().all(|root| !roots(frame).contains(root)));
    }
    let own = Through::new();
    owned_at(Frames::Own, &own.pad("src"), Uncopied::posted());
    own.played();
    own.push(&frame);
    let sample = own.came();
    let passed = sample
        .buffer()
        .unwrap_or_else(|| panic!("the sample holds its frame"));
    assert_eq!(roots(passed), roots(&frame));
}

/// Verifies: M22.347. Technique: fault-injection. Oracle: specification. Escape: ESC-18.
///
/// Lent frames that could not be copied -- a buffer, and a list one of
/// whose frames could not -- go through the copying probe dropped, never
/// passed on lent, their failure said on the bus by the element they were
/// leaving, the first time alone; a frame that could be copied after them
/// passes.
#[test]
fn a_lent_frame_that_cannot_be_copied_is_dropped_and_said_once() {
    let through = Through::new();
    through.played();
    let pad = through.pad("src");
    let uncopied = Uncopied::posted();
    let unmappable = |frame: &gstreamer::BufferRef| {
        if frame.size() == 2 {
            Err(glib::BoolError::new(
                "its memory cannot be mapped",
                file!(),
                module_path!(),
                line!(),
            ))
        } else {
            Owned::copied(frame)
        }
    };
    let mut one = Some(gstreamer::PadProbeData::Buffer(frame_of(&[1, 2])));
    assert_eq!(
        owned(&pad, &mut one, &uncopied, unmappable),
        gstreamer::PadProbeReturn::Drop
    );
    let mut list = gstreamer::BufferList::new();
    {
        let into = list.make_mut();
        into.add(frame_of(&[3]));
        into.add(frame_of(&[4, 5]));
    }
    let lent = list.clone();
    let mut many = Some(gstreamer::PadProbeData::BufferList(list));
    assert_eq!(
        owned(&pad, &mut many, &uncopied, unmappable),
        gstreamer::PadProbeReturn::Drop
    );
    // The list stays as it was: nothing of it is passed on.
    let kept: Vec<Vec<usize>> = carried(many.as_ref()).map(roots).collect();
    let before: Vec<Vec<usize>> = lent.iter().map(roots).collect();
    assert_eq!(kept, before);
    assert_eq!(
        through.error(),
        "the camera's frame could not be copied: its memory cannot be mapped"
    );
    // A pad of no element has nobody to say it by: dropped all the same.
    let unparented = gstreamer::Pad::builder(gstreamer::PadDirection::Src).build();
    let mut alone = Some(gstreamer::PadProbeData::Buffer(frame_of(&[7, 8])));
    assert_eq!(
        owned(&unparented, &mut alone, &Uncopied::posted(), unmappable),
        gstreamer::PadProbeReturn::Drop
    );
    // Neither a buffer nor a list: nothing to copy.
    assert!(copied(&mut None, Owned::copied).is_ok());
    let mut copyable = Some(gstreamer::PadProbeData::Buffer(frame_of(&[6])));
    assert_eq!(
        owned(&pad, &mut copyable, &uncopied, unmappable),
        gstreamer::PadProbeReturn::Ok
    );
    assert!(
        through
            .graph
            .bus()
            .and_then(|bus| bus.pop_filtered(&[gstreamer::MessageType::Error]))
            .is_none()
    );
}

/// Verifies: REQ-QR-11. Technique: fault-injection. Oracle: specification. Escape: ESC-18.
///
/// A frame the codes' branch could not copy is a frame not read, said
/// once, as the reader says a frame it could not map.
#[test]
fn a_frame_the_codes_branch_cannot_copy_is_said_as_one_not_read() {
    let reasons = Arc::new(Mutex::new(Reasons::default()));
    let unread = glib::BoolError::new("no memory", file!(), module_path!(), line!());
    uncopied_for_codes(&reasons).dropped(&Through::new().pad("src"), &unread);
    let said = reasons
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .say(&Unread::Unmapped(unread));
    assert!(said.is_none(), "the reason was said once already");
}

/// Boundary values of the stall's bound: the floor holds for every
/// camera of at least 5 frames a second, 25 frame periods above it --
/// at 5 a second exactly the floor --, and a rate of no frames, which
/// no mode has, is held to the floor.
#[test]
fn a_camera_stalls_after_its_frame_periods_and_never_before_the_floor() {
    let rate = |numerator, denominator| Rate {
        numerator,
        denominator,
    };
    assert_eq!(stall_bound(rate(30, 1)), STALL_FLOOR);
    assert_eq!(stall_bound(rate(60_000, 1001)), STALL_FLOOR);
    assert_eq!(stall_bound(rate(5, 1)), STALL_FLOOR);
    assert_eq!(stall_bound(rate(4, 1)), Duration::from_millis(6250));
    assert_eq!(stall_bound(rate(1, 2)), Duration::from_secs(50));
    assert_eq!(stall_bound(rate(0, 1)), STALL_FLOOR);
    assert_eq!(
        stalled(Duration::from_millis(6250)).to_string(),
        "the camera's stream stopped: no frame came for 7 s"
    );
    // The pipeline's own words are said whole, never as GStreamer's; an
    // error of GStreamer's is its cause, whose text the kit's journal
    // withholds (REQ-SEC-250).
    let own = stalled(STALL_FLOOR);
    assert_eq!(
        atomos_desktop_kit::journal::said(&own),
        "the camera's stream stopped: no frame came for 5 s"
    );
    let foreign = Failure::Foreign(glib::Error::new(
        gstreamer::ResourceError::Write,
        "Could not write to file \"/home/ada/Pictures/Camera/quillwort.jpg\".",
    ));
    let said = atomos_desktop_kit::journal::said(&foreign);
    assert!(
        said.starts_with("an error of GStreamer's: ") && said.ends_with(" (its text withheld)"),
        "{said}"
    );
    assert!(!said.contains("quillwort"), "{said}");
}

#[test]
fn each_orientation_is_drawn_as_the_paintable_turns_after_its_mirror() {
    let table: Vec<(u32, bool, &str)> = [false, true]
        .into_iter()
        .flat_map(|mirrored| {
            Rotation::ALL.map(|rotation| {
                (
                    rotation.degrees(),
                    mirrored,
                    drawn(Orientation { rotation, mirrored }),
                )
            })
        })
        .collect();
    assert_eq!(
        table,
        [
            (0, false, "rotate-0"),
            (90, false, "rotate-270"),
            (180, false, "rotate-180"),
            (270, false, "rotate-90"),
            (0, true, "flip-rotate-0"),
            (90, true, "flip-rotate-90"),
            (180, true, "flip-rotate-180"),
            (270, true, "flip-rotate-270"),
        ]
    );
}

#[test]
fn frames_of_another_memory_alone_are_brought_to_system_memory() {
    for system in [
        "video/x-raw, format=(string)YUY2",
        "video/x-raw(memory:SystemMemory), format=(string)NV12",
        "video/x-raw(memory:SystemMemory, meta:GstVideoOverlayComposition), format=(string)BGRx",
    ] {
        assert_eq!(downloader(&caps(system)), None, "{system}");
    }
    for foreign in [
        "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)NV12:0x0100000000000002",
        "video/x-raw(memory:VAMemory), format=(string)NV12",
        "video/x-raw(memory:VAMemory, meta:GstVideoOverlayComposition), format=(string)NV12",
    ] {
        assert_eq!(downloader(&caps(foreign)), Some("vapostproc"), "{foreign}");
    }
}

#[test]
fn a_capture_s_frames_are_converted_and_turned_and_fetched_from_the_graphics_processor_where_needed()
 {
    let turned = Orientation {
        rotation: Rotation::Half,
        mirrored: false,
    };
    let names = |elements: &[gstreamer::Element]| -> Vec<String> {
        elements
            .iter()
            .filter_map(|element| element.factory().map(|factory| factory.name().to_string()))
            .collect()
    };
    let plain = captured(
        &caps("video/x-raw, format=(string)YUY2"),
        turned,
        Unit::Processor,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(names(&plain), ["videoconvert", "videoflip"]);
    assert_eq!(
        plain[1].property::<gstreamer_video::VideoOrientationMethod>("video-direction"),
        gstreamer_video::VideoOrientationMethod::_180
    );
    // The graphics processor's frames need VA's post-processor, which
    // only a machine with a VA driver has.
    let tiled = caps("video/x-raw(memory:VAMemory), format=(string)NV12");
    match (
        captured(&tiled, turned, Unit::Processor),
        gstreamer::ElementFactory::find("vapostproc"),
    ) {
        (Ok(elements), Some(_)) => {
            assert_eq!(
                names(&elements),
                ["vapostproc", "videoconvert", "videoflip"]
            );
        }
        (Err(Error::Built(_)), None) => {}
        (result, factory) => panic!("{result:?} with vapostproc {factory:?}"),
    }
}

/// The graphics processor's encoder is fed by VA's post-processor
/// alone, which turns the frames on the card, from every memory --
/// where the machine has a VA driver; without one, the branch is not
/// built, and says why.
#[test]
fn a_card_s_encoder_is_fed_and_turned_by_the_post_processor_alone() {
    let turned = Orientation {
        rotation: Rotation::Quarter,
        mirrored: false,
    };
    for memory in [
        "video/x-raw, format=(string)YUY2",
        "video/x-raw(memory:DMABuf), format=(string)DMA_DRM",
        "video/x-raw(memory:VAMemory), format=(string)NV12",
    ] {
        match (
            captured(&caps(memory), turned, Unit::Graphics),
            gstreamer::ElementFactory::find("vapostproc"),
        ) {
            (Ok(elements), Some(_)) => {
                let [post] = elements.as_slice() else {
                    panic!("{memory}: {elements:?}");
                };
                // A driver that does not turn puts the direction back,
                // and the window records on the processor instead.
                if turns_on_card(turned) {
                    assert_eq!(
                        post.property::<gstreamer_video::VideoOrientationMethod>("video-direction"),
                        gstreamer_video::VideoOrientationMethod::_90l,
                        "{memory}"
                    );
                }
            }
            (Err(Error::Built(error)), None) => {
                let said = atomos_error::said(&error);
                assert!(said.contains("vapostproc"), "{said}");
            }
            (result, factory) => panic!("{memory}: {result:?} with vapostproc {factory:?}"),
        }
    }
    // A camera that needs no turn asks the post-processor for none.
    match (
        captured(
            &caps("video/x-raw, format=(string)YUY2"),
            Orientation::default(),
            Unit::Graphics,
        ),
        gstreamer::ElementFactory::find("vapostproc"),
    ) {
        (Ok(elements), Some(_)) => {
            assert_eq!(elements.len(), 1);
            assert_eq!(
                elements[0].property::<gstreamer_video::VideoOrientationMethod>("video-direction"),
                gstreamer_video::VideoOrientationMethod::Identity
            );
        }
        (Err(Error::Built(_)), None) => {}
        (result, factory) => panic!("{result:?} with vapostproc {factory:?}"),
    }
}

#[test]
fn an_element_is_configured_with_its_settings_read_as_its_properties_types() {
    atomos_gstreamer::start();
    if let Err(error) = atomos_gstreamer::started() {
        panic!("GStreamer does not start: {}", atomos_error::said(&error));
    }
    let queue = configured(
        "queue",
        &[
            ("max-size-buffers", "3".to_owned()),
            ("leaky", "downstream".to_owned()),
            ("silent", "true".to_owned()),
            ("max-size-time", "5".to_owned()),
        ],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(queue.property::<u32>("max-size-buffers"), 3);
    assert!(queue.property::<bool>("silent"));
    assert_eq!(queue.property::<u64>("max-size-time"), 5);
    assert_eq!(
        queue
            .property_value("leaky")
            .serialize()
            .map(|text| text.to_string())
            .ok()
            .as_deref(),
        Some("downstream")
    );
    match configured("queue", &[("nothing-of-a-queue", "1".to_owned())]) {
        Err(Error::Unset {
            element: "queue",
            property: "nothing-of-a-queue",
            value,
        }) => assert_eq!(value, "1"),
        other => panic!("{other:?}"),
    }
    match configured("queue", &[("max-size-buffers", "many".to_owned())]) {
        Err(error @ Error::Unset { .. }) => {
            assert_eq!(error.to_string(), "queue takes no max-size-buffers of many");
        }
        other => panic!("{other:?}"),
    }
    match configured("queue", &[("current-level-buffers", "1".to_owned())]) {
        Err(Error::Unset {
            property: "current-level-buffers",
            ..
        }) => {}
        other => panic!("a property only read is no setting: {other:?}"),
    }
    match configured("atomos-no-such-element", &[]) {
        Err(Error::Built(error)) => {
            let said = atomos_error::said(&error);
            assert!(said.contains("atomos-no-such-element"), "{said}");
        }
        other => panic!("{other:?}"),
    }
}

/// What plays a codec is what the registry ranks for players: the
/// codec plays where such a decoder is installed, and an unranked one
/// plays nothing.
#[test]
fn a_codec_plays_where_a_decoder_ranked_for_players_takes_it() {
    atomos_gstreamer::start();
    if let Err(error) = atomos_gstreamer::started() {
        panic!("GStreamer does not start: {}", atomos_error::said(&error));
    }
    let ranked = |caps: &gstreamer::Caps| {
        gstreamer::Registry::get()
            .features(gstreamer::ElementFactory::static_type())
            .into_iter()
            .filter_map(|feature| feature.downcast::<gstreamer::ElementFactory>().ok())
            .filter(|factory| {
                factory.has_type(
                    gstreamer::ElementFactoryType::DECODER
                        | gstreamer::ElementFactoryType::MEDIA_VIDEO,
                ) && factory.rank() >= gstreamer::Rank::MARGINAL
            })
            .any(|factory| factory.can_sink_any_caps(caps))
    };
    let opaque = |codec: VideoCodec| {
        gstreamer::Caps::builder(codec.caps())
            .field("codec-alpha", false)
            .build()
    };
    for codec in VideoCodec::ALL {
        assert_eq!(plays(codec), ranked(&opaque(codec)), "{codec:?}");
    }
    // A decoder of streams with an alpha channel alone takes the bare
    // codec, and plays no camera's video.
    if let Some(alpha) = gstreamer::ElementFactory::find("vp9alphadecodebin") {
        assert!(alpha.can_sink_any_caps(&gstreamer::Caps::new_empty_simple("video/x-vp9")));
        assert!(!alpha.can_sink_any_caps(&opaque(VideoCodec::Vp9)));
    }
    // libvpx's decoder of VP9 ranked out, as atomos-modules' `media`
    // ranks it on every desktop image: VP9 plays only by another one.
    // What is seen is asserted once the rank is back, so that no other
    // test meets it lowered.
    let vp9 = gstreamer::ElementFactory::find("vp9dec")
        .unwrap_or_else(|| panic!("the good set's vp9dec is installed"));
    let before = vp9.rank();
    let played = plays(VideoCodec::Vp9);
    vp9.set_rank(gstreamer::Rank::NONE);
    let unranked = (plays(VideoCodec::Vp9), ranked(&opaque(VideoCodec::Vp9)));
    vp9.set_rank(before);
    assert_eq!(unranked.0, unranked.1);
    assert_eq!(plays(VideoCodec::Vp9), played);
}

/// A processor's encoder is handed 8-bit I420 for the whole video; the
/// card's encoder whatever the post-processor hands it.
#[test]
fn a_processor_s_encoder_is_held_in_its_format_and_the_card_s_in_none() {
    atomos_gstreamer::start();
    if let Err(error) = atomos_gstreamer::started() {
        panic!("GStreamer does not start: {}", atomos_error::said(&error));
    }
    assert_eq!(
        held(Unit::Processor),
        caps("video/x-raw, format=(string)I420")
    );
    assert!(held(Unit::Graphics).is_any());
}

/// A branch's failure is the branch's alone: the tee hears its buffer
/// taken, and the camera's stream goes on; a flushing, an end and an
/// unlinked pad pass as they are.
#[test]
fn a_branch_s_failure_is_heard_by_the_tee_as_taken() {
    use gstreamer::{FlowError, FlowSuccess};
    for failed in [
        FlowError::NotNegotiated,
        FlowError::Error,
        FlowError::NotSupported,
    ] {
        let mut told = None;
        assert_eq!(
            shielded(Err(failed), |error| told = Some(error)),
            Ok(FlowSuccess::Ok),
            "{failed:?}"
        );
        assert_eq!(told, Some(failed));
    }
    let unheard = |error: FlowError| {
        panic!(
            "said as the branch's failure: {}",
            atomos_error::said(&error)
        )
    };
    for passed in [FlowError::Flushing, FlowError::Eos, FlowError::NotLinked] {
        assert_eq!(shielded(Err(passed), unheard), Err(passed));
    }
    assert_eq!(shielded(Ok(FlowSuccess::Ok), unheard), Ok(FlowSuccess::Ok));
}

/// Verifies: REQ-SEC-250. A branch's failure keeps the flow's reason in
/// GStreamer's code, which the journal says, its text withheld (decision
/// table: each failure a branch says; oracle: `gsterror.h`'s codes for
/// caps not agreed and an operation not supported).
#[test]
fn a_branch_s_failure_keeps_its_reason_in_gstreamer_s_code() {
    use gstreamer::FlowError;
    for (failed, code) in [
        (FlowError::NotNegotiated, "GST_CORE_ERROR_NEGOTIATION"),
        (FlowError::NotSupported, "GST_CORE_ERROR_NOT_IMPLEMENTED"),
        (FlowError::Error, "GST_STREAM_ERROR_FAILED"),
    ] {
        let error = flow_failure(failed);
        assert_eq!(
            atomos_desktop_kit::journal::said(&error),
            format!("{code} (its text withheld)"),
            "{failed:?}"
        );
        assert!(
            error
                .message()
                .starts_with("the recording's branch failed: "),
            "{failed:?}"
        );
    }
}

#[test]
fn a_turn_is_the_card_s_where_none_is_needed_or_its_post_processor_turns() {
    atomos_gstreamer::start();
    if let Err(error) = atomos_gstreamer::started() {
        panic!("GStreamer does not start: {}", atomos_error::said(&error));
    }
    assert!(turns_on_card(Orientation::default()));
    // Every direction of a camera, kept by `GStreamer`'s own flip.
    for rotation in [
        Rotation::Upright,
        Rotation::Quarter,
        Rotation::Half,
        Rotation::ThreeQuarters,
    ] {
        for mirrored in [false, true] {
            let orientation = Orientation { rotation, mirrored };
            assert!(turns_by("videoflip", orientation), "{orientation:?}");
        }
    }
    let turned = Orientation {
        rotation: Rotation::Half,
        mirrored: false,
    };
    // No `video-direction`, no element: no turn.
    assert!(!turns_by("queue", turned));
    assert!(!turns_by("atomosnosuchelement", turned));
    // The post-processor turns where it keeps the direction once its
    // driver is open; a machine without a VA driver has none.
    assert_eq!(turns_on_card(turned), turns_by("vapostproc", turned));
    if gstreamer::ElementFactory::find("vapostproc").is_none() {
        assert!(!turns_on_card(turned));
    }
}

/// Verifies: REQ-QR-4. Technique: partition. Oracle: specification.
///
/// The codes' branch reads frames in system memory as they come, and
/// brings the graphics processor's to it behind its valve and its
/// rate alone, by VA's post-processor, which only a machine with a VA
/// driver has.
#[test]
fn the_codes_branch_downloads_behind_its_valve_and_only_another_memory() {
    let names = |elements: &[gstreamer::Element]| -> Vec<String> {
        elements
            .iter()
            .filter_map(|element| element.factory().map(|factory| factory.name().to_string()))
            .collect()
    };
    let reasons = Arc::new(Mutex::new(Reasons::default()));
    let plain = codes_branch(
        &caps("video/x-raw, format=(string)YUY2"),
        Frames::Own,
        &reasons,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        names(&plain),
        [
            "valve",
            "queue",
            "videorate",
            "videoconvert",
            "videoscale",
            "capsfilter",
            "fakesink"
        ]
    );
    assert!(plain[0].property::<bool>("drop"));
    let decoded = caps("video/x-raw(memory:VAMemory), format=(string)NV12");
    match (
        codes_branch(&decoded, Frames::Own, &reasons),
        gstreamer::ElementFactory::find("vapostproc"),
    ) {
        (Ok(elements), Some(_)) => {
            assert_eq!(
                names(&elements),
                [
                    "valve",
                    "queue",
                    "videorate",
                    "vapostproc",
                    "videoconvert",
                    "videoscale",
                    "capsfilter",
                    "fakesink"
                ]
            );
        }
        (Err(Error::Built(_)), None) => {}
        (result, factory) => panic!("{result:?} with vapostproc {factory:?}"),
    }
}

/// Verifies: REQ-QR-12, REQ-QR-6. Technique: partition. Oracle: relation.
///
/// A code's message carries its text and its part whole, through its
/// structure and back; one without its text, or with a part's fields
/// not all three of their type, is no code.
#[test]
fn a_code_s_message_carries_its_text_and_its_part_whole() {
    let _ = caps("video/x-raw");
    let part = atomos_qr::Part {
        index: 15,
        total: 16,
        parity: 0xff,
    };
    for read in [
        Read {
            text: "WIFI:T:WPA;S:atomos;P:camera;;".to_owned(),
            part: None,
        },
        Read {
            text: "\u{70b9}\u{fffd}".to_owned(),
            part: Some(part),
        },
    ] {
        let structure = read.structure();
        assert_eq!(structure.name(), CODE);
        assert_eq!(Read::of(&structure), Some(read));
    }
    assert_eq!(Read::of(&gstreamer::Structure::new_empty(CODE)), None);
    let partial = gstreamer::Structure::builder(CODE)
        .field(TEXT, "a")
        .field(PART_INDEX, 1_u8)
        .build();
    assert_eq!(Read::of(&partial), None);
    let mistyped = gstreamer::Structure::builder(CODE)
        .field(TEXT, "a")
        .field(PART_INDEX, 1_u32)
        .field(PART_TOTAL, 2_u8)
        .field(PART_PARITY, 0_u8)
        .build();
    assert_eq!(Read::of(&mistyped), None);
}

/// The caps of a frame of `GRAY8`, `width` by `height`.
fn grey(width: usize, height: usize) -> gstreamer::Caps {
    caps(&format!(
        "video/x-raw, format=(string)GRAY8, width=(int){width}, height=(int){height}, \
         framerate=(fraction)5/1, pixel-aspect-ratio=(fraction)1/1"
    ))
}

/// The link the tests' codes hold.
const LINK: &str = "https://example.org/atomos";

/// Verifies: REQ-QR-4. Technique: partition. Oracle: specification.
///
/// A frame's rows are read at the stride and from the offset its video
/// meta says -- rows padded far beyond the stride its caps give, two
/// rows of them before its first --; the same bytes read by the caps
/// alone do not hold the code.
#[test]
fn a_frame_is_read_at_the_stride_and_offset_its_video_meta_says() {
    let _ = caps("video/x-raw");
    let link = symbol(&[Segment::bytes(LINK.as_bytes())]);
    let side = (link.side() + 8) * 3;
    let stride = side + 61;
    let offset = 2 * stride;
    let mut pixels = vec![0_u8; offset + stride * side];
    picture(&link, 3, &mut pixels, offset, stride, 0);
    let number = |value: usize| {
        u32::try_from(value).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let signed =
        i32::try_from(stride).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut meta = gstreamer::Buffer::from_mut_slice(pixels.clone());
    gstreamer_video::VideoMeta::add_full(
        meta.make_mut(),
        gstreamer_video::VideoFrameFlags::empty(),
        gstreamer_video::VideoFormat::Gray8,
        number(side),
        number(side),
        &[offset],
        &[signed],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read = |buffer: &gstreamer::Buffer| -> Vec<String> {
        codes_of(buffer, Some(grey(side, side)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into_iter()
            .flatten()
            .map(|code| String::from_utf8_lossy(&code.payload.bytes()).into_owned())
            .collect()
    };
    assert_eq!(read(&meta), [LINK]);
    assert_eq!(
        read(&gstreamer::Buffer::from_mut_slice(pixels)),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-QR-11, REQ-QR-2. Technique: boundary. Oracle: specification.
///
/// A frame without caps, under caps of no video, smaller than its caps
/// say, or longer than the reader takes is said why, each by its
/// reason; one at the reader's bound is read.
#[test]
fn a_frame_that_cannot_be_read_says_why() {
    let _ = caps("video/x-raw");
    let blank = |size: usize| gstreamer::Buffer::from_mut_slice(vec![255_u8; size]);
    assert!(matches!(
        codes_of(&blank(16), None),
        Err(Unread::Uncapped(_))
    ));
    let sound = caps(
        "audio/x-raw, format=(string)S16LE, rate=(int)48000, channels=(int)2, \
         layout=(string)interleaved",
    );
    assert!(matches!(
        codes_of(&blank(16), Some(sound)),
        Err(Unread::Uncapped(_))
    ));
    assert!(matches!(
        codes_of(&blank(4), Some(grey(64, 64))),
        Err(Unread::Unmapped(_))
    ));
    let longest = atomos_qr::LONGEST_SIDE;
    assert!(matches!(
        codes_of(&blank(longest + 4), Some(grey(longest + 1, 1))),
        Err(Unread::Refused(atomos_qr::Refused::TooLarge { width, height: 1, .. })) if width == longest + 1
    ));
    assert!(matches!(
        codes_of(&blank(longest), Some(grey(longest, 1))),
        Ok(codes) if codes.is_empty()
    ));
}

/// Verifies: REQ-QR-2, REQ-QR-11. Technique: boundary. Oracle: specification.
///
/// A frame whose video meta gives a stride shorter than its row --
/// one byte short, nought, or negative, its rows running upwards -- is
/// refused as the reader refuses it, saying the stride read and the
/// row, before its plane is mapped; one whose rows at its stride are
/// more bytes than a plane is mapped as is not mapped; a stride of the
/// row's width exactly is read.
#[test]
fn a_frame_whose_stride_is_shorter_than_its_row_is_refused_before_it_is_mapped() {
    let _ = caps("video/x-raw");
    let (width, height) = (64_usize, 4_usize);
    // A frame of `rows` rows of `width` white pixels, its video meta
    // saying `stride`.
    let read = |stride: i32, rows: usize| {
        let rows_u32 =
            u32::try_from(rows).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut frame = gstreamer::Buffer::from_mut_slice(vec![255_u8; width * rows]);
        gstreamer_video::VideoMeta::add_full(
            frame.make_mut(),
            gstreamer_video::VideoFrameFlags::empty(),
            gstreamer_video::VideoFormat::Gray8,
            64,
            rows_u32,
            &[0],
            &[stride],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        codes_of(&frame, Some(grey(width, rows)))
    };
    for (stride, read_as) in [(63, 63), (0, 0), (-64, 0), (-1, 0), (i32::MIN, 0)] {
        assert!(
            matches!(
                read(stride, height),
                Err(Unread::Refused(atomos_qr::Refused::StrideShorterThanRow { stride, width: 64 }))
                    if stride == read_as
            ),
            "a stride of {stride}"
        );
    }
    // 4096 rows at 2^20 bytes are 2^32 bytes, one past what 32 bits
    // count.
    assert!(matches!(read(1 << 20, 4096), Err(Unread::Unmapped(_))));
    assert!(matches!(read(64, height), Ok(codes) if codes.is_empty()));
}

/// Verifies: REQ-QR-4, REQ-QR-11, REQ-QR-12. Technique: scenario. Oracle: specification.
///
/// The codes' branch reads a frame of 3840 by 2160 scaled down to
/// [`LONGEST_SIDE_READ`] a side, its aspect kept: the code of a link in
/// it is posted as its text, and the code beside it whose text does
/// not convert from its character set is said, and not posted.
#[test]
fn a_large_frame_is_read_scaled_down_and_a_code_not_shown_says_why() {
    let _ = caps("video/x-raw");
    let (width, height) = (3840, 2160);
    let mut pixels = vec![255_u8; width * height];
    let link = symbol(&[Segment::bytes(LINK.as_bytes())]);
    let foreign = symbol(&[
        Segment::eci(CharacterSet::Ascii),
        Segment::bytes(&[0xe9, 0x41]),
    ]);
    let first = picture(&link, 40, &mut pixels, 200 * width, width, 200);
    picture(&foreign, 40, &mut pixels, 200 * width, width, 400 + first);
    let reasons = Arc::new(Mutex::new(Reasons::default()));
    let luminance = caps("video/x-raw, format=(string)GRAY8");
    let branch = codes_branch(&luminance, Frames::Lent, &reasons)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    branch[0].set_property("drop", false);
    let camera = gstreamer::ElementFactory::make("appsrc")
        .property("caps", grey(width, height))
        .property_from_str("format", "time")
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pipeline = gstreamer::Pipeline::new();
    pipeline
        .add_many(std::iter::once(&camera).chain(&branch))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    gstreamer::Element::link_many(std::iter::once(&camera).chain(&branch))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    pipeline
        .set_state(gstreamer::State::Playing)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut frame = gstreamer::Buffer::from_mut_slice(pixels);
    frame.make_mut().set_pts(gstreamer::ClockTime::ZERO);
    let pushed = camera.emit_by_name::<gstreamer::FlowReturn>("push-buffer", &[&frame]);
    assert_eq!(pushed, gstreamer::FlowReturn::Ok);
    let _ = camera.emit_by_name::<gstreamer::FlowReturn>("end-of-stream", &[]);
    // Every code posted before the stream's end.
    let bus = pipeline
        .bus()
        .unwrap_or_else(|| panic!("a pipeline has a bus"));
    let mut reads = Vec::new();
    let ended = loop {
        let message = bus.timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(60),
            &[
                gstreamer::MessageType::Application,
                gstreamer::MessageType::Eos,
                gstreamer::MessageType::Error,
            ],
        );
        let read = message
            .as_ref()
            .and_then(|message| message.structure())
            .and_then(Read::of);
        match read {
            Some(read) => reads.push(read),
            None => break message,
        }
    };
    let received = branch
        .last()
        .and_then(|sink| sink.static_pad("sink"))
        .and_then(|pad| pad.current_caps());
    let _ = pipeline.set_state(gstreamer::State::Null);
    assert_eq!(
        ended.as_ref().map(|message| message.type_()),
        Some(gstreamer::MessageType::Eos),
        "{ended:?}"
    );
    assert_eq!(
        reads,
        [Read {
            text: LINK.to_owned(),
            part: None
        }]
    );
    let size = received
        .as_ref()
        .and_then(|caps| caps.structure(0))
        .map(|structure| {
            (
                structure.get::<i32>("width").ok(),
                structure.get::<i32>("height").ok(),
            )
        });
    // 16 by 9, as the camera's frame.
    assert_eq!(
        size,
        Some((Some(LONGEST_SIDE_READ), Some(LONGEST_SIDE_READ * 9 / 16)))
    );
    // The code that did not convert was said: its reason is said already.
    let source = glib::convert(&[0xe9, 0x41], "UTF-8", CharacterSet::Ascii.word())
        .expect_err("0xE9 is no ASCII");
    let unconverted = Unread::Unconverted {
        character_set: CharacterSet::Ascii,
        source,
    };
    assert_eq!(
        reasons
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .say(&unconverted),
        None
    );
}

/// VA-API's decoder of JPEG (its sink template in `GStreamer` 1.26)
/// takes a camera's JPEG only parsed; `jpegdec` takes it as it is.
#[test]
fn a_decoder_that_asks_for_what_the_headers_say_is_fed_parsed() {
    let sent = caps("image/jpeg, width=(int)1280, height=(int)720, framerate=(fraction)30/1");
    let graphics = caps(
        "image/jpeg, sof-marker=(int)0, colorspace=(string){ sYUV, GRAY }, \
         sampling=(string){ YCbCr-4:2:0, YCbCr-4:2:2, YCbCr-4:4:4, GRAYSCALE }, \
         width=(int)[ 1, 16384 ], height=(int)[ 1, 16384 ], \
         interlace-mode=(string)progressive",
    );
    assert!(needs_parser(&sent, &graphics));
    assert!(!needs_parser(&sent, &caps("image/jpeg")));
    let parsed = caps(
        "image/jpeg, sof-marker=(int)0, colorspace=(string)sYUV, \
         sampling=(string)YCbCr-4:2:2, width=(int)1280, height=(int)720, \
         interlace-mode=(string)progressive, framerate=(fraction)30/1",
    );
    assert!(!needs_parser(&parsed, &graphics));
}

#[test]
fn a_raw_camera_has_no_decoder_and_a_jpeg_camera_the_first_installed() {
    let raw = Choice {
        encoding: Encoding::Raw,
        format: Some("YUY2".to_owned()),
        width: 640,
        height: 480,
        rate: Rate::new(30, 1).unwrap_or_else(|| panic!("30/1 is a rate")),
    };
    let _ = caps("video/x-raw");
    let decoders = [
        ("atomosnosuchjpegdecoder", Unit::Graphics),
        ("jpegdec", Unit::Processor),
    ];
    assert_eq!(decoder(&raw, &decoders), None);
    let jpeg = Choice {
        encoding: Encoding::Jpeg,
        format: None,
        ..raw
    };
    assert_eq!(
        decoder(&jpeg, &decoders),
        Some(("jpegdec", Unit::Processor))
    );
    assert_eq!(decoder(&jpeg, &decoders[..1]), None);
}

#[test]
fn a_way_the_processor_works_on_is_a_notice_and_one_it_does_not_information() {
    let direct = way::Path {
        sent: "YUY2".to_owned(),
        decoder: None,
        fed: Memory::Dmabuf,
        converter: None,
        shown: Shown::Dmabuf("YUYV".to_owned()),
        drawing: Drawing::Graphics,
    };
    assert_eq!(priority(&direct), Priority::Info);
    let converted = way::Path {
        converter: Some(Unit::Processor),
        shown: Shown::System("BGRx".to_owned()),
        ..direct.clone()
    };
    assert_eq!(priority(&converted), Priority::Notice);
    let software = way::Path {
        drawing: Drawing::Software,
        ..direct
    };
    assert_eq!(priority(&software), Priority::Notice);
}

/// Equivalence classes of the sink's caps: a DMA-BUF, a texture,
/// system memory, caps without a format, none.
#[test]
fn what_the_viewfinder_s_sink_received_is_read_from_its_caps() {
    assert_eq!(
        shown(&caps(
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV"
        )),
        Some(Shown::Dmabuf("YUYV".to_owned()))
    );
    assert_eq!(
        shown(&caps("video/x-raw(memory:GLMemory), format=(string)RGBA")),
        Some(Shown::Texture("RGBA".to_owned()))
    );
    assert_eq!(
        shown(&caps("video/x-raw, format=(string)BGRx")),
        Some(Shown::System("BGRx".to_owned()))
    );
    assert_eq!(shown(&caps("video/x-raw")), None);
    assert_eq!(shown(&gstreamer::Caps::new_empty()), None);
}

/// The pad templates of the graphics processor's converters, abridged
/// from `GStreamer` 1.26's (`gst-inspect-1.0`), `vapostproc` where
/// `va` is true.
fn converters_templates(va: bool) -> impl Fn(&str) -> Option<(gstreamer::Caps, gstreamer::Caps)> {
    move |name| {
        let (sink, source) = match name {
            "vapostproc" if va => (
                "video/x-raw, format=(string){ NV12, I420, YUY2 }; \
                 video/x-raw(memory:DMABuf), format=(string)DMA_DRM",
                "video/x-raw(memory:DMABuf), format=(string)DMA_DRM; \
                 video/x-raw, format=(string){ NV12, BGRx }",
            ),
            "glupload" => (
                "video/x-raw, format=(string){ I420, YUY2, NV12, v210 }; \
                 video/x-raw(memory:DMABuf), format=(string)DMA_DRM",
                "video/x-raw(ANY)",
            ),
            "glcolorconvert" => (
                "video/x-raw(memory:GLMemory), format=(string){ RGBA, I420, YUY2, NV12, v210 }",
                "video/x-raw(memory:GLMemory), format=(string){ RGBA, NV12 }; \
                 video/x-raw(memory:DMABuf), format=(string)DMA_DRM",
            ),
            _ => return None,
        };
        Some((caps(sink), caps(source)))
    }
}

/// Decision table over what the graphics processor offers: VA-API's
/// post-processor first where it takes the format, GL where GTK draws
/// with GL, the processor otherwise, and no converter where GTK takes
/// the frames from system memory as they are.
#[test]
fn a_format_gtk_does_not_take_is_converted_by_the_first_graphics_converter_that_can() {
    let with_gl = caps(
        "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV; \
         video/x-raw(memory:GLMemory), format=(string){ RGBA, RGB }; \
         video/x-raw, format=(string){ BGRx, RGBx }",
    );
    let without_gl = caps(
        "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV; \
         video/x-raw, format=(string){ BGRx, RGBx }",
    );
    let fed = |format: &str| {
        caps(&format!(
            "video/x-raw, format=(string){format}, width=(int)640, height=(int)480, \
             framerate=(fraction)30/1"
        ))
    };
    let gl: &[&str] = &["glupload", "glcolorconvert"];
    let va: &[&str] = &["vapostproc"];
    let table = [
        (fed("BGRx"), true, &with_gl, None),
        (fed("I420"), true, &with_gl, Some(va)),
        (fed("I420"), false, &with_gl, Some(gl)),
        (fed("I420"), false, &without_gl, None),
        (fed("v210"), true, &with_gl, Some(gl)),
        (fed("v210"), true, &without_gl, None),
    ];
    for (frames, vapostproc, takes, chosen) in table {
        let found = conversion(
            &CONVERTERS,
            &frames,
            takes,
            converters_templates(vapostproc),
        );
        assert_eq!(
            found.map(|(chain, _)| chain),
            chosen,
            "{frames} {vapostproc}"
        );
        assert!(found.is_none_or(|(_, unit)| unit == Unit::Graphics));
    }
    assert_eq!(
        conversion(&[], &fed("I420"), &with_gl, converters_templates(true)),
        None
    );
}

/// A converter is made element by element, in its chain's order; one
/// with an element `GStreamer` cannot make is none, and leaves the
/// frames to the processor's.
#[test]
fn a_converter_is_made_only_whole() {
    let _ = caps("video/x-raw");
    let names = |made: Option<(Vec<gstreamer::Element>, Unit)>| {
        made.map(|(elements, unit)| {
            let factories = elements
                .iter()
                .filter_map(|element| element.factory().map(|factory| factory.name()))
                .collect::<Vec<_>>();
            (factories, unit)
        })
    };
    assert_eq!(
        names(made((&["identity", "videoconvert"], Unit::Graphics))),
        Some((
            vec!["identity".into(), "videoconvert".into()],
            Unit::Graphics
        ))
    );
    assert_eq!(
        names(made((
            &["identity", "atomostestnosuchconverter"],
            Unit::Graphics
        ))),
        None
    );
}

/// A front that cannot be linked fails as the decoder's own where there
/// is a decoder, as the pipeline's where there is none.
#[test]
fn a_front_unlinked_is_the_decoder_s_failure_where_there_is_one() {
    let _ = caps("video/x-raw");
    // A sink has no source pad to link from.
    let failure = || {
        let sink = gstreamer::ElementFactory::make("fakesink")
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let source = gstreamer::ElementFactory::make("fakesrc")
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        sink.link(&source)
            .err()
            .unwrap_or_else(|| panic!("a sink linked to a source"))
    };
    assert!(matches!(linked(&[], failure()), Error::Built(_)));
    let decoder = gstreamer::ElementFactory::make("identity")
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(linked(&[decoder], failure()), Error::Decoding(_)));
}

/// The median processor time a frame of `format` at 1920 by 1080 takes
/// through the viewfinder's way to a sink that takes `BGRx` from system
/// memory, as `gtk4paintablesink` does: from the element of the
/// program's own to the sink, on the one streaming thread, over 60
/// frames, counted on that thread's own clock (§5d rule 45), which the
/// run queue of a loaded machine does not reach; and whether
/// `videoconvert` passed them untouched.
fn way_through(format: &str) -> (Duration, bool) {
    let _ = caps("video/x-raw");
    crate::dmadrm::register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let description = format!(
        "videotestsrc num-buffers=60 pattern=colors ! video/x-raw,format={format},width=1920,height=1080,framerate=30/1 \
         ! {name} name=labelled ! videoconvert name=convert ! video/x-raw,format=BGRx ! fakesink name=sink sync=false",
        name = crate::dmadrm::NAME
    );
    let pipeline = gstreamer::parse::launch(&description)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .downcast::<gstreamer::Pipeline>()
        .unwrap_or_else(|_| panic!("a launch line of elements is a pipeline"));
    let entered: Arc<Mutex<Option<Duration>>> = Arc::new(Mutex::new(None));
    let times: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
    let pad = |name: &str| {
        pipeline
            .by_name(name)
            .and_then(|element| element.static_pad("sink"))
            .unwrap_or_else(|| panic!("no {name}"))
    };
    let entering = Arc::clone(&entered);
    pad("labelled").add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
        entering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(atomos_testkit_programs::budget::held::thread_time());
        gstreamer::PadProbeReturn::Ok
    });
    let reached = Arc::clone(&times);
    pad("sink").add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
        if let Some(start) = entered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            reached
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(atomos_testkit_programs::budget::held::thread_time().saturating_sub(start));
        }
        gstreamer::PadProbeReturn::Ok
    });
    pipeline
        .set_state(gstreamer::State::Playing)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let ended = pipeline.bus().and_then(|bus| {
        bus.timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(120),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
    });
    assert!(
        matches!(
            ended.as_ref().map(|message| message.view()),
            Some(gstreamer::MessageView::Eos(_))
        ),
        "{ended:?}"
    );
    let untouched = pipeline
        .by_name("convert")
        .and_then(|element| element.downcast::<gstreamer_base::BaseTransform>().ok())
        .is_some_and(|convert| gstreamer_base::prelude::BaseTransformExt::is_passthrough(&convert));
    let _ = pipeline.set_state(gstreamer::State::Null);
    let nanoseconds: Vec<i64> = times
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .map(|time| i64::try_from(time.as_nanos()).expect("a frame's nanoseconds within i64"))
        .collect();
    assert_eq!(nanoseconds.len(), 60);
    let median = Sample::of_integers(&nanoseconds)
        .expect("frames")
        .median_rounded();
    (
        Duration::from_nanos(u64::try_from(median).expect("a time no less than nought")),
        untouched,
    )
}

/// Verifies: R22.7. Technique: scenario. Oracle: specification.
///
/// The frame budget of the processor's way, the worst the viewfinder
/// takes: a USB camera's 1080 lines of YUY2 converted to `BGRx` in
/// less than a frame's period at 30 frames a second, so that the
/// viewfinder keeps the camera's rate. An absolute budget, judged as
/// every one is (`atomos_testkit_programs::budget`, §5d rule 45): each run the
/// median processor time of 60 frames on the one streaming thread, in a
/// process of its own held to one processor, its streaming threads
/// with it, and the least of nine runs alone on their core decides,
/// strictly on a machine reserved for the budgets. The conversion takes
/// a few milliseconds on a laptop's core, a fifth of the budget.
#[test]
#[cfg_attr(
    coverage,
    ignore = "a performance budget: judged in a build not measured for coverage"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_processor_converts_a_1080p_frame_within_a_frame_s_period() {
    use atomos_testkit_programs::budget::held::{self, Count};
    use atomos_testkit_programs::budget::{Absolute, Statistic};
    /// A frame's period at 30 frames a second, to the millisecond below.
    const CONVERSION: Absolute = Absolute {
        test: "pipeline::tests::the_processor_converts_a_1080p_frame_within_a_frame_s_period",
        what: "a 1080p frame's conversion",
        limit: Duration::from_millis(33),
        statistic: Statistic::Least,
        count: Count { alone: 9, most: 27 },
    };
    let since = held::counts();
    let runs = CONVERSION.runs(
        since,
        || (),
        |()| {
            let (median, untouched) = way_through("YUY2");
            assert!(!untouched, "YUY2 is converted for a sink of BGRx");
            u64::try_from(median.as_nanos()).unwrap_or(u64::MAX)
        },
    );
    let judged = CONVERSION
        .judged(&runs)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    eprintln!("{judged}");
}

/// Verifies: R22.18. Technique: partition. Oracle: observation.
///
/// A format the sink takes passes the way untouched: no conversion,
/// and a fraction of the converted way's time.
#[test]
fn a_format_the_sink_takes_passes_the_way_untouched() {
    let (converted, _) = way_through("YUY2");
    let (median, untouched) = way_through("BGRx");
    assert!(untouched, "BGRx passes videoconvert untouched");
    assert!(
        median * 4 < converted,
        "{median:?} untouched against {converted:?} converted"
    );
}

/// Verifies: R22.18. Technique: partition. Oracle: observation.
///
/// A camera's DMA-BUF, offered as `DMA_DRM`, passes the viewfinder's
/// `videoconvert` untouched to a sink that takes it: the conversion in
/// the way is none where GTK imports the DMA-BUF.
#[test]
fn a_dmabuf_the_sink_takes_passes_the_conversion_untouched() {
    let _ = caps("video/x-raw");
    let dmabuf = "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, \
                  drm-format=(string)YUYV, width=(int)64, height=(int)48, \
                  framerate=(fraction)30/1";
    let pipeline = gstreamer::Pipeline::new();
    let camera = gstreamer::ElementFactory::make("appsrc")
        .property("caps", caps(dmabuf))
        .property_from_str("format", "time")
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let convert = gstreamer::ElementFactory::make("videoconvert")
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let taken = gstreamer::ElementFactory::make("capsfilter")
        .property("caps", caps(dmabuf))
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let sink = gstreamer::ElementFactory::make("fakesink")
        .property("sync", false)
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let chain = [&camera, &convert, &taken, &sink];
    pipeline
        .add_many(chain)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    gstreamer::Element::link_many(chain)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    pipeline
        .set_state(gstreamer::State::Playing)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut frame = gstreamer::Buffer::from_mut_slice(vec![0_u8; 64 * 48 * 2]);
    if let Some(frame) = frame.get_mut() {
        frame.set_pts(gstreamer::ClockTime::ZERO);
    }
    let pushed = camera.emit_by_name::<gstreamer::FlowReturn>("push-buffer", &[&frame]);
    assert_eq!(pushed, gstreamer::FlowReturn::Ok);
    let _ = camera.emit_by_name::<gstreamer::FlowReturn>("end-of-stream", &[]);
    let ended = pipeline.bus().and_then(|bus| {
        bus.timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(30),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
    });
    assert!(
        matches!(
            ended.as_ref().map(|message| message.view()),
            Some(gstreamer::MessageView::Eos(_))
        ),
        "{ended:?}"
    );
    let untouched = convert
        .downcast_ref::<gstreamer_base::BaseTransform>()
        .is_some_and(gstreamer_base::prelude::BaseTransformExt::is_passthrough);
    let received = sink.static_pad("sink").and_then(|pad| pad.current_caps());
    let _ = pipeline.set_state(gstreamer::State::Null);
    assert!(untouched, "videoconvert passes a DMA-BUF it is handed");
    assert_eq!(received, Some(caps(dmabuf)));
}

/// The state `element` settles in, within the time of an answer.
fn settled(element: &impl IsA<gstreamer::Element>) -> gstreamer::State {
    let bound = atomos_testkit::timeout::Timeout::Answer.duration();
    let (changed, state, _) = element.state(gstreamer::ClockTime::from_seconds(bound.as_secs()));
    changed.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    state
}

/// A branch withdrawn stays stopped, its every element in `NULL`, while
/// its pipeline returns to `PLAYING` before the branch is removed -- the
/// change a pipeline makes after a new branch prerolled, forced here
/// between the stop and the removal -- and is removed stopped.
///
/// Technique: fault injection, the pipeline's return to `PLAYING`
/// forced into the one place the window tests met it by chance. Oracle:
/// `GStreamer`'s own states of the branch and each of its elements.
#[test]
fn a_withdrawn_branch_stays_stopped_while_its_pipeline_plays_on() {
    let _ = caps("video/x-raw");
    let pipeline = gstreamer::parse::launch(
        "videotestsrc is-live=true ! video/x-raw,width=64,height=48 \
         ! tee name=tee allow-not-linked=true",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    .downcast::<gstreamer::Pipeline>()
    .unwrap_or_else(|_| panic!("a launch line of elements is a pipeline"));
    let branch = gstreamer::parse::bin_from_description("queue ! fakesink sync=false", true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    pipeline
        .add(&branch)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let fed = pipeline
        .by_name("tee")
        .and_then(|tee| tee.request_pad_simple("src_%u"))
        .unwrap_or_else(|| panic!("the tee gives no pad"));
    let entry = branch
        .static_pad("sink")
        .unwrap_or_else(|| panic!("the branch has no entry"));
    fed.link(&entry)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = pipeline.set_state(gstreamer::State::Playing);
    assert_eq!(settled(&pipeline), gstreamer::State::Playing);
    let _ = pipeline.set_state(gstreamer::State::Paused);
    assert_eq!(settled(&pipeline), gstreamer::State::Paused);
    withdrawn(&branch);
    let _ = pipeline.set_state(gstreamer::State::Playing);
    let played = settled(&pipeline);
    let states: Vec<gstreamer::State> = std::iter::once(branch.clone().upcast())
        .chain(branch.children())
        .map(|element| element.current_state())
        .collect();
    assert_eq!(
        (played, states.as_slice()),
        (
            gstreamer::State::Playing,
            [gstreamer::State::Null; 3].as_slice()
        )
    );
    pipeline
        .remove(&branch)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(branch.current_state(), gstreamer::State::Null);
    let _ = pipeline.set_state(gstreamer::State::Null);
}

/// A pipeline that refuses to play is stopped whole: its sink refuses
/// to open its file, and no element its start reached is left ready.
///
/// Technique: fault injection, a file sink handed a directory. Oracle:
/// `GStreamer`'s own states of the pipeline and each of its elements.
#[test]
fn a_pipeline_that_refuses_to_play_is_stopped_whole() {
    let _ = caps("video/x-raw");
    let graph = gstreamer::parse::launch("fakesrc ! filesink location=/")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .downcast::<gstreamer::Pipeline>()
        .unwrap_or_else(|_| panic!("a launch line of elements is a pipeline"));
    assert!(played(&graph).is_err());
    let states: Vec<gstreamer::State> = std::iter::once(graph.clone().upcast())
        .chain(graph.children())
        .map(|element| element.current_state())
        .collect();
    assert_eq!(states, [gstreamer::State::Null; 3]);
}

/// Verifies: M22.299. Technique: boundary. Oracle: specification.
///
/// A second of a mode's frames, rounded up and one at least, is how many
/// an encoder may be offered and take none of.
#[test]
fn an_encoder_is_offered_a_second_of_its_mode_s_frames() {
    let rate = |numerator, denominator| Rate {
        numerator,
        denominator,
    };
    assert_eq!(untaken_bound(rate(30, 1)), 30);
    assert_eq!(untaken_bound(rate(30_000, 1001)), 30);
    assert_eq!(untaken_bound(rate(15, 2)), 8);
    assert_eq!(untaken_bound(rate(1, 2)), 1);
    assert_eq!(untaken_bound(rate(0, 1)), 1);
    assert_eq!(untaken_bound(rate(5, 0)), 5);
}

/// Where a watched branch's frames stop ([`watched_branch`]).
#[derive(Clone, Copy)]
enum Stopped {
    /// Nowhere: the valve passes them to the encoder.
    Nowhere,
    /// At the valve, the conversion before the encoder, which gives none.
    AtTheValve,
    /// At the queue's way out, as a queue drops what it cannot hand on.
    AtTheQueue,
    /// At the encoder's sink, as a frame withheld until the sound begins.
    AtTheEncoder,
}

/// A recording's branch `queue ! valve ! identity ! fakesink`, `identity`
/// standing for its encoder, fed by `frames` of a test source, which stop
/// where `stopped` says. The pipeline played to its end; the [`UNTAKEN`]
/// messages its bus carried, each its frames offered, and whether a frame
/// was handed on to the encoder.
fn watched_branch(frames: i32, bound: u64, stopped: Stopped) -> (Vec<u64>, Counted) {
    atomos_gstreamer::start();
    let element = |factory: &str| {
        gstreamer::ElementFactory::make(factory)
            .build()
            .unwrap_or_else(|error| panic!("{factory}: {}", atomos_error::said(&error)))
    };
    let graph = gstreamer::Pipeline::new();
    let source = gstreamer::ElementFactory::make("videotestsrc")
        .property("num-buffers", frames)
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    graph
        .add(&source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let bin = gstreamer::Bin::with_name("recording");
    let (queue, valve, encoder, sink) = (
        element("queue"),
        element("valve"),
        element("identity"),
        element("fakesink"),
    );
    valve.set_property("drop", matches!(stopped, Stopped::AtTheValve));
    bin.add_many([&queue, &valve, &encoder, &sink])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    gstreamer::Element::link_many([&queue, &valve, &encoder, &sink])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let dropping = match stopped {
        Stopped::AtTheQueue => queue.static_pad("src"),
        Stopped::AtTheEncoder => encoder.static_pad("sink"),
        Stopped::Nowhere | Stopped::AtTheValve => None,
    };
    if let Some(pad) = dropping {
        pad.add_probe(gstreamer::PadProbeType::BUFFER, |_, _| {
            gstreamer::PadProbeReturn::Drop
        });
    }
    let entry = gstreamer::GhostPad::with_target(
        &queue
            .static_pad("sink")
            .unwrap_or_else(|| panic!("a queue has its sink")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    bin.add_pad(&entry)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let arrived = untaken_watched(&bin, &entry, "identity", bound)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    graph
        .add(&bin)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    source
        .link(&bin)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    graph
        .set_state(gstreamer::State::Playing)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let bus = graph.bus().unwrap_or_else(|| panic!("a pipeline's bus"));
    let mut untaken = Vec::new();
    while let Some(message) = bus.timed_pop(gstreamer::ClockTime::from_seconds(
        atomos_testkit::timeout::Timeout::Answer
            .duration()
            .as_secs(),
    )) {
        match message.view() {
            gstreamer::MessageView::Application(application) => {
                let structure = application
                    .structure()
                    .unwrap_or_else(|| panic!("a message with its structure"));
                assert_eq!(structure.name(), UNTAKEN);
                untaken.push(
                    structure
                        .get::<u64>(OFFERED)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                );
            }
            gstreamer::MessageView::Eos(_) => break,
            gstreamer::MessageView::Error(error) => {
                panic!("{}", atomos_error::said(&error.error()))
            }
            _ => {}
        }
    }
    graph
        .set_state(gstreamer::State::Null)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (untaken, arrived.counted())
}

/// Verifies: M22.299. Technique: decision-table. Oracle: specification.
///
/// A conversion that hands its encoder none of the frames the queue let
/// through is said once, as the bound's frame leaves the queue, with the
/// frames offered; one that hands them on is not; fewer frames than the
/// bound say nothing; frames the queue dropped were offered nothing, and
/// frames withheld at the encoder's sink were handed on; a branch with no
/// such encoder linked, or no queue behind its entry, is malformed. Every
/// frame that entered the branch is counted, and every one handed on.
#[test]
fn an_encoder_that_takes_none_of_a_second_of_frames_is_said_untaken() {
    let counted = |sent, taken| Counted::Recorded { sent, taken };
    assert_eq!(
        watched_branch(12, 5, Stopped::AtTheValve),
        (vec![5], counted(12, 0))
    );
    assert_eq!(
        watched_branch(12, 5, Stopped::Nowhere),
        (Vec::new(), counted(12, 12))
    );
    assert_eq!(
        watched_branch(3, 5, Stopped::AtTheValve),
        (Vec::new(), counted(3, 0))
    );
    assert_eq!(
        watched_branch(12, 5, Stopped::AtTheQueue),
        (Vec::new(), counted(12, 0))
    );
    assert_eq!(
        watched_branch(12, 5, Stopped::AtTheEncoder),
        (Vec::new(), counted(12, 12))
    );
    let bin = gstreamer::Bin::new();
    let entry = gstreamer::GhostPad::new(gstreamer::PadDirection::Sink);
    assert!(matches!(
        untaken_watched(&bin, &entry, "identity", 5),
        Err(Error::Malformed("recording's encoder"))
    ));
    let (valve, encoder) = (
        gstreamer::ElementFactory::make("valve")
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        gstreamer::ElementFactory::make("identity")
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    bin.add_many([&valve, &encoder])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    valve
        .link(&encoder)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        untaken_watched(&bin, &entry, "identity", 5),
        Err(Error::Malformed("recording's queue"))
    ));
}

/// Verifies: M22.753. Technique: decision-table. Oracle: specification.
///
/// The card records no video while its crash is open: its post-processor,
/// which each of its rows needs, is recordable whether the card turns the
/// frames or not, so that no row of the card is chosen; an element
/// `GStreamer` has is recordable, one it lacks is not.
#[test]
fn the_card_records_no_video_while_its_crash_is_open() {
    atomos_gstreamer::start();
    assert!(!recordable(POST_PROCESSOR, true));
    assert!(!recordable(POST_PROCESSOR, false));
    assert!(recordable("identity", true));
    assert!(!recordable("atomosnosuchelement", true));
    let chosen = recording::encoders(|element| recordable(element, true), |_| true, None);
    assert!(
        chosen
            .iter()
            .all(|chosen| chosen.row.encoder.unit() == Unit::Processor),
        "{chosen:?}"
    );
}
