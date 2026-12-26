// SPDX-License-Identifier: GPL-3.0-or-later

//! The pipeline's tests: its frames' times and stalls, the ways a frame
//! takes to the viewfinder, the encoders and the codes, each judged on
//! the elements the machine has.

#![cfg(test)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_camera_model::mode::{Choice, Encoding, Rate};
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_camera_model::path::{self as way, CONVERTERS, Drawing, Memory, Shown, Unit};
use atomos_camera_model::profile::Codec;
use atomos_journal::Priority;
use gstreamer::prelude::*;

use super::{
    Error, Kept, STALL_FLOOR, Span, captured, codes_branch, configured, conversion, counted,
    decoder, downloader, drawn, held, linked, made, needs_parser, orient, plays, priority,
    sample_taken, shielded, shown, stall_bound, stalled, turns_by, turns_on_card, withheld,
};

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

/// The caps `written` in `GStreamer`'s own notation.
fn caps(written: &str) -> gstreamer::Caps {
    if let Err(error) = gstreamer::init() {
        panic!("GStreamer does not start: {}", atomos_error::said(&error));
    }
    written
        .parse()
        .unwrap_or_else(|error| panic!("{written} is no caps: {}", atomos_error::said(&error)))
}

/// The tee's frames are kept for a picture while the camera runs, the
/// last one alone and when it came, and none once it stopped.
#[test]
fn the_last_frame_is_kept_until_the_camera_stops() {
    let _ = caps("video/x-raw");
    let first = gstreamer::Buffer::with_size(1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let last = gstreamer::Buffer::with_size(2)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let start = Instant::now();
    let later = start + STALL_FLOOR;
    let mut kept = Kept::default();
    kept.keep(None, start);
    assert!(kept.frame.is_none());
    assert_eq!(kept.arrived, None);
    kept.keep(Some(&gstreamer::PadProbeData::Buffer(first)), start);
    kept.keep(Some(&gstreamer::PadProbeData::Buffer(last)), later);
    assert_eq!(kept.frame.as_ref().map(|frame| frame.size()), Some(2));
    assert_eq!(kept.arrived, Some(later));
    let mut stopped = Kept {
        stopped: true,
        frame: None,
        arrived: Some(start),
    };
    let late = gstreamer::Buffer::with_size(3)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    stopped.keep(Some(&gstreamer::PadProbeData::Buffer(late)), later);
    assert!(stopped.frame.is_none());
    assert_eq!(stopped.arrived, Some(start));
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
        stalled(Duration::from_millis(6250)).message(),
        "the camera's stream stopped: no frame came for 7 s"
    );
    assert!(stalled(STALL_FLOOR).matches(gstreamer::StreamError::Failed));
}

/// A paintable that is not the viewfinder sink's has no orientation to
/// be drawn in: the turn asked is named in the failure.
#[test]
fn a_paintable_without_an_orientation_is_not_turned() {
    let paintable = gtk::gdk::Paintable::new_empty(4, 3);
    let turned = Orientation {
        rotation: Rotation::Quarter,
        mirrored: true,
    };
    assert!(matches!(
        orient(&paintable, turned),
        Err(Error::Unturned("flip-rotate-90"))
    ));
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
    if let Err(error) = gstreamer::init() {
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
    if let Err(error) = gstreamer::init() {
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
    let opaque = |codec: Codec| {
        gstreamer::Caps::builder(codec.caps())
            .field("codec-alpha", false)
            .build()
    };
    for codec in Codec::ALL {
        assert_eq!(plays(codec), ranked(&opaque(codec)), "{codec:?}");
    }
    // A decoder of streams with an alpha channel alone takes the bare
    // codec, and plays no camera's video.
    if let Some(alpha) = gstreamer::ElementFactory::find("vp9alphadecodebin") {
        assert!(alpha.can_sink_any_caps(&gstreamer::Caps::new_empty_simple("video/x-vp9")));
        assert!(!alpha.can_sink_any_caps(&opaque(Codec::Vp9)));
    }
    // libvpx's decoder of VP9 ranked out, as atomos-modules' `media`
    // ranks it on every desktop image: VP9 plays only by another one.
    // What is seen is asserted once the rank is back, so that no other
    // test meets it lowered.
    let vp9 = gstreamer::ElementFactory::find("vp9dec")
        .unwrap_or_else(|| panic!("the good set's vp9dec is installed"));
    let before = vp9.rank();
    let played = plays(Codec::Vp9);
    vp9.set_rank(gstreamer::Rank::NONE);
    let unranked = (plays(Codec::Vp9), ranked(&opaque(Codec::Vp9)));
    vp9.set_rank(before);
    assert_eq!(unranked.0, unranked.1);
    assert_eq!(plays(Codec::Vp9), played);
}

/// A processor's encoder is handed 8-bit I420 for the whole video; the
/// card's encoder whatever the post-processor hands it.
#[test]
fn a_processor_s_encoder_is_held_in_its_format_and_the_card_s_in_none() {
    if let Err(error) = gstreamer::init() {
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

#[test]
fn a_turn_is_the_card_s_where_none_is_needed_or_its_post_processor_turns() {
    if let Err(error) = gstreamer::init() {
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
    let plain = codes_branch(&caps("video/x-raw, format=(string)YUY2"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        names(&plain),
        [
            "valve",
            "queue",
            "videorate",
            "videoconvert",
            "capsfilter",
            "fakesink"
        ]
    );
    assert!(plain[0].property::<bool>("drop"));
    let decoded = caps("video/x-raw(memory:VAMemory), format=(string)NV12");
    match (
        codes_branch(&decoded),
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
                    "capsfilter",
                    "fakesink"
                ]
            );
        }
        (Err(Error::Built(_)), None) => {}
        (result, factory) => panic!("{result:?} with vapostproc {factory:?}"),
    }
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

/// The median time a frame of `format` at 1920 by 1080 takes through
/// the viewfinder's way to a sink that takes `BGRx` from system
/// memory, as `gtk4paintablesink` does: from the element of the
/// program's own to the sink, on the one streaming thread, over 60
/// frames; and whether `videoconvert` passed them untouched.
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
    let entered: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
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
            .replace(Instant::now());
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
                .push(start.elapsed());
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
    let mut times = times
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(times.len(), 60);
    times.sort_unstable();
    (times[times.len() / 2], untouched)
}

/// The frame budget of the processor's way, the worst the viewfinder
/// takes: a USB camera's 1080 lines of YUY2 converted to `BGRx` in
/// less than a frame's period at 30 frames a second, so that the
/// viewfinder keeps the camera's rate. Noise model: the median of 60
/// frames on one streaming thread, which a loaded build machine
/// delays for a few frames but not for half; the conversion takes a
/// few milliseconds on a laptop's core, a fifth of the budget.
#[test]
fn the_processor_converts_a_1080p_frame_within_a_frame_s_period() {
    let (median, untouched) = way_through("YUY2");
    assert!(!untouched, "YUY2 is converted for a sink of BGRx");
    assert!(
        median < Duration::from_millis(33),
        "{median:?} a frame, beyond the 33 ms of a frame at 30 frames a second"
    );
}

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
