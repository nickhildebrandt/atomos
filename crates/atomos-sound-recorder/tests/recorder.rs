// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder without a window: a live test tone recorded through the
//! real pipeline in every format, step and layout of channels, from the
//! microphone asked for, paused and resumed, stopped and kept, cancelled
//! and kept to be deleted, and every way it fails said; a source that
//! lost its sound server replaced, the recording and the level going on,
//! and the losses that still end a recording; and the microphones as the
//! tests' device provider lists them.

mod common;
#[path = "recorder/finished.rs"]
mod finished;

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use atomos_desktop_testkit::main_loop::ran_on;
use atomos_encoding::codec::SoundCodec;
use atomos_encoding::step::Step;
use atomos_microphones::choice::Unavailable;
use atomos_microphones::{Captured, Microphones};
use atomos_sound_recorder::devices::Devices;
use atomos_sound_recorder::meter::Meter;
use atomos_sound_recorder::recorder::{Error, Recorder, Status};
use atomos_sound_recorder_model::encoding::{Channels, Encoding, FORMATS, STEPS};
use atomos_sound_recorder_model::recorder::{Command, State};
use atomos_testkit::timeout::Timeout;
use gio::prelude::*;

use common::elements::{
    TONE, asked, kept, kept_tone, last_kept, no_source, posted, silence, tone, unreadable,
};
use common::files::chmod;
use common::provider::{self, Plugged};

/// A recording in `codec` and `channels`, at the standard step.
fn encoding(codec: SoundCodec, channels: Channels) -> Encoding {
    Encoding {
        codec,
        step: Step::Standard,
        channels,
    }
}

/// Runs `body` on a main context of its own, `GStreamer` started.
fn on_context(body: impl FnOnce(&glib::MainContext)) {
    atomos_gstreamer::start();
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| body(&context))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Runs `context` until `done` holds, within an answer's bound.
fn awaited(context: &glib::MainContext, what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(true);
    }
}

/// How long a poll leaves the processor to others between two looks.
const POLL: Duration = Duration::from_millis(5);

/// Runs `context` until `done` holds, within an answer's bound, where
/// what `done` waits for comes on a thread of the provider's, which wakes
/// no context: it looks, runs what the context has ready, and where that
/// was nothing leaves the processor to others for a poll's time -- a wait
/// that only yielded took a processor of a loaded machine for as long as
/// it waited. How often it looked.
fn polled(context: &glib::MainContext, what: &str, done: impl Fn() -> bool) -> u128 {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut looked = 0;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        looked += 1;
        if !context.iteration(false) {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): what the provider's thread does, which wakes no context; the event would be that thread waking the context, which the tests' provider does not"
            )]
            std::thread::sleep(POLL);
        }
    }
    looked
}

#[test]
fn a_wait_for_the_provider_s_thread_leaves_the_processor_between_looks() {
    on_context(|context| {
        let told = Arc::new(AtomicBool::new(false));
        let telling = Arc::clone(&told);
        let teller = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a thread that tells late, which the poll of a thread that wakes no context is held to; the event would be that thread waking the context, which makes the poll and this test go"
            )]
            std::thread::sleep(Duration::from_millis(50));
            telling.store(true, Ordering::SeqCst);
        });
        let began = Instant::now();
        let looked = polled(context, "the thread's word", || told.load(Ordering::SeqCst));
        let elapsed = began.elapsed();
        teller.join().unwrap_or_else(|_| panic!("the teller"));
        // A poll's time at least between two looks, the context having
        // nothing ready: never more looks than polls in the time waited.
        assert!(
            looked <= elapsed.as_millis() / POLL.as_millis() + 1,
            "{looked} looks in {elapsed:?}: the wait took the processor"
        );
    });
}

/// A scratch directory under the target's.
fn recordings_place() -> tempfile::TempDir {
    tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Records `peaks` peaks of the tone in `codec`, stops, and returns what
/// was kept.
fn recorded(
    context: &glib::MainContext,
    recorder: &Recorder,
    place: &Path,
    codec: SoundCodec,
    peaks: usize,
) -> atomos_sound_recorder::recorder::Kept {
    let counted = std::rc::Rc::new(std::cell::Cell::new(0_usize));
    let handler = recorder.connect_local("peak", false, {
        let counted = counted.clone();
        move |_| {
            counted.set(counted.get() + 1);
            None
        }
    });
    recorder.start(
        TONE,
        None,
        place,
        encoding(codec, Channels::Mono),
        "Recording %d",
    );
    awaited(context, "the peaks", || counted.get() >= peaks);
    recorder.disconnect(handler);
    assert!(recorder.duration() > 0, "the level says how long it runs");
    recorder.stop();
    assert_eq!(recorder.status(), Status::Finishing);
    assert!(!recorder.allows(Command::Start));
    awaited(context, "the end of the stream", || {
        recorder.status() == Status::Idle
    });
    recorder
        .take_kept()
        .unwrap_or_else(|| panic!("{codec:?}: nothing kept"))
}

/// Verifies: R22.20, R22.18. Technique: partition. Oracle: reference.
///
/// Decision 0143 point 6, on every format the recorder offers: the file is
/// named with its format's extension, the system's content sniffing names
/// it as its format, and `GStreamer`'s discoverer reads a stream of the
/// format's codec's caps and a length from it.
#[test]
fn every_format_records_a_file_of_its_type() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        for (codec, number) in FORMATS.into_iter().zip(1..) {
            let format = encoding(codec, Channels::Mono).format();
            let kept = recorded(context, &recorder, place.path(), codec, 5);
            assert_eq!(
                kept.path,
                place
                    .path()
                    .join(format!("Recording {number}.{}", format.extension()))
            );
            assert!(!kept.discarded);
            assert!(kept.peaks.len() >= 5);
            let info = gio::File::for_path(&kept.path)
                .query_info(
                    "standard::content-type,standard::size",
                    gio::FileQueryInfoFlags::NONE,
                    gio::Cancellable::NONE,
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert!(info.size() > 0, "{codec:?}: the file is empty");
            // shared-mime-info's names, which sniff the codec in Ogg.
            let sniffed = match codec {
                SoundCodec::Opus => "audio/x-opus+ogg",
                SoundCodec::Vorbis => "audio/x-vorbis+ogg",
                SoundCodec::Flac | SoundCodec::Mp3 | SoundCodec::Aac => format.media_type(),
            };
            assert_eq!(info.content_type().as_deref(), Some(sniffed), "{codec:?}");
            let info = discovered(&kept.path);
            assert!(
                info.duration()
                    .is_some_and(|duration| duration.nseconds() > 0),
                "{codec:?}: the file says how long it is"
            );
            let streams: Vec<String> = info
                .audio_streams()
                .iter()
                .filter_map(gstreamer_pbutils::prelude::DiscovererStreamInfoExt::caps)
                .filter_map(|caps| {
                    caps.structure(0)
                        .map(|structure| structure.name().to_string())
                })
                .collect();
            assert_eq!(streams, [codec.caps()], "{codec:?}");
        }
        assert!(recorder.take_failure().is_none());
    });
}

/// What GStreamer's discoverer reads of the file at `path`.
fn discovered(path: &Path) -> gstreamer_pbutils::DiscovererInfo {
    gstreamer_pbutils::Discoverer::new(gstreamer::ClockTime::from_seconds(
        Timeout::Answer.duration().as_secs(),
    ))
    .and_then(|discoverer| discoverer.discover_uri(&gio::File::for_path(path).uri()))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The pipeline the kept tone of the recording just started is in, once
/// the recording's file is made and its graph built: the first source
/// kept after `before`, the one kept before the start.
fn graph_of(context: &glib::MainContext, before: Option<&gstreamer::Element>) -> gstreamer::Bin {
    use gstreamer::prelude::*;
    let found = std::cell::RefCell::new(None);
    awaited(context, "the recording's graph", || {
        if let Some(source) = last_kept().filter(|source| Some(source) != before) {
            found.replace(source.parent().and_downcast::<gstreamer::Bin>());
        }
        found.borrow().is_some()
    });
    found
        .take()
        .unwrap_or_else(|| panic!("the source is in no pipeline"))
}

/// The name of the factory that made `element`.
fn factory_of(element: &gstreamer::Element) -> String {
    use gstreamer::prelude::*;
    element
        .factory()
        .map_or_else(String::new, |factory| factory.name().to_string())
}

/// The elements of `pipeline` from its source along its links: the
/// capture's, then the graph's, then the file's.
fn linked(pipeline: &gstreamer::Bin, source: &gstreamer::Element) -> Vec<gstreamer::Element> {
    use gstreamer::prelude::*;
    let mut linked = Vec::new();
    let mut at = Some(source.clone());
    while let Some(element) = at {
        linked.push(element.clone());
        at = element
            .static_pad("src")
            .and_then(|pad| pad.peer())
            .and_then(|peer| peer.parent_element());
        assert!(
            at.as_ref()
                .is_none_or(|next| next.parent().as_ref() == Some(pipeline.upcast_ref())),
            "a link leaves the pipeline"
        );
    }
    linked
}

/// Verifies: R22.20. Technique: combinatorial. Oracle: specification.
///
/// Decision 0296 point 6 (an explicit graph, no `encodebin`, no element
/// outside the catalogue's) and decision 0143 point 3 (each step's setting
/// on its encoder), for every format, step and layout of channels, held
/// to the model's graph, which its own test holds to the catalogue: the
/// running pipeline's elements,
/// along its links from the source to the file, are exactly the capture's,
/// the graph's and the file's; every setting reads back from its element
/// as the catalogue's text reads by its property's type; the encoder's
/// caps carry the layout's channels.
#[test]
fn every_step_of_every_format_runs_the_catalogue_s_graph() {
    use gstreamer::prelude::*;
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        for codec in FORMATS {
            for step in STEPS {
                for channels in Channels::ALL {
                    let encoding = Encoding {
                        codec,
                        step,
                        channels,
                    };
                    let before = last_kept();
                    recorder.start(KEPT_TONE, None, place.path(), encoding, "Step %d");
                    let pipeline = graph_of(context, before.as_ref());
                    awaited(context, "a level", || recorder.duration() > 0);
                    let elements: Vec<gstreamer::Element> = pipeline
                        .iterate_sorted()
                        .into_iter()
                        .filter_map(Result::ok)
                        .collect();
                    let source = elements
                        .iter()
                        .find(|element| factory_of(element) == "audiotestsrc")
                        .unwrap_or_else(|| panic!("{encoding:?}: no source"));
                    let graph = encoding.graph();
                    let capture = ["audiotestsrc", "audioconvert", "capsfilter", "level"];
                    let mut expected = capture.to_vec();
                    expected.extend(graph.iter().map(|element| element.factory));
                    expected.push("filesink");
                    let linked = linked(&pipeline, source);
                    let factories: Vec<String> = linked.iter().map(factory_of).collect();
                    assert_eq!(factories, expected, "{encoding:?}");
                    assert_eq!(
                        elements.len(),
                        expected.len(),
                        "{encoding:?}: an element unlinked"
                    );
                    // An MP3's file holds its Info frame already: the
                    // stream is appended behind it.
                    let file = linked.last().unwrap_or_else(|| panic!("no file"));
                    assert_eq!(
                        file.property::<bool>("append"),
                        encoding.info_frame().is_some(),
                        "{encoding:?}"
                    );
                    // The graph's elements in its order, behind the
                    // capture's: the capture filters its caps too.
                    for (made, element) in graph.iter().zip(&linked[capture.len()..]) {
                        for (name, value) in &made.settings {
                            let spec = element
                                .find_property(name)
                                .unwrap_or_else(|| panic!("{}: no {name}", made.factory));
                            let wanted = glib::Value::deserialize_with_pspec(value, &spec)
                                .unwrap_or_else(|error| {
                                    panic!("{name} {value}: {}", atomos_error::said(&error))
                                });
                            let read = element.property_value(name);
                            assert_eq!(
                                read.serialize().map(|text| text.to_string()).ok(),
                                wanted.serialize().map(|text| text.to_string()).ok(),
                                "{encoding:?}: {} {name}={value}",
                                made.factory
                            );
                        }
                    }
                    // The caps reach the encoder on the thread of the queue
                    // in front of it, the level on the source's, ahead of
                    // it: a level heard says nothing of them. The pad's
                    // notification of its caps wakes the wait.
                    let encoder = elements
                        .iter()
                        .find(|element| {
                            element
                                .factory()
                                .is_some_and(|factory| factory.name() == encoding.encoder())
                        })
                        .unwrap_or_else(|| panic!("{encoding:?}: no encoder"));
                    let sink = encoder
                        .static_pad("sink")
                        .unwrap_or_else(|| panic!("{encoding:?}: the encoder has no sink"));
                    awaited(context, "the encoder's caps", || {
                        sink.current_caps().is_some()
                    });
                    let caps = sink
                        .current_caps()
                        .unwrap_or_else(|| panic!("{encoding:?}: the encoder has no caps"));
                    assert_eq!(
                        caps.structure(0)
                            .and_then(|structure| structure.get::<i32>("channels").ok()),
                        Some(channels.count()),
                        "{encoding:?}"
                    );
                    recorder.cancel();
                    awaited(context, "the end", || recorder.status() == Status::Idle);
                    let kept = recorder
                        .take_kept()
                        .unwrap_or_else(|| panic!("{encoding:?}: nothing kept"));
                    assert!(kept.discarded);
                    std::fs::remove_file(&kept.path)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                }
            }
        }
        assert!(recorder.take_failure().is_none());
    });
}

/// Records the kept tone in `codec`, paused from its start so that the
/// encoder's input is counted from its first sample on, for two stretches
/// of `peaks` peaks each, with a pause between them where `paused` says
/// so, and stops: the recording kept, the samples the encoder took and its
/// input's rate.
fn counted_recording(
    context: &glib::MainContext,
    recorder: &Recorder,
    place: &Path,
    codec: SoundCodec,
    paused: bool,
) -> (atomos_sound_recorder::recorder::Kept, u64, i32) {
    use gstreamer::prelude::*;
    let before = last_kept();
    recorder.start(
        KEPT_TONE,
        None,
        place,
        encoding(codec, Channels::Stereo),
        "Counted %d",
    );
    // Paused before its file is made: the graph is built paused, and a
    // live source sends nothing until it plays.
    recorder.pause();
    let pipeline = graph_of(context, before.as_ref());
    let encoder = pipeline
        .iterate_elements()
        .into_iter()
        .filter_map(Result::ok)
        .find(|element| {
            element
                .factory()
                .is_some_and(|factory| factory.name() == codec.encoder())
        })
        .unwrap_or_else(|| panic!("{codec:?}: no encoder"));
    let sink = encoder
        .static_pad("sink")
        .unwrap_or_else(|| panic!("{codec:?}: the encoder has no sink"));
    let taken = finished::counting(&sink, false);
    let peaks = std::rc::Rc::new(std::cell::Cell::new(0_usize));
    let handler = recorder.connect_local("peak", false, {
        let peaks = peaks.clone();
        move |_| {
            peaks.set(peaks.get() + 1);
            None
        }
    });
    recorder.resume();
    awaited(context, "the first stretch", || peaks.get() >= 5);
    // The caps the encoder takes, read while it runs: a stopped pad has
    // none. They reach it on the queue's thread, behind the level's.
    awaited(context, "the encoder's caps", || {
        sink.current_caps().is_some()
    });
    let rate = sink
        .current_caps()
        .and_then(|caps| {
            caps.structure(0)
                .and_then(|structure| structure.get::<i32>("rate").ok())
        })
        .unwrap_or_else(|| panic!("{codec:?}: the encoder's caps say no rate"));
    if paused {
        recorder.pause();
        assert_eq!(recorder.status(), Status::Paused);
        awaited(context, "the graph paused", || {
            gstreamer::prelude::ElementExtManual::current_state(&pipeline)
                == gstreamer::State::Paused
        });
        recorder.resume();
    }
    awaited(context, "the second stretch", || peaks.get() >= 10);
    recorder.disconnect(handler);
    recorder.stop();
    awaited(context, "the end of the stream", || {
        recorder.status() == Status::Idle
    });
    let kept = recorder
        .take_kept()
        .unwrap_or_else(|| panic!("{codec:?}: nothing kept"));
    let samples = taken
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .samples;
    (kept, samples, rate)
}

/// What the finished MP3 file `file` at `path` says of its length, against
/// the `taken` samples at `rate` its encoder took, read by the test's own
/// reader of the Info frame and LAME's tag: the frames of sound and the
/// file's bytes, its seek points rising from zero, the encoder's delay
/// and the padding that leave exactly the samples taken, the music's
/// length and checksum, and the tag's own checksum. Then by `GStreamer`'s
/// parser, which takes the delay and the padding off the frames: its
/// decoder's samples exactly those taken, and the discoverer's length
/// theirs to within a sample's rounding.
fn mp3_says_its_length(case: &str, path: &Path, file: &[u8], taken: u64, rate: i32) {
    let frames = finished::frames(file);
    let bytes = u64::try_from(file.len()).ok();
    assert_eq!(frames.said_frames, Some(frames.counted), "{case}");
    assert_eq!(frames.said_bytes, bytes, "{case}");
    let seek_points = frames
        .seek_points
        .unwrap_or_else(|| panic!("{case}: no seek points"));
    assert_eq!(seek_points.first(), Some(&0), "{case}");
    assert!(
        seek_points.is_sorted(),
        "{case}: the seek points {seek_points:?}"
    );
    let lame = frames.lame.unwrap_or_else(|| panic!("{case}: no LAME tag"));
    assert_eq!(lame.delay, 576, "{case}: LAME's encoder delay");
    assert_eq!(
        frames.counted * frames.samples_each - lame.delay - lame.padding,
        taken,
        "{case}: {lame:?}"
    );
    assert_eq!(Some(lame.music_length), bytes, "{case}");
    assert_eq!(lame.music_checksum, frames.sound_checksum, "{case}");
    assert!(lame.checksum_holds, "{case}: the tag's checksum");
    let decoded = finished::decoded(path, "mpegaudioparse ! mpg123audiodec");
    assert_eq!(decoded.samples, taken, "{case}: the samples decoded");
    let rate = u64::try_from(rate).unwrap_or(1);
    let nanoseconds = |samples: u64| samples * 1_000_000_000 / rate;
    let read = discovered(path)
        .duration()
        .unwrap_or_else(|| panic!("{case}: no length read"))
        .nseconds();
    assert!(
        read.abs_diff(nanoseconds(taken)) <= nanoseconds(1),
        "{case}: the length read {read} ns for {taken} samples"
    );
}

/// Verifies: R22.18. Technique: partition, state-transition. Oracle: specification.
///
/// A recording played says its length (the coordinator's addendum to
/// M22.223, 2026-12-25, which no rule of the rulebook names yet), paused
/// and resumed too, and decision 0143 point 4 (MP3's Info frame for its
/// length and seeking): every format, recorded straight through and
/// paused and resumed. Each container's own specification, read by the
/// test's own reader, against the samples the encoder took, counted on
/// its input: FLAC's `STREAMINFO` counts exactly those samples and signs
/// exactly the samples its frames decode to; Ogg's last page is marked
/// the stream's end, its granule position exactly those samples --
/// Opus's at 48 kHz after its pre-skip (RFC 7845); MP3's, recorded at
/// 48 kHz, exactly as [`mp3_says_its_length`] holds it.
#[test]
fn every_format_says_its_exact_length_when_it_is_finished() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        for codec in FORMATS {
            for paused in [false, true] {
                let (kept, taken, rate) =
                    counted_recording(context, &recorder, place.path(), codec, paused);
                let case = format!("{codec:?}, paused {paused}: {taken} samples at {rate} Hz");
                assert!(taken > 0, "{case}");
                let file = std::fs::read(&kept.path)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                match codec {
                    SoundCodec::Flac => {
                        let info = finished::stream_info(&file);
                        assert_eq!(info.samples, taken, "{case}");
                        let decoded = finished::decoded(&kept.path, "flacparse ! flacdec");
                        assert_eq!(decoded.samples, taken, "{case}");
                        let mut md5 = glib::Checksum::new(glib::ChecksumType::Md5)
                            .unwrap_or_else(|| panic!("GLib has no MD5"));
                        md5.update(&decoded.bytes);
                        assert_eq!(
                            info.signature,
                            md5.digest(),
                            "{case}: the signature of the samples"
                        );
                    }
                    SoundCodec::Vorbis | SoundCodec::Opus => {
                        let pages = finished::pages(&file);
                        let last = pages.last().unwrap_or_else(|| panic!("{case}: no page"));
                        assert!(last.last, "{case}: the last page ends the stream");
                        let taken = i64::try_from(taken).unwrap_or(i64::MAX);
                        if codec == SoundCodec::Opus {
                            // Its granules count at 48 kHz whatever the
                            // rate it took (RFC 7845 section 4).
                            assert_eq!(
                                last.granule - finished::pre_skip(&pages),
                                taken * 48_000 / i64::from(rate),
                                "{case}"
                            );
                        } else {
                            assert_eq!(last.granule, taken, "{case}");
                        }
                    }
                    SoundCodec::Mp3 | SoundCodec::Aac => {
                        assert_eq!(rate, 48_000, "{case}: MP3's one rate");
                        mp3_says_its_length(&case, &kept.path, &file, taken, rate);
                    }
                }
                std::fs::remove_file(&kept.path)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
        }
        assert!(recorder.take_failure().is_none());
    });
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
///
/// A recording cut off stays readable, its length unknown (the
/// coordinator's addendum to M22.223, and the model's document of it):
/// the recorder dropped while it records, its pipeline stopped with no end
/// of stream, as a program killed leaves it. Each container's
/// specification: FLAC's `STREAMINFO` counts no samples, "unknown" (RFC
/// 9639 section 8.2), and its frames decode; Ogg's pages are whole, each
/// its checksum's (RFC 3533), the last not marked the stream's end, and
/// its frames decode; MP3's frames are whole behind the empty Info frame
/// it was made with, which says no count and no LAME tag yet, and they
/// decode.
#[test]
fn a_recording_cut_off_keeps_its_frames_and_says_no_length() {
    on_context(|context| {
        let place = recordings_place();
        for codec in FORMATS {
            let recorder = Recorder::new();
            let before = last_kept();
            recorder.start(
                KEPT_TONE,
                None,
                place.path(),
                encoding(codec, Channels::Mono),
                "Cut %d",
            );
            let pipeline = graph_of(context, before.as_ref());
            let peaks = std::rc::Rc::new(std::cell::Cell::new(0_usize));
            recorder.connect_local("peak", false, {
                let peaks = peaks.clone();
                move |_| {
                    peaks.set(peaks.get() + 1);
                    None
                }
            });
            awaited(context, "the peaks", || peaks.get() >= 10);
            drop(recorder);
            awaited(context, "the stop", || {
                gstreamer::prelude::ElementExtManual::current_state(&pipeline)
                    == gstreamer::State::Null
            });
            let extension = encoding(codec, Channels::Mono).format().extension();
            let path = place.path().join(format!("Cut 1.{extension}"));
            let file = std::fs::read(&path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            match codec {
                SoundCodec::Flac => {
                    assert_eq!(finished::stream_info(&file).samples, 0, "unknown");
                    assert!(finished::decoded(&path, "flacparse ! flacdec").samples > 0);
                }
                SoundCodec::Vorbis | SoundCodec::Opus => {
                    let pages = finished::pages(&file);
                    assert!(
                        pages.iter().all(|page| !page.last),
                        "{codec:?}: no end said"
                    );
                    let decoding = if codec == SoundCodec::Opus {
                        "opusdec"
                    } else {
                        "vorbisdec"
                    };
                    let decoded = finished::decoded(&path, &format!("oggdemux ! {decoding}"));
                    assert!(decoded.samples > 0, "{codec:?}");
                }
                SoundCodec::Mp3 | SoundCodec::Aac => {
                    let frames = finished::frames(&file);
                    assert!(frames.counted > 0, "{codec:?}");
                    assert_eq!(
                        (frames.said_frames, frames.said_bytes, frames.lame),
                        (None, None, None),
                        "{codec:?}: no length said"
                    );
                    let decoded = finished::decoded(&path, "mpegaudioparse ! mpg123audiodec");
                    assert!(decoded.samples > 0, "{codec:?}");
                }
            }
            std::fs::remove_file(&path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
    });
}

/// Verifies: R22.4, R22.18. Technique: fault-injection. Oracle: specification.
///
/// An MP3 whose Info frame cannot be filled is kept, and the failure said:
/// its first byte overwritten while it records, the stream appended
/// behind it unharmed, so that the file no longer begins with a frame.
#[test]
fn an_mp3_whose_info_frame_is_gone_is_kept_and_the_failure_said() {
    use std::io::Write as _;
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        let failures = signalled(&recorder, "failed");
        let before = last_kept();
        recorder.start(
            KEPT_TONE,
            None,
            place.path(),
            encoding(SoundCodec::Mp3, Channels::Mono),
            "Broken %d",
        );
        let _pipeline = graph_of(context, before.as_ref());
        awaited(context, "a level", || recorder.duration() > 0);
        let path = place.path().join("Broken 1.mp3");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|mut file| file.write_all(&[0]))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        recorder.stop();
        awaited(context, "the end", || recorder.status() == Status::Idle);
        let kept = recorder
            .take_kept()
            .unwrap_or_else(|| panic!("nothing kept"));
        assert_eq!(kept.path, path);
        assert_eq!(failures.get(), 1);
        let error = recorder
            .take_failure()
            .unwrap_or_else(|| panic!("no failure"));
        assert!(
            matches!(
                &error,
                Error::Finished {
                    source: atomos_sound_recorder_model::mp3::Unfinished::NoInfo,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            atomos_error::said(&error),
            format!(
                "the length of the recording {} could not be written into it: the recording does not begin with its Info frame",
                path.display()
            )
        );
    });
}

#[test]
fn a_paused_recording_resumes_and_a_cancelled_one_is_kept_to_be_deleted() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        assert!(recorder.allows(Command::Start));
        recorder.pause();
        assert_eq!(recorder.state(), State::Idle, "nothing to pause");
        recorder.start(
            TONE,
            Some("alsa_input.usb-test.mono-fallback".to_owned()),
            place.path(),
            encoding(SoundCodec::Opus, Channels::Stereo),
            "Take %d",
        );
        assert_eq!(recorder.status(), Status::Recording);
        let made = place.path().join("Take 1.opus");
        awaited(context, "the file", || {
            made.exists() && recorder.duration() > 0
        });
        // Other tests of the process ask for the default meanwhile.
        assert!(
            asked().contains(&Some("alsa_input.usb-test.mono-fallback".to_owned())),
            "the microphone chosen is captured"
        );
        recorder.pause();
        assert_eq!(recorder.status(), Status::Paused);
        recorder.resume();
        assert_eq!(recorder.status(), Status::Recording);
        recorder.pause();
        recorder.cancel();
        assert_eq!(recorder.status(), Status::Finishing);
        awaited(context, "the end", || recorder.status() == Status::Idle);
        // Kept, marked discarded: the window deletes it unless undone.
        let kept = recorder
            .take_kept()
            .unwrap_or_else(|| panic!("a cancelled recording with sound is kept"));
        assert!(kept.discarded);
        assert_eq!(kept.path, made);
        assert!(made.exists());
        recorder.stop();
        assert_eq!(recorder.status(), Status::Idle, "nothing to stop");
    });
}

#[test]
fn a_recording_stopped_before_a_sound_is_not_kept() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        recorder.start(
            TONE,
            None,
            place.path(),
            encoding(SoundCodec::Flac, Channels::Mono),
            "Recording %d",
        );
        // Stopped while its file is still being made.
        recorder.stop();
        awaited(context, "the end", || recorder.status() == Status::Idle);
        assert!(recorder.take_kept().is_none());
        awaited(context, "the file's removal", || {
            !place.path().join("Recording 1.flac").exists()
        });
    });
}

#[test]
fn every_failure_is_said_and_the_recorder_goes_idle() {
    on_context(|context| {
        let place = recordings_place();
        let failed = |recorder: &Recorder| {
            let count = std::rc::Rc::new(std::cell::Cell::new(0));
            recorder.connect_local("failed", false, {
                let count = count.clone();
                move |_| {
                    count.set(count.get() + 1);
                    None
                }
            });
            count
        };
        // No element: the file is removed again.
        let recorder = Recorder::new();
        let count = failed(&recorder);
        let devices = Devices {
            source: no_source,
            sink: silence,
            provider: provider::NAME,
        };
        recorder.start(
            devices,
            None,
            place.path(),
            encoding(SoundCodec::Opus, Channels::Mono),
            "Missing %d",
        );
        awaited(context, "the failure", || count.get() == 1);
        assert!(matches!(
            recorder.take_failure(),
            Some(Error::Element {
                element: "source",
                ..
            })
        ));
        assert_eq!(recorder.status(), Status::Idle);
        awaited(context, "the removal", || {
            !place.path().join("Missing 1.opus").exists()
        });
        // A source that fails as it starts.
        let devices = Devices {
            source: unreadable,
            sink: silence,
            provider: provider::NAME,
        };
        recorder.start(
            devices,
            None,
            place.path(),
            encoding(SoundCodec::Opus, Channels::Mono),
            "Broken %d",
        );
        awaited(context, "the failure", || count.get() == 2);
        let error = recorder
            .take_failure()
            .unwrap_or_else(|| panic!("no failure"));
        assert!(
            matches!(error, Error::State { .. } | Error::Stream { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(recorder.status(), Status::Idle);
        // A directory that cannot be made: a file stands in its way.
        let blocked = place.path().join("blocked");
        std::fs::write(&blocked, b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        recorder.start(
            TONE,
            None,
            &blocked.join("inner"),
            encoding(SoundCodec::Opus, Channels::Mono),
            "R %d",
        );
        awaited(context, "the failure", || count.get() == 3);
        let error = recorder
            .take_failure()
            .unwrap_or_else(|| panic!("no failure"));
        assert!(matches!(error, Error::Directory { .. }));
        assert_eq!(
            atomos_error::said(&error),
            format!(
                "the recordings directory {} could not be made: Not a directory (os error 20)",
                blocked.join("inner").display()
            )
        );
        // A translation that names nothing.
        recorder.start(
            TONE,
            None,
            place.path(),
            encoding(SoundCodec::Opus, Channels::Mono),
            "a/%d",
        );
        awaited(context, "the failure", || count.get() == 4);
        assert!(matches!(recorder.take_failure(), Some(Error::Unnamed)));
    });
}

/// Verifies: R22.4. Technique: partition. Oracle: specification.
///
/// Every failure is said: an element of the graph not made with its
/// settings -- one no plugin has, a setting it cannot take -- is the one
/// maker's failure itself, said in its words with every cause under them,
/// never a copy of it that could say other words.
#[test]
fn an_element_not_made_with_its_settings_is_the_recorder_s_failure() {
    use atomos_gstreamer::element::Unconfigured;
    let unset = || Unconfigured::Unset {
        element: "opusenc",
        property: "bitrate",
        value: "loud".to_owned(),
    };
    let missing = || Unconfigured::Made {
        element: "lamemp3enc",
        source: glib::BoolError::new("no such element", file!(), module_path!(), line!()),
    };
    for (made, said) in [
        (unset(), "opusenc takes no bitrate of loud"),
        (
            missing(),
            "GStreamer could not make the element lamemp3enc: no such element",
        ),
    ] {
        let words = atomos_error::said(&made);
        assert_eq!(words, said);
        let failure = Error::from(made);
        assert_eq!(atomos_error::said(&failure), words);
        assert!(matches!(failure, Error::Configured(_)), "{failure:?}");
    }
    assert!(matches!(
        Error::from(unset()),
        Error::Configured(Unconfigured::Unset {
            element: "opusenc",
            property: "bitrate",
            ..
        })
    ));
    assert!(matches!(
        Error::from(missing()),
        Error::Configured(Unconfigured::Made {
            element: "lamemp3enc",
            ..
        })
    ));
}

/// The kept tone and silence.
const KEPT_TONE: Devices = Devices {
    source: kept_tone,
    sink: silence,
    provider: provider::NAME,
};

thread_local! {
    /// Whether a capture on this thread made its source: what the
    /// recorder does on the context's thread once the file is there, and
    /// before which a pause or a resume finds no pipeline.
    static CAPTURED: Cell<bool> = const { Cell::new(false) };
}

/// The test tone, the capture that made it said on the calling thread.
fn said_tone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    CAPTURED.set(true);
    tone(device)
}

/// The test tone, its capture said, and silence.
const SAID_TONE: Devices = Devices {
    source: said_tone,
    sink: silence,
    provider: provider::NAME,
};

/// Starts a recording of the kept tone and waits for its first level.
fn listening(context: &glib::MainContext, recorder: &Recorder, place: &Path) {
    recorder.start(
        KEPT_TONE,
        None,
        place,
        encoding(SoundCodec::Vorbis, Channels::Stereo),
        "Heard %d",
    );
    awaited(context, "a level", || recorder.duration() > 0);
}

#[test]
fn a_command_the_state_does_not_allow_changes_nothing() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        recorder.resume();
        assert_eq!(recorder.state(), State::Idle, "nothing to resume");
        // Started twice: the second start is refused.
        CAPTURED.set(false);
        for _ in 0..2 {
            recorder.start(
                SAID_TONE,
                None,
                place.path(),
                encoding(SoundCodec::Opus, Channels::Mono),
                "Early %d",
            );
        }
        // Paused while its file is still being made: it begins paused. The
        // capture begins on this thread once the file is there, never as
        // soon as the file is: a resume before it would find no pipeline
        // to resume, and the capture would begin recording.
        recorder.pause();
        assert_eq!(recorder.status(), Status::Paused);
        awaited(context, "the capture", || CAPTURED.get());
        assert!(place.path().join("Early 1.opus").exists());
        for _ in 0..20 {
            context.iteration(false);
        }
        assert_eq!(recorder.status(), Status::Paused);
        assert_eq!(recorder.duration(), 0, "a paused capture hears nothing");
        assert!(
            !place.path().join("Early 2.opus").exists(),
            "the second start was refused"
        );
        recorder.resume();
        awaited(context, "a level", || recorder.duration() > 0);
        recorder.stop();
        awaited(context, "the end", || recorder.status() == Status::Idle);
        assert!(recorder.take_kept().is_some());
    });
}

#[test]
fn what_the_pipeline_says_is_heard() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        listening(context, &recorder, place.path());
        // A warning is the journal's; the recording goes on.
        posted(|source| {
            gstreamer::message::Warning::builder(gstreamer::CoreError::Failed, "a test warns")
                .src(source)
                .build()
        });
        for _ in 0..20 {
            context.iteration(false);
        }
        assert_eq!(recorder.status(), Status::Recording);
        // An element's message of another kind is no level, and passes.
        posted(|source| {
            gstreamer::message::Element::builder(gstreamer::Structure::new_empty("atomos-test"))
                .src(source)
                .build()
        });
        for _ in 0..20 {
            context.iteration(false);
        }
        assert_eq!(recorder.status(), Status::Recording);
        // A plugin missing ends it.
        posted(|source| {
            gstreamer_pbutils::MissingPluginMessage::builder_for_element("atomos-no-such-element")
                .src(source)
                .build()
        });
        awaited(context, "the end", || recorder.status() == Status::Idle);
        assert!(matches!(
            recorder.take_failure(),
            Some(Error::Plugin { .. })
        ));
        // So does a failure of the stream.
        listening(context, &recorder, place.path());
        posted(|source| {
            gstreamer::message::Error::builder(gstreamer::CoreError::Failed, "a test fails")
                .src(source)
                .build()
        });
        awaited(context, "the end", || recorder.status() == Status::Idle);
        assert!(matches!(
            recorder.take_failure(),
            Some(Error::Stream { .. })
        ));
    });
}

#[test]
fn a_directory_that_takes_no_file_fails_the_start() {
    on_context(|context| {
        let place = recordings_place();
        chmod(place.path(), 0o555);
        let recorder = Recorder::new();
        recorder.start(
            TONE,
            None,
            place.path(),
            encoding(SoundCodec::Opus, Channels::Mono),
            "Refused %d",
        );
        awaited(context, "the failure", || recorder.status() == Status::Idle);
        chmod(place.path(), 0o755);
        assert!(matches!(recorder.take_failure(), Some(Error::File { .. })));
    });
}

#[test]
fn the_session_s_devices_are_gstreamer_s_own() {
    atomos_gstreamer::start();
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pulse = gstreamer::ElementFactory::find("pulsesrc").is_some();
    for device in [None, Some("alsa_input.usb-test.mono-fallback")] {
        match atomos_sound_recorder::devices::microphone(device) {
            Ok(source) => {
                assert!(pulse);
                assert_eq!(gstreamer::prelude::GstObjectExt::name(&source), "source");
                assert_eq!(
                    glib::prelude::ObjectExt::property::<Option<String>>(&source, "device")
                        .as_deref(),
                    device,
                    "the microphone asked for is the one captured"
                );
            }
            Err(_) => assert!(!pulse, "pulsesrc is there and was not made"),
        }
    }
    let speakers = atomos_sound_recorder::devices::speakers()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(gstreamer::prelude::GstObjectExt::name(&speakers), "sink");
    let session = Devices::default();
    assert_eq!(session.provider, "pulsedeviceprovider");
    assert!(std::ptr::fn_addr_eq(
        session.sink,
        atomos_sound_recorder::devices::speakers as fn() -> _
    ));
}

#[test]
fn a_recorder_dropped_while_it_records_lets_the_microphone_go() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        listening(context, &recorder, place.path());
        let source = kept();
        drop(recorder);
        for _ in 0..20 {
            context.iteration(false);
        }
        assert_eq!(
            gstreamer::prelude::ElementExtManual::current_state(&source),
            gstreamer::State::Null,
            "the capture stopped with its recorder"
        );
    });
}

/// A live tone whose end of stream never leaves it: its pad drops it.
fn endless_tone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    use gstreamer::prelude::*;
    let source = tone(device)?;
    let pad = source
        .static_pad("src")
        .unwrap_or_else(|| panic!("audiotestsrc has no source pad"));
    pad.add_probe(gstreamer::PadProbeType::EVENT_DOWNSTREAM, |_, info| {
        if info
            .event()
            .is_some_and(|event| event.type_() == gstreamer::EventType::Eos)
        {
            gstreamer::PadProbeReturn::Drop
        } else {
            gstreamer::PadProbeReturn::Ok
        }
    });
    Ok(source)
}

#[test]
fn a_stream_that_does_not_end_is_kept_at_its_bound() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        let devices = Devices {
            source: endless_tone,
            sink: silence,
            provider: provider::NAME,
        };
        recorder.start(
            devices,
            None,
            place.path(),
            encoding(SoundCodec::Vorbis, Channels::Mono),
            "Endless %d",
        );
        awaited(context, "a level", || recorder.duration() > 0);
        let stopped = Instant::now();
        recorder.stop();
        awaited(context, "the bound", || recorder.status() == Status::Idle);
        assert!(stopped.elapsed() >= atomos_sound_recorder::recorder::FINISHING);
        assert!(recorder.take_kept().is_some(), "what was written is kept");
    });
}

thread_local! {
    /// The sources the makers below made on this thread, in order.
    static MADE: RefCell<Vec<gstreamer::Element>> = const { RefCell::new(Vec::new()) };
}

/// `made`, kept in [`MADE`].
fn noted(
    made: Result<gstreamer::Element, glib::BoolError>,
) -> Result<gstreamer::Element, glib::BoolError> {
    let element = made?;
    MADE.with_borrow_mut(|list| list.push(element.clone()));
    Ok(element)
}

/// The sources made on this thread since [`MADE`] was last emptied.
fn sources() -> Vec<gstreamer::Element> {
    MADE.with_borrow(Clone::clone)
}

/// The source made `at` on this thread since [`MADE`] was last emptied,
/// the first at 0.
fn source(at: usize) -> gstreamer::Element {
    sources()
        .get(at)
        .cloned()
        .unwrap_or_else(|| panic!("no source {at}"))
}

/// A live source that sends no sound: a microphone whose sound server took
/// the stream and has sent nothing yet.
fn mute(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    let caps = gstreamer::Caps::builder("audio/x-raw")
        .field("format", "S16LE")
        .field("layout", "interleaved")
        .field("rate", 48_000_i32)
        .field("channels", 1_i32)
        .build();
    gstreamer::ElementFactory::make("appsrc")
        .property("is-live", true)
        .property("format", gstreamer::Format::Time)
        .property("caps", caps)
        .build()
}

/// The live tone, noted.
fn noted_tone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    noted(tone(device))
}

/// The live tone first, and a mute source each time after, noted.
fn tone_then_mute(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    if MADE.with_borrow(Vec::is_empty) {
        noted(tone(device))
    } else {
        noted(mute(device))
    }
}

/// The live tone first, and each time after an element of no pad, which
/// links to nothing, noted.
fn tone_then_padless(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    use gstreamer::prelude::*;
    if MADE.with_borrow(Vec::is_empty) {
        noted(tone(device))
    } else {
        noted(Ok(gstreamer::Bin::new().upcast()))
    }
}

/// A mute source, noted.
fn noted_mute(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    noted(mute(device))
}

/// The tone whose end of stream never leaves it, noted.
fn noted_endless_tone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    noted(endless_tone(device))
}

/// The devices of `source` and silence.
const fn devices_of(source: atomos_sound_recorder::devices::SourceMaker) -> Devices {
    Devices {
        source,
        sink: silence,
        provider: provider::NAME,
    }
}

/// `element`'s word that it lost its sound server, as `pulsesrc` says it
/// when PipeWire's `PulseAudio` server ends (measurement 0363).
fn lost(element: &gstreamer::Element) {
    use gstreamer::prelude::ElementExt;
    let posted = element.post_message(
        gstreamer::message::Error::builder(
            gstreamer::ResourceError::Failed,
            "Disconnected: Connection terminated",
        )
        .src(element)
        .build(),
    );
    assert!(posted.is_ok(), "posted on its bus");
}

/// Counts the buffers that leave `source` from now on.
fn sent(source: &gstreamer::Element) -> Arc<AtomicUsize> {
    use gstreamer::prelude::*;
    let count = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&count);
    let pad = source
        .static_pad("src")
        .unwrap_or_else(|| panic!("the source has no pad"));
    let probe = pad.add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
        counting.fetch_add(1, Ordering::SeqCst);
        gstreamer::PadProbeReturn::Ok
    });
    assert!(probe.is_some(), "the pad is probed");
    count
}

/// The element `source` feeds.
fn fed(source: &gstreamer::Element) -> gstreamer::Element {
    use gstreamer::prelude::*;
    source
        .static_pad("src")
        .and_then(|pad| pad.peer())
        .and_then(|pad| pad.parent_element())
        .unwrap_or_else(|| panic!("the source feeds nothing"))
}

/// Counts what `recorder` says of `signal`.
fn signalled(recorder: &Recorder, signal: &str) -> std::rc::Rc<Cell<usize>> {
    let count = std::rc::Rc::new(Cell::new(0));
    recorder.connect_local(signal, false, {
        let count = count.clone();
        move |_| {
            count.set(count.get() + 1);
            None
        }
    });
    count
}

/// Waits until a second source was made, or the recording ended, and
/// says that the recording goes on.
fn replaced(context: &glib::MainContext, recorder: &Recorder) {
    awaited(
        context,
        "the source replaced or the recording ended",
        || sources().len() == 2 || recorder.status() == Status::Idle,
    );
    assert_eq!(
        recorder.status(),
        Status::Recording,
        "the lost server ended the recording: {:?}",
        recorder
            .take_failure()
            .map(|error| atomos_error::said(&error))
    );
}

#[test]
fn a_recording_whose_source_lost_its_server_records_on_into_the_same_file() {
    use gstreamer::prelude::*;
    on_context(|context| {
        MADE.take();
        let place = recordings_place();
        let recorder = Recorder::new();
        let failures = signalled(&recorder, "failed");
        recorder.start(
            devices_of(noted_tone),
            None,
            place.path(),
            encoding(SoundCodec::Opus, Channels::Mono),
            "Restart %d",
        );
        awaited(context, "a level", || recorder.duration() > 0);
        let first = source(0);
        // Said twice before the recorder hears either: a source may say its
        // loss again before it is stopped, and the second is past.
        lost(&first);
        lost(&first);
        replaced(context, &recorder);
        let successor = source(1);
        assert!(first.parent().is_none(), "the lost source is taken out");
        assert_eq!(first.current_state(), gstreamer::State::Null);
        // The successor's sound reaches the level, in the same pipeline.
        let pipeline = successor
            .parent()
            .unwrap_or_else(|| panic!("the successor is in no pipeline"));
        assert!(fed(&successor).has_as_ancestor(&pipeline));
        let leaving = sent(&successor);
        let peaks = signalled(&recorder, "peak");
        awaited(context, "the successor's sound measured", || {
            leaving.load(Ordering::SeqCst) >= 10 && peaks.get() >= 5
        });
        assert_eq!(recorder.status(), Status::Recording);
        assert_eq!(failures.get(), 0, "nothing failed");
        assert_eq!(sources().len(), 2, "replaced once");
        recorder.stop();
        awaited(context, "the end of the stream", || {
            recorder.status() == Status::Idle
        });
        assert!(recorder.take_failure().is_none());
        let kept = recorder
            .take_kept()
            .unwrap_or_else(|| panic!("the recording is kept"));
        assert_eq!(kept.path, place.path().join("Restart 1.opus"));
        assert!(!kept.discarded);
        assert!(kept.peaks.len() >= 6, "the peaks of both sources");
        // Its stream ended: the file says how long it is.
        assert!(
            discovered(&kept.path)
                .duration()
                .is_some_and(|duration| duration.nseconds() > 0)
        );
    });
}

#[test]
fn a_successor_lost_before_it_sent_sound_ends_the_recording() {
    on_context(|context| {
        MADE.take();
        let place = recordings_place();
        let recorder = Recorder::new();
        let failures = signalled(&recorder, "failed");
        recorder.start(
            devices_of(tone_then_mute),
            None,
            place.path(),
            encoding(SoundCodec::Vorbis, Channels::Mono),
            "Twice %d",
        );
        awaited(context, "a level", || recorder.duration() > 0);
        let first = source(0);
        lost(&first);
        replaced(context, &recorder);
        // The successor is mute: lost before it sent sound, it is a source
        // that cannot capture.
        let successor = source(1);
        lost(&successor);
        awaited(context, "the end", || recorder.status() == Status::Idle);
        assert_eq!(failures.get(), 1, "the failure said");
        assert!(matches!(
            recorder.take_failure(),
            Some(Error::Stream { .. })
        ));
        assert_eq!(sources().len(), 2, "not made a third time");
        let kept = recorder
            .take_kept()
            .unwrap_or_else(|| panic!("what the tone recorded is kept"));
        assert_eq!(kept.path, place.path().join("Twice 1.ogg"));
    });
}

#[test]
fn a_successor_that_cannot_be_linked_ends_the_recording() {
    on_context(|context| {
        MADE.take();
        let place = recordings_place();
        let recorder = Recorder::new();
        let failures = signalled(&recorder, "failed");
        recorder.start(
            devices_of(tone_then_padless),
            None,
            place.path(),
            encoding(SoundCodec::Vorbis, Channels::Mono),
            "Unlinked %d",
        );
        awaited(context, "a level", || recorder.duration() > 0);
        lost(&source(0));
        awaited(context, "the end", || recorder.status() == Status::Idle);
        assert_eq!(failures.get(), 1, "the failure said");
        let failure = recorder
            .take_failure()
            .unwrap_or_else(|| panic!("no failure"));
        assert!(
            matches!(failure, Error::Pipeline { .. }),
            "{}",
            atomos_error::said(&failure)
        );
        assert_eq!(sources().len(), 2, "made anew once");
    });
}

/// Starts a recording by `recorder` from `devices` into `place`, and runs
/// `context` until its source is made.
fn begun(context: &glib::MainContext, recorder: &Recorder, devices: Devices, place: &Path) {
    MADE.take();
    recorder.start(
        devices,
        None,
        place,
        encoding(SoundCodec::Opus, Channels::Mono),
        "Ended %d",
    );
    awaited(context, "the source", || !sources().is_empty());
}

/// Runs `context` until `recorder` is idle, and says that it failed by its
/// stream once more, no source made anew.
fn ended_by_the_stream(
    context: &glib::MainContext,
    recorder: &Recorder,
    failures: &Cell<usize>,
    before: usize,
) {
    awaited(context, "the end", || recorder.status() == Status::Idle);
    assert_eq!(failures.get(), before + 1, "the failure said");
    let failure = recorder
        .take_failure()
        .unwrap_or_else(|| panic!("no failure"));
    assert!(
        matches!(failure, Error::Stream { .. }),
        "{}",
        atomos_error::said(&failure)
    );
    assert_eq!(sources().len(), 1, "no source made anew");
}

#[test]
fn a_source_lost_before_it_sent_sound_or_once_stopped_or_another_part_s_loss_ends_the_recording() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        let failures = signalled(&recorder, "failed");
        // A source that never sent sound: lost, it cannot capture.
        begun(context, &recorder, devices_of(noted_mute), place.path());
        let mute = source(0);
        lost(&mute);
        ended_by_the_stream(context, &recorder, &failures, 0);
        assert!(recorder.take_kept().is_none(), "nothing was recorded");
        // Another part's loss, after the source sent sound: the converter's.
        begun(context, &recorder, devices_of(noted_tone), place.path());
        awaited(context, "a level", || recorder.duration() > 0);
        lost(&fed(&source(0)));
        ended_by_the_stream(context, &recorder, &failures, 1);
        assert!(recorder.take_kept().is_some(), "what was written is kept");
        // Stopped, its end of stream sent to the source: a successor would
        // never end, and the loss ends the recording before its bound.
        begun(
            context,
            &recorder,
            devices_of(noted_endless_tone),
            place.path(),
        );
        awaited(context, "a level", || recorder.duration() > 0);
        recorder.stop();
        let stopped = Instant::now();
        lost(&source(0));
        ended_by_the_stream(context, &recorder, &failures, 2);
        assert!(stopped.elapsed() < atomos_sound_recorder::recorder::FINISHING);
        assert!(recorder.take_kept().is_some(), "what was written is kept");
    });
}

#[test]
fn a_meter_whose_source_lost_its_server_measures_on() {
    use gstreamer::prelude::*;
    on_context(|context| {
        MADE.take();
        let heard = std::rc::Rc::new(Cell::new(0_usize));
        let meter = Meter::start(devices_of(noted_tone), None, {
            let heard = heard.clone();
            move |_| heard.set(heard.get() + 1)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        awaited(context, "a level", || heard.get() > 0);
        let first = source(0);
        lost(&first);
        lost(&first);
        awaited(context, "the source replaced", || sources().len() == 2);
        let successor = source(1);
        assert!(first.parent().is_none(), "the lost source is taken out");
        let leaving = sent(&successor);
        let before = heard.get();
        awaited(context, "the successor's sound measured", || {
            leaving.load(Ordering::SeqCst) >= 10 && heard.get() >= before + 5
        });
        assert_eq!(sources().len(), 2, "replaced once");
        drop(meter);
        assert_eq!(successor.current_state(), gstreamer::State::Null);
    });
}

#[test]
fn a_meter_whose_successor_cannot_be_linked_holds_it_alone() {
    use gstreamer::prelude::*;
    on_context(|context| {
        MADE.take();
        let heard = std::rc::Rc::new(Cell::new(0_usize));
        let meter = Meter::start(devices_of(tone_then_padless), None, {
            let heard = heard.clone();
            move |_| heard.set(heard.get() + 1)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        awaited(context, "a level", || heard.get() > 0);
        let first = source(0);
        lost(&first);
        awaited(context, "the source made anew", || sources().len() == 2);
        let successor = source(1);
        assert!(first.parent().is_none(), "the lost source is taken out");
        assert!(
            successor.parent().is_some(),
            "its successor is in the pipeline, though it feeds nothing"
        );
        drop(meter);
        assert_eq!(successor.current_state(), gstreamer::State::Null);
    });
}

#[test]
fn a_meter_whose_source_never_sent_sound_keeps_it() {
    use gstreamer::prelude::*;
    on_context(|context| {
        MADE.take();
        let meter = Meter::start(devices_of(noted_mute), None, |_| {})
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mute = source(0);
        let bus = mute
            .parent()
            .and_downcast::<gstreamer::Pipeline>()
            .and_then(|pipeline| pipeline.bus())
            .unwrap_or_else(|| panic!("the source is in no pipeline"));
        lost(&mute);
        awaited(context, "the bus read", || !bus.have_pending());
        assert_eq!(sources().len(), 1, "no source made anew");
        assert!(mute.parent().is_some(), "the source stays");
        drop(meter);
    });
}

/// The built-in microphone: one channel, the default.
const BUILT_IN: Plugged = Plugged {
    default: true,
    ..Plugged::microphone("alsa_input.pci.analog-mono", "Built-in Audio", "1")
};

/// A headset of two channels.
const HEADSET: Plugged = Plugged::microphone("alsa_input.usb.headset", "Headset", "2");

/// The monitor of the speakers, which is no microphone.
const MONITOR: Plugged = Plugged {
    monitor: true,
    ..Plugged::microphone(
        "alsa_output.pci.analog-stereo.monitor",
        "Monitor of Speakers",
        "2",
    )
};

/// A microphone whose channels only its caps say.
const CAPS_ONLY: Plugged = Plugged {
    channels: None,
    caps: &[1],
    ..Plugged::microphone("bluez_input.phone", "Phone", "")
};

/// A microphone whose channels its sound server writes as an integer.
const COUNTED: Plugged = Plugged {
    channels: None,
    integer: Some(2),
    ..Plugged::microphone("alsa_input.usb.interface", "Audio Interface", "")
};

/// A microphone whose caps say no one count of channels.
const UNCOUNTED: Plugged = Plugged {
    channels: None,
    caps: &[1, 2],
    ..Plugged::microphone("alsa_input.usb.array", "Microphone Array", "")
};

/// A camera, which no recording captures sound from.
const CAMERA: Plugged = Plugged {
    class: "Video/Source",
    ..Plugged::microphone("v4l2.camera", "Camera", "")
};

/// A source the sound server names nothing.
const NAMELESS: Plugged = Plugged::microphone("", "Nameless", "2");

#[test]
fn the_microphones_follow_the_sound_server_or_leave_the_default() {
    on_context(|context| {
        provider::plug(&[
            HEADSET, BUILT_IN, MONITOR, CAPS_ONLY, COUNTED, UNCOUNTED, CAMERA, NAMELESS,
        ]);
        let microphones = Microphones::new();
        assert!(microphones.found().is_empty(), "nothing before the start");
        assert!(!microphones.listed());
        assert_eq!(
            microphones.capture(HEADSET.name),
            Captured {
                device: Some(HEADSET.name.to_owned()),
                channels: None,
                missing: false
            },
            "unread, the chosen one is asked for: none is known missing"
        );
        let changes = std::rc::Rc::new(std::cell::Cell::new(0));
        microphones.connect_changed({
            let changes = changes.clone();
            move |_| changes.set(changes.get() + 1)
        });
        microphones.start(provider::NAME);
        microphones.start(provider::NAME);
        awaited(context, "the sources", || microphones.found().len() == 6);
        assert!(microphones.listed());
        let found = microphones.found();
        let channels = |name: &str| {
            found
                .iter()
                .find(|source| source.name == name)
                .and_then(|source| source.channels)
        };
        assert_eq!(channels(COUNTED.name), Some(2), "an integer count");
        assert_eq!(channels(UNCOUNTED.name), None, "caps of two counts");
        let phone = found
            .iter()
            .find(|source| source.name == "bluez_input.phone")
            .unwrap_or_else(|| panic!("the phone is listed"));
        assert_eq!(phone.channels, Some(1), "its caps say one channel");
        let monitor = found
            .iter()
            .find(|source| source.monitor)
            .unwrap_or_else(|| panic!("the monitor is found"));
        assert_eq!(monitor.channels, Some(2));
        assert!(
            found
                .iter()
                .any(|source| source.default && source.name == BUILT_IN.name)
        );
        // Offered by description, the monitor not.
        let offered: Vec<String> = microphones
            .offered()
            .into_iter()
            .map(|source| source.description)
            .collect();
        assert_eq!(
            offered,
            [
                "Audio Interface",
                "Built-in Audio",
                "Headset",
                "Microphone Array",
                "Phone"
            ]
        );
        assert_eq!(
            microphones.capture(""),
            Captured {
                device: None,
                channels: Some(1),
                missing: false
            },
            "the default, as the session's default has one channel"
        );
        assert_eq!(
            microphones.capture(HEADSET.name),
            Captured {
                device: Some(HEADSET.name.to_owned()),
                channels: Some(2),
                missing: false
            }
        );
        assert_eq!(
            microphones.capture("alsa_input.usb.unplugged"),
            Captured {
                device: None,
                channels: Some(1),
                missing: true
            },
            "a microphone not connected gives way to the default"
        );
        assert!(
            microphones.capture(MONITOR.name).missing,
            "a monitor is no microphone"
        );
        followed(context, &microphones, &changes);
        nothing_listed(context);
    });
}

/// `microphones`, started, follow what is plugged in and out, each change
/// counted in `changes`, and let the provider go as they stop or go.
fn followed(
    context: &glib::MainContext,
    microphones: &Microphones,
    changes: &std::rc::Rc<std::cell::Cell<u32>>,
) {
    // Unplugged, and plugged in again: each said.
    let before = changes.get();
    provider::plug(&[BUILT_IN]);
    awaited(context, "the unplugging", || microphones.found().len() == 1);
    assert!(changes.get() > before);
    // A monitor alone is no microphone; and nothing at all is none either.
    provider::plug(&[MONITOR]);
    awaited(context, "the microphone unplugged", || {
        microphones.unavailable() == Some(Unavailable::NoMicrophone)
    });
    assert_eq!(microphones.found().len(), 1, "the monitor stays listed");
    provider::plug(&[]);
    awaited(context, "everything unplugged", || {
        microphones.found().is_empty()
    });
    assert_eq!(microphones.unavailable(), Some(Unavailable::NoMicrophone));
    provider::plug(&[BUILT_IN]);
    awaited(context, "the microphone plugged in again", || {
        microphones.unavailable().is_none()
    });
    provider::plug(&[BUILT_IN, HEADSET]);
    awaited(context, "the plugging in", || {
        microphones.found().len() == 2
    });
    // The same list again says nothing, nor does a message of another
    // kind on the provider's bus.
    let settled = changes.get();
    microphones.set_found(microphones.found());
    let provider_ = gstreamer::DeviceProviderFactory::by_name(provider::NAME)
        .unwrap_or_else(|| panic!("the tests' provider is registered"));
    gstreamer::prelude::DeviceProviderExt::bus(&provider_)
        .post(gstreamer::message::Application::new(
            gstreamer::Structure::new_empty("atomos-test"),
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for _ in 0..20 {
        context.iteration(false);
    }
    assert_eq!(changes.get(), settled);
    microphones.stop();
    microphones.stop();
    // Started again, it lists anew.
    microphones.start(provider::NAME);
    awaited(context, "the sources again", || {
        microphones.found().len() == 2
    });
    microphones.stop();
    // Stopped before its provider started, it lets the provider go.
    let early = Microphones::new();
    assert_eq!(
        early.unavailable(),
        None,
        "unread, nothing says a recording cannot be made"
    );
    early.start(provider::NAME);
    early.stop();
    // The worker's start comes back, and is stopped again.
    for _ in 0..100 {
        context.iteration(false);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the worker's start to come back and be stopped again; the event would be the microphones' word that a start came back, which they do not give"
        )]
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(early.found(), Vec::new());
    // Started, stopped and started again before the first start came
    // back: one start followed, the other stopped, and stopped, nothing
    // follows the provider.
    let again = Microphones::new();
    again.start(provider::NAME);
    again.stop();
    again.start(provider::NAME);
    awaited(context, "the sources", || again.found().len() == 2);
    for _ in 0..100 {
        context.iteration(false);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the worker's start to come back and be stopped again; the event would be the microphones' word that a start came back, which they do not give"
        )]
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    again.stop();
    assert!(
        !gstreamer::prelude::DeviceProviderExt::is_started(&provider_),
        "each start stopped"
    );
    // Dropped while it follows, it lets the provider go too.
    let dropped = Microphones::new();
    dropped.start(provider::NAME);
    awaited(context, "the sources", || dropped.found().len() == 2);
    drop(dropped);
    assert!(
        !gstreamer::prelude::DeviceProviderExt::is_started(&provider_),
        "nothing follows the provider"
    );
}

/// How long a refused start is watched: past the two seconds after which
/// the session starts one of its programs again (`RestartSec=2s`), the
/// pause a start asked again would keep.
const WATCHED: Duration = Duration::from_millis(3500);

/// Counts each change `microphones` say.
fn counted(microphones: &Microphones) -> std::rc::Rc<std::cell::Cell<usize>> {
    let changes = std::rc::Rc::new(std::cell::Cell::new(0));
    microphones.connect_changed({
        let changes = changes.clone();
        move |_| changes.set(changes.get() + 1)
    });
    changes
}

/// A provider not there, and one that refuses to start: nothing is
/// listed, no recording can be made, said once, and the microphone
/// chosen is asked for by its name, nothing saying it is not connected;
/// started again where the provider starts, the microphones are found. A
/// refused start is the one start: watched past a session's pause between
/// two starts, with a sound server answering by then, the microphones
/// asked the provider once, and stay unlistable, said once.
fn nothing_listed(context: &glib::MainContext) {
    provider::plug(&[BUILT_IN]);
    let absent = Microphones::new();
    let absent_changes = counted(&absent);
    absent.start("atomosnosuchprovider");
    polled(context, "the absent provider's end", || {
        absent.unavailable() == Some(Unavailable::NoSoundServer)
    });
    assert_eq!(absent_changes.get(), 1, "the absent provider said once");
    polled(context, "the provider let go", || !provider::started());
    provider::refuse(true);
    let refused = Microphones::new();
    let changes = counted(&refused);
    refused.start(provider::NAME);
    // The start is made on a thread of its own, and its refusal told on
    // this context: a pause before the provider may start again was
    // outrun by a loaded machine, which started it after (the flake hunt,
    // 2026-12-21). Waited for is the refusal as the microphones hold it.
    polled(context, "the provider's refusal", || {
        refused.unavailable() == Some(Unavailable::NoSoundServer)
    });
    provider::refuse(false);
    assert_eq!(changes.get(), 1, "the refusal said once");
    // Started again, with a sound server now: the microphone is found, and
    // the refusal is no longer the reason.
    refused.stop();
    refused.start(provider::NAME);
    assert_eq!(refused.unavailable(), None, "pending again");
    assert_eq!(changes.get(), 2, "the reason's end said");
    awaited(context, "the sources", || refused.found().len() == 1);
    refused.stop();
    let refused_again = Microphones::new();
    let again_changes = counted(&refused_again);
    provider::refuse(true);
    let asked = provider::starts();
    refused_again.start(provider::NAME);
    polled(context, "the provider's second refusal", || {
        refused_again.unavailable() == Some(Unavailable::NoSoundServer)
    });
    provider::refuse(false);
    ran_on(context, WATCHED);
    assert_eq!(provider::starts(), asked + 1, "the one start");
    assert_eq!(
        refused_again.unavailable(),
        Some(Unavailable::NoSoundServer),
        "unlistable until started anew"
    );
    assert_eq!(again_changes.get(), 1, "the refusal said once");
    for microphones in [absent, refused_again] {
        assert_eq!(microphones.found(), Vec::new());
        assert!(!microphones.listed());
        assert_eq!(microphones.unavailable(), Some(Unavailable::NoSoundServer));
        assert_eq!(
            microphones.capture(BUILT_IN.name),
            Captured {
                device: Some(BUILT_IN.name.to_owned()),
                channels: None,
                missing: false
            }
        );
    }
    refusal_after_the_stop(context);
}

/// Stopped before the provider's refusal came back: the refusal is not
/// theirs, and nothing says a recording cannot be made.
fn refusal_after_the_stop(context: &glib::MainContext) {
    provider::plug(&[BUILT_IN]);
    provider::refuse(true);
    let stopped = Microphones::new();
    stopped.start(provider::NAME);
    stopped.stop();
    // The start holds the microphones until it comes back from its
    // thread: then the test's is the only reference.
    polled(context, "the refused start's return", || {
        stopped.ref_count() == 1
    });
    provider::refuse(false);
    assert_eq!(stopped.unavailable(), None, "the stopped start's refusal");
    assert!(!stopped.listed());
}
