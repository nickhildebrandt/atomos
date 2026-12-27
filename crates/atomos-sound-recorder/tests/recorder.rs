// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder without a window: a live test tone recorded through the
//! real pipeline in every profile, step and layout of channels, from the
//! microphone asked for, paused and resumed, stopped and kept, cancelled
//! and kept to be deleted, and every way it fails said; and the
//! microphones as the tests' device provider lists them.

mod common;

use std::cell::Cell;
use std::path::Path;
use std::time::{Duration, Instant};

<<<<<<< 0f483eae02
use atomos_desktop_testkit::main_loop::{self, ran_on};
||||||| 9cf6fc58702b
use atomos_desktop_testkit::main_loop::ran_on;
=======
use atomos_desktop_testkit::wait::{drained_on, ran_on, until_undrained_on};
>>>>>>> caa90019f4
use atomos_microphones::choice::Unavailable;
use atomos_microphones::{Captured, Microphones};
use atomos_sound_recorder::devices::Devices;
use atomos_sound_recorder::recorder::{Encoding, Error, Recorder, Status};
use atomos_sound_recorder_model::profile::{Channels, Profile, Quality, Value};
use atomos_sound_recorder_model::recorder::{Command, State};
use atomos_testkit::timeout::Timeout;
use gio::prelude::*;

use common::elements::{
    TONE, asked, kept, kept_tone, no_source, posted, silence, tone, unreadable,
};
use common::files::chmod;
use common::provider::{self, Plugged};

/// A recording in `profile` and `channels`, at the standard quality.
fn encoding(profile: Profile, channels: Channels) -> Encoding {
    Encoding {
        profile,
        quality: Quality::Standard,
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

<<<<<<< 0f483eae02
/// Runs `context`, the thread's own, until `done` holds, within an
/// answer's bound: woken by the dispatch that changes what `done` reads --
/// a start come back from its worker, a message of the provider's bus --
/// or by the bound (`main_loop::waited_on`).
fn awaited(context: &glib::MainContext, what: &str, done: impl Fn() -> bool) {
    if let Err(missed) = main_loop::waited_on(context, Timeout::Answer, done) {
        panic!("{what} {}", atomos_error::said(&missed));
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

||||||| 9cf6fc58702b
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

=======
>>>>>>> caa90019f4
/// A scratch directory under the target's.
fn recordings_place() -> tempfile::TempDir {
    tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Records `peaks` peaks of the tone in `profile`, stops, and returns what
/// was kept.
fn recorded(
    context: &glib::MainContext,
    recorder: &Recorder,
    place: &Path,
    profile: Profile,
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
        encoding(profile, Channels::Mono),
        "Recording %d",
    );
    until_undrained_on(context, "the peaks", || counted.get() >= peaks);
    recorder.disconnect(handler);
    assert!(recorder.duration() > 0, "the level says how long it runs");
    recorder.stop();
    assert_eq!(recorder.status(), Status::Finishing);
    assert!(!recorder.allows(Command::Start));
    until_undrained_on(context, "the end of the stream", || {
        recorder.status() == Status::Idle
    });
    recorder
        .take_kept()
        .unwrap_or_else(|| panic!("{profile:?}: nothing kept"))
}

#[test]
fn every_profile_records_a_file_of_its_type() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        for (profile, number) in Profile::ALL.into_iter().zip(1..) {
            let kept = recorded(context, &recorder, place.path(), profile, 5);
            assert_eq!(
                kept.path,
                place
                    .path()
                    .join(format!("Recording {number}.{}", profile.extension()))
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
            assert!(info.size() > 0, "{profile:?}: the file is empty");
            assert_eq!(
                info.content_type().as_deref(),
                Some(profile.content_type()),
                "{profile:?}"
            );
            let discoverer = gstreamer_pbutils::Discoverer::new(
                gstreamer::ClockTime::from_seconds(Timeout::Answer.duration().as_secs()),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let info = discoverer
                .discover_uri(&gio::File::for_path(&kept.path).uri())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert!(
                info.duration()
                    .is_some_and(|duration| duration.nseconds() > 0),
                "{profile:?}: the file says how long it is"
            );
        }
        assert!(recorder.take_failure().is_none());
    });
}

/// The value `element`'s property `name` has, as the model writes it: an
/// enumeration's by its number.
fn setting(element: &gstreamer::Element, name: &str) -> Value {
    use glib::prelude::ObjectExt;
    let value = element.property_value(name);
    if let Ok(real) = value.get::<f32>() {
        return Value::Real(real);
    }
    if let Ok(integer) = value.get::<i32>() {
        return Value::Integer(integer);
    }
    let (_, chosen) = glib::EnumValue::from_value(&value)
        .unwrap_or_else(|| panic!("{name} is no number of the model's"));
    Value::Integer(chosen.value())
}

#[test]
fn every_step_of_every_profile_reaches_its_encoder() {
    use gstreamer::prelude::*;
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        for profile in Profile::ALL {
            for quality in Quality::ALL {
                for channels in Channels::ALL {
                    let encoding = Encoding {
                        profile,
                        quality,
                        channels,
                    };
                    recorder.start(KEPT_TONE, None, place.path(), encoding, "Step %d");
                    until_undrained_on(context, "a level", || recorder.duration() > 0);
                    let source = kept();
                    let pipeline = source
                        .parent()
                        .and_downcast::<gstreamer::Bin>()
                        .unwrap_or_else(|| panic!("the source is in no pipeline"));
                    let expected = profile.encoder(quality);
                    let encoder = pipeline
                        .iterate_recurse()
                        .into_iter()
                        .filter_map(Result::ok)
                        .find(|element| {
                            element
                                .factory()
                                .is_some_and(|factory| factory.name() == expected.element)
                        })
                        .unwrap_or_else(|| panic!("{encoding:?}: no {}", expected.element));
                    for &(name, value) in expected.settings {
                        assert_eq!(setting(&encoder, name), value, "{encoding:?}: {name}");
                    }
                    // The caps reach the encoder on the thread of encodebin's
                    // queue, the level on the source's, ahead of it: a level
                    // heard says nothing of them. The pad's notification of
                    // its caps, on the queue's thread, wakes the wait.
                    let sink = encoder
                        .static_pad("sink")
                        .unwrap_or_else(|| panic!("{encoding:?}: the encoder has no sink"));
                    let told = sink.connect_notify(Some("caps"), {
                        let context = context.clone();
                        move |_, _| context.wakeup()
                    });
                    until_undrained_on(context, "the encoder's caps", || {
                        sink.current_caps().is_some()
                    });
                    sink.disconnect(told);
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
                    until_undrained_on(context, "the end", || recorder.status() == Status::Idle);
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
            encoding(Profile::Opus, Channels::Stereo),
            "Take %d",
        );
        assert_eq!(recorder.status(), Status::Recording);
        let made = place.path().join("Take 1.opus");
        until_undrained_on(context, "the file", || {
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
        until_undrained_on(context, "the end", || recorder.status() == Status::Idle);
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
            encoding(Profile::Flac, Channels::Mono),
            "Recording %d",
        );
        // Stopped while its file is still being made.
        recorder.stop();
        until_undrained_on(context, "the end", || recorder.status() == Status::Idle);
        assert!(recorder.take_kept().is_none());
        until_undrained_on(context, "the file's removal", || {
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
            encoding(Profile::Opus, Channels::Mono),
            "Missing %d",
        );
        until_undrained_on(context, "the failure", || count.get() == 1);
        assert!(matches!(
            recorder.take_failure(),
            Some(Error::Element {
                element: "source",
                ..
            })
        ));
        assert_eq!(recorder.status(), Status::Idle);
        until_undrained_on(context, "the removal", || {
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
            encoding(Profile::Opus, Channels::Mono),
            "Broken %d",
        );
        until_undrained_on(context, "the failure", || count.get() == 2);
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
            encoding(Profile::Opus, Channels::Mono),
            "R %d",
        );
        until_undrained_on(context, "the failure", || count.get() == 3);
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
            encoding(Profile::Opus, Channels::Mono),
            "a/%d",
        );
        until_undrained_on(context, "the failure", || count.get() == 4);
        assert!(matches!(recorder.take_failure(), Some(Error::Unnamed)));
    });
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
        encoding(Profile::Vorbis, Channels::Stereo),
        "Heard %d",
    );
    until_undrained_on(context, "a level", || recorder.duration() > 0);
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
                encoding(Profile::Opus, Channels::Mono),
                "Early %d",
            );
        }
        // Paused while its file is still being made: it begins paused. The
        // capture begins on this thread once the file is there, never as
        // soon as the file is: a resume before it would find no pipeline
        // to resume, and the capture would begin recording.
        recorder.pause();
        assert_eq!(recorder.status(), Status::Paused);
        until_undrained_on(context, "the capture", || CAPTURED.get());
        assert!(place.path().join("Early 1.opus").exists());
        drained_on(context);
        assert_eq!(recorder.status(), Status::Paused);
        assert_eq!(recorder.duration(), 0, "a paused capture hears nothing");
        assert!(
            !place.path().join("Early 2.opus").exists(),
            "the second start was refused"
        );
        recorder.resume();
        until_undrained_on(context, "a level", || recorder.duration() > 0);
        recorder.stop();
        until_undrained_on(context, "the end", || recorder.status() == Status::Idle);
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
        drained_on(context);
        assert_eq!(recorder.status(), Status::Recording);
        // An element's message of another kind is no level, and passes.
        posted(|source| {
            gstreamer::message::Element::builder(gstreamer::Structure::new_empty("atomos-test"))
                .src(source)
                .build()
        });
        drained_on(context);
        assert_eq!(recorder.status(), Status::Recording);
        // A plugin missing ends it.
        posted(|source| {
            gstreamer_pbutils::MissingPluginMessage::builder_for_element("atomos-no-such-element")
                .src(source)
                .build()
        });
        until_undrained_on(context, "the end", || recorder.status() == Status::Idle);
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
        until_undrained_on(context, "the end", || recorder.status() == Status::Idle);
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
            encoding(Profile::Opus, Channels::Mono),
            "Refused %d",
        );
        until_undrained_on(context, "the failure", || recorder.status() == Status::Idle);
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
        drained_on(context);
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
            encoding(Profile::Vorbis, Channels::Mono),
            "Endless %d",
        );
        until_undrained_on(context, "a level", || recorder.duration() > 0);
        let stopped = Instant::now();
        recorder.stop();
        until_undrained_on(context, "the bound", || recorder.status() == Status::Idle);
        assert!(stopped.elapsed() >= atomos_sound_recorder::recorder::FINISHING);
        assert!(recorder.take_kept().is_some(), "what was written is kept");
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
        until_undrained_on(context, "the sources", || microphones.found().len() == 6);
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
    until_undrained_on(context, "the unplugging", || microphones.found().len() == 1);
    assert!(changes.get() > before);
    // A monitor alone is no microphone; and nothing at all is none either.
    provider::plug(&[MONITOR]);
    until_undrained_on(context, "the microphone unplugged", || {
        microphones.unavailable() == Some(Unavailable::NoMicrophone)
    });
    assert_eq!(microphones.found().len(), 1, "the monitor stays listed");
    provider::plug(&[]);
    until_undrained_on(context, "everything unplugged", || {
        microphones.found().is_empty()
    });
    assert_eq!(microphones.unavailable(), Some(Unavailable::NoMicrophone));
    provider::plug(&[BUILT_IN]);
    until_undrained_on(context, "the microphone plugged in again", || {
        microphones.unavailable().is_none()
    });
    provider::plug(&[BUILT_IN, HEADSET]);
    until_undrained_on(context, "the plugging in", || {
        microphones.found().len() == 2
    });
    // The same list again says nothing, nor does a message of another
    // kind on the provider's bus.
    let drained = changes.get();
    microphones.set_found(microphones.found());
    let provider_ = gstreamer::DeviceProviderFactory::by_name(provider::NAME)
        .unwrap_or_else(|| panic!("the tests' provider is registered"));
    gstreamer::prelude::DeviceProviderExt::bus(&provider_)
        .post(gstreamer::message::Application::new(
            gstreamer::Structure::new_empty("atomos-test"),
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drained_on(context);
    assert_eq!(changes.get(), drained);
    microphones.stop();
    microphones.stop();
    // Started again, it lists anew -- what it found before stays listed
    // meanwhile, so the start is waited out by its return: the start holds
    // the microphones until it comes back from its thread, on this context.
    let held = microphones.ref_count();
    microphones.start(provider::NAME);
<<<<<<< 0f483eae02
    awaited(context, "the start's return", || {
        microphones.ref_count() == held
||||||| 9cf6fc58702b
    awaited(context, "the sources again", || {
        microphones.found().len() == 2
=======
    until_undrained_on(context, "the sources again", || {
        microphones.found().len() == 2
>>>>>>> caa90019f4
    });
    assert_eq!(microphones.found().len(), 2, "the sources again");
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
    // The worker's start comes back, and is stopped again: the start holds
    // the microphones until it comes back from its thread, on this
    // context, and then the test's is the only reference.
    awaited(context, "the early start's return", || {
        early.ref_count() == 1
    });
    assert_eq!(early.found(), Vec::new());
    // Started, stopped and started again before the first start came
    // back: one start followed, the other stopped, and stopped, nothing
    // follows the provider.
    let again = Microphones::new();
    again.start(provider::NAME);
    again.stop();
    again.start(provider::NAME);
<<<<<<< 0f483eae02
    awaited(context, "the sources", || again.found().len() == 2);
    awaited(context, "both starts' return", || again.ref_count() == 1);
||||||| 9cf6fc58702b
    awaited(context, "the sources", || again.found().len() == 2);
    for _ in 0..100 {
        context.iteration(false);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the worker's start to come back and be stopped again; the event would be the microphones' word that a start came back, which they do not give"
        )]
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
=======
    until_undrained_on(context, "the sources", || again.found().len() == 2);
    for _ in 0..100 {
        context.iteration(false);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the worker's start to come back and be stopped again; the event would be the microphones' word that a start came back, which they do not give"
        )]
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
>>>>>>> caa90019f4
    again.stop();
    assert!(
        !gstreamer::prelude::DeviceProviderExt::is_started(&provider_),
        "each start stopped"
    );
    // Dropped while it follows, it lets the provider go too.
    let dropped = Microphones::new();
    dropped.start(provider::NAME);
    until_undrained_on(context, "the sources", || dropped.found().len() == 2);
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
<<<<<<< 0f483eae02
    awaited(context, "the absent provider's end", || {
||||||| 9cf6fc58702b
    polled(context, "the absent provider's end", || {
=======
    until_undrained_on(context, "the absent provider's end", || {
>>>>>>> caa90019f4
        absent.unavailable() == Some(Unavailable::NoSoundServer)
    });
    assert_eq!(absent_changes.get(), 1, "the absent provider said once");
    until_undrained_on(context, "the provider let go", || !provider::started());
    provider::refuse(true);
    let refused = Microphones::new();
    let changes = counted(&refused);
    refused.start(provider::NAME);
    // The start is made on a thread of its own, and its refusal told on
    // this context: a pause before the provider may start again was
    // outrun by a loaded machine, which started it after (the flake hunt,
    // 2026-12-21). Waited for is the refusal as the microphones hold it.
<<<<<<< 0f483eae02
    awaited(context, "the provider's refusal", || {
||||||| 9cf6fc58702b
    polled(context, "the provider's refusal", || {
=======
    until_undrained_on(context, "the provider's refusal", || {
>>>>>>> caa90019f4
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
    until_undrained_on(context, "the sources", || refused.found().len() == 1);
    refused.stop();
    let refused_again = Microphones::new();
    let again_changes = counted(&refused_again);
    provider::refuse(true);
    let asked = provider::starts();
    refused_again.start(provider::NAME);
<<<<<<< 0f483eae02
    awaited(context, "the provider's second refusal", || {
||||||| 9cf6fc58702b
    polled(context, "the provider's second refusal", || {
=======
    until_undrained_on(context, "the provider's second refusal", || {
>>>>>>> caa90019f4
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
<<<<<<< 0f483eae02
    awaited(context, "the refused start's return", || {
||||||| 9cf6fc58702b
    polled(context, "the refused start's return", || {
=======
    until_undrained_on(context, "the refused start's return", || {
>>>>>>> caa90019f4
        stopped.ref_count() == 1
    });
    provider::refuse(false);
    assert_eq!(stopped.unavailable(), None, "the stopped start's refusal");
    assert!(!stopped.listed());
}
