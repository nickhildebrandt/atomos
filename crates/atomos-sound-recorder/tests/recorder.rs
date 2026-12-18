// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder without a window: a live test tone recorded through the
//! real pipeline in every profile, paused and resumed, stopped and kept,
//! cancelled and deleted, and every way it fails said.

mod common;

use std::path::Path;
use std::time::Instant;

use atomos_sound_recorder::devices::Devices;
use atomos_sound_recorder::recorder::{Error, Recorder, Status};
use atomos_sound_recorder_model::profile::{Channels, Profile};
use atomos_sound_recorder_model::recorder::{Command, State};
use atomos_testkit::timeout::Timeout;
use gio::prelude::*;

use common::elements::{TONE, missing, silence, tone};
use common::files::chmod;

/// A source that fails as it starts: a file that is not there.
fn unreadable() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("filesrc")
        .property("location", "/nonexistent/atomos-sound-recorder")
        .build()
}

/// Runs `body` on a main context of its own, `GStreamer` started.
fn on_context(body: impl FnOnce(&glib::MainContext)) {
    gstreamer::init().unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| body(&context))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
}

/// Runs `context` until `done` holds, within an answer's bound.
fn awaited(context: &glib::MainContext, what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen in time");
        context.iteration(true);
    }
}

/// A scratch directory under the target's.
fn recordings_place() -> tempfile::TempDir {
    tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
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
    recorder.start(TONE, place, (profile, Channels::Mono), "Recording %d");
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
        .unwrap_or_else(|| panic!("{profile:?}: nothing kept"))
}

#[test]
fn every_profile_records_a_file_of_its_type() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        for (profile, number) in Profile::ALL.into_iter().zip(1..) {
            let kept = recorded(context, &recorder, place.path(), profile, 5);
            assert_eq!(kept.path, place.path().join(format!("Recording {number}")));
            assert!(kept.peaks.len() >= 5);
            let info = gio::File::for_path(&kept.path)
                .query_info(
                    "standard::content-type,standard::size",
                    gio::FileQueryInfoFlags::NONE,
                    gio::Cancellable::NONE,
                )
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
            assert!(info.size() > 0, "{profile:?}: the file is empty");
            assert_eq!(
                info.content_type().as_deref(),
                Some(profile.content_type()),
                "{profile:?}"
            );
            let discoverer = gstreamer_pbutils::Discoverer::new(
                gstreamer::ClockTime::from_seconds(Timeout::Answer.duration().as_secs()),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
            let info = discoverer
                .discover_uri(&gio::File::for_path(&kept.path).uri())
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
            assert!(
                info.duration()
                    .is_some_and(|duration| duration.nseconds() > 0),
                "{profile:?}: the file says how long it is"
            );
        }
        assert!(recorder.take_failure().is_none());
    });
}

#[test]
fn a_paused_recording_resumes_and_a_cancelled_one_is_deleted() {
    on_context(|context| {
        let place = recordings_place();
        let recorder = Recorder::new();
        assert!(recorder.allows(Command::Start));
        recorder.pause();
        assert_eq!(recorder.state(), State::Idle, "nothing to pause");
        recorder.start(
            TONE,
            place.path(),
            (Profile::Opus, Channels::Stereo),
            "Take %d",
        );
        assert_eq!(recorder.status(), Status::Recording);
        let made = place.path().join("Take 1");
        awaited(context, "the file", || {
            made.exists() && recorder.duration() > 0
        });
        recorder.pause();
        assert_eq!(recorder.status(), Status::Paused);
        recorder.resume();
        assert_eq!(recorder.status(), Status::Recording);
        recorder.pause();
        recorder.cancel();
        assert_eq!(recorder.status(), Status::Finishing);
        awaited(context, "the deletion", || {
            recorder.status() == Status::Idle && !made.exists()
        });
        assert!(recorder.take_kept().is_none());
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
            place.path(),
            (Profile::Flac, Channels::Mono),
            "Recording %d",
        );
        // Stopped while its file is still being made.
        recorder.stop();
        awaited(context, "the end", || recorder.status() == Status::Idle);
        assert!(recorder.take_kept().is_none());
        awaited(context, "the file's removal", || {
            !place.path().join("Recording 1").exists()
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
            source: missing,
            sink: silence,
        };
        recorder.start(
            devices,
            place.path(),
            (Profile::Opus, Channels::Mono),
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
            !place.path().join("Missing 1").exists()
        });
        // A source that fails as it starts.
        let devices = Devices {
            source: unreadable,
            sink: silence,
        };
        recorder.start(
            devices,
            place.path(),
            (Profile::Opus, Channels::Mono),
            "Broken %d",
        );
        awaited(context, "the failure", || count.get() == 2);
        let error = recorder
            .take_failure()
            .unwrap_or_else(|| panic!("no failure"));
        assert!(
            matches!(error, Error::State { .. } | Error::Stream { .. }),
            "{}",
            atomos_journal::said(&error)
        );
        assert_eq!(recorder.status(), Status::Idle);
        // A directory that cannot be made: a file stands in its way.
        let blocked = place.path().join("blocked");
        std::fs::write(&blocked, b"")
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        recorder.start(
            TONE,
            &blocked.join("inner"),
            (Profile::Opus, Channels::Mono),
            "R %d",
        );
        awaited(context, "the failure", || count.get() == 3);
        let error = recorder
            .take_failure()
            .unwrap_or_else(|| panic!("no failure"));
        assert!(matches!(error, Error::Directory { .. }));
        assert_eq!(
            atomos_journal::said(&error),
            format!(
                "the recordings directory {} could not be made: Not a directory (os error 20)",
                blocked.join("inner").display()
            )
        );
        // A translation that names nothing.
        recorder.start(TONE, place.path(), (Profile::Opus, Channels::Mono), "a/%d");
        awaited(context, "the failure", || count.get() == 4);
        assert!(matches!(recorder.take_failure(), Some(Error::Unnamed)));
    });
}

thread_local! {
    /// The source the last recording made, so that a test can speak on its
    /// pipeline's bus.
    static SOURCE: std::cell::RefCell<Option<gstreamer::Element>> =
        const { std::cell::RefCell::new(None) };
}

/// The live tone, kept where a test finds it.
fn kept_tone() -> Result<gstreamer::Element, glib::BoolError> {
    let source = tone()?;
    SOURCE.with(|kept| kept.replace(Some(source.clone())));
    Ok(source)
}

/// Posts `message` from the kept source to its pipeline's bus.
fn posted(message: impl FnOnce(&gstreamer::Element) -> gstreamer::Message) {
    use gstreamer::prelude::ElementExt;
    let source = SOURCE
        .with(|kept| kept.borrow().clone())
        .unwrap_or_else(|| panic!("no source yet"));
    source
        .post_message(message(&source))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
}

/// The kept tone and silence.
const KEPT_TONE: Devices = Devices {
    source: kept_tone,
    sink: silence,
};

/// Starts a recording of the kept tone and waits for its first level.
fn listening(context: &glib::MainContext, recorder: &Recorder, place: &Path) {
    recorder.start(
        KEPT_TONE,
        place,
        (Profile::Vorbis, Channels::Stereo),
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
        recorder.start(
            TONE,
            place.path(),
            (Profile::Opus, Channels::Mono),
            "Early %d",
        );
        recorder.start(
            TONE,
            place.path(),
            (Profile::Opus, Channels::Mono),
            "Early %d",
        );
        // Paused while its file is still being made: it begins paused.
        recorder.pause();
        assert_eq!(recorder.status(), Status::Paused);
        awaited(context, "the file", || {
            place.path().join("Early 1").exists()
        });
        for _ in 0..20 {
            context.iteration(false);
        }
        assert_eq!(recorder.status(), Status::Paused);
        assert_eq!(recorder.duration(), 0, "a paused capture hears nothing");
        assert!(
            !place.path().join("Early 2").exists(),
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
            place.path(),
            (Profile::Opus, Channels::Mono),
            "Refused %d",
        );
        awaited(context, "the failure", || recorder.status() == Status::Idle);
        chmod(place.path(), 0o755);
        assert!(matches!(recorder.take_failure(), Some(Error::File { .. })));
    });
}

#[test]
fn the_session_s_devices_are_gstreamer_s_own() {
    gstreamer::init().unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let pulse = gstreamer::ElementFactory::find("pulsesrc").is_some();
    match atomos_sound_recorder::devices::microphone() {
        Ok(source) => {
            assert!(pulse);
            assert_eq!(gstreamer::prelude::GstObjectExt::name(&source), "source");
        }
        Err(_) => assert!(!pulse, "pulsesrc is there and was not made"),
    }
    let speakers = atomos_sound_recorder::devices::speakers()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(gstreamer::prelude::GstObjectExt::name(&speakers), "sink");
    let session = Devices::default();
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
        let source = SOURCE
            .with(|kept| kept.borrow().clone())
            .unwrap_or_else(|| panic!("no source"));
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
fn endless_tone() -> Result<gstreamer::Element, glib::BoolError> {
    use gstreamer::prelude::*;
    let source = tone()?;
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
        };
        recorder.start(
            devices,
            place.path(),
            (Profile::Vorbis, Channels::Mono),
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
