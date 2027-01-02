// SPDX-License-Identifier: GPL-3.0-or-later

//! The player: the view model of playback, which one recording at a time
//! is played on (upstream's `GstPlayer` in `src/window.ts` and the
//! handlers of `src/recordingListWidget.ts`).
//!
//! `GstPlayer` is deprecated since `GStreamer` 1.20; the port plays through
//! `playbin3`, made when a recording is first played. Upstream's player
//! reported its position ten times a second, and the waveform jumped as
//! often; here the position is asked on the frame clock while a recording
//! plays (the waveform's tick), so that it moves every frame, and not at
//! all while nothing plays. A seek while nothing is loaded prerolls the
//! recording, paused, and seeks once it is ready, as `GstPlayer` did.

mod imp;

use atomos_sound_recorder_model::playback::{Direction, sought};
use glib::subclass::prelude::*;
use gstreamer::prelude::*;

use crate::devices::Devices;
use crate::recording::Recording;

atomos_error::error! {
    /// Why a recording could not be played.
    #[derive(Debug)]
    pub enum Error {
        /// `GStreamer` could not start.
        #[error("GStreamer could not start")]
        Started(#[source] glib::Error),
        /// An element could not be made: its plugin is missing.
        #[error("GStreamer could not make the element {element}")]
        Element {
            /// The element's factory.
            element: &'static str,
            /// What `GStreamer` said.
            #[source]
            source: glib::BoolError,
        },
        /// The pipeline failed while it played.
        #[error("the player failed")]
        Stream {
            /// What `GStreamer` said.
            #[source]
            source: glib::Error,
        },
    }
}

glib::wrapper! {
    /// The player.
    pub struct Player(ObjectSubclass<imp::Player>);
}

impl Player {
    /// A player that plays on `devices`' sink.
    #[must_use]
    pub fn new(devices: Devices) -> Self {
        let player: Self = glib::Object::new();
        player.imp().devices.set(devices);
        player
    }

    /// Plays `recording`: from where it was paused, where it is the one
    /// loaded, and from its start otherwise.
    ///
    /// A state change that fails posts an error on the playbin's bus,
    /// where the player hears it and fails.
    pub fn play(&self, recording: &Recording) {
        match self.loaded(recording) {
            Ok(playbin) => {
                let _ = playbin.set_state(gstreamer::State::Playing);
            }
            Err(error) => self.fail(error),
        }
    }

    /// Pauses the recording that plays.
    pub fn pause(&self) {
        if let Some(playbin) = self.imp().playbin.borrow().as_ref() {
            let _ = playbin.set_state(gstreamer::State::Paused);
        }
    }

    /// Stops: nothing is loaded, and every waveform is at its start.
    pub fn stop(&self) {
        if let Some(playbin) = self.imp().playbin.borrow().as_ref() {
            let _ = playbin.set_state(gstreamer::State::Null);
        }
        self.imp().pending.set(None);
        self.set_playing(false);
        self.set_recording(None::<Recording>);
    }

    /// Where `recording` plays, in nanoseconds: 0 where it is not the one
    /// loaded.
    #[must_use]
    pub fn position_of(&self, recording: &Recording) -> u64 {
        if self.recording().as_ref() != Some(recording) {
            return 0;
        }
        if let Some(pending) = self.imp().pending.get() {
            return pending;
        }
        self.imp()
            .playbin
            .borrow()
            .as_ref()
            .and_then(gstreamer::prelude::ElementExtManual::query_position::<gstreamer::ClockTime>)
            .map_or(0, gstreamer::ClockTime::nseconds)
    }

    /// Seeks `recording` to `position` nanoseconds, loading it paused where
    /// it is not the one loaded.
    pub fn seek(&self, recording: &Recording, position: u64) {
        let loaded = self.recording().as_ref() == Some(recording);
        if loaded && self.imp().pending.get().is_some() {
            self.imp().pending.set(Some(position));
            return;
        }
        match self.loaded(recording) {
            Err(error) => self.fail(error),
            Ok(playbin) if loaded => {
                let _ = playbin.seek_simple(
                    gstreamer::SeekFlags::FLUSH | gstreamer::SeekFlags::ACCURATE,
                    gstreamer::ClockTime::from_nseconds(position),
                );
            }
            Ok(playbin) => {
                self.imp().pending.set(Some(position));
                let _ = playbin.set_state(gstreamer::State::Paused);
            }
        }
    }

    /// Seeks `recording` by `step` in `direction`, within it.
    pub fn step(&self, recording: &Recording, direction: Direction, step: u64) {
        let position = sought(
            self.position_of(recording),
            recording.duration(),
            direction,
            step,
        );
        self.seek(recording, position);
    }

    /// Calls `handler` when a recording could not be played.
    pub fn connect_failed<F: Fn(&Self) + 'static>(&self, handler: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "failed",
            false,
            glib::closure_local!(move |player: &Self| handler(player)),
        )
    }

    /// The failure last met, taken.
    #[must_use]
    pub fn take_failure(&self) -> Option<Error> {
        self.imp().failure.take()
    }

    /// The playbin with `recording` loaded: made where none is yet, and
    /// loaded anew where another recording was.
    fn loaded(&self, recording: &Recording) -> Result<gstreamer::Element, Error> {
        let playbin = self.playbin()?;
        if self.recording().as_ref() != Some(recording) {
            let _ = playbin.set_state(gstreamer::State::Null);
            playbin.set_property("uri", recording.uri());
            self.set_recording(Some(recording));
        }
        Ok(playbin)
    }

    /// The playbin, made the first time. Its bus is watched on the
    /// thread's default context where it is made, as `GStreamer`'s bus
    /// watch is: in the application, GTK's main context, whose loop hears
    /// it.
    fn playbin(&self) -> Result<gstreamer::Element, Error> {
        if let Some(playbin) = self.imp().playbin.borrow().as_ref() {
            return Ok(playbin.clone());
        }
        atomos_gstreamer::started().map_err(Error::Started)?;
        let sink = named("sink", (self.imp().devices.get().sink)())?;
        let playbin = named(
            "playbin3",
            gstreamer::ElementFactory::make("playbin3")
                .property("audio-sink", &sink)
                .build(),
        )?;
        // GStreamer 1.26's `uridecodebin3` starts its source on its way to
        // PAUSED before it brings its `decodebin3` there: a stream that
        // reaches the decoder first finds the element it is handed to still
        // READY, its push is refused as flushing, and the source's queue
        // stops for good -- the recording never prerolls, and nothing is
        // said (measurement 0123: 6 plays in 1280 under load, its pipeline
        // graph read). The source is set up before it starts, so the
        // decoder beside it is brought to PAUSED then.
        playbin.connect("source-setup", false, |arguments| {
            let source = arguments
                .get(1)
                .and_then(|source| source.get::<gstreamer::Element>().ok());
            decoding_first(source.as_ref());
            None
        });
        let watch = playbin.bus().and_then(|bus| {
            bus.add_watch_local(glib::clone!(
                #[weak(rename_to = player)]
                self,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move |_, message| {
                    player.received(message);
                    glib::ControlFlow::Continue
                }
            ))
            .ok()
        });
        self.imp().watch.replace(watch);
        self.imp().playbin.replace(Some(playbin.clone()));
        Ok(playbin)
    }

    /// What the playbin's bus says: its state, a seek it is ready for, the
    /// end of the recording, a failure.
    fn received(&self, message: &gstreamer::Message) {
        use gstreamer::MessageView;
        match message.view() {
            MessageView::StateChanged(changed)
                if changed.src().is_some_and(|source| {
                    Some(source)
                        == self
                            .imp()
                            .playbin
                            .borrow()
                            .as_ref()
                            .map(glib::object::Cast::upcast_ref::<gstreamer::Object>)
                }) =>
            {
                self.set_playing(changed.current() == gstreamer::State::Playing);
            }
            MessageView::AsyncDone(_) => {
                if let Some(position) = self.imp().pending.take()
                    && let Some(playbin) = self.imp().playbin.borrow().as_ref()
                {
                    let _ = playbin.seek_simple(
                        gstreamer::SeekFlags::FLUSH | gstreamer::SeekFlags::ACCURATE,
                        gstreamer::ClockTime::from_nseconds(position),
                    );
                }
            }
            MessageView::Eos(_) => self.stop(),
            MessageView::Error(failure) => {
                let error = Error::Stream {
                    source: failure.error(),
                };
                self.stop();
                self.fail(error);
            }
            _ => {}
        }
    }

    /// Keeps `error` for the window, and says there is one.
    fn fail(&self, error: Error) {
        self.imp().failure.replace(Some(error));
        self.emit_by_name::<()>("failed", &[]);
    }
}

/// Brings the decoder beside `source` to PAUSED, where the bins around it
/// hold one, before the source starts.
fn decoding_first(source: Option<&gstreamer::Element>) {
    if let Some(decoder) = source.and_then(decoder_beside) {
        let _ = decoder.set_state(gstreamer::State::Paused);
    }
}

/// The `decodebin3` the bins around `source` hold: the decoder its stream
/// is handed to.
fn decoder_beside(source: &gstreamer::Element) -> Option<gstreamer::Element> {
    std::iter::successors(source.parent(), gstreamer::prelude::GstObjectExt::parent)
        .filter_map(|ancestor| ancestor.downcast::<gstreamer::Bin>().ok())
        .flat_map(|bin| bin.children())
        .find(|child| {
            child
                .factory()
                .is_some_and(|factory| factory.name() == "decodebin3")
        })
}

/// The element `made`, or why the one named `element` could not be made.
fn named(
    element: &'static str,
    made: Result<gstreamer::Element, glib::BoolError>,
) -> Result<gstreamer::Element, Error> {
    made.map_err(|source| Error::Element { element, source })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use glib::subclass::prelude::*;
    use gstreamer::message;
    use gstreamer::prelude::*;

    #[test]
    fn the_decoder_beside_a_source_is_found_in_the_bins_around_it() {
        atomos_gstreamer::start();
        atomos_gstreamer::started().expect("GStreamer");
        let made = |factory| {
            gstreamer::ElementFactory::make(factory)
                .build()
                .expect("made")
        };
        // As `uridecodebin3` holds them: the source in a bin of its own,
        // beside the decoder.
        let (outer, inner) = (gstreamer::Bin::new(), gstreamer::Bin::new());
        let (source, decoder) = (made("fakesrc"), made("decodebin3"));
        inner.add(&source).expect("added");
        outer
            .add_many([inner.upcast_ref(), &decoder])
            .expect("added");
        assert_eq!(super::decoder_beside(&source), Some(decoder.clone()));
        // A source in no bin has none, and none is given in the signal's
        // stead: nothing is changed.
        assert_eq!(super::decoder_beside(&made("fakesrc")), None);
        super::decoding_first(Some(&made("fakesrc")));
        super::decoding_first(None);
        assert_eq!(decoder.current_state(), gstreamer::State::Null);
        // Brought to PAUSED, alone of the bins: the source is left as it is.
        super::decoding_first(Some(&source));
        assert_eq!(decoder.current_state(), gstreamer::State::Paused);
        assert_eq!(source.current_state(), gstreamer::State::Null);
        decoder
            .set_state(gstreamer::State::Null)
            .expect("stopped again");
    }

    /// Runs `test`, `GStreamer` started, with a main context of its own as
    /// the thread's default, where the player watches its bus. The tests run
    /// side by side: on the process's default context, two of them made
    /// their watch at once and one found the context held by the other (52
    /// runs of 3,000 with eight threads, 2026-12-21), and another test's
    /// `block_on` there could have dispatched a player's watch on its own
    /// thread, or taken the message a test waits for.
    fn on_a_context_of_its_own(test: impl FnOnce()) {
        atomos_gstreamer::start();
        atomos_gstreamer::started()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        glib::MainContext::new()
            .with_thread_default(test)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// A sink that plays nothing, for a player no test hears.
    fn silent() -> Result<gstreamer::Element, glib::BoolError> {
        gstreamer::ElementFactory::make("fakesink").build()
    }

    /// Each message of the playbin's bus is heard as it says, handed to the
    /// player directly: a played recording's bus delivers them only while
    /// the test still iterates the main context, which a busy machine's
    /// timing decides (measurement 0133: three of these lines went
    /// uncovered in one run of five at a load of 70 to 95).
    #[test]
    fn each_message_of_the_bus_is_heard_as_it_says() {
        on_a_context_of_its_own(|| {
            let player = super::Player::new(crate::devices::Devices {
                source: crate::devices::microphone,
                sink: silent,
                server: atomos_microphones::socket,
            });
            let playbin = player.playbin().expect("the playbin");
            let failed = Rc::new(Cell::new(0));
            player.connect_failed({
                let failed = Rc::clone(&failed);
                move |_| failed.set(failed.get() + 1)
            });
            let changed = |source: &gstreamer::Element, current| {
                message::StateChanged::builder(
                    gstreamer::State::Paused,
                    current,
                    gstreamer::State::VoidPending,
                )
                .src(source)
                .build()
            };
            // The playbin's own state is the player's; an element's within it
            // is not.
            player.received(&changed(&playbin, gstreamer::State::Playing));
            assert!(player.playing());
            let sink = silent().expect("a sink");
            player.received(&changed(&sink, gstreamer::State::Paused));
            assert!(player.playing());
            player.received(&changed(&playbin, gstreamer::State::Paused));
            assert!(!player.playing());
            // Ready: the seek that waited for it waits no more (that it is
            // made, a_seek_that_waited_is_made_once_the_recording_is_ready).
            player.imp().pending.set(Some(1_000_000));
            player.received(&message::AsyncDone::new(None));
            assert_eq!(player.imp().pending.get(), None);
            // A message no arm hears changes nothing.
            player.received(&message::Buffering::new(50));
            assert_eq!((player.playing(), failed.get()), (false, 0));
            // The end of the recording stops it.
            player.received(&changed(&playbin, gstreamer::State::Playing));
            player.imp().pending.set(Some(1));
            player.received(&message::Eos::new());
            assert_eq!(
                (player.playing(), player.imp().pending.get(), failed.get()),
                (false, None, 0)
            );
            // A failure stops it, is kept with GStreamer's error, and said;
            // GStreamer's details, which name the file, are not kept.
            player.received(&changed(&playbin, gstreamer::State::Playing));
            player.received(
                &message::Error::builder(gstreamer::CoreError::Failed, "the stream broke")
                    .debug("the details")
                    .src(&playbin)
                    .build(),
            );
            assert_eq!((player.playing(), failed.get()), (false, 1));
            match player.take_failure() {
                Some(super::Error::Stream { source }) => {
                    assert_eq!(source.message(), "the stream broke");
                }
                other => panic!("the failure kept was {other:?}"),
            }
        });
    }

    /// A recording of `tenths` tenths of a second in `directory`, made as
    /// the window's tests make theirs.
    fn recorded(directory: &std::path::Path, tenths: u32) -> std::path::PathBuf {
        let path = directory.join("recorded.ogg");
        let pipeline = gstreamer::parse::launch(&format!(
            "audiotestsrc num-buffers={tenths} samplesperbuffer=4410 volume=0.5 \
             ! audio/x-raw,rate=44100,channels=1 ! audioconvert ! vorbisenc ! oggmux \
             ! filesink name=sink"
        ))
        .expect("the recording's pipeline")
        .downcast::<gstreamer::Bin>()
        .expect("a bin");
        pipeline
            .by_name("sink")
            .expect("its sink")
            .set_property("location", &path);
        pipeline
            .set_state(gstreamer::State::Playing)
            .expect("recording");
        let ended = settled(
            &pipeline.bus().expect("its bus"),
            gstreamer::MessageType::Eos,
        );
        assert_eq!(ended.type_(), gstreamer::MessageType::Eos, "{ended:?}");
        pipeline.set_state(gstreamer::State::Null).expect("stopped");
        path
    }

    /// The next message of `kind` on `bus`, or the error before it, within
    /// an answer's bound.
    fn settled(bus: &gstreamer::Bus, kind: gstreamer::MessageType) -> gstreamer::Message {
        bus.timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(
                atomos_testkit::timeout::Timeout::Answer
                    .duration()
                    .as_secs(),
            ),
            &[kind, gstreamer::MessageType::Error],
        )
        .unwrap_or_else(|| panic!("no {kind:?} within an answer's bound"))
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- the player failed
    /// with `GStreamer`'s error, whose text names the file. Oracle: the
    /// journal's content rule (CONTRIBUTING §12d): the failure says that
    /// the player failed, never `GStreamer`'s text or details.
    #[test]
    fn a_player_s_failure_says_what_failed_and_never_the_file() {
        let failed = super::Error::Stream {
            source: glib::Error::new(
                gstreamer::ResourceError::NotFound,
                "Could not open file \"/home/ada/Music/Recordings/Recording 1.ogg\" for reading.",
            ),
        };
        assert_eq!(failed.to_string(), "the player failed");
    }

    /// Ready, the player makes the seek that waited for the recording --
    /// the playbin stands where it sought -- and none where none waits.
    #[test]
    fn a_seek_that_waited_is_made_once_the_recording_is_ready() {
        on_a_context_of_its_own(|| {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let path = recorded(directory.path(), 20);
            let player = super::Player::new(crate::devices::Devices {
                source: crate::devices::microphone,
                sink: silent,
                server: atomos_microphones::socket,
            });
            let playbin = player.playbin().expect("the playbin");
            playbin.set_property("uri", glib::filename_to_uri(&path, None).expect("its URI"));
            let bus = playbin.bus().expect("its bus");
            playbin
                .set_state(gstreamer::State::Paused)
                .expect("prerolling");
            let ready = settled(&bus, gstreamer::MessageType::AsyncDone);
            assert_eq!(
                ready.type_(),
                gstreamer::MessageType::AsyncDone,
                "{ready:?}"
            );
            let position = || {
                playbin
                    .query_position::<gstreamer::ClockTime>()
                    .map(gstreamer::ClockTime::nseconds)
            };
            player.imp().pending.set(Some(1_200_000_000));
            player.received(&ready);
            let sought = settled(&bus, gstreamer::MessageType::AsyncDone);
            assert_eq!(
                sought.type_(),
                gstreamer::MessageType::AsyncDone,
                "{sought:?}"
            );
            assert_eq!(
                (player.imp().pending.get(), position()),
                (None, Some(1_200_000_000))
            );
            player.received(&sought);
            assert_eq!(position(), Some(1_200_000_000));
            playbin.set_state(gstreamer::State::Null).expect("stopped");
        });
    }

    /// A seek made while another waits for the recording to be ready takes
    /// its place: the position said meanwhile is the one waited for, and
    /// the recording, once ready, stands where the last seek asked. The
    /// oracle is the playbin's own position, asked once the seek is done.
    ///
    /// The order is the test's: the player's bus is watched on a context
    /// nobody iterates, and the message that the recording is ready is
    /// taken from the bus and handed to the player only after the second
    /// seek. In the window's test (`the_waveform_seeks_by_keyboard_and_drag`)
    /// the preroll races the main loop: where it ended before the test
    /// asked the position, these lines went uncovered (a stage-2 run on
    /// 2026-12-22: the nine seeks of that run all found none waiting).
    #[test]
    fn a_seek_made_while_another_waits_takes_its_place() {
        on_a_context_of_its_own(|| {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let path = recorded(directory.path(), 20);
            let recording = crate::recording::Recording::new(
                &path,
                atomos_sound_recorder_model::peaks::Origin {
                    size: 0,
                    modified: 0,
                },
                None,
            );
            let player = super::Player::new(crate::devices::Devices {
                source: crate::devices::microphone,
                sink: silent,
                server: atomos_microphones::socket,
            });
            let bus = player
                .playbin()
                .expect("the playbin")
                .bus()
                .expect("its bus");
            // Not loaded: the recording is loaded paused, and the seek waits.
            player.seek(&recording, 1_600_000_000);
            assert_eq!(player.recording().as_ref(), Some(&recording));
            assert_eq!(player.position_of(&recording), 1_600_000_000);
            // Loaded, still not ready: the second seek takes the first's place.
            player.seek(&recording, 1_200_000_000);
            assert_eq!(player.position_of(&recording), 1_200_000_000);
            let ready = settled(&bus, gstreamer::MessageType::AsyncDone);
            assert_eq!(
                ready.type_(),
                gstreamer::MessageType::AsyncDone,
                "{ready:?}"
            );
            player.received(&ready);
            let sought = settled(&bus, gstreamer::MessageType::AsyncDone);
            assert_eq!(
                sought.type_(),
                gstreamer::MessageType::AsyncDone,
                "{sought:?}"
            );
            // Nothing waits now: the position is the playbin's.
            assert_eq!(player.imp().pending.get(), None);
            assert_eq!(player.position_of(&recording), 1_200_000_000);
            player.stop();
            assert_eq!(player.recording(), None);
        });
    }
}
