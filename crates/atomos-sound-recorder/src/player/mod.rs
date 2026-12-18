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

/// Why a recording could not be played.
#[derive(Debug, thiserror::Error)]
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
    #[error("the player failed{}", debug.as_ref().map_or_default(|debug| format!(" ({debug})")))]
    Stream {
        /// `GStreamer`'s details, for the journal.
        debug: Option<String>,
        /// What `GStreamer` said.
        #[source]
        source: glib::Error,
    },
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

    /// The playbin, made the first time.
    fn playbin(&self) -> Result<gstreamer::Element, Error> {
        if let Some(playbin) = self.imp().playbin.borrow().as_ref() {
            return Ok(playbin.clone());
        }
        gstreamer::init().map_err(Error::Started)?;
        let sink = named("sink", (self.imp().devices.get().sink)())?;
        let playbin = named(
            "playbin3",
            gstreamer::ElementFactory::make("playbin3")
                .property("audio-sink", &sink)
                .build(),
        )?;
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
                    debug: failure.debug().map(|debug| debug.to_string()),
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

/// The element `made`, or why the one named `element` could not be made.
fn named(
    element: &'static str,
    made: Result<gstreamer::Element, glib::BoolError>,
) -> Result<gstreamer::Element, Error> {
    made.map_err(|source| Error::Element { element, source })
}
