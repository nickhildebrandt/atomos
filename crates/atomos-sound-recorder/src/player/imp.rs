// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recordingListWidget.ts`, `src/window.ts`; ported to Rust as a GTK 4
//! subclass playing through `playbin3`.
//!
//! The player's subclass: its properties, its signal and its playbin.

use std::cell::{Cell, RefCell};
use std::sync::LazyLock;

use glib::prelude::*;
use glib::subclass::Signal;
use glib::subclass::prelude::*;
use gstreamer::prelude::*;

use super::Error;
use crate::devices::Devices;
use crate::recording::Recording;

/// The player's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Player)]
pub struct Player {
    /// The recording loaded, playing or paused.
    #[property(get, set = Self::set_recording, explicit_notify, nullable)]
    pub(super) recording: RefCell<Option<Recording>>,
    /// Whether it plays.
    #[property(get, set = Self::set_playing, explicit_notify)]
    pub(super) playing: Cell<bool>,
    /// The elements it plays on.
    pub(super) devices: Cell<Devices>,
    /// The playbin, once a recording was played.
    pub(super) playbin: RefCell<Option<gstreamer::Element>>,
    /// The watch of the playbin's bus.
    pub(super) watch: RefCell<Option<gstreamer::bus::BusWatchGuard>>,
    /// A seek waiting for the recording to be ready.
    pub(super) pending: Cell<Option<u64>>,
    /// The failure last met, until the window takes it.
    pub(super) failure: RefCell<Option<Error>>,
}

impl Player {
    /// Sets the recording loaded; told only where it changes.
    fn set_recording(&self, recording: Option<Recording>) {
        if *self.recording.borrow() != recording {
            self.recording.replace(recording);
            self.obj().notify_recording();
        }
    }

    /// Sets whether it plays; told only where it changes.
    fn set_playing(&self, playing: bool) {
        if self.playing.replace(playing) != playing {
            self.obj().notify_playing();
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Player {
    const NAME: &'static str = "AtomosSoundRecorderPlayer";
    type Type = super::Player;
}

#[glib::derived_properties]
impl ObjectImpl for Player {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            // A recording could not be played: `take_failure` has why.
            vec![Signal::builder("failed").build()]
        });
        SIGNALS.as_ref()
    }

    /// Stops the playbin, so that it lets go of the speakers.
    fn dispose(&self) {
        if let Some(playbin) = self.playbin.take() {
            let _ = playbin.set_state(gstreamer::State::Null);
        }
    }
}
