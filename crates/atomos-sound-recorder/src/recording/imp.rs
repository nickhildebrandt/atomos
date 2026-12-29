// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recording.ts`; ported to Rust as a GTK 4 subclass.
//!
//! The recording's subclass: its properties and its file.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;

use atomos_sound_recorder_model::profile::Profile;
use glib::prelude::*;
use glib::subclass::prelude::*;

use super::PeaksState;

/// The recording's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Recording)]
pub struct Recording {
    /// Its name: its file's, without the extension its profile gave it.
    #[property(get, set = Self::set_name, explicit_notify)]
    pub(super) name: RefCell<String>,
    /// When its file was last modified, in microseconds since 1970.
    #[property(get, set, construct_only)]
    pub(super) modified: Cell<i64>,
    /// How long it is, in nanoseconds; 0 until it is discovered.
    #[property(get, set = Self::set_duration, explicit_notify)]
    pub(super) duration: Cell<u64>,
    /// Where its waveform stands.
    #[property(get, set = Self::set_peaks_state, explicit_notify, builder(PeaksState::Unread))]
    pub(super) peaks_state: Cell<PeaksState>,
    /// Its file.
    pub(super) path: RefCell<PathBuf>,
    /// Its file's size in bytes.
    pub(super) size: Cell<u64>,
    /// The profile of its content type.
    pub(super) profile: Cell<Option<Profile>>,
    /// Its peaks, once read.
    pub(super) peaks: RefCell<Vec<f32>>,
}

impl Recording {
    /// Sets the name; told only where it changes.
    fn set_name(&self, name: String) {
        if *self.name.borrow() != name {
            self.name.replace(name);
            self.obj().notify_name();
        }
    }

    /// Sets the duration; told only where it changes.
    fn set_duration(&self, duration: u64) {
        if self.duration.replace(duration) != duration {
            self.obj().notify_duration();
        }
    }

    /// Sets where the waveform stands; told only where it changes.
    fn set_peaks_state(&self, state: PeaksState) {
        if self.peaks_state.replace(state) != state {
            self.obj().notify_peaks_state();
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Recording {
    const NAME: &'static str = "AtomosSoundRecorderRecording";
    type Type = super::Recording;
}

#[glib::derived_properties]
impl ObjectImpl for Recording {}
