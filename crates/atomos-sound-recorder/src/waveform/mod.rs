// SPDX-License-Identifier: GPL-3.0-or-later

//! The waveform: the recorder's, the newest peak at the middle and the
//! older ones going left, and the player's, the whole recording passing the
//! middle as it plays (upstream's `WaveForm`, `src/waveform.ts`). Where each
//! bar goes is the model's ([`atomos_sound_recorder_model::waveform`]).
//!
//! Upstream drew with Cairo in a drawing area, its colours looked up with
//! `GtkStyleContext` (deprecated in GTK 4.10) and its accent colour followed
//! by hand. Here the bars are GSK colour nodes, which the GPU renderer
//! draws, in the widget's CSS colour -- the bars not yet played in the
//! same colour, fainter, as upstream has them -- and the middle line is a
//! child of its own whose colour the stylesheet gives: the accent colour on
//! the player, the destructive colour on the recorder.
//!
//! The player's waveform is a slider, as a screen reader and the keyboard
//! meet it: its value is the position in seconds, the arrow keys move it by
//! five seconds, Home and End to either end. Upstream's could only be
//! dragged. Dragging it moves the recording with the pointer and seeks
//! where the drag ends; it says `pressed` as a drag begins, so that
//! playback pauses, as upstream's did, and `sought` with the position
//! reached.

mod imp;

use atomos_desktop_kit::{calendar, numbers};
use atomos_sound_recorder_model::clock::SECOND;
use atomos_sound_recorder_model::playback::NUDGE;
use atomos_time_notation::duration::{Precision, span};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages::{self, translated};

glib::wrapper! {
    /// A waveform.
    pub struct Waveform(ObjectSubclass<imp::Waveform>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Waveform {
    /// Calls `handler` as a drag begins on the player's waveform.
    pub fn connect_pressed<F: Fn(&Self) + 'static>(&self, handler: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "pressed",
            false,
            glib::closure_local!(move |waveform: &Self| handler(waveform)),
        )
    }

    /// Calls `handler` with the position, 0 to 1, the player's waveform was
    /// moved to by a drag or a key.
    pub fn connect_sought<F: Fn(&Self, f64) + 'static>(&self, handler: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "sought",
            false,
            glib::closure_local!(move |waveform: &Self, position: f64| handler(waveform, position)),
        )
    }

    /// Adds the newest peak to the recorder's waveform.
    pub fn push(&self, peak: f32) {
        let width = f64::from(self.width());
        self.imp().live.borrow_mut().push(peak, width);
        self.queue_draw();
    }

    /// Lets go of every peak.
    pub fn clear(&self) {
        self.imp().live.borrow_mut().clear();
        self.imp().peaks.borrow_mut().clear();
        self.queue_draw();
    }

    /// Gives the player's waveform the recording's peaks.
    pub fn set_peaks(&self, peaks: Vec<f32>) {
        self.imp().peaks.replace(peaks);
        self.queue_draw();
    }

    /// The peaks the recorder's waveform shows, newest first.
    #[must_use]
    pub fn live_peaks(&self) -> Vec<f32> {
        self.imp().live.borrow().peaks()
    }

    /// The player's accessible value: its position and its length, in
    /// seconds, and the position as a clock. An accessible property is no
    /// GObject property, and no binding reaches it (the rulebook, R4.5).
    fn describe_value(&self) {
        let duration = self.duration();
        #[expect(
            clippy::cast_precision_loss,
            reason = "seconds of a recording, far below 2^52"
        )]
        let seconds = duration as f64 / SECOND as f64;
        let position = self.position() * seconds;
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a position within the recording, in nanoseconds"
        )]
        let at = std::time::Duration::from_nanos((position * 1e9) as u64);
        self.update_property(&[
            gtk::accessible::Property::Label(&translated(messages::POSITION)),
            gtk::accessible::Property::ValueMin(0.0),
            gtk::accessible::Property::ValueMax(seconds),
            gtk::accessible::Property::ValueNow(position),
            gtk::accessible::Property::ValueText(&span(
                at,
                Precision::Seconds,
                &calendar::Notation,
                numbers::radix(),
            )),
        ]);
    }

    /// The fraction of the recording an arrow key moves.
    fn nudge(&self) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "nanoseconds of a recording, a fraction of them"
        )]
        let fraction = NUDGE as f64 / self.duration().max(1) as f64;
        fraction
    }

    /// Seeks to `position`, as a key or a drag's end does: the waveform
    /// shows it and says it.
    fn seek_to(&self, position: f64) {
        let position = position.clamp(0.0, 1.0);
        self.set_position(position);
        self.emit_by_name::<()>("sought", &[&position]);
    }
}
