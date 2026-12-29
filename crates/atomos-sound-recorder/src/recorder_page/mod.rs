// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recorderWidget.ts`, `data/ui/recorder.ui`; ported to Rust, the time
//! pulsing by the kit's pulse.
//!
//! The recorder page: the waveform of the sound coming in, the time
//! recorded, and the buttons that pause, resume, stop and delete
//! (upstream's `RecorderWidget`, `src/recorderWidget.ts`, and
//! `data/ui/recorder.ui`). Its commands are the window's `recorder.*`
//! actions; it shows the [`Recorder`] it is given.
//!
//! The time pulses while the recording is paused, as upstream's blinked by
//! a CSS animation of its own -- an endless `cubic-bezier(1, 0, 0, 1)` --
//! and here by the kit's pulse, the desktop's one (the rulebook's R20.6):
//! from the dim opacity to full and back, a second each way, which the
//! system's "reduce motion" setting stops, and stopped while the page is
//! hidden, to start anew as it shows (the port's D10).

mod imp;

use adw::prelude::*;
use atomos_sound_recorder_model::clock::Clock;
use gtk::subclass::prelude::*;

use crate::recorder::{Recorder, Status};
use crate::waveform::Waveform;

glib::wrapper! {
    /// The recorder page.
    pub struct RecorderPage(ObjectSubclass<imp::RecorderPage>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl RecorderPage {
    /// Shows `recorder`: its time bound to the clock, its peaks drawn, its
    /// status mirrored.
    pub fn show(&self, recorder: &Recorder) {
        let imp = self.imp();
        recorder
            .bind_property("duration", &*imp.time, "label")
            .transform_to(|_, duration: u64| Some(Clock::of(duration).markup()))
            .sync_create()
            .build();
        recorder
            .bind_property("status", &*imp.playback_stack, "visible-child-name")
            .transform_to(|_, status: Status| {
                Some(if status == Status::Paused {
                    "recorder-start"
                } else {
                    "recorder-pause"
                })
            })
            .sync_create()
            .build();
        recorder.connect_peak(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_, peak| page.imp().waveform.push(peak)
        ));
        recorder.connect_status_notify(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |recorder| page.follow(recorder.status())
        ));
        self.follow(recorder.status());
    }

    /// The waveform.
    #[must_use]
    pub fn waveform(&self) -> Waveform {
        self.imp().waveform.get()
    }

    /// Follows the recorder's `status` where no binding can: the time's
    /// colour while paused is one style class of the several its bin has,
    /// its blink an animation,
    /// and the focus goes to the button that undoes the last press, which
    /// is a call (the rulebook, R4.5). A new recording starts with an empty
    /// waveform.
    fn follow(&self, status: Status) {
        let imp = self.imp();
        imp.paused.set(status == Status::Paused);
        self.blink();
        match status {
            Status::Paused => {
                imp.time_bin.add_css_class("paused");
                imp.resume_button.grab_focus();
            }
            Status::Recording => {
                imp.time_bin.remove_css_class("paused");
                imp.pause_button.grab_focus();
            }
            Status::Idle | Status::Finishing => {
                imp.time_bin.remove_css_class("paused");
                imp.waveform.clear();
            }
        }
    }

    /// Whether the time blinks now.
    #[must_use]
    pub fn blinking(&self) -> bool {
        self.pulse().is_playing()
    }

    /// Blinks the time while the recording is paused and the page shown,
    /// anew each time it shows; holds it still at full opacity otherwise.
    /// libadwaita ends an animation as its widget hides, and skips one it
    /// is asked to play while the widget is hidden or animations are off.
    pub fn blink(&self) {
        if !self.imp().paused.get() {
            self.pulse().stop();
        } else if self.is_mapped() {
            self.pulse().play();
        }
    }

    /// The time's pulse, the kit's, made when first needed.
    fn pulse(&self) -> &atomos_desktop_kit::motion::Pulse {
        let imp = self.imp();
        imp.blink
            .get_or_init(|| atomos_desktop_kit::motion::Pulse::new(&*imp.time))
    }
}
