// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder page: the waveform of the sound coming in, the time
//! recorded, and the buttons that pause, resume, stop and delete
//! (upstream's `RecorderWidget`, `src/recorderWidget.ts`, and
//! `data/ui/recorder.ui`). Its commands are the window's `recorder.*`
//! actions; it shows the [`Recorder`] it is given.

mod imp;

use atomos_sound_recorder_model::clock::Clock;
use gtk::prelude::*;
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
    /// blink while paused is one style class of the several its bin has,
    /// and the focus goes to the button that undoes the last press, which
    /// is a call (the rulebook, R4.5). A new recording starts with an empty
    /// waveform.
    fn follow(&self, status: Status) {
        let imp = self.imp();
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
}
