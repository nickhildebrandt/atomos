// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog that starts a new timer beside the running ones (GNOME
//! Clocks 51.0's `Timer.SetupDialog`, `src/timer-setup-dialog.vala`,
//! `data/ui/timer-setup-dialog.ui`): the setup and Start, which is
//! sensitive only for a duration of more than zero. A quick start starts
//! the timer at once. The dialog says `done`; [`TimerSetupDialog::timer`]
//! is the timer it describes.

mod imp;

use adw::prelude::*;
use atomos_clocks_model::timer::Timer;
use glib::subclass::prelude::*;

use crate::timer_setup::TimerSetup;

glib::wrapper! {
    /// The dialog that starts a new timer.
    pub struct TimerSetupDialog(ObjectSubclass<imp::TimerSetupDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl Default for TimerSetupDialog {
    fn default() -> Self {
        Self::new()
    }
}

impl TimerSetupDialog {
    /// The dialog.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Connects the setup (from `constructed`).
    fn wire(&self) {
        let setup = &self.imp().timer_setup;
        setup.connect_duration_changed(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move |_, duration| dialog.action_set_enabled("timer-dialog.start", duration != 0)
        ));
        setup.connect_start_timer(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move |_| dialog.emit_by_name::<()>("done", &[])
        ));
        self.action_set_enabled("timer-dialog.start", setup.duration() != 0);
    }

    /// The setup.
    #[must_use]
    pub fn setup(&self) -> TimerSetup {
        self.imp().timer_setup.clone()
    }

    /// The timer the setup describes.
    #[must_use]
    pub fn timer(&self) -> Timer {
        self.imp().timer_setup.timer()
    }

    /// Calls `then` when the timer is to start.
    pub fn connect_done<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "done",
            false,
            glib::closure_local!(move |dialog: &Self| then(dialog)),
        )
    }
}
