// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar: gnome-shell's `Panel` (`js/ui/panel.js`, main at
//! 9f080c59) -- the Activities button with the workspace indicator, which
//! opens and leaves the overview (`panel.toggle-overview`); the clock,
//! which opens the date menu; and the system area at the right, empty
//! until the quick settings are ported. The compositor gives it the
//! output's width and keeps the windows below its height.

mod imp;

use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::calendar::Calendar;
use crate::state::State;
use crate::wall_clock::WallClock;

glib::wrapper! {
    /// The top bar's window.
    pub struct Panel(ObjectSubclass<imp::Panel>)
        @extends gtk::Window, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native,
            gtk::Root, gtk::ShortcutManager;
}

impl Panel {
    /// The top bar of `application`, showing `state`, the time of `clock`
    /// and the month of `calendar`, which follows the clock's day.
    #[must_use]
    pub fn new(
        application: &impl IsA<gtk::Application>,
        state: &State,
        clock: &WallClock,
        calendar: &Calendar,
    ) -> Self {
        let panel: Self = glib::Object::builder()
            .property("application", application)
            .property("state", state)
            .property("clock", clock)
            .property("calendar", calendar)
            .build();
        clock.connect_today_notify(glib::clone!(
            #[weak]
            calendar,
            move |clock| calendar.set_today(clock.date())
        ));
        panel
    }

    /// The clock's button, which opens the date menu.
    #[must_use]
    pub fn clock_button(&self) -> gtk::MenuButton {
        self.imp().clock_button.get()
    }

    /// The Activities button.
    #[must_use]
    pub fn activities(&self) -> gtk::ToggleButton {
        self.imp().activities.get()
    }

    /// The workspace indicator.
    #[must_use]
    pub fn dots(&self) -> crate::workspace_dots::WorkspaceDots {
        self.imp().dots.get()
    }
}
