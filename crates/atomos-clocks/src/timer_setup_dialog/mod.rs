// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-setup-dialog.vala`, `data/ui/timer-setup-dialog.ui`;
//! ported to Rust in the shape of the alarm's dialog, naming, colouring and editing a timer
//! too.
//!
//! The dialog that adds a timer, or names and colours one (GNOME Clocks'
//! `Timer.SetupDialog`, `src/timer-setup-dialog.vala`,
//! `data/ui/timer-setup-dialog.ui`), in the shape of the alarm's dialog
//! (decision 0267): Cancel and Start in its header, the duration with the
//! quick starts, the name and the colour. Start is sensitive only for a
//! duration of more than zero; a quick start starts the timer at once, with
//! the name and the colour given. Editing a timer, the dialog shows its
//! name and colour alone, and Done. The dialog says `done`;
//! [`TimerSetupDialog::timer`] is the timer it describes.

mod imp;

use adw::prelude::*;
use atomos_clocks_model::record::NAME_LIMIT;
use atomos_clocks_model::timer::Timer;
use atomos_desktop_kit::label;
use atomos_palette::Accent;
use glib::subclass::prelude::*;

use crate::colour;
use crate::messages::{self, translated};
use crate::timer_item::TimerItem;
use crate::timer_setup::TimerSetup;

glib::wrapper! {
    /// The dialog that adds a timer, or names and colours one.
    pub struct TimerSetupDialog(ObjectSubclass<imp::TimerSetupDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl TimerSetupDialog {
    /// The dialog that adds a timer, or, given `item`, the one that names
    /// and colours its timer.
    #[must_use]
    pub fn new(item: Option<&TimerItem>) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.name_entry
            .set_max_length(i32::try_from(NAME_LIMIT).unwrap_or(i32::MAX));
        if let Some(item) = item {
            dialog.set_title(&translated(messages::EDIT_TIMER));
            imp.duration_group.set_visible(false);
            label::set_button(&*imp.start_button, messages::DONE, translated);
            imp.name_entry.set_text(&item.name());
            colour::choose(&imp.colour_row, Accent::of_word(&item.colour()));
            dialog.action_set_enabled("timer-dialog.start", true);
            dialog.set_property("focus-widget", &*imp.name_entry);
        }
        dialog
    }

    /// Connects the setup (from `constructed`).
    fn wire(&self) {
        let imp = self.imp();
        colour::furnish(&imp.colour_row);
        let setup = &imp.timer_setup;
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

    /// The name given, its outer white space dropped.
    #[must_use]
    pub fn name(&self) -> String {
        self.imp().name_entry.text().trim().to_owned()
    }

    /// The colour chosen.
    #[must_use]
    pub fn colour(&self) -> Option<Accent> {
        colour::chosen(&self.imp().colour_row)
    }

    /// The row the name is given in.
    #[must_use]
    pub fn name_entry(&self) -> adw::EntryRow {
        self.imp().name_entry.get()
    }

    /// The row the colour is chosen in.
    #[must_use]
    pub fn colour_row(&self) -> adw::ComboRow {
        self.imp().colour_row.get()
    }

    /// The timer of `id` the dialog describes: the setup's duration, with
    /// the name and the colour.
    #[must_use]
    pub fn timer(&self, id: String) -> Timer {
        let mut timer = self.imp().timer_setup.timer(id);
        timer.name = self.name();
        timer.colour = self.colour();
        timer
    }

    /// Calls `then` when the timer is to start, or the edit is done.
    pub fn connect_done<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "done",
            false,
            glib::closure_local!(move |dialog: &Self| then(dialog)),
        )
    }
}
