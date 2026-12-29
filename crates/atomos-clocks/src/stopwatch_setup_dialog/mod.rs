// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The dialog that adds a stopwatch, or names and colours one (new in the
//! port, the owner, 2026-12-22; decision 0267): the alarm's dialog with
//! fewer settings -- a name and a colour -- Cancel and Add in its header,
//! Done in place of Add where it edits a stopwatch. It replaces the
//! stopwatch page's Rename. The dialog says `done`; its name and colour
//! are what it describes.

mod imp;

use adw::prelude::*;
use atomos_clocks_model::record::NAME_LIMIT;
use atomos_desktop_kit::label;
use atomos_palette::Accent;
use glib::subclass::prelude::*;

use crate::colour;
use crate::messages::{self, translated};
use crate::stopwatch_item::StopwatchItem;

glib::wrapper! {
    /// The dialog that adds a stopwatch, or names and colours one.
    pub struct StopwatchSetupDialog(ObjectSubclass<imp::StopwatchSetupDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl StopwatchSetupDialog {
    /// The dialog that adds a stopwatch, or, given `item`, the one that
    /// names and colours it.
    #[must_use]
    pub fn new(item: Option<&StopwatchItem>) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.name_entry
            .set_max_length(i32::try_from(NAME_LIMIT).unwrap_or(i32::MAX));
        if let Some(item) = item {
            dialog.set_title(&translated(messages::EDIT_STOPWATCH));
            label::set_button(&*imp.add_button, messages::DONE, translated);
            imp.name_entry.set_text(&item.name());
            colour::choose(&imp.colour_row, Accent::of_word(&item.colour()));
        }
        dialog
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

    /// Calls `then` when the stopwatch is to be added, or the edit is done.
    pub fn connect_done<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "done",
            false,
            glib::closure_local!(move |dialog: &Self| then(dialog)),
        )
    }
}
