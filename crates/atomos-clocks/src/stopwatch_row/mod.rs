// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A row of the list of stopwatches (new in the port: upstream had one
//! stopwatch, the owner asked for several, 2026-12-20), in the one shape of
//! the four lists (decision 0267, [`crate::overview`]): the stopwatch's
//! title -- its name, or "Stopwatch" -- in its colour beside its swatch,
//! its time, how many laps it took, and Lap, Start or Pause and Delete.
//! Activated, the row opens the stopwatch's page.
//!
//! The row redraws a running stopwatch's time on every frame while it is
//! shown, and not at all otherwise, as upstream's face did; the icon
//! buttons have accessible names (F28).

mod imp;

use adw::prelude::*;
use atomos_palette::Accent;
use glib::subclass::prelude::*;

use crate::stopwatch_item::StopwatchItem;

glib::wrapper! {
    /// A row of the list of stopwatches.
    pub struct StopwatchRow(ObjectSubclass<imp::StopwatchRow>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl StopwatchRow {
    /// The row of a stopwatch.
    #[must_use]
    pub fn new(item: &StopwatchItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }

    /// Binds the labels to the stopwatch, and follows its state (from
    /// `constructed`).
    fn bind(&self) {
        let imp = self.imp();
        let item = self.item();
        // The time reads hours, minutes and seconds left to right in every
        // language.
        imp.time_label.set_direction(gtk::TextDirection::Ltr);
        item.bind_property("time", &*imp.time_label, "label")
            .sync_create()
            .build();
        item.bind_property("title", &*imp.name_label, "label")
            .sync_create()
            .build();
        item.bind_property("laps-label", &*imp.laps_label, "label")
            .sync_create()
            .build();
        imp.delete_button
            .set_action_target_value(Some(&item.identifier().to_variant()));
        for property in ["running", "paused", "title", "laps-label", "colour"] {
            item.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = row)]
                    self,
                    move |_, _| row.show()
                ),
            );
        }
        self.show();
    }

    /// Shows the stopwatch's state: Start or Pause, Lap enabled while it
    /// runs, the laps where there are any, its colour, and its title to a
    /// screen reader.
    //
    // A mirror, not a binding: which page the stack shows, which labels
    // show and the action's state follow the state at once (R4.5).
    fn show(&self) {
        let imp = self.imp();
        let item = self.item();
        let running = item.running();
        imp.start_stack
            .set_visible_child_name(if running { "pause" } else { "start" });
        self.action_set_enabled("stopwatch-row.lap", running);
        let tint = Accent::of_word(&item.colour());
        atomos_desktop_kit::colour::apply(&*imp.content, tint);
        imp.swatch.set_visible(tint.is_some());
        imp.laps_label.set_visible(!item.laps_label().is_empty());
        self.update_property(&[gtk::accessible::Property::Label(&item.title())]);
        self.follow();
    }

    /// Redraws the time on every frame while it runs and is shown.
    fn follow(&self) {
        let imp = self.imp();
        let wanted = self.item().running() && self.is_mapped();
        let ticking = imp.ticking.borrow().is_some();
        if wanted && !ticking {
            let id = self.add_tick_callback(|row, _| {
                row.item().redraw();
                glib::ControlFlow::Continue
            });
            imp.ticking.replace(Some(id));
        } else if !wanted && let Some(id) = imp.ticking.take() {
            id.remove();
        }
        if !wanted {
            self.item().redraw();
        }
    }

    /// Whether the row redraws its time on every frame.
    #[must_use]
    pub fn is_ticking(&self) -> bool {
        self.imp().ticking.borrow().is_some()
    }
}

impl StopwatchRow {
    /// The check that selects the stopwatch.
    #[must_use]
    pub fn select_check(&self) -> gtk::CheckButton {
        self.imp().select_check.get()
    }

    /// The button that deletes the stopwatch.
    #[must_use]
    pub fn delete_button(&self) -> gtk::Button {
        self.imp().delete_button.get()
    }
}
