// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/stopwatch-laps-row.vala`, `data/ui/stopwatch-laps-row.ui`;
//! ported to Rust, its texts the item's, laps in whole nanoseconds.
//!
//! A row of the stopwatch's laps: the lap's duration, its difference to
//! the lap before -- red when slower, in the accent when faster -- and its
//! number (GNOME Clocks' `Stopwatch.LapsRow`,
//! `src/stopwatch-laps-row.vala`, `data/ui/stopwatch-laps-row.ui`).

mod imp;

use crate::lap_item::LapItem;

glib::wrapper! {
    /// A row of the stopwatch's laps.
    pub struct LapRow(ObjectSubclass<imp::LapRow>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl LapRow {
    /// The row of a lap.
    #[must_use]
    pub fn new(item: &LapItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }
}
