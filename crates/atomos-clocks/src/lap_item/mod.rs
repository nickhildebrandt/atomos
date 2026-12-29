// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/stopwatch-lap.vala`, `src/stopwatch-laps-row.vala`; ported to
//! Rust, the difference kept by the model and the fastest and slowest laps marked.
//!
//! A lap of the stopwatch as its row shows it (GNOME Clocks'
//! `Stopwatch.Lap`, `src/stopwatch-lap.vala`, and the texts of
//! `Stopwatch.LapsRow`, `src/stopwatch-laps-row.vala`): its number, its
//! duration, and its difference to the lap before, which the model keeps
//! with the lap (F20); and, new in the port (decision 0267), whether it was
//! the fastest or the slowest of three laps or more
//! ([`stopwatch::extremes`]), as Apple's stopwatch marks its best and
//! worst lap.

mod imp;

use std::cmp::Ordering;

use atomos_clocks_model::stopwatch::{self, Lap};
use glib::subclass::prelude::*;

use crate::messages;

glib::wrapper! {
    /// A lap of the stopwatch.
    pub struct LapItem(ObjectSubclass<imp::LapItem>);
}

impl LapItem {
    /// The item of `lap`.
    #[must_use]
    pub fn new(lap: &Lap) -> Self {
        let item: Self = glib::Object::new();
        let imp = item.imp();
        imp.index_label
            .replace(messages::text(&stopwatch::lap_label(lap.index)));
        imp.duration_label
            .replace(stopwatch::lap_text(lap.duration));
        if let Some(delta) = lap.delta {
            imp.delta_label.replace(stopwatch::delta_text(delta));
            imp.delta_class.replace(class(delta.0).to_owned());
        }
        item
    }

    /// Marks it the fastest lap, the slowest, or neither.
    pub fn set_mark(&self, mark: Option<atomos_gettext::Message>) {
        let imp = self.imp();
        let text = mark.map_or_default(messages::translated);
        if *imp.mark.borrow() != text {
            imp.mark.replace(text);
            self.notify_mark();
        }
        if imp.marked.replace(mark.is_some()) != mark.is_some() {
            self.notify_marked();
        }
    }
}

/// The style of a difference: a slower lap is an error, a faster one the
/// accent, as upstream styles them.
fn class(ordering: Ordering) -> &'static str {
    match ordering {
        Ordering::Greater => "error",
        Ordering::Less => "accent",
        Ordering::Equal => "",
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::class;

    #[test]
    fn a_slower_lap_is_an_error_and_a_faster_one_the_accent() {
        assert_eq!(class(Ordering::Greater), "error");
        assert_eq!(class(Ordering::Less), "accent");
        assert_eq!(class(Ordering::Equal), "");
    }
}
