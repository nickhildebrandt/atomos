// SPDX-License-Identifier: GPL-3.0-or-later

//! A lap of the stopwatch as its row shows it (GNOME Clocks 51.0's
//! `Stopwatch.Lap`, `src/stopwatch-lap.vala`, and the texts of
//! `Stopwatch.LapsRow`, `src/stopwatch-laps-row.vala`): its number, its
//! duration, and its difference to the lap before, which the model keeps
//! with the lap (F20).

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
