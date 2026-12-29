// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/prefsdialog.cpp`, `data/preferences.ui`; ported to
//! Rust, each row bound and written at once, how the graphs are drawn a view option.
//!
//! The preferences (upstream's `src/prefsdialog.cpp` and
//! `data/preferences.ui`): how often the graphs, the processes and the file
//! systems are read, how many points a graph holds, the units of memory and
//! of the network, smooth refresh, the question before ending a process and
//! how a process's processor share is counted -- each bound to its setting
//! and written the moment it is changed (R8.3). How the graphs are drawn is
//! view state, the Resources page's view options (R23.10). The dialog opens
//! on the page of the window's page, as upstream's does.
//!
//! The intervals are kept in milliseconds, as upstream keeps them, and
//! shown in seconds, as upstream shows them; the binding converts either
//! way.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::settings::keys;
use crate::window::Window;

glib::wrapper! {
    /// The System Monitor's preferences.
    pub struct Preferences(ObjectSubclass<imp::Preferences>)
        @extends adw::PreferencesDialog, adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

/// Shows the preferences over `window` (the program's `preferences`), on
/// the page of the page it shows; nothing over a window that is not the
/// System Monitor's.
pub fn present(window: &gtk::Window) {
    if let Some(window) = window.downcast_ref::<Window>() {
        let preferences = Preferences::new(&window.settings());
        preferences.set_visible_page_name(&window.page());
        preferences.present(Some(window));
    }
}

impl Preferences {
    /// The preferences of `settings`.
    #[must_use]
    pub fn new(settings: &gio::Settings) -> Self {
        glib::Object::builder()
            .property("settings", settings)
            .build()
    }

    /// Binds the rows to the settings.
    fn bind(&self) {
        let imp = self.imp();
        let settings = self.settings();
        for (key, row) in self.switches() {
            settings.bind(key, &row, "active").build();
        }
        for (key, row) in self.intervals() {
            settings
                .bind(key, &row, "value")
                .mapping(|variant, _| seconds(variant))
                .set_mapping(|value, _| milliseconds(value))
                .build();
        }
        settings
            .bind(
                keys::GRAPH_DATA_POINTS,
                &imp.data_points.adjustment(),
                "value",
            )
            .mapping(|variant, _| points_shown(variant))
            .set_mapping(|value, _| points_kept(value))
            .build();
    }

    /// Each switch, with the key it is bound to.
    fn switches(&self) -> [(&'static str, adw::SwitchRow); 7] {
        let imp = self.imp();
        [
            (
                keys::RESOURCES_MEMORY_IN_IEC,
                imp.resources_memory_in_iec.get(),
            ),
            (keys::NETWORK_IN_BITS, imp.network_in_bits.get()),
            (keys::NETWORK_TOTAL_IN_BITS, imp.network_total_in_bits.get()),
            (keys::SMOOTH_REFRESH, imp.smooth_refresh.get()),
            (keys::KILL_DIALOG, imp.kill_dialog.get()),
            (keys::SOLARIS_MODE, imp.solaris_mode.get()),
            (keys::PROCESS_MEMORY_IN_IEC, imp.process_memory_in_iec.get()),
        ]
    }

    /// Each interval's row, with the key it is bound to.
    fn intervals(&self) -> [(&'static str, adw::SpinRow); 3] {
        let imp = self.imp();
        [
            (keys::GRAPH_UPDATE_INTERVAL, imp.graph_interval.get()),
            (keys::UPDATE_INTERVAL, imp.process_interval.get()),
            (keys::DISKS_INTERVAL, imp.file_systems_interval.get()),
        ]
    }

    /// The switch of `key`, where a switch shows it: for the tests.
    #[must_use]
    pub fn switch(&self, key: &str) -> Option<adw::SwitchRow> {
        self.switches()
            .into_iter()
            .find(|(shown, _)| *shown == key)
            .map(|(_, row)| row)
    }

    /// The interval row of `key`, where one shows it: for the tests.
    #[must_use]
    pub fn interval(&self, key: &str) -> Option<adw::SpinRow> {
        self.intervals()
            .into_iter()
            .find(|(shown, _)| *shown == key)
            .map(|(_, row)| row)
    }

    /// The scale of the points a graph holds: for the tests.
    #[must_use]
    pub fn data_points(&self) -> gtk::Scale {
        self.imp().data_points.get()
    }
}

/// An interval of milliseconds as the seconds its row shows.
fn seconds(variant: &glib::Variant) -> Option<glib::Value> {
    variant
        .get::<i32>()
        .map(|milliseconds| (f64::from(milliseconds) / 1000.0).to_value())
}

/// The seconds a row shows as the milliseconds kept, rounded to whole
/// ones; the row's adjustment holds them within the key's range.
fn milliseconds(value: &glib::Value) -> Option<glib::Variant> {
    value
        .get::<f64>()
        .ok()
        .map(|seconds| whole(seconds * 1000.0).to_variant())
}

/// A count of points as the scale shows it.
fn points_shown(variant: &glib::Variant) -> Option<glib::Value> {
    variant
        .get::<i32>()
        .map(|points| f64::from(points).to_value())
}

/// The scale's value as the count of points kept.
fn points_kept(value: &glib::Value) -> Option<glib::Variant> {
    value
        .get::<f64>()
        .ok()
        .map(|points| whole(points).to_variant())
}

/// `value` rounded to a whole number, within an `i32`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a row's adjustment bounds the value to the key's range, far inside an i32; a value beyond saturates"
)]
fn whole(value: f64) -> i32 {
    value.round() as i32
}

#[cfg(test)]
mod tests {
    use glib::prelude::*;

    use super::{milliseconds, points_kept, points_shown, seconds, whole};

    #[test]
    fn an_interval_is_kept_in_milliseconds_and_shown_in_seconds() {
        let shown = seconds(&1500_i32.to_variant()).and_then(|value| value.get::<f64>().ok());
        assert_eq!(shown, Some(1.5));
        assert!(seconds(&"no number".to_variant()).is_none());
        let kept = milliseconds(&0.55_f64.to_value()).and_then(|variant| variant.get::<i32>());
        assert_eq!(kept, Some(550));
        assert!(milliseconds(&"no number".to_value()).is_none());
    }

    #[test]
    fn a_count_of_points_is_a_whole_number_either_way() {
        let shown = points_shown(&120_i32.to_variant()).and_then(|value| value.get::<f64>().ok());
        assert_eq!(shown, Some(120.0));
        assert!(points_shown(&"no number".to_variant()).is_none());
        let kept = points_kept(&89.6_f64.to_value()).and_then(|variant| variant.get::<i32>());
        assert_eq!(kept, Some(90));
        assert!(points_kept(&"no number".to_value()).is_none());
        assert_eq!(whole(f64::MAX), i32::MAX);
    }
}
