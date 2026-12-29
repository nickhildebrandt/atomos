// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/quickSettings.js`, `js/ui/status/system.js`; ported to Rust and
//! GTK 4, whether its menu is open the quick settings menu's alone.
//!
//! A quick setting that opens a submenu under its row: gnome-shell's
//! `QuickMenuToggle` (`js/ui/quickSettings.js`) -- a
//! toggle and, beside it, the arrow that opens its menu -- and, given no
//! toggle action, an item whose own press opens its menu, as the system
//! row's power item (`status/system.js`'s `ShutdownItem`). The menu it
//! opens is the quick settings menu's, which keeps one open at a time
//! (`atomos_shell_model::quick_settings::submenu`) and alone says which is:
//! it sets the button that opens each ([`QuickMenuToggle::opener`]) active
//! or not and tells a screen reader so (its expanded state); the toggle
//! holds no state of its own of whether its menu is open.

mod imp;

use glib::subclass::prelude::*;
use gtk::prelude::*;

glib::wrapper! {
    /// A quick setting that opens a submenu.
    pub struct QuickMenuToggle(ObjectSubclass<imp::QuickMenuToggle>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl QuickMenuToggle {
    /// A menu toggle running `toggle_action` as it is pressed, the arrow
    /// beside it opening its menu; with none, the toggle opens the menu
    /// itself.
    #[must_use]
    pub fn new(toggle_action: Option<&str>) -> Self {
        glib::Object::builder()
            .property("toggle-action", toggle_action)
            .build()
    }

    /// The toggle: the setting's own button.
    #[must_use]
    pub fn toggle(&self) -> gtk::ToggleButton {
        self.imp().toggle.clone()
    }

    /// The button that opens the menu: the arrow beside a toggle that runs
    /// an action, the toggle itself where it runs none.
    #[must_use]
    pub fn opener(&self) -> gtk::ToggleButton {
        let imp = self.imp();
        if imp.arrow.is_visible() {
            imp.arrow.clone()
        } else {
            imp.toggle.clone()
        }
    }
}
