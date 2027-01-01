// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-standalone.vala`, `data/ui/world-standalone.ui`; ported
//! to Rust, every text bound to the item in the template.
//!
//! One world clock on a page of its own: the place and its country in the
//! header, the time with seconds, large (smaller below 400 sp), the day,
//! and the sunrise and sunset (GNOME Clocks' `World.Standalone`,
//! `src/world-standalone.vala`, `data/ui/world-standalone.ui`).
//!
//! Every text is bound to the item's properties in the template; the page
//! holds only the item.

mod imp;

use glib::subclass::prelude::*;

glib::wrapper! {
    /// One world clock on a page of its own.
    pub struct WorldStandalone(ObjectSubclass<imp::WorldStandalone>)
        @extends adw::BreakpointBin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl WorldStandalone {
    /// Whether the small time is shown, below the breakpoint.
    #[must_use]
    pub fn is_small(&self) -> bool {
        self.imp().stack.visible_child_name().as_deref() == Some("small")
    }
}
