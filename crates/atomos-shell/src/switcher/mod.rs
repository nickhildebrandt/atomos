// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/altTab.js`, `js/ui/switcherPopup.js`; ported to Rust and GTK 4,
//! the choice and the keyboard the compositor's.
//!
//! The window switcher: gnome-shell's `AppSwitcherPopup`
//! (`js/ui/altTab.js`, `js/ui/switcherPopup.js`) -- the
//! apps' icons in a rounded dark box, each named under it, the chosen one
//! highlighted. The compositor chooses while Alt is held and keeps the
//! keyboard; this window only shows its entries, centred and never
//! focused, and only while it has any.

mod imp;

use gtk::prelude::*;

use crate::state::State;

glib::wrapper! {
    /// The window switcher's window.
    pub struct Switcher(ObjectSubclass<imp::Switcher>)
        @extends gtk::Window, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native,
            gtk::Root, gtk::ShortcutManager;
}

impl Switcher {
    /// The switcher of `application`, showing `state`'s entries: shown while
    /// there are any.
    #[must_use]
    pub fn new(application: &impl IsA<gtk::Application>, state: &State) -> Self {
        let switcher: Self = glib::Object::builder()
            .property("application", application)
            .property("state", state)
            .build();
        let shown = state.switcher();
        // A call rather than a value (R4.5): the window is presented where
        // the switcher has entries and hidden where it has none, which no
        // property of GtkWindow's binds.
        shown.connect_items_changed(glib::clone!(
            #[weak]
            switcher,
            move |entries, _, _, _| switcher.set_visible(entries.n_items() > 0)
        ));
        switcher
    }
}
