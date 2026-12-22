// SPDX-License-Identifier: Apache-2.0

//! The empty state: the one shape of every view of every app that has
//! nothing to show yet (the desktop's rulebook, R23.6; the owner,
//! 2026-12-22) -- a large symbolic icon, a title that says what is not
//! there ("No Alarms"), and under it the one button that adds the first of
//! it ("Add Alarm"), which runs the same action as the header's "+".
//!
//! The kit carries the shape and no word: the app gives the title and the
//! label in its own translation domain, in an interface definition or in
//! code. How a label is written -- title case, a mnemonic, no ellipsis
//! after it -- is stated once, in R23.6. `AdwStatusPage` is final, so the
//! state is composed of one, not derived from it.
//!
//! ```xml
//! <object class="AtomosKitEmptyState">
//!   <property name="icon-name">alarm-symbolic</property>
//!   <property name="title" translatable="yes">No Alarms</property>
//!   <property name="label" translatable="yes">_Add Alarm</property>
//!   <property name="action-name">win.new</property>
//! </object>
//! ```
//!
//! An app whose template names it registers the type first, with
//! `EmptyState::ensure_type()` in its class's `class_init`, as for any type
//! of its own.

mod imp;

use adw::subclass::prelude::*;

glib::wrapper! {
    /// The empty state of a view.
    pub struct EmptyState(ObjectSubclass<imp::EmptyState>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl EmptyState {
    /// The state with the icon `icon`, the title `title` and the button
    /// labelled `label` that runs `action`.
    #[must_use]
    pub fn new(icon: &str, title: &str, label: &str, action: &str) -> Self {
        glib::Object::builder()
            .property("icon-name", icon)
            .property("title", title)
            .property("label", label)
            .property("action-name", action)
            .build()
    }

    /// The button that adds the first thing.
    #[must_use]
    pub fn button(&self) -> gtk::Button {
        self.imp().button.get()
    }

    /// The status page that shows the icon and the title.
    #[must_use]
    pub fn status_page(&self) -> adw::StatusPage {
        self.imp().status_page.get()
    }
}
