// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/windowPreview.js`; ported to Rust as a list item, which the
//! compositor draws with the window.
//!
//! A window's caption in the overview: its app's icon and its title, which
//! the overview draws for the compositor to show with the window
//! ([`crate::caption`]; gnome-shell's `WindowPreview` of
//! `js/ui/windowPreview.js`: the icon across the window's
//! bottom edge, the title under it).

mod imp;

use glib::subclass::prelude::*;

glib::wrapper! {
    /// A window's caption in the overview.
    pub struct CaptionItem(ObjectSubclass<imp::CaptionItem>);
}

impl CaptionItem {
    /// The caption of `window`, titled `title`, with `icon`, its slot
    /// `width` logical pixels wide.
    #[must_use]
    pub fn new(window: u32, title: &str, icon: &gio::Icon, width: u32) -> Self {
        let item: Self = glib::Object::builder()
            .property("title", title)
            .property("icon", icon)
            .build();
        item.imp().window.set(window);
        item.imp().width.set(width);
        item
    }

    /// The full width of its window's slot in the overview, in logical
    /// pixels: the widest its title is drawn.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.imp().width.get()
    }

    /// The window it captions.
    #[must_use]
    pub fn window(&self) -> u32 {
        self.imp().window.get()
    }
}
