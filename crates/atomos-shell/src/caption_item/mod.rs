// SPDX-License-Identifier: GPL-3.0-or-later

//! A window's caption in the overview: its app's icon and its title, under
//! the slot the compositor draws the window in (gnome-shell's
//! `WindowPreview` of `js/ui/windowPreview.js`, main at 9f080c59: the icon
//! across the window's bottom edge, the title under it).

mod imp;

use atomos_shell_model::desktop::Area;
use glib::subclass::prelude::*;

glib::wrapper! {
    /// A window's caption in the overview.
    pub struct CaptionItem(ObjectSubclass<imp::CaptionItem>);
}

impl CaptionItem {
    /// The caption of `window`, titled `title`, with `icon`, under `slot`.
    #[must_use]
    pub fn new(window: u32, title: &str, icon: &gio::Icon, slot: Area) -> Self {
        let item: Self = glib::Object::builder()
            .property("title", title)
            .property("icon", icon)
            .build();
        item.imp().window.set(window);
        item.imp().slot.set(slot);
        item
    }

    /// The window it captions.
    #[must_use]
    pub fn window(&self) -> u32 {
        self.imp().window.get()
    }

    /// Where the compositor draws the window, in the output's logical
    /// coordinates.
    #[must_use]
    pub fn slot(&self) -> Area {
        self.imp().slot.get()
    }
}
