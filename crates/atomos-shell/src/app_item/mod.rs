// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/appDisplay.js`, `js/ui/dash.js`; ported to Rust and GTK 4, one
//! item for the dock, the search and the switcher, the launcher API's progress and count added.
//!
//! An app as the dock, the search's results and the window switcher show
//! it: its icon and name, whether it runs and has the focus, and what it
//! reports through the launcher API -- a progress bar and a count under its
//! icon (gnome-shell's `AppIcon` of `js/ui/appDisplay.js` and the dash's
//! `DashItemContainer`).

mod imp;

use atomos_shell_model::dock::Item;

glib::wrapper! {
    /// An app as the shell shows it.
    pub struct AppItem(ObjectSubclass<imp::AppItem>);
}

/// The icon of an app that names none, or whose desktop entry is gone:
/// Adwaita's generic program.
pub const FALLBACK_ICON: &str = "application-x-executable";

impl AppItem {
    /// The item of the app `id`, named `name`, with `icon`.
    #[must_use]
    pub fn new(id: &str, name: &str, icon: &gio::Icon) -> Self {
        glib::Object::builder()
            .property("id", id)
            .property("name", name)
            .property("icon", icon)
            .build()
    }

    /// The item of a dock's `item`, with `icon`.
    #[must_use]
    pub fn of(item: &Item, icon: &gio::Icon) -> Self {
        let made = Self::new(&item.id, &item.name, icon);
        made.update(item);
        made
    }

    /// Takes on what `item` says now: running, focused, progress, count, and
    /// whether it asks for the person ([`Item::urgent`]).
    pub fn update(&self, item: &Item) {
        self.set_running(item.running);
        self.set_focused(item.focused);
        self.set_progress_visible(item.entry.progress().is_some());
        self.set_progress(item.entry.progress().unwrap_or(0.0));
        self.set_count_visible(item.entry.count().is_some());
        self.set_count_label(item.entry.count().map_or_default(|count| count.to_string()));
        self.set_urgent(item.urgent());
        self.set_window(item.window);
    }
}

/// The icon of the desktop entry `id`, or [`FALLBACK_ICON`].
#[must_use]
pub fn icon_of(info: Option<&gio::AppInfo>) -> gio::Icon {
    use gio::prelude::*;
    info.and_then(AppInfoExt::icon)
        .unwrap_or_else(|| gio::ThemedIcon::new(FALLBACK_ICON).upcast())
}
