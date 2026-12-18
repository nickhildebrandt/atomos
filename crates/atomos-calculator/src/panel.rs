// SPDX-License-Identifier: GPL-3.0-or-later

//! What the panels of keys share (GNOME Calculator 51.1's
//! `src/buttons-*.vala`): keys laid out left to right in every language, a
//! narrow window's carousel that starts at the digits, and the inverse key
//! bound to the window's inverse.

use adw::prelude::*;

use crate::window::Window;

/// Lays widgets out left to right, as upstream's `correct_text_direction`:
/// a keypad reads the same in every language.
pub(crate) fn left_to_right(widgets: &[&gtk::Widget]) {
    for widget in widgets {
        widget.set_direction(gtk::TextDirection::Ltr);
    }
}

/// Shows the carousel's second page -- the digits -- each time it is shown
/// and each time the mode changes, as upstream.
pub(crate) fn home(carousel: &adw::Carousel, window: &Window) {
    window.connect_mode_notify(glib::clone!(
        #[weak]
        carousel,
        move |_| scroll_home(&carousel)
    ));
    carousel.connect_map(scroll_home);
}

/// Scrolls the carousel to its second page, which every panel's has.
fn scroll_home(carousel: &adw::Carousel) {
    carousel.scroll_to(&carousel.nth_page(1), false);
}

/// Binds the inverse key to the window's inverse, both ways.
pub(crate) fn bind_inverse(key: &gtk::ToggleButton, window: &Window) {
    window
        .bind_property("inverse", key, "active")
        .bidirectional()
        .sync_create()
        .build();
}
