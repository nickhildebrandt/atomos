// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-basic.vala`, `src/buttons-advanced.vala`,
//! `src/buttons-financial.vala`, `src/buttons-programming.vala`, `src/buttons-conversion.vala`;
//! ported to Rust, functions of one module where upstream wrote them in each panel.
//!
//! What the panels of keys share (GNOME Calculator's
//! `src/buttons-*.vala`): keys laid out left to right in every language, a
//! narrow window's carousel that starts at the digits, and the inverse key
//! bound to the tab's inverse.

use adw::prelude::*;

use crate::sheet::Sheet;

/// Lays widgets out left to right, as upstream's `correct_text_direction`:
/// a keypad reads the same in every language.
pub(crate) fn left_to_right(widgets: &[&gtk::Widget]) {
    for widget in widgets {
        widget.set_direction(gtk::TextDirection::Ltr);
    }
}

/// Shows the carousel's second page -- the digits -- each time it is shown
/// and each time the view changes, as upstream did as the mode changed.
pub(crate) fn home(carousel: &adw::Carousel, sheet: &Sheet) {
    sheet.connect_view_notify(glib::clone!(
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

/// Binds the inverse key to the tab's inverse, both ways.
pub(crate) fn bind_inverse(key: &gtk::ToggleButton, sheet: &Sheet) {
    sheet
        .bind_property("inverse", key, "active")
        .bidirectional()
        .sync_create()
        .build();
}
