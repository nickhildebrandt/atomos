// SPDX-License-Identifier: GPL-3.0-or-later

//! A menu button's name where the focus reaches it: GTK names the menu
//! button, and its one child, the toggle button the focus and a screen
//! reader reach, stays unnamed (the Clocks' way, decision 0104).

use gtk::prelude::*;

/// Names `button`'s toggle button by the menu button's tooltip.
pub fn name_toggle(button: &gtk::MenuButton) {
    let name = button.tooltip_text().unwrap_or_default();
    let mut child = button.first_child();
    while let Some(toggle) = child {
        toggle.update_property(&[gtk::accessible::Property::Label(&name)]);
        child = toggle.next_sibling();
    }
}
