// SPDX-License-Identifier: GPL-3.0-or-later

//! What GTK 4.18 leaves a screen reader without: the toggle button inside
//! a `GtkMenuButton` is an accessible of its own, the one the focus is on,
//! and GTK names only the menu button around it. A screen reader that
//! reaches the toggle hears "toggle button" and nothing else.

use gtk::prelude::*;

/// Names `button`'s inner toggle button by `button` itself, which its
/// template labels.
pub fn name_toggle(button: &gtk::MenuButton) {
    let mut child = button.first_child();
    while let Some(widget) = child {
        if widget.is::<gtk::ToggleButton>() {
            widget.update_relation(&[gtk::accessible::Relation::LabelledBy(&[button
                .upcast_ref::<gtk::Accessible>(
            )])]);
        }
        child = widget.next_sibling();
    }
}
