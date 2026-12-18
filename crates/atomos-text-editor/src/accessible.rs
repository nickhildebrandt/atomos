// SPDX-License-Identifier: GPL-3.0-or-later

//! What a screen reader is told beyond what GTK tells it itself.

use gtk::prelude::*;

/// Names the toggle button inside `button` after the menu button's
/// tooltip, which every menu button of the program's has: a menu button
/// with a child of its own (a label and an arrow, or an icon) leaves the
/// toggle a screen reader meets unnamed.
pub fn name_menu_button(button: &gtk::MenuButton) {
    let named = std::iter::successors(button.first_child(), WidgetExt::next_sibling)
        .filter(ObjectExt::is::<gtk::ToggleButton>)
        .filter_map(|toggle| Some((toggle, button.tooltip_text()?)));
    for (toggle, name) in named {
        toggle.update_property(&[gtk::accessible::Property::Label(&name)]);
    }
}
