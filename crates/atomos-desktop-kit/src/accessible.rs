// SPDX-License-Identifier: Apache-2.0

//! What GTK 4.18 leaves a screen reader without, given once for every app
//! (the desktop's rulebook, §11): the button inside a composite control --
//! the toggle button inside a `GtkMenuButton`, the button inside a
//! `GtkColorDialogButton` -- is an accessible of its own, the one the focus
//! is on, and GTK names only the control around it. A screen reader that
//! reaches the inner button hears "toggle button" or "button" and nothing
//! else. Each is labelled by its control, which the app names.

use gtk::prelude::*;

/// Names `button`'s inner toggle button by `button` itself, which its
/// template labels.
pub fn name_toggle(button: &gtk::MenuButton) {
    name_inner::<gtk::ToggleButton>(button.upcast_ref());
}

/// Names `button`'s inner button by `button` itself, which the app labels:
/// a colour's swatch shows no text.
pub fn name_colour_button(button: &gtk::ColorDialogButton) {
    name_inner::<gtk::Button>(button.upcast_ref());
}

/// Labels each child of `control` that is a `T` by `control`.
fn name_inner<T: IsA<gtk::Widget>>(control: &gtk::Widget) {
    let mut child = control.first_child();
    while let Some(widget) = child {
        if widget.is::<T>() {
            widget.update_relation(&[gtk::accessible::Relation::LabelledBy(&[control
                .upcast_ref::<gtk::Accessible>(
            )])]);
        }
        child = widget.next_sibling();
    }
}
