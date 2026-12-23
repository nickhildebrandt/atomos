// SPDX-License-Identifier: Apache-2.0

//! What GTK 4.18 and libadwaita 1.7 leave a screen reader without, given
//! once for every app (the desktop's rulebook, §11): the button inside a
//! composite control -- the toggle button inside a `GtkMenuButton`, the
//! button inside a `GtkColorDialogButton` -- is an accessible of its own,
//! the one the focus is on, and GTK names only the control around it. A
//! screen reader that reaches the inner button hears "toggle button" or
//! "button" and nothing else. Each is labelled by its control, which the
//! app names: in WAI-ARIA's accessible name computation a labelling
//! relation comes first, so the part is said by the control's own name, in
//! the control's language. The menu buttons libadwaita holds, which an
//! app's interface definition cannot reach, are named here too: an
//! `AdwSplitButton`'s arrow by its tooltip, and an `AdwTabOverview`'s
//! primary menu button, which has no words of its own, by the window's
//! primary menu button. Every app names such a part here and nowhere
//! else, and the test kit holds it
//! (`atomos_desktop_testkit::accessibility::unnamed`). The module goes once
//! the image's GTK and libadwaita name the part themselves (roadmap
//! M22.125).

use adw::prelude::*;

/// Names `button`'s inner toggle button by `button` itself, which the app
/// labels.
pub fn name_toggle(button: &gtk::MenuButton) {
    name_inner::<gtk::ToggleButton>(button.upcast_ref());
}

/// Names `button`'s inner button by `button` itself, which the app labels:
/// a colour's swatch shows no text.
pub fn name_colour_button(button: &gtk::ColorDialogButton) {
    name_inner::<gtk::Button>(button.upcast_ref());
}

/// Names `button`'s arrow, the menu button libadwaita holds beside the
/// button's action, by the text of its tooltip -- the split button's
/// `dropdown-tooltip`, the one place an interface definition gives the
/// arrow its words, or libadwaita's own where it gives none -- and the
/// arrow's inner toggle by the arrow. libadwaita 1.7 gives the arrow that
/// text as a tooltip only, which a screen reader hears as a description.
/// The name is the tooltip of the moment: an app calls this once the
/// `dropdown-tooltip` is set, as a template sets it, and again after it
/// changes it.
pub fn name_split_button(button: &adw::SplitButton) {
    let arrows =
        children(button.upcast_ref()).filter_map(|child| child.downcast::<gtk::MenuButton>().ok());
    for arrow in arrows {
        if let Some(text) = arrow.tooltip_text() {
            arrow.update_property(&[gtk::accessible::Property::Label(&text)]);
        }
        name_toggle(&arrow);
    }
}

/// Names `button`, a menu button libadwaita holds and gives no words -- a
/// tab overview's primary menu button, which opens the window's primary
/// menu -- and its inner toggle by `named`, the app's button of the same
/// menu. Each is labelled by `named` itself: WAI-ARIA's accessible name
/// computation does not follow a labelling relation twice.
pub(crate) fn name_as(button: &gtk::MenuButton, named: &gtk::MenuButton) {
    button.update_relation(&[gtk::accessible::Relation::LabelledBy(&[named
        .upcast_ref::<gtk::Accessible>(
    )])]);
    label_inner::<gtk::ToggleButton>(button.upcast_ref(), named.upcast_ref());
}

/// Labels each child of `control` that is a `T` by `control`.
fn name_inner<T: IsA<gtk::Widget>>(control: &gtk::Widget) {
    label_inner::<T>(control, control);
}

/// Labels each child of `control` that is a `T` by `by`.
fn label_inner<T: IsA<gtk::Widget>>(control: &gtk::Widget, by: &gtk::Widget) {
    for part in children(control).filter(ObjectExt::is::<T>) {
        part.update_relation(&[gtk::accessible::Relation::LabelledBy(&[
            by.upcast_ref::<gtk::Accessible>()
        ])]);
    }
}

/// The children of `control`, in their order.
fn children(control: &gtk::Widget) -> impl Iterator<Item = gtk::Widget> {
    std::iter::successors(control.first_child(), WidgetExt::next_sibling)
}
