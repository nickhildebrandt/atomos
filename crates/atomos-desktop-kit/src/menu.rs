// SPDX-License-Identifier: Apache-2.0

//! The primary menu's standard group (the desktop's rulebook, R23.2): the
//! last group of every app's primary menu -- Preferences where the app has
//! any, Keyboard Shortcuts, Help, About `<App>` -- added by the kit to every
//! window the app opens, so that its order and wording cannot drift. An
//! app's template holds the groups before it.

use adw::prelude::*;

use crate::program::Program;
use crate::{translation, widgets};

/// The action of the standard group's last item, which no other group
/// has: a menu that ends with it is complete.
const ABOUT: &str = "app.about";

/// The standard group of `program`'s primary menu, in the user's language.
#[must_use]
pub fn standard(program: &Program) -> gio::Menu {
    let group = gio::Menu::new();
    let item = |label: String, action: &str| group.append(Some(&label), Some(action));
    if program.preferences.is_some() {
        item(
            translation::message(program.domain, &translation::MENU_PREFERENCES),
            "app.preferences",
        );
    }
    item(
        translation::message(program.domain, &translation::MENU_SHORTCUTS),
        "app.shortcuts",
    );
    item(
        translation::message(program.domain, &translation::MENU_HELP),
        "app.help",
    );
    item(translation::text(program.domain, program.about), ABOUT);
    group
}

/// The button of `window`'s primary menu: the menu button marked
/// `primary`, which F10 opens.
#[must_use]
pub fn primary(window: &impl IsA<gtk::Widget>) -> Option<gtk::MenuButton> {
    widgets::find(window, gtk::MenuButton::is_primary)
}

/// Adds the standard group to the menu of `window`'s primary menu button,
/// once: a menu that already ends with it is left as it is, and a window
/// without a primary menu has nothing to add to.
pub fn complete(window: &impl IsA<gtk::Widget>, program: &Program) {
    let Some(menu) = primary(window)
        .and_then(|button| button.menu_model())
        .and_downcast::<gio::Menu>()
    else {
        return;
    };
    if !ends_with_about(&menu) {
        menu.append_section(None, &standard(program));
    }
}

/// Whether the last group of `menu` ends with About.
fn ends_with_about(menu: &gio::Menu) -> bool {
    let Some(group) = last(menu).and_then(|index| menu.item_link(index, gio::MENU_LINK_SECTION))
    else {
        return false;
    };
    last(&group)
        .and_then(|end| group.item_attribute_value(end, gio::MENU_ATTRIBUTE_ACTION, None))
        .and_then(|action| action.get::<String>())
        .is_some_and(|action| action == ABOUT)
}

/// The index of `model`'s last item, where it has one. GIO counts items in
/// an `i32` and reads an index below zero as memory before the list.
fn last(model: &impl IsA<gio::MenuModel>) -> Option<i32> {
    let items = model.n_items();
    (items > 0).then(|| items - 1)
}
