// SPDX-License-Identifier: Apache-2.0

//! The primary menu's standard group (the desktop's rulebook, R23.2): the
//! last group of every app's primary menu -- Preferences where the app has
//! any, Keyboard Shortcuts, Help, About `<App>` -- added by the kit to every
//! window the app opens, so that its order and wording cannot drift. An
//! app's template holds the groups before it. The kit names every primary
//! menu button's inner toggle for a screen reader there too, as the window
//! is realized ([`crate::accessible`]), so that no app has to; a primary
//! button added later is named by the app through
//! [`crate::accessible::name_toggle`].

use adw::prelude::*;
use atomos_gettext::Message;

use crate::program::Program;
use crate::{label, translation, widgets};

/// The window's action that runs an action an app offers on the file a
/// window shows (decision 0329): a menu's item names it with the app's
/// desktop file ID as its target. Its items are the apps' words, without
/// access keys, and stand in a group of their own, the rest under one
/// submenu (the rulebook, R23.2 and R23.17).
pub const FILE_ACTION: &str = "win.file-action";

/// The action of the standard group's last item, which no other group
/// has: a menu that ends with it is complete.
const ABOUT: &str = "app.about";

/// The standard group of `program`'s primary menu, in the user's language.
#[must_use]
pub fn standard(program: &Program) -> gio::Menu {
    let group = gio::Menu::new();
    let translate = |message: Message| translation::message(program.domain, &message);
    if program.preferences.is_some() {
        label::append_entry(
            &group,
            translation::MENU_PREFERENCES,
            "app.preferences",
            translate,
        );
    }
    label::append_entry(
        &group,
        translation::MENU_SHORTCUTS,
        "app.shortcuts",
        translate,
    );
    label::append_entry(&group, translation::MENU_HELP, "app.help", translate);
    label::append_entry(&group, program.about, ABOUT, translate);
    group
}

/// The button of `window`'s primary menu: the menu button marked
/// `primary`, which F10 opens, and not a tab overview's own.
#[must_use]
pub fn primary(window: &impl IsA<gtk::Widget>) -> Option<gtk::MenuButton> {
    widgets::find(window, |button: &gtk::MenuButton| {
        button.is_primary() && !in_tab_overview(button)
    })
}

/// The menu `button` shows: its own menu model, or the model of the
/// popover menu it shows, which an app makes itself where the menu draws
/// a row of its own (the view row, R23.2) in the place the model names.
#[must_use]
pub fn model(button: &gtk::MenuButton) -> Option<gio::MenuModel> {
    button.menu_model().or_else(|| {
        button
            .popover()
            .and_downcast::<gtk::PopoverMenu>()
            .and_then(|popover| popover.menu_model())
    })
}

/// Whether `button` is a tab overview's own, in the overview's bars
/// rather than in the content it shows when closed (`AdwTabOverview`
/// makes its secondary menu's button `primary`).
#[must_use]
pub fn in_tab_overview(button: &gtk::MenuButton) -> bool {
    button
        .ancestor(adw::TabOverview::static_type())
        .and_downcast::<adw::TabOverview>()
        .is_some_and(|overview| {
            overview
                .child()
                .is_none_or(|content| !button.is_ancestor(&content))
        })
}

/// Adds the standard group to the menu of `window`'s primary menu button,
/// once: a menu that already ends with it is left as it is, and a window
/// without a primary menu has nothing to add to. The inner toggle of each
/// view's primary menu button is named by its button, which a screen
/// reader reaches first. A tab overview's primary menu button, which
/// libadwaita gives no words and shows where an app gives the overview a
/// menu, is named with its toggle by the window's primary menu button,
/// whose menu it opens.
pub fn complete(window: &impl IsA<gtk::Widget>, program: &Program) {
    let primary = primary(window);
    for button in widgets::every(window, gtk::MenuButton::is_primary) {
        match primary.as_ref().filter(|_| in_tab_overview(&button)) {
            Some(named) => crate::accessible::name_as(&button, named),
            None => crate::accessible::name_toggle(&button),
        }
    }
    let Some(button) = primary else {
        return;
    };
    let Some(menu) = model(&button).and_downcast::<gio::Menu>() else {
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
