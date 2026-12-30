// SPDX-License-Identifier: Apache-2.0

//! A window's primary menu held to the desktop's rulebook (R23.2), so that
//! a template that breaks it fails a test:
//!
//! - exactly one menu button shown is the window's primary menu
//!   (`primary`, which F10 opens), with `open-menu-symbolic`, the tooltip
//!   "Main Menu" and an accessible name; a window whose views each have a
//!   header of their own has one in each, one shown at a time, all with
//!   the one menu; a tab overview's own button, which libadwaita makes
//!   `primary` for the overview, shows that menu or none;
//! - its items are in groups, at most five, with 3 to 12 items in all, and
//!   no submenu;
//! - a row of controls drawn in it (a `custom` item: the zoom row) is the
//!   view row, the first group's one item, and is no item of the count: it
//!   has buttons, each with its own tooltip and name, not a label;
//! - every item has an access key (and a label as every command's is,
//!   [`crate::label`]);
//! - no item quits or closes, which keys and the window's controls do;
//! - no item is a setting -- a radio item or an action with a state --
//!   which belongs in Preferences or beside the content;
//! - the last group is the standard one: Preferences where the app has
//!   any, Keyboard Shortcuts, Help, About;
//! - the actions apps offer on the file shown (R23.17) -- items running
//!   [`FILE_ACTION`], and one submenu of more of them -- are a group of
//!   their own just before the standard group, which none of the rules
//!   above counts or holds: their names are the apps', with no access key,
//!   and their target the app. The group is empty where nothing fits.
//!
//! An open context menu is held to being drawn whole
//! ([`context_violations`]): as high as its content, its last item as far
//! above its lower edge as its first is below its upper one, and held by a
//! widget that presents it as it is allocated
//! ([`atomos_desktop_kit::menu::Host`]).

use atomos_desktop_kit::menu::FILE_ACTION;
use gtk::prelude::*;

use crate::widgets::descendants;

/// The icon of a primary menu's button.
pub const ICON: &str = "open-menu-symbolic";

/// The tooltip of a primary menu's button, as the HIG words it.
pub const TOOLTIP: &str = "Main Menu";

/// The most groups a primary menu has.
pub const GROUPS: usize = 5;

/// The fewest and the most items a primary menu has (the HIG, "Menus"),
/// the view row not among them.
pub const ITEMS: std::ops::RangeInclusive<usize> = 3..=12;

/// The actions no item of a primary menu activates.
pub const FORBIDDEN: [&str; 2] = ["app.quit", "window.close"];

/// The standard group's actions after Preferences, in order.
pub const STANDARD: [&str; 3] = ["app.shortcuts", "app.help", "app.about"];

/// The action of Preferences, which leads the standard group where an app
/// has any.
pub const PREFERENCES: &str = "app.preferences";

/// One item of a menu, as a test reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    label: String,
    action: String,
    targeted: bool,
    submenu: bool,
    /// Whether it runs an action an app offers on the file shown, or is a
    /// submenu of only such items.
    file_action: bool,
    /// The name of the controls drawn in its place (`custom`), where it is
    /// a row of them.
    custom: Option<String>,
}

/// Whether `button` is shown in `window`: mapped in a window shown; in one
/// not yet shown, visible and placed by its parent, as is every widget
/// above it -- a stack's other pages and a hidden sidebar are not.
fn shown(window: &gtk::Window, button: &gtk::MenuButton) -> bool {
    if window.is_mapped() {
        return button.is_mapped();
    }
    // Each widget's own flag (`gtk_widget_get_visible`), not
    // `gtk_widget_is_visible`, which asks the window too; the window itself
    // is not shown yet, and what is in it is weighed.
    std::iter::successors(
        Some(button.clone().upcast::<gtk::Widget>()),
        gtk::Widget::parent,
    )
    .take_while(|widget| widget != window.upcast_ref::<gtk::Widget>())
    .all(|widget| widget.get_visible() && widget.is_child_visible())
}

/// What breaks the rulebook in `window`'s primary menu, one sentence each;
/// empty where nothing does.
#[must_use]
pub fn violations(window: &impl IsA<gtk::Window>) -> Vec<String> {
    let window = window.as_ref();
    let (overviews, primaries): (Vec<gtk::MenuButton>, Vec<gtk::MenuButton>) =
        descendants(window.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::MenuButton>().ok())
            .filter(gtk::MenuButton::is_primary)
            .partition(atomos_desktop_kit::menu::in_tab_overview);
    let shown: Vec<gtk::MenuButton> = primaries
        .iter()
        .filter(|button| shown(window, button))
        .cloned()
        .collect();
    let [button] = shown.as_slice() else {
        return vec![format!(
            "the window shows {} primary menu buttons, and shows one",
            shown.len()
        )];
    };
    let mut found = Vec::new();
    let menu = atomos_desktop_kit::menu::model(button);
    // A window whose views each have their header -- an empty page's, a
    // sidebar's -- has a primary button in each, one shown at a time, all
    // with the one menu.
    if primaries
        .iter()
        .any(|other| atomos_desktop_kit::menu::model(other) != menu)
    {
        found.push("the window's primary menu buttons hold different menus".to_owned());
    }
    // A tab overview's own button, which F10 opens while the overview is
    // shown, shows the window's primary menu or none.
    if overviews
        .iter()
        .filter_map(atomos_desktop_kit::menu::model)
        .any(|other| Some(&other) != menu.as_ref())
    {
        found.push("the tab overview shows a menu other than the primary menu".to_owned());
    }
    if button.icon_name().as_deref() != Some(ICON) {
        found.push(format!(
            "the primary menu's icon is {:?}, and is {ICON}",
            button.icon_name()
        ));
    }
    if button.tooltip_text().as_deref() != Some(TOOLTIP) {
        found.push(format!(
            "the primary menu's tooltip is {:?}, and is {TOOLTIP:?}",
            button.tooltip_text()
        ));
    }
    // GTK tells a test whether a name is set, not what it is: the tree
    // golden holds its words (R11.5).
    if !gtk::test_accessible_has_property(button, gtk::AccessibleProperty::Label) {
        found.push("the primary menu's button has no accessible name".to_owned());
    }
    let Some(model) = atomos_desktop_kit::menu::model(button) else {
        found.push("the primary menu has no menu".to_owned());
        return found;
    };
    let mut groups = Vec::new();
    for index in 0..model.n_items() {
        match model.item_link(index, gtk::gio::MENU_LINK_SECTION) {
            Some(section) => groups.push(items(&section)),
            None => found.push(format!(
                "the primary menu's item {:?} is in no group",
                item(&model, index).label
            )),
        }
    }
    found.extend(judged(window, &groups));
    found
}

/// What breaks the rulebook in `groups`, the primary menu's items of
/// `window`: the group of the actions apps offer on the file shown, where
/// it stands just before the standard group, held apart.
fn judged(window: &gtk::Window, groups: &[Vec<Item>]) -> Vec<String> {
    let mut found = Vec::new();
    let actions = |group: &Vec<Item>| group.iter().all(|item| item.file_action);
    let before_last = groups.len().saturating_sub(2);
    let groups: Vec<Vec<Item>> = groups
        .iter()
        .enumerate()
        .filter(|(index, group)| {
            let apart = actions(group) && *index == before_last && groups.len() > 1;
            if !apart && !group.is_empty() && actions(group) {
                found.push(
                    "the actions apps offer on the file shown are a group before the standard group"
                        .to_owned(),
                );
            }
            !apart
        })
        .map(|(_, group)| group.clone())
        .collect();
    let groups = groups.as_slice();
    if groups.len() > GROUPS {
        found.push(format!(
            "the primary menu has {} groups, and at most {GROUPS}",
            groups.len()
        ));
    }
    found.extend(misplaced_rows(groups));
    let count = groups
        .iter()
        .flatten()
        .filter(|item| item.custom.is_none())
        .count();
    if !ITEMS.contains(&count) {
        found.push(format!(
            "the primary menu has {count} items, and between {} and {}",
            ITEMS.start(),
            ITEMS.end()
        ));
    }
    for item in groups.iter().flatten().filter(|item| item.custom.is_none()) {
        let name = &item.label;
        if item.submenu {
            found.push(format!(
                "{name:?} is a submenu, which a primary menu has none of"
            ));
        }
        if !has_access_key(name) {
            found.push(format!("{name:?} has no access key"));
        }
        if FORBIDDEN.contains(&item.action.as_str()) {
            found.push(format!(
                "{name:?} activates {}, which keys and the window's controls do",
                item.action
            ));
        }
        if item.targeted || stateful(window, &item.action) {
            found.push(format!(
                "{name:?} is a setting, which belongs in Preferences or beside the content"
            ));
        }
    }
    let last: Vec<&str> = groups.last().map_or_else(Vec::new, |group| {
        group.iter().map(|item| item.action.as_str()).collect()
    });
    let standard = last.strip_prefix(&[PREFERENCES]).unwrap_or(&last);
    if standard != STANDARD {
        found.push(format!(
            "the primary menu's last group is {last:?}, and is the standard group {STANDARD:?}, Preferences first where the app has any"
        ));
    }
    found
}

/// The rows of controls drawn in `groups` other than the view row, group
/// 1's one item (R23.2), one sentence each.
fn misplaced_rows(groups: &[Vec<Item>]) -> Vec<String> {
    let mut found = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        let view_row = index == 0 && group.len() == 1;
        for name in group.iter().filter_map(|item| item.custom.as_ref()) {
            if !view_row {
                found.push(format!(
                    "the row {name:?} is drawn in the menu, which only the first group's one item, the view row, is"
                ));
            }
        }
    }
    found
}

/// Whether `label` marks an access key: an underscore before a character
/// that is not one.
fn has_access_key(label: &str) -> bool {
    let mut characters = label.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '_' {
            match characters.next() {
                Some('_') | None => {}
                Some(_) => return true,
            }
        }
    }
    false
}

/// Whether `action`, detailed as a menu names it, has a state: an
/// application's or a window's action with one, or a property action of the
/// window's class.
fn stateful(window: &gtk::Window, action: &str) -> bool {
    let Some((group, name)) = action.split_once('.') else {
        return false;
    };
    let map: Option<gtk::gio::ActionMap> = match group {
        "app" => window.application().map(Cast::upcast),
        "win" => window
            .clone()
            .downcast::<gtk::ApplicationWindow>()
            .ok()
            .map(Cast::upcast),
        _ => None,
    };
    let mapped = map
        .and_then(|map| map.lookup_action(name))
        .is_some_and(|action| action.state_type().is_some());
    let property = window
        .class()
        .query_action()
        .any(|query| query.name() == action && query.property_name().is_some());
    mapped || property
}

/// What keeps the open context menu `menu` from being drawn whole, one
/// sentence each: held by a widget without a layout manager, which presents
/// it only as it opens; given less height than its content asks; or its
/// last item's distance to the menu's lower edge other than its first
/// item's to the upper one. Its items are the menu items it draws, a
/// submenu's while that is shown.
///
/// A reading, which waits for nothing, so that a frame's callback may make
/// it: the menu is read once a frame has laid it out since it was mapped
/// ([`crate::wait::next_frame`]). A menu is mapped before the frame that
/// allocates it, and until then it is 0 pixels high, which this says as a
/// menu cut.
#[must_use]
pub fn context_violations(menu: &gtk::PopoverMenu) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(holder) = menu
        .parent()
        .filter(|holder| holder.layout_manager().is_none())
    {
        found.push(format!(
            "the menu is held by a {}, which has no layout manager and presents it only as it opens",
            holder.type_().name()
        ));
    }
    // Its content's height for the width it has, or for the least it
    // takes while it has none yet.
    let narrowest = menu.measure(gtk::Orientation::Horizontal, -1).0;
    let (_, content, _, _) = menu.measure(gtk::Orientation::Vertical, menu.width().max(narrowest));
    if menu.height() < content {
        found.push(format!(
            "the menu is {} pixels high and its content {content}",
            menu.height()
        ));
    }
    // The popover's first child is its surface, `contents`, which draws
    // its border and background; the items lie in it.
    let surface = menu
        .first_child()
        .and_then(|surface| surface.compute_bounds(menu));
    let items: Vec<gtk::graphene::Rect> = descendants(menu.upcast_ref())
        .iter()
        .filter(|widget| widget.css_name() == "modelbutton" && widget.is_drawable())
        .filter_map(|item| item.compute_bounds(menu))
        .collect();
    let first = items.iter().map(gtk::graphene::Rect::y).reduce(f32::min);
    let last = items
        .iter()
        .map(|item| item.y() + item.height())
        .reduce(f32::max);
    let (Some(surface), Some(first), Some(last)) = (surface, first, last) else {
        found.push("the menu draws no item".to_owned());
        return found;
    };
    let above = first - surface.y();
    let below = surface.y() + surface.height() - last;
    if (above - below).abs() > f32::EPSILON {
        found.push(format!(
            "the last item ends {below} pixels above the menu's lower edge and the first begins {above} below its upper one"
        ));
    }
    found
}

/// The items of a group.
fn items(group: &gtk::gio::MenuModel) -> Vec<Item> {
    (0..group.n_items())
        .map(|index| item(group, index))
        .collect()
}

/// The item at `index` of `model`.
fn item(model: &gtk::gio::MenuModel, index: i32) -> Item {
    let text = |attribute: &str| {
        model
            .item_attribute_value(index, attribute, None)
            .and_then(|value| value.get::<String>())
            .unwrap_or_default()
    };
    Item {
        label: text(gtk::gio::MENU_ATTRIBUTE_LABEL),
        action: text(gtk::gio::MENU_ATTRIBUTE_ACTION),
        targeted: model
            .item_attribute_value(index, gtk::gio::MENU_ATTRIBUTE_TARGET, None)
            .is_some(),
        submenu: model
            .item_link(index, gtk::gio::MENU_LINK_SUBMENU)
            .is_some(),
        file_action: text(gtk::gio::MENU_ATTRIBUTE_ACTION) == FILE_ACTION
            || model
                .item_link(index, gtk::gio::MENU_LINK_SUBMENU)
                .is_some_and(|submenu| {
                    submenu.n_items() > 0 && items(&submenu).iter().all(|item| item.file_action)
                }),
        custom: model
            .item_attribute_value(index, "custom", None)
            .and_then(|value| value.get::<String>()),
    }
}

#[cfg(test)]
mod tests {
    use super::has_access_key;

    #[test]
    fn an_access_key_is_an_underscore_before_a_character() {
        assert!(has_access_key("_Help"));
        assert!(has_access_key("A_bout Calculator"));
        assert!(!has_access_key("Help"));
        assert!(!has_access_key("Snake__case"));
        assert!(!has_access_key("Trailing_"));
    }
}
