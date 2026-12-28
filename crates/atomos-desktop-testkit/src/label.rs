// SPDX-License-Identifier: Apache-2.0

//! Every command's label of an app held to the desktop's one label rule
//! (R23.6, [`atomos_desktop_kit::label`]): a button's, a menu's entry's --
//! the primary menu's, a secondary menu's, a context menu's --, a dialog's
//! response's, each one a [`Label`] admits, ending in no ellipsis. A
//! shortcut's name is a `Label` in the app's key table, refused when the
//! program is compiled, and no catalogue's translation of a command's
//! label ends in an ellipsis
//! ([`crate::translations::Catalogues::ellipsized_commands`]); what is
//! left to hold here is the text GtkBuilder and the code hand GTK:
//!
//! - [`declared`]: every menu's entry, every command's label and every
//!   dialog's response the interface definitions declare -- the menus a
//!   context or a page opens later among them, which no window holds
//!   before it is asked for one;
//! - [`violations`]: every label of a command a window holds, and every
//!   entry of every menu its widgets hold, as GTK holds them -- what the
//!   code sets as well as what the templates do. A dialog or a popover the
//!   code makes only when it is asked for is not in the window then.
//!
//! Both hold a common act's words as well: a label, a menu's entry, a
//! tooltip or an accessible name that writes an act of the catalogue in
//! other words than its name, its mnemonic aside -- "Save as", "Select
//! all" -- is a finding ([`atomos_desktop_vocabulary::acts::misworded`]),
//! so that an act an app's interface definition writes by hand is still the
//! catalogue's word (R23.6).
//!
//! The interface definitions are read as their messages are
//! ([`crate::translations::Template`]): GtkBuilder builds no menu of a
//! file that declares a template apart from it (its
//! `gtk_builder_add_objects_from_file` returns no object for a menu's
//! identifier), so the menus a page or a context opens later are read
//! where they are declared.
//!
//! Each finding is one sentence; a test asserts the list empty.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::label::Label;
use atomos_desktop_vocabulary::acts;
use gtk::gio;

use crate::translations::xml;
use crate::widgets::{descendants, named};

/// The properties of an interface definition's objects that hold a
/// command's label: the class, and the property's name. Within a
/// `template` that derives from one of these, its own properties are held
/// as that class's; an `object` of an app's own derived class is not
/// known by its name here, and is held when its window holds it
/// ([`violations`]).
pub const COMMANDS: [(&str, &str); 11] = [
    ("GtkButton", "label"),
    ("GtkToggleButton", "label"),
    ("GtkCheckButton", "label"),
    ("GtkLinkButton", "label"),
    ("GtkMenuButton", "label"),
    ("AdwSplitButton", "label"),
    ("AdwButtonContent", "label"),
    ("AdwButtonRow", "title"),
    ("AdwBanner", "button-label"),
    ("AdwToast", "button-label"),
    // The kit's empty state: the label of the button that adds the first.
    ("AtomosKitEmptyState", "label"),
];

/// What breaks the label rule in the interface definitions
/// `directory/*.ui`, in the order of their names: an entry of a menu (an
/// `item`'s or a `submenu`'s label; a `section`'s is a heading), a
/// property of [`COMMANDS`], or a dialog's `response` that ends in an
/// ellipsis. One sentence each; empty where nothing does.
#[must_use]
pub fn declared(directory: &Path) -> Vec<String> {
    let paths = match crate::translations::files(directory, "ui") {
        Ok(paths) => paths,
        Err(error) => return vec![atomos_error::said(&error)],
    };
    let mut found = Vec::new();
    for path in paths {
        let file = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let elements = match xml::elements(&path) {
            Ok(elements) => elements,
            Err(error) => {
                found.push(atomos_error::said(&error));
                continue;
            }
        };
        for element in elements {
            if let Some(command) = command(&element) {
                if !Label::admits(&element.text) {
                    found.push(refused(&format!("{file}: {command}"), &element.text));
                }
                found.extend(misworded(&format!("{file}: {command}"), &element.text));
            } else if let Some(naming) = naming(&element) {
                found.extend(misworded(&format!("{file}: {naming}"), &element.text));
            }
        }
    }
    found
}

/// What `element` of an interface definition is the label of, where it is
/// a command's.
pub(crate) fn command(element: &xml::Element) -> Option<String> {
    if element.is("attribute") && element.attribute("name") == Some("label") {
        let entry = element.in_parent("item") || element.in_parent("submenu");
        return entry.then(|| "the menu's entry".to_owned());
    }
    if element.is("response") && element.in_parent("responses") {
        return Some(format!(
            "the dialog's response {:?}",
            element.attribute("id").unwrap_or_default()
        ));
    }
    if element.is("property") {
        let class = element.object_class.as_deref()?;
        let name = element.attribute("name")?;
        return COMMANDS
            .contains(&(class, name))
            .then(|| format!("{class}'s {name}"));
    }
    None
}

/// What `element` of an interface definition is, where it names an act
/// without being a command's label: a tooltip or an accessible name.
fn naming(element: &xml::Element) -> Option<String> {
    if !element.is("property") {
        return None;
    }
    match element.attribute("name")? {
        "tooltip-text" => Some(format!(
            "{}'s tooltip",
            element.object_class.as_deref().unwrap_or("an object")
        )),
        "label" if element.in_parent("accessibility") => Some("the accessible name".to_owned()),
        _ => None,
    }
}

/// What breaks the label rule in `window`: the label of every button,
/// toggle, check, button content and button row it holds, shown or not --
/// a split button's and a banner's among them, which are buttons inside
/// --, and every entry of every menu its widgets hold: a menu button's, a
/// popover menu's, a menu bar's, a text's extra menu and the
/// application's menu bar. One sentence each; empty where nothing does.
#[must_use]
pub fn violations(window: &impl IsA<gtk::Window>) -> Vec<String> {
    let window = window.as_ref();
    let mut found = Vec::new();
    let mut menus: Vec<(String, gio::MenuModel)> = Vec::new();
    for widget in descendants(window.upcast_ref()) {
        let (label, menu) = held(&widget);
        if let Some(label) = label {
            if !Label::admits(&label) {
                found.push(refused(&named(&widget), &label));
            }
            found.extend(misworded(&named(&widget), &label));
        }
        if let Some(tooltip) = widget.tooltip_text() {
            found.extend(misworded(
                &format!("{}'s tooltip", named(&widget)),
                &tooltip,
            ));
        }
        if let Some(menu) = menu {
            menus.push((format!("the menu of {}", named(&widget)), menu));
        }
    }
    if let Some(menubar) = window.application().and_then(|app| app.menubar()) {
        menus.push(("the application's menu bar".to_owned(), menubar));
    }
    let mut walked: Vec<gio::MenuModel> = Vec::new();
    for (menu_name, menu) in menus {
        entries(&menu_name, &menu, &mut walked, &mut found);
    }
    found
}

/// The label a command `widget` shows, and the menu it opens, where it
/// does.
fn held(widget: &gtk::Widget) -> (Option<String>, Option<gio::MenuModel>) {
    let text = |label: Option<gtk::glib::GString>| label.map(String::from);
    if let Some(button) = widget.downcast_ref::<gtk::Button>() {
        return (text(button.label()), None);
    }
    if let Some(button) = widget.downcast_ref::<gtk::MenuButton>() {
        return (
            text(button.label()),
            atomos_desktop_kit::menu::model(button),
        );
    }
    if let Some(button) = widget.downcast_ref::<gtk::CheckButton>() {
        return (text(button.label()), None);
    }
    if let Some(content) = widget.downcast_ref::<adw::ButtonContent>() {
        return (Some(content.label().into()), None);
    }
    if let Some(row) = widget.downcast_ref::<adw::ButtonRow>() {
        return (Some(row.title().into()), None);
    }
    let menu = if let Some(popover) = widget.downcast_ref::<gtk::PopoverMenu>() {
        popover.menu_model()
    } else if let Some(bar) = widget.downcast_ref::<gtk::PopoverMenuBar>() {
        bar.menu_model()
    } else if let Some(entry) = widget.downcast_ref::<gtk::Text>() {
        entry.extra_menu()
    } else if let Some(view) = widget.downcast_ref::<gtk::TextView>() {
        view.extra_menu()
    } else {
        widget
            .downcast_ref::<gtk::Label>()
            .and_then(gtk::Label::extra_menu)
    };
    (None, menu)
}

/// Every entry of `menu`, named `menu_name`, and of the sections and
/// submenus in it, held to the rule; a menu in `walked` is walked once
/// only, as several widgets may hold one.
fn entries(
    menu_name: &str,
    menu: &gio::MenuModel,
    walked: &mut Vec<gio::MenuModel>,
    found: &mut Vec<String>,
) {
    if walked.contains(menu) {
        return;
    }
    walked.push(menu.clone());
    for index in 0..menu.n_items() {
        let section = menu.item_link(index, gio::MENU_LINK_SECTION);
        let label = menu
            .item_attribute_value(index, gio::MENU_ATTRIBUTE_LABEL, None)
            .and_then(|value| value.get::<String>());
        // A section's label is its heading, no command.
        if section.is_none()
            && let Some(label) = label
        {
            let what = format!("{menu_name}: the entry");
            if !Label::admits(&label) {
                found.push(refused(&what, &label));
            }
            found.extend(misworded(&what, &label));
        }
        for link in [section, menu.item_link(index, gio::MENU_LINK_SUBMENU)]
            .into_iter()
            .flatten()
        {
            entries(menu_name, &link, walked, found);
        }
    }
}

/// The finding of `text`, `what` says, where it names a common act in
/// other words than the catalogue's ([`acts::misworded`]).
fn misworded(what: &str, text: &str) -> Option<String> {
    acts::misworded(text).map(|act| {
        format!(
            "{what} {text:?} is the act {:?}, which the catalogue writes {:?} (R23.6)",
            act.name.identifier, act.command.identifier
        )
    })
}

/// The finding of `label`, `what` says, that ends in an ellipsis.
fn refused(what: &str, label: &str) -> String {
    format!("{what} {label:?} ends in an ellipsis, which a command's label never does (R23.6)")
}
