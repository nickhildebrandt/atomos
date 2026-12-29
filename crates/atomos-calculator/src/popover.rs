// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-popover.vala`; ported to Rust, the base class become
//! functions, the list filled anew as a popover opens.
//!
//! What the variables and the functions popovers share (GNOME Calculator's
//! `MathPopover`, `src/math-popover.vala`): the name entry and its
//! check, a row of the list, and a row that opens a kind's list.
//!
//! Upstream's base class becomes these functions; each popover keeps its
//! own type. A list of the person's names is a list model of
//! [`NameItem`]s, its rows made from the items and their keys the
//! popover's actions. The model is filled anew each time the popover
//! opens: the names, which the windows share, tell no one of a change, and
//! each window writes their values in its own format (upstream listened to
//! the variables' and the functions' signals).

use atomos_gettext::Message;
use gtk::prelude::*;

use crate::messages::{self, translated};
use crate::name_item::NameItem;

/// Names no variable or function may take: the answer and the random
/// number (upstream's `RESERVED_VARIABLE_NAMES`).
pub(crate) const RESERVED: [&str; 2] = ["_", "rand"];

/// The operators written as words, which no variable or function may be
/// named, the conversion keywords in the person's language among them
/// (upstream's `OPERATORS`).
#[must_use]
pub(crate) fn is_operator(lowered: &str) -> bool {
    [
        "mod", "and", "nand", "or", "nor", "xor", "xnor", "nxor", "not",
    ]
    .contains(&lowered)
        || lowered == translated(messages::IN)
        || lowered == translated(messages::TO)
}

/// Whether a name starts with a digit (upstream's `^\D` failing).
#[must_use]
pub(crate) fn starts_with_digit(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_numeric)
}

/// Whether a name is only letters, digits and underscores (upstream's
/// `^\w*$`).
#[must_use]
pub(crate) fn is_word(name: &str) -> bool {
    name.chars()
        .all(|character| character.is_alphanumeric() || character == '_')
}

/// Makes the name entry write spaces as underscores, check each name it
/// is given and run `add` on Enter; `add` is enabled only for a name with
/// nothing wrong, which `check` says, if anything.
pub(crate) fn watch_name(
    entry: &gtk::Entry,
    add: &gio::SimpleAction,
    error: &gtk::Label,
    revealer: &gtk::Revealer,
    check: impl Fn(&str) -> Option<Message> + 'static,
) {
    entry.set_enable_undo(false);
    // The entry's siblings live as long as it does: held strongly, they
    // hold nothing back.
    add.set_enabled(false);
    entry.connect_activate(glib::clone!(
        #[strong]
        add,
        move |_| add.activate(None)
    ));
    let add = add.clone();
    let error = error.clone();
    let revealer = revealer.clone();
    // A mirror, not a binding: a name rewritten in place, a style class,
    // an accessible state and a revealed message, all from one check.
    entry.connect_changed(move |entry| {
        let text = entry.text();
        if text.contains(' ') {
            let position = entry.position();
            entry.set_text(&text.replace(' ', "_"));
            entry.set_position(position);
            return;
        }
        let failure = if text.is_empty() { None } else { check(&text) };
        if failure.is_some() {
            entry.add_css_class("error");
        } else {
            entry.remove_css_class("error");
        }
        entry.update_state(&[gtk::accessible::State::Invalid(if failure.is_some() {
            gtk::AccessibleInvalidState::True
        } else {
            gtk::AccessibleInvalidState::False
        })]);
        add.set_enabled(!text.is_empty() && failure.is_none());
        revealer.set_reveal_child(failure.is_some());
        error.set_label(&failure.map_or_else(String::new, translated));
    });
}

/// A row of a list: a name in bold and what follows it, and the buttons
/// that edit and delete it.
#[must_use]
pub(crate) fn item_row(
    name: &str,
    rest: &str,
    edit: Option<gtk::Button>,
    delete: Option<gtk::Button>,
) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 2);
    let markup = format!(
        "\u{200e}<b>{}</b>{}",
        glib::markup_escape_text(name),
        glib::markup_escape_text(rest)
    );
    let label = gtk::Label::new(None);
    label.set_markup(&markup);
    if label.direction() == gtk::TextDirection::Rtl {
        label.set_justify(gtk::Justification::Right);
    }
    label.set_margin_start(10);
    label.set_margin_end(8);
    label.set_margin_top(4);
    label.set_margin_bottom(4);
    label.set_xalign(0.0);
    label.set_hexpand(true);
    label.set_wrap(true);
    label.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    row.append(&label);
    for button in [edit, delete].into_iter().flatten() {
        button.set_has_frame(false);
        button.set_halign(gtk::Align::End);
        row.append(&button);
    }
    row
}

/// The row of an item: its name, what follows, and the keys that edit and
/// delete it, each the popover's action with the item as its target. A
/// list of names holds nothing but [`NameItem`]s; an object of another
/// type gets an empty row rather than a panic.
#[must_use]
pub fn row_of(item: &glib::Object, editable: bool, deletable: bool) -> gtk::Widget {
    let Some(item) = item.downcast_ref::<NameItem>() else {
        return gtk::Box::default().upcast();
    };
    let name = item.name();
    let edit = editable.then(|| {
        action_button(
            "document-edit-symbolic",
            messages::EDIT,
            "popover.edit",
            &item.definition(),
        )
    });
    let delete = deletable.then(|| {
        action_button(
            "user-trash-symbolic",
            messages::DELETE,
            "popover.delete",
            &name,
        )
    });
    item_row(&name, &item.details(), edit, delete).upcast()
}

/// A flat button of an icon that runs an action on a target, named and
/// explained by `message`.
fn action_button(icon: &str, message: Message, action: &str, target: &str) -> gtk::Button {
    let button = icon_button(icon, message);
    button.set_action_name(Some(action));
    button.set_action_target_value(Some(&target.to_variant()));
    button
}

/// A flat button of an icon, named and explained by `message`.
#[must_use]
pub(crate) fn icon_button(icon: &str, message: Message) -> gtk::Button {
    let button = gtk::Button::from_icon_name(icon);
    let text = translated(message);
    button.set_tooltip_text(Some(&text));
    button.update_property(&[gtk::accessible::Property::Label(&text)]);
    button
}

/// A row that opens a kind's list: the kind's name and an arrow. Its list
/// starts with a row that goes back.
#[must_use]
pub(crate) fn category_row(name: &str) -> (gtk::Box, gtk::ListBox) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    row.append(&gtk::Label::new(Some(name)));
    let forward = gtk::Image::from_icon_name("go-next-symbolic");
    forward.set_halign(gtk::Align::End);
    forward.set_hexpand(true);
    forward.add_css_class("forward-arrow");
    row.append(&forward);
    let list = gtk::ListBox::new();
    list.set_selection_mode(gtk::SelectionMode::None);
    let back = gtk::CenterBox::new();
    back.add_css_class("back-button");
    back.set_center_widget(Some(&gtk::Label::new(Some(name))));
    let arrow = gtk::Image::from_icon_name("go-previous-symbolic");
    arrow.add_css_class("back-arrow");
    back.set_start_widget(Some(&arrow));
    list.append(&back);
    (row, list)
}

/// Closes a popover and gives the display of the tab it is in the focus
/// back.
pub(crate) fn close(popover: &gtk::Popover) {
    popover.popdown();
    popover
        .ancestor(crate::sheet::Sheet::static_type())
        .and_downcast::<crate::sheet::Sheet>()
        .iter()
        .for_each(crate::sheet::Sheet::focus_display);
}
