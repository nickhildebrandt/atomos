// SPDX-License-Identifier: Apache-2.0

//! The keyboard shortcuts dialog. GTK 4.18 deprecated `GtkShortcutsWindow`
//! and `GtkShortcutLabel`, and `AdwShortcutsDialog` arrives with libadwaita
//! 1.8, which Debian 13 does not have; so the kit draws the dialog itself,
//! of libadwaita 1.7's own widgets -- a dialog, a page, a group per section,
//! a row per shortcut -- in the shape of `AdwShortcutsDialog`'s API (a
//! section of items, each with a title and an action or keys), so that the
//! move to 1.8 swaps one for the other. An item that names an action shows
//! the keys the application gives it now, never a copy that can drift.

use adw::prelude::*;

/// The keys of a shortcut: the action whose keys the application has, or
/// keys written out where no action carries them (a key the display's
/// controller handles itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keys {
    /// The detailed name of an action: `app.quit`, `win.undo`.
    Action(String),
    /// Keys in GTK's accelerator syntax: `<Control>z`.
    Written(String),
}

/// One shortcut: what it does, translated, and its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// What it does, in the user's language.
    pub title: String,
    /// Its keys.
    pub keys: Keys,
}

/// A group of shortcuts under a heading, in the user's language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The heading.
    pub title: String,
    /// The shortcuts.
    pub items: Vec<Item>,
}

/// What a person reads for the keys of `item` -- `Ctrl+Z`, in the words
/// GTK uses for each key in the user's language -- each of several keys
/// apart; nothing where an action has no keys or a key cannot be read.
#[must_use]
pub fn labels(item: &Item, application: &gtk::Application) -> Vec<String> {
    let written = match &item.keys {
        Keys::Action(action) => application
            .accels_for_action(action)
            .iter()
            .map(ToString::to_string)
            .collect(),
        Keys::Written(keys) => vec![keys.clone()],
    };
    written
        .iter()
        .filter_map(|keys| gtk::accelerator_parse(keys.as_str()))
        .map(|(key, modifiers)| gtk::accelerator_get_label(key, modifiers).to_string())
        // GTK parses what it cannot read as no key, whose label is empty.
        .filter(|label| !label.is_empty())
        .collect()
}

/// The dialog of `sections`, titled `title`, for `application`'s keys. An
/// item without keys is left out rather than shown with none, and so is a
/// section left with no item.
#[must_use]
pub fn dialog(
    title: &str,
    sections: &[Section],
    application: &impl IsA<gtk::Application>,
) -> adw::Dialog {
    let page = adw::PreferencesPage::new();
    for section in sections {
        let rows: Vec<adw::ActionRow> = section
            .items
            .iter()
            .filter_map(|item| row(item, application.upcast_ref()))
            .collect();
        // A section none of whose items has keys is left out whole.
        if rows.is_empty() {
            continue;
        }
        let group = adw::PreferencesGroup::builder()
            .title(&section.title)
            .build();
        for row in &rows {
            group.add(row);
        }
        page.add(&group);
    }
    let header = adw::HeaderBar::new();
    let view = adw::ToolbarView::builder().content(&page).build();
    view.add_top_bar(&header);
    adw::Dialog::builder()
        .title(title)
        .content_width(480)
        .content_height(560)
        .child(&view)
        .build()
}

/// The row of `item`: its title and a key cap for each of its keys;
/// nothing where it has no keys.
fn row(item: &Item, application: &gtk::Application) -> Option<adw::ActionRow> {
    let labels = labels(item, application);
    if labels.is_empty() {
        return None;
    }
    let row = adw::ActionRow::builder().title(&item.title).build();
    let keys = gtk::Box::builder()
        .spacing(6)
        .valign(gtk::Align::Center)
        .build();
    for label in &labels {
        keys.append(
            &gtk::Label::builder()
                .label(label)
                .css_classes(["keycap"])
                .build(),
        );
    }
    row.add_suffix(&keys);
    Some(row)
}
