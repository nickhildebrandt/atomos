// SPDX-License-Identifier: Apache-2.0

//! The keyboard shortcuts dialog. GTK 4.18 deprecated `GtkShortcutsWindow`
//! and `GtkShortcutLabel`, and `AdwShortcutsDialog` arrives with libadwaita
//! 1.8, which Debian 13 does not have; so the kit draws the dialog itself,
//! of libadwaita 1.7's own widgets -- a dialog, a page, a group per section,
//! a row per shortcut -- in the shape of `AdwShortcutsDialog`'s API (a
//! section of items, each with a title and an action or keys), so that the
//! move to 1.8 swaps one for the other. An item that names an action shows
//! the keys the application gives it now, never a copy that can drift.
//!
//! An app's keys are one table of [`Shortcut`]s (the desktop's rulebook,
//! R7.3): the accelerators are [`set`] from it, and the dialog's
//! [`sections`] are made of it, so that neither can name a key the other
//! does not.

use adw::prelude::*;
use atomos_gettext::Message;

use crate::label::Label;
use crate::translation;

/// One row of an app's key table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    /// The detailed action the keys activate, where an action carries them:
    /// `win.undo`, `win.mode::basic`. None for a key the display or a
    /// widget handles itself (`Escape`), which the dialog shows written out.
    pub action: Option<&'static str>,
    /// The keys, in GTK's accelerator syntax, each shown by the dialog --
    /// for a key without an action as they are written here.
    pub keys: &'static [&'static str],
    /// The section of the shortcuts dialog, a message of the app's domain.
    pub section: Message,
    /// What the dialog says the keys do, a message of the app's domain: the
    /// shortcut's name, a command's label.
    pub title: Label,
}

/// Sets the keys of every row of `table` that names an action on
/// `application`.
pub fn set(application: &impl IsA<gtk::Application>, table: &[Shortcut]) {
    for row in table {
        if let Some(action) = row.action {
            application.set_accels_for_action(action, row.keys);
        }
    }
}

/// The shortcuts dialog's sections of `table`, in the user's language from
/// `domain`: a section for each run of rows of one section, an item for
/// each row. A row names its action, or else its keys.
#[must_use]
pub fn sections(domain: &str, table: &[Shortcut]) -> Vec<Section> {
    let mut sections: Vec<(Message, Section)> = Vec::new();
    for row in table {
        let keys = match row.action {
            Some(action) => Keys::Action(action.to_owned()),
            None => Keys::Written(row.keys.iter().map(|&key| key.to_owned()).collect()),
        };
        let item = Item {
            title: translation::message(domain, &row.title.message()),
            keys,
        };
        match sections.last_mut() {
            Some((section, current)) if *section == row.section => current.items.push(item),
            _ => sections.push((
                row.section,
                Section {
                    title: translation::message(domain, &row.section),
                    items: vec![item],
                },
            )),
        }
    }
    sections.into_iter().map(|(_, section)| section).collect()
}

/// The keys of a shortcut: the action whose keys the application has, or
/// keys written out where no action carries them (a key the display's
/// controller handles itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keys {
    /// The detailed name of an action: `app.quit`, `win.undo`.
    Action(String),
    /// Keys in GTK's accelerator syntax: `<Control>z`.
    Written(Vec<String>),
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
        Keys::Written(keys) => keys.clone(),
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
