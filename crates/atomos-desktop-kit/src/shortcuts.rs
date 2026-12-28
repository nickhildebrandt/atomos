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
//! R7.3) after the kit's [`common`] rows, the keys every app has, each key
//! in the desktop vocabulary's type (`atomos_desktop_vocabulary::key`), a
//! common act's row named and keyed as the vocabulary's act is: the
//! accelerators are [`set`] from it, and the dialog's [`sections`] are made
//! of it ([`table`]), so that neither can name a key the other does not,
//! and no app words a common row its own way. A row's [`Scope`] says who
//! binds its keys: the application, a widget's class -- whose binding the
//! app makes from the same table --, or the display and GTK themselves.

use adw::prelude::*;
use atomos_desktop_vocabulary::key::Key;
use atomos_gettext::Message;

use crate::label::Label;
use crate::program::{CLOSE_WINDOW, Program};
use crate::{commands, translation};

/// Who binds a row's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The application, as accelerators of the row's action, which act
    /// wherever the focus is in the window: the kit [`set`]s them, and the
    /// dialog shows the keys the application has.
    Application,
    /// A widget's class, named here (`page`, `view`), whose binding
    /// activates the row's action only while the focus is inside it: the
    /// kit sets no accelerator, and the dialog shows the keys as written.
    Widget(&'static str),
    /// The display, GTK or a widget itself, with no action of the app's
    /// (`Escape`, `F10`): the dialog shows the keys as written.
    Built,
}

/// One row of an app's key table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    /// The detailed action the keys activate, where an action carries them:
    /// `win.undo`, `win.mode::basic`. None for a key the display or a
    /// widget handles itself (`Escape`), which the dialog shows written out.
    pub action: Option<&'static str>,
    /// The keys, each shown by the dialog -- for a row the application
    /// does not bind as they are written here.
    pub keys: &'static [Key],
    /// Who binds the keys.
    pub scope: Scope,
    /// The section of the shortcuts dialog, a message of the app's domain.
    pub section: Message,
    /// What the dialog says the keys do, a message of the app's domain: the
    /// shortcut's name, a command's label.
    pub title: Label,
}

impl Shortcut {
    /// The row of `action`, which `keys` activate wherever the focus is in
    /// the window: an accelerator of the application ([`Scope::Application`]).
    #[must_use]
    pub const fn action(
        section: Message,
        title: Label,
        action: &'static str,
        keys: &'static [Key],
    ) -> Self {
        Self {
            action: Some(action),
            keys,
            scope: Scope::Application,
            section,
            title,
        }
    }

    /// The row of `action`, which `keys` activate while the focus is inside
    /// a widget of the class `widget`, whose class binds them
    /// ([`Scope::Widget`]): the editor's own keys before the application's.
    #[must_use]
    pub const fn bound(
        section: Message,
        title: Label,
        widget: &'static str,
        action: &'static str,
        keys: &'static [Key],
    ) -> Self {
        Self {
            action: Some(action),
            keys,
            scope: Scope::Widget(widget),
            section,
            title,
        }
    }

    /// The row of `keys` that no action carries: a key the display, the
    /// window or a widget handles itself where it has the focus (`Escape`,
    /// `F10`), which the dialog shows as it is written ([`Scope::Built`]).
    #[must_use]
    pub const fn focused(section: Message, title: Label, keys: &'static [Key]) -> Self {
        Self {
            action: None,
            keys,
            scope: Scope::Built,
            section,
            title,
        }
    }

    /// The action whose accelerators the application holds for this row:
    /// its action where the application binds its keys, else none.
    #[must_use]
    pub const fn accelerated(&self) -> Option<&'static str> {
        match self.scope {
            Scope::Application => self.action,
            Scope::Widget(_) | Scope::Built => None,
        }
    }
}

/// The key of `app.shortcuts`, in every app (the GNOME HIG, "Keyboard").
const SHORTCUTS_KEYS: &[Key] = &[Key::named("question").control()];

/// The key of `app.preferences`, where the app has preferences.
const PREFERENCES_KEYS: &[Key] = &[Key::named("comma").control()];

/// The key that opens the primary menu, GTK's own.
const MAIN_MENU_KEYS: &[Key] = &[Key::named("F10")];

/// The key of the command search, in every app of either keyboard
/// ([`commands::KEY`]).
const COMMANDS_KEYS: &[Key] = &[commands::KEY];

/// The rows every app of `program`'s kind has, in the kit's words, in its
/// section [`translation::SECTION_GENERAL`]: show the shortcuts, search the
/// commands, open the manual, open the primary menu, show the preferences
/// where the app has any, close the window or the tab, and quit -- each
/// with the keys its [`crate::program::Keyboard`] writes (the GNOME HIG,
/// "Keyboard"; the desktop's rulebook, R7.1, R7.5 and R23.9).
#[must_use]
pub fn common(program: &Program) -> Vec<Shortcut> {
    let general = translation::SECTION_GENERAL;
    let (quit, close, help) = program.keyboard.keys();
    let closing = if program.close == CLOSE_WINDOW {
        translation::SHORTCUT_CLOSE_WINDOW
    } else {
        translation::SHORTCUT_CLOSE_TAB
    };
    let mut rows = vec![
        Shortcut::action(
            general,
            translation::SHORTCUT_SHORTCUTS,
            "app.shortcuts",
            SHORTCUTS_KEYS,
        ),
        Shortcut::action(
            general,
            translation::COMMANDS,
            commands::ACTION,
            COMMANDS_KEYS,
        ),
        Shortcut::action(general, translation::SHORTCUT_HELP, "app.help", help),
        Shortcut::focused(general, translation::SHORTCUT_MAIN_MENU, MAIN_MENU_KEYS),
    ];
    if program.preferences.is_some() {
        rows.push(Shortcut::action(
            general,
            translation::SHORTCUT_PREFERENCES,
            "app.preferences",
            PREFERENCES_KEYS,
        ));
    }
    rows.push(Shortcut::action(general, closing, program.close, close));
    rows.push(Shortcut::action(
        general,
        translation::SHORTCUT_QUIT,
        "app.quit",
        quit,
    ));
    rows
}

/// `program`'s whole table, as the shortcuts dialog lists it: the
/// [`common`] rows, and then its own ([`Program::keys`]).
#[must_use]
pub fn table(program: &Program) -> Vec<Shortcut> {
    let mut rows = common(program);
    rows.extend_from_slice(program.keys);
    rows
}

/// Sets the keys of every row of `table` the application binds
/// ([`Scope::Application`]) as its action's accelerators on `application`.
pub fn set(application: &impl IsA<gtk::Application>, table: &[Shortcut]) {
    for row in table {
        if let Some(action) = row.accelerated() {
            let keys = accelerators(row.keys);
            let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
            application.set_accels_for_action(action, &keys);
        }
    }
}

/// `keys` in GTK's accelerator syntax, as GTK writes them back
/// (`<Shift><Control>s`).
#[must_use]
pub fn accelerators(keys: &[Key]) -> Vec<String> {
    keys.iter().map(ToString::to_string).collect()
}

/// The shortcuts dialog's sections of `table`, in the user's language from
/// `domain`: a section for each run of rows of one section, an item for
/// each row. A row the application binds names its action, whose keys the
/// application has; any other its keys, as they are written.
#[must_use]
pub fn sections(domain: &str, table: &[Shortcut]) -> Vec<Section> {
    let mut sections: Vec<(Message, Section)> = Vec::new();
    for row in table {
        let keys = match row.accelerated() {
            Some(action) => Keys::Action(action.to_owned()),
            None => Keys::Written(accelerators(row.keys)),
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
    match &item.keys {
        Keys::Action(action) => labels_of(action, application),
        Keys::Written(keys) => read(keys),
    }
}

/// What a person reads for the keys `application` has for `action`, a
/// detailed action (`win.view::basic`), as [`labels`] reads them.
#[must_use]
pub fn labels_of(action: &str, application: &gtk::Application) -> Vec<String> {
    let written: Vec<String> = application
        .accels_for_action(action)
        .iter()
        .map(ToString::to_string)
        .collect();
    read(&written)
}

/// The labels of `written`, keys in GTK's accelerator syntax, each that can
/// be read.
fn read(written: &[String]) -> Vec<String> {
    written
        .iter()
        .filter_map(|keys| gtk::accelerator_parse(keys.as_str()))
        .map(|(key, modifiers)| gtk::accelerator_get_label(key, modifiers).to_string())
        // GTK parses what it cannot read as no key, whose label is empty.
        .filter(|label| !label.is_empty())
        .collect()
}

/// How wide the dialog is drawn, in pixels.
pub const WIDTH: i32 = 480;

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
        // A group's title is markup: written as it is, a heading's `&`
        // ("Windows & Tabs") would be read as an entity and lost.
        let group = adw::PreferencesGroup::builder()
            .title(gtk::glib::markup_escape_text(&section.title))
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
        .content_width(WIDTH)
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
    let row = adw::ActionRow::builder()
        .title(&item.title)
        .use_markup(false)
        .build();
    row.add_suffix(&caps(&labels));
    Some(row)
}

/// A key cap for each of `labels`, side by side: how a row of the shortcuts
/// dialog, and of the command search, shows its keys.
#[must_use]
pub fn caps(labels: &[String]) -> gtk::Box {
    let keys = gtk::Box::builder()
        .spacing(6)
        .valign(gtk::Align::Center)
        .build();
    for label in labels {
        keys.append(
            &gtk::Label::builder()
                .label(label)
                .css_classes(["keycap"])
                .build(),
        );
    }
    keys
}
