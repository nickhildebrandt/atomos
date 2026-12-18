// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's keys: one table of what each does, the keys it takes,
//! and the section and title the shortcuts dialog shows it under
//! (GNOME Calculator 51.1's `src/gnome-calculator.vala` accelerators and
//! `src/ui/math-shortcuts.blp`). The application's accelerators are set
//! from it, and the shortcuts dialog is built from it, so that neither can
//! name a key the other does not (the rulebook, R7.3).
//!
//! A key an action carries names the action, and the dialog shows the keys
//! the application has for it at the time. A key the display or the window
//! handles itself (`Escape`, `Ctrl+[`) is written out.

use atomos_calculator_model::text::Message;
use atomos_desktop_kit::shortcuts::{Item, Keys, Section};

use crate::messages::{self, translated};

/// One key of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    /// The detailed action the keys activate, where an action carries them:
    /// `win.undo`, `win.mode::basic`.
    pub action: Option<&'static str>,
    /// The keys, in GTK's accelerator syntax; the first is the one the
    /// dialog shows for a key without an action.
    pub keys: &'static [&'static str],
    /// The section of the shortcuts dialog.
    pub section: Message,
    /// What the dialog says it does.
    pub title: Message,
}

/// Every key of the Calculator, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 40] = [
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_NEW_WINDOW,
        action: Some("app.new-window"),
        keys: &["<Control>n"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLOSE_WINDOW,
        action: Some("window.close"),
        keys: &["<Control>w"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_QUIT,
        action: Some("app.quit"),
        keys: &["<Control>q"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_HELP,
        action: Some("app.help"),
        keys: &["F1"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_MENU,
        action: None,
        keys: &["F10"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_PREFERENCES,
        action: Some("win.preferences"),
        keys: &["<Control>comma"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_SHORTCUTS,
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLEAR_HISTORY,
        action: Some("win.clear"),
        keys: &["<Control>Escape"],
    },
    Shortcut {
        section: messages::SECTION_MODES,
        title: messages::SHORTCUT_BASIC,
        action: Some("win.mode::basic"),
        keys: &["<Control><Alt>b"],
    },
    Shortcut {
        section: messages::SECTION_MODES,
        title: messages::SHORTCUT_ADVANCED,
        action: Some("win.mode::advanced"),
        keys: &["<Control><Alt>a"],
    },
    Shortcut {
        section: messages::SECTION_MODES,
        title: messages::SHORTCUT_FINANCIAL,
        action: Some("win.mode::financial"),
        keys: &["<Control><Alt>f"],
    },
    Shortcut {
        section: messages::SECTION_MODES,
        title: messages::SHORTCUT_PROGRAMMING,
        action: Some("win.mode::programming"),
        keys: &["<Control><Alt>p"],
    },
    Shortcut {
        section: messages::SECTION_MODES,
        title: messages::SHORTCUT_KEYBOARD,
        action: Some("win.mode::keyboard"),
        keys: &["<Control><Alt>k", "<Control><Alt>t"],
    },
    Shortcut {
        section: messages::SECTION_MODES,
        title: messages::SHORTCUT_CONVERSION,
        action: Some("win.mode::conversion"),
        keys: &["<Control><Alt>c"],
    },
    Shortcut {
        section: messages::SECTION_PROGRAMMING,
        title: messages::SHORTCUT_BINARY,
        action: None,
        keys: &["<Control>b"],
    },
    Shortcut {
        section: messages::SECTION_PROGRAMMING,
        title: messages::SHORTCUT_OCTAL,
        action: None,
        keys: &["<Control>o"],
    },
    Shortcut {
        section: messages::SECTION_PROGRAMMING,
        title: messages::SHORTCUT_DECIMAL,
        action: None,
        keys: &["<Control>d"],
    },
    Shortcut {
        section: messages::SECTION_PROGRAMMING,
        title: messages::SHORTCUT_HEXADECIMAL,
        action: None,
        keys: &["<Control>h"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_MULTIPLY,
        action: None,
        keys: &["asterisk"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_DIVIDE,
        action: None,
        keys: &["slash"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_SQUARE,
        action: None,
        keys: &["<Control>2"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_SQUARE_ROOT,
        action: None,
        keys: &["<Control>r"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_INVERSE,
        action: None,
        keys: &["<Control>i"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_PI,
        action: None,
        keys: &["<Control>p"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_TAU,
        action: None,
        keys: &["<Control>t"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_DEGREE,
        action: None,
        keys: &["<Control>apostrophe"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_FLOOR,
        action: None,
        keys: &["<Alt>bracketleft"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_CEILING,
        action: None,
        keys: &["<Control>bracketleft"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_SCIENTIFIC,
        action: None,
        keys: &["<Control>e"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_SUBSCRIPT,
        action: None,
        keys: &["<Alt>0"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_SUPERSCRIPT,
        action: None,
        keys: &["<Control>0"],
    },
    Shortcut {
        section: messages::SECTION_ENTRY,
        title: messages::SHORTCUT_SUPERSCRIPT_MINUS,
        action: None,
        keys: &["<Control>minus"],
    },
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_COPY,
        action: Some("win.copy"),
        keys: &["<Control>c", "Copy"],
    },
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_PASTE,
        action: Some("win.paste"),
        keys: &["<Control>v", "Paste"],
    },
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_UNDO,
        action: Some("win.undo"),
        keys: &["<Control>z", "Undo"],
    },
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_REDO,
        action: Some("win.redo"),
        keys: &["<Shift><Control>z", "Redo"],
    },
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_PREVIOUS,
        action: None,
        keys: &["<Alt>Left"],
    },
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_NEXT,
        action: None,
        keys: &["<Alt>Right"],
    },
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_CLEAR,
        action: None,
        keys: &["Escape"],
    },
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_FACTORISE,
        action: None,
        keys: &["<Control>f"],
    },
];

/// Sets the keys of every action of the table on `application`.
pub fn set(application: &impl gtk::prelude::GtkApplicationExt) {
    for row in TABLE {
        if let Some(action) = row.action {
            application.set_accels_for_action(action, row.keys);
        }
    }
}

/// The shortcuts dialog's sections, in the user's language: a section for
/// each run of rows of one section, an item for each row that has keys.
#[must_use]
pub fn sections() -> Vec<Section> {
    let mut sections: Vec<(Message, Section)> = Vec::new();
    for row in TABLE {
        // A row names its action, or else its first key: every row has a
        // key (its test holds every row to one).
        let keys = match row.action {
            Some(action) => Keys::Action(action.to_owned()),
            None => Keys::Written(row.keys.first().copied().unwrap_or_default().to_owned()),
        };
        let item = Item {
            title: translated(row.title),
            keys,
        };
        match sections.last_mut() {
            Some((section, current)) if *section == row.section => current.items.push(item),
            _ => sections.push((
                row.section,
                Section {
                    title: translated(row.section),
                    items: vec![item],
                },
            )),
        }
    }
    sections.into_iter().map(|(_, section)| section).collect()
}
