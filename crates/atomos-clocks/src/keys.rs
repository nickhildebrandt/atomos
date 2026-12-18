// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks' keys: one table of what each does, the keys it takes, and
//! the section and title the shortcuts dialog shows it under (GNOME Clocks
//! 51.0's accelerators in `src/application.vala` and `src/window.vala`, and
//! `data/ui/shortcuts-dialog.ui`). The application's accelerators are set
//! from it, and the shortcuts dialog is built from it, so that neither can
//! name a key the other does not (the rulebook, R7.3).
//!
//! A key an action carries names the action, and the dialog shows the keys
//! the application has for it at the time. A key the window handles itself
//! (`Escape`, `F10`, `Alt+1` to `Alt+4`, which are the window's binding
//! actions) is written out.
//!
//! Upstream's dialog listed Escape as "Pause All" under the stopwatch and as
//! "Reset" under the timers, the opposite of what the faces do (F27); each
//! title is under the face that does it.

use atomos_clocks_model::text::Message;
use atomos_desktop_kit::shortcuts::{Item, Keys, Section};

use crate::messages::{self, translated};

/// One key of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    /// The detailed action the keys activate, where the application's
    /// accelerators carry them: `win.new`, `app.quit`.
    pub action: Option<&'static str>,
    /// The keys, in GTK's accelerator syntax; the first is the one the
    /// dialog shows for a key without an action.
    pub keys: &'static [&'static str],
    /// The section of the shortcuts dialog.
    pub section: Message,
    /// What the dialog says it does.
    pub title: Message,
}

/// Every key of the Clocks, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 15] = [
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_HELP,
        action: Some("win.help"),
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
        title: messages::SHORTCUT_SHORTCUTS,
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_QUIT,
        action: Some("app.quit"),
        keys: &["<Control>q"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_NEXT,
        action: Some("win.navigate-forward"),
        keys: &["<Control><Alt>Page_Down"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_PREVIOUS,
        action: Some("win.navigate-backward"),
        keys: &["<Control><Alt>Page_Up"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_WORLD,
        action: None,
        keys: &["<Alt>1"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_ALARMS,
        action: None,
        keys: &["<Alt>2"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_STOPWATCH,
        action: None,
        keys: &["<Alt>3"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_TIMER,
        action: None,
        keys: &["<Alt>4"],
    },
    Shortcut {
        section: messages::SECTION_WORLD,
        title: messages::SHORTCUT_ADD_CLOCK,
        action: Some("win.new"),
        keys: &["<Control>n"],
    },
    Shortcut {
        section: messages::SECTION_ALARM,
        title: messages::SHORTCUT_ADD_ALARM,
        action: Some("win.new"),
        keys: &["<Control>n"],
    },
    Shortcut {
        section: messages::SECTION_STOPWATCH,
        title: messages::SHORTCUT_STOPWATCH_ESCAPE,
        action: None,
        keys: &["Escape"],
    },
    Shortcut {
        section: messages::SECTION_TIMER,
        title: messages::SHORTCUT_TIMER_ESCAPE,
        action: None,
        keys: &["Escape"],
    },
    Shortcut {
        section: messages::SECTION_TIMER,
        title: messages::SHORTCUT_NEW_TIMER,
        action: Some("win.new"),
        keys: &["<Control>n"],
    },
];

/// The keys the window binds to its faces, `Alt+1` to `Alt+4`, as upstream
/// added them in its class (`add_binding_action`), each with the face's
/// name.
pub const FACES: [(&str, &str); 4] = [
    ("<Alt>1", "world"),
    ("<Alt>2", "alarm"),
    ("<Alt>3", "stopwatch"),
    ("<Alt>4", "timer"),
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
/// each run of rows of one section, an item for each row.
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
