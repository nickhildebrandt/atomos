// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks' keys: one table of what each does, the keys it takes, and
//! the section and title the shortcuts dialog shows it under (GNOME Clocks
//! 51.0's accelerators in `src/application.vala` and `src/window.vala`, and
//! `data/ui/shortcuts-dialog.ui`), in the kit's type. The kit sets the
//! application's accelerators from it and builds the shortcuts dialog from
//! it, so that neither can name a key the other does not (the rulebook,
//! R7.3); it lists every common key the kit gives, with the kit's key, so
//! that the dialog shows them (R23.9).
//!
//! A key an action carries names the action, and the dialog shows the keys
//! the application has for it at the time. A key the window handles itself
//! (`Escape`, `F10`, `Alt+1` to `Alt+4`, `Ctrl+A` and `Delete`) is written
//! out. `Ctrl+A` and `Delete` are not the application's accelerators: the
//! window takes them before its widgets, so that a focused list's own
//! `Ctrl+A` does not, and passes them by where an entry has the focus
//! (decision 0267's selection).
//!
//! Upstream's dialog listed Escape as "Pause All" under the stopwatch and as
//! "Reset" under the timers, the opposite of what the faces do (F27); each
//! title is under the face that does it. With several stopwatches, Escape
//! pauses them all on their list and resets the one of a stopwatch's page,
//! so the stopwatch's section lists both. F1 opens the manual through the
//! kit's `app.help`, where upstream had `win.help`, and Ctrl+W, which
//! upstream's dialog did not list, closes the window.

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// Every key of the Clocks, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 21] = [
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
        title: messages::SHORTCUT_SHORTCUTS,
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: atomos_desktop_kit::translation::COMMANDS,
        action: Some("app.commands"),
        keys: &[atomos_desktop_kit::commands::KEY],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLOSE,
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
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_SELECT_ALL,
        action: None,
        keys: &[SELECT_ALL],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_DELETE_SELECTED,
        action: None,
        keys: &[DELETE_SELECTED],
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
        title: messages::SHORTCUT_NEW_STOPWATCH,
        action: Some("win.new"),
        keys: &["<Control>n"],
    },
    Shortcut {
        section: messages::SECTION_STOPWATCH,
        title: messages::SHORTCUT_TIMER_ESCAPE,
        action: None,
        keys: &["Escape"],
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

/// The key that selects every item of the face shown (decision 0267),
/// which the window takes before its widgets (`Window::selection_key`).
pub const SELECT_ALL: &str = "<Control>a";

/// The key that deletes the items selected.
pub const DELETE_SELECTED: &str = "Delete";
