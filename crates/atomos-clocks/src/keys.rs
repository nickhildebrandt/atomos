// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/application.vala`, `src/window.vala`,
//! `data/ui/shortcuts-dialog.ui`; ported to Rust as one table in the kit's type, Escape listed
//! under the face that does it.
//!
//! The Clocks' keys: one table of what each does, the keys it takes, and
//! the section and title the shortcuts dialog shows it under (GNOME Clocks'
//! accelerators in `src/application.vala` and `src/window.vala`, and
//! `data/ui/shortcuts-dialog.ui`), in the kit's type. The kit sets the
//! application's accelerators from it and builds the shortcuts dialog from
//! it, so that neither can name a key the other does not (the rulebook,
//! R7.3), after the kit's common rows -- the shortcuts, the manual, the
//! main menu, closing and quitting -- which it does not restate
//! (`shortcuts::common`, R23.9); its general rows join the kit's section.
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
//! kit's `app.help`, where upstream had `win.help`.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::translation::SECTION_GENERAL;

use crate::messages;

/// The Clocks' own keys, in the order of the shortcuts dialog, after the
/// kit's common rows.
pub const TABLE: [Shortcut; 15] = [
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_NEXT,
        "win.navigate-forward",
        &["<Control><Alt>Page_Down"],
    ),
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_PREVIOUS,
        "win.navigate-backward",
        &["<Control><Alt>Page_Up"],
    ),
    Shortcut::focused(SECTION_GENERAL, messages::SHORTCUT_WORLD, &["<Alt>1"]),
    Shortcut::focused(SECTION_GENERAL, messages::SHORTCUT_ALARMS, &["<Alt>2"]),
    Shortcut::focused(SECTION_GENERAL, messages::SHORTCUT_STOPWATCH, &["<Alt>3"]),
    Shortcut::focused(SECTION_GENERAL, messages::SHORTCUT_TIMER, &["<Alt>4"]),
    Shortcut::focused(
        SECTION_GENERAL,
        messages::SHORTCUT_SELECT_ALL,
        &[SELECT_ALL],
    ),
    Shortcut::focused(
        SECTION_GENERAL,
        messages::SHORTCUT_DELETE_SELECTED,
        &[DELETE_SELECTED],
    ),
    Shortcut::action(
        messages::SECTION_WORLD,
        messages::SHORTCUT_ADD_CLOCK,
        "win.new",
        &["<Control>n"],
    ),
    Shortcut::action(
        messages::SECTION_ALARM,
        messages::SHORTCUT_ADD_ALARM,
        "win.new",
        &["<Control>n"],
    ),
    Shortcut::action(
        messages::SECTION_STOPWATCH,
        messages::SHORTCUT_NEW_STOPWATCH,
        "win.new",
        &["<Control>n"],
    ),
    Shortcut::focused(
        messages::SECTION_STOPWATCH,
        messages::SHORTCUT_TIMER_ESCAPE,
        &["Escape"],
    ),
    Shortcut::focused(
        messages::SECTION_STOPWATCH,
        messages::SHORTCUT_STOPWATCH_ESCAPE,
        &["Escape"],
    ),
    Shortcut::focused(
        messages::SECTION_TIMER,
        messages::SHORTCUT_TIMER_ESCAPE,
        &["Escape"],
    ),
    Shortcut::action(
        messages::SECTION_TIMER,
        messages::SHORTCUT_NEW_TIMER,
        "win.new",
        &["<Control>n"],
    ),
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
