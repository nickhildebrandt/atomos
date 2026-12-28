// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks' keys: one table of what each does, the keys it takes, and
//! the section and title the shortcuts dialog shows it under (GNOME Clocks
//! 51.0's accelerators in `src/application.vala` and `src/window.vala`, and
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
//! pauses them all on their list and the one of a stopwatch's page, so the
//! stopwatch's section lists both; it never resets one, where upstream's
//! page did -- Escape leaves or cancels, and never destroys (R23.9) -- and
//! Reset offers Undo in a toast. F1 opens the manual through the
//! kit's `app.help`, where upstream had `win.help`.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::translation::SECTION_GENERAL;
use atomos_desktop_vocabulary::acts;
use atomos_desktop_vocabulary::key::Key;

use crate::messages;

/// The Clocks' own keys, in the order of the shortcuts dialog, after the
/// kit's common rows.
pub const TABLE: [Shortcut; 11] = [
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_NEXT,
        "win.navigate-forward",
        &[Key::named("Page_Down").control().alt()],
    ),
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_PREVIOUS,
        "win.navigate-backward",
        &[Key::named("Page_Up").control().alt()],
    ),
    Shortcut::focused(
        SECTION_GENERAL,
        messages::SHORTCUT_WORLD,
        &[Key::named("1").alt()],
    ),
    Shortcut::focused(
        SECTION_GENERAL,
        messages::SHORTCUT_ALARMS,
        &[Key::named("2").alt()],
    ),
    Shortcut::focused(
        SECTION_GENERAL,
        messages::SHORTCUT_STOPWATCH,
        &[Key::named("3").alt()],
    ),
    Shortcut::focused(
        SECTION_GENERAL,
        messages::SHORTCUT_TIMER,
        &[Key::named("4").alt()],
    ),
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
    Shortcut::focused(
        messages::SECTION_STOPWATCH,
        messages::SHORTCUT_TIMER_ESCAPE,
        &[Key::named("Escape")],
    ),
    Shortcut::focused(
        messages::SECTION_STOPWATCH,
        messages::SHORTCUT_STOPWATCH_ESCAPE,
        &[Key::named("Escape")],
    ),
    Shortcut::focused(
        messages::SECTION_TIMER,
        messages::SHORTCUT_TIMER_ESCAPE,
        &[Key::named("Escape")],
    ),
];

/// The keys the window binds to its faces, `Alt+1` to `Alt+4`, as upstream
/// added them in its class (`add_binding_action`), each with the face's
/// name.
pub const FACES: [(Key, &str); 4] = [
    (Key::named("1").alt(), "world"),
    (Key::named("2").alt(), "alarm"),
    (Key::named("3").alt(), "stopwatch"),
    (Key::named("4").alt(), "timer"),
];

/// The key that selects every item of the face shown (decision 0267),
/// which the window takes before its widgets (`Window::selection_key`).
pub const SELECT_ALL: Key = acts::SELECT_ALL.keys[0];

/// The key that deletes the items selected.
pub const DELETE_SELECTED: Key = Key::named("Delete");
