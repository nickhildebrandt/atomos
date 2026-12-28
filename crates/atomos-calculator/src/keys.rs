// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's keys: one table of what each does, the keys it takes,
//! and the section and title the shortcuts dialog shows it under
//! (GNOME Calculator 51.1's `src/gnome-calculator.vala` accelerators and
//! `src/ui/math-shortcuts.blp`). The kit sets the application's
//! accelerators from it and builds the shortcuts dialog from it, so that
//! neither can name a key the other does not (the rulebook, R7.3). The
//! kit's common rows -- the shortcuts, the manual, the main menu, the
//! preferences, closing the tab and quitting -- come before it, and it does
//! not restate them (`shortcuts::common`); its own general keys join their
//! section.
//!
//! A key an action carries names the action, and the dialog shows the keys
//! the application has for it at the time. A key the display, the window
//! or the tabs handle themselves (`Escape`, `Ctrl+[`, `Ctrl+Page Down`) is
//! written out.
//!
//! The tabs keep libadwaita's keys but `Alt+1` to `Alt+0`, which write
//! subscript digits here, as upstream (`Alt+0` below), and `Ctrl+Home` and
//! `Ctrl+End` with their `Shift` forms, the display's way to its start and
//! end: a departure from the rulebook's R23.3, whose keys are libadwaita's
//! own. `Ctrl+T` opens a tab (R23.9), and so no longer writes tau, which
//! the Scientific view's list of constants and the word `tau` still do.
//! `Shift+Ctrl+F` switches a result between its decimal and its fractions
//! (Q-601), which upstream had none of: F for the fraction, shifted since
//! `Ctrl+F` factorises as upstream's does, and a key no text view binds.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::translation;
use atomos_desktop_vocabulary::acts;
use atomos_desktop_vocabulary::key::Key;

use crate::messages;

/// The Calculator's own keys, in the order of the shortcuts dialog, after
/// the kit's common rows.
pub const TABLE: [Shortcut; 36] = [
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_NEW_WINDOW,
        "app.new-window",
        acts::NEW_WINDOW.keys,
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_NEW_TAB,
        "win.new-tab",
        acts::NEW_TAB.keys,
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_REOPEN_TAB,
        "win.reopen-tab",
        acts::REOPEN_CLOSED_TAB.keys,
    ),
    Shortcut::focused(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_NEXT_TAB,
        acts::NEXT_TAB.keys,
    ),
    Shortcut::focused(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_PREVIOUS_TAB,
        acts::PREVIOUS_TAB.keys,
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_HISTORY,
        "win.show-history",
        &[Key::named("F9")],
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_CLEAR_HISTORY,
        "win.clear",
        &[Key::named("Escape").control()],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_BASIC,
        "win.view::basic",
        &[Key::named("b").control().alt()],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_SCIENTIFIC_VIEW,
        "win.view::scientific",
        &[Key::named("s").control().alt()],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_PROGRAMMING,
        "win.view::programming",
        &[Key::named("p").control().alt()],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_FINANCIAL,
        "win.view::financial",
        &[Key::named("f").control().alt()],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_CONVERSION,
        "win.view::conversion",
        &[Key::named("c").control().alt()],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_KEYPAD,
        "win.show-keypad",
        &[Key::named("k").control().alt()],
    ),
    Shortcut::focused(
        messages::SECTION_PROGRAMMING,
        messages::SHORTCUT_BINARY,
        &[Key::named("b").control()],
    ),
    Shortcut::focused(
        messages::SECTION_PROGRAMMING,
        messages::SHORTCUT_OCTAL,
        &[Key::named("o").control()],
    ),
    Shortcut::focused(
        messages::SECTION_PROGRAMMING,
        messages::SHORTCUT_DECIMAL,
        &[Key::named("d").control()],
    ),
    Shortcut::focused(
        messages::SECTION_PROGRAMMING,
        messages::SHORTCUT_HEXADECIMAL,
        &[Key::named("h").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_MULTIPLY,
        &[Key::named("asterisk")],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_DIVIDE,
        &[Key::named("slash")],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SQUARE,
        &[Key::named("2").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_INVERSE,
        &[Key::named("i").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_DEGREE,
        &[Key::named("apostrophe").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_FLOOR,
        &[Key::named("bracketleft").alt()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_CEILING,
        &[Key::named("bracketleft").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SCIENTIFIC,
        &[Key::named("e").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SUBSCRIPT,
        &[Key::named("0").alt()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SUPERSCRIPT,
        &[Key::named("0").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SUPERSCRIPT_MINUS,
        &[Key::named("minus").control()],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_COPY,
        "win.copy",
        &[Key::named("c").control(), Key::named("Copy")],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_PASTE,
        "win.paste",
        &[Key::named("v").control(), Key::named("Paste")],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_UNDO,
        "win.undo",
        &[Key::named("z").control(), Key::named("Undo")],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_REDO,
        "win.redo",
        &[Key::named("z").control().shift(), Key::named("Redo")],
    ),
    Shortcut::focused(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_PREVIOUS,
        &[Key::named("Left").alt()],
    ),
    Shortcut::focused(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_NEXT,
        &[Key::named("Right").alt()],
    ),
    Shortcut::focused(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_CLEAR,
        &[Key::named("Escape")],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_SWITCH_FORM,
        "win.switch-form",
        &[Key::named("f").control().shift()],
    ),
];
