// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/gnome-calculator.vala`, `src/ui/math-shortcuts.blp`; ported
//! to Rust, one table the kit sets the accelerators and builds the dialog from.
//!
//! The Calculator's keys: one table of what each does, the keys it takes,
//! and the section and title the shortcuts dialog shows it under
//! (GNOME Calculator's `src/gnome-calculator.vala` accelerators and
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

use crate::messages;

/// The Calculator's own keys, in the order of the shortcuts dialog, after
/// the kit's common rows.
pub const TABLE: [Shortcut; 39] = [
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_NEW_WINDOW,
        "app.new-window",
        &["<Control>n"],
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_NEW_TAB,
        "win.new-tab",
        &["<Control>t"],
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_REOPEN_TAB,
        "win.reopen-tab",
        &["<Shift><Control>t"],
    ),
    Shortcut::focused(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_NEXT_TAB,
        &["<Control>Page_Down"],
    ),
    Shortcut::focused(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_PREVIOUS_TAB,
        &["<Control>Page_Up"],
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_HISTORY,
        "win.show-history",
        &["F9"],
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        messages::SHORTCUT_CLEAR_HISTORY,
        "win.clear",
        &["<Control>Escape"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_BASIC,
        "win.view::basic",
        &["<Control><Alt>b"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_SCIENTIFIC_VIEW,
        "win.view::scientific",
        &["<Control><Alt>s"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_PROGRAMMING,
        "win.view::programming",
        &["<Control><Alt>p"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_FINANCIAL,
        "win.view::financial",
        &["<Control><Alt>f"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_CONVERSION,
        "win.view::conversion",
        &["<Control><Alt>c"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_KEYPAD,
        "win.show-keypad",
        &["<Control><Alt>k"],
    ),
    Shortcut::focused(
        messages::SECTION_PROGRAMMING,
        messages::SHORTCUT_BINARY,
        &["<Control>b"],
    ),
    Shortcut::focused(
        messages::SECTION_PROGRAMMING,
        messages::SHORTCUT_OCTAL,
        &["<Control>o"],
    ),
    Shortcut::focused(
        messages::SECTION_PROGRAMMING,
        messages::SHORTCUT_DECIMAL,
        &["<Control>d"],
    ),
    Shortcut::focused(
        messages::SECTION_PROGRAMMING,
        messages::SHORTCUT_HEXADECIMAL,
        &["<Control>h"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_MULTIPLY,
        &["asterisk"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_DIVIDE,
        &["slash"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SQUARE,
        &["<Control>2"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SQUARE_ROOT,
        &["<Control>r"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_INVERSE,
        &["<Control>i"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_PI,
        &["<Control>p"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_DEGREE,
        &["<Control>apostrophe"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_FLOOR,
        &["<Alt>bracketleft"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_CEILING,
        &["<Control>bracketleft"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SCIENTIFIC,
        &["<Control>e"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SUBSCRIPT,
        &["<Alt>0"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SUPERSCRIPT,
        &["<Control>0"],
    ),
    Shortcut::focused(
        messages::SECTION_ENTRY,
        messages::SHORTCUT_SUPERSCRIPT_MINUS,
        &["<Control>minus"],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_COPY,
        "win.copy",
        &["<Control>c", "Copy"],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_PASTE,
        "win.paste",
        &["<Control>v", "Paste"],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_UNDO,
        "win.undo",
        &["<Control>z", "Undo"],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_REDO,
        "win.redo",
        &["<Shift><Control>z", "Redo"],
    ),
    Shortcut::focused(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_PREVIOUS,
        &["<Alt>Left"],
    ),
    Shortcut::focused(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_NEXT,
        &["<Alt>Right"],
    ),
    Shortcut::focused(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_CLEAR,
        &["Escape"],
    ),
    Shortcut::focused(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_FACTORISE,
        &["<Control>f"],
    ),
    Shortcut::action(
        messages::SECTION_EQUATION,
        messages::SHORTCUT_SWITCH_FORM,
        "win.switch-form",
        &["<Shift><Control>f"],
    ),
];
