// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's keys: one table of what each does, the keys it takes,
//! and the section and title the shortcuts dialog shows it under
//! (GNOME Calculator 51.1's `src/gnome-calculator.vala` accelerators and
//! `src/ui/math-shortcuts.blp`). The kit sets the application's
//! accelerators from it and builds the shortcuts dialog from it, so that
//! neither can name a key the other does not (the rulebook, R7.3). It lists
//! the kit's common keys too, with the kit's keys, so that the dialog shows
//! them.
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

use crate::messages;

/// Every key of the Calculator, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 45] = [
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_NEW_WINDOW,
        action: Some("app.new-window"),
        keys: &["<Control>n"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_NEW_TAB,
        action: Some("win.new-tab"),
        keys: &["<Control>t"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLOSE_TAB,
        action: Some("win.close-tab"),
        keys: &["<Control>w"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_REOPEN_TAB,
        action: Some("win.reopen-tab"),
        keys: &["<Shift><Control>t"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_NEXT_TAB,
        action: None,
        keys: &["<Control>Page_Down"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_PREVIOUS_TAB,
        action: None,
        keys: &["<Control>Page_Up"],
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
        action: Some("app.preferences"),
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
        title: messages::SHORTCUT_HISTORY,
        action: Some("win.show-history"),
        keys: &["F9"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLEAR_HISTORY,
        action: Some("win.clear"),
        keys: &["<Control>Escape"],
    },
    Shortcut {
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_BASIC,
        action: Some("win.view::basic"),
        keys: &["<Control><Alt>b"],
    },
    Shortcut {
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_SCIENTIFIC_VIEW,
        action: Some("win.view::scientific"),
        keys: &["<Control><Alt>s"],
    },
    Shortcut {
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_PROGRAMMING,
        action: Some("win.view::programming"),
        keys: &["<Control><Alt>p"],
    },
    Shortcut {
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_FINANCIAL,
        action: Some("win.view::financial"),
        keys: &["<Control><Alt>f"],
    },
    Shortcut {
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_CONVERSION,
        action: Some("win.view::conversion"),
        keys: &["<Control><Alt>c"],
    },
    Shortcut {
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_KEYPAD,
        action: Some("win.show-keypad"),
        keys: &["<Control><Alt>k"],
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
    Shortcut {
        section: messages::SECTION_EQUATION,
        title: messages::SHORTCUT_SWITCH_FORM,
        action: Some("win.switch-form"),
        keys: &["<Shift><Control>f"],
    },
];
