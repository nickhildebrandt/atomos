// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/shortcuts-dialog.ui`, `src/editor-window.c`,
//! `src/editor-page.c`, `src/editor-source-view.c`; ported to Rust as one table, from which
//! the keys are set and the kit's shortcuts dialog is built.
//!
//! The Text Editor's keys: one table of what each does, the keys it takes,
//! where they act, and the section and title the shortcuts dialog shows it
//! under (GNOME Text Editor's `src/shortcuts-dialog.ui` and the
//! bindings of `src/editor-window.c`, `src/editor-page.c` and
//! `src/editor-source-view.c`). The keys are set from it and the shortcuts
//! dialog is built from it, so that neither can name a key the other does
//! not (the rulebook, R7.3): the table is in the kit's one type, and the
//! kit sets the application's keys and builds the dialog from it, after its
//! common rows -- the shortcuts, the manual, the main menu, the
//! preferences, closing the document's tab and quitting -- which it does
//! not restate (`shortcuts::common`; R23.9), and the page and the editing
//! view bind theirs from [`rows`]. F10 is the window's own shortcut, taken
//! before GTK's, which opens the primary menu over the tabs' overview too
//! (`win.show-primary-menu`): the kit's Main Menu row lists it.
//!
//! A key acts in one of three ways, the row's `Scope`:
//!
//! - `Scope::Application`: an accelerator of the application, for an
//!   action of the window or the application, which acts wherever the
//!   focus is in the window;
//! - `Scope::Widget` of [`PAGE`] or [`VIEW`]: a binding of the page's or
//!   the editing view's class, which acts only while the focus is inside
//!   it, so that `Escape` and `Ctrl+D` never reach past the document --
//!   the editor's own keys, and Vim's, come first there;
//! - `Scope::Built`: a key GtkSourceView or GTK binds itself, which the
//!   dialog shows as it is written.

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::shortcuts::{Scope, Shortcut};
use atomos_desktop_kit::translation;

use crate::messages::shortcuts as title;

/// The page's class, which binds the page's own keys.
pub const PAGE: &str = "page";

/// The editing view's class, which binds the view's own keys.
pub const VIEW: &str = "view";

/// How many keys the table holds.
const ROWS: usize = 54;

/// Every key of the Text Editor, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; ROWS] = [
    Shortcut::action(
        title::WINDOWS,
        title::NEW_WINDOW,
        "app.new-window",
        &["<Control>n"],
    ),
    Shortcut::action(
        title::WINDOWS,
        title::MOVE_TO_NEW_WINDOW,
        "page.move-to-new-window",
        &["<Shift><Control>n"],
    ),
    Shortcut::focused(title::WINDOWS, title::NEXT_TAB, &["<Control>Page_Down"]),
    Shortcut::focused(title::WINDOWS, title::PREVIOUS_TAB, &["<Control>Page_Up"]),
    Shortcut::focused(title::WINDOWS, title::TAB_BY_NUMBER, &["<Alt>1"]),
    Shortcut::focused(
        title::WINDOWS,
        title::REORDER_AFTER,
        &["<Shift><Control>Page_Down"],
    ),
    Shortcut::focused(
        title::WINDOWS,
        title::REORDER_BEFORE,
        &["<Shift><Control>Page_Up"],
    ),
    Shortcut::action(
        title::WINDOWS,
        title::RESTORE_CLOSED_TAB,
        "win.undo-close-page",
        &["<Shift><Control>t"],
    ),
    Shortcut::action(
        title::ZOOM,
        title::ZOOM_IN,
        "page.zoom-in",
        &["<Control>plus", "<Control>equal", "<Control>KP_Add"],
    ),
    Shortcut::action(
        title::ZOOM,
        title::ZOOM_OUT,
        "page.zoom-out",
        &["<Control>minus", "<Control>KP_Subtract"],
    ),
    Shortcut::action(
        title::ZOOM,
        title::RESET_ZOOM,
        "page.zoom-one",
        &["<Control>0", "<Control>KP_0"],
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::NEW_DOCUMENT,
        "session.new-draft",
        &["<Control>t"],
    ),
    Shortcut::action(title::DOCUMENTS, title::BROWSE, "win.open", &["<Control>o"]),
    Shortcut::action(
        title::DOCUMENTS,
        title::BROWSE_FOLDER,
        "win.open-folder",
        &["<Shift><Control>o"],
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::FOLDER_PANE,
        "win.toggle-folder",
        &["F9"],
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::FIND_DOCUMENT,
        "win.focus-search",
        &["<Control>k"],
    ),
    Shortcut::action(title::DOCUMENTS, title::SAVE, "page.save", &["<Control>s"]),
    Shortcut::action(
        title::DOCUMENTS,
        title::SAVE_AS,
        "page.save-as",
        &["<Shift><Control>s"],
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::PRINT,
        "page.print",
        &["<Control>p"],
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::FIND_REPLACE,
        "page.begin-search",
        &["<Control>f"],
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::PROPERTIES,
        "win.toggle-properties",
        &["<Alt>Return"],
    ),
    Shortcut::focused(title::CLIPBOARD, title::COPY, &["<Control>c"]),
    Shortcut::focused(title::CLIPBOARD, title::CUT, &["<Control>x"]),
    Shortcut::focused(title::CLIPBOARD, title::PASTE, &["<Control>v"]),
    Shortcut::action(
        title::CLIPBOARD,
        title::COPY_ALL,
        "page.copy-all",
        &["<Shift><Control>c"],
    ),
    Shortcut::bound(
        title::CLIPBOARD,
        title::DUPLICATE_LINES,
        VIEW,
        "buffer.duplicate-line",
        &["<Shift><Control>d", "<Control><Alt>d"],
    ),
    Shortcut::focused(title::UNDO_REDO, title::UNDO, &["<Control>z"]),
    Shortcut::focused(title::UNDO_REDO, title::REDO, &["<Shift><Control>z"]),
    Shortcut::focused(title::EDITING, title::EMOJI, &["<Control>period"]),
    Shortcut::action(
        title::EDITING,
        title::SEARCH,
        "page.begin-search",
        &["<Control>f"],
    ),
    Shortcut::action(
        title::EDITING,
        title::REPLACE,
        "page.begin-replace",
        &["<Control>h"],
    ),
    Shortcut::bound(
        title::EDITING,
        title::NEXT_MATCH,
        VIEW,
        "search.move-next(false)",
        &["<Control>g"],
    ),
    Shortcut::bound(
        title::EDITING,
        title::PREVIOUS_MATCH,
        VIEW,
        "search.move-previous(false)",
        &["<Shift><Control>g"],
    ),
    Shortcut::bound(
        title::EDITING,
        title::CLOSE_SEARCH,
        PAGE,
        "search.hide",
        &["Escape"],
    ),
    Shortcut::focused(title::EDITING, title::INCREMENT, &["<Shift><Control>a"]),
    Shortcut::focused(title::EDITING, title::DECREMENT, &["<Shift><Control>x"]),
    Shortcut::focused(title::EDITING, title::OVERWRITE, &["Insert"]),
    Shortcut::focused(title::EDITING, title::CARET, &["F7"]),
    Shortcut::focused(title::SELECTIONS, title::SELECT_ALL, &["<Control>a"]),
    Shortcut::bound(
        title::SELECTIONS,
        title::SELECT_LINE,
        VIEW,
        "buffer.select-line",
        &["<Control>l"],
    ),
    Shortcut::focused(title::MOVEMENTS, title::DOCUMENT_START, &["<Control>Home"]),
    Shortcut::focused(title::MOVEMENTS, title::DOCUMENT_END, &["<Control>End"]),
    Shortcut::focused(title::MOVEMENTS, title::PARAGRAPH_START, &["<Control>Up"]),
    Shortcut::focused(title::MOVEMENTS, title::PARAGRAPH_END, &["<Control>Down"]),
    Shortcut::focused(title::MOVEMENTS, title::LINES_UP, &["<Alt>Up"]),
    Shortcut::focused(title::MOVEMENTS, title::LINES_DOWN, &["<Alt>Down"]),
    Shortcut::bound(
        title::MOVEMENTS,
        title::GO_TO_LINE,
        PAGE,
        "page.show-goto-line",
        &["<Control>i"],
    ),
    Shortcut::focused(
        title::DELETION,
        title::DELETE_WORD_START,
        &["<Control>BackSpace"],
    ),
    Shortcut::focused(
        title::DELETION,
        title::DELETE_WORD_END,
        &["<Control>Delete"],
    ),
    Shortcut::focused(
        title::DELETION,
        title::DELETE_PARAGRAPH_START,
        &["<Shift><Control>BackSpace"],
    ),
    Shortcut::focused(
        title::DELETION,
        title::DELETE_PARAGRAPH_END,
        &["<Shift><Control>Delete"],
    ),
    Shortcut::bound(
        title::DELETION,
        title::DELETE_LINE,
        VIEW,
        "buffer.delete-line",
        &["<Control>d"],
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        title::WRAP,
        "settings.wrap-text",
        &["<Alt>w"],
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        title::FULLSCREEN,
        "win.toggle-fullscreen",
        &["F11"],
    ),
];

/// The search entry's keys, each a detailed action of the search bar and
/// its keys (upstream's bindings of `EditorSearchEntry`): they act before
/// the text box sees them, as upstream's capture-phase controller for Up
/// and Down; Enter alone is the text box's, which activates
/// `search.activate`. The shortcuts dialog lists them as Next Match and
/// Previous Match.
pub const SEARCH_ENTRY: [(&str, &[&str]); 4] = [
    (
        "search.move-next(false)",
        &["<Control>g", "Down", "KP_Down"],
    ),
    (
        "search.move-previous(false)",
        &[
            "<Shift><Control>g",
            "Up",
            "KP_Up",
            "<Shift>Return",
            "<Shift>KP_Enter",
        ],
    ),
    (
        "search.move-next(true)",
        &["<Control>Return", "<Control>KP_Enter"],
    ),
    (
        "search.move-previous(true)",
        &["<Shift><Control>Return", "<Shift><Control>KP_Enter"],
    ),
];

/// The search bar's own key: Escape returns the cursor to where the search
/// began and closes the bar (the dialog's Close Search).
pub const SEARCH_BAR: [(&str, &[&str]); 1] = [("search.cancel", &["Escape"])];

/// The shortcuts of a key table: each key a trigger of its action, with the
/// action's target as the shortcut's arguments. A key or a name GTK does
/// not read is left out, as the table test holds every one readable.
pub fn shortcuts(
    table: impl IntoIterator<Item = (&'static str, &'static [&'static str])>,
) -> Vec<gtk::Shortcut> {
    let mut shortcuts = Vec::new();
    for (detailed, keys) in table {
        let Ok((name, target)) = gio::Action::parse_detailed_name(detailed) else {
            continue;
        };
        for key in keys {
            let Some((keyval, modifiers)) = gtk::accelerator_parse(*key) else {
                continue;
            };
            let shortcut = gtk::Shortcut::new(
                Some(gtk::KeyvalTrigger::new(keyval, modifiers)),
                Some(gtk::NamedAction::new(&name)),
            );
            shortcut.set_arguments(target.as_ref());
            shortcuts.push(shortcut);
        }
    }
    shortcuts
}

/// Whether `key` pressed with exactly `modifiers` is one of the keys of the
/// row titled `title`, as GTK reads them, a letter in either case: a key
/// the editing view takes before its own bindings is read from the table,
/// not written again.
#[must_use]
pub fn is_key_of(title: Label, key: gtk::gdk::Key, modifiers: gtk::gdk::ModifierType) -> bool {
    TABLE
        .iter()
        .filter(|row| row.title == title)
        .flat_map(|row| row.keys)
        .filter_map(|written| gtk::accelerator_parse(*written))
        .any(|(written, held)| written.to_lower() == key.to_lower() && held == modifiers)
}

/// The detailed action and keys of the rows the class `widget` binds
/// ([`PAGE`], [`VIEW`]), for the class to bind them.
pub fn rows(widget: &'static str) -> impl Iterator<Item = (&'static str, &'static [&'static str])> {
    TABLE
        .iter()
        .filter_map(move |row| match (row.scope, row.action) {
            (Scope::Widget(binder), Some(action)) if binder == widget => Some((action, row.keys)),
            _ => None,
        })
}
